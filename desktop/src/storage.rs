//! Where disk space went: how much room each disk has left (from the Machine page's own reading,
//! never read twice), the biggest folders in ~/Library and inside any folder the person picks
//! (the command layer's `du`, in-process and only on a press: it walks every file and can take
//! minutes), and the Time Machine snapshots kept on this Mac (the command layer's `timemachine`,
//! in-process, read when the page opens).
//!
//! Read-only: nothing here deletes, moves or writes anything.

use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spectra_cli::{Ctx, api};

use crate::app::App;
use crate::direct;
use crate::run::{Ended, run_until};
use crate::system::{VOLUME_WARN, Volume, VolumeFigures};
use spectra_base::gojson::GoTime;

/// How long sizing one folder may take. A full ~/Library took over five minutes on a busy Mac;
/// past this the walk is stopped and the page suggests a smaller folder.
pub const DU_DEADLINE: Duration = Duration::from_secs(15 * 60);
/// How long the Time Machine read may take: it answers in well under a second.
pub const TM_DEADLINE: Duration = Duration::from_secs(30);
/// The most a command may print: a snapshot list or diff is a few KB.
const MAX_OUTPUT: usize = 4 << 20;
/// Folders and files listed per measurement.
pub const TOP: usize = 15;
/// A disk with less than this free is low: macOS needs room for updates, swap and caches.
pub const LOW_FREE: f64 = 20.0 * 1024.0 * 1024.0 * 1024.0;

/// What a command printed and how it exited.
#[derive(Clone, Debug, Default)]
pub struct Ran {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `spectra <args>` until it ends, the deadline passes or `cancel` is set: the Compare
/// page's snapshot list and diff (`spectra snapshot`, not ported to the command layer yet). Tests
/// swap in a fake that records the args and runs nothing.
pub trait Runner: Send + Sync {
    fn run(&self, args: &[String], deadline: Duration, cancel: &AtomicBool) -> Result<Ran, String>;
}

/// The real Spectra, from `SPECTRA_BIN` or `PATH`, with a deadline and an output cap.
pub struct SpectraBin;

impl Runner for SpectraBin {
    fn run(&self, args: &[String], deadline: Duration, cancel: &AtomicBool) -> Result<Ran, String> {
        let bin = std::env::var("SPECTRA_BIN").unwrap_or_else(|_| "spectra".into());
        let mut cmd = Command::new(&bin);
        cmd.args(args);
        let out = run_until(cmd, deadline, MAX_OUTPUT, cancel).map_err(|e| match e {
            Ended::Cancelled => format!("{bin} was stopped"),
            Ended::Failed(e) => crate::procs::run_failure(&bin, e),
        })?;
        Ok(Ran {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// What a folder is sized with: one level of folders and the biggest files. The path is only
/// ever a path, never read as a flag.
pub fn du_options(path: &str) -> spectra_cli::du::Options {
    spectra_cli::du::Options {
        path: path.to_owned(),
        top: TOP as i64,
        depth: 1,
        min_size: 0,
        cross_mounts: false,
    }
}

/// A folder or file and the space it takes on disk.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Entry<'a> {
    pub path: &'a str,
    pub bytes: f64,
}

/// What the command layer's `du` found under one folder.
pub type Du = spectra_host::diskusage::Result;

/// The figures the page shows from a [`Du`].
pub trait DuFigures {
    fn total(&self) -> f64;
    fn files(&self) -> u64;
    /// The biggest folders one level down, biggest first.
    fn dirs_top(&self) -> Vec<Entry<'_>>;
    /// The biggest files anywhere under it, biggest first.
    fn files_top(&self) -> Vec<Entry<'_>>;
}

fn biggest_first(mut out: Vec<Entry<'_>>) -> Vec<Entry<'_>> {
    out.retain(|e| !e.path.is_empty());
    out.sort_by(|a, b| b.bytes.total_cmp(&a.bytes));
    out
}

impl DuFigures for Du {
    fn total(&self) -> f64 {
        self.total_bytes as f64
    }

    fn files(&self) -> u64 {
        u64::try_from(self.file_count).unwrap_or(0)
    }

    fn dirs_top(&self) -> Vec<Entry<'_>> {
        biggest_first(
            self.dirs
                .iter()
                .map(|d| Entry {
                    path: &d.path,
                    bytes: d.allocated_bytes as f64,
                })
                .collect(),
        )
    }

    fn files_top(&self) -> Vec<Entry<'_>> {
        biggest_first(
            self.files
                .iter()
                .map(|f| Entry {
                    path: &f.path,
                    bytes: f.allocated_bytes as f64,
                })
                .collect(),
        )
    }
}

/// What the command layer's `timemachine` reads.
pub type TimeMachine = spectra_macos::timemachine::TimeMachineState;

/// A local Time Machine snapshot: a copy of the disk as it was, kept on the disk itself.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Snapshot<'a> {
    pub name: &'a str,
    pub date: &'a GoTime,
    pub volume: &'a str,
}

impl Snapshot<'_> {
    /// When it was taken, `2026-11-21 09:30 UTC`; empty when Time Machine gave no date.
    pub fn when(&self) -> String {
        if self.date.is_zero() {
            return String::new();
        }
        let d = self.date.to_string();
        match (d.get(..10), d.get(11..16)) {
            (Some(day), Some(time)) => {
                let utc = if d.ends_with('Z') { " UTC" } else { "" };
                format!("{day} {time}{utc}")
            }
            _ => d,
        }
    }
}

/// The figures the page shows from a [`TimeMachine`] reading.
pub trait TimeMachineFigures {
    /// The local snapshots that have a name.
    fn snapshots(&self) -> Vec<Snapshot<'_>>;
    /// A backup is being written now.
    fn running(&self) -> bool;
    /// How far along the backup being written is, 0 to 100, when Time Machine says.
    fn percent(&self) -> Option<f64>;
}

impl TimeMachineFigures for TimeMachine {
    fn snapshots(&self) -> Vec<Snapshot<'_>> {
        self.local_snapshots
            .iter()
            .filter(|s| !s.name.is_empty())
            .map(|s| Snapshot {
                name: &s.name,
                date: &s.date,
                volume: &s.volume,
            })
            .collect()
    }

    fn running(&self) -> bool {
        self.status.running
    }

    // Time Machine gives a fraction (0.42) while a backup runs and -1 when it doesn't know.
    fn percent(&self) -> Option<f64> {
        let p = self.status.percent;
        (self.status.running && (0.0..=1.0).contains(&p)).then_some(p * 100.0)
    }
}

/// Whether a disk is low on room: under [`LOW_FREE`] free, or as full as the Machine page's
/// full-disk warning.
pub fn low_free(v: &Volume) -> bool {
    v.avail() < LOW_FREE || v.used_pct() >= VOLUME_WARN
}

/// Sizes folders. Tests swap in a fake that records the path and walks nothing.
pub trait Sizer: Send + Sync {
    /// Sizes `path`, stopping at `deadline` or once `cancel` is set.
    fn du(&self, path: &str, deadline: Duration, cancel: &AtomicBool) -> Result<Du, String>;
}

/// The command layer's `du`, in-process.
pub struct Direct(pub Arc<Ctx>);

impl Sizer for Direct {
    fn du(&self, path: &str, deadline: Duration, cancel: &AtomicBool) -> Result<Du, String> {
        direct::call(&self.0, deadline, cancel, |ctx| {
            api::du(ctx, &du_options(path))
        })
        .map_err(direct::ended)?
        // What `spectra du` printed on failure.
        .map_err(|e| format!("du: {e}"))
    }
}

fn measure(sizer: &dyn Sizer, path: &str, cancel: &AtomicBool) -> Result<Du, String> {
    sizer.du(path, DU_DEADLINE, cancel)
}

/// Reads Time Machine. Tests swap in a fake that reads nothing.
pub trait TimeMachineSource: Send + Sync {
    /// Reads it, stopping at `deadline` or once `cancel` is set.
    fn timemachine(&self, deadline: Duration, cancel: &AtomicBool) -> Result<TimeMachine, String>;
}

impl TimeMachineSource for Direct {
    fn timemachine(&self, deadline: Duration, cancel: &AtomicBool) -> Result<TimeMachine, String> {
        use spectra_macos::timemachine::{Error, FULL_DISK_ACCESS_REMEDIATION};
        direct::call(&self.0, deadline, cancel, api::timemachine)
            .map_err(direct::ended)?
            // What `spectra timemachine` printed on failure.
            .map_err(|e| match e {
                Error::NeedsFullDiskAccess => FULL_DISK_ACCESS_REMEDIATION.to_owned(),
                Error::Other(e) => e,
            })
    }
}

fn read_tm(source: &dyn TimeMachineSource, cancel: &AtomicBool) -> Result<TimeMachine, String> {
    source.timemachine(TM_DEADLINE, cancel)
}

pub enum Landed {
    Measured {
        job: u64,
        path: String,
        result: Result<Du, String>,
    },
    TimeMachine {
        job: u64,
        result: Result<TimeMachine, String>,
    },
}

/// A finished measurement and when it landed, on the window clock.
#[derive(Clone, Debug)]
pub struct Measured {
    pub du: Du,
    pub at: f64,
}

/// The measurement on its way: one at a time, since each walks a lot of disk.
pub struct Measuring {
    pub path: String,
    pub started: f64,
    job: u64,
    cancel: Arc<AtomicBool>,
}

impl Measuring {
    /// A measurement shown as on its way, for the sample scenes: nothing runs.
    pub fn shown(path: &str, started: f64) -> Measuring {
        Measuring {
            path: path.to_owned(),
            started,
            job: 0,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// The Storage page's state.
pub struct Storage {
    /// Reads Time Machine.
    pub time_machine: Arc<dyn TimeMachineSource>,
    /// Sizes folders.
    pub sizer: Arc<dyn Sizer>,
    /// Off in tests: work runs on the calling thread and lands on the next `land_storage`.
    pub threaded: bool,
    /// The person's home folder; ~/Library is measured under it.
    pub home: String,
    /// The last result for each folder measured, kept until measured again.
    pub results: HashMap<String, Measured>,
    /// Why the last measurement of a folder failed; its result from before stays.
    pub errors: HashMap<String, String>,
    pub measuring: Option<Measuring>,
    /// The folders looked inside, the open one last; empty when none is open.
    pub trail: Vec<String>,
    pub tm: Option<TimeMachine>,
    pub tm_reading: bool,
    pub tm_error: Option<String>,
    tm_cancel: Arc<AtomicBool>,
    tm_job: u64,
    /// The page opened while the window was hidden: Time Machine is read once it's shown.
    tm_wanted: bool,
    job: u64,
    /// The "started … ago" last shown while measuring, so a tick redraws only when it changes.
    shown: Option<String>,
    tx: Sender<Landed>,
    rx: Receiver<Landed>,
}

impl Storage {
    pub fn new() -> Storage {
        let (tx, rx) = channel();
        Storage {
            time_machine: Arc::new(Direct(direct::host())),
            sizer: Arc::new(Direct(direct::host())),
            threaded: true,
            home: std::env::var("HOME").unwrap_or_default(),
            results: HashMap::new(),
            errors: HashMap::new(),
            measuring: None,
            trail: Vec::new(),
            tm: None,
            tm_reading: false,
            tm_error: None,
            tm_cancel: Arc::new(AtomicBool::new(false)),
            tm_job: 0,
            tm_wanted: false,
            job: 0,
            shown: None,
            tx,
            rx,
        }
    }

    pub fn library(&self) -> String {
        format!("{}/Library", self.home.trim_end_matches('/'))
    }

    /// `path` with the home folder written as `~`.
    pub fn short(&self, path: &str) -> String {
        let home = self.home.trim_end_matches('/');
        if home.is_empty() {
            return path.to_owned();
        }
        match path.strip_prefix(home) {
            Some("") => "~".to_owned(),
            Some(rest) if rest.starts_with('/') => format!("~{rest}"),
            _ => path.to_owned(),
        }
    }

    /// The folder being looked inside, if one is open.
    pub fn inside(&self) -> Option<&str> {
        self.trail.last().map(String::as_str)
    }

    pub fn busy(&self) -> bool {
        self.measuring.is_some()
    }

    pub fn measuring_path(&self) -> Option<&str> {
        self.measuring.as_ref().map(|m| m.path.as_str())
    }
}

impl Default for Storage {
    fn default() -> Storage {
        Storage::new()
    }
}

/// Runs `work` on a thread of its own (or here, in tests), turning a panic into `failed`.
fn submit(
    st: &Storage,
    wake: Option<rune::Waker>,
    work: impl FnOnce() -> Landed + Send + 'static,
    failed: Landed,
) {
    let tx = st.tx.clone();
    if !st.threaded {
        let _ = tx.send(work());
        return;
    }
    // Quit waits for this from now until it's done, even before the thread starts.
    let hold = crate::run::pending();
    let failed = Arc::new(Mutex::new(Some(failed)));
    let take = |f: &Mutex<Option<Landed>>| f.lock().ok().and_then(|mut f| f.take());
    let (on_panic, failed_tx, wake2) = (Arc::clone(&failed), tx.clone(), wake.clone());
    let job = move || {
        let landed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        if let Some(l) = landed.ok().or_else(|| take(&on_panic)) {
            let _ = tx.send(l);
        }
        drop(hold);
        if let Some(wake) = wake {
            wake();
        }
    };
    if std::thread::Builder::new()
        .name("spectra-storage".into())
        .spawn(job)
        .is_err()
    {
        if let Some(l) = take(&failed) {
            let _ = failed_tx.send(l);
        }
        if let Some(wake) = wake2 {
            wake();
        }
    }
}

impl App {
    /// The page opened: reads the Time Machine snapshots (quick), or once the window is shown
    /// when it's hidden. Nothing is measured until a press asks for it.
    pub fn open_storage(&mut self) {
        let shown = self.window_shown();
        let st = &mut self.storage;
        if st.tm_reading {
            return;
        }
        if !shown {
            st.tm_wanted = true;
            return;
        }
        st.tm_wanted = false;
        st.tm_reading = true;
        st.tm_job += 1;
        let job = st.tm_job;
        st.tm_cancel = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&st.tm_cancel);
        let source = Arc::clone(&st.time_machine);
        let failed = Landed::TimeMachine {
            job,
            result: Err(
                "Couldn't ask Spectra about Time Machine: the reading thread failed.".into(),
            ),
        };
        submit(
            st,
            self.wake.clone(),
            move || Landed::TimeMachine {
                job,
                result: read_tm(source.as_ref(), &cancel),
            },
            failed,
        );
    }

    /// Measures `path` with the command layer's `du`, unless a measurement is already on its way.
    pub fn measure_storage(&mut self, path: &str) {
        let now = self.now;
        let st = &mut self.storage;
        if st.measuring.is_some() || path.is_empty() {
            return;
        }
        st.job += 1;
        let job = st.job;
        let cancel = Arc::new(AtomicBool::new(false));
        st.measuring = Some(Measuring {
            path: path.to_owned(),
            started: now,
            job,
            cancel: Arc::clone(&cancel),
        });
        let sizer = Arc::clone(&st.sizer);
        let owned = path.to_owned();
        let failed = Landed::Measured {
            job,
            path: owned.clone(),
            result: Err("Couldn't ask Spectra to measure it: the measuring thread failed.".into()),
        };
        submit(
            st,
            self.wake.clone(),
            move || Landed::Measured {
                job,
                result: measure(sizer.as_ref(), &owned, &cancel),
                path: owned,
            },
            failed,
        );
    }

    /// Opens `path`'s biggest folders and files, measuring it unless it was measured before.
    /// From the top of the page the trail starts over; from inside a folder it goes one deeper.
    pub fn look_inside(&mut self, path: &str, deeper: bool) {
        let st = &mut self.storage;
        if !deeper {
            st.trail.clear();
        }
        if st.inside() != Some(path) {
            st.trail.push(path.to_owned());
        }
        if !st.results.contains_key(path) {
            self.measure_storage(path);
        }
    }

    /// Back out of the open folder, to the one before it or to the top of the page.
    pub fn storage_back(&mut self) {
        let Some(left) = self.storage.trail.pop() else {
            return;
        };
        // A measurement of the folder just left, or of one inside it, has nothing on screen to
        // show it: stop it rather than leave the page busy with no Stop.
        let inside_it = |p: &str| {
            p == left
                || p.strip_prefix(left.as_str())
                    .is_some_and(|r| r.starts_with('/'))
        };
        if self.storage.measuring_path().is_some_and(inside_it) {
            self.stop_measuring();
        }
    }

    /// Stops what's on its way: on leaving the page and on quit. Results from before stay.
    pub fn cancel_storage(&mut self) {
        let st = &mut self.storage;
        if let Some(m) = st.measuring.take() {
            m.cancel.store(true, Ordering::SeqCst);
        }
        st.tm_cancel.store(true, Ordering::SeqCst);
        st.tm_reading = false;
        st.tm_wanted = false;
    }

    /// Stops the measurement on its way, keeping what was measured before.
    pub fn stop_measuring(&mut self) {
        if let Some(m) = self.storage.measuring.take() {
            m.cancel.store(true, Ordering::SeqCst);
        }
    }

    /// Lands what finished, and says whether anything shown changed: a landing, or the
    /// "started … ago" of a measurement on its way now reading differently. While the window is
    /// hidden a measurement may finish, but nothing new starts and the age isn't redrawn; a
    /// Time Machine read the page asked for while hidden starts once it's shown.
    pub fn tick_storage(&mut self) -> bool {
        let mut changed = self.land_storage();
        if !self.window_shown() {
            self.storage.shown = None;
            return changed;
        }
        if self.storage.tm_wanted {
            self.open_storage();
            changed = true;
        }
        let age = self
            .storage
            .measuring
            .as_ref()
            .map(|m| crate::app::fmt_ago(self.now - m.started));
        if age != self.storage.shown {
            self.storage.shown = age;
            changed = true;
        }
        changed
    }

    /// Lands what the Storage workers finished. True when anything landed.
    pub fn land_storage(&mut self) -> bool {
        let mut landed = false;
        let now = self.now;
        while let Ok(l) = self.storage.rx.try_recv() {
            landed = true;
            let st = &mut self.storage;
            match l {
                Landed::Measured { job, path, result } => {
                    if st.measuring.as_ref().is_none_or(|m| m.job != job) {
                        continue;
                    }
                    st.measuring = None;
                    match result {
                        Ok(du) => {
                            st.errors.remove(&path);
                            st.results.insert(path, Measured { du, at: now });
                        }
                        Err(why) => {
                            st.errors.insert(path, why);
                        }
                    }
                }
                Landed::TimeMachine { job, result } => {
                    if !st.tm_reading || job != st.tm_job {
                        continue;
                    }
                    st.tm_reading = false;
                    match result {
                        Ok(tm) => {
                            st.tm = Some(tm);
                            st.tm_error = None;
                        }
                        Err(why) => st.tm_error = Some(why),
                    }
                }
            }
        }
        landed
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::sync::atomic::AtomicUsize;

    use crate::sample_storage::{STORAGE, du_library, du_logs, tm_idle, tm_snapshots};

    /// Answers from a script and records what it was asked: each folder sized (as the options
    /// the command layer is called with) answered with `du`, and each Time Machine read
    /// answered with `tm`.
    pub struct Fake {
        pub reads: AtomicUsize,
        pub sized: Mutex<Vec<spectra_cli::du::Options>>,
        pub du: Result<Du, String>,
        pub tm: Result<TimeMachine, String>,
    }

    impl Fake {
        pub fn new() -> Fake {
            Fake {
                reads: AtomicUsize::new(0),
                sized: Mutex::new(Vec::new()),
                du: Ok(du_library()),
                tm: Ok(tm_snapshots()),
            }
        }

        /// How many times Time Machine was read.
        pub fn tm_reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }

        /// What each measurement asked the command layer for.
        pub fn dus(&self) -> Vec<spectra_cli::du::Options> {
            self.sized.lock().unwrap().clone()
        }
    }

    impl TimeMachineSource for Fake {
        fn timemachine(&self, _: Duration, cancel: &AtomicBool) -> Result<TimeMachine, String> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if cancel.load(Ordering::Relaxed) {
                return Err("spectra was stopped".into());
            }
            self.tm.clone()
        }
    }

    impl Sizer for Fake {
        fn du(&self, path: &str, _: Duration, _: &AtomicBool) -> Result<Du, String> {
            self.sized.lock().unwrap().push(du_options(path));
            self.du.clone()
        }
    }

    fn vol(used: f64, avail: f64) -> Volume {
        Volume {
            mount_point: "/Volumes/Disk".into(),
            fs_type: "apfs".into(),
            total_bytes: (used + avail) as i64,
            used_bytes: used as i64,
            avail_bytes: avail as i64,
            ..Volume::default()
        }
    }

    const GB: f64 = 1024.0 * 1024.0 * 1024.0;

    #[test]
    fn a_walk_shows_its_folders_files_and_what_it_couldnt_open() {
        let du = du_library();
        assert_eq!(du.root, "/Users/me/Library");
        assert_eq!(du.total(), 412316860416.0);
        assert_eq!(du.files(), 2841977);
        let dirs = du.dirs_top();
        assert_eq!(dirs.len(), 7);
        assert_eq!(dirs[0].path, "/Users/me/Library/Developer");
        assert!(
            dirs.windows(2).all(|w| w[0].bytes >= w[1].bytes),
            "biggest first"
        );
        assert_eq!(du.files_top().len(), 2);
        assert_eq!(du.unreadable.len(), 1);
        assert!(du.skipped.is_empty());
        assert!(!du.partial);
        assert_eq!(du_logs().dirs_top().len(), 2);
    }

    #[test]
    fn the_shown_lists_are_biggest_first_without_nameless_entries() {
        let mut du = du_logs();
        du.dirs.reverse();
        du.dirs.push(spectra_host::diskusage::DirEntry {
            path: String::new(),
            allocated_bytes: 1 << 40,
        });
        du.file_count = -1;
        let dirs = du.dirs_top();
        assert_eq!(
            dirs.iter().map(|e| e.path).collect::<Vec<_>>(),
            [
                "/Users/me/Library/Logs/CoreSimulator",
                "/Users/me/Library/Logs/DiagnosticReports"
            ]
        );
        assert_eq!(du.files(), 0, "a count below zero reads as none");
    }

    #[test]
    fn time_machine_shows_its_snapshots_and_a_backup_running() {
        let tm = tm_snapshots();
        let snaps = tm.snapshots();
        assert_eq!(snaps.len(), 3);
        assert_eq!(snaps[0].when(), "2026-11-21 09:30 UTC");
        assert_eq!(snaps[0].volume, "/");
        assert_eq!(snaps[1].when(), "", "no date");
        assert_eq!(snaps[2].volume, "", "no volume");
        assert!(tm.running());
        assert_eq!(tm.percent(), Some(42.0));

        let idle = tm_idle();
        assert!(idle.snapshots().is_empty());
        assert!(!idle.running());
        assert_eq!(idle.percent(), None, "-1 is not a percentage");
        let mut odd = tm_snapshots();
        odd.status.running = false;
        assert_eq!(odd.percent(), None, "no backup running, no percentage");
        odd.local_snapshots[0].name.clear();
        assert_eq!(
            odd.snapshots().len(),
            2,
            "a snapshot without a name isn't one"
        );
        odd.local_snapshots[1].date = GoTime::parse_rfc3339("2026-11-21T10:35:40-05:00").unwrap();
        assert_eq!(
            odd.snapshots()[0].when(),
            "2026-11-21 10:35",
            "a time not in UTC doesn't say UTC"
        );
    }

    #[test]
    fn the_volumes_come_from_the_machine_pages_reading() {
        let vols = crate::system::parse_storage(STORAGE).unwrap().volumes;
        let shown: Vec<&Volume> = vols.iter().filter(|v| v.is_storage()).collect();
        assert_eq!(shown.len(), 1, "only the data volume: {shown:?}");
        assert_eq!(shown[0].label(), "Startup disk");
        assert!(low_free(shown[0]), "92% used is low");
    }

    #[test]
    fn a_disk_is_low_under_20_gb_free_or_once_the_machine_page_calls_it_full() {
        assert!(!low_free(&vol(100.0 * GB, 100.0 * GB)));
        assert!(low_free(&vol(10.0 * GB, 19.9 * GB)), "under 20 GB free");
        assert!(!low_free(&vol(10.0 * GB, 20.0 * GB)), "20 GB is enough");
        assert!(low_free(&vol(900.0 * GB, 100.0 * GB)), "90% used");
        assert!(!low_free(&vol(890.0 * GB, 110.0 * GB)), "89% used");
    }

    #[test]
    fn du_sizes_one_level_and_keeps_a_path_that_looks_like_a_flag_a_path() {
        let o = du_options("--help");
        assert_eq!(
            (o.path.as_str(), o.top, o.depth, o.min_size, o.cross_mounts),
            ("--help", 15, 1, 0, false)
        );
    }

    /// The page's real reader, in-process on fixed sources: scripted `tmutil` and `launchctl`,
    /// and no Time Machine preferences. Nothing on this Mac is read or run.
    #[test]
    fn time_machine_is_read_in_process() {
        use crate::direct::fixed;
        use spectra_base::proc::{Output, match_exact};

        let root = fixed::root("timemachine");
        let runner = fixed::runner();
        runner.on_stdout(
            match_exact("/usr/bin/tmutil", &["destinationinfo", "-X"]),
            "<plist version=\"1.0\"><dict><key>Destinations</key><array/></dict></plist>",
        );
        runner.on_stdout(
            match_exact("/usr/bin/tmutil", &["status", "-X"]),
            "<plist version=\"1.0\"><dict><key>Running</key><false/><key>Percent</key><integer>-1</integer></dict></plist>",
        );
        runner.on_stdout(
            match_exact("/usr/bin/tmutil", &["listlocalsnapshots", "/", "-X"]),
            "<plist version=\"1.0\"><dict><key>Snapshots</key><array><string>com.apple.TimeMachine.2026-11-21-093012.local</string></array></dict></plist>",
        );
        runner.on(
            match_exact(
                "/bin/launchctl",
                &["print", "system/com.apple.backupd-auto"],
            ),
            Output {
                exit_code: 113,
                ..Output::default()
            },
        );
        let source = Direct(fixed::ctx(&root, runner.clone()));
        let never = AtomicBool::new(false);
        let tm = source
            .timemachine(TM_DEADLINE, &never)
            .unwrap_or_else(|e| panic!("{e}: {:?}", runner.calls()));
        let snaps = tm.snapshots();
        assert_eq!(
            snaps.iter().map(|s| s.name).collect::<Vec<_>>(),
            ["com.apple.TimeMachine.2026-11-21-093012.local"]
        );
        assert!(!tm.running() && tm.percent().is_none());
        // A read stopped before it starts never starts.
        let stopped = source.timemachine(TM_DEADLINE, &AtomicBool::new(true));
        assert_eq!(stopped.unwrap_err(), "spectra was stopped");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A folder of `tree` (name, bytes) under a fresh temporary folder.
    fn tree(files: &[(&str, usize)]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "spectra-desktop-du-{}-{}",
            std::process::id(),
            files.len()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for (name, bytes) in files {
            let p = root.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, vec![7u8; *bytes]).unwrap();
        }
        root
    }

    #[test]
    fn a_folder_is_sized_in_process_through_the_command_layer() {
        let root = tree(&[
            ("big/a.bin", 256 << 10),
            ("big/b.bin", 64 << 10),
            ("small/c.txt", 10),
        ]);
        let path = root.to_str().unwrap().to_owned();
        let sizer = Direct(direct::host());
        let never = AtomicBool::new(false);
        let du = sizer.du(&path, DU_DEADLINE, &never).unwrap();
        assert_eq!(du.file_count, 3);
        let dirs = du.dirs_top();
        assert_eq!(dirs.len(), 2, "one level down: {dirs:?}");
        assert!(dirs[0].path.ends_with("/big"), "{dirs:?}");
        assert!(du.files_top()[0].path.ends_with("/big/a.bin"));
        assert!(!du.partial);
        // A path that isn't there fails as `spectra du` did.
        let gone = sizer
            .du(&format!("{path}/gone"), DU_DEADLINE, &never)
            .unwrap_err();
        assert!(gone.starts_with("du: "), "{gone}");
        // A cancelled walk never starts.
        let stopped = sizer.du(&path, DU_DEADLINE, &AtomicBool::new(true));
        assert_eq!(stopped.unwrap_err(), "spectra was stopped");
        let _ = std::fs::remove_dir_all(&root);
    }

    fn app(fake: Arc<Fake>) -> App {
        let mut s = crate::app::init();
        s.storage.time_machine = fake.clone();
        s.storage.sizer = fake;
        s.storage.threaded = false;
        s.storage.home = "/Users/me".into();
        s
    }

    #[test]
    fn one_measurement_at_a_time_kept_with_when_it_landed() {
        let fake = Arc::new(Fake::new());
        let mut s = app(fake.clone());
        s.now = 100.0;
        s.measure_storage("/Users/me/Library");
        assert!(s.storage.busy());
        s.measure_storage("/Users/me");
        assert_eq!(fake.dus().len(), 1, "the second waits for the first");
        assert!(s.land_storage());
        assert!(!s.storage.busy());
        let m = &s.storage.results["/Users/me/Library"];
        assert_eq!(m.at, 100.0);
        assert_eq!(m.du.dirs_top().len(), 7);
    }

    #[test]
    fn looking_inside_reuses_a_measurement_and_back_walks_the_trail() {
        let fake = Arc::new(Fake::new());
        let mut s = app(fake.clone());
        s.look_inside("/Users/me/Library/Developer", false);
        s.land_storage();
        s.look_inside("/Users/me/Library/Developer/Xcode", true);
        s.land_storage();
        assert_eq!(s.storage.trail.len(), 2);
        assert_eq!(fake.dus().len(), 2);
        s.storage_back();
        assert_eq!(s.storage.inside(), Some("/Users/me/Library/Developer"));
        s.look_inside("/Users/me/Library/Developer/Xcode", true);
        assert_eq!(fake.dus().len(), 2, "measured before: not measured again");
        s.look_inside("/Users/me/Library/Caches", false);
        assert_eq!(
            s.storage.trail,
            ["/Users/me/Library/Caches"],
            "from the top it starts over"
        );
        s.storage_back();
        assert_eq!(s.storage.inside(), None);
    }

    #[test]
    fn leaving_the_page_stops_the_measurement_and_drops_its_answer() {
        let fake = Arc::new(Fake::new());
        let mut s = app(fake);
        s.show(crate::groups::Nav::Storage);
        s.measure_storage("/Users/me/Library");
        let cancel = Arc::clone(&s.storage.measuring.as_ref().unwrap().cancel);
        s.show(crate::groups::Nav::Overview);
        assert!(cancel.load(Ordering::SeqCst), "the walk is killed");
        assert!(!s.storage.busy());
        s.land_storage();
        assert!(
            s.storage.results.is_empty(),
            "a stopped walk's answer is dropped"
        );
        assert!(s.storage.tm.is_none(), "so is the Time Machine read's");
    }

    #[test]
    fn back_stops_a_measurement_of_the_folder_left_or_inside_it() {
        let fake = Arc::new(Fake::new());
        let mut s = app(fake);
        s.storage.trail = vec!["/Users/me".into()];
        s.storage.measuring = Some(Measuring::shown("/Users/me", 0.0));
        let cancel = Arc::clone(&s.storage.measuring.as_ref().unwrap().cancel);
        s.storage_back();
        assert!(!s.storage.busy());
        assert!(cancel.load(Ordering::SeqCst), "the walk is killed");
        // Backing out of a deeper folder leaves a measurement of its parent running.
        s.storage.trail = vec!["/Users/me".into(), "/Users/me/Library".into()];
        s.storage.measuring = Some(Measuring::shown("/Users/me", 0.0));
        s.storage_back();
        assert!(s.storage.busy());
    }

    #[test]
    fn the_tick_redraws_only_when_the_age_shown_changes() {
        let fake = Arc::new(Fake::new());
        let mut s = app(fake);
        s.now = 100.0;
        s.storage.measuring = Some(Measuring::shown("/Users/me/Library", 100.0));
        assert!(s.tick_storage(), "first look at the age");
        assert!(!s.tick_storage(), "same string");
        s.now = 101.0;
        assert!(s.tick_storage(), "a second later it reads differently");
        s.now = 101.2;
        assert!(!s.tick_storage());
    }

    #[test]
    fn while_hidden_a_walk_may_finish_but_nothing_new_starts_and_the_age_rests() {
        let fake = Arc::new(Fake::new());
        let mut s = app(fake.clone());
        s.now = 100.0;
        s.measure_storage("/Users/me/Library");
        s.visible = false;
        // The page opening while hidden waits to read Time Machine.
        s.show(crate::groups::Nav::Storage);
        assert!(s.tick_storage(), "the walk on its way lands");
        assert!(s.storage.results.contains_key("/Users/me/Library"));
        s.storage.measuring = Some(Measuring::shown("/Users/me", 100.0));
        for t in 101..110 {
            s.now = f64::from(t);
            assert!(!s.tick_storage(), "the age isn't redrawn while hidden");
        }
        assert_eq!(fake.tm_reads(), 0, "Time Machine isn't read while hidden");
        // Shown again, Time Machine is read and the age is drawn.
        s.visible = true;
        assert!(s.tick_storage());
        assert_eq!(fake.tm_reads(), 1);
        s.land_storage();
        assert!(s.storage.tm.is_some());
        s.tick_storage();
        assert_eq!(fake.tm_reads(), 1, "read once");
    }

    #[test]
    fn a_failed_remeasure_keeps_the_sizes_from_before() {
        let mut fake = Fake::new();
        let mut s = app(Arc::new(Fake::new()));
        s.measure_storage("/a");
        s.land_storage();
        fake.du = Err("spectra took longer than 900 s and was stopped".into());
        s.storage.sizer = Arc::new(fake);
        s.measure_storage("/a");
        s.land_storage();
        assert!(s.storage.results.contains_key("/a"));
        assert!(s.storage.errors["/a"].contains("longer than"));
    }

    #[test]
    fn home_is_written_as_a_tilde() {
        let mut st = Storage::new();
        st.home = "/Users/me".into();
        assert_eq!(st.short("/Users/me"), "~");
        assert_eq!(st.short("/Users/me/Library"), "~/Library");
        assert_eq!(st.short("/Users/meg/Library"), "/Users/meg/Library");
        assert_eq!(st.library(), "/Users/me/Library");
    }
}
