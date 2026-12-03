//! - `fswatch/`: `spectra fswatch` over a recorded tree and listings.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::fs::{Fs, OsFs};
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{AdvanceSleeper, ProcessInput, WatchEntry, host_ctx, replay_cases};

/// One directory's answer in a snapshot: its entries, or an errno.
#[derive(Clone, Deserialize)]
struct WatchListing {
    #[serde(default)]
    entries: Option<Vec<WatchEntry>>,
    #[serde(default)]
    errno: i32,
}

#[derive(Deserialize)]
struct WatchTree {
    root: String,
    snapshots: Vec<std::collections::BTreeMap<String, WatchListing>>,
}

/// Serves an `fswatch` case's snapshots: each listing of the watched root moves to the next (the
/// last repeats), and every other path is found in the current snapshot's listings.
struct WatchFs {
    tree: WatchTree,
    reads: Arc<std::sync::atomic::AtomicUsize>,
    /// Metadata the scripted entries are built from (`FileInfo` has fields beyond these).
    template: spectra_base::fs::FileInfo,
}

impl WatchFs {
    fn current(&self) -> &std::collections::BTreeMap<String, WatchListing> {
        let reads = self.reads.load(std::sync::atomic::Ordering::SeqCst);
        &self.tree.snapshots[reads.saturating_sub(1).min(self.tree.snapshots.len() - 1)]
    }

    fn entry(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        let not_found = || std::io::Error::from_raw_os_error(2);
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return Err(not_found()) };
        let listing = self.current().get(&parent.to_string_lossy().into_owned()).ok_or_else(not_found)?;
        let e = listing.entries.iter().flatten().find(|e| std::ffi::OsStr::new(&e.name) == name).ok_or_else(not_found)?;
        let modified = (!e.mtime.is_empty()).then(|| {
            let t: jiff::Timestamp = e.mtime.parse().expect("mtime");
            (t.as_second(), u32::try_from(t.subsec_nanosecond()).expect("nanos"))
        });
        Ok(spectra_base::fs::FileInfo { file_type: watch_kind(&e.kind), len: e.size, modified, ..self.template.clone() })
    }
}

fn watch_kind(kind: &str) -> spectra_base::fs::FileType {
    match kind {
        "dir" => spectra_base::fs::FileType::Dir,
        "symlink" => spectra_base::fs::FileType::Symlink,
        "other" => spectra_base::fs::FileType::Other,
        _ => spectra_base::fs::FileType::File,
    }
}

impl Fs for WatchFs {
    fn read(&self, _: &std::path::Path) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::from_raw_os_error(2))
    }
    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        let p = path.to_string_lossy().into_owned();
        if p == self.tree.root {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let listing = self.current().get(&p).ok_or_else(|| std::io::Error::from_raw_os_error(2))?;
        if listing.errno != 0 {
            return Err(std::io::Error::from_raw_os_error(listing.errno));
        }
        let mut out: Vec<spectra_base::fs::DirEntry> = listing
            .entries
            .iter()
            .flatten()
            .map(|e| spectra_base::fs::DirEntry { name: e.name.clone(), file_type: watch_kind(&e.kind) })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
    fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.entry(path)
    }
    fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.entry(path)
    }
    fn read_link(&self, _: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::Error::from_raw_os_error(2))
    }
}

/// Ctrl-C during the `at`th listing of the watched root (never when 0).
struct WatchInterrupt {
    reads: Arc<std::sync::atomic::AtomicUsize>,
    at: usize,
}

impl spectra_cli::api::Interrupt for WatchInterrupt {
    fn catch(&self) {}

    fn raised(&self) -> bool {
        self.at > 0 && self.reads.load(std::sync::atomic::Ordering::SeqCst) >= self.at
    }
}

/// An `fswatch` case: its scripted snapshots, a clock its waits move, Ctrl-C where it was
/// recorded, and holders from the recorded `ps` and `lsof` answers.
fn fswatch_ctx(case: &Case) -> (Ctx, Vec<String>) {
    #[derive(Deserialize)]
    struct Input {
        tree: WatchTree,
        #[serde(default)]
        cancel_at: usize,
    }
    let input: Input = case.input();
    let (base, args) = host_ctx(case);
    let now: jiff::Timestamp = case.input::<ProcessInput>().now.expect("now").parse().expect("now");
    let clock = Arc::new(FakeClock::new(now));
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let template = OsFs.symlink_metadata(&case.dir).expect("case dir metadata");
    let ctx = Ctx {
        clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper: Arc::new(AdvanceSleeper(clock)),
        fs: Arc::new(WatchFs { tree: input.tree, reads: Arc::clone(&reads), template }),
        interrupt: Arc::new(WatchInterrupt { reads, at: input.cancel_at }),
        ..base
    };
    (ctx, args)
}

/// `spectra fswatch`, JSON and text, over scripted tree snapshots with holders from recorded `ps`
/// and `lsof` answers: changes of every kind, unreadable and vanishing directories, a root that
/// fails or disappears, truncation, `--top`, Ctrl-C, holder lookup on and off, and its usage
/// errors.
#[test]
fn fswatch_matches_go_through_dispatch() {
    replay_cases("fswatch", 34, &fswatch_ctx);
}
