//! Doubles and fixtures the host-watch tests share.

#![allow(clippy::disallowed_methods)] // real threads, waits and temp databases

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use spectra_base::gojson::GoTime;
use spectra_base::proc::CancelToken;
use spectra_store::store::{AlertRow, Db, HostSampleRow, ProcessMetricRow};

use super::at;
use crate::hostwatch::{
    Alert, JvmHistoryStore, Notifier, Sample, SampleStore, Sampler, SpawnBackend, SpawnProcess, StoreError, StoreResult,
};
use crate::metrics;
use crate::testutil::ShortDir;

/// A database in its own short temp directory, which lives as long as the returned guard.
pub fn test_db() -> (Arc<Db>, ShortDir) {
    let dir = ShortDir::new();
    let db = Db::open(&dir.join("w.db")).expect("open the database");
    (Arc::new(db), dir)
}

pub fn base_sample(secs: i64) -> Sample {
    base_sample_at(at(secs))
}

pub fn base_sample_at(t: GoTime) -> Sample {
    Sample {
        at: t,
        ncpu: 4,
        load1: 1.0,
        memory_pressure: "normal".into(),
        data_free_gb: 100.0,
        kinds: Some(BTreeMap::new()),
        limits: Some(BTreeMap::new()),
        ..Sample::default()
    }
}

/// Answers each collection with the next sample (Go's `sequenceCollector`).
pub struct SequenceCollector {
    samples: Mutex<(Vec<Sample>, usize)>,
    pub metrics: Option<Arc<metrics::Collector>>,
}

impl SequenceCollector {
    pub fn new(samples: Vec<Sample>) -> SequenceCollector {
        SequenceCollector { samples: Mutex::new((samples, 0)), metrics: None }
    }

    pub fn with_metrics(mut self, m: Arc<metrics::Collector>) -> SequenceCollector {
        self.metrics = Some(m);
        self
    }
}

impl Sampler for SequenceCollector {
    fn collect(&self, _cancel: &CancelToken) -> Result<Sample, String> {
        let mut g = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        let s = g.0.get(g.1).cloned().ok_or_else(|| "no more samples".to_string())?;
        g.1 += 1;
        if let Some(m) = &self.metrics {
            m.add(metrics::Sample { taken_at: s.at, pid: 42, rss_kib: 123, cpu_pct: 90.0, vsize_kib: 0 });
        }
        Ok(s)
    }
}

/// Answers every tick with the same sample (Go's `constCollector`).
pub struct ConstCollector;

impl Sampler for ConstCollector {
    fn collect(&self, _cancel: &CancelToken) -> Result<Sample, String> {
        Ok(base_sample(0))
    }
}

/// A store over a real database that counts what the spawn probe writes and can fail or stall
/// chosen writes.
pub struct TestStore {
    pub db: Arc<Db>,
    pub host_samples: AtomicI32,
    pub alerts: AtomicI32,
    pub fail_metrics: AtomicI32,
    pub on_save_host_sample: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    pub on_upsert_alert: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// Fails the next N upserts whose detail contains the text.
    pub fail_upsert: Mutex<Option<(String, i32)>>,
}

impl TestStore {
    pub fn new(db: Arc<Db>) -> Arc<TestStore> {
        Arc::new(TestStore {
            db,
            host_samples: AtomicI32::new(0),
            alerts: AtomicI32::new(0),
            fail_metrics: AtomicI32::new(0),
            on_save_host_sample: Mutex::new(None),
            on_upsert_alert: Mutex::new(None),
            fail_upsert: Mutex::new(None),
        })
    }
}

fn hook(h: &Mutex<Option<Box<dyn Fn() + Send + Sync>>>) {
    if let Some(f) = h.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
        f();
    }
}

impl SampleStore for TestStore {
    fn list_alerts(&self, state: &str, limit: i64) -> StoreResult<Vec<AlertRow>> {
        SampleStore::list_alerts(&*self.db, state, limit)
    }

    fn save_host_sample(&self, at: GoTime, data: &[u8]) -> StoreResult<()> {
        hook(&self.on_save_host_sample);
        // Count a write once it is committed: tests wait on the count and then read the rows back.
        let r = SampleStore::save_host_sample(&*self.db, at, data);
        self.host_samples.fetch_add(1, Ordering::SeqCst);
        r
    }

    fn upsert_alert(&self, row: &AlertRow) -> StoreResult<()> {
        hook(&self.on_upsert_alert);
        {
            let mut f = self.fail_upsert.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((text, n)) = f.as_mut()
                && *n > 0
                && row.detail.contains(text.as_str())
            {
                *n -= 1;
                return Err(StoreError::new("disk full"));
            }
        }
        let r = SampleStore::upsert_alert(&*self.db, row);
        self.alerts.fetch_add(1, Ordering::SeqCst);
        r
    }

    fn save_process_metrics(&self, rows: &[ProcessMetricRow]) -> StoreResult<()> {
        if self.fail_metrics.fetch_sub(1, Ordering::SeqCst) > 0 {
            return Err(StoreError::new("database is locked"));
        }
        SampleStore::save_process_metrics(&*self.db, rows)
    }

    fn prune_host_samples(&self, keep_days: i64) -> StoreResult<i64> {
        SampleStore::prune_host_samples(&*self.db, keep_days)
    }

    fn prune_resolved_alerts(&self, keep_days: i64) -> StoreResult<i64> {
        SampleStore::prune_resolved_alerts(&*self.db, keep_days)
    }

    fn prune_jvm_samples(&self, keep_days: i64) -> StoreResult<i64> {
        SampleStore::prune_jvm_samples(&*self.db, keep_days)
    }

    fn prune_fd_samples(&self, keep_days: i64) -> StoreResult<i64> {
        SampleStore::prune_fd_samples(&*self.db, keep_days)
    }

    fn list_host_samples(&self, since: GoTime, limit: i64) -> StoreResult<Vec<HostSampleRow>> {
        SampleStore::list_host_samples(&*self.db, since, limit)
    }

    fn get_process_metrics(&self, pid: i64, limit: i64) -> StoreResult<Vec<ProcessMetricRow>> {
        SampleStore::get_process_metrics(&*self.db, pid, limit)
    }

    fn ack_alert(&self, id: &str, at: GoTime) -> StoreResult<AlertRow> {
        SampleStore::ack_alert(&*self.db, id, at)
    }

    fn jvm_history(&self) -> Option<&dyn JvmHistoryStore> {
        SampleStore::jvm_history(&*self.db)
    }
}

/// A process table the test edits between probes (Go's `fakeSpawnBackend`).
#[derive(Default)]
pub struct FakeSpawnBackend {
    pub processes: Mutex<Vec<SpawnProcess>>,
    pub uid_limit: i64,
    pub total_limit: i64,
    pub argv: Mutex<BTreeMap<i64, String>>,
    pub argv_calls: AtomicUsize,
    pub cwds: Mutex<BTreeMap<i64, String>>,
    pub cwd_calls: AtomicUsize,
    pub cwd_batches: Mutex<Vec<Vec<i64>>>,
    /// Whether this backend reads working directories.
    pub reads_cwds: bool,
}

impl FakeSpawnBackend {
    pub fn new(uid_limit: i64, total_limit: i64) -> Arc<FakeSpawnBackend> {
        Arc::new(FakeSpawnBackend { uid_limit, total_limit, ..FakeSpawnBackend::default() })
    }

    pub fn set(&self, processes: Vec<SpawnProcess>) {
        *self.processes.lock().unwrap_or_else(PoisonError::into_inner) = processes;
    }

    pub fn set_argv(&self, pid: i64, argv: &str) {
        self.argv.lock().unwrap_or_else(PoisonError::into_inner).insert(pid, argv.to_string());
    }
}

impl SpawnBackend for FakeSpawnBackend {
    fn list(&self) -> Result<Vec<SpawnProcess>, String> {
        Ok(self.processes.lock().unwrap_or_else(PoisonError::into_inner).clone())
    }

    fn argv(&self, pid: i64) -> Result<String, String> {
        self.argv_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.argv.lock().unwrap_or_else(PoisonError::into_inner).get(&pid).cloned().unwrap_or_default())
    }

    fn limits(&self) -> (i64, i64) {
        (self.uid_limit, self.total_limit)
    }

    fn cwds(&self, _cancel: &CancelToken, pids: &[i64]) -> Option<BTreeMap<i64, String>> {
        if !self.reads_cwds {
            return None;
        }
        self.cwd_calls.fetch_add(1, Ordering::SeqCst);
        self.cwd_batches.lock().unwrap_or_else(PoisonError::into_inner).push(pids.to_vec());
        let all = self.cwds.lock().unwrap_or_else(PoisonError::into_inner);
        Some(pids.iter().filter_map(|p| all.get(p).map(|d| (*p, d.clone()))).collect())
    }
}

pub fn spawn_processes(first: i64, n: i64, ppid: i64, comm: &str) -> Vec<SpawnProcess> {
    (0..n).map(|i| SpawnProcess { pid: first + i, ppid, uid: 501, comm: comm.to_string(), start: GoTime::zero() }).collect()
}

/// Counts notifications.
#[derive(Default)]
pub struct CountNotifier(pub AtomicUsize);

impl Notifier for CountNotifier {
    fn notify(&self, _cancel: &CancelToken, _alert: &Alert) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Polls `cond` for up to `within`, which returns whether it held.
pub fn wait_for(within: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let steps = within.as_millis() / 5 + 1;
    for _ in 0..steps {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    cond()
}

/// A daemon server running on its own thread, stopped when dropped.
pub struct RunningServer {
    pub paths: crate::paths::Paths,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    done: std::sync::mpsc::Receiver<Result<(), crate::lifecycle::Error>>,
    _dir: ShortDir,
}

impl RunningServer {
    /// Starts `server` (built with [`RunningServer::options`]) and waits for its socket.
    pub fn start(dir: ShortDir, server: &crate::server::Server) -> RunningServer {
        let paths = crate::paths::Paths::in_dir(&dir.str());
        let (cancel, rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done) = std::sync::mpsc::channel();
        let s = server.clone();
        std::thread::spawn(move || {
            let _ = done_tx.send(s.run_blocking(async {
                let _ = rx.await;
            }));
        });
        assert!(wait_for(Duration::from_secs(5), || std::fs::symlink_metadata(&paths.socket).is_ok()), "server did not start");
        RunningServer { paths, cancel: Some(cancel), done, _dir: dir }
    }

    pub fn options(dir: &ShortDir) -> crate::server::Options {
        crate::server::Options {
            paths: crate::paths::Paths::in_dir(&dir.str()),
            version: "dev".into(),
            ..crate::server::Options::default()
        }
    }

    pub fn client(&self) -> crate::client::Client {
        crate::client::Client::dial(&self.paths.socket).expect("dial the test daemon")
    }

    /// Stops the server and returns how `run` ended.
    pub fn stop(&mut self) -> Result<(), crate::lifecycle::Error> {
        if let Some(c) = self.cancel.take() {
            let _ = c.send(());
        }
        self.done.recv_timeout(Duration::from_secs(5)).expect("server did not stop in time")
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        if let Some(c) = self.cancel.take() {
            let _ = c.send(());
        }
    }
}

/// Blocks every collection until released (Go's `slowCollector`).
pub struct SlowCollector {
    pub calls: AtomicI32,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl SlowCollector {
    pub fn new() -> (Arc<SlowCollector>, std::sync::mpsc::Sender<()>) {
        let (tx, rx) = std::sync::mpsc::channel();
        (Arc::new(SlowCollector { calls: AtomicI32::new(0), release: Mutex::new(rx) }), tx)
    }
}

impl Sampler for SlowCollector {
    fn collect(&self, _cancel: &CancelToken) -> Result<Sample, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.release.lock().unwrap_or_else(PoisonError::into_inner).recv();
        Ok(base_sample(0))
    }
}

/// One file (or its absence, or a failing read) answering every path.
pub struct OneFile(pub &'static str);

impl spectra_base::fs::Fs for OneFile {
    fn read(&self, _: &std::path::Path) -> std::io::Result<Vec<u8>> {
        Ok(self.0.as_bytes().to_vec())
    }
    fn read_dir(&self, _: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn metadata(&self, _: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn symlink_metadata(&self, _: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn read_link(&self, _: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// Answers `ps`, `sample` and nothing else, from closures the test edits (Go's `scriptRunner`).
pub struct ScriptRunner {
    pub ps: Box<dyn Fn() -> String + Send + Sync>,
    pub sample_err: AtomicBool,
    pub sample_out: Mutex<String>,
    pub ps_fails: AtomicBool,
    calls: Mutex<Vec<String>>,
}

impl ScriptRunner {
    pub fn new(ps: impl Fn() -> String + Send + Sync + 'static) -> Arc<ScriptRunner> {
        Arc::new(ScriptRunner {
            ps: Box::new(ps),
            sample_err: AtomicBool::new(false),
            sample_out: Mutex::new("x".to_string()),
            ps_fails: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub fn count(&self, name: &str) -> usize {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|c| *c == name).count()
    }
}

impl spectra_base::proc::Runner for ScriptRunner {
    fn run(&self, cmd: &spectra_base::proc::Cmd) -> Result<spectra_base::proc::Output, spectra_base::proc::RunError> {
        use spectra_base::proc::{Output, RunError};
        self.calls.lock().unwrap_or_else(PoisonError::into_inner).push(cmd.name.clone());
        match cmd.name.as_str() {
            "ps" if self.ps_fails.load(Ordering::SeqCst) => Err(RunError::Unmatched { cmd: "ps failed".to_string() }),
            "ps" if cmd.args.first().is_some_and(|a| a == "-L") => {
                Ok(Output { stdout: b"412 80.0 worker\n413 1.0 idle\n".to_vec(), ..Output::default() })
            }
            "ps" => Ok(Output { stdout: (self.ps)().into_bytes(), ..Output::default() }),
            "sample" if self.sample_err.load(Ordering::SeqCst) => {
                Ok(Output { exit_code: 1, stderr: b"sample: requires root".to_vec(), ..Output::default() })
            }
            "sample" => {
                // Mimics sample(1) -file: the report goes to the named file and stdout carries only
                // progress lines.
                let Some(i) = cmd.args.iter().position(|a| a == "-file") else {
                    return Err(RunError::Unmatched { cmd: "sample called without -file".to_string() });
                };
                let out = self.sample_out.lock().unwrap_or_else(PoisonError::into_inner).clone();
                std::fs::write(&cmd.args[i + 1], out).map_err(|source| RunError::Io { cmd: "sample".to_string(), source })?;
                Ok(Output { stdout: b"Sampling process...\n".to_vec(), ..Output::default() })
            }
            other => Err(RunError::Unmatched { cmd: format!("unexpected {other}") }),
        }
    }
}

/// A filesystem answered by a closure over the path (the Linux `/proc` of a scripted host).
pub type ReadFn = Box<dyn Fn(&str) -> std::io::Result<Vec<u8>> + Send + Sync>;

pub struct FnFs(pub ReadFn);

impl spectra_base::fs::Fs for FnFs {
    fn read(&self, p: &std::path::Path) -> std::io::Result<Vec<u8>> {
        (self.0)(&p.to_string_lossy())
    }
    fn read_dir(&self, _: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn metadata(&self, _: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn symlink_metadata(&self, _: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn read_link(&self, _: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// A host answering `ps` and `/proc` from a script.
pub fn script_host(
    os: spectra_base::hostos::Kind,
    runner: Arc<dyn spectra_base::proc::Runner>,
    fs: Arc<dyn spectra_base::fs::Fs>,
) -> crate::hostwatch::Host {
    crate::hostwatch::Host {
        os,
        runner,
        fs,
        env: Arc::new(spectra_base::env::MapEnv::new([("PATH", "/usr/bin")])),
        sys: Arc::new(crate::hostwatch::FixedSys::default()),
        processes: Arc::new(spectra_host::process::HostProcesses),
    }
}

/// Keeps temp directories and stores alive for as long as a test needs them.
pub struct KeepAlive(#[allow(dead_code)] pub Box<dyn std::any::Any + Send>);
