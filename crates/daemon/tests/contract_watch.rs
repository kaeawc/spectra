//! The host-watch RPC methods against the Go build's recorded cases
//! (`contract/cases/daemon-watch/`, `internal/hostwatch/contract_test.go`): a scripted host feeds
//! the service `ps` output and `/proc` files, probes and clock moves, requests go to a real
//! daemon socket, and every response line (and notification) must equal Go's byte for byte.

#![allow(clippy::disallowed_methods)] // a real socket, temp database and waits

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::clock::{Clock, FakeClock};
use spectra_base::fs::{DirEntry, FileInfo, Fs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::idgen::Sequence;
use spectra_base::logger;
use spectra_base::proc::{CancelToken, Cmd, Output, RunError, Runner};
use spectra_contract::Case;
use spectra_daemon::Paths;
use spectra_daemon::hostwatch::{
    Collector, FixedSys, Host, LimitUsage, Overrides, SampleStore, Service, ServiceOptions, SpawnBackend, SpawnProcess, load_config,
    register_methods,
};
use spectra_daemon::metrics;
use spectra_daemon::server::{Options, Server};
use spectra_store::store::Db;

#[derive(Deserialize)]
struct Proc {
    pid: i64,
    ppid: i64,
    uid: i64,
    comm: String,
    #[serde(default)]
    start: String,
}

#[derive(Deserialize)]
struct Memory {
    pressure: String,
    swap_mb: f64,
    free_pct: f64,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Step {
    op: String,
    ms: i64,
    ps: Option<String>,
    ps_args: Option<String>,
    etime: Option<String>,
    threads: Option<String>,
    pmset: Option<String>,
    sample: Option<String>,
    proc: Option<BTreeMap<String, String>>,
    load: Option<[f64; 3]>,
    memory: Option<Memory>,
    limits: Option<BTreeMap<String, LimitUsage>>,
    disk: Option<f64>,
    cpu_nanos: Option<i64>,
    procs: Vec<Proc>,
    argv: Option<BTreeMap<String, String>>,
    cwds: Option<BTreeMap<String, String>>,
    method: String,
    params: Option<Box<RawValue>>,
    samples: bool,
}

#[derive(Deserialize)]
struct Input {
    os: String,
    ncpu: usize,
    #[serde(default)]
    nproc_limit: i64,
    start: String,
    interval_ms: i64,
    uid: i64,
    #[serde(default)]
    config_yaml: String,
    #[serde(default)]
    origin_max_records: usize,
    steps: Vec<Step>,
}

/// What the scripted host answers right now (Go's `ctWScript`).
#[derive(Default)]
struct Script {
    ps: Option<String>,
    ps_args: Option<String>,
    etime: Option<String>,
    threads: Option<String>,
    pmset: Option<String>,
    sample: Option<String>,
    proc: BTreeMap<String, String>,
    load: Option<[f64; 3]>,
    memory: Option<(String, f64, f64)>,
    limits: Option<BTreeMap<String, LimitUsage>>,
    disk: Option<f64>,
    cpu: Option<i64>,
}

type Shared = Arc<Mutex<Script>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Script {
    fn apply(&mut self, st: &Step) {
        macro_rules! set {
            ($dst:ident, $src:expr) => {
                if let Some(v) = $src {
                    self.$dst = Some(v.clone());
                }
            };
        }
        set!(ps, &st.ps);
        set!(ps_args, &st.ps_args);
        set!(etime, &st.etime);
        set!(threads, &st.threads);
        set!(pmset, &st.pmset);
        set!(sample, &st.sample);
        set!(load, &st.load);
        set!(limits, &st.limits);
        set!(disk, &st.disk);
        set!(cpu, &st.cpu_nanos);
        if let Some(p) = &st.proc {
            self.proc = p.clone();
        }
        if let Some(m) = &st.memory {
            self.memory = Some((m.pressure.clone(), m.swap_mb, m.free_pct));
        }
    }
}

struct ScriptRunner(Shared);

impl Runner for ScriptRunner {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        let s = lock(&self.0);
        let out = |text: &Option<String>| match text {
            Some(t) => Ok(Output { stdout: t.clone().into_bytes(), ..Output::default() }),
            None => Ok(Output { exit_code: 1, stderr: b"not scripted".to_vec(), ..Output::default() }),
        };
        let a: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        match (cmd.name.as_str(), a.as_slice()) {
            ("ps", [flag, "pid=,ppid=,rss=,%cpu=,comm="]) if matches!(*flag, "-eo" | "-Ao") => return out(&s.ps),
            ("ps", [flag, "pid=,ppid=,%cpu=,etime=,comm="]) if matches!(*flag, "-eo" | "-Ao") => return out(&s.etime),
            ("ps", ["-o", "pid=,args=", "-p", _]) => return out(&s.ps_args),
            ("ps", ["-L", ..]) => return out(&s.threads),
            ("pmset", _) => return out(&s.pmset),
            ("sample", _) => {
                let Some(report) = &s.sample else {
                    return Ok(Output { exit_code: 1, stderr: b"sample: requires root".to_vec(), ..Output::default() });
                };
                if let Some(i) = a.iter().position(|x| *x == "-file") {
                    std::fs::write(a[i + 1], report).map_err(|source| RunError::Io { cmd: "sample".into(), source })?;
                    return Ok(Output { stdout: b"Sampling process...\n".to_vec(), ..Output::default() });
                }
            }
            _ => {}
        }
        Err(RunError::Unmatched { cmd: format!("unexpected {}", cmd.display()) })
    }
}

/// `/proc` files from the script.
struct ScriptFs(Shared);

impl Fs for ScriptFs {
    fn read(&self, p: &Path) -> std::io::Result<Vec<u8>> {
        lock(&self.0)
            .proc
            .get(p.to_string_lossy().as_ref())
            .map(|t| t.clone().into_bytes())
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    }
    fn read_dir(&self, _: &Path) -> std::io::Result<Vec<DirEntry>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn metadata(&self, _: &Path) -> std::io::Result<FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn symlink_metadata(&self, _: &Path) -> std::io::Result<FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn read_link(&self, _: &Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[derive(Default)]
struct Backend {
    rows: Mutex<Vec<SpawnProcess>>,
    argv: Mutex<BTreeMap<i64, String>>,
    cwds: Mutex<BTreeMap<i64, String>>,
}

impl SpawnBackend for Backend {
    fn list(&self) -> Result<Vec<SpawnProcess>, String> {
        Ok(lock(&self.rows).clone())
    }
    fn argv(&self, pid: i64) -> Result<String, String> {
        Ok(lock(&self.argv).get(&pid).cloned().unwrap_or_default())
    }
    fn limits(&self) -> (i64, i64) {
        (10666, 99999)
    }
    fn cwds(&self, _: &CancelToken, pids: &[i64]) -> Option<BTreeMap<i64, String>> {
        let all = lock(&self.cwds);
        Some(pids.iter().filter_map(|p| all.get(p).map(|d| (*p, d.clone()))).collect())
    }
}

/// `s` without the whitespace between tokens: a case file is indented, a request is one line.
fn compact(s: &str) -> String {
    let (mut out, mut in_string, mut escaped) = (String::with_capacity(s.len()), false, false);
    for c in s.chars() {
        if in_string {
            out.push(c);
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_string = false,
                _ => {}
            }
        } else if !c.is_whitespace() {
            in_string = c == '"';
            out.push(c);
        }
    }
    out
}

fn ints(m: &BTreeMap<String, String>) -> BTreeMap<i64, String> {
    m.iter().filter_map(|(k, v)| k.parse().ok().map(|n| (n, v.clone()))).collect()
}

struct Conn {
    stream: UnixStream,
    r: BufReader<UnixStream>,
}

impl Conn {
    fn dial(socket: &str) -> Conn {
        let stream = UnixStream::connect(socket).expect("dial");
        let r = BufReader::new(stream.try_clone().expect("clone"));
        Conn { stream, r }
    }

    fn call(&mut self, id: i64, method: &str, params: Option<&str>) -> Vec<u8> {
        let mut line = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":{method:?}");
        if let Some(p) = params {
            line.push_str(&format!(",\"params\":{p}"));
        }
        line.push_str("}\n");
        self.stream.write_all(line.as_bytes()).expect("write");
        self.stream.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
        loop {
            let mut buf = Vec::new();
            let n = self.r.read_until(b'\n', &mut buf).unwrap_or_else(|e| panic!("no answer to {method} {params:?}: {e}"));
            assert!(n > 0, "the daemon closed the connection");
            let v: serde_json::Value = serde_json::from_slice(&buf).expect("a JSON line");
            if v.get("method").is_none() && v["id"] == id {
                return buf;
            }
        }
    }

    /// Reads every line until the connection has been idle for a while.
    fn drain(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.stream.set_read_timeout(Some(Duration::from_millis(400))).expect("timeout");
        loop {
            let mut buf = Vec::new();
            match self.r.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => out.extend(buf),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                Err(e) => panic!("read: {e}"),
            }
        }
        self.stream.set_read_timeout(None).expect("timeout");
        out
    }
}

fn replay(case: &Case) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let input: Input = case.input();
    let kind = if input.os == "darwin" { Kind::Darwin } else { Kind::Linux };
    let clock = Arc::new(FakeClock::new(input.start.parse().expect("start")));
    let script: Shared = Arc::new(Mutex::new(Script::default()));
    let dir = format!("/tmp/spw-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let _cleanup = Cleanup(dir.clone());
    let db: Arc<Db> = Arc::new(Db::open(&Path::new(&dir).join("w.db")).expect("database"));
    let store: Arc<dyn SampleStore> = Arc::clone(&db) as Arc<dyn SampleStore>;
    let (cfg, _) = if input.config_yaml.is_empty() {
        (spectra_daemon::hostwatch::Config::default(), None)
    } else {
        load_config(&YamlFs(input.config_yaml.clone()), "watch.yml")
    };
    let metrics = Arc::new(metrics::Collector::new());
    let runner: Arc<dyn Runner> = Arc::new(ScriptRunner(Arc::clone(&script)));
    let fs: Arc<dyn Fs> = Arc::new(ScriptFs(Arc::clone(&script)));
    let sys = FixedSys { nproc_limit: Some(input.nproc_limit), ..FixedSys::default() };
    let logger = logger::discard();
    let mut overrides = Overrides {
        disk: Some({
            let s = Arc::clone(&script);
            Arc::new(move || lock(&s).disk.ok_or_else(|| "no disk".to_string()))
        }),
        cpu_time: Some({
            let s = Arc::clone(&script);
            Arc::new(move || lock(&s).cpu.ok_or_else(|| "no cpu time".to_string()))
        }),
        ncpu: Some({
            let n = input.ncpu;
            Arc::new(move || n)
        }),
        ..Overrides::default()
    };
    if kind == Kind::Darwin {
        let s = Arc::clone(&script);
        overrides.load = Some(Arc::new(move || lock(&s).load.ok_or_else(|| "no load".to_string())));
        let s = Arc::clone(&script);
        overrides.memory = Some(Arc::new(move || lock(&s).memory.clone().ok_or_else(|| "no memory".to_string())));
        let s = Arc::clone(&script);
        overrides.limits = Some(Arc::new(move |_| lock(&s).limits.clone()));
    }
    let collector = Collector::new(kind, Arc::clone(&runner), clock.clone(), Arc::clone(&fs), Arc::new(sys.clone()), Arc::clone(&logger))
        .with_metrics(Arc::clone(&metrics))
        .with_overrides(overrides);
    let backend = Arc::new(Backend::default());
    let host = Host {
        os: kind,
        runner,
        fs,
        env: Arc::new(spectra_base::env::MapEnv::default()),
        sys: Arc::new(sys),
        processes: Arc::new(spectra_host::process::HostProcesses),
    };
    let svc = Service::new(ServiceOptions {
        collector: Some(Arc::new(collector)),
        store: Some(store),
        metrics: Some(metrics),
        config: Some(cfg),
        interval: Duration::from_millis(u64::try_from(input.interval_ms).expect("interval")),
        clock: Some(clock.clone()),
        ids: Some(Arc::new(Sequence::new("a"))),
        logger: Some(logger),
        spawn_backend: Some(backend.clone()),
        uid: Some(input.uid),
        host: Some(host),
        origin_max_records: input.origin_max_records,
        ..ServiceOptions::default()
    });

    let paths = Paths::in_dir(&dir);
    let server = Server::new(Options { paths: paths.clone(), version: "dev".into(), ..Options::default() });
    register_methods(&server, &svc);
    let running = server.clone();
    let (done_tx, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(running.run_blocking(std::future::pending()));
    });
    let started = (0..200).any(|_| {
        let up = UnixStream::connect(&paths.socket).is_ok();
        if !up {
            std::thread::sleep(Duration::from_millis(10));
        }
        up
    });
    assert!(started, "server did not start");
    let mut conn = Conn::dial(&paths.socket);
    let mut sub: Option<Conn> = None;
    let mut out = Vec::new();
    let mut next_id = 0;
    let token = CancelToken::new();
    for (i, step) in input.steps.iter().enumerate() {
        if step.ms != 0 {
            clock.advance(Duration::from_millis(u64::try_from(step.ms).expect("ms")));
        }
        lock(&script).apply(step);
        if std::env::var_os("SPECTRA_CONTRACT_TRACE").is_some() {
            eprintln!("{}: step {i} {} {}", case.name, step.op, step.method);
        }
        match step.op.as_str() {
            "tick" => svc.tick(&token).unwrap_or_else(|e| panic!("step {i} tick: {e}")),
            "sustained" => svc.tick_sustained(&token, clock.now()),
            "spawn" => {
                *lock(&backend.rows) = step
                    .procs
                    .iter()
                    .map(|p| SpawnProcess {
                        pid: p.pid,
                        ppid: p.ppid,
                        uid: p.uid,
                        comm: p.comm.clone(),
                        start: if p.start.is_empty() { GoTime::zero() } else { GoTime::parse_rfc3339(&p.start).expect("start") },
                    })
                    .collect();
                if let Some(a) = &step.argv {
                    *lock(&backend.argv) = ints(a);
                }
                if let Some(c) = &step.cwds {
                    *lock(&backend.cwds) = ints(c);
                }
                svc.tick_spawn(&token).unwrap_or_else(|e| panic!("step {i} spawn: {e}"));
                assert!(svc.wait_spawn_persisted(Duration::from_secs(5)), "the spawn persister did not settle");
            }
            "request" => {
                next_id += 1;
                out.extend(conn.call(next_id, &step.method, step.params.as_deref().map(|p| compact(p.get())).as_deref()));
            }
            "subscribe" => {
                let mut c = Conn::dial(&paths.socket);
                out.extend(c.call(1, "alerts.subscribe", Some(&format!("{{\"samples\":{}}}", step.samples))));
                sub = Some(c);
            }
            "drain" => out.extend(sub.as_mut().expect("a subscription").drain()),
            "advance" | "script" => {}
            other => panic!("step {i}: unknown op {other:?}"),
        }
    }
    svc.stop_spawn_persister();
    server.stop();
    let _ = done.recv_timeout(Duration::from_secs(5));
    case.assert_stdout(&out);
}

struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `watch.yml`, as one file.
struct YamlFs(String);

impl Fs for YamlFs {
    fn read(&self, _: &Path) -> std::io::Result<Vec<u8>> {
        Ok(self.0.clone().into_bytes())
    }
    fn read_dir(&self, _: &Path) -> std::io::Result<Vec<DirEntry>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn metadata(&self, _: &Path) -> std::io::Result<FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn symlink_metadata(&self, _: &Path) -> std::io::Result<FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn read_link(&self, _: &Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[test]
fn the_host_watch_methods_answer_like_go() {
    let cases = spectra_contract::cases("daemon-watch");
    assert!(cases.len() >= 16, "{} cases", cases.len());
    let mut failures = Vec::new();
    for case in &cases {
        if std::env::var("SPECTRA_CONTRACT_CASE").is_ok_and(|c| c != case.name) {
            continue;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| replay(case)));
        if let Err(e) = result {
            let msg =
                e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string())).unwrap_or_default();
            failures.push(format!("{}: {msg}", case.name));
        }
    }
    assert!(failures.is_empty(), "{} case(s) differ from the Go build:\n{}", failures.len(), failures.join("\n\n"));
}
