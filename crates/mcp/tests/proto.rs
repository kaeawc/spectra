//! Replays the resource, prompt, completion and subscription cases of `contract/cases/mcp/`
//! (`internal/mcp/contract_proto_test.go` and `contract_proto_cases_test.go`): stdio transcripts
//! recorded from the Go server over a host the case describes, with the same bytes expected. A
//! request line starting with `#` is a directive: it pushes an event or a named host sample on
//! the daemon's stream, and the lines the server writes because of it are read as its reply.
//!
//! A case's host (`case.json`) names the artifact store (the files and links under `root/`), the
//! home directory, the snapshots in the local store, the host sample and the daemon the
//! recording's connector reached; its `root/` also holds the processes (`proc/`) and the
//! directories completions list, and `calls.json` the JVM listing. The artifact store is served
//! from memory, the snapshot store is a SQLite file in a scratch directory, and the host sample
//! and daemon are a [`Replay`] source.

mod common;

use std::collections::HashMap;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use common::{NOW, config, expects_reply};
use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::idgen::Sequence;
use spectra_contract::Case;
use spectra_mcp::artifacts::{Artifacts, Config as ArtifactConfig, MemArtifactFs};
use spectra_mcp::live::{Alert, HostWatch, Sample, Stream, Timing, WatchError};
use spectra_mcp::protocol::Protocol;
use spectra_mcp::tools::Deps;
use spectra_mcp::{Cancel, Registry, Server};
use spectra_store::RootedDisk;
use spectra_store::store::{Db, SnapshotInput, default_path};

/// The uid the artifact fixtures belong to.
const UID: u32 = 501;

#[derive(Deserialize)]
struct Input {
    requests: Vec<String>,
    #[serde(default)]
    host: Host,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Host {
    artifact_dir: String,
    home: String,
    snapshots: Vec<Snap>,
    sample: Option<Sam>,
    daemon: Option<Daemon>,
    /// The samples the `#sample <name>` directives push on the daemon's stream.
    samples: HashMap<String, Sam>,
    eof_wait_ms: u64,
    /// More lines a request line writes after its reply.
    extra: HashMap<String, usize>,
}

#[derive(Deserialize)]
struct Snap {
    id: String,
    machine_uuid: String,
    taken_at: String,
    kind: String,
    json: String,
}

#[derive(Clone, Deserialize)]
struct Sam {
    at: String,
    ncpu: i64,
    load1: f64,
    load5: f64,
    load15: f64,
    memory_pressure: String,
    swap_used_mb: f64,
    mem_free_pct: f64,
    data_free_gb: f64,
    thermal_throttled: bool,
}

impl Sam {
    fn sample(&self) -> Sample {
        Sample {
            at: Some(self.at.parse().expect("sample time")),
            ncpu: self.ncpu,
            load1: self.load1,
            load5: self.load5,
            load15: self.load15,
            memory_pressure: self.memory_pressure.clone(),
            swap_used_mb: self.swap_used_mb,
            mem_free_pct: self.mem_free_pct,
            data_free_gb: self.data_free_gb,
            thermal_throttled: self.thermal_throttled,
        }
    }
}

#[derive(Clone, Deserialize)]
struct Daemon {
    sample: Sam,
    #[serde(deserialize_with = "spectra_base::gojson::null_as_zero")]
    alerts: Vec<String>,
}

/// What a directive pushes on the daemon's stream.
enum Msg {
    Event,
    Sample(Sample),
}

/// The recording's daemon connector and local sampler: no daemon unless the host has one, and a
/// stream the case's directives drive.
struct Replay {
    sample: Option<Sam>,
    daemon: Option<Daemon>,
    msgs: Arc<Mutex<mpsc::Receiver<Msg>>>,
}

struct Pipe(Arc<Mutex<mpsc::Receiver<Msg>>>);

impl Stream for Pipe {
    fn subscribe(&mut self, cancel: &Cancel, on_event: &mut dyn FnMut(), on_sample: &mut dyn FnMut(Sample)) -> Result<(), String> {
        while !cancel.is_cancelled() {
            let m = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).recv_timeout(Duration::from_millis(2));
            match m {
                Ok(Msg::Event) => on_event(),
                Ok(Msg::Sample(s)) => on_sample(s),
                Err(_) => {}
            }
        }
        Ok(())
    }
}

fn alert(raw: &str) -> Alert {
    RawValue::from_string(raw.to_string()).expect("alert json")
}

impl HostWatch for Replay {
    fn current(&self, _: &Cancel) -> Result<(Sample, Vec<Alert>), WatchError> {
        let d = self.daemon.as_ref().ok_or(WatchError::Unavailable)?;
        Ok((d.sample.sample(), d.alerts.iter().map(|a| alert(a)).collect()))
    }

    fn alerts(&self, _: &Cancel, _: &str, _: i64) -> Result<Option<Vec<Alert>>, WatchError> {
        let d = self.daemon.as_ref().ok_or(WatchError::Unavailable)?;
        Ok((!d.alerts.is_empty()).then(|| d.alerts.iter().map(|a| alert(a)).collect()))
    }

    fn connect(&self) -> Option<Box<dyn Stream>> {
        self.daemon.as_ref().map(|_| Box::new(Pipe(Arc::clone(&self.msgs))) as Box<dyn Stream>)
    }

    fn local_sample(&self, _: &Cancel) -> Result<Sample, String> {
        self.sample.as_ref().map(Sam::sample).ok_or_else(|| "no host sample".to_string())
    }
}

/// The artifact store the case's `root/` holds at `dir`, served from memory.
fn load(fs: &dyn Fs, mem: &MemArtifactFs, dir: &Path) {
    mem.dir(dir, 0o700, UID);
    for e in fs.read_dir(dir).unwrap_or_default() {
        let path = dir.join(&e.name);
        match e.file_type {
            FileType::Dir => load(fs, mem, &path),
            FileType::Symlink => mem.symlink(&path, &fs.read_link(&path).expect("link")),
            _ => mem.file(&path, &fs.read(&path).expect("file"), 0o600),
        }
    }
}

static SCRATCH: AtomicU64 = AtomicU64::new(0);

/// A scratch directory for the snapshot store.
fn scratch() -> PathBuf {
    let n = SCRATCH.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("spectra-mcp-proto-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// The server of a case: the seams its recording ran with.
fn server(case: &Case, host: &Host) -> (Server, PathBuf, mpsc::Sender<Msg>) {
    let now: jiff::Timestamp = NOW.parse().expect("now");
    let clock = Arc::new(FakeClock::new(now));
    let tmp = scratch();
    let mut env = MapEnv::default();
    if !host.home.is_empty() {
        env.0.insert("HOME".to_string(), host.home.clone());
    }
    let env = Arc::new(env);
    let mut ctx = common::fixture_ctx(case, Kind::Linux);
    ctx.env = env.clone();
    ctx.processes = Arc::new(spectra_host::process::FixedProcesses { page_size: 4096, ..Default::default() });
    ctx.local = Arc::new(RootedDisk(tmp.clone()));
    let mem = Arc::new(MemArtifactFs::new(UID, clock.clone()));
    if !host.artifact_dir.is_empty() {
        load(&case.fs(), &mem, Path::new(&host.artifact_dir));
    }
    let mut artifacts = Artifacts::new(ArtifactConfig { fs: mem, env, clock: clock.clone(), ids: Arc::new(Sequence::new("id")), uid: UID });
    if !host.artifact_dir.is_empty() {
        artifacts = artifacts.with_dir(&host.artifact_dir);
    }
    if !host.snapshots.is_empty() {
        let path = ctx.local.path(&default_path(ctx.env.as_ref()).expect("home"));
        let db = Db::open(&path).expect("snapshot store");
        for s in &host.snapshots {
            let input = SnapshotInput {
                id: s.id.clone(),
                machine_uuid: s.machine_uuid.clone(),
                taken_at: GoTime::parse_rfc3339(&s.taken_at).expect("taken_at"),
                kind: s.kind.clone(),
                snapshot_json: s.json.clone().into_bytes(),
                ..Default::default()
            };
            db.save_snapshot(&input).expect("save snapshot");
        }
    }
    let deps = Deps::new(ctx).with_artifacts(artifacts);
    let (tx, rx) = mpsc::channel();
    let watch = Replay { sample: host.sample.clone(), daemon: host.daemon.clone(), msgs: Arc::new(Mutex::new(rx)) };
    // A notification follows the event it answers at once.
    let timing = Timing {
        poll_interval: Timing::default().poll_interval,
        health_min_interval: Duration::from_millis(1),
        alert_debounce: Duration::from_millis(1),
    };
    // The recording skips the start-up warm-up, and waits as long as a listing takes.
    let proto = Protocol::new(&deps).with_warm(false).with_budget(Duration::from_secs(10)).with_watch(Arc::new(watch), timing);
    let mut reg = Registry::new();
    reg.set_protocol(Arc::new(proto));
    let mut cfg = config();
    cfg.eof_wait = Duration::from_millis(if host.eof_wait_ms == 0 { 200 } else { host.eof_wait_ms });
    (Server::new(reg, cfg), tmp, tx)
}

struct Lines(mpsc::Sender<Vec<u8>>, Vec<u8>);

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.1.extend_from_slice(b);
        while let Some(i) = self.1.iter().position(|&c| c == b'\n') {
            let _ = self.0.send(self.1.drain(..=i).collect());
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// [`common::replay`], reading the extra lines some requests write.
fn replay(srv: Server, requests: &[String], host: &Host, stream: &mpsc::Sender<Msg>) -> (Vec<u8>, i32) {
    let extra = &host.extra;
    let (r, mut w) = std::io::pipe().expect("pipe");
    let (tx, rx) = mpsc::channel();
    let done = std::thread::spawn(move || srv.run(BufReader::new(r), Lines(tx, Vec::new())));
    let mut out = Vec::new();
    'send: for line in requests {
        if line.starts_with('#') {
            // A directive acts on the daemon's stream instead of writing to the server.
            let msg = match line.strip_prefix("#sample ") {
                Some(name) => Msg::Sample(host.samples.get(name).expect("sample").sample()),
                None => Msg::Event,
            };
            stream.send(msg).expect("stream");
            for _ in 0..extra.get(line).copied().unwrap_or(0) {
                out.extend_from_slice(&rx.recv_timeout(Duration::from_secs(10)).unwrap_or_else(|_| panic!("no output after {line}")));
            }
            continue;
        }
        if w.write_all(format!("{line}\n").as_bytes()).is_err() {
            break;
        }
        if !expects_reply(line) {
            continue;
        }
        for _ in 0..=extra.get(line).copied().unwrap_or(0) {
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(reply) => out.extend_from_slice(&reply),
                Err(mpsc::RecvTimeoutError::Disconnected) => break 'send,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("no reply to {line}"),
            }
        }
    }
    drop(w);
    let end = done.join().expect("server thread");
    if let Ok(extra) = rx.try_recv() {
        panic!("unexpected output after the transcript: {}", String::from_utf8_lossy(&extra));
    }
    (out, if end.is_err() { 1 } else { 0 })
}

fn is_proto(name: &str) -> bool {
    ["resources-", "prompts-", "completion-", "subscribe-", "listen-"].iter().any(|p| name.starts_with(p))
}

#[test]
fn proto_cases_match_go() {
    let cases: Vec<Case> = spectra_contract::cases("mcp").into_iter().filter(|c| is_proto(&c.name)).collect();
    assert!(cases.len() >= 38, "expected the recorded protocol cases, found {}", cases.len());
    let mut failed = Vec::new();
    for case in &cases {
        let input: Input = case.input();
        let (srv, tmp, stream) = server(case, &input.host);
        let (stdout, exit) = replay(srv, &input.requests, &input.host, &stream);
        let _ = std::fs::remove_dir_all(tmp);
        let want = case.expected_stdout();
        if stdout != want || exit != case.expected_exit() {
            failed.push(format!("{}: {}", case.name, spectra_contract::first_difference(&want, &stdout)));
        }
    }
    assert!(failed.is_empty(), "{} case(s) differ from Go:\n{}", failed.len(), failed.join("\n"));
}
