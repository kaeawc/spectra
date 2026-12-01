use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use spectra_base::hostos::Kind;
use spectra_host::helperclient::eslog::{STOP_CANCELLED, STOP_DURATION, STOP_EXITED, STOP_MAX_BYTES, STOP_MAX_EVENTS};

use super::*;

/// Whether the fake was killed, shared by its stdout so a blocked read ends on kill as a real
/// pipe does.
#[derive(Default)]
struct Killed(Mutex<bool>, Condvar);

impl Killed {
    fn kill(&self) {
        *self.0.lock().expect("lock") = true;
        self.1.notify_all();
    }

    fn is(&self) -> bool {
        *self.0.lock().expect("lock")
    }
}

/// The scripted output, then either EOF (eslogger exited) or a block until killed (eslogger
/// still running).
struct FakeStdout {
    data: Cursor<Vec<u8>>,
    block: bool,
    killed: Arc<Killed>,
}

impl Read for FakeStdout {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.data.read(buf)?;
        if n > 0 || !self.block {
            return Ok(n);
        }
        let (lock, cv) = (&self.killed.0, &self.killed.1);
        let _g = cv.wait_while(lock.lock().expect("lock"), |k| !*k).expect("wait");
        Ok(0)
    }
}

#[derive(Default)]
struct Record {
    spawned: AtomicUsize,
    waited: AtomicBool,
    kills: AtomicUsize,
}

impl Record {
    fn killed(&self) -> bool {
        self.kills.load(Ordering::SeqCst) > 0
    }
}

struct FakeSpawner {
    output: String,
    /// Keep running after the output until killed.
    block: bool,
    stderr: String,
    exit: Result<(), String>,
    spawn_err: Option<String>,
    rec: Arc<Record>,
}

impl FakeSpawner {
    fn new(output: impl Into<String>, block: bool) -> FakeSpawner {
        FakeSpawner { output: output.into(), block, stderr: String::new(), exit: Ok(()), spawn_err: None, rec: Arc::new(Record::default()) }
    }
}

struct FakeChild {
    stdout: Option<FakeStdout>,
    killed: Arc<Killed>,
    /// Still running after its output (a real eslogger); otherwise it already exited, and a
    /// kill does not change its status.
    running: bool,
    stderr: String,
    exit: Result<(), String>,
    rec: Arc<Record>,
}

impl Spawner for FakeSpawner {
    fn spawn(&self) -> Result<Box<dyn Child>, String> {
        if let Some(e) = &self.spawn_err {
            return Err(e.clone());
        }
        self.rec.spawned.fetch_add(1, Ordering::SeqCst);
        let killed = Arc::new(Killed::default());
        Ok(Box::new(FakeChild {
            stdout: Some(FakeStdout {
                data: Cursor::new(self.output.clone().into_bytes()),
                block: self.block,
                killed: Arc::clone(&killed),
            }),
            killed,
            running: self.block,
            stderr: self.stderr.clone(),
            exit: self.exit.clone(),
            rec: Arc::clone(&self.rec),
        }))
    }
}

impl Child for FakeChild {
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        Some(Box::new(Cursor::new(self.stderr.clone().into_bytes())))
    }

    fn kill(&mut self) {
        if self.running {
            self.rec.kills.fetch_add(1, Ordering::SeqCst);
        }
        self.killed.kill();
    }

    fn wait(&mut self) -> Result<(), String> {
        self.rec.waited.store(true, Ordering::SeqCst);
        if self.running && self.killed.is() { Err("signal: killed".into()) } else { self.exit.clone() }
    }
}

fn manager(s: FakeSpawner) -> (Manager, Arc<Record>) {
    let rec = Arc::clone(&s.rec);
    (Manager::new(Arc::new(s), Kind::Darwin), rec)
}

fn proc_json(pid: i64, ppid: i64, ruid: u32, euid: u32, path: &str) -> String {
    format!(
        r#"{{"ppid":{ppid},"audit_token":{{"pid":{pid},"ruid":{ruid},"euid":{euid},"rgid":20,"egid":20}},"executable":{{"path":"{path}"}},"signing_id":"com.apple.{pid}","team_id":null,"cdhash":"ab12","is_platform_binary":true}}"#
    )
}

fn exec_line(seq: u64, ruid: u32, euid: u32, target_euid: u32) -> String {
    format!(
        r#"{{"schema_version":1,"time":"2026-12-01T10:00:00.000000000Z","global_seq_num":{seq},"process":{},"event":{{"exec":{{"target":{},"args":["/usr/bin/true","--flag"],"env":["SECRET_TOKEN=hunter2","HOME=/Users/a"],"cwd":{{"path":"/Users/a"}}}}}}}}"#,
        proc_json(100, 1, ruid, euid, "/bin/zsh"),
        proc_json(100, 1, ruid, target_euid, "/usr/bin/true"),
    )
}

fn fork_line(seq: u64, uid: u32, child_uid: u32) -> String {
    format!(
        r#"{{"schema_version":1,"time":"t","global_seq_num":{seq},"process":{},"event":{{"fork":{{"child":{}}}}}}}"#,
        proc_json(100, 1, uid, uid, "/bin/zsh"),
        proc_json(101, 100, child_uid, child_uid, "/bin/zsh"),
    )
}

fn exit_line(seq: u64, uid: u32) -> String {
    format!(
        r#"{{"schema_version":1,"time":"t","global_seq_num":{seq},"process":{},"event":{{"exit":{{"stat":256}}}}}}"#,
        proc_json(101, 100, uid, uid, "/bin/zsh"),
    )
}

fn lines(ls: &[String]) -> String {
    ls.iter().map(|l| format!("{l}\n")).collect()
}

fn run(m: &Manager, uid: u32, params: &str) -> Result<EsSample, String> {
    m.sample(uid, Some(params.as_bytes()), &SessionCtx::background())
}

#[test]
fn params_default_and_are_bounded() {
    assert_eq!(decode_params(None), Ok(Params { duration_ms: DEFAULT_DURATION_MS, max_events: DEFAULT_MAX_EVENTS }));
    assert_eq!(decode_params(Some(b"null")), Ok(Params { duration_ms: DEFAULT_DURATION_MS, max_events: DEFAULT_MAX_EVENTS }));
    assert_eq!(decode_params(Some(br#"{"duration_ms":250,"max_events":3}"#)), Ok(Params { duration_ms: 250, max_events: 3 }));
    for bad in [
        r#"{"duration_ms":0}"#,
        r#"{"duration_ms":-1}"#,
        r#"{"duration_ms":60001}"#,
        r#"{"max_events":0}"#,
        r#"{"max_events":10001}"#,
        r#"{"duration_ms":"5s"}"#,
        r#"[]"#,
    ] {
        assert!(decode_params(Some(bad.as_bytes())).is_err(), "{bad} accepted");
    }
}

#[test]
fn no_argument_path_or_filter_can_be_passed() {
    // The argv is a constant; a request naming anything else is refused, not ignored.
    assert_eq!(ESLOGGER_ARGV, ["exec", "fork", "exit"]);
    assert_eq!(ESLOGGER_PATH, "/usr/bin/eslogger");
    for bad in [
        r#"{"args":["open"]}"#,
        r#"{"events":["exec","open"]}"#,
        r#"{"path":"/tmp/x"}"#,
        r#"{"uid":0}"#,
        r#"{"duration_ms":10,"argv":"exec;rm"}"#,
    ] {
        let err = decode_params(Some(bad.as_bytes())).expect_err(bad);
        assert!(err.contains("unknown field"), "{bad}: {err}");
    }
    let (m, rec) = manager(FakeSpawner::new("", false));
    assert!(run(&m, 501, r#"{"uid":0}"#).is_err());
    assert_eq!(rec.spawned.load(Ordering::SeqCst), 0, "nothing runs for a refused request");
}

#[test]
fn parses_exec_fork_and_exit_and_drops_the_environment() {
    let (exec, _) = parse_line(exec_line(7, 501, 501, 501).as_bytes(), 501);
    let Line::Event(e) = exec else { panic!("exec not parsed: {exec:?}") };
    assert_eq!(e.kind, "exec");
    assert_eq!((e.pid, e.ppid, e.uid, e.seq), (100, 1, 501, 7));
    assert_eq!(e.path, "/usr/bin/true");
    assert_eq!(e.args, ["/usr/bin/true", "--flag"]);
    assert_eq!(e.cwd, "/Users/a");
    assert_eq!((e.signing_id.as_str(), e.team_id.as_str(), e.platform_binary), ("com.apple.100", "", true));
    let encoded = String::from_utf8(gojson::to_vec(&e).expect("encode")).expect("utf8");
    assert!(!encoded.contains("SECRET_TOKEN") && !encoded.contains("env"), "environment leaked: {encoded}");

    let (fork, _) = parse_line(fork_line(8, 501, 501).as_bytes(), 501);
    let Line::Event(f) = fork else { panic!("fork not parsed") };
    assert_eq!((f.kind.as_str(), f.pid, f.child_pid), ("fork", 100, 101));

    let (exit, v) = parse_line(exit_line(9, 501).as_bytes(), 501);
    let Line::Event(x) = exit else { panic!("exit not parsed") };
    assert_eq!((x.kind.as_str(), x.pid, x.status), ("exit", 101, Some(256)));
    assert_eq!(v, Some(1));
}

#[test]
fn other_uids_are_never_returned() {
    // Another user's process, a setuid exec (euid 0) by this user, root forking a user child,
    // and this user's process forking a child that is someone else's.
    for (i, line) in [
        exec_line(1, 502, 502, 502),
        exec_line(2, 501, 501, 0),
        exec_line(3, 501, 0, 501),
        fork_line(4, 0, 501),
        fork_line(5, 501, 502),
        exit_line(6, 0),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(parse_line(line.as_bytes(), 501).0, Line::OtherUid, "case {i}");
    }
    // Root sees root's own events only.
    assert!(matches!(parse_line(exit_line(7, 0).as_bytes(), 0).0, Line::Event(_)));
    assert_eq!(parse_line(exit_line(8, 501).as_bytes(), 0).0, Line::OtherUid);
}

#[test]
fn events_without_readable_uids_fail_closed() {
    let no_token = r#"{"process":{"ppid":1},"event":{"exit":{"stat":0}}}"#;
    let string_uid = r#"{"process":{"ppid":1,"audit_token":{"pid":5,"ruid":"501","euid":501}},"event":{"exit":{"stat":0}}}"#;
    let no_target = format!(r#"{{"process":{},"event":{{"exec":{{"args":[]}}}}}}"#, proc_json(5, 1, 501, 501, "/x"));
    let other_event = format!(r#"{{"process":{},"event":{{"open":{{}}}}}}"#, proc_json(5, 1, 501, 501, "/x"));
    let two_events = format!(r#"{{"process":{},"event":{{"exit":{{"stat":0}},"fork":{{}}}}}}"#, proc_json(5, 1, 501, 501, "/x"));
    let bad_args = format!(
        r#"{{"process":{},"event":{{"exec":{{"target":{},"args":[1]}}}}}}"#,
        proc_json(5, 1, 501, 501, "/x"),
        proc_json(5, 1, 501, 501, "/y")
    );
    for (i, line) in [no_token, string_uid, &no_target, &other_event, &two_events, &bad_args, "not json", "{}"].iter().enumerate() {
        assert_eq!(parse_line(line.as_bytes(), 501).0, Line::Unparsed, "case {i}");
    }
}

#[test]
fn a_window_returns_only_the_callers_events_until_eslogger_exits() {
    let out =
        lines(&[exec_line(1, 501, 501, 501), exec_line(2, 502, 502, 502), fork_line(3, 501, 501), "garbage".into(), exit_line(4, 501)]);
    let mut s = FakeSpawner::new(out, false);
    s.exit = Err("exit status 1".into());
    let (m, rec) = manager(s);
    let got = run(&m, 501, r#"{"duration_ms":5000}"#).expect("sample");
    assert_eq!(got.events.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 3, 4]);
    assert!(got.events.iter().all(|e| e.uid == 501));
    assert_eq!(got.unparsed, 1, "only the garbage line, not the other user's event");
    assert_eq!(got.stop_reason, STOP_EXITED);
    assert_eq!(got.eslogger_error, "eslogger exited: exit status 1");
    assert!(rec.waited.load(Ordering::SeqCst), "the child is reaped");
}

#[test]
fn the_event_cap_stops_eslogger() {
    let out = lines(&(1..=20).map(|i| exit_line(i, 501)).collect::<Vec<_>>());
    let (m, rec) = manager(FakeSpawner::new(out, true));
    let got = run(&m, 501, r#"{"duration_ms":60000,"max_events":5}"#).expect("sample");
    assert_eq!(got.events.len(), 5);
    assert_eq!(got.stop_reason, STOP_MAX_EVENTS);
    assert!(rec.killed(), "eslogger left running after the cap");
    assert!(rec.waited.load(Ordering::SeqCst));
}

#[test]
fn the_duration_cap_stops_a_quiet_eslogger() {
    let (m, rec) = manager(FakeSpawner::new(lines(&[exit_line(1, 501)]), true));
    let got = run(&m, 501, r#"{"duration_ms":100}"#).expect("sample");
    assert_eq!(got.stop_reason, STOP_DURATION);
    assert_eq!(got.events.len(), 1);
    assert!(rec.killed(), "eslogger left running after the window");
}

#[test]
fn the_size_cap_stops_before_the_message_limit() {
    let big = "a".repeat(200 * 1024);
    let line = exec_line(1, 501, 501, 501).replace("--flag", &big);
    let out = lines(&vec![line; 20]);
    let (m, rec) = manager(FakeSpawner::new(out, true));
    let got = run(&m, 501, r#"{"duration_ms":60000}"#).expect("sample");
    assert_eq!(got.stop_reason, STOP_MAX_BYTES);
    assert!(gojson::to_vec(&got).expect("encode").len() < spectra_host::helperclient::MAX_MESSAGE as usize);
    assert!(rec.killed());
}

#[test]
fn oversize_lines_are_skipped_and_counted() {
    let huge = exec_line(1, 501, 501, 501).replace("--flag", &"a".repeat(MAX_LINE_BYTES));
    let out = lines(&[huge, exit_line(2, 501)]);
    let (m, _) = manager(FakeSpawner::new(out, false));
    let got = run(&m, 501, "{}").expect("sample");
    assert_eq!(got.oversize, 1);
    assert_eq!(got.events.iter().map(|e| e.seq).collect::<Vec<_>>(), [2]);
}

#[test]
fn read_line_bounded_caps_memory() {
    let mut r = std::io::BufReader::with_capacity(4, Cursor::new(b"abc\nabcdefgh\nxy".to_vec()));
    let mut buf = Vec::new();
    assert_eq!(read_line_bounded(&mut r, &mut buf, 5).expect("read"), LineRead::Line);
    assert_eq!(buf, b"abc");
    assert_eq!(read_line_bounded(&mut r, &mut buf, 5).expect("read"), LineRead::Oversize);
    assert!(buf.is_empty());
    assert_eq!(read_line_bounded(&mut r, &mut buf, 5).expect("read"), LineRead::Line);
    assert_eq!(buf, b"xy");
    assert_eq!(read_line_bounded(&mut r, &mut buf, 5).expect("read"), LineRead::Eof);
}

#[test]
fn cancellation_stops_eslogger() {
    let (m, rec) = manager(FakeSpawner::new("", true));
    let m = Arc::new(m);
    let cancel = SessionCtx::background();
    let (c, mm) = (cancel.clone(), Arc::clone(&m));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(mm.sample(501, Some(br#"{"duration_ms":60000}"#), &c));
    });
    cancel.cancel();
    let got = rx.recv_timeout(Duration::from_secs(10)).expect("returned promptly").expect("sample");
    assert_eq!(got.stop_reason, STOP_CANCELLED);
    assert!(rec.killed(), "eslogger left running after cancel");
    assert!(rec.waited.load(Ordering::SeqCst));
}

#[test]
fn an_eslogger_that_cannot_start_reports_why() {
    let mut s = FakeSpawner::new("", false);
    s.stderr = "ERROR: es_new_client: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED".into();
    s.exit = Err("exit status 70".into());
    let (m, _) = manager(s);
    let err = run(&m, 501, "{}").expect_err("no events and an error exit");
    assert!(err.contains("exit status 70") && err.contains("NOT_PERMITTED") && err.contains("Full Disk Access"), "{err}");

    let mut s = FakeSpawner::new("", false);
    s.spawn_err = Some("eslogger not found at /usr/bin/eslogger (it needs macOS 13 or later)".into());
    let (m, _) = manager(s);
    assert!(run(&m, 501, "{}").expect_err("missing").contains("macOS 13"));
}

#[test]
fn unsupported_off_macos() {
    let s = FakeSpawner::new("", false);
    let rec = Arc::clone(&s.rec);
    let m = Manager::new(Arc::new(s), Kind::Linux);
    assert_eq!(run(&m, 501, "{}").expect_err("linux"), "helper.eslogger.sample: unsupported on host OS (linux)");
    assert_eq!(rec.spawned.load(Ordering::SeqCst), 0);
}

#[test]
fn one_window_per_uid_and_a_global_cap() {
    let (m, rec) = manager(FakeSpawner::new("", true));
    let m = Arc::new(m);
    let mut cancels = Vec::new();
    let mut done = Vec::new();
    for uid in [501, 502] {
        let (c, mm) = (SessionCtx::background(), Arc::clone(&m));
        let (tx, rx) = std::sync::mpsc::channel();
        let cc = c.clone();
        std::thread::spawn(move || {
            let _ = tx.send(mm.sample(uid, Some(br#"{"duration_ms":60000}"#), &cc));
        });
        cancels.push(c);
        done.push(rx);
    }
    // Wait until both windows hold their slot.
    let ready = SessionCtx::background();
    while rec.spawned.load(Ordering::SeqCst) < 2 {
        ready.wait_timeout(Duration::from_millis(5));
    }
    assert!(run(&m, 501, "{}").expect_err("same uid").contains("already running"));
    assert!(run(&m, 503, "{}").expect_err("global cap").contains("busy"));
    for c in &cancels {
        c.cancel();
    }
    for rx in done {
        rx.recv_timeout(Duration::from_secs(10)).expect("returned").expect("sample");
    }
    // Slots are released.
    assert!(m.slots.0.lock().expect("lock").is_empty());
}

#[test]
fn schema_changes_are_reported() {
    let line = exit_line(1, 501).replace(r#""schema_version":1"#, r#""schema_version":2"#);
    let (m, _) = manager(FakeSpawner::new(lines(&[line]), false));
    let got = run(&m, 501, "{}").expect("sample");
    assert_eq!(got.schema_versions, [2]);
    assert_eq!(got.events.len(), 1);
}

#[test]
fn the_audit_line_holds_counts_never_events() {
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let d = crate::Dispatcher::new();
    let buf = Arc::new(Mutex::new(Vec::new()));
    d.set_audit_writer(Box::new(Sink(Arc::clone(&buf))));
    let (m, _) = manager(FakeSpawner::new(lines(&[exec_line(1, 501, 501, 501)]), false));
    let m = m.with_audit(d.audit_log(), d.clock());
    run(&m, 501, "{}").expect("sample");
    let log = String::from_utf8(buf.lock().expect("lock").clone()).expect("utf8");
    assert!(log.contains(r#""uid":501,"method":"helper.eslogger.sample","stop_reason":"eslogger_exited","events":1"#), "{log}");
    assert!(!log.contains("/usr/bin/true") && !log.contains("--flag"), "event data in the audit log: {log}");
}
