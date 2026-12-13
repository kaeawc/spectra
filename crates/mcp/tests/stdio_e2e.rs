//! Drives the built `spectra-mcp` binary over stdio, the way an agent host (Claude Code's
//! `.mcp.json`, waaagh) launches it (Go's `cmd/spectra-mcp/stdio_e2e_test.go`): the handshake,
//! `tools/list`, the tools that must answer on every host without a daemon, a JDK or a device,
//! the degraded and unsupported answers, and the exit on stdin EOF. Beside it: `--verbose`
//! lifecycle logging, SIGINT and SIGTERM ending the session with exit 0, and the fatal-error
//! line on stderr.
//!
//! Every server runs with `HOME`, `SPECTRA_DAEMON_DIR` and `XDG_RUNTIME_DIR` pointing at an
//! empty scratch directory, so a daemon running on the host cannot answer.

#![allow(clippy::disallowed_methods)] // these tests spawn the real binary and time real waits

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

struct Client {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    stderr: Arc<Mutex<String>>,
    scratch: PathBuf,
    next_id: i64,
}

impl Client {
    fn start(name: &str, args: &[&str]) -> Client {
        let scratch = std::env::temp_dir().join(format!("spectra-mcp-e2e-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).expect("scratch dir");
        let mut child = Command::new(env!("CARGO_BIN_EXE_spectra-mcp"))
            .args(args)
            .env("HOME", &scratch)
            .env("SPECTRA_DAEMON_DIR", scratch.join("daemon"))
            .env("XDG_RUNTIME_DIR", scratch.join("run"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start spectra-mcp");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("stdout");
        let stderr_pipe = child.stderr.take().expect("stderr");
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&stderr);
        std::thread::spawn(move || {
            for line in BufReader::new(stderr_pipe).lines().map_while(Result::ok) {
                let mut s = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                s.push_str(&line);
                s.push('\n');
            }
        });
        Client { child, stdin, lines, stderr, scratch, next_id: 0 }
    }

    fn stderr(&self) -> String {
        self.stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    fn write(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin is open");
        let mut line = msg.to_string();
        line.push('\n');
        stdin.write_all(line.as_bytes()).expect("write request");
        stdin.flush().expect("flush request");
    }

    fn send(&mut self, method: &str, params: Value) -> i64 {
        self.next_id += 1;
        let id = self.next_id;
        self.write(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        id
    }

    /// Waits for the reply to `id`. Every stdout line on the way must be a JSON-RPC 2.0 message:
    /// anything else would corrupt the client's stream.
    fn reply(&mut self, id: i64, timeout: Duration) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = match self.lines.recv_timeout(left) {
                Ok(l) => l,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("no reply to id {id} within {timeout:?}; stderr:\n{}", self.stderr()),
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("stdout closed waiting for id {id}; stderr:\n{}", self.stderr()),
            };
            let m: Value = serde_json::from_str(&line).unwrap_or_else(|_| panic!("non-protocol line on stdout: {line:?}"));
            assert_eq!(m["jsonrpc"], "2.0", "non-protocol line on stdout: {line:?}");
            if m["id"].as_i64() == Some(id) {
                return m;
            }
        }
    }

    fn initialize(&mut self) -> Value {
        let id = self.send(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "spectra-e2e", "version": "0"}}),
        );
        let r = self.reply(id, Duration::from_secs(10));
        self.write(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        assert!(r["result"].is_object(), "initialize failed: {r}");
        r["result"].clone()
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> (Value, Duration) {
        let start = Instant::now();
        let id = self.send("tools/call", json!({"name": name, "arguments": args}));
        let r = self.reply(id, Duration::from_secs(60));
        assert!(r["result"].is_object(), "tools/call {name}: JSON-RPC error {}", r["error"]);
        (r["result"].clone(), start.elapsed())
    }

    fn close_stdin(&mut self) {
        self.stdin = None;
    }

    /// The exit status once the process ends within `timeout`.
    fn exit(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return status;
            }
            assert!(Instant::now() < deadline, "spectra-mcp still running after {timeout:?}; stderr:\n{}", self.stderr());
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.scratch);
    }
}

fn result_text(res: &Value) -> String {
    res["content"].as_array().map(|items| items.iter().filter_map(|i| i["text"].as_str()).collect::<String>()).unwrap_or_default()
}

fn is_error(res: &Value) -> bool {
    res["isError"].as_bool().unwrap_or(false)
}

/// Holds every advertised tool to what MCP clients rely on: a name, a description, and an object
/// input schema whose properties each declare a type.
fn check_tool_definition(name: &str, tool: &Value) {
    assert!(!name.is_empty(), "tool without a name: {tool}");
    assert!(!tool["description"].as_str().unwrap_or_default().trim().is_empty(), "{name}: empty description");
    let schema = &tool["inputSchema"];
    assert_eq!(schema["type"], "object", "{name}: inputSchema type");
    let props = schema["properties"].as_object().cloned().unwrap_or_default();
    for (prop, p) in &props {
        assert!(!p["type"].is_null(), "{name}.{prop}: property has no type");
    }
    for r in schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        assert!(props.contains_key(r), "{name}: required {r:?} is not a property");
    }
}

#[test]
fn stdio_end_to_end() {
    let mut c = Client::start("e2e", &[]);

    let start = Instant::now();
    let init = c.initialize();
    assert!(start.elapsed() < Duration::from_secs(5), "initialize took {:?}; agent hosts expect a fast start", start.elapsed());
    assert_eq!(init["serverInfo"]["name"], "spectra-mcp");
    assert!(!init["capabilities"]["tools"].is_null(), "capabilities do not advertise tools: {}", init["capabilities"]);

    check_tools_list(&mut c);
    check_portable_tools(&mut c);
    check_degraded_answers(&mut c);
    check_exit_on_eof(&mut c);
}

/// tools/list: every `schemas/*.json` tool this host runs, job tools included, in order and each well formed,
/// with the ones agent harnesses route their checks through.
fn check_tools_list(c: &mut Client) {
    let id = c.send("tools/list", json!({}));
    let r = c.reply(id, Duration::from_secs(10));
    let tools = r["result"]["tools"].as_array().expect("tools");
    let mut names = Vec::new();
    for tool in tools {
        let name = tool["name"].as_str().unwrap_or_default().to_string();
        check_tool_definition(&name, tool);
        names.push(name);
    }
    let want = spectra_mcp::surface::tool_names_for(spectra_base::hostos::Kind::current());
    assert_eq!(names, want, "the binary lists every schemas/*.json tool this host runs");
    check_mcpcheck_error_rules(tools);
    // The host tools agent harnesses (waaagh) route their checks through.
    for want in [
        "load",
        "process",
        "orphans",
        "owner",
        "idle",
        "lineage",
        "spawns",
        "jvm",
        "memory",
        "system",
        "network",
        "storage",
        "diagnose",
        "triage",
        "alerts",
        "host_health",
        "devices",
    ] {
        assert!(names.iter().any(|n| n == want), "tools/list is missing {want:?}");
    }
}

/// The error-severity rules of mcpcheck (github.com/kaeawc/mcpcheck at 71ff641, `internal/rules`),
/// which CI ran against this live `tools/list` before it needed no Go toolchain:
/// `tool-name-collision`, `destructive-tool-not-gated` and
/// `tool-schema-required-references-undefined-property` ([`check_tool_definition`] holds the last).
/// Its other rules are warnings and never failed the job.
fn check_mcpcheck_error_rules(tools: &[Value]) {
    let mut seen = std::collections::BTreeSet::new();
    for tool in tools {
        let name = tool["name"].as_str().unwrap_or_default();
        assert!(name.is_empty() || seen.insert(name), "tool-name-collision: duplicate tool name {name:?}");
        if let Some(prefix) = destructive_prefix(name) {
            let props = tool["inputSchema"]["properties"].as_object();
            assert!(
                props.is_some_and(|p| p.keys().any(|k| is_confirmation_name(k))),
                "destructive-tool-not-gated: {name:?} starts with {prefix:?} but its schema has no confirmation field"
            );
        }
    }
}

/// mcpcheck's `destructivePrefix`: a name that is, or starts with `<prefix>_`, a mutating verb.
fn destructive_prefix(name: &str) -> Option<&'static str> {
    const PREFIXES: [&str; 19] = [
        "delete", "remove", "drop", "purge", "destroy", "clear", "reset", "send", "post", "publish", "transfer", "pay", "charge", "submit",
        "merge", "deploy", "close", "archive", "revoke",
    ];
    let lower = name.to_lowercase();
    PREFIXES.into_iter().find(|p| lower == *p || lower.starts_with(&format!("{p}_")))
}

/// mcpcheck's `isConfirmationName`: case-insensitive, with or without `_` and `-`.
fn is_confirmation_name(key: &str) -> bool {
    const NAMES: [&str; 12] = [
        "confirm",
        "confirmed",
        "confirmation",
        "requires_confirmation",
        "requiresconfirmation",
        "acknowledged",
        "acknowledge",
        "i_understand",
        "iunderstand",
        "force",
        "dry_run",
        "dryrun",
    ];
    let lower = key.to_lowercase();
    let stripped = lower.replace(['_', '-'], "");
    NAMES.contains(&lower.as_str()) || NAMES.contains(&stripped.as_str())
}

#[test]
fn mcpcheck_error_rules_catch_what_they_should() {
    assert_eq!(destructive_prefix("delete"), Some("delete"));
    assert_eq!(destructive_prefix("Clear_Cache"), Some("clear"));
    assert_eq!(destructive_prefix("cleared"), None);
    assert_eq!(destructive_prefix("process"), None);
    assert!(is_confirmation_name("Dry-Run") && is_confirmation_name("requiresConfirmation") && !is_confirmation_name("yes"));
    let gated = json!([{"name": "reset_baseline", "inputSchema": {"type": "object", "properties": {"confirm": {"type": "boolean"}}}}]);
    check_mcpcheck_error_rules(gated.as_array().expect("array"));
    for bad in [
        json!([{"name": "reset_baseline", "inputSchema": {"type": "object", "properties": {}}}]),
        json!([{"name": "load"}, {"name": "load"}]),
    ] {
        let tools = bad.as_array().expect("array").clone();
        assert!(std::panic::catch_unwind(|| check_mcpcheck_error_rules(&tools)).is_err(), "{bad}");
    }
}

/// Tools that must answer on every supported host (macOS and Linux), without a daemon, a JDK or
/// any device attached.
fn check_portable_tools(c: &mut Client) {
    let root = c.scratch.join("root");
    std::fs::create_dir_all(&root).expect("root");
    let root = root.to_string_lossy().into_owned();
    let calls = [
        ("load", json!({"top": 3})),
        ("process", json!({"limit": 5})),
        ("process", json!({"operation": "tree"})),
        ("orphans", json!({"roots": [root]})),
        ("owner", json!({"under": [root]})),
        ("lineage", json!({"pid": std::process::id()})),
        ("jvm", json!({"operation": "list"})),
        ("network", json!({})),
        ("system", json!({})),
        ("memory", json!({})),
        ("toolchain", json!({})),
        ("playbook", json!({"operation": "get", "id": "fseventsd-leak"})),
        ("devices", json!({"roots": [root]})),
    ];
    for (name, args) in &calls {
        let (res, took) = c.call_tool(name, args);
        assert!(!is_error(&res), "{name} {args}: isError: {}", result_text(&res));
        let text = result_text(&res);
        assert!(serde_json::from_str::<Value>(&text).is_ok(), "{name}: text content is not JSON: {text:.200}");
        eprintln!("{name} answered in {took:?}");
    }
}

/// The daemon tools without a daemon, a macOS-only tool off macOS, and an unknown tool.
fn check_degraded_answers(c: &mut Client) {
    // Go answers `daemon_unavailable`, promptly and as an error.
    let (res, took) = c.call_tool("alerts", &json!({}));
    assert!(took < Duration::from_secs(10), "alerts took {took:?} without a daemon");
    let r: Value = serde_json::from_str(&result_text(&res)).unwrap_or_default();
    assert!(is_error(&res) && r["error"] == "daemon_unavailable", "alerts without a daemon = {}", result_text(&res));

    if !cfg!(target_os = "macos") {
        let (res, _) = c.call_tool("timemachine", &json!({}));
        let r: Value = serde_json::from_str(&result_text(&res)).unwrap_or_default();
        assert!(is_error(&res) && r["error"] == "unsupported_platform", "timemachine off macOS = {}", result_text(&res));
    }

    // An unknown tool is an error, not a hang.
    let id = c.send("tools/call", json!({"name": "no_such_tool", "arguments": {}}));
    let r = c.reply(id, Duration::from_secs(10));
    assert!(!r["error"].is_null() || is_error(&r["result"]), "unknown tool succeeded: {r}");
}

/// Exits on stdin EOF, with nothing but protocol lines on the way.
fn check_exit_on_eof(c: &mut Client) {
    c.close_stdin();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match c.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) => assert!(serde_json::from_str::<Value>(&line).is_ok(), "non-protocol line on stdout after EOF: {line:?}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("spectra-mcp kept stdout open 10s after stdin EOF"),
        }
    }
    let status = c.exit(Duration::from_secs(10));
    assert!(status.success(), "exit after EOF: {status}; stderr:\n{}", c.stderr());
}

/// SIGINT and SIGTERM end the session the way a closed stdin does: exit 0.
#[test]
fn termination_signals_exit_cleanly() {
    for (name, signal) in [("sigterm", spectra_sys::peercred::SIGTERM), ("sigint", 2)] {
        let mut c = Client::start(name, &["-verbose"]);
        c.initialize();
        let pid = i64::from(c.child.id());
        spectra_sys::peercred::kill(pid, signal).expect("signal the server this test started");
        let status = c.exit(Duration::from_secs(10));
        assert!(status.success(), "{name}: exit {status}; stderr:\n{}", c.stderr());
        let log = c.stderr();
        assert!(log.contains(r#"level=ERROR msg="server run cancelled" error="context canceled""#), "{name}: stderr:\n{log}");
    }
}

#[test]
fn verbose_logs_the_session_lifecycle_to_stderr() {
    for flag in ["-verbose", "--verbose", "-v"] {
        let mut c = Client::start("verbose", &[flag]);
        c.initialize();
        c.close_stdin();
        assert!(c.exit(Duration::from_secs(10)).success());
        let log = c.stderr();
        let msgs: Vec<&str> = log.lines().filter_map(|l| l.split_once(" msg=").map(|(_, m)| m)).collect();
        assert_eq!(
            msgs,
            [
                r#""server run start""#,
                r#""server connecting""#,
                r#""server session connected" session_id="""#,
                r#""session initialized""#,
                r#""server session disconnected" session_id="""#,
                r#""server session ended""#,
            ],
            "{flag}: stderr:\n{log}"
        );
        assert!(log.lines().all(|l| l.starts_with("time=") && l.contains(" level=INFO ")), "{flag}: stderr:\n{log}");
    }
    let mut quiet = Client::start("quiet", &[]);
    quiet.initialize();
    quiet.close_stdin();
    assert!(quiet.exit(Duration::from_secs(10)).success());
    assert_eq!(quiet.stderr(), "", "without --verbose nothing is logged");
}

/// A session that fails exits 1 after Go's `log.Printf` line: local date and time, then
/// `spectra-mcp: mcp session: <why>`.
#[test]
fn a_failed_session_exits_1_with_a_dated_line_on_stderr() {
    let mut c = Client::start("fatal", &[]);
    c.stdin.as_mut().expect("stdin").write_all(b"not json\n").expect("write");
    let status = c.exit(Duration::from_secs(10));
    assert_eq!(status.code(), Some(1), "stderr:\n{}", c.stderr());
    let err = c.stderr();
    let line = err.trim_end();
    let (stamp, rest) = line.split_at(20.min(line.len()));
    let digits = |s: &str, at: &[usize]| at.iter().all(|&i| s.as_bytes().get(i).is_some_and(u8::is_ascii_digit));
    assert!(
        digits(stamp, &[0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18])
            && stamp.as_bytes().get(4) == Some(&b'/')
            && stamp.as_bytes().get(7) == Some(&b'/')
            && stamp.as_bytes().get(10) == Some(&b' ')
            && stamp.as_bytes().get(13) == Some(&b':')
            && stamp.as_bytes().get(16) == Some(&b':')
            && stamp.as_bytes().get(19) == Some(&b' '),
        "no date prefix: {line:?}"
    );
    assert!(rest.starts_with("spectra-mcp: mcp session: "), "stderr: {line:?}");
}

#[test]
fn version_flags_print_the_version_and_exit_0() {
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_spectra-mcp")).args(args).stdin(Stdio::null()).output().expect("run spectra-mcp");
        (out.status.code(), String::from_utf8(out.stdout).expect("utf8"), String::from_utf8(out.stderr).expect("utf8"))
    };
    let want = run(&["--version"]);
    assert_eq!(want.0, Some(0));
    assert!(want.1.starts_with("spectra-mcp ") && want.1.ends_with('\n'), "{:?}", want.1);
    assert_eq!(want.2, "");
    for flag in ["-version", "-V", "--V"] {
        assert_eq!(run(&[flag]), want, "{flag}");
    }
}
