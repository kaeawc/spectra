//! Go's `lifecycle_test.go`, `transport_test.go` and the protocol side of `jobs_test.go`,
//! over the stdio framing.

use std::collections::BTreeMap;
use std::io::{BufReader, PipeWriter};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use spectra_base::clock::FakeClock;

use super::*;
use crate::registry::RegistryError;
use crate::result::{ToolResult, tool_text};

/// Collects the server's output lines.
struct Lines {
    tx: mpsc::Sender<String>,
    buf: Vec<u8>,
}

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(b);
        while let Some(i) = self.buf.iter().position(|&c| c == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=i).collect();
            let _ = self.tx.send(String::from_utf8_lossy(&line[..line.len() - 1]).into_owned());
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Wire {
    input: Option<PipeWriter>,
    lines: mpsc::Receiver<String>,
    done: Option<std::thread::JoinHandle<Result<(), String>>>,
}

fn test_config() -> Config {
    let mut cfg = Config::new("test");
    cfg.eof_wait = Duration::from_secs(10);
    cfg
}

fn start(reg: Registry, cfg: Config) -> Wire {
    let (r, w) = std::io::pipe().expect("pipe");
    let (tx, rx) = mpsc::channel();
    let server = Server::new(reg, cfg);
    let done = std::thread::spawn(move || server.run(BufReader::new(r), Lines { tx, buf: Vec::new() }));
    let mut wire = Wire { input: Some(w), lines: rx, done: Some(done) };
    wire.send(r#"{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}"#);
    wire.reply("init");
    wire.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    wire
}

impl Wire {
    fn send(&mut self, line: &str) {
        let w = self.input.as_mut().expect("input open");
        w.write_all(line.as_bytes()).and_then(|()| w.write_all(b"\n")).expect("write");
    }

    fn call(&mut self, id: &str, tool: &str, args: &str) {
        self.send(&format!(r#"{{"jsonrpc":"2.0","id":"{id}","method":"tools/call","params":{{"name":"{tool}","arguments":{args}}}}}"#));
    }

    fn cancel(&mut self, id: &str) {
        self.send(&format!(r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":"{id}"}}}}"#));
    }

    fn next(&self, within: Duration) -> Option<serde_json::Value> {
        let line = self.lines.recv_timeout(within).ok()?;
        Some(serde_json::from_str(&line).unwrap_or_else(|e| panic!("non-JSON output {line:?}: {e}")))
    }

    /// The next reply, which must be for `id`; notifications are skipped.
    fn reply(&self, id: &str) -> serde_json::Value {
        loop {
            let m = self.next(Duration::from_secs(10)).unwrap_or_else(|| panic!("no reply {id}"));
            if m.get("method").is_some() {
                continue;
            }
            assert_eq!(m["id"], id, "got {m}, want reply {id}");
            return m;
        }
    }

    /// The tool result text of the reply to `id`.
    fn text(&self, id: &str) -> String {
        self.reply(id)["result"]["content"][0]["text"].as_str().unwrap_or_default().to_string()
    }

    fn close(&mut self) -> Result<(), String> {
        self.input = None;
        self.done.take().expect("running").join().expect("server thread")
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.input = None;
        if let Some(d) = self.done.take() {
            let _ = d.join();
        }
    }
}

/// A tool that runs until released or cancelled, counting both.
#[derive(Default)]
struct Gate {
    started: AtomicUsize,
    cancelled: AtomicUsize,
    release: Cancel,
}

impl Gate {
    fn handler(self: &Arc<Self>) -> impl Fn(&CallCtx, Option<&RawValue>) -> ToolResult + Send + Sync + 'static {
        let g = Arc::clone(self);
        move |ctx: &CallCtx, _: Option<&RawValue>| {
            g.started.fetch_add(1, Ordering::SeqCst);
            loop {
                if g.release.is_cancelled() {
                    return tool_text(&BTreeMap::from([("summary", "released")]));
                }
                if ctx.cancel.wait_timeout(Duration::from_millis(5)) {
                    g.cancelled.fetch_add(1, Ordering::SeqCst);
                    return tool_text(&BTreeMap::from([("summary", "cancelled")]));
                }
            }
        }
    }
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let c = Cancel::new();
    for _ in 0..2000 {
        if cond() {
            return;
        }
        c.wait_timeout(Duration::from_millis(5));
    }
    panic!("timed out waiting for {what}");
}

fn quick(text: &'static str) -> impl Fn(&CallCtx, Option<&RawValue>) -> ToolResult + Send + Sync + 'static {
    move |_: &CallCtx, _: Option<&RawValue>| tool_text(&BTreeMap::from([("summary", text)]))
}

#[test]
fn unported_tools_answer_not_yet_ported() {
    let mut w = start(Registry::new(), test_config());
    w.call("1", "load", "{}");
    let r = w.reply("1");
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(
        r["result"]["content"][0]["text"],
        "spectra-mcp load: not yet ported to the Rust build; use the Go build of spectra-mcp for this tool"
    );
    w.call("2", "job_start", r#"{"tool":"spawns","arguments":{"duration_seconds":1}}"#);
    assert_eq!(w.text("2"), "spectra-mcp spawns: not yet ported to the Rust build; use the Go build of spectra-mcp for this tool");
    w.close().expect("clean end");
}

#[test]
fn final_line_without_newline_is_answered() {
    let mut w = start(Registry::new(), test_config());
    let input = w.input.as_mut().expect("open");
    input.write_all(br#"{"jsonrpc":"2.0","id":"last","method":"ping"}"#).expect("write");
    w.input = None;
    assert_eq!(w.reply("last")["result"], serde_json::json!({}));
    w.close().expect("clean end");
}

#[test]
fn a_value_may_span_lines() {
    let mut w = start(Registry::new(), test_config());
    w.send("{\"jsonrpc\":\"2.0\",\n\"id\":\"split\",\n\n\"method\":\"ping\"}");
    assert_eq!(w.reply("split")["result"], serde_json::json!({}));
    w.close().expect("clean end");
}

#[test]
fn cancel_stops_a_running_tool_and_sends_no_reply() {
    let gate = Arc::new(Gate::default());
    let mut reg = Registry::new();
    reg.register("lineage", gate.handler()).expect("register");
    let mut w = start(reg, test_config());
    w.call("slow", "lineage", "{}");
    wait_for("the tool to start", || gate.started.load(Ordering::SeqCst) == 1);
    w.cancel("slow");
    wait_for("the tool to see the cancellation", || gate.cancelled.load(Ordering::SeqCst) == 1);
    w.send(r#"{"jsonrpc":"2.0","id":"after","method":"ping"}"#);
    // The cancelled call's reply is dropped, so the next reply is the ping's.
    w.reply("after");
    w.close().expect("clean end");
}

#[test]
fn cancel_while_queued_never_runs() {
    let gate = Arc::new(Gate::default());
    let queued_runs = Arc::new(AtomicUsize::new(0));
    let mut reg = Registry::new();
    reg.register("lineage", gate.handler()).expect("register");
    let runs = Arc::clone(&queued_runs);
    reg.register("owner", move |_: &CallCtx, _: Option<&RawValue>| {
        runs.fetch_add(1, Ordering::SeqCst);
        tool_text(&"ran")
    })
    .expect("register");
    let mut w = start(reg, test_config());
    w.call("holder", "lineage", "{}");
    wait_for("the holder to start", || gate.started.load(Ordering::SeqCst) == 1);
    w.call("queued", "owner", "{}");
    w.cancel("queued");
    // Requests are read in order: once the ping answers, the cancel has been applied, so the
    // queued call cannot slip into the slot the holder frees next.
    w.send(r#"{"jsonrpc":"2.0","id":"sync","method":"ping"}"#);
    w.reply("sync");
    gate.release.cancel();
    assert!(w.text("holder").contains("released"));
    w.send(r#"{"jsonrpc":"2.0","id":"after","method":"ping"}"#);
    w.reply("after");
    assert_eq!(queued_runs.load(Ordering::SeqCst), 0, "a call cancelled while queued must not run");
    w.close().expect("clean end");
}

#[test]
fn end_of_input_waits_for_in_flight_replies() {
    let gate = Arc::new(Gate::default());
    let mut reg = Registry::new();
    reg.register("lineage", gate.handler()).expect("register");
    let mut w = start(reg, test_config());
    w.call("inflight", "lineage", "{}");
    wait_for("the tool to start", || gate.started.load(Ordering::SeqCst) == 1);
    w.input = None;
    Cancel::new().wait_timeout(Duration::from_millis(50));
    gate.release.cancel();
    assert!(w.text("inflight").contains("released"), "the reply must still be written after EOF");
    w.close().expect("clean end");
}

#[test]
fn end_of_input_wait_is_bounded() {
    let gate = Arc::new(Gate::default());
    let mut reg = Registry::new();
    reg.register("lineage", gate.handler()).expect("register");
    let mut cfg = test_config();
    cfg.eof_wait = Duration::from_millis(100);
    let mut w = start(reg, cfg);
    w.call("stuck", "lineage", "{}");
    wait_for("the tool to start", || gate.started.load(Ordering::SeqCst) == 1);
    w.close().expect("the session ends once the wait runs out");
    wait_for("the stuck call to be cancelled", || gate.cancelled.load(Ordering::SeqCst) == 1);
    assert!(w.next(Duration::from_millis(100)).is_none(), "nothing is written after the session ends");
}

#[test]
fn progress_is_sent_only_with_a_token_and_rate_limited() {
    let mut reg = Registry::new();
    reg.register("lineage", |ctx: &CallCtx, _: Option<&RawValue>| {
        ctx.step("one");
        ctx.step("two");
        ctx.report(5.0, 10.0, "half <done>");
        tool_text(&"ok")
    })
    .expect("register");
    let mut cfg = test_config();
    cfg.progress_clock = Arc::new(FakeClock::new("2026-11-20T12:00:00Z".parse().expect("ts")));
    let mut w = start(reg, cfg);
    w.call("plain", "lineage", "{}");
    let first = w.next(Duration::from_secs(10)).expect("reply");
    assert_eq!(first["id"], "plain", "no progress without a token: {first}");
    w.send(r#"{"jsonrpc":"2.0","id":"tok","method":"tools/call","params":{"name":"lineage","arguments":{},"_meta":{"progressToken":7}}}"#);
    let note = w.next(Duration::from_secs(10)).expect("progress");
    assert_eq!(
        note,
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":7,"message":"one","progress":1}})
    );
    // The clock stands still, so the next two updates fall inside the 250ms gap.
    assert_eq!(w.next(Duration::from_secs(10)).expect("reply")["id"], "tok");
    w.close().expect("clean end");
}

#[test]
fn long_job_does_not_block_tool_calls() {
    let gate = Arc::new(Gate::default());
    let mut reg = Registry::new();
    reg.register_job("spawns", gate.handler(), |_| Ok(String::new())).expect("register");
    reg.register("lineage", quick("lineage")).expect("register");
    let mut w = start(reg, test_config());
    w.call("start", "job_start", r#"{"tool":"spawns","arguments":{"duration_seconds":30}}"#);
    let rec: serde_json::Value = serde_json::from_str(&w.text("start")).expect("record");
    let id = rec["jobId"].as_str().expect("job id").to_string();
    wait_for("the job's tool to start", || gate.started.load(Ordering::SeqCst) == 1);
    w.call("direct", "lineage", "{}");
    assert!(w.text("direct").contains("lineage"));
    w.call("status", "job_status", &format!(r#"{{"job_id":"{id}"}}"#));
    assert!(w.text("status").contains("\"working\""));
    gate.release.cancel();
    wait_for("the job to complete", || {
        w.call("poll", "job_status", &format!(r#"{{"job_id":"{id}"}}"#));
        w.text("poll").contains("\"completed\"")
    });
    w.call("result", "job_result", &format!(r#"{{"job_id":"{id}"}}"#));
    let got = w.reply("result");
    assert_eq!(got["result"]["structuredContent"], serde_json::json!({"summary": "released"}));
    w.close().expect("clean end");
}

#[test]
fn job_result_matches_a_direct_call() {
    let mut reg = Registry::new();
    reg.register_job("load", quick("loaded <ok>"), |_| Ok(String::new())).expect("register");
    let mut w = start(reg, test_config());
    w.call("direct", "load", "{}");
    let direct = w.reply("direct")["result"].clone();
    w.call("start", "job_start", r#"{"tool":"load"}"#);
    let rec: serde_json::Value = serde_json::from_str(&w.text("start")).expect("record");
    let id = rec["jobId"].as_str().expect("job id").to_string();
    wait_for("completion", || {
        w.call("poll", "job_status", &format!(r#"{{"job_id":"{id}"}}"#));
        w.text("poll").contains("\"completed\"")
    });
    w.call("result", "job_result", &format!(r#"{{"job_id":"{id}"}}"#));
    assert_eq!(w.reply("result")["result"], direct);
    w.close().expect("clean end");
}

#[test]
fn job_start_runs_the_validator() {
    let mut reg = Registry::new();
    reg.register_job("process", quick("p"), |args| {
        let ok = args.is_some_and(|a| a.get().contains("\"sample\""));
        if ok {
            Ok("sample".to_string())
        } else {
            Err(crate::result::tool_error("job_start wraps process only for operation sample, not \"list\""))
        }
    })
    .expect("register");
    let mut w = start(reg, test_config());
    w.call("bad", "job_start", r#"{"tool":"process","arguments":{"operation":"list"}}"#);
    assert_eq!(w.text("bad"), "job_start wraps process only for operation sample, not \"list\"");
    w.call("good", "job_start", r#"{"tool":"process","arguments":{"operation":"sample","pid":1}}"#);
    let rec: serde_json::Value = serde_json::from_str(&w.text("good")).expect("record");
    assert_eq!(rec["operation"], "sample");
    w.close().expect("clean end");
}

#[test]
fn registry_accepts_only_listed_tools() {
    let mut reg = Registry::new();
    assert_eq!(reg.register("no_such_tool", quick("x")), Err(RegistryError::UnknownTool("no_such_tool".into())));
    assert_eq!(reg.register("job_list", quick("x")), Err(RegistryError::JobTool("job_list".into())));
    assert_eq!(reg.register_job("lineage", quick("x"), |_| Ok(String::new())), Err(RegistryError::NotWrappable("lineage".into())));
    reg.register("lineage", quick("x")).expect("register");
    assert_eq!(reg.register("lineage", quick("x")), Err(RegistryError::Duplicate("lineage".into())));
    assert!(reg.is_registered("lineage"));
    assert!(reg.job("lineage").is_none(), "a plain tool is not a job");
}

#[test]
fn surface_lists_every_wrapped_and_job_tool() {
    for name in surface::JOB_WRAPPED_TOOLS.iter().chain(surface::JOB_TOOLS.iter()) {
        assert!(surface::is_tool(name), "{name} is not in schemas/*.json");
    }
    assert_eq!(surface::tool_names().len(), 36, "Go's tools/list has 36 tools");
}

#[test]
fn frames_over_the_limit_end_the_session() {
    let input = format!("{{\"pad\":[\n{}", "1,\n".repeat(64));
    let mut r = FrameReader::with_max(input.as_bytes(), 16);
    assert_eq!(r.next_value().expect_err("too large"), "inbound JSON-RPC frame exceeded the configured maximum line length");
    let mut r = FrameReader::new("{} x\n".as_bytes());
    assert_eq!(r.next_value().expect_err("trailing"), "invalid trailing data at the end of stream");
    let mut r = FrameReader::new("\n  {}\r\n[1]\n".as_bytes());
    assert_eq!(r.next_value().expect("value").expect("some").get(), "{}");
    assert_eq!(r.next_value().expect("value").expect("some").get(), "[1]");
    assert!(r.next_value().expect("eof").is_none());
    let mut r = FrameReader::new("{\"a\":".as_bytes());
    assert_eq!(r.next_value().expect_err("cut short"), "unexpected EOF");
}

/// A `notifications/cancelled` for a served tool kills the JDK command running under it.
#[test]
fn cancel_kills_the_command_under_a_served_tool() {
    use crate::tools::tests::{BlockingRunner, ctx, fake_clock};
    let (runner, started) = BlockingRunner::new();
    let reg = crate::tools::registry(ctx(runner.clone(), Arc::new(spectra_base::clock::FakeSleeper::new()), fake_clock()));
    let mut w = start(reg, test_config());
    w.call("dump", "jvm", r#"{"operation":"thread_dump","pid":42}"#);
    let cmd = started.recv_timeout(Duration::from_secs(10)).expect("jcmd started");
    w.cancel("dump");
    wait_for("the command to be killed", || runner.killed() == [cmd.clone()]);
    w.send(r#"{"jsonrpc":"2.0","id":"after","method":"ping"}"#);
    w.reply("after");
    w.close().expect("clean end");
}

/// A served tool past its deadline answers with the timeout error.
#[test]
fn a_served_tool_past_its_deadline_answers_with_the_timeout() {
    use crate::tools::tests::{BlockingRunner, ctx, fake_clock};
    let (runner, started) = BlockingRunner::new();
    let clock = fake_clock();
    let reg = crate::tools::registry(ctx(runner.clone(), Arc::new(spectra_base::clock::FakeSleeper::new()), clock.clone()));
    let mut w = start(reg, test_config());
    w.call("dump", "jvm", r#"{"operation":"thread_dump","pid":42}"#);
    started.recv_timeout(Duration::from_secs(10)).expect("jcmd started");
    clock.advance(crate::tools::DEFAULT_DEADLINE);
    let r = w.reply("dump");
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(r["result"]["content"][0]["text"], "jvm: context deadline exceeded");
    assert_eq!(runner.killed(), ["jcmd 42 Thread.print"]);
    w.close().expect("clean end");
}

const FLAMEGRAPH_JOB: &str = r#"{"tool":"jvm","arguments":{"operation":"flamegraph","pid":42,"duration_seconds":5,"dest":"/tmp/job-flame.html","confirm_sensitive":true}}"#;

fn start_job(w: &mut Wire) -> String {
    w.call("start", "job_start", FLAMEGRAPH_JOB);
    let rec: serde_json::Value = serde_json::from_str(&w.text("start")).expect("record");
    rec["jobId"].as_str().expect("job id").to_string()
}

/// A tool started through `job_start` runs under that tool's deadline.
#[test]
fn a_job_is_bounded_by_its_tools_deadline() {
    use crate::tools::tests::{BlockingRunner, ctx, fake_clock};
    let (runner, started) = BlockingRunner::new();
    let clock = fake_clock();
    let reg = crate::tools::registry(ctx(runner.clone(), Arc::new(spectra_base::clock::FakeSleeper::new()), clock.clone()));
    let mut w = start(reg, test_config());
    let id = start_job(&mut w);
    let cmd = started.recv_timeout(Duration::from_secs(10)).expect("the profiler started under the job");
    clock.advance(crate::tools::DEFAULT_DEADLINE + Duration::from_secs(1));
    wait_for("the job to end", || {
        w.call("poll", "job_status", &format!(r#"{{"job_id":"{id}"}}"#));
        !w.text("poll").contains("\"working\"")
    });
    w.call("result", "job_result", &format!(r#"{{"job_id":"{id}"}}"#));
    let r = w.reply("result");
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(r["result"]["content"][0]["text"], "jvm: context deadline exceeded");
    assert_eq!(runner.killed(), [cmd]);
    w.close().expect("clean end");
}

/// `job_cancel` kills the subprocess under a running job.
#[test]
fn job_cancel_kills_the_command_under_a_job() {
    use crate::tools::tests::{BlockingRunner, ctx, fake_clock};
    let (runner, started) = BlockingRunner::new();
    let reg = crate::tools::registry(ctx(runner.clone(), Arc::new(spectra_base::clock::FakeSleeper::new()), fake_clock()));
    let mut w = start(reg, test_config());
    let id = start_job(&mut w);
    let cmd = started.recv_timeout(Duration::from_secs(10)).expect("the profiler started under the job");
    w.call("cancel", "job_cancel", &format!(r#"{{"job_id":"{id}"}}"#));
    w.reply("cancel");
    wait_for("the command to be killed", || runner.killed() == [cmd.clone()]);
    w.close().expect("clean end");
}
