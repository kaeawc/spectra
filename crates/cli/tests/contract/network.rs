//! - `network/`, `network-connections/`, `network-captive/`, `network-top/`,
//!   `network-capture/` and `network-diagnose/`: `spectra network` and its subcommands on
//!   recorded macOS tools, Linux `/proc`, `/sys` and `/etc` trees, probe responses, scripted
//!   `nettop`/`ss` runs (replayed in order, advancing the clock), pcap files, and recorded TCP
//!   dials and TLS handshakes verified against recorded roots (the certificate reader's own
//!   accept and reject set, `x509-parse/`, replays in `crates/netcore/tests/x509_parse.rs`, and
//!   rustls-webpki's verdicts on email and URI name constraints, `x509-verify-names/`, in
//!   `crates/host/tests/x509_verify_names.rs`, and on certificate policies,
//!   `x509-verify-policies/`, in `crates/host/tests/x509_verify_policies.rs`).
//! - `network-firewall/`, `network-capture-helper/` and `startup-system/`: the commands that go
//!   through the privileged helper, with each helper-client call answered from `helper.json`
//!   (and the requests checked against it), artifact-manifest writes in `mutations.json`, and
//!   for `startup-system` the startup cases' launchd world, a terminal and its input.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::hostos::Kind;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{
    AdvanceSleeper, Interrupted, NetworkInput, assert_case, check_helper_requests, ctx, inspect_ctx, kind_of, recorded_helper, run,
};

/// Replays every case of `kind` through dispatch with its `calls.json`, `root/` and environment.
fn replay_network_kind(kind: &str, count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: cases recorded");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: NetworkInput = case.input();
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let env = spectra_base::env::MapEnv::new(input.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            let ctx = Ctx { env: Arc::new(env), ..ctx(case, kind_of(&input.os), "test") };
            let (code, out, err) = run(&ctx, &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// Runs one `network-firewall` or `network-capture-helper` case: `inspect`'s inputs (tree, env,
/// clock, zone), the recorded helper and the artifact manifest through a `MemWriter`. Stdout,
/// stderr, the exit code, the helper requests and the manifest writes, in order, match Go's.
fn run_network_helper_case(case: &Case) -> Result<(), String> {
    use spectra_macos::nativeprofile::FileOp;
    let (base, args) = inspect_ctx(case);
    let helper = recorded_helper(case);
    let writer = Arc::new(spectra_host::artifact::MemWriter::default());
    let ctx = Ctx {
        helper: Arc::clone(&helper) as Arc<dyn spectra_host::helperclient::HelperSource>,
        artifacts: Arc::clone(&writer) as Arc<dyn spectra_host::artifact::ManifestWriter>,
        ..base
    };
    let (code, out, err) = run(&ctx, &args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))?;
    check_helper_requests(case, &helper)?;
    let got: Vec<FileOp> =
        writer.writes().into_iter().map(|w| FileOp { op: w.op, path: w.path, mode: w.mode, data: w.data, ..FileOp::default() }).collect();
    let raw = OsFs.read(&case.dir.join("mutations.json")).map_err(|e| format!("{}: mutations.json: {e}", case.name))?;
    let want: Option<Vec<FileOp>> = serde_json::from_slice(&raw).map_err(|e| format!("{}: mutations.json: {e}", case.name))?;
    let want = want.unwrap_or_default();
    if want != got {
        return Err(format!("{}: manifest writes differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

fn replay_network_helper(kind: &str, count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|c| run_network_helper_case(c).err()).collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra network firewall`, raw and JSON, through the helper client: rules with and without a
/// trailing newline, none, a null, missing or non-object result, Go's float64 numbers, a
/// missing, rate-limited and failing helper, and flag errors.
#[test]
fn network_firewall_matches_go_through_dispatch() {
    replay_network_helper("network-firewall", 15);
}

/// `spectra network capture start|stop` through the helper client: the parameters sent, every
/// result field the text prints, the artifact manifest (new, appended, sized from the capture,
/// unreadable, no home), `stop --summarize` over a pcap in the tree, helper failures, usage and
/// flag errors.
#[test]
fn network_capture_start_stop_match_go_through_dispatch() {
    replay_network_helper("network-capture-helper", 30);
}

/// `spectra network`: routes, DNS, proxies, hosts overrides, listening ports, VPN tunnels and
/// throughput on macOS, the netstat fallback and failing tools, the Linux backend, flag errors.
#[test]
fn network_matches_go_through_dispatch() {
    replay_network_kind("network", 13);
}

/// `spectra network connections`: every socket, protocol and state filters, no match, the netstat
/// fallback, no source, flag errors.
#[test]
fn network_connections_match_go_through_dispatch() {
    replay_network_kind("network-connections", 20);
}

/// `spectra network capture`: pcap summaries (DNS, TLS, HTTP, WebSocket, decode errors, the event
/// limit, Linux cooked captures), unreadable files and usage errors.
#[test]
fn network_capture_matches_go_through_dispatch() {
    replay_network_kind("network-capture", 22);
}

#[derive(Deserialize)]
struct CaptiveResponse {
    status_code: i64,
    location: String,
    via: String,
    server: String,
    body: String,
    elapsed_ms: i64,
}

#[derive(Deserialize)]
struct CaptiveInput {
    /// Go's nil slice is `null`.
    args: Option<Vec<String>>,
    #[serde(default)]
    response: Option<CaptiveResponse>,
    #[serde(default)]
    error: Option<String>,
}

/// `spectra network captive`: every verdict on recorded probe responses, a failed fetch, and the
/// usage errors, through `Ctx.captive`.
#[test]
fn network_captive_matches_go_through_dispatch() {
    use spectra_host::captiveportal::{FixedFetcher, Response};
    let cases = spectra_contract::cases("network-captive");
    assert_eq!(cases.len(), 23);
    for case in &cases {
        let input: CaptiveInput = case.input();
        let answer = match (&input.response, &input.error) {
            (Some(r), _) => Ok(Response {
                status_code: r.status_code,
                location: r.location.clone(),
                via: r.via.clone(),
                server: r.server.clone(),
                body: r.body.clone(),
                elapsed_ms: r.elapsed_ms,
            }),
            (None, Some(e)) => Err(e.clone()),
            (None, None) => Err("a usage error must not probe".to_string()),
        };
        let ctx = Ctx { captive: Arc::new(FixedFetcher(answer)), ..ctx(case, Kind::Darwin, "test") };
        let args: Vec<String> = ["network", "captive"].iter().map(|s| (*s).to_string()).chain(input.args.into_iter().flatten()).collect();
        let (code, out, err) = run(&ctx, &args);
        assert_case(case, code, &out, &err);
    }
}

/// One recorded call: name, arguments, the output (`None` when it failed to start) and the error.
type SeqCall = (String, Vec<String>, Option<spectra_base::proc::Output>, String);

/// Replays `calls.json` in order: each call takes the next recorded call with its name and
/// arguments (so repeated `nettop` runs answer in turn), and advances the clock by what the run
/// cost in the recording: a `nettop` run its `-s` delay, an `ss -tinpeH` poll 40ms.
struct SeqRunner {
    calls: std::sync::Mutex<Vec<SeqCall>>,
    clock: Arc<FakeClock>,
}

impl SeqRunner {
    fn new(case: &Case, clock: Arc<FakeClock>) -> SeqRunner {
        let raw = OsFs.read(&case.dir.join("calls.json")).unwrap_or_else(|_| b"null".to_vec());
        let calls: Option<Vec<serde_json::Value>> = serde_json::from_slice(&raw).expect("calls.json");
        let text = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
        let calls = calls
            .into_iter()
            .flatten()
            .map(|c| {
                let args = c["args"]
                    .as_array()
                    .map(|a| a.iter().map(|x| x.as_str().unwrap_or_default().to_string()).collect())
                    .unwrap_or_default();
                let error = text(&c, "error");
                let out = spectra_base::proc::Output {
                    stdout: text(&c, "stdout").into_bytes(),
                    stderr: text(&c, "stderr").into_bytes(),
                    exit_code: i32::try_from(c["exit_code"].as_i64().unwrap_or(0)).expect("exit"),
                };
                (text(&c, "name"), args, error.is_empty().then_some(out), error)
            })
            .collect();
        SeqRunner { calls: std::sync::Mutex::new(calls), clock }
    }
}

impl spectra_base::proc::Runner for SeqRunner {
    fn run(&self, cmd: &spectra_base::proc::Cmd) -> Result<spectra_base::proc::Output, spectra_base::proc::RunError> {
        use spectra_base::proc::RunError;
        let mut calls = self.calls.lock().expect("calls");
        let Some(i) = calls.iter().position(|(n, a, _, _)| *n == cmd.name && *a == cmd.args) else {
            return Err(RunError::Unmatched { cmd: cmd.display() });
        };
        let (name, args, out, error) = calls.remove(i);
        let tool_run = name == "nettop" || (name == "ss" && args == ["-tinpeH"]);
        if tool_run && error.is_empty() {
            let cost = if name == "ss" {
                std::time::Duration::from_millis(40)
            } else {
                let secs = args.iter().position(|a| a == "-s").and_then(|i| args.get(i + 1)).and_then(|s| s.parse().ok()).unwrap_or(1);
                std::time::Duration::from_secs(secs)
            };
            self.clock.advance(cost);
        }
        out.ok_or_else(|| RunError::Spawn { cmd: cmd.display(), source: std::io::Error::other(error) })
    }
}

#[derive(Deserialize)]
struct DiagnoseHandshake {
    #[serde(default)]
    duration_ms: i64,
    #[serde(default)]
    error: String,
    #[serde(default)]
    unverified: bool,
    #[serde(default)]
    version: u16,
    #[serde(default)]
    alpn: String,
    #[serde(default)]
    chain: Vec<String>,
}

#[derive(Deserialize)]
struct DiagnoseInput {
    /// Go's nil slice is `null`.
    args: Option<Vec<String>>,
    os: String,
    now: String,
    tz_offset: i32,
    #[serde(default)]
    page_size: u64,
    /// Go's nil slice is `null`.
    roots: Option<Vec<String>>,
    #[serde(default)]
    dials: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    handshakes: std::collections::BTreeMap<String, DiagnoseHandshake>,
    #[serde(default)]
    certs: std::collections::BTreeMap<String, String>,
}

/// `spectra network diagnose`, JSON and text: explicit targets and inferred app endpoints,
/// recorded dig/traceroute answers, TCP dials and TLS handshakes whose chains are verified
/// against recorded roots at a pinned clock and zone (valid, expiring, expired, not yet valid,
/// self-signed, intercepted, hostname and IP mismatches, legacy CN, expired intermediate), the
/// macOS and Linux trust-store checks, and the usage errors, through `Ctx.netdiag`.
#[test]
fn network_diagnose_matches_go_through_dispatch() {
    use spectra_host::netdiag::{FixedProbes, Handshake, x509::pem_certificates};
    let cases = spectra_contract::cases("network-diagnose");
    assert_eq!(cases.len(), 24);
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: DiagnoseInput = case.input();
            let der = |name: &String| {
                let pem = input.certs.get(name).unwrap_or_else(|| panic!("{}: no certificate {name}", case.name));
                pem_certificates(pem.as_bytes()).into_iter().next().expect("a CERTIFICATE block")
            };
            let probes = FixedProbes {
                dials: input.dials.clone(),
                handshakes: input
                    .handshakes
                    .iter()
                    .map(|(k, h)| {
                        let hs = Handshake {
                            duration_ms: h.duration_ms,
                            error: h.error.clone(),
                            unverified: h.unverified,
                            version: h.version,
                            alpn: h.alpn.clone(),
                            chain: h.chain.iter().map(der).collect(),
                        };
                        (k.clone(), hs)
                    })
                    .collect(),
                roots: input.roots.iter().flatten().map(der).collect(),
            };
            let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
            let ctx = Ctx {
                clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
                tz: jiff::tz::TimeZone::fixed(offset),
                processes: Arc::new(spectra_host::process::FixedProcesses { page_size: input.page_size, ..Default::default() }),
                netdiag: Arc::new(probes),
                ..ctx(case, kind_of(&input.os), "test")
            };
            let args: Vec<String> =
                ["network", "diagnose"].iter().map(|s| (*s).to_string()).chain(input.args.iter().flatten().cloned()).collect();
            let (code, out, err) = run(&ctx, &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} network-diagnose cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

#[derive(Deserialize)]
struct TopInput {
    /// Go's nil slice is `null`.
    args: Option<Vec<String>>,
    os: String,
    now: String,
    tz_offset: i32,
    #[serde(default)]
    page_size: u64,
    #[serde(default)]
    interrupted: bool,
}

/// `spectra network top`: ranking, `--top`, `--pid` subtrees, rounding, idle and flaky windows,
/// Ctrl-C before the first interval, the Linux socket diff, failing and missing tools, usage
/// errors: stdout, stderr and exit code, byte for byte.
#[test]
fn network_top_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("network-top");
    assert_eq!(cases.len(), 31);
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: TopInput = case.input();
            let clock = Arc::new(FakeClock::new(input.now.parse().expect("now")));
            let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
            let interrupt: Arc<dyn spectra_cli::api::Interrupt> =
                if input.interrupted { Arc::new(Interrupted) } else { Arc::new(spectra_cli::api::NoInterrupt) };
            let ctx = Ctx {
                clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
                sleeper: Arc::new(AdvanceSleeper(Arc::clone(&clock))),
                runner: Arc::new(SeqRunner::new(case, Arc::clone(&clock))),
                tz: jiff::tz::TimeZone::fixed(offset),
                processes: Arc::new(spectra_host::process::FixedProcesses { page_size: input.page_size, ..Default::default() }),
                interrupt,
                ..ctx(case, kind_of(&input.os), "test")
            };
            let args: Vec<String> = ["network", "top"].iter().map(|s| (*s).to_string()).chain(input.args.into_iter().flatten()).collect();
            let (code, out, err) = run(&ctx, &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} network-top cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}
