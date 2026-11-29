//! `spectra network capture` (`cmd/spectra/network.go`): `summarize` (alias `summary`) reads a
//! classic pcap through `ctx.fs` and prints its DNS, TLS ClientHello and HTTP/1.x metadata.
//! `start` and `stop` drive a bounded tcpdump capture through the privileged helper
//! (`ctx.helper`) and file it in the artifact manifest (`ctx.artifacts`); `stop --summarize`
//! then summarizes the finished pcap.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use serde_json::Value;
use spectra_base::gojson::GoDuration;
use spectra_host::artifact::{self, Record};
use spectra_host::goerr;
use spectra_host::helperclient::{HelperError, NetCaptureStart, ResultMap};
use spectra_host::netcap::{self, FlowSummary, PcapSummary};

use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;
use crate::install_helper::go_v;

/// What [`crate::api::network_capture_start`] asks the helper for (the flags of `spectra
/// network capture start`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartOptions {
    /// The interface to capture (`en0`, `utun3`).
    pub interface: String,
    /// The capture's cap, in milliseconds.
    pub duration_ms: i64,
    /// tcpdump's snapshot length; 0 for its default.
    pub snap_len: i64,
    /// `tcp`, `udp` or empty.
    pub proto: String,
    pub host: String,
    /// 0 for any port.
    pub port: i64,
}

/// A helper answer and the artifact-manifest failure Go prints as `artifact manifest: <error>`.
#[derive(Clone, Debug, PartialEq)]
pub struct Recorded {
    pub result: Option<ResultMap>,
    pub manifest_error: Option<String>,
}

/// Go's `runNetworkCaptureStart` without its output: the helper starts the capture, which is
/// then filed in the manifest.
pub fn start(ctx: &Ctx, opts: &StartOptions) -> Result<Recorded, HelperError> {
    let result = ctx.helper.net_capture_start(&NetCaptureStart {
        interface: opts.interface.clone(),
        duration_ms: opts.duration_ms,
        snap_len: opts.snap_len,
        proto: opts.proto.clone(),
        host: opts.host.clone(),
        port: opts.port,
    })?;
    let metadata = BTreeMap::from([
        ("interface".to_string(), opts.interface.clone()),
        ("proto".to_string(), opts.proto.clone()),
        ("host".to_string(), opts.host.clone()),
        ("port".to_string(), opts.port.to_string()),
    ]);
    let manifest_error = record_capture(ctx, "spectra network capture start", result.as_ref(), metadata);
    Ok(Recorded { result, manifest_error })
}

/// Go's `runNetworkCaptureStop` without its output: the helper stops the capture `handle`,
/// which is then filed in the manifest.
pub fn stop(ctx: &Ctx, handle: &str) -> Result<Recorded, HelperError> {
    let result = ctx.helper.net_capture_stop(handle)?;
    let metadata = BTreeMap::from([("handle".to_string(), handle.to_string())]);
    let manifest_error = record_capture(ctx, "spectra network capture stop", result.as_ref(), metadata);
    Ok(Recorded { result, manifest_error })
}

fn result_str<'a>(result: Option<&'a ResultMap>, key: &str) -> &'a str {
    result.and_then(|m| m.get(key)).and_then(Value::as_str).unwrap_or("")
}

/// Go's `recordNetworkCaptureArtifact`.
fn record_capture(ctx: &Ctx, command: &str, result: Option<&ResultMap>, mut metadata: BTreeMap<String, String>) -> Option<String> {
    let handle = result_str(result, "handle");
    if !handle.is_empty() {
        metadata.insert("handle".into(), handle.into());
    }
    crate::jvm::artifacts::record_artifact(
        ctx,
        Record {
            kind: artifact::KIND_PACKET_CAPTURE.into(),
            sensitivity: artifact::SENSITIVITY_HIGH.into(),
            source: "cli".into(),
            command: command.into(),
            path: result_str(result, "output_path").into(),
            cache_kind: "netcap".into(),
            metadata,
            ..Record::default()
        },
    )
}

/// What [`crate::api::network_capture_summary`] reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SummaryOptions {
    /// The pcap file.
    pub path: String,
    /// The protocol events to keep; the default when not positive.
    pub limit: i64,
}

/// The summary of the capture at `opts.path` (Go's `networkCaptureSummarize`). `Err` is what Go
/// prints after `network capture summarize: `.
pub fn summarize(ctx: &Ctx, opts: &SummaryOptions) -> Result<PcapSummary, String> {
    let data = ctx.fs.read(Path::new(&opts.path)).map_err(|e| format!("open pcap: {}", goerr::path_error("open", &opts.path, &e)))?;
    netcap::summarize_pcap(&data, opts.limit)
}

/// Go's `runNetworkCapture`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(first) = args.first() else {
        let _ = writeln!(cli.stderr, "usage: spectra network capture [start|stop|summarize] ...");
        return 2;
    };
    match first.as_str() {
        "start" => run_start(cli, &args[1..]),
        "stop" => run_stop(cli, &args[1..]),
        "summarize" | "summary" => run_summarize(cli, &args[1..]),
        other => {
            let _ = writeln!(cli.stderr, "unknown network capture command {}", goerr::quote(other));
            2
        }
    }
}

/// Go's helper-error handling in `runNetworkCaptureStart` and `runNetworkCaptureStop`.
fn helper_failed(cli: &mut Cli<'_>, verb: &str, e: &HelperError) -> i32 {
    if e.is_unavailable() {
        let _ = writeln!(cli.stderr, "{}", super::HELPER_NOT_RUNNING);
    } else {
        let _ = writeln!(cli.stderr, "network capture {verb}: {e}");
    }
    1
}

fn manifest_failed(cli: &mut Cli<'_>, err: Option<&str>) {
    if let Some(e) = err {
        let _ = writeln!(cli.stderr, "artifact manifest: {e}");
    }
}

/// Go's `runNetworkCaptureStart`.
fn run_start(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra network capture start");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let iface = fs.string("interface", "", "Network interface to capture, e.g. en0 or utun3");
    let duration = fs.duration("duration", GoDuration(30_000_000_000), "Maximum capture duration");
    let snap_len = fs.int("snaplen", 0, "tcpdump snapshot length (0 = default)");
    let proto = fs.string("proto", "", "Optional protocol filter: tcp or udp");
    let host = fs.string("host", "", "Optional host filter");
    let port = fs.int("port", 0, "Optional port filter");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if iface.get().is_empty() {
        let _ = writeln!(cli.stderr, "network capture start requires --interface");
        return 2;
    }
    let opts = StartOptions {
        interface: iface.get(),
        duration_ms: duration.get().0 / 1_000_000,
        snap_len: snap_len.get(),
        proto: proto.get(),
        host: host.get(),
        port: port.get(),
    };
    let rec = match crate::api::network_capture_start(cli.ctx, &opts) {
        Ok(r) => r,
        Err(e) => return helper_failed(cli, "start", &e),
    };
    manifest_failed(cli, rec.manifest_error.as_deref());
    write_result(cli.stdout, rec.result.as_ref(), as_json.get(), "capture started");
    0
}

/// Go's `runNetworkCaptureStop`.
fn run_stop(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra network capture stop");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let summarize = fs.bool("summarize", false, "Summarize the completed pcap after stopping");
    let limit = fs.int("limit", netcap::DEFAULT_SUMMARY_EVENT_LIMIT, "Maximum protocol events to include when summarizing");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra network capture stop [--json] [--summarize] [--limit N] <handle>");
        return 2;
    }
    let rec = match crate::api::network_capture_stop(cli.ctx, fs.arg(0)) {
        Ok(r) => r,
        Err(e) => return helper_failed(cli, "stop", &e),
    };
    manifest_failed(cli, rec.manifest_error.as_deref());
    let result = rec.result.as_ref();
    if !summarize.get() {
        write_result(cli.stdout, result, as_json.get(), "capture stopped");
        return 0;
    }
    let path = result_str(result, "output_path");
    if path.is_empty() {
        let _ = writeln!(cli.stderr, "network capture stop: helper result did not include output_path");
        return 1;
    }
    let summary = match crate::api::network_capture_summary(cli.ctx, &SummaryOptions { path: path.to_string(), limit: limit.get() }) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "network capture summarize: {e}");
            return 1;
        }
    };
    if as_json.get() {
        #[derive(serde::Serialize)]
        struct Both<'a> {
            capture: Option<Value>,
            summary: &'a PcapSummary,
        }
        super::encode(cli.stdout, &Both { capture: super::go_map(result), summary: &summary });
        return 0;
    }
    write_result(cli.stdout, result, false, "capture stopped");
    let _ = write_summary(cli.stdout, &summary);
    0
}

/// Go's `printNetworkCaptureResult`.
pub fn write_result(w: &mut dyn Write, result: Option<&ResultMap>, as_json: bool, label: &str) {
    if as_json {
        super::encode(w, &super::go_map(result));
        return;
    }
    let _ = writeln!(w, "{label}");
    for key in ["handle", "interface", "duration_ms", "output_path", "size_bytes", "wait_error", "owner_error", "stat_error"] {
        if let Some(v) = result.and_then(|m| m.get(key)) {
            let text = go_v(v);
            if !text.is_empty() {
                let _ = writeln!(w, "  {key}: {}", format_value(v, text));
            }
        }
    }
}

/// Go's `formatCaptureValue`: a whole float64 prints as an integer, anything else as `%v`.
fn format_value(v: &Value, sprint: String) -> String {
    match v.as_f64() {
        #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
        Some(n) if n == (n as i64) as f64 => (n as i64).to_string(),
        _ => sprint,
    }
}

/// Go's `runNetworkCaptureSummarize`.
fn run_summarize(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra network capture summarize");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let limit = fs.int("limit", netcap::DEFAULT_SUMMARY_EVENT_LIMIT, "Maximum protocol events to include");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra network capture summarize [--json] [--limit N] <pcap-path>");
        return 2;
    }
    let opts = SummaryOptions { path: fs.arg(0).to_string(), limit: limit.get() };
    let summary = match crate::api::network_capture_summary(cli.ctx, &opts) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "network capture summarize: {e}");
            return 1;
        }
    };
    if as_json.get() {
        super::encode(cli.stdout, &summary);
    } else {
        let _ = write_summary(cli.stdout, &summary);
    }
    0
}

fn endpoint(f: &FlowSummary) -> String {
    format!("{}:{}", f.src_addr, f.src_port)
}

fn destination(f: &FlowSummary) -> String {
    format!("{}:{}", f.dst_addr, f.dst_port)
}

/// Go's `printNetworkCaptureSummary`.
pub fn write_summary(w: &mut dyn Write, s: &PcapSummary) -> std::io::Result<()> {
    writeln!(w, "capture summary")?;
    writeln!(w, "  packets: {}", s.packets)?;
    writeln!(w, "  decoded_flows: {}", s.decoded_flows)?;
    if s.decode_errors > 0 {
        writeln!(w, "  decode_errors: {}", s.decode_errors)?;
    }
    writeln!(w, "  dns: {}", s.dns.len())?;
    writeln!(w, "  tls_client_hello: {}", s.tls.len())?;
    writeln!(w, "  http: {}", s.http.len())?;
    let upgrades = s.http.iter().filter(|e| e.message.web_socket).count();
    if upgrades > 0 {
        writeln!(w, "  websocket_upgrades: {upgrades}")?;
    }
    if s.events_dropped > 0 {
        writeln!(w, "  events_dropped: {}", s.events_dropped)?;
    }
    for e in &s.dns {
        for q in &e.message.questions {
            writeln!(w, "  dns_query: {} {} {} -> {}", q.name, q.r#type, endpoint(&e.flow), destination(&e.flow))?;
        }
    }
    for e in &s.tls {
        let h = &e.client_hello;
        let target = if h.sni.is_empty() && h.ech_present { "ech-present" } else { h.sni.as_str() };
        if !target.is_empty() {
            writeln!(w, "  tls_client_hello: {target} {} -> {}", endpoint(&e.flow), destination(&e.flow))?;
        }
    }
    for e in &s.http {
        let m = &e.message;
        if m.is_request {
            let label = if m.web_socket { "websocket_upgrade" } else { "http_request" };
            writeln!(w, "  {label}: {} {} {} -> {}", m.method, m.target, endpoint(&e.flow), destination(&e.flow))?;
        } else {
            let label = if m.web_socket { "websocket_upgrade_response" } else { "http_response" };
            writeln!(w, "  {label}: {} {} {} -> {}", m.status_code, m.reason, endpoint(&e.flow), destination(&e.flow))?;
        }
    }
    Ok(())
}
