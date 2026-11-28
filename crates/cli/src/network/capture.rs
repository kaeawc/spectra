//! `spectra network capture` (`cmd/spectra/network.go`): `summarize` (alias `summary`) reads a
//! classic pcap through `ctx.fs` and prints its DNS, TLS ClientHello and HTTP/1.x metadata.
//! `start` and `stop` drive a capture through the privileged helper and record it in the artifact
//! manifest; they are not ported yet and take the not-yet-ported path.

use std::io::Write;
use std::path::Path;

use spectra_host::goerr;
use spectra_host::netcap::{self, FlowSummary, PcapSummary};

use crate::api::{Cli, Ctx};
use crate::dispatch::not_yet_ported;
use crate::flags::FlagSet;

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
        "start" => not_yet_ported(cli, "network capture start"),
        "stop" => not_yet_ported(cli, "network capture stop"),
        "summarize" | "summary" => run_summarize(cli, &args[1..]),
        other => {
            let _ = writeln!(cli.stderr, "unknown network capture command {}", goerr::quote(other));
            2
        }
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
