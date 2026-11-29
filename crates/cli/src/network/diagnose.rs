//! `spectra network diagnose` (Go's `runNetworkDiagnose` and `printNetworkDiagnosis`).

use std::io::Write;
use std::time::Duration;

use spectra_base::gojson::GoDuration;
use spectra_host::netdiag::{self, EndpointDiagnosis, Finding, Options, PortDiagnosis, ProcessSummary, Report};
use spectra_host::netstate::{Connection, Throughput};
use spectra_host::process::{self, CollectOptions};

use super::{encode, state_or_dash, write_overview};
use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;
use crate::process::truncate;

/// The diagnosis for `opts` through `ctx`'s seams, with `ctx.netdiag` probing.
pub fn collect(ctx: &Ctx, opts: &Options) -> Report {
    let procs = || process::collect_all(&ctx.process_seams(ctx.os.resolve()), &CollectOptions::default());
    let affected = netdiag::affected_cas();
    let seams = netdiag::Seams {
        net: super::host(ctx),
        processes: &procs,
        clock: ctx.clock.as_ref(),
        tz: &ctx.tz,
        probes: ctx.netdiag.as_ref(),
        affected: &affected,
    };
    netdiag::diagnose(&seams, opts)
}

/// Go's `runNetworkDiagnose`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra network diagnose");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let app = fs.string("app", "", "App bundle path to diagnose");
    let pid = fs.int("pid", 0, "PID to diagnose");
    let command = fs.string("command", "", "Process command/name to diagnose");
    let ports = fs.string("ports", "", "Comma-separated remote ports to include (filters inferred app endpoints)");
    let timeout = fs.duration("timeout", GoDuration::from_std(netdiag::DEFAULT_TIMEOUT), "Per-probe timeout");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let opts = Options {
        app_path: app.get(),
        pid: pid.get(),
        command: command.get(),
        targets: fs.args().to_vec(),
        ports: netdiag::parse_port_list(&ports.get()),
        // Go's zero or negative timeout means the default.
        timeout: u64::try_from(timeout.get().0).map_or(Duration::ZERO, Duration::from_nanos),
    };
    let report = crate::api::network_diagnose(cli.ctx, &opts);
    if as_json.get() {
        encode(cli.stdout, &report);
        return 0;
    }
    let _ = write_diagnosis(cli.stdout, &report);
    0
}

/// Go's `printNetworkDiagnosis`.
pub fn write_diagnosis(out: &mut dyn Write, r: &Report) -> std::io::Result<()> {
    writeln!(out, "=== Network diagnosis ===")?;
    if !r.app_path.is_empty() {
        writeln!(out, "app:      {}", r.app_path)?;
    } else if r.pid > 0 {
        writeln!(out, "pid:      {}", r.pid)?;
    } else if !r.command.is_empty() {
        writeln!(out, "command:  {}", r.command)?;
    } else {
        writeln!(out, "scope:    explicit targets / current network state")?;
    }
    write_overview(out, &r.network)?;
    write_processes(out, &r.processes)?;
    write_connections(out, &r.connections)?;
    write_throughput(out, &r.throughput)?;
    write_top_throughput(out, &r.top_throughput)?;
    write_endpoints(out, &r.endpoints)?;
    write_findings(out, &r.findings)
}

fn write_processes(out: &mut dyn Write, rows: &[ProcessSummary]) -> std::io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    writeln!(out, "\nmatched processes ({}):", rows.len())?;
    for p in rows {
        writeln!(out, "  pid={} {:<24} {}", p.pid, truncate(&p.command, 24), p.executable_path)?;
    }
    Ok(())
}

fn write_connections(out: &mut dyn Write, rows: &[Connection]) -> std::io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    writeln!(out, "\nactive app connections ({}):", rows.len())?;
    for c in rows {
        writeln!(out, "  pid={} {:<5} {:<11} {} -> {}", c.pid, c.proto, state_or_dash(&c.state), c.local_addr, c.remote_addr)?;
    }
    Ok(())
}

fn write_throughput(out: &mut dyn Write, rows: &[Throughput]) -> std::io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    writeln!(out, "\napp throughput ({} active):", rows.len())?;
    for t in rows {
        writeln!(out, "  pid={} {:<24} in={} B/s out={} B/s", t.pid, truncate(&t.command, 24), t.bytes_in_per_sec, t.bytes_out_per_sec)?;
    }
    Ok(())
}

fn write_top_throughput(out: &mut dyn Write, rows: &[Throughput]) -> std::io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    writeln!(out, "\ntop network consumers ({}):", rows.len())?;
    for t in rows {
        writeln!(out, "  pid={} {:<24} total={} B/s", t.pid, truncate(&t.command, 24), t.bytes_in_per_sec + t.bytes_out_per_sec)?;
    }
    Ok(())
}

fn write_endpoints(out: &mut dyn Write, rows: &[EndpointDiagnosis]) -> std::io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    writeln!(out, "\nendpoint probes ({}):", rows.len())?;
    for ep in rows {
        write!(out, "  {} dns={}", ep.host, ok_label(ep.dns.ok, &ep.dns.error))?;
        if !ep.dns.status.is_empty() {
            write!(out, " status={}", ep.dns.status)?;
        }
        if ep.dns.query_ms > 0 {
            write!(out, " dns_ms={}", ep.dns.query_ms)?;
        }
        writeln!(out, " trace_hops={}", ep.traceroute.hops.len())?;
        for p in &ep.ports {
            write_port(out, p)?;
        }
    }
    Ok(())
}

fn write_port(out: &mut dyn Write, p: &PortDiagnosis) -> std::io::Result<()> {
    write!(out, "    tcp/{}={}", p.port, ok_label(p.tcp.ok, &p.tcp.error))?;
    if let Some(tls) = &p.tls {
        write!(out, " tls={}", ok_label(tls.ok, &tls.error))?;
        if !tls.issuer.is_empty() {
            write!(out, " issuer={}", truncate(&tls.issuer, 48))?;
        }
        if tls.ok {
            write!(out, " trust={}", if tls.trust_valid { "valid" } else { "UNTRUSTED" })?;
            if !tls.trust_valid && !tls.trust_error.is_empty() {
                write!(out, " trust_error={}", truncate(&tls.trust_error, 60))?;
            }
        }
        if tls.expiring_soon {
            write!(out, " expires_in={}d", tls.leaf_expires_in_days)?;
        }
        if tls.intercepted {
            write!(out, " intercepted={}", truncate(&tls.interception_reason, 48))?;
        }
        if tls.compromised_ca {
            write!(out, " compromised_ca=YES")?;
        }
    }
    writeln!(out)
}

fn write_findings(out: &mut dyn Write, rows: &[Finding]) -> std::io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    writeln!(out, "\nfindings ({}):", rows.len())?;
    for f in rows {
        write!(out, "  [{}] {}", f.severity, f.title)?;
        if !f.detail.is_empty() {
            write!(out, ": {}", f.detail)?;
        }
        writeln!(out)?;
    }
    Ok(())
}

/// Go's `okLabel`.
fn ok_label(ok: bool, err: &str) -> String {
    if ok {
        return "ok".into();
    }
    if err.is_empty() {
        return "fail".into();
    }
    format!("fail({})", truncate(err, 40))
}
