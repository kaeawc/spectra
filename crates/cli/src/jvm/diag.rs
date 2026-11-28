//! `spectra jvm gc-stats`, `vm-memory`, `jmx` and `explain` (`cmd/spectra/jvm.go`): one `jstat`
//! sample, the VM-internal memory sections, the management agent's state and the interpreted
//! explanation, all read with the JDK's tools through `ctx.runner`.

use std::io::{self, Write};
use std::time::Duration;

use spectra_base::gojson::GoDuration;
use spectra_jvm::jvm::explain::{self, Explanation};
use spectra_jvm::jvm::vm_memory::{self, DiagnosticSection, VmMemoryDiagnostics};
use spectra_jvm::jvm::{GcStats, reads};

use super::{dash, encode, go_fixed, parse_pid, seams};
use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, goconv};

/// Go's `ReadGCStats`.
pub fn gc_stats(ctx: &Ctx, pid: i64) -> Result<GcStats, String> {
    reads::read_gc_stats(pid, ctx.runner.as_ref())
}

/// Go's `CollectVMMemoryDiagnostics`.
pub fn vm_memory(ctx: &Ctx, pid: i64) -> VmMemoryDiagnostics {
    vm_memory::collect_vm_memory_diagnostics(pid, ctx.runner.as_ref())
}

/// Which `jcmd ManagementAgent` command [`crate::api::jvm_jmx`] runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JmxCommand {
    #[default]
    Status,
    /// Starts the local management agent.
    StartLocal,
}

/// What [`crate::api::jvm_jmx`] runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JmxOptions {
    pub pid: i64,
    pub command: JmxCommand,
}

/// Go's `JMXStatus` and `JMXStartLocal` with the CLI's error text.
pub fn jmx(ctx: &Ctx, opts: &JmxOptions) -> Result<Vec<u8>, String> {
    let (sub, out) = match opts.command {
        JmxCommand::Status => ("status", vm_memory::jmx_status(opts.pid, ctx.runner.as_ref())),
        JmxCommand::StartLocal => ("start-local", vm_memory::jmx_start_local(opts.pid, ctx.runner.as_ref())),
    };
    out.map_err(|e| format!("jmx {sub} failed for PID {}: {e}", opts.pid))
}

/// What [`crate::api::jvm_explain`] reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainOptions {
    pub pid: i64,
    /// `jstat` samples; more than one collects the trend.
    pub samples: i64,
    /// Between samples; not positive means a second.
    pub interval: GoDuration,
    pub soft_refs: bool,
}

impl Default for ExplainOptions {
    fn default() -> Self {
        ExplainOptions { pid: 0, samples: 1, interval: GoDuration(1_000_000_000), soft_refs: true }
    }
}

/// Go's `ReadExplanation` (no JDK inventory, as the CLI passes none).
pub fn explain(ctx: &Ctx, opts: &ExplainOptions) -> Result<Explanation, String> {
    let interval = Duration::from_nanos(u64::try_from(opts.interval.0).unwrap_or(0));
    let eopts = explain::ExplainOptions { samples: opts.samples, interval, soft_refs: opts.soft_refs, jdks: Vec::new() };
    explain::read_explanation(&seams(ctx), ctx.sleeper.as_ref(), opts.pid, &eopts)
}

/// The one `<pid>` argument of a `[--json] <pid>` subcommand: Go's usage line when it is
/// missing, `invalid PID` when it does not parse.
fn one_pid(cli: &mut Cli<'_>, fs: &FlagSet, usage: &str) -> Result<i64, i32> {
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "{usage}");
        return Err(2);
    }
    parse_pid(cli, fs.arg(0)).ok_or(2)
}

/// Go's `runJVMGCStatsWith`.
pub fn run_gc_stats(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm gc-stats");
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let pid = match one_pid(cli, &fs, "usage: spectra jvm gc-stats [--json] <pid>") {
        Ok(p) => p,
        Err(code) => return code,
    };
    let stats = match crate::api::jvm_gc_stats(cli.ctx, pid) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &stats);
        return 0;
    }
    let _ = write_gc_stats(cli.stdout, pid, &stats);
    0
}

/// Go's `runJVMGCStatsWith` text.
pub fn write_gc_stats(w: &mut dyn Write, pid: i64, s: &GcStats) -> io::Result<()> {
    writeln!(w, "GC stats for PID {pid}")?;
    writeln!(w, "  Young GC:  {} events, {}s total", s.ygc, go_fixed(s.ygct, 3))?;
    writeln!(w, "  Full GC:   {} events, {}s total", s.fgc, go_fixed(s.fgct, 3))?;
    writeln!(w, "  Total GC:  {}s", go_fixed(s.gct, 3))?;
    writeln!(w, "  Eden:      {} KiB used / {} KiB capacity", go_fixed(s.eu, 0), go_fixed(s.ec, 0))?;
    writeln!(w, "  Old:       {} KiB used / {} KiB capacity", go_fixed(s.ou, 0), go_fixed(s.oc, 0))?;
    writeln!(w, "  Metaspace: {} KiB used / {} KiB capacity", go_fixed(s.mu, 0), go_fixed(s.mc, 0))
}

/// Go's `runJVMVMMemoryWith`: every section prints even when some failed; only all of them
/// failing (jcmd never reached the JVM) exits 1.
pub fn run_vm_memory(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm vm-memory");
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let pid = match one_pid(cli, &fs, "usage: spectra jvm vm-memory [--json] <pid>") {
        Ok(p) => p,
        Err(code) => return code,
    };
    let d = crate::api::jvm_vm_memory(cli.ctx, pid);
    if as_json.get() {
        encode(cli.stdout, &d);
    } else {
        let _ = write_vm_memory(cli.stdout, &d);
    }
    if d.all_failed() {
        let _ = writeln!(cli.stderr, "jvm vm-memory: no diagnostics collected for PID {pid}");
        return 1;
    }
    0
}

/// Go's `runJVMVMMemoryWith` text and `printDiagnosticSection`.
pub fn write_vm_memory(w: &mut dyn Write, d: &VmMemoryDiagnostics) -> io::Result<()> {
    writeln!(w, "VM memory diagnostics for PID {}", d.pid)?;
    for (title, s) in [
        ("Heap", &d.heap_info),
        ("Metaspace", &d.metaspace),
        ("Native memory", &d.native_memory),
        ("Class loaders", &d.class_loader_stats),
        ("Code cache", &d.code_cache),
        ("Code heap", &d.code_heap),
    ] {
        write_section(w, title, s)?;
    }
    Ok(())
}

fn write_section(w: &mut dyn Write, title: &str, s: &DiagnosticSection) -> io::Result<()> {
    writeln!(w, "\n{title}")?;
    writeln!(w, "Command  {}", s.command.join(" "))?;
    if !s.error.is_empty() {
        return writeln!(w, "Error    {}", s.error);
    }
    if s.output.is_empty() {
        return writeln!(w, "(no output)");
    }
    writeln!(w, "{}", s.output)
}

/// Go's `runJVMJMX`.
pub fn run_jmx(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(sub) = args.first().filter(|a| !a.starts_with('-')) else {
        let _ = writeln!(cli.stderr, "usage: spectra jvm jmx <status|start-local> [--json] <pid>");
        return 2;
    };
    let mut fs = FlagSet::new(format!("spectra jvm jmx {sub}"));
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(&args[1..], cli.stderr).is_err() {
        return 2;
    }
    let pid = match one_pid(cli, &fs, &format!("usage: spectra jvm jmx {sub} [--json] <pid>")) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let command = match sub.as_str() {
        "status" => JmxCommand::Status,
        "start-local" => JmxCommand::StartLocal,
        _ => {
            let _ = writeln!(cli.stderr, "unknown jmx subcommand {}; use status or start-local", goconv::quote(sub));
            return 2;
        }
    };
    let out = match crate::api::jvm_jmx(cli.ctx, JmxOptions { pid, command }) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        #[derive(serde::Serialize)]
        struct JmxJson {
            output: String,
            pid: i64,
        }
        encode(cli.stdout, &JmxJson { output: spectra_jvm::goio::go_string(&out), pid });
        return 0;
    }
    let _ = cli.stdout.write_all(&out);
    0
}

/// Go's `runJVMExplainWith`.
pub fn run_explain(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm explain");
    let as_json = fs.bool("json", false, "Emit JSON");
    let samples = fs.int("samples", 1, "Number of jstat samples for trend analysis");
    let interval = fs.duration("interval", GoDuration(1_000_000_000), "Interval between trend samples");
    let soft_refs = fs.bool("soft-refs", true, "Check java.lang.ref.SoftReference instances with a class histogram");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm explain [--json] [--samples 1] [--interval 1s] [--soft-refs=true] <pid>");
        return 2;
    }
    if samples.get() <= 0 {
        let _ = writeln!(cli.stderr, "--samples must be greater than zero");
        return 2;
    }
    let Some(pid) = parse_pid(cli, fs.arg(0)) else { return 2 };
    let opts = ExplainOptions { pid, samples: samples.get(), interval: interval.get(), soft_refs: soft_refs.get() };
    let e = match crate::api::jvm_explain(cli.ctx, opts) {
        Ok(e) => e,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &e);
        return 0;
    }
    let _ = write_explanation(cli.stdout, &e);
    0
}

/// Go's `printJVMExplanation`.
pub fn write_explanation(w: &mut dyn Write, e: &Explanation) -> io::Result<()> {
    writeln!(w, "JVM explanation for PID {}", e.pid)?;
    writeln!(w, "Main class    {}", dash(&e.main_class))?;
    writeln!(w, "JDK           {} {}", dash(&e.jdk_vendor), dash(&e.jdk_version))?;
    writeln!(w, "Java home     {}", dash(&e.java_home))?;
    if let Some(t) = &e.trend {
        writeln!(w, "Trend         {} samples every {}ms", t.samples, t.interval_millis)?;
    }
    if let Some(r) = &e.soft_refs {
        writeln!(w, "Soft refs     {} instances, {} bytes", r.instances, r.bytes)?;
    }
    writeln!(w, "\nObservations:")?;
    for o in &e.observations {
        writeln!(w, "- [{}] {}: {}", o.severity, o.id, o.summary)?;
        if !o.evidence.is_empty() {
            writeln!(w, "  Evidence: {}", o.evidence)?;
        }
        if !o.recommendation.is_empty() {
            writeln!(w, "  Next: {}", o.recommendation)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
