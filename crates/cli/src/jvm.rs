//! `spectra jvm` (`cmd/spectra/jvm.go`): the running JVMs, one JVM in detail, and its thread
//! dump, read through `jps`, `jcmd` and `jstat` ([`spectra_jvm::jvm`]).
//!
//! Every subcommand is ported: `spectra jvm [--json] [<pid>]` and `thread-dump`; w6.2's
//! `heap-histogram`, `heap-hprof`, `dominators` ([`heap`]), `gc-log` ([`gclog`]) and `nmt`
//! ([`nmt`]); w6.1b's `gc-stats`, `vm-memory`, `jmx`, `explain` ([`diag`]), `jfr` ([`jfr`]),
//! `heap-dump`, `flamegraph` ([`artifacts`]) and the agent's `attach`, `mbeans`, `mbean-read`,
//! `mbean-invoke` and `probe` ([`agent`]). The Go build also files each thread dump (and copies
//! each JFR dump) in the on-disk blob cache, which lands with the store (wave 7), and files each
//! thread dump in the sensitive-artifact manifest; this build prints the dump without filing it.

use std::cell::RefCell;
use std::io::{self, Write};
use std::rc::Rc;

use serde::Serialize;
use spectra_base::gojson::{Encoder, GoTime};
use spectra_host::process::{CwdReader, host_argv};
use spectra_host::toolchain;
use spectra_jvm::diag::Matrix;
use spectra_jvm::jvm::codesource::{self, Resolver};
use spectra_jvm::jvm::finder::CodeSourceFinder;
use spectra_jvm::jvm::reads::{self, ThreadDumpReport};
use spectra_jvm::jvm::{self, CollectOptions, Info, Seams};
use spectra_jvm::threadinspect::{DeadlockCycle, Summary};

use crate::api::{Cli, Ctx, host_arch};
use crate::command::Command;
use crate::flags::{FlagSet, Value, goconv};

/// What [`crate::api::jvm`] reads: every JVM, or one pid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: Option<i64>,
}

/// `opts.pid` could not be inspected, and why: no such process, no jcmd, or no attach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotInspectable(pub i64, pub jvm::Unreachable);

impl std::fmt::Display for NotInspectable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "could not inspect PID {} ({})", self.0, self.1)
    }
}

impl std::error::Error for NotInspectable {}

fn seams(ctx: &Ctx) -> Seams<'_> {
    Seams { os: ctx.os, runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref(), env: ctx.env.as_ref() }
}

/// Go's `jvmOptions`: the installed JDKs each JVM is attributed to.
fn collect_options(ctx: &Ctx) -> CollectOptions<'static> {
    let arch = if ctx.arch.is_empty() { host_arch() } else { ctx.arch.as_str() };
    let s = toolchain::Seams { os: ctx.os, arch, runner: ctx.runner.as_ref(), env: ctx.env.as_ref(), fs: ctx.fs.as_ref() };
    CollectOptions { jdks: toolchain::collect_jdks(&s, &toolchain::CollectOptions::default()), ..CollectOptions::default() }
}

/// Every running JVM, read as `spectra jvm` reads them, and whether `jps` ran, so an empty list
/// can be told apart from discovery that could not (Go's `jvm.CollectAllStatus`).
pub(crate) fn collect_status(ctx: &Ctx) -> (Vec<Info>, bool) {
    jvm::collect_all_status(&seams(ctx), &collect_options(ctx))
}

/// Every running JVM in pid order (empty when there are none or jps is missing), or the one pid
/// asked for (Go's `jvm.CollectAll` and `jvm.InspectPID`).
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Vec<Info>, NotInspectable> {
    let copts = collect_options(ctx);
    match opts.pid {
        None => Ok(jvm::collect_all(&seams(ctx), &copts)),
        Some(pid) => jvm::inspect_pid_why(&seams(ctx), pid, &copts).map(|i| vec![i]).map_err(|why| NotInspectable(pid, why)),
    }
}

/// How `spectra jvm thread-dump` reports a dump.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DumpMode {
    /// The raw `Thread.print` output.
    #[default]
    Raw,
    /// The triage summary (states, categories, deadlocks).
    Summary,
    /// The parsed dump, its summary and the frames' code sources.
    Json,
}

/// What [`crate::api::jvm_thread_dump`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadDumpOptions {
    pub pid: i64,
    pub mode: DumpMode,
}

/// One captured dump: the raw bytes, and the parsed report unless the raw dump was asked for.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ThreadDump {
    pub raw: Vec<u8>,
    pub report: Option<ThreadDumpReport>,
}

/// Go's `runJVMThreadDumpWith` without its output: one `Thread.print`, parsed for the summary and
/// JSON modes, with code sources for JSON. `Err` is the text Go prints.
pub fn thread_dump(ctx: &Ctx, opts: &ThreadDumpOptions) -> Result<ThreadDump, String> {
    thread_dump_with(ctx, opts, &Resolver::new())
}

/// [`thread_dump`] over a resolver the caller keeps, so a long-lived holder (the daemon) reuses the
/// jar indexes it has built.
pub fn thread_dump_with(ctx: &Ctx, opts: &ThreadDumpOptions, resolver: &Resolver) -> Result<ThreadDump, String> {
    let raw = reads::capture_thread_dump(opts.pid, ctx.runner.as_ref())?;
    if opts.mode == DumpMode::Raw {
        return Ok(ThreadDump { raw, report: None });
    }
    let now = ctx.clock.now();
    let captured_at = GoTime { instant: now, offset: ctx.tz.to_offset(now) };
    let mut report = reads::new_thread_dump_report(&raw, captured_at);
    if opts.mode == DumpMode::Json {
        report.code_sources = code_sources(ctx, opts.pid, &report, resolver);
    }
    Ok(ThreadDump { raw, report: Some(report) })
}

/// Go's `jvm.DefaultCodeSourceFinder().Find`: argv and the working directory read from the
/// kernel (`kern.procargs2` and `lsof` on macOS, `/proc` on Linux), jars through `ctx.fs`.
fn code_sources(
    ctx: &Ctx,
    pid: i64,
    report: &ThreadDumpReport,
    resolver: &Resolver,
) -> Option<std::collections::BTreeMap<String, codesource::CodeSource>> {
    let os = ctx.os.resolve();
    let pseams = ctx.process_seams(os);
    let argv = |p: i64| host_argv(&pseams, os, "/proc", p);
    let reader = CwdReader { os, runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref() };
    let cwd = |p: i64| reader.cwd(p);
    let finder = CodeSourceFinder { argv: &argv, cwd: &cwd, resolver };
    finder.find(&codesource::Seams { fs: ctx.fs.as_ref(), clock: ctx.clock.as_ref() }, pid, &report.dump)
}

/// Go's `writeIndentedJSON` and `json.NewEncoder(os.Stdout)` with `SetIndent("", "  ")`.
fn encode<T: Serialize + ?Sized>(out: &mut dyn Write, v: &T) {
    let _ = Encoder { indent: true, escape_html: true }.encode(out, v);
}

/// The `jvm` command.
pub const COMMAND: Command = Command::new("jvm", 40, "List or inspect running JVM processes", run);

/// Go's `runJVM`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    // Subcommands dispatch before flag parsing, so `--help` on one works.
    if let Some(sub) = args.first().filter(|a| !a.starts_with('-')) {
        let rest = &args[1..];
        match sub.as_str() {
            "thread-dump" => return run_thread_dump(cli, rest),
            "heap-histogram" => return heap::run_histogram(cli, rest),
            "heap-hprof" => return heap::run_hprof(cli, rest),
            "dominators" => return heap::run_dominators(cli, rest),
            "gc-log" => return gclog::run(cli, rest),
            "nmt" => return nmt::run(cli, rest),
            "heap-dump" => return artifacts::run_heap_dump(cli, rest),
            "jfr" => return jfr::run(cli, rest),
            "gc-stats" => return diag::run_gc_stats(cli, rest),
            "vm-memory" => return diag::run_vm_memory(cli, rest),
            "jmx" => return diag::run_jmx(cli, rest),
            "attach" => return agent::run_attach(cli, rest),
            "mbeans" => return agent::run_mbeans(cli, rest),
            "mbean-read" => return agent::run_mbean_read(cli, rest),
            "mbean-invoke" => return agent::run_mbean_invoke(cli, rest),
            "probe" => return agent::run_probe(cli, rest),
            "flamegraph" => return artifacts::run_flamegraph(cli, rest),
            "explain" => return diag::run_explain(cli, rest),
            _ => {}
        }
    }
    let mut fs = FlagSet::new("spectra jvm");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 {
        let infos = jvm::collect_all(&seams(cli.ctx), &collect_options(cli.ctx));
        return emit_list(cli, infos, as_json.get());
    }
    let raw = fs.arg(0).to_string();
    let Ok(pid) = goconv::parse_int(&raw) else {
        let _ = writeln!(cli.stderr, "invalid PID {}", goconv::quote(&raw));
        return 2;
    };
    let info = match crate::api::jvm(cli.ctx, Options { pid: Some(pid) }) {
        Ok(mut infos) => infos.remove(0),
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &[info]);
        return 0;
    }
    let _ = write_detail(cli.stdout, &info);
    0
}

/// Go's `emitJVMList`: with none, JSON is still an array (`[]`).
fn emit_list(cli: &mut Cli<'_>, infos: Vec<Info>, as_json: bool) -> i32 {
    if infos.is_empty() {
        let _ = writeln!(cli.stderr, "no running JVMs found (is jps in your PATH?)");
    }
    if as_json {
        encode(cli.stdout, &infos);
        return 0;
    }
    if !infos.is_empty() {
        let _ = write_list(cli.stdout, &infos);
    }
    0
}

/// Go's `runJVMThreadDumpWith`.
fn run_thread_dump(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm thread-dump");
    let as_json = fs.bool("json", false, "Emit the parsed dump and triage summary as JSON");
    let summary = fs.bool("summary", false, "Print a triage summary (states, categories, deadlocks) instead of the raw dump");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm thread-dump [--json] [--summary] <pid>");
        return 2;
    }
    let raw = fs.arg(0).to_string();
    let Ok(pid) = goconv::parse_int(&raw) else {
        let _ = writeln!(cli.stderr, "invalid PID {}", goconv::quote(&raw));
        return 2;
    };
    let mode = match (as_json.get(), summary.get()) {
        (true, _) => DumpMode::Json,
        (false, true) => DumpMode::Summary,
        _ => DumpMode::Raw,
    };
    let dump = match crate::api::jvm_thread_dump(cli.ctx, ThreadDumpOptions { pid, mode }) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    match (&dump.report, mode) {
        (Some(report), DumpMode::Json) => encode(cli.stdout, report),
        (Some(report), _) => {
            let _ = write_thread_summary(cli.stdout, pid, &report.summary, &report.dump.deadlocks);
        }
        (None, _) => {
            let _ = cli.stdout.write_all(&dump.raw);
        }
    }
    0
}

/// Go's `printThreadSummary`.
pub fn write_thread_summary(w: &mut dyn Write, pid: i64, sum: &Summary, deadlocks: &[DeadlockCycle]) -> io::Result<()> {
    writeln!(w, "Thread dump for PID {pid}")?;
    writeln!(w, "  Total:    {} threads ({} daemon, {} virtual)", sum.total, sum.daemon, sum.virtual_count)?;
    if !sum.by_state.is_empty() {
        writeln!(w, "  By state:")?;
        for (state, n) in &sum.by_state {
            writeln!(w, "    {state:<14} {n}")?;
        }
    }
    if !sum.by_category.is_empty() {
        writeln!(w, "  By category:")?;
        for (cat, n) in &sum.by_category {
            writeln!(w, "    {cat:<14} {n}")?;
        }
    }
    if deadlocks.is_empty() {
        return writeln!(w, "  Deadlocks: none");
    }
    writeln!(w, "  DEADLOCKS: {} cycle(s) detected", deadlocks.len())?;
    for (i, dc) in deadlocks.iter().enumerate() {
        writeln!(w, "    cycle {}: {}", i + 1, dc.threads.join(" -> "))?;
        if !dc.locks.is_empty() {
            writeln!(w, "      locks: {}", dc.locks.join(", "))?;
        }
    }
    Ok(())
}

/// Go's `printJVMList`: by pid.
pub fn write_list(w: &mut dyn Write, infos: &[Info]) -> io::Result<()> {
    let mut sorted: Vec<&Info> = infos.iter().collect();
    sorted.sort_by_key(|i| i.pid);
    writeln!(w, "{:<7}  {:<12}  {:<8}  MAIN CLASS", "PID", "VERSION", "THREADS")?;
    writeln!(w, "{}", "-".repeat(70))?;
    for info in sorted {
        let ver = if info.jdk_version.is_empty() { "?" } else { info.jdk_version.as_str() };
        let threads = if info.thread_count > 0 { info.thread_count.to_string() } else { "-".into() };
        let mc = if info.main_class.is_empty() { "(unknown)" } else { info.main_class.as_str() };
        writeln!(w, "{:<7}  {:<12}  {:<8}  {mc}", info.pid, truncate(ver, 12), threads)?;
    }
    Ok(())
}

/// Go's `printJVMDetail`.
pub fn write_detail(w: &mut dyn Write, info: &Info) -> io::Result<()> {
    writeln!(w, "PID           {}", info.pid)?;
    writeln!(w, "Main class    {}", dash(&info.main_class))?;
    writeln!(w, "JDK vendor    {}", dash(&info.jdk_vendor))?;
    writeln!(w, "JDK version   {}", dash(&info.jdk_version))?;
    writeln!(w, "Posture       {}", dash(&info.posture))?;
    writeln!(w, "Java home     {}", dash(&info.java_home))?;
    writeln!(w, "JDK install   {}", dash(&info.jdk_install_id))?;
    writeln!(w, "JDK source    {}", dash(&info.jdk_source))?;
    writeln!(w, "VM args       {}", dash(&info.vm_args))?;
    writeln!(w, "VM flags      {}", dash(&info.vm_flags))?;
    let threads = if info.thread_count == 0 { "-".to_string() } else { info.thread_count.to_string() };
    writeln!(w, "Threads       {threads}")?;
    write_capabilities(w, &info.diagnostics)?;
    if !info.sys_props.is_empty() {
        writeln!(w, "\nSystem properties:")?;
        for (k, v) in &info.sys_props {
            writeln!(w, "  {k:<30}  {v}")?;
        }
    }
    Ok(())
}

/// Go's `printJVMDiagnosticCapabilities`.
fn write_capabilities(w: &mut dyn Write, m: &Matrix) -> io::Result<()> {
    if m.capabilities.is_empty() {
        return Ok(());
    }
    writeln!(w, "\nDiagnostics:")?;
    for c in &m.capabilities {
        write!(w, "  {:<28} {:<11}", c.id, c.status)?;
        if !c.command.is_empty() {
            write!(w, " {}", c.command.join(" "))?;
        }
        writeln!(w)?;
    }
    Ok(())
}

/// Go's `strOrDash`.
fn dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// Go's `truncate`: at most `n` runes, the last one an ellipsis when cut.
fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Go's `strconv.Atoi` of a pid argument, or `invalid PID "<raw>"` on stderr.
fn parse_pid(cli: &mut Cli<'_>, raw: &str) -> Option<i64> {
    match goconv::parse_int(raw) {
        Ok(pid) => Some(pid),
        Err(_) => {
            let _ = writeln!(cli.stderr, "invalid PID {}", goconv::quote(raw));
            None
        }
    }
}

// w6.2: heap histograms, HPROF dumps and dominators; GC logs; native memory tracking.
pub mod gclog;
pub mod heap;
pub mod nmt;

/// Go's `%.<prec>f`, with its `+Inf`, `-Inf` and `NaN`.
fn go_fixed(x: f64, prec: usize) -> String {
    if x.is_nan() {
        return "NaN".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    format!("{x:.prec$}")
}

/// Go's `stringListFlag`: a repeatable string flag, its values joined by `,`.
#[derive(Clone, Default)]
struct StringList(Rc<RefCell<Vec<String>>>);

impl StringList {
    fn get(&self) -> Vec<String> {
        self.0.borrow().clone()
    }
}

impl Value for StringList {
    fn set(&mut self, s: &str) -> Result<(), String> {
        self.0.borrow_mut().push(s.to_string());
        Ok(())
    }

    fn string(&self) -> String {
        self.0.borrow().join(",")
    }
}

// w6.1b: JFR, JMX, VM memory, explain, heap dumps and flamegraphs, and the agent.
pub mod agent;
pub mod artifacts;
pub mod diag;
pub mod jfr;

#[cfg(test)]
mod tests;
