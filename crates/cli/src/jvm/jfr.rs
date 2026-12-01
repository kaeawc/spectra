//! `spectra jvm jfr` (`cmd/spectra/jvm.go`): `start`, `dump` and `stop` a Java Flight Recorder
//! recording with `jcmd`, and `summary`, `analyze` and `view` a recording on disk with the JDK's
//! `jfr` tool ([`spectra_jvm::jvm::jfr`]). A dump, and a stop with `--out`, is filed in the
//! sensitive-artifact manifest. The Go build also copies a dump into its blob cache, which lands
//! with the store (wave 7); this build does not.

use std::io::{self, Write};

use spectra_host::artifact::{self, Record};
use spectra_jvm::jvm::jcmd;
use spectra_jvm::jvm::jfr::{self as jvmjfr, JfrAnalysis, Summary};
use spectra_jvm::recording::View;

use super::artifacts::{default_artifact_path, record_artifact};
use super::{StringList, dash, encode, parse_pid, truncate};
use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, goconv};

/// Go's `SummarizeJFR` with the CLI's error text.
pub fn summary(ctx: &Ctx, path: &str) -> Result<Summary, String> {
    jvmjfr::summarize(path, ctx.runner.as_ref()).map_err(|e| format!("jfr summary failed for {path}: {e}"))
}

/// Go's `ViewJFR` with the CLI's error text.
pub fn view(ctx: &Ctx, path: &str, v: &str) -> Result<View, String> {
    jvmjfr::view(path, v, ctx.runner.as_ref()).map_err(|e| format!("jfr view {v} failed for {path}: {e}"))
}

/// Go's `AnalyzeJFR` with the CLI's error text.
pub fn analyze(ctx: &Ctx, path: &str, views: &[String]) -> Result<JfrAnalysis, String> {
    jvmjfr::analyze(path, views, ctx.runner.as_ref()).map_err(|e| format!("jfr analyze failed for {path}: {e}"))
}

/// Which recording action [`crate::api::jvm_jfr_control`] takes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Action {
    #[default]
    Start,
    Dump,
    Stop,
}

/// What [`crate::api::jvm_jfr_control`] does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlOptions {
    pub pid: i64,
    pub action: Action,
    /// The recording's name (Go's default `spectra`).
    pub name: String,
    /// Where `dump` writes (default `~/.spectra/<pid>-<ts>.jfr`) and `stop` dumps first (none
    /// when empty).
    pub out: String,
}

/// What a recording action did: the file written, if any, and an artifact-manifest failure Go
/// prints as `artifact manifest: <error>` on stderr.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Control {
    pub dest: String,
    pub manifest_error: Option<String>,
}

/// Go's `runJFRStart`, `runJFRDump` and `runJFRStop` without their output.
pub fn control(ctx: &Ctx, opts: &ControlOptions) -> Result<Control, String> {
    let (pid, name, runner) = (opts.pid, opts.name.as_str(), ctx.runner.as_ref());
    match opts.action {
        Action::Start => {
            jcmd::jfr_start(pid, name, runner).map_err(|e| format!("JFR.start failed for PID {pid}: {e}"))?;
            Ok(Control::default())
        }
        Action::Dump => {
            let dest = if opts.out.is_empty() { default_artifact_path(ctx, |ts| format!("{pid}-{ts}.jfr"))? } else { opts.out.clone() };
            jcmd::jfr_dump(pid, name, &dest, runner).map_err(|e| format!("JFR.dump failed for PID {pid}: {e}"))?;
            let manifest_error = record_artifact(ctx, jfr_record(pid, name, &dest, "spectra jvm jfr dump"));
            Ok(Control { dest, manifest_error })
        }
        Action::Stop => {
            jcmd::jfr_stop(pid, name, &opts.out, runner).map_err(|e| format!("JFR.stop failed for PID {pid}: {e}"))?;
            if opts.out.is_empty() {
                return Ok(Control::default());
            }
            let manifest_error = record_artifact(ctx, jfr_record(pid, name, &opts.out, "spectra jvm jfr stop"));
            Ok(Control { dest: opts.out.clone(), manifest_error })
        }
    }
}

fn jfr_record(pid: i64, name: &str, dest: &str, command: &str) -> Record {
    Record {
        kind: artifact::KIND_JFR_RECORDING.into(),
        sensitivity: artifact::SENSITIVITY_MEDIUM_HIGH.into(),
        source: "cli".into(),
        command: command.into(),
        path: dest.into(),
        cache_kind: "jfr".into(),
        pid,
        metadata: [("name".to_string(), name.to_string())].into_iter().collect(),
        ..Record::default()
    }
}

/// Go's `runJVMJFR`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("summary") => return run_summary(cli, &args[1..]),
        Some("analyze") => return run_analyze(cli, &args[1..]),
        Some("view") => return run_view(cli, &args[1..]),
        _ => {}
    }
    let Some(sub) = args.first().filter(|a| !a.starts_with('-')).cloned() else {
        let _ = writeln!(cli.stderr, "usage: spectra jvm jfr <start|dump|stop> <pid> [--out <path>] [--name <name>]");
        return 2;
    };
    let mut fs = FlagSet::new(format!("spectra jvm jfr {sub}"));
    let out = fs.string("out", "", "Output .jfr path (for dump/stop)");
    let name = fs.string("name", "spectra", "Recording name");
    if fs.parse(&args[1..], cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm jfr {sub} [flags] <pid>");
        return 2;
    }
    let Some(pid) = parse_pid(cli, fs.arg(0)) else { return 2 };
    let action = match sub.as_str() {
        "start" => Action::Start,
        "dump" => Action::Dump,
        "stop" => Action::Stop,
        _ => {
            let _ = writeln!(cli.stderr, "unknown jfr subcommand {}; use start, dump, or stop", goconv::quote(&sub));
            return 2;
        }
    };
    let name = name.get();
    let done = match crate::api::jvm_jfr_control(cli.ctx, ControlOptions { pid, action, name: name.clone(), out: out.get() }) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    match action {
        Action::Start => {
            let _ = writeln!(cli.stdout, "JFR recording {} started on PID {pid}", goconv::quote(&name));
        }
        Action::Stop => {
            let _ = writeln!(cli.stdout, "JFR recording {} stopped on PID {pid}", goconv::quote(&name));
        }
        Action::Dump => {}
    }
    if let Some(e) = &done.manifest_error {
        let _ = writeln!(cli.stderr, "artifact manifest: {e}");
    }
    if !done.dest.is_empty() {
        let _ = writeln!(cli.stdout, "{}", done.dest);
    }
    0
}

/// Go's `runJFRSummary`.
fn run_summary(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm jfr summary");
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm jfr summary [--json] <recording.jfr>");
        return 2;
    }
    let s = match crate::api::jvm_jfr_summary(cli.ctx, fs.arg(0)) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &s);
        return 0;
    }
    let _ = write_summary(cli.stdout, &s);
    0
}

/// Go's `printJFRSummary`.
pub fn write_summary(w: &mut dyn Write, s: &Summary) -> io::Result<()> {
    writeln!(w, "File      {}", dash(&s.path))?;
    writeln!(w, "Version   {}", dash(&s.version))?;
    let chunks = if s.chunks == 0 { "-".to_string() } else { s.chunks.to_string() };
    writeln!(w, "Chunks    {chunks}")?;
    writeln!(w, "Start     {}", dash(&s.start))?;
    writeln!(w, "Duration  {}", dash(&s.duration))?;
    if s.events.is_empty() {
        return Ok(());
    }
    writeln!(w, "\nEvents:")?;
    writeln!(w, "{:<48} {:>10} {:>12}", "TYPE", "COUNT", "BYTES")?;
    writeln!(w, "{}", "-".repeat(74))?;
    for e in &s.events {
        writeln!(w, "{:<48} {:>10} {:>12}", truncate(&e.event_type, 48), e.count, e.size_bytes)?;
    }
    Ok(())
}

/// Go's `runJFRAnalyze`.
fn run_analyze(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm jfr analyze");
    let as_json = fs.bool("json", false, "Emit the full analysis as JSON");
    let views = StringList::default();
    fs.var("view", "Restrict to a specific jfr view (repeatable); default is the standard incident set", Box::new(views.clone()));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm jfr analyze [--json] [--view <name>]... <recording.jfr>");
        return 2;
    }
    let a = match crate::api::jvm_jfr_analyze(cli.ctx, fs.arg(0), &views.get()) {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &a);
        return 0;
    }
    let _ = write_analysis(cli.stdout, &a);
    0
}

/// Go's `printJFRAnalysis`.
pub fn write_analysis(w: &mut dyn Write, a: &JfrAnalysis) -> io::Result<()> {
    writeln!(w, "JFR analysis: {}", a.artifact.path)?;
    if a.narrative.is_empty() {
        writeln!(w, "  No incident findings.")?;
    } else {
        writeln!(w, "  Findings ({}):", a.narrative.len())?;
        for f in &a.narrative {
            writeln!(w, "    [{}] {}: {}", f.severity, f.area, f.summary)?;
            if !f.detail.is_empty() {
                writeln!(w, "      {}", f.detail)?;
            }
        }
    }
    if !a.views.is_empty() {
        let names: Vec<&str> = a.views.iter().map(|v| v.view.as_str()).collect();
        writeln!(w, "  Views: {}", names.join(", "))?;
    }
    Ok(())
}

/// Go's `runJFRView`.
fn run_view(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra jvm jfr view");
    let as_json = fs.bool("json", false, "Emit the parsed view as JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 2 {
        let _ = writeln!(cli.stderr, "usage: spectra jvm jfr view [--json] <view> <recording.jfr>");
        return 2;
    }
    let v = match crate::api::jvm_jfr_view(cli.ctx, fs.arg(1), fs.arg(0)) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        encode(cli.stdout, &v);
        return 0;
    }
    let _ = write_view(cli.stdout, &v);
    0
}

/// Go's `printJFRView`.
pub fn write_view(w: &mut dyn Write, v: &View) -> io::Result<()> {
    writeln!(w, "JFR view {} ({})", goconv::quote(&v.view), v.path)?;
    if v.tables.is_empty() {
        return writeln!(w, "  (no tables parsed)");
    }
    for t in &v.tables {
        if !t.title.is_empty() {
            writeln!(w, "  {}", t.title)?;
        }
        if !t.columns.is_empty() {
            writeln!(w, "    {}", t.columns.join(" | "))?;
        }
        for row in &t.rows {
            let vals: Vec<&str> = t.columns.iter().map(|c| row.get(c).map_or("", String::as_str)).collect();
            writeln!(w, "    {}", vals.join(" | "))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
