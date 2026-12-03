//! `spectra logs` (`cmd/spectra/logs.go`): bounded unified-log queries through `log show`, or
//! with `--stream` live entries through `log stream` until Ctrl-C, both run through
//! `ctx.runner`. On Linux the same flags query the systemd journal through `journalctl`.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use spectra_base::gojson::{Encoder, GoDuration};
use spectra_base::goregexp::{self, Regex};
use spectra_base::proc::CancelToken;
use spectra_macos::logquery::{self, Error, LogEntry, LogResult, Query};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};
use crate::process::truncate;

/// What [`crate::api::logs`] reads (the flags of `spectra logs`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub query: Query,
    /// A Go regexp over the message and format string.
    pub grep: String,
}

/// Why `spectra logs` failed, and the exit code Go gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogsError {
    pub message: String,
    pub code: i32,
}

pub(crate) fn error_text(e: &Error) -> (String, i32) {
    match e {
        Error::Unsupported(u) => (u.to_string(), 1),
        Error::UnsafePredicate => (logquery::UNSAFE_PREDICATE.to_string(), 2),
        Error::WindowTooLarge(got, max) => {
            (format!("{}: {} > {}", logquery::WINDOW_TOO_LARGE, goconv::format_duration(*got), goconv::format_duration(*max)), 2)
        }
        Error::Run(s) => (s.clone(), 1),
    }
}

fn compile(grep: &str) -> Result<Option<Regex>, LogsError> {
    if grep.is_empty() {
        return Ok(None);
    }
    goregexp::compile(grep).map(Some).map_err(|message| LogsError { message, code: 2 })
}

/// Runs the bounded query and keeps the entries `opts.grep` matches (Go's `logquery.Report`).
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<LogResult, LogsError> {
    let re = compile(&opts.grep)?;
    let q = Query { os: ctx.os, ..opts.query.clone() };
    logquery::report(ctx.runner.as_ref(), ctx.clock.as_ref(), &q, re.as_ref()).map_err(|e| {
        let (message, code) = error_text(&e);
        LogsError { message, code }
    })
}

/// Streams entries `opts.grep` matches to `on_entry` until the stream ends or Ctrl-C (Go's
/// `runLogStream`): a watcher on `ctx.sleeper` turns the interrupt into the stream's cancel.
pub fn stream(ctx: &Ctx, opts: &Options, on_entry: &mut dyn FnMut(LogEntry)) -> Result<(), LogsError> {
    // Go starts the stream (refusing a raw predicate, exit 1) before it compiles --grep (exit 2).
    if !opts.query.predicate.is_empty() && !opts.query.allow_unsafe_predicate {
        return Err(LogsError { message: logquery::UNSAFE_PREDICATE.into(), code: 1 });
    }
    let re = compile(&opts.grep)?;
    let q = Query { os: ctx.os, ..opts.query.clone() };
    let cancel = CancelToken::new();
    let done = AtomicBool::new(false);
    let res = std::thread::scope(|s| {
        s.spawn(|| {
            while !done.load(Ordering::SeqCst) {
                if ctx.interrupt.raised() {
                    cancel.cancel();
                    return;
                }
                ctx.sleeper.sleep(Duration::from_millis(20));
            }
        });
        let res = logquery::stream(ctx.runner.as_ref(), &q, &cancel, &mut |e| {
            if re.as_ref().is_none_or(|re| re.is_match(&e.event_message) || re.is_match(&e.format_string)) {
                on_entry(e);
            }
        });
        done.store(true, Ordering::SeqCst);
        res
    });
    res.map_err(|e| {
        let (message, _) = error_text(&e);
        LogsError { message, code: 1 }
    })
}

/// The `logs` command.
pub const COMMAND: Command = Command::new("logs", 190, "Run bounded unified log queries", run);

/// Go's `runLogsWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra logs");
    let process = fs.string("process", "", "Filter by process");
    let subsystem = fs.string("subsystem", "", "Filter by subsystem");
    let level = fs.string("level", "", "Minimum level: Default, Info, Error, Fault");
    let last = fs.duration("last", GoDuration(3_600_000_000_000), "Lookback duration");
    let grep = fs.string("grep", "", "Filter messages by regexp after query");
    let top = fs.int("top", 5000, "Maximum rows");
    let as_json = fs.bool("json", false, "Emit JSON");
    let streaming = fs.bool("stream", false, "Stream live logs");
    let predicate = fs.string("predicate", "", "Raw NSPredicate");
    let unsafe_predicate = fs.bool("unsafe-predicate", false, "Allow raw NSPredicate");
    let long_window = fs.bool("allow-long-window", false, "Allow windows over 24h");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let query = Query {
        process: process.get(),
        subsystem: subsystem.get(),
        min_level: level.get(),
        last: last.get(),
        max_rows: top.get(),
        predicate: predicate.get(),
        allow_unsafe_predicate: unsafe_predicate.get(),
        allow_long_window: long_window.get(),
        ..Query::default()
    };
    let opts = Options { query, grep: grep.get() };
    if streaming.get() {
        return run_stream(cli, &opts, as_json.get());
    }
    match crate::api::logs(cli.ctx, opts) {
        Err(e) => {
            let _ = writeln!(cli.stderr, "{}", e.message);
            e.code
        }
        Ok(r) if as_json.get() => {
            let _ = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &r);
            0
        }
        Ok(r) => {
            let _ = write_logs(cli.stdout, &r);
            write_notes(cli.stderr, &r);
            0
        }
    }
}

fn run_stream(cli: &mut Cli<'_>, opts: &Options, as_json: bool) -> i32 {
    // Go's signal.NotifyContext(os.Interrupt): Ctrl-C ends the stream, not the process.
    cli.ctx.interrupt.catch();
    let ctx = cli.ctx;
    let out = &mut *cli.stdout;
    let res = crate::api::logs_stream(ctx, opts.clone(), &mut |e| {
        if as_json {
            let _ = Encoder::default().encode(&mut *out, &e);
        } else {
            let _ = write_entry(out, &e);
        }
    });
    match res {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{}", e.message);
            e.code
        }
    }
}

/// Each note the backend attached to `r`, as `note: <text>` (the journal's permission hints).
pub fn write_notes(w: &mut dyn Write, r: &LogResult) {
    for n in &r.notes {
        let _ = writeln!(w, "note: {n}");
    }
}

/// Go's `printLogs`.
pub fn write_logs(w: &mut dyn Write, r: &LogResult) -> io::Result<()> {
    let entries = r.entries.as_deref().unwrap_or_default();
    write!(w, "entries: {}", entries.len())?;
    if r.truncated {
        write!(w, " (truncated)")?;
    }
    if r.clock.wall_clock_adjusted {
        write!(w, " wall-clock-adjusted")?;
    }
    writeln!(w)?;
    for e in entries {
        write_entry(w, e)?;
    }
    Ok(())
}

/// Go's `printLogEntry`.
pub fn write_entry(w: &mut dyn Write, e: &LogEntry) -> io::Result<()> {
    writeln!(
        w,
        "{}  pid={}  {:<7}  {:<18}  {}",
        crate::updates::rfc3339(&e.timestamp),
        e.pid,
        e.log_type,
        truncate(&e.process, 18),
        e.event_message
    )
}
