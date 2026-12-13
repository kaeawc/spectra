//! `spectra updates` (`cmd/spectra/updates.go`): macOS install-log entries from
//! `/var/log/install.log` and its rotated copies (through `ctx.fs`), or with `--history` the
//! install history `system_profiler` reports (through `ctx.runner`). On Linux, the entries come
//! from the dpkg, dnf or pacman log (`spectra_macos::updates::linux`) and `--history` is
//! refused as unsupported.

use std::io::{self, Write};

use jiff::{SignedDuration, Timestamp};
use spectra_base::gojson::{Encoder, GoDuration, GoTime};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_macos::updates::{self, HistoryQuery, InstallHistory, LogError, LogResult, Query};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;

/// What [`crate::updates::collect`] reads (the flags of `spectra updates` without `--history`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Look back this far; 0 is 30 days.
    pub since: GoDuration,
    /// A substring of the message.
    pub grep: String,
    /// 0 or less is 5000.
    pub max_lines: i64,
}

/// What [`crate::updates::collect_history`] reads (the flags of `spectra updates --history`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryOptions {
    /// Look back this far; 0 keeps all history.
    pub since: GoDuration,
    /// `apple` or `third-party`.
    pub source: String,
    /// A Go regexp over name, version, source and package ids.
    pub grep: String,
}

fn ago(now: Timestamp, d: GoDuration) -> Timestamp {
    now.checked_sub(SignedDuration::from_nanos(d.0)).unwrap_or(now)
}

/// The install-log entries (Go's `updates.QueryInstallLog`).
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<LogResult, LogError> {
    let now = ctx.clock.now();
    let since = if opts.since.0 > 0 { ago(now, opts.since) } else { ago(now, GoDuration(30 * 24 * 3_600_000_000_000)) };
    let q = Query {
        os: ctx.os,
        since: Some(since),
        grep: opts.grep.clone(),
        max_lines: opts.max_lines,
        tz: Some(ctx.tz.clone()),
        ..Query::default()
    };
    updates::query_install_log(ctx.fs.as_ref(), &q)
}

/// Why `--history` failed, and the exit code Go gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryError {
    pub message: String,
    pub code: i32,
}

/// The install history, filtered (Go's `updates.Collect` and `FilterHistory`).
pub fn collect_history(ctx: &Ctx, opts: &HistoryOptions) -> Result<InstallHistory, HistoryError> {
    let now = ctx.clock.now();
    let collected = GoTime { instant: now, offset: ctx.tz.to_offset(now) };
    let history = updates::collect(ctx.os, ctx.runner.as_ref(), collected).map_err(|message| HistoryError { message, code: 1 })?;
    let q = HistoryQuery { since: (opts.since.0 > 0).then(|| ago(now, opts.since)), source: opts.source.clone(), grep: opts.grep.clone() };
    updates::filter_history(&history, &q).map_err(|message| HistoryError { message, code: 2 })
}

/// The `updates` command.
pub const COMMAND: Command = Command::new("updates", 200, "Show install/update log entries", run);

/// The hint `--history` gives off macOS.
pub const LINUX_HISTORY_HINT: &str = "on Linux, spectra updates without --history lists the package manager's log";

/// Go's `runUpdatesWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra updates");
    let history = fs.bool("history", false, "Show system_profiler install history");
    let since = fs.duration("since", GoDuration(0), "Look back duration (default: 30d for logs, all history)");
    let source = fs.string("source", "", "History source filter: apple or third-party");
    let grep = fs.string("grep", "", "Regex filter for history; substring filter for logs");
    let as_json = fs.bool("json", false, "Emit JSON");
    let max_lines = fs.int("max-lines", 5000, "Maximum entries");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let enc = Encoder { indent: true, escape_html: true };
    if history.get() && cli.os.resolve() != Kind::Darwin {
        let err = Unsupported::new("macOS install history", cli.os.resolve());
        return crate::unsupported::report(cli, "updates", &err, LINUX_HISTORY_HINT, as_json.get());
    }
    if history.get() {
        let opts = HistoryOptions { since: since.get(), source: source.get(), grep: grep.get() };
        return match collect_history(cli.ctx, &opts) {
            Err(e) => {
                let _ = writeln!(cli.stderr, "{}", e.message);
                e.code
            }
            Ok(h) if as_json.get() => {
                let _ = enc.encode(&mut *cli.stdout, &h);
                0
            }
            Ok(h) => {
                let _ = write_history(cli.stdout, &h);
                0
            }
        };
    }
    let opts = Options { since: since.get(), grep: grep.get(), max_lines: max_lines.get() };
    match collect(cli.ctx, &opts) {
        Err(LogError::NeedsFullDiskAccess) => {
            let _ = writeln!(cli.stderr, "{}", updates::FULL_DISK_ACCESS_REMEDIATION);
            1
        }
        Err(LogError::Denied(path)) => {
            let _ = writeln!(cli.stderr, "spectra updates: read {path}: permission denied ({})", updates::LINUX_DENIED_REMEDIATION);
            1
        }
        Err(LogError::Unsupported(e)) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
        Ok(r) if as_json.get() => {
            let _ = enc.encode(&mut *cli.stdout, &r);
            0
        }
        Ok(r) => {
            let _ = write_log(cli.stdout, &r);
            0
        }
    }
}

/// Go's `printUpdates`.
pub fn write_log(w: &mut dyn Write, r: &LogResult) -> io::Result<()> {
    let entries = r.entries.as_deref().unwrap_or_default();
    writeln!(w, "entries: {}", entries.len())?;
    for e in entries {
        writeln!(w, "{}  {:<18}  {}", rfc3339(&e.timestamp), e.process, e.message)?;
    }
    Ok(())
}

/// Go's `printUpdateHistory`.
pub fn write_history(w: &mut dyn Write, h: &InstallHistory) -> io::Result<()> {
    let entries = h.entries.as_deref().unwrap_or_default();
    writeln!(w, "entries: {}", entries.len())?;
    for e in entries {
        let dt = e.install_date.offset.to_datetime(e.install_date.instant);
        let date = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second());
        writeln!(w, "{date}  {:<10}  {:<36}  {}", e.source, truncate(&e.name, 36), e.version)?;
    }
    Ok(())
}

/// Go's `t.Format(time.RFC3339)`: seconds, no fraction.
pub fn rfc3339(t: &GoTime) -> String {
    let whole = jiff::Timestamp::from_second(t.instant.as_second()).unwrap_or(t.instant);
    GoTime { instant: whole, offset: t.offset }.to_string()
}
