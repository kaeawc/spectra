//! `spectra malloc-history <pid>` (`cmd/spectra/malloc_history.go`): the heaviest allocation
//! sites, or one address's ALLOC/FREE backtraces, from `/usr/bin/malloc_history` run through
//! `ctx.runner` (under `/usr/bin/sudo` with `--sudo`) and parsed by
//! `spectra_macos::mallochistory`. The target must run with MallocStackLogging. macOS only.

use std::io::{self, Write};

use serde::Serialize;
use spectra_base::gojson;
use spectra_macos::mallochistory::{self, AllocSite, Backtrace};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};
use crate::inspect::human_size;
use crate::process::truncate;
use crate::vmmap::{combined_output, encode, parse_pid, require_darwin};

pub const MALLOC_HISTORY_BIN: &str = "/usr/bin/malloc_history";
pub const MALLOC_SUDO_BIN: &str = "/usr/bin/sudo";

/// What [`crate::api::malloc_history`] reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
    /// A heap address (hex) to report the backtraces of; empty reports the top sites.
    pub address: String,
    /// The allocation sites to keep, heaviest first; 0 keeps all.
    pub top: i64,
    /// Prepend `/usr/bin/sudo` (needed for another user's process).
    pub sudo: bool,
}

/// The command's JSON (Go's `mallocHistoryResult`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub address: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sites: Vec<AllocSite>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub traces: Vec<Backtrace>,
}

/// Go's `isHexAddr`: hex digits after an optional `0x` then `0X`, fitting 64 bits.
pub fn is_hex_addr(s: &str) -> bool {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let s = s.strip_prefix("0X").unwrap_or(s);
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()) && u64::from_str_radix(s, 16).is_ok()
}

/// The command Go runs: `malloc_history <pid> <address|-allBySize>`, under sudo when asked.
pub fn command(opts: &Options) -> (&'static str, Vec<String>) {
    let mode = if opts.address.is_empty() { "-allBySize".to_string() } else { opts.address.clone() };
    let args = vec![opts.pid.to_string(), mode];
    if opts.sudo {
        return (MALLOC_SUDO_BIN, std::iter::once(MALLOC_HISTORY_BIN.to_string()).chain(args).collect());
    }
    (MALLOC_HISTORY_BIN, args)
}

/// Runs malloc_history and parses it (Go's `runMallocHistoryWithIO` after its flags). `Err` is
/// the line Go prints on stderr: the MallocStackLogging precondition, or the tool's error.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, String> {
    require_darwin(ctx, "malloc-history", "malloc stack logging")?;
    let pid = opts.pid;
    let (name, args) = command(opts);
    let (out, err) = combined_output(ctx, name, &args, "malloc_history");
    if mallochistory::stack_logging_disabled(&out) {
        return Err(format!(
            "malloc-history: PID {pid} has no malloc stack logging — relaunch the target with MallocStackLogging=1 in its environment"
        ));
    }
    if let Some(e) = err {
        return Err(format!("malloc-history failed for PID {pid}: {e}"));
    }
    let mut report = Report { pid, address: opts.address.clone(), ..Report::default() };
    if opts.address.is_empty() {
        report.sites = mallochistory::parse_all_by_size(&out, opts.top);
    } else {
        report.traces = mallochistory::parse_address(&out);
    }
    Ok(report)
}

/// The `malloc-history` command.
pub const COMMAND: Command = Command::new("malloc-history", 490, "Attribute allocations to call stacks (requires MallocStackLogging)", run)
    .macos_only("malloc stack logging", "");

/// Go's `runMallocHistoryWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra malloc-history");
    let address = fs.string("address", "", "Report the allocation backtrace for this heap address (hex)");
    let top = fs.int("top", 10, "Show the top N allocation sites by bytes (0 for all)");
    let sudo = fs.bool("sudo", false, "Prepend sudo (malloc_history needs root for another user's process)");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if top.get() < 0 {
        let _ = writeln!(cli.stderr, "malloc-history: --top must be >= 0");
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra malloc-history [--address <hex>] [--top <n>] [--sudo] [--json] <pid>");
        return 2;
    }
    let pid = match parse_pid(fs.arg(0)) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 2;
        }
    };
    let address = address.get();
    if !address.is_empty() && !is_hex_addr(&address) {
        let _ = writeln!(cli.stderr, "malloc-history: invalid address {} (want hex like 0x600000abcdef)", goconv::quote(&address));
        return 2;
    }
    let report = match crate::api::malloc_history(cli.ctx, Options { pid, address, top: top.get(), sudo: sudo.get() }) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        let _ = encode(cli, &report);
        return 0;
    }
    let _ = write_report(cli.stdout, &report);
    0
}

/// Go's `printMallocHistory`.
pub fn write_report(w: &mut dyn Write, r: &Report) -> io::Result<()> {
    if !r.address.is_empty() {
        writeln!(w, "=== malloc-history pid {} @ {} ===", r.pid, r.address)?;
        if r.traces.is_empty() {
            writeln!(w, "  (no backtraces for this address)")?;
        }
        for t in &r.traces {
            writeln!(w, "  {}: {}", t.kind, t.frames.join(" ← "))?;
        }
        return Ok(());
    }
    writeln!(w, "=== malloc-history pid {} — top allocation sites ===", r.pid)?;
    if r.sites.is_empty() {
        writeln!(w, "  (no allocation sites parsed)")?;
    }
    for s in &r.sites {
        let leaf = s.stack.last().map_or("", String::as_str);
        writeln!(w, "  {} in {} calls  {}", human_size(s.bytes), s.calls, truncate(leaf, 64))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
