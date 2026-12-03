//! `spectra vmmap <pid>` (`cmd/spectra/vmmap.go`): a process's memory composition by region type
//! from `/usr/bin/vmmap --summary`, run through `ctx.runner` and parsed by
//! `spectra_macos::vmmap`. macOS only; the dispatch gate answers elsewhere.
//!
//! Go runs the tool with `CombinedOutput`; through the Runner its output is stdout then stderr,
//! which every parser here reads line by line and searches without regard to order.

use std::io::{self, Write};

use spectra_base::gojson::Encoder;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::Cmd;
use spectra_macos::vmmap::{self, Summary};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};
use crate::inspect::human_size;
use crate::process::truncate;

pub const VMMAP_BIN: &str = "/usr/bin/vmmap";

/// What [`crate::api::vmmap`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
    /// The region types to keep, heaviest by dirty size first; 0 keeps all.
    pub top: i64,
}

/// Go's `exec.Command(name, args...).CombinedOutput()` wrapped as the command's runner does
/// (`fmt.Errorf("<label>: %w", err)`): the output, and the error text when it failed to start
/// or exited non-zero.
pub fn combined_output(ctx: &Ctx, name: &str, args: &[String], label: &str) -> (String, Option<String>) {
    let cmd = Cmd::new(name, args.iter().map(String::as_str));
    match ctx.runner.run(&cmd) {
        Err(e) => (String::new(), Some(format!("{label}: {}", spectra_macos::xpcattr::go_run_error(name, &e)))),
        Ok(out) => {
            let mut all = out.stdout;
            all.extend_from_slice(&out.stderr);
            let err = (out.exit_code != 0).then(|| {
                let text = if out.exit_code < 0 { "signal: killed".to_string() } else { format!("exit status {}", out.exit_code) };
                format!("{label}: {text}")
            });
            (spectra_macos::xattrinspect::go_string(&all), err)
        }
    }
}

/// `Err` off macOS, with Go's unsupported text for `command`.
pub fn require_darwin(ctx: &Ctx, command: &str, feature: &str) -> Result<(), String> {
    match ctx.os.resolve() {
        Kind::Darwin => Ok(()),
        os => Err(format!("spectra {command}: {}", Unsupported::new(feature, os))),
    }
}

/// Go's `isVmmapPermission` (and `isVmregionsPermission`, the same test).
pub fn is_permission(out: &str) -> bool {
    let l = spectra_macos::gostrings::go_to_lower(out);
    ["not permitted", "unable to access", "resource must be", "only root"].iter().any(|p| l.contains(p))
}

/// Runs `vmmap --summary <pid>` and parses it (Go's `runVmmapWithIO` after its flags). `Err` is
/// the line Go prints on stderr: the root hint for a permission failure, else the tool's error.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Summary, String> {
    require_darwin(ctx, "vmmap", "vmmap memory composition")?;
    let pid = opts.pid;
    let (out, err) = combined_output(ctx, VMMAP_BIN, &["--summary".into(), pid.to_string()], "vmmap --summary");
    if is_permission(&out) {
        return Err(format!("vmmap: not permitted for PID {pid} — it likely belongs to another user; re-run as root (sudo)"));
    }
    if let Some(e) = err {
        return Err(format!("vmmap failed for PID {pid}: {e}"));
    }
    Ok(vmmap::parse(&out, opts.top))
}

/// Go's `strconv.Atoi` PID check shared by these commands: `Err` is Go's line.
pub fn parse_pid(raw: &str) -> Result<i64, String> {
    match spectra_host::goerr::parse_int(raw) {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(format!("invalid PID {}", goconv::quote(raw))),
    }
}

/// Go's `enc.Encode` with `SetIndent("", "  ")`.
pub fn encode(cli: &mut Cli<'_>, value: &impl serde::Serialize) -> i32 {
    if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, value) {
        let _ = writeln!(cli.stderr, "{e}");
        return 1;
    }
    0
}

/// The `vmmap` command.
pub const COMMAND: Command = Command::new("vmmap", 420, "Summarize a process's memory composition by region (dirty/resident/swapped)", run)
    .macos_only(
        "vmmap memory composition",
        "on Linux, read /proc/<pid>/smaps_rollup; `spectra procdiag <pid>` covers cgroup memory limits",
    );

/// Go's `runVmmapWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra vmmap");
    let top = fs.int("top", 8, "Show the top N region types by dirty size (0 for all)");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if top.get() < 0 {
        let _ = writeln!(cli.stderr, "vmmap: --top must be >= 0 (0 means all regions)");
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra vmmap [--top <n>] [--json] <pid>");
        return 2;
    }
    let pid = match parse_pid(fs.arg(0)) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 2;
        }
    };
    let summary = match crate::api::vmmap(cli.ctx, Options { pid, top: top.get() }) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        let _ = encode(cli, &summary);
        return 0;
    }
    let _ = write_vmmap(cli.stdout, pid, &summary);
    0
}

/// Go's `printVmmap`.
pub fn write_vmmap(w: &mut dyn Write, pid: i64, s: &Summary) -> io::Result<()> {
    writeln!(w, "=== vmmap composition (pid {pid}) ===")?;
    write!(w, "footprint: {}", human_size(s.footprint_bytes))?;
    if s.footprint_peak_bytes > 0 {
        write!(w, " (peak {})", human_size(s.footprint_peak_bytes))?;
    }
    writeln!(w)?;
    let row = |w: &mut dyn Write, name: &str, v: [i64; 4]| {
        writeln!(w, "  {name:<30} {:>10} {:>10} {:>10} {:>10}", human_size(v[0]), human_size(v[1]), human_size(v[2]), human_size(v[3]))
    };
    writeln!(w, "  {:<30} {:>10} {:>10} {:>10} {:>10}", "REGION", "VIRTUAL", "RESIDENT", "DIRTY", "SWAPPED")?;
    for r in &s.regions {
        row(w, &truncate(&r.kind, 30), [r.virtual_bytes, r.resident_bytes, r.dirty_bytes, r.swapped_bytes])?;
    }
    row(w, "TOTAL", [s.total_virtual_bytes, s.total_resident_bytes, s.total_dirty_bytes, s.total_swapped_bytes])
}

#[cfg(test)]
mod tests;
