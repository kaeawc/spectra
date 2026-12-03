//! `spectra vmregions <pid>` (`cmd/spectra/vmregions.go`): a process's full `/usr/bin/vmmap`
//! region list, run through `ctx.runner` and aggregated by `spectra_macos::vmregions` by
//! sharing, protection and backing, with RWX (W^X) regions flagged. macOS only.

use std::io::{self, Write};

use spectra_macos::vmregions::{self, Composition};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::inspect::human_size;
use crate::process::truncate;
use crate::vmmap::{combined_output, encode, is_permission, parse_pid, require_darwin};

pub const VMREGIONS_BIN: &str = "/usr/bin/vmmap";

/// What [`crate::api::vmregions`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
    /// The regions to keep, heaviest by dirty size first; 0 keeps all.
    pub top: i64,
}

/// Runs `vmmap <pid>` and aggregates it (Go's `runVmregionsWithIO` after its flags). `Err` is
/// the line Go prints on stderr.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Composition, String> {
    require_darwin(ctx, "vmregions", "vmmap region composition")?;
    let pid = opts.pid;
    let (out, err) = combined_output(ctx, VMREGIONS_BIN, &[pid.to_string()], "vmmap");
    if is_permission(&out) {
        return Err(format!("vmregions: not permitted for PID {pid} — it likely belongs to another user; re-run as root (sudo)"));
    }
    if let Some(e) = err {
        return Err(format!("vmregions failed for PID {pid}: {e}"));
    }
    Ok(vmregions::parse(&out, opts.top))
}

/// The `vmregions` command.
pub const COMMAND: Command = Command::new("vmregions", 430, "Composition by sharing/protection/backing, with RWX (W^X) flagging", run)
    .macos_only("vmmap region composition", "on Linux, read /proc/<pid>/smaps");

/// Go's `runVmregionsWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra vmregions");
    let top = fs.int("top", 8, "Show the top N regions by dirty size (0 for all)");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if top.get() < 0 {
        let _ = writeln!(cli.stderr, "vmregions: --top must be >= 0");
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra vmregions [--top <n>] [--json] <pid>");
        return 2;
    }
    let pid = match parse_pid(fs.arg(0)) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 2;
        }
    };
    let comp = match crate::api::vmregions(cli.ctx, Options { pid, top: top.get() }) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        let _ = encode(cli, &comp);
        return 0;
    }
    let _ = write_vmregions(cli.stdout, pid, &comp);
    0
}

/// Go's `printVmregions`.
pub fn write_vmregions(w: &mut dyn Write, pid: i64, c: &Composition) -> io::Result<()> {
    writeln!(w, "=== vmregions composition (pid {pid}) ===")?;
    writeln!(w, "  resident: {}   dirty: {}", human_size(c.total_resident_bytes), human_size(c.total_dirty_bytes))?;
    writeln!(w, "  shared-resident: {}", human_size(c.shared_resident_bytes))?;
    writeln!(w, "  dirty: file-backed {} | anonymous {}", human_size(c.file_backed_dirty_bytes), human_size(c.anonymous_dirty_bytes))?;
    writeln!(w, "  resident: writable {} | executable {}", human_size(c.writable_resident_bytes), human_size(c.executable_resident_bytes))?;
    if !c.rwx_regions.is_empty() {
        writeln!(w, "  ! {} RWX region(s) (writable + executable — W^X violation):", c.rwx_regions.len())?;
        for r in &c.rwx_regions {
            writeln!(w, "      {} {}-{} {} {}", truncate(&r.kind, 22), r.addr_start, r.addr_end, r.prot, truncate(&r.detail, 30))?;
        }
    }
    writeln!(w, "  top regions by dirty:")?;
    for r in &c.top_dirty {
        writeln!(w, "    {:>10}  {:<22} {} {}", human_size(r.dirty_bytes), truncate(&r.kind, 22), r.prot, truncate(&r.detail, 28))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
