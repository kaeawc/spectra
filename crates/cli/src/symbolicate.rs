//! `spectra symbolicate` (`cmd/spectra/symbolicate.go`): raw addresses, from the arguments or
//! standard input, resolved against a binary or dSYM with `atos` through `ctx.runner`
//! (`spectra_macos::symbolicate`). macOS only; the dispatch gate answers elsewhere.

use std::io::{self, BufRead, Write};

use spectra_macos::symbolicate::{self as sym, Request, Result as SymResult};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

const USAGE: &str = "usage: spectra symbolicate -o <binary-or-dSYM> -l <load-address> [--arch <arch>] [--json] <addr>...";

/// Go's `symbolicate.Symbolicate` with `symbolicate.HostRunner` (Go's `proc.Output`).
pub fn collect(ctx: &Ctx, req: &Request) -> Result<SymResult, String> {
    sym::symbolicate(req, &|args| sym::go_output(ctx.runner.as_ref(), "atos", args, None))
}

/// Go's `readAddresses`: the non-blank lines of `r`, trimmed. Like `bufio.Scanner`, it stops at
/// a line too long for its 64 KiB buffer or a read error.
pub fn read_addresses(r: &mut dyn io::Read) -> Vec<String> {
    const MAX_TOKEN: usize = 64 * 1024;
    let mut out = Vec::new();
    let mut reader = io::BufReader::new(r);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let body = line.strip_suffix(b"\n").unwrap_or(&line);
        if body.len() >= MAX_TOKEN {
            break;
        }
        let text = String::from_utf8_lossy(body);
        let t = text.trim();
        if !t.is_empty() {
            out.push(t.to_string());
        }
    }
    out
}

/// The `symbolicate` command.
pub const COMMAND: Command = Command::new("symbolicate", 400, "Resolve raw stack addresses to symbol + file:line via atos", run)
    .macos_only(spectra_macos::symbolicate::FEATURE, "");

/// Go's `runSymbolicateWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra symbolicate");
    let binary = fs.string("o", "", "Path to the Mach-O image or its .dSYM (required)");
    let load = fs.string("l", "", "Load address of the image, e.g. 0x1049f4000 (required)");
    let arch = fs.string("arch", "", "Architecture slice of a universal binary, e.g. arm64");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if binary.get().is_empty() || load.get().is_empty() {
        let _ = writeln!(cli.stderr, "{USAGE}");
        return 2;
    }
    let mut addresses = fs.args().to_vec();
    if addresses.is_empty() {
        addresses = read_addresses(&mut cli.ctx.stdin.reader());
    }
    if addresses.is_empty() {
        let _ = writeln!(cli.stderr, "symbolicate: no addresses given (pass them as arguments or on stdin)");
        return 2;
    }
    let req = Request { binary: binary.get(), load_address: load.get(), arch: arch.get(), addresses, full_path: false };
    let result = match crate::api::symbolicate(cli.ctx, req) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        crate::web::encode_json(cli, &result);
        return 0;
    }
    let _ = write_result(cli.stdout, &result);
    0
}

/// Go's `printSymbolicateResult`.
pub fn write_result(w: &mut dyn Write, r: &SymResult) -> io::Result<()> {
    write!(w, "symbolicate {} @ {}", r.binary, r.load_address)?;
    if !r.arch.is_empty() {
        write!(w, " ({})", r.arch)?;
    }
    writeln!(w)?;
    for f in &r.frames {
        if !f.resolved {
            writeln!(w, "  {}  <unresolved>", f.address)?;
            continue;
        }
        let mut line = format!("  {}  {}", f.address, f.symbol);
        if !f.location.is_empty() {
            line.push_str(&format!("  ({})", f.location));
        }
        writeln!(w, "{line}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
