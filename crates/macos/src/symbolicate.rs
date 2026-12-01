//! Raw stack addresses resolved to symbol and `file:line` with macOS `atos` (Go's
//! `internal/symbolicate`). `atos` runs through the caller's runner, so the parsing runs against
//! recorded answers on any host. It reads only.

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde::Serialize;
use spectra_base::gojson;
use spectra_base::proc::{Cmd, RunError, Runner};

/// Names atos symbolication in unsupported-platform errors.
pub const FEATURE: &str = "atos symbolication";

/// What to symbolicate (Go's `Request`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    /// The Mach-O image or its `.dSYM`.
    pub binary: String,
    /// Where `binary` was loaded (hex, e.g. `0x1049f4000`).
    pub load_address: String,
    /// A slice of a universal binary (e.g. `arm64`), or empty.
    pub arch: String,
    pub addresses: Vec<String>,
    /// Asks atos for absolute source paths instead of base names.
    pub full_path: bool,
}

/// One resolved (or unresolved) address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Frame {
    pub address: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub symbol: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub location: String,
    pub raw: String,
    pub resolved: bool,
}

/// The symbolication of a whole request. `frames` is never Go's nil slice: it has one entry per
/// address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Result {
    pub binary: String,
    pub load_address: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub arch: String,
    pub frames: Vec<Frame>,
}

/// Runs `atos <args>` and returns its stdout; the error is Go's text.
pub type AtosRunner<'a> = &'a dyn Fn(&[String]) -> std::result::Result<Vec<u8>, String>;

/// Go's `proc.Output` over `runner`: stdout, or Go's error text (`<cmd> exited N: <stderr>` on a
/// non-zero exit, the exec error otherwise). `timeout` is the context deadline Go gives the call.
pub fn go_output(runner: &dyn Runner, name: &str, args: &[String], timeout: Option<Duration>) -> std::result::Result<Vec<u8>, String> {
    let mut cmd = Cmd::new(name, args.iter().cloned());
    cmd.timeout = timeout;
    match runner.run(&cmd) {
        Ok(out) if out.exit_code == 0 => Ok(out.stdout),
        Ok(out) => {
            Err(RunError::Exit { cmd: cmd.display(), code: out.exit_code, stderr: String::from_utf8_lossy(&out.stderr).trim().to_string() }
                .to_string())
        }
        Err(e) => Err(crate::xpcattr::go_run_error(name, &e)),
    }
}

// Go's `\d` and `\s` are ASCII; the regex crate's are Unicode, so they are spelled out.
static LOCATION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(([^()]+:[0-9]+)\)[\t\n\f\r ]*$").expect("location pattern"));
static IN_IMAGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\t\n\f\r ]*\(in [^)]*\)").expect("in-image pattern"));

/// Go's `Symbolicate`: `req.addresses` resolved against `req.binary` with atos (through `run`),
/// one frame per address, in order.
pub fn symbolicate(req: &Request, run: AtosRunner<'_>) -> std::result::Result<Result, String> {
    if req.binary.is_empty() {
        return Err("symbolicate: a binary or dSYM path is required".into());
    }
    if req.load_address.is_empty() {
        return Err("symbolicate: a load address is required".into());
    }
    if !is_hex_address(&req.load_address) {
        return Err(format!(
            "symbolicate: invalid load address {} (want a hex value like 0x10a400000)",
            spectra_host::goerr::quote(&req.load_address)
        ));
    }
    if req.addresses.is_empty() {
        return Err("symbolicate: at least one address is required".into());
    }
    let mut args = vec!["-o".to_string(), req.binary.clone(), "-l".into(), req.load_address.clone()];
    if !req.arch.is_empty() {
        args.extend(["-arch".to_string(), req.arch.clone()]);
    }
    if req.full_path {
        args.push("-fullPath".into());
    }
    args.extend(req.addresses.iter().cloned());
    let out = run(&args).map_err(|e| format!("symbolicate: atos failed: {e}"))?;
    Ok(Result {
        binary: req.binary.clone(),
        load_address: req.load_address.clone(),
        arch: req.arch.clone(),
        frames: parse_frames(&req.addresses, &String::from_utf8_lossy(&out)),
    })
}

/// Go's `parseFrames`: each address paired with atos's line for it; atos prints exactly one line
/// per address, so blank lines stay as unresolved placeholders.
fn parse_frames(addresses: &[String], out: &str) -> Vec<Frame> {
    let lines = atos_lines(out);
    addresses
        .iter()
        .enumerate()
        .map(|(i, addr)| {
            let mut f = Frame { address: addr.clone(), ..Frame::default() };
            if let Some(line) = lines.get(i) {
                f.raw = (*line).to_string();
                (f.symbol, f.location, f.resolved) = parse_line(addr, line);
            }
            f
        })
        .collect()
}

/// Go's `parseLine`: a symbol and a `file:line` location; atos echoes the address back when it
/// cannot resolve it.
fn parse_line(addr: &str, line: &str) -> (String, String, bool) {
    let mut line = line.trim().to_string();
    if line.is_empty() || line == addr {
        return (String::new(), String::new(), false);
    }
    let mut location = String::new();
    if let Some(m) = LOCATION.captures(&line) {
        location = m[1].to_string();
        line = LOCATION.replace_all(&line, "").trim().to_string();
    }
    let symbol = IN_IMAGE.replace_all(&line, "").trim().to_string();
    let resolved = !symbol.is_empty() || !location.is_empty();
    (symbol, location, resolved)
}

/// Go's `atosLines`: only the trailing newline is dropped, so a blank line for one address does
/// not shift the later ones.
fn atos_lines(s: &str) -> Vec<&str> {
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.is_empty() {
        return Vec::new();
    }
    s.split('\n').collect()
}

/// Go's `IsHexAddress`: hex digits with an optional `0x` (surrounding space ignored).
pub fn is_hex_address(s: &str) -> bool {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    let s = s.strip_prefix("0X").unwrap_or(s);
    crate::binaryimages::parse_hex(s).is_some()
}

#[cfg(test)]
mod tests;
