//! The frontmost app through `lsappinfo` (macOS), run through the injected [`Runner`] (#1064).
//!
//! `lsappinfo front` prints the front app's ASN (`ASN:0x0-0x1f01f:`), and
//! `lsappinfo info -only <key> <ASN>` prints one `"Key"=value` line for it (`"pid"=123`,
//! `"CFBundleIdentifier"="com.apple.Safari"`). Unlike AppKit's `frontmostApplication`, which
//! refreshes only on the main run loop, each call asks LaunchServices afresh, so a long-lived
//! process that never spins a run loop still sees focus move.

use std::fmt;
use std::time::Duration;

use spectra_base::proc::{Cmd, RunError, Runner};

use super::FocusedApp;

/// The program, found on `PATH` (`/usr/bin/lsappinfo`).
pub const PROGRAM: &str = "lsappinfo";

/// How long one `lsappinfo` call may take.
pub const TIMEOUT: Duration = Duration::from_millis(800);

/// Why `lsappinfo` gave no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// It could not be started: not installed, or not macOS. Asking again will not help.
    Missing(String),
    /// It ran but failed, timed out, or printed something unrecognized (no GUI session, ssh).
    Failed(String),
}

impl Error {
    pub fn is_missing(&self) -> bool {
        matches!(self, Error::Missing(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Missing(e) | Error::Failed(e) => f.write_str(e),
        }
    }
}

fn query(runner: &dyn Runner, args: &[&str]) -> Result<String, Error> {
    let cmd = Cmd::new(PROGRAM, args.iter().copied()).timeout(TIMEOUT);
    match runner.run(&cmd) {
        Err(e @ RunError::Spawn { .. }) => Err(Error::Missing(e.to_string())),
        Err(e) => Err(Error::Failed(e.to_string())),
        Ok(o) if o.exit_code != 0 => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            Err(Error::Failed(format!("{} exited {}: {}", cmd.display(), o.exit_code, stderr.trim())))
        }
        Ok(o) => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
    }
}

/// Whether `s` is a non-empty run of hex digits.
fn hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The ASN in `lsappinfo front`'s output, normalized to `ASN:0x<hi>-0x<lo>:` (some releases
/// print the low half without its `0x`, which `info` then rejects). `None` when there is none.
pub fn parse_asn(stdout: &str) -> Option<String> {
    let token = stdout.split_whitespace().find(|t| t.starts_with("ASN:"))?;
    let body = token.strip_prefix("ASN:")?.trim_end_matches(':');
    let (hi, lo) = body.split_once('-')?;
    let strip = |s: &'static str, v: &str| -> Option<String> {
        let v = v.strip_prefix(s).unwrap_or(v);
        hex(v).then(|| v.to_string())
    };
    Some(format!("ASN:0x{}-0x{}:", strip("0x", hi)?, strip("0x", lo)?))
}

/// The value of the first `"Key"=value` line, unquoted; `None` when there is none or it is
/// `NULL` (the key has no value for this app).
pub fn parse_value(stdout: &str) -> Option<String> {
    let value = stdout.lines().find_map(|l| l.split_once('=').map(|(_, v)| v.trim()))?;
    let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
    let null = value.trim_matches(|c: char| c == '[' || c == ']' || c.is_whitespace()) == "NULL";
    (!value.is_empty() && !null).then(|| value.to_string())
}

/// The front app's ASN; `Ok(None)` when no app is in front.
pub fn front(runner: &dyn Runner) -> Result<Option<String>, Error> {
    let out = query(runner, &["front"])?;
    if let Some(asn) = parse_asn(&out) {
        return Ok(Some(asn));
    }
    match out.trim_matches(|c: char| c == '[' || c == ']' || c.is_whitespace()) {
        "" | "NULL" => Ok(None),
        _ => Err(Error::Failed(format!("{PROGRAM} front: unrecognized output {:?}", out.trim()))),
    }
}

fn item(runner: &dyn Runner, key: &str, asn: &str) -> Result<Option<String>, Error> {
    query(runner, &["info", "-only", key, asn]).map(|out| parse_value(&out))
}

/// The app `asn` names. `Ok(None)` when it has no pid (it quit, or the output was not a pid);
/// the bundle id, name and path are empty when `lsappinfo` has none.
pub fn describe(runner: &dyn Runner, asn: &str) -> Result<Option<FocusedApp>, Error> {
    let Some(pid) = item(runner, "pid", asn)?.and_then(|p| p.parse::<i64>().ok()).filter(|&p| p > 0) else {
        return Ok(None);
    };
    let text = |key| item(runner, key, asn).ok().flatten().unwrap_or_default();
    let mut path = text("bundlepath");
    if path.is_empty() {
        path = text("executablepath");
    }
    Ok(Some(FocusedApp { pid, bundle_id: text("bundleid"), name: text("name"), path }))
}

/// The frontmost app now: [`front`], then [`describe`].
pub fn frontmost(runner: &dyn Runner) -> Result<Option<FocusedApp>, Error> {
    match front(runner)? {
        Some(asn) => describe(runner, &asn),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests;
