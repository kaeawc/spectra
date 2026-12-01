//! The fuse configuration Electron bakes into its framework binary (Go's `internal/electronfuse`).
//!
//! Fuses are build-time security toggles (RunAsNode, Node CLI inspect arguments, asar integrity
//! validation, ...), encoded as a sentinel string, a version byte, a fuse-count byte and one
//! ASCII status byte per fuse (`'0'` disabled, `'1'` enabled, anything else removed). A dangerous
//! fuse left enabled turns a signed app into a local code-injection surface. This module decodes
//! the wire from bytes and assesses it; it never runs anything.

use serde::{Serialize, Serializer};

/// What precedes the fuse wire in the Electron Framework binary.
pub const SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";

/// Why the wire could not be decoded; `Display` is Go's text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Go's `ErrNoSentinel`: not an Electron binary, or a build without the fuse sentinel.
    NoSentinel,
    Truncated,
    CountExceedsData(usize),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoSentinel => f.write_str("electronfuse: fuse sentinel not found"),
            Error::Truncated => f.write_str("electronfuse: truncated wire after sentinel"),
            Error::CountExceedsData(n) => write!(f, "electronfuse: fuse count {n} exceeds data"),
        }
    }
}

impl std::error::Error for Error {}

/// One fuse's decoded state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Disabled,
    Enabled,
    Removed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Disabled => "disabled",
            Status::Enabled => "enabled",
            Status::Removed => "removed",
        }
    }
}

/// One decoded fuse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Fuse {
    pub index: i64,
    pub name: String,
    pub status: Status,
}

/// The decoded wire. A wire of no fuses is Go's nil slice, `null`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Config {
    pub version: i64,
    #[serde(serialize_with = "nil_if_empty")]
    pub fuses: Vec<Fuse>,
}

fn nil_if_empty<S: Serializer>(v: &Vec<Fuse>, s: S) -> Result<S::Ok, S::Error> {
    if v.is_empty() { s.serialize_none() } else { v.serialize(s) }
}

/// The schema-v1 fuse names in wire order (Electron's fuse ABI); later indices are `Fuse<N>`.
const V1_NAMES: &[&str] = &[
    "RunAsNode",
    "EnableCookieEncryption",
    "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments",
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "LoadBrowserProcessSpecificV8Snapshot",
    "GrantFileProtocolExtraPrivileges",
];

/// Go's `Parse`: the fuse wire after the first sentinel in `data`.
pub fn parse(data: &[u8]) -> Result<Config, Error> {
    let i = data.windows(SENTINEL.len()).position(|w| w == SENTINEL).ok_or(Error::NoSentinel)?;
    let p = i + SENTINEL.len();
    if p + 2 > data.len() {
        return Err(Error::Truncated);
    }
    let version = i64::from(data[p]);
    let count = usize::from(data[p + 1]);
    let start = p + 2;
    if start + count > data.len() {
        return Err(Error::CountExceedsData(count));
    }
    let fuses =
        (0..count).map(|idx| Fuse { index: idx as i64, name: fuse_name(idx), status: status_from_byte(data[start + idx]) }).collect();
    Ok(Config { version, fuses })
}

fn fuse_name(idx: usize) -> String {
    V1_NAMES.get(idx).map_or_else(|| format!("Fuse{idx}"), |n| (*n).to_string())
}

/// Go's `statusFromByte`.
pub fn status_from_byte(b: u8) -> Status {
    match b {
        b'0' => Status::Disabled,
        b'1' => Status::Enabled,
        _ => Status::Removed,
    }
}

/// One security observation about a fuse configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub fuse: String,
    /// `critical`, `warn` or `info`.
    pub severity: String,
    pub message: String,
}

impl Config {
    /// Go's `Get`: the status of the first fuse named `name`.
    pub fn get(&self, name: &str) -> Option<Status> {
        self.fuses.iter().find(|f| f.name == name).map(|f| f.status)
    }

    /// Go's `Audit`: the configuration's local code-injection risks.
    pub fn audit(&self) -> Vec<Finding> {
        let is = |name: &str, s: Status| self.get(name) == Some(s);
        let checks: [(&str, Status, &str, &str); 5] = [
            (
                "RunAsNode",
                Status::Enabled,
                "critical",
                "RunAsNode is enabled — any local process can set ELECTRON_RUN_AS_NODE and execute arbitrary JavaScript as this signed app.",
            ),
            (
                "EnableNodeCliInspectArguments",
                Status::Enabled,
                "warn",
                "Node CLI --inspect arguments are honored — a local process can attach a debugger and run code in the app's context.",
            ),
            (
                "EnableNodeOptionsEnvironmentVariable",
                Status::Enabled,
                "warn",
                "NODE_OPTIONS is honored — a local process can inject Node flags or preload modules into the app.",
            ),
            (
                "EnableEmbeddedAsarIntegrityValidation",
                Status::Disabled,
                "warn",
                "Embedded asar integrity validation is off — the app.asar payload can be swapped without detection.",
            ),
            (
                "OnlyLoadAppFromAsar",
                Status::Disabled,
                "info",
                "OnlyLoadAppFromAsar is off — the app may load code from an unpacked directory, not just the signed asar.",
            ),
        ];
        checks
            .iter()
            .filter(|(name, status, _, _)| is(name, *status))
            .map(|(name, _, severity, message)| Finding {
                fuse: (*name).to_string(),
                severity: (*severity).to_string(),
                message: (*message).to_string(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
