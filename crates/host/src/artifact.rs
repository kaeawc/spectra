//! The lifecycle records of sensitive diagnostic artifacts (Go's `internal/artifact`): heap
//! dumps, JFR recordings, thread dumps, process samples, packet captures and the like, kept in
//! one per-user manifest (`~/.spectra/artifacts.json`) that every command creating one appends
//! to, and the policy the daemon checks before creating one.
//!
//! It lives here, not in the JVM crate, because the network, process-sample and database
//! commands record artifacts too. Writes go through a [`ManifestWriter`]: [`OsWriter`] is the
//! real filesystem (directories with `MkdirAll`, the manifest with Go's atomic rename), and
//! [`MemWriter`] keeps the manifest in memory and logs each write, so tests and replays never
//! touch a real store.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use spectra_base::clock::Clock;
use spectra_base::env::Env;
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson::{self, GoTime};
use spectra_base::gojsondecode::{self, Decoder, Field, Value, match_field};

use crate::goerr;

pub const KIND_HEAP_DUMP: &str = "heap_dump";
pub const KIND_JFR_RECORDING: &str = "jfr";
pub const KIND_THREAD_DUMP: &str = "thread_dump";
pub const KIND_PROCESS_SAMPLE: &str = "process_sample";
pub const KIND_PACKET_CAPTURE: &str = "packet_capture";
pub const KIND_FLAMEGRAPH: &str = "flamegraph";
pub const KIND_CORE_DUMP: &str = "core_dump";
pub const KIND_DB_SAMPLE: &str = "db_sample";

pub const SENSITIVITY_LOW: &str = "low";
pub const SENSITIVITY_MEDIUM: &str = "medium";
pub const SENSITIVITY_MEDIUM_HIGH: &str = "medium-high";
pub const SENSITIVITY_HIGH: &str = "high";
pub const SENSITIVITY_VERY_HIGH: &str = "very-high";

pub const POLICY_CONFIRM: &str = "confirm";
pub const POLICY_DENY: &str = "deny";
pub const POLICY_ALLOW: &str = "allow";

/// `EISDIR`, the same number on macOS and Linux.
const EISDIR: i32 = 21;

const RECORD_FIELDS: &[&str] =
    &["id", "kind", "sensitivity", "source", "command", "path", "cache_kind", "pid", "size_bytes", "created_at", "metadata"];

/// Go's `json.Unmarshal` of the manifest into `[]artifact.Record`, for its error text: the
/// scanner's syntax errors and the first `UnmarshalTypeError`. The records themselves are read
/// by serde afterwards.
fn check_manifest(data: &[u8]) -> Result<(), String> {
    gojsondecode::decode(data, |v| {
        let mut d = Decoder::default();
        match &v {
            Value::Array(items) => {
                // A failing `UnmarshalJSON` (time.Time) aborts the decode with its own error.
                if let Some(abort) = items.iter().find_map(|item| check_record(&mut d, item)) {
                    return Err(abort);
                }
            }
            Value::Null => {}
            other => d.type_error(other.kind(), &Field::default(), "[]artifact.Record"),
        }
        d.first_error.map_or(Ok(()), Err)
    })
}

fn check_record(d: &mut Decoder, v: &Value<'_>) -> Option<String> {
    let kv = match v {
        Value::Object(kv) => kv,
        Value::Null => return None,
        other => {
            d.type_error(other.kind(), &Field::default(), "artifact.Record");
            return None;
        }
    };
    let mut sink = String::new();
    let mut n = 0;
    for (k, val) in kv {
        let Some(name) = match_field(k, RECORD_FIELDS) else { continue };
        let at = Field { strukt: "Record", path: name };
        match name {
            "pid" => d.int(val, &at, "int", &mut n),
            "size_bytes" => d.int(val, &at, "int64", &mut n),
            "created_at" => match val {
                Value::String(_) | Value::Null => {}
                _ => return Some("Time.UnmarshalJSON: input is not a JSON string".to_string()),
            },
            "metadata" => match val {
                Value::Object(entries) => {
                    for (_, entry) in entries {
                        d.string(entry, &at, &mut sink);
                    }
                }
                Value::Null => {}
                other => d.type_error(other.kind(), &at, "map[string]string"),
            },
            _ => d.string(val, &at, &mut sink),
        }
    }
    None
}

/// One artifact Spectra created or learned about (Go's `Record`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub id: String,
    pub kind: String,
    pub sensitivity: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub source: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cache_kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub size_bytes: i64,
    pub created_at: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Whether daemon RPC methods may create sensitive artifacts (Go's `Policy`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub mode: String,
}

impl Policy {
    /// Go's `Normalize`: an empty mode is `confirm`.
    pub fn normalize(&self) -> Policy {
        if self.mode.is_empty() { Policy { mode: POLICY_CONFIRM.into() } } else { self.clone() }
    }

    /// Go's `Validate`.
    pub fn validate(&self) -> Result<(), String> {
        match self.normalize().mode.as_str() {
            POLICY_DENY | POLICY_ALLOW | POLICY_CONFIRM => Ok(()),
            _ => Err(format!("artifact policy {} must be one of: confirm, deny, allow", goerr::quote(&self.mode))),
        }
    }

    /// Go's `Authorize`: whether `rec` may be created, `confirmed` being the caller's
    /// `confirm_sensitive`.
    pub fn authorize(&self, rec: &Record, confirmed: bool) -> Result<(), String> {
        let p = self.normalize();
        match p.mode.as_str() {
            POLICY_DENY => Err(format!("artifact policy denies {} artifacts", rec.kind)),
            POLICY_ALLOW => Ok(()),
            POLICY_CONFIRM if confirmed => Ok(()),
            POLICY_CONFIRM => Err(format!("{} requires confirm_sensitive=true under artifact policy {}", rec.kind, goerr::quote(&p.mode))),
            _ => p.validate(),
        }
    }
}

/// Records artifact metadata (Go's `Recorder`); commands take one so tests substitute a fake.
pub trait Recorder: Send + Sync {
    fn record(&self, rec: Record) -> Result<Record, String>;
}

/// Persists and lists records (Go's `Store`).
pub trait Store: Send + Sync {
    fn append(&self, rec: &Record) -> Result<(), String>;
    fn list(&self) -> Result<Vec<Record>, String>;
}

/// Stamps records with the time, a stable id and the file's size (Go's `Manager`).
pub struct Manager<'a> {
    pub store: &'a dyn Store,
    pub clock: &'a dyn Clock,
    /// Where `path` is sized.
    pub fs: &'a dyn Fs,
}

impl Recorder for Manager<'_> {
    /// Go's `Manager.Record`.
    fn record(&self, mut rec: Record) -> Result<Record, String> {
        if rec.kind.is_empty() {
            return Err("artifact: kind is required".into());
        }
        if rec.sensitivity.is_empty() {
            rec.sensitivity = default_sensitivity(&rec.kind).into();
        }
        if rec.created_at.is_zero() {
            rec.created_at = GoTime::utc(self.clock.now());
        }
        if rec.size_bytes == 0
            && !rec.path.is_empty()
            && let Ok(info) = self.fs.metadata(Path::new(&rec.path))
            && info.file_type != FileType::Dir
        {
            rec.size_bytes = i64::try_from(info.len).unwrap_or(i64::MAX);
        }
        if rec.id.is_empty() {
            rec.id = stable_id(&rec);
        }
        self.store.append(&rec)?;
        Ok(rec)
    }
}

/// Go's `defaultSensitivity`.
pub fn default_sensitivity(kind: &str) -> &'static str {
    match kind {
        KIND_HEAP_DUMP | KIND_CORE_DUMP | KIND_DB_SAMPLE => SENSITIVITY_VERY_HIGH,
        KIND_PACKET_CAPTURE => SENSITIVITY_HIGH,
        KIND_JFR_RECORDING | KIND_THREAD_DUMP | KIND_FLAMEGRAPH => SENSITIVITY_MEDIUM_HIGH,
        _ => SENSITIVITY_MEDIUM,
    }
}

/// Go's `stableID`: `art-` and the first 8 bytes of a SHA-256 over the identifying fields, each
/// NUL-terminated, the time as UTC RFC 3339 with nanoseconds, metadata by key.
pub fn stable_id(rec: &Record) -> String {
    let mut buf = Vec::new();
    let mut write = |s: &str| {
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    };
    let created = GoTime::utc(rec.created_at.instant);
    let created = gojson::to_vec(&created).map(|b| String::from_utf8_lossy(&b).trim_matches('"').to_string()).unwrap_or_default();
    for s in [rec.kind.as_str(), &rec.source, &rec.command, &rec.path, &rec.cache_kind, &rec.pid.to_string(), &created] {
        write(s);
    }
    for (k, v) in &rec.metadata {
        write(k);
        write(v);
    }
    let sum = crate::classify::sha256::sum(&buf);
    let hex: String = sum[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("art-{hex}")
}

/// Go's `DefaultManifestPath`: `$HOME/.spectra/artifacts.json` (`os.UserHomeDir`).
pub fn default_manifest_path(env: &dyn Env) -> Result<String, String> {
    match env.var("HOME") {
        Some(home) if !home.is_empty() => Ok(crate::pressure::gopath::join(&[&home, ".spectra", "artifacts.json"])),
        _ => Err("$HOME is not defined".into()),
    }
}

/// The manifest's two writes: its directory and the file itself.
pub trait ManifestWriter: Send + Sync {
    /// Go's `os.MkdirAll(path, mode)`; `Err` is its `mkdir <path>: <errno>` text.
    fn mkdir_all(&self, path: &str, mode: u32) -> Result<(), String>;
    /// Go's `fsutil.WriteFileAtomic(path, data, mode)`.
    fn write_atomic(&self, path: &str, data: &[u8], mode: u32) -> io::Result<()>;
}

/// The real filesystem.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsWriter;

impl ManifestWriter for OsWriter {
    fn mkdir_all(&self, path: &str, mode: u32) -> Result<(), String> {
        crate::mkdirall::mkdir_all(path, mode)
    }

    fn write_atomic(&self, path: &str, data: &[u8], mode: u32) -> io::Result<()> {
        spectra_base::fsutil::write_file_atomic(Path::new(path), data, mode)
    }
}

/// One manifest write, in order (the `mutations.json` shape uninstall and schedule record).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Write {
    /// `mkdir_all` or `write`.
    pub op: String,
    pub path: String,
    /// Go's `%#o` of the permissions (`0700`).
    pub mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub data: String,
}

/// A manifest kept in memory: reads of the manifest path come back from it, and every write is
/// logged.
#[derive(Debug, Default)]
pub struct MemWriter {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    log: Mutex<Vec<Write>>,
}

impl MemWriter {
    /// The writes so far, in order.
    pub fn writes(&self) -> Vec<Write> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// What was last written to `path`.
    pub fn file(&self, path: &str) -> Option<Vec<u8>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner).get(path).cloned()
    }

    fn push(&self, w: Write) {
        self.log.lock().unwrap_or_else(PoisonError::into_inner).push(w);
    }
}

impl ManifestWriter for MemWriter {
    fn mkdir_all(&self, path: &str, mode: u32) -> Result<(), String> {
        self.push(Write { op: "mkdir_all".into(), path: path.into(), mode: format!("0{mode:o}"), data: String::new() });
        Ok(())
    }

    fn write_atomic(&self, path: &str, data: &[u8], mode: u32) -> io::Result<()> {
        self.push(Write {
            op: "write".into(),
            path: path.into(),
            mode: format!("0{mode:o}"),
            data: String::from_utf8_lossy(data).into_owned(),
        });
        self.files.lock().unwrap_or_else(PoisonError::into_inner).insert(path.into(), data.to_vec());
        Ok(())
    }
}

/// Where a [`JsonStore`] reads the manifest back: the filesystem, or a [`MemWriter`]'s copy.
pub enum Reads<'a> {
    Fs(&'a dyn Fs),
    Mem(&'a MemWriter),
}

/// The manifest as one atomically rewritten JSON file (Go's `JSONStore`).
pub struct JsonStore<'a> {
    pub path: String,
    pub reads: Reads<'a>,
    pub writer: &'a dyn ManifestWriter,
    lock: Mutex<()>,
}

impl<'a> JsonStore<'a> {
    pub fn new(path: impl Into<String>, reads: Reads<'a>, writer: &'a dyn ManifestWriter) -> JsonStore<'a> {
        JsonStore { path: path.into(), reads, writer, lock: Mutex::new(()) }
    }

    /// Go's `readLocked`: no file (or an empty one) is no records.
    fn read(&self) -> Result<Vec<Record>, String> {
        let data = match &self.reads {
            Reads::Mem(m) => m.file(&self.path).unwrap_or_default(),
            Reads::Fs(fs) => match fs.read(Path::new(&self.path)) {
                Ok(d) => d,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => {
                    let op = if e.raw_os_error() == Some(EISDIR) { "read" } else { "open" };
                    return Err(format!("artifact manifest read: {}", goerr::path_error(op, &self.path, &e)));
                }
            },
        };
        if data.is_empty() {
            return Ok(Vec::new());
        }
        check_manifest(&data).map_err(|e| format!("artifact manifest decode: {e}"))?;
        let records: Option<Vec<Record>> = serde_json::from_slice(&data).map_err(|e| format!("artifact manifest decode: {e}"))?;
        Ok(records.unwrap_or_default())
    }

    /// Go's `writeLocked`: the directory (0700), then the records indented with a trailing
    /// newline (0600).
    fn write(&self, records: &[Record]) -> Result<(), String> {
        let dir = crate::pressure::gopath::dir(&self.path);
        self.writer.mkdir_all(&dir, 0o700).map_err(|e| format!("artifact manifest mkdir: {e}"))?;
        let mut data = gojson::to_vec_indent(records).map_err(|e| format!("artifact manifest encode: {e}"))?;
        data.push(b'\n');
        self.writer.write_atomic(&self.path, &data, 0o600).map_err(|e| format!("artifact manifest write: {e}"))
    }
}

impl Store for JsonStore<'_> {
    fn append(&self, rec: &Record) -> Result<(), String> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut records = self.read()?;
        records.push(rec.clone());
        self.write(&records)
    }

    fn list(&self) -> Result<Vec<Record>, String> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.read()
    }
}

/// An in-memory recorder for tests (Go's `FakeRecorder`).
#[derive(Debug, Default)]
pub struct FakeRecorder {
    records: Mutex<Vec<Record>>,
    pub err: Option<String>,
}

impl FakeRecorder {
    /// A copy of what was recorded.
    pub fn snapshot(&self) -> Vec<Record> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl Recorder for FakeRecorder {
    fn record(&self, rec: Record) -> Result<Record, String> {
        if let Some(e) = &self.err {
            return Err(e.clone());
        }
        self.records.lock().unwrap_or_else(PoisonError::into_inner).push(rec.clone());
        Ok(rec)
    }
}

#[cfg(test)]
mod tests;
