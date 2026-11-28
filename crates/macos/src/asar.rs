//! The header of an Electron `app.asar` archive, read without extracting it (Go's
//! `internal/asar`).
//!
//! An asar file begins with a Chromium "pickle" header: four little-endian `u32` fields, the last
//! the length of a JSON directory that lists every logical file with its size and (in modern
//! archives) a SHA-256 integrity hash. [`parse_file`] reads that directory into a flat file
//! inventory, through [`Fs`], so two versions of an app can be diffed; it reads header bytes only.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use spectra_base::fs::Fs;
use spectra_base::gojson;

use crate::gojsondecode::{self, Decoder, Field, Value, child_path, match_field};

/// The JSON directory size accepted, a guard against a corrupt or hostile length field.
pub const MAX_HEADER_BYTES: u32 = 128 << 20;

/// One logical file inside an archive.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FileEntry {
    pub path: String,
    pub size: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sha256: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub unpacked: bool,
}

/// The file inventory of a header, sorted by path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Archive {
    pub files: Vec<FileEntry>,
}

/// The file-level difference between two archives.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Diff {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub added: Vec<FileEntry>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub removed: Vec<FileEntry>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub changed: Vec<FileEntry>,
}

impl Diff {
    /// Whether the two archives are identical at the file level.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// Go's `ParseFile`: the header of the archive at `path`, reading only its bytes. The error is
/// Go's text (`open <path>: ...` when it cannot be opened).
pub fn parse_file(fs: &dyn Fs, path: &str) -> Result<Archive, String> {
    let mut prefix = [0u8; 16];
    read_full(fs, path, 0, &mut prefix).map_err(|e| match e {
        ReadError::Open(e) => e,
        ReadError::Short(e) => format!("asar: read header prefix: {e}"),
    })?;
    let json_len = header_len(&prefix)?;
    let mut json = vec![0u8; json_len as usize];
    read_full(fs, path, 16, &mut json).map_err(|e| match e {
        ReadError::Open(e) | ReadError::Short(e) => format!("asar: read header json: {e}"),
    })?;
    parse_header_json(&json)
}

/// Go's `Parse`: the header of an archive held in memory.
pub fn parse(data: &[u8]) -> Result<Archive, String> {
    if data.len() < 16 {
        return Err(format!("asar: too short ({} bytes)", data.len()));
    }
    let json_len = header_len(&data[..16])?;
    if 16 + json_len as usize > data.len() {
        return Err(format!("asar: header size {json_len} exceeds data ({} bytes)", data.len()));
    }
    parse_header_json(&data[16..16 + json_len as usize])
}

fn header_len(prefix: &[u8]) -> Result<u32, String> {
    let json_len = u32::from_le_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]);
    if json_len == 0 || json_len > MAX_HEADER_BYTES {
        return Err(format!("asar: implausible header size {json_len}"));
    }
    Ok(json_len)
}

enum ReadError {
    /// The file could not be opened (Go's `os.Open` error).
    Open(String),
    /// `io.ReadFull`'s `EOF` or `unexpected EOF`, or a read error.
    Short(String),
}

/// Go's `io.ReadFull` at `offset`: `EOF` when nothing was read, `unexpected EOF` when part was.
fn read_full(fs: &dyn Fs, path: &str, offset: u64, buf: &mut [u8]) -> Result<(), ReadError> {
    let n = fs.read_at(Path::new(path), offset, buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidInput {
            // Go opens a directory and fails reading it.
            ReadError::Short(format!("read {path}: is a directory"))
        } else {
            ReadError::Open(crate::detect::path_error("open", path, &e))
        }
    })?;
    match n {
        n if n == buf.len() => Ok(()),
        0 => Err(ReadError::Short("EOF".to_string())),
        _ => Err(ReadError::Short("unexpected EOF".to_string())),
    }
}

/// Go's `rawNode`: a file has a size, a directory has files.
#[derive(Default)]
struct RawNode {
    size: Option<i64>,
    unpacked: bool,
    integrity: Option<RawIntegrity>,
    files: Option<BTreeMap<String, RawNode>>,
}

#[derive(Default)]
struct RawIntegrity {
    hash: String,
}

const HEADER_FIELDS: &[&str] = &["files"];
const NODE_FIELDS: &[&str] = &["size", "offset", "unpacked", "integrity", "files"];
const INTEGRITY_FIELDS: &[&str] = &["algorithm", "hash"];

fn parse_header_json(json: &[u8]) -> Result<Archive, String> {
    let files = gojsondecode::decode(json, |v| {
        let mut d = Decoder::default();
        let mut files = None;
        header(&mut d, &v, &mut files);
        match d.first_error {
            Some(e) => Err(e),
            None => {
                let mut a = Archive::default();
                walk("", files.as_ref(), &mut a);
                Ok(a)
            }
        }
    })
    .map_err(|e| format!("asar: parse header json: {e}"))?;
    let mut files = files;
    files.files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn header(d: &mut Decoder, v: &Value<'_>, files: &mut Option<BTreeMap<String, RawNode>>) {
    match v {
        Value::Object(kv) => {
            for (k, val) in kv {
                if match_field(k, HEADER_FIELDS).is_some() {
                    files_map(d, val, &Field { strukt: "rawHeader", path: "files" }, files);
                }
            }
        }
        Value::Null => {}
        other => d.type_error(other.kind(), &Field::default(), "asar.rawHeader"),
    }
}

/// A `map[string]rawNode` field: entries are added to the map (a repeated key replaces the
/// entry), `null` clears it.
fn files_map(d: &mut Decoder, v: &Value<'_>, ctx: &Field<'_>, dst: &mut Option<BTreeMap<String, RawNode>>) {
    match v {
        Value::Object(kv) => {
            let m = dst.get_or_insert_with(BTreeMap::new);
            for (k, val) in kv {
                let mut node = RawNode::default();
                node_value(d, val, ctx, &mut node);
                m.insert(k.clone(), node);
            }
        }
        Value::Null => *dst = None,
        other => d.type_error(other.kind(), ctx, "map[string]asar.rawNode"),
    }
}

fn node_value(d: &mut Decoder, v: &Value<'_>, ctx: &Field<'_>, node: &mut RawNode) {
    let kv = match v {
        Value::Object(kv) => kv,
        Value::Null => return,
        other => return d.type_error(other.kind(), ctx, "asar.rawNode"),
    };
    for (k, val) in kv {
        let Some(name) = match_field(k, NODE_FIELDS) else { continue };
        let path = child_path(ctx.path, name);
        let f = Field { strukt: "rawNode", path: &path };
        match name {
            "size" => match val {
                Value::Null => node.size = None,
                _ => {
                    let mut n = node.size.unwrap_or(0);
                    d.int(val, &f, "int64", &mut n);
                    node.size = Some(n);
                }
            },
            "offset" => d.string(val, &f, &mut String::new()),
            "unpacked" => d.bool(val, &f, &mut node.unpacked),
            "integrity" => integrity(d, val, &f, &mut node.integrity),
            _ => files_map(d, val, &f, &mut node.files),
        }
    }
}

/// A `*rawIntegrity` field: an object decodes into the existing value, `null` clears it.
fn integrity(d: &mut Decoder, v: &Value<'_>, ctx: &Field<'_>, dst: &mut Option<RawIntegrity>) {
    let kv = match v {
        Value::Object(kv) => kv,
        Value::Null => {
            *dst = None;
            return;
        }
        other => return d.type_error(other.kind(), ctx, "asar.rawIntegrity"),
    };
    let out = dst.get_or_insert_with(RawIntegrity::default);
    for (k, val) in kv {
        let Some(name) = match_field(k, INTEGRITY_FIELDS) else { continue };
        let path = child_path(ctx.path, name);
        let f = Field { strukt: "rawIntegrity", path: &path };
        match name {
            "hash" => d.string(val, &f, &mut out.hash),
            _ => d.string(val, &f, &mut String::new()),
        }
    }
}

fn walk(prefix: &str, nodes: Option<&BTreeMap<String, RawNode>>, a: &mut Archive) {
    for (name, node) in nodes.into_iter().flatten() {
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        if let Some(size) = node.size {
            let sha256 = node.integrity.as_ref().map(|i| i.hash.clone()).unwrap_or_default();
            a.files.push(FileEntry { path, size, sha256, unpacked: node.unpacked });
            continue;
        }
        walk(&path, node.files.as_ref(), a);
    }
}

/// Go's `DiffArchives`: files only in `b` are added, only in `a` removed, and in both with a
/// different SHA-256 (or, without one on either side, size) changed. Each list is sorted by path.
pub fn diff_archives(a: &Archive, b: &Archive) -> Diff {
    let old = index_by_path(a);
    let new = index_by_path(b);
    let mut d = Diff::default();
    for (path, ne) in &new {
        match old.get(path) {
            None => d.added.push((*ne).clone()),
            Some(oe) if changed(oe, ne) => d.changed.push((*ne).clone()),
            Some(_) => {}
        }
    }
    for (path, oe) in &old {
        if !new.contains_key(path) {
            d.removed.push((*oe).clone());
        }
    }
    d
}

fn changed(old: &FileEntry, new: &FileEntry) -> bool {
    if !old.sha256.is_empty() && !new.sha256.is_empty() {
        return old.sha256 != new.sha256;
    }
    old.size != new.size
}

fn index_by_path(a: &Archive) -> BTreeMap<&str, &FileEntry> {
    a.files.iter().map(|e| (e.path.as_str(), e)).collect()
}

impl Archive {
    /// Go's `NativeModulePaths`: the bundled native add-ons (`*.node`), sorted.
    pub fn native_module_paths(&self) -> Vec<String> {
        let mut out: Vec<String> = self.files.iter().filter(|e| e.path.ends_with(".node")).map(|e| e.path.clone()).collect();
        out.sort();
        out
    }
}

#[cfg(test)]
mod tests;
