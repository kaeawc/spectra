//! Reads the `taken_at` and `storage` sections of a snapshot JSON file the way Go's
//! `json.Unmarshal` into `snapshotStorage` does (`cmd/spectra/storage_growth.go`): keys match
//! case-insensitively, `null` leaves a zero value, unknown keys are ignored, and a value of the
//! wrong type is an error naming the Go field path and type.
//!
//! Only the fields the growth report reads (and the other scalar fields beside them) are checked;
//! a wrong type in a section it never reads (`mounts`, `spotlight`, `log_files`, ...) is not an
//! error here, where Go would fail on it.

use spectra_base::gojson::GoTime;
use spectra_base::gojsondecode::{self, Value};

use crate::storagestate::{AppSize, State, Volume};

/// A JSON object's members in document order.
type Map<'a> = [(String, Value<'a>)];

/// The subset of a snapshot JSON the growth report needs (Go's `snapshotStorage`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SnapshotStorage {
    pub taken_at: GoTime,
    pub storage: State,
}

/// Go's `json.Unmarshal(data, &snapshotStorage)`. The error carries Go's text.
pub fn decode_snapshot(data: &[u8]) -> Result<SnapshotStorage, String> {
    gojsondecode::decode(data, |value| {
        let mut d = Decoder::default();
        let out = match &value {
            Value::Null => SnapshotStorage::default(),
            Value::Object(m) => d.snapshot(m),
            other => {
                return Err(format!("json: cannot unmarshal {} into Go value of type main.snapshotStorage", other.kind()));
            }
        };
        match d.fatal.or(d.first_error) {
            Some(e) => Err(e),
            None => Ok(out),
        }
    })
}

/// The innermost Go struct holding the field at `path`, which Go's `UnmarshalTypeError` names.
fn struct_of(path: &str) -> &'static str {
    if path.starts_with("storage.volumes.") {
        "Volume"
    } else if path.starts_with("storage.largest_apps.") {
        "AppSize"
    } else if path.starts_with("storage.") {
        "State"
    } else {
        "snapshotStorage"
    }
}

/// A key's value as Go's decode leaves it: every key that names the field, exactly or
/// case-insensitively, is stored in turn, so the last one wins.
fn field<'m, 'a>(obj: &'m Map<'a>, name: &str) -> Option<&'m Value<'a>> {
    obj.iter().rev().find(|(k, _)| k == name || gojsondecode::match_field(k, &[name]).is_some()).map(|(_, v)| v)
}

#[derive(Default)]
struct Decoder {
    /// Go keeps decoding past a type error and returns the first one.
    first_error: Option<String>,
    /// An error that stops decoding at once.
    fatal: Option<String>,
}

impl Decoder {
    fn error(&mut self, msg: String) {
        self.first_error.get_or_insert(msg);
    }

    fn mismatch(&mut self, v: &Value<'_>, path: &str, go_type: &str) {
        self.error(format!("json: cannot unmarshal {} into Go struct field {}.{path} of type {go_type}", v.kind(), struct_of(path)));
    }

    fn snapshot(&mut self, m: &Map<'_>) -> SnapshotStorage {
        let mut out = SnapshotStorage::default();
        if let Some(v) = field(m, "taken_at") {
            out.taken_at = self.time(v, "taken_at");
        }
        match field(m, "storage") {
            Some(Value::Object(s)) => out.storage = self.state(s),
            Some(Value::Null) | None => {}
            Some(other) => self.mismatch(other, "storage", "storagestate.State"),
        }
        out
    }

    fn state(&mut self, m: &Map<'_>) -> State {
        let mut s = State::default();
        if let Some(Value::Array(items)) = self.slice(m, "volumes", "storage.volumes", "[]storagestate.Volume") {
            s.volumes = items.iter().filter_map(|v| self.volume(v)).collect();
        }
        s.user_library_bytes = self.int(m, "user_library_bytes", "storage.user_library_bytes", "int64");
        s.app_caches_bytes = self.int(m, "app_caches_bytes", "storage.app_caches_bytes", "int64");
        if let Some(v) = field(m, "user_footprint_as_of") {
            s.user_footprint_as_of = self.time(v, "storage.user_footprint_as_of");
        }
        s.user_footprint_stale = self.boolean(m, "user_footprint_stale", "storage.user_footprint_stale");
        s.user_footprint_skipped_dirs = self.int(m, "user_footprint_skipped_dirs", "storage.user_footprint_skipped_dirs", "int");
        if let Some(Value::Array(items)) = self.slice(m, "largest_apps", "storage.largest_apps", "[]storagestate.AppSize") {
            s.largest_apps = items.iter().filter_map(|v| self.app(v)).collect();
        }
        s
    }

    /// The array under `name`; a `null` or absent key is none, another type is an error.
    fn slice<'a, 'b>(&mut self, m: &'a Map<'b>, name: &str, path: &str, go_type: &str) -> Option<&'a Value<'b>> {
        match field(m, name) {
            Some(v @ Value::Array(_)) => Some(v),
            Some(Value::Null) | None => None,
            Some(other) => {
                self.mismatch(other, path, go_type);
                None
            }
        }
    }

    fn volume(&mut self, v: &Value<'_>) -> Option<Volume> {
        let m = match v {
            Value::Object(m) => m,
            Value::Null => return Some(Volume::default()),
            other => {
                self.mismatch(other, "storage.volumes", "storagestate.Volume");
                return None;
            }
        };
        Some(Volume {
            device: self.string(m, "device", "storage.volumes.device"),
            mount_point: self.string(m, "mount_point", "storage.volumes.mount_point"),
            fs_type: self.string(m, "fs_type", "storage.volumes.fs_type"),
            read_only: self.boolean(m, "read_only", "storage.volumes.read_only"),
            total_bytes: self.int(m, "total_bytes", "storage.volumes.total_bytes", "int64"),
            used_bytes: self.int(m, "used_bytes", "storage.volumes.used_bytes", "int64"),
            avail_bytes: self.int(m, "avail_bytes", "storage.volumes.avail_bytes", "int64"),
            snapshots: Vec::new(),
        })
    }

    fn app(&mut self, v: &Value<'_>) -> Option<AppSize> {
        let m = match v {
            Value::Object(m) => m,
            Value::Null => return Some(AppSize { path: String::new(), on_disk_bytes: 0 }),
            other => {
                self.mismatch(other, "storage.largest_apps", "storagestate.AppSize");
                return None;
            }
        };
        Some(AppSize {
            path: self.string(m, "path", "storage.largest_apps.path"),
            on_disk_bytes: self.int(m, "on_disk_bytes", "storage.largest_apps.on_disk_bytes", "int64"),
        })
    }

    fn string(&mut self, m: &Map<'_>, name: &str, path: &str) -> String {
        match field(m, name) {
            Some(Value::String(s)) => s.to_string(),
            Some(Value::Null) | None => String::new(),
            Some(other) => {
                self.mismatch(other, path, "string");
                String::new()
            }
        }
    }

    fn boolean(&mut self, m: &Map<'_>, name: &str, path: &str) -> bool {
        match field(m, name) {
            Some(Value::Bool(b)) => *b,
            Some(Value::Null) | None => false,
            Some(other) => {
                self.mismatch(other, path, "bool");
                false
            }
        }
    }

    /// An `int64` or `int`: an integer literal in range; anything else is an error.
    fn int(&mut self, m: &Map<'_>, name: &str, path: &str, go_type: &str) -> i64 {
        match field(m, name) {
            Some(Value::Number(n)) => match gojsondecode::parse_int(n, 64) {
                Some(i) => i,
                None => {
                    self.error(format!(
                        "json: cannot unmarshal number {n} into Go struct field {}.{path} of type {go_type}",
                        struct_of(path)
                    ));
                    0
                }
            },
            Some(Value::Null) | None => 0,
            Some(other) => {
                self.mismatch(other, path, go_type);
                0
            }
        }
    }

    /// A `time.Time`: Go's `Time.UnmarshalJSON` on the string's raw bytes; `null` is the zero
    /// time. Its error is fatal in Go: it replaces any type error saved so far.
    fn time(&mut self, v: &Value<'_>, _path: &str) -> GoTime {
        let mut t = GoTime::zero();
        if let Err(e) = gojsondecode::time(v, &mut t) {
            self.fatal.get_or_insert(e);
        }
        t
    }
}
