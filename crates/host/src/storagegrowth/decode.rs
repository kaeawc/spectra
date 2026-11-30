//! Reads the `taken_at` and `storage` sections of a snapshot JSON file the way Go's
//! `json.Unmarshal` into `snapshotStorage` does (`cmd/spectra/storage_growth.go`): keys are taken
//! in document order and match a field exactly or case-insensitively, so of two keys naming one
//! field the last wins; `null` leaves a value as it was, unknown keys are ignored, and a value of
//! the wrong type is an error naming the Go field path and type, the first in document order.
//!
//! Only the fields the growth report reads (and the other scalar fields beside them) are checked
//! here; a wrong type in a section it never reads (`mounts`, `spotlight`, `log_files`, ...) is
//! left to the caller, which checks the whole input against the Go types first.

use spectra_base::gojson::GoTime;
use spectra_base::gojsondecode::{self, Decoder, Field, Value, match_field};

use crate::storagestate::{AppSize, State, Volume};

/// The subset of a snapshot JSON the growth report needs (Go's `snapshotStorage`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SnapshotStorage {
    pub taken_at: GoTime,
    pub storage: State,
}

type Entries<'a> = [(String, Value<'a>)];

/// Go's `json.Unmarshal(data, &snapshotStorage)`. The error carries Go's text.
pub fn decode_snapshot(data: &[u8]) -> Result<SnapshotStorage, String> {
    gojsondecode::decode(data, |v| {
        let mut d = Decoder::default();
        let mut out = SnapshotStorage::default();
        match &v {
            Value::Null => {}
            Value::Object(entries) => snapshot(&mut d, entries, &mut out)?,
            other => d.type_error(other.kind(), &Field::default(), "main.snapshotStorage"),
        }
        d.first_error.map_or(Ok(out), Err)
    })
}

fn snapshot(d: &mut Decoder, entries: &Entries<'_>, out: &mut SnapshotStorage) -> Result<(), String> {
    for (key, v) in entries {
        match match_field(key, &["taken_at", "storage"]) {
            // An UnmarshalJSON error ends the decode and wins over a saved type error.
            Some("taken_at") => gojsondecode::time(v, &mut out.taken_at)?,
            Some("storage") => match v {
                Value::Object(s) => state(d, s, &mut out.storage)?,
                Value::Null => {}
                other => d.type_error(other.kind(), &Field { strukt: "snapshotStorage", path: "storage" }, "storagestate.State"),
            },
            _ => {}
        }
    }
    Ok(())
}

const STATE_FIELDS: [&str; 12] = [
    "volumes",
    "mounts",
    "spotlight",
    "user_library_bytes",
    "app_caches_bytes",
    "user_footprint_as_of",
    "user_footprint_stale",
    "user_footprint_skipped_dirs",
    "user_library_top",
    "user_library_reclaimable",
    "largest_apps",
    "log_files",
];

fn state(d: &mut Decoder, entries: &Entries<'_>, s: &mut State) -> Result<(), String> {
    for (key, v) in entries {
        let Some(name) = match_field(key, &STATE_FIELDS) else { continue };
        let path = format!("storage.{name}");
        let at = Field { strukt: "State", path: &path };
        match name {
            "volumes" => slice(d, v, &at, "[]storagestate.Volume", &mut s.volumes, volume),
            "largest_apps" => slice(d, v, &at, "[]storagestate.AppSize", &mut s.largest_apps, app),
            "user_library_bytes" => d.int(v, &at, "int64", &mut s.user_library_bytes),
            "app_caches_bytes" => d.int(v, &at, "int64", &mut s.app_caches_bytes),
            "user_footprint_as_of" => gojsondecode::time(v, &mut s.user_footprint_as_of)?,
            "user_footprint_stale" => d.bool(v, &at, &mut s.user_footprint_stale),
            "user_footprint_skipped_dirs" => d.int(v, &at, "int", &mut s.user_footprint_skipped_dirs),
            _ => {}
        }
    }
    Ok(())
}

/// Go's slice decode: each element decodes into the one already at its index (a `null` element
/// leaves it), the slice is then cut to the array's length, and `null` empties it.
fn slice<T: Default>(
    d: &mut Decoder,
    v: &Value<'_>,
    at: &Field<'_>,
    go_type: &str,
    dst: &mut Vec<T>,
    elem: fn(&mut Decoder, &Entries<'_>, &mut T),
) {
    match v {
        Value::Array(items) => {
            dst.resize_with(dst.len().max(items.len()), T::default);
            for (item, slot) in items.iter().zip(dst.iter_mut()) {
                match item {
                    Value::Object(m) => elem(d, m, slot),
                    Value::Null => {}
                    // The element type without the slice's `[]`.
                    other => d.type_error(other.kind(), at, go_type.trim_start_matches("[]")),
                }
            }
            dst.truncate(items.len());
        }
        Value::Null => dst.clear(),
        other => d.type_error(other.kind(), at, go_type),
    }
}

fn volume(d: &mut Decoder, entries: &Entries<'_>, out: &mut Volume) {
    const FIELDS: [&str; 7] = ["device", "mount_point", "fs_type", "read_only", "total_bytes", "used_bytes", "avail_bytes"];
    for (key, v) in entries {
        let Some(name) = match_field(key, &FIELDS) else { continue };
        let path = format!("storage.volumes.{name}");
        let at = Field { strukt: "Volume", path: &path };
        match name {
            "device" => d.string(v, &at, &mut out.device),
            "mount_point" => d.string(v, &at, &mut out.mount_point),
            "fs_type" => d.string(v, &at, &mut out.fs_type),
            "read_only" => d.bool(v, &at, &mut out.read_only),
            "total_bytes" => d.int(v, &at, "int64", &mut out.total_bytes),
            "used_bytes" => d.int(v, &at, "int64", &mut out.used_bytes),
            _ => d.int(v, &at, "int64", &mut out.avail_bytes),
        }
    }
}

fn app(d: &mut Decoder, entries: &Entries<'_>, out: &mut AppSize) {
    for (key, v) in entries {
        let Some(name) = match_field(key, &["path", "on_disk_bytes"]) else { continue };
        let path = format!("storage.largest_apps.{name}");
        let at = Field { strukt: "AppSize", path: &path };
        match name {
            "path" => d.string(v, &at, &mut out.path),
            _ => d.int(v, &at, "int64", &mut out.on_disk_bytes),
        }
    }
}
