//! Decoding Go-written snapshots: every recorded blob reads into [`Snapshot`] and writes back as
//! the same bytes, and the hand-written `Deserialize` impls accept Go's values, `null` and
//! missing fields.

use std::path::{Path, PathBuf};

use spectra_base::fs::{FileType, Fs, OsFs};
use spectra_base::gojson;

use super::Snapshot;

fn cases_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/cases")
}

/// Every `seed.snapshots[].snapshot_json` blob in the contract cases, labelled `case:id`.
fn contract_blobs() -> Vec<(String, String)> {
    let mut out = Vec::new();
    // `contract/cases/<kind>/<case>/case.json`; the fixture trees under a case hold symlinks, so
    // never walk deeper.
    for kind in subdirs(&cases_root()) {
        for case in subdirs(&kind) {
            collect_blobs(&case.join("case.json"), &mut out);
        }
    }
    out.sort();
    out
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = OsFs.read_dir(dir) else { return Vec::new() };
    entries.into_iter().filter(|e| e.file_type == FileType::Dir).map(|e| dir.join(e.name)).collect()
}

fn collect_blobs(case: &Path, out: &mut Vec<(String, String)>) {
    let Ok(text) = OsFs.read_to_string(case) else { return };
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else { return };
    let Some(rows) = doc.pointer("/seed/snapshots").and_then(|v| v.as_array()) else { return };
    let label = case.parent().map(|p| p.strip_prefix(cases_root()).unwrap_or(p).display().to_string()).unwrap_or_default();
    for row in rows {
        let id = row.get("id").and_then(|v| v.as_str()).unwrap_or("?");
        // Cases that exercise a corrupt stored blob hold text that is not a snapshot object, or (the
        // listed ids) one with a field of the wrong type, which must fail to load.
        let Some(blob) = row.get("snapshot_json").and_then(|v| v.as_str()).filter(|b| b.starts_with('{')) else { continue };
        if WRONG_TYPE_IDS.contains(&id) {
            assert!(super::gotypes::check(blob.as_bytes()).is_err(), "{label}:{id}: a wrongly typed blob loaded");
            continue;
        }
        out.push((format!("{label}:{id}"), blob.to_string()));
    }
}

/// The contract rows whose blob holds a field of the wrong type.
const WRONG_TYPE_IDS: [&str; 3] = ["snap-hist-badid", "snap-hist-badcores", "snap-2d"];

/// Go-written `snapshot create --json` / `show --json` outputs: the stdout of every case that
/// prints one snapshot document.
fn printed_snapshots() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for kind in ["snapshot"] {
        for case in subdirs(&cases_root().join(kind)) {
            let name = case.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if !(name.starts_with("create-json") || name.starts_with("show-") && name.ends_with("-json")) {
                continue;
            }
            if !OsFs.exists(&case.join("expected.stdout")) {
                continue;
            }
            // Through the contract crate, which puts back the per-collector sections an aggregate
            // case refers to.
            let recorded = spectra_contract::Case { name: name.clone(), dir: case.clone() }.expected_stdout();
            let Ok(text) = String::from_utf8(recorded) else { continue };
            if text.trim_start().starts_with("{\n  \"id\"") {
                out.push((format!("{kind}/{name}"), text));
            }
        }
    }
    out.sort();
    out
}

fn first_difference(want: &str, got: &str) -> String {
    let at = want.bytes().zip(got.bytes()).position(|(a, b)| a != b).unwrap_or(want.len().min(got.len()));
    let window = |s: &str| s.get(at.saturating_sub(60)..(at + 60).min(s.len())).unwrap_or("").to_string();
    format!("at byte {at}:\n  want ...{}...\n  got  ...{}...", window(want), window(got))
}

/// Go tells a nil slice or map (`null`) from an empty one (`[]`, `{}`); the model keeps a list as
/// a `Vec`, so `null` reads as the empty list and writes `[]`. Where the field has no
/// `nil_if_empty` serializer the two collapse, so the comparison treats `:null`, `:[]` and `:{}`
/// alike; every other byte must match.
fn collapse_nil(s: &str) -> String {
    [":", ": "].iter().fold(s.to_string(), |acc, sep| {
        ["null", "[]", "{}"].iter().fold(acc, |acc, empty| acc.replace(&format!("{sep}{empty}"), &format!("{sep}~")))
    })
}

fn compact(s: &Snapshot) -> String {
    String::from_utf8(gojson::to_vec(s).expect("encode")).expect("utf8")
}

#[test]
fn contract_snapshot_blobs_round_trip() {
    let blobs = contract_blobs();
    assert!(blobs.len() >= 10, "only {} blobs found; is contract/cases checked out?", blobs.len());
    let (mut identical, mut nil_only) = (0, 0);
    let mut mismatches = Vec::new();
    for (label, blob) in &blobs {
        let snap: Snapshot = serde_json::from_str(blob).unwrap_or_else(|e| panic!("{label}: decode: {e}"));
        let again = compact(&snap);
        // Go writes a time back in its canonical form, whatever spelling it read.
        let blob = &String::from_utf8(super::gotypes::canonical_times(blob.as_bytes())).expect("utf8");
        if &again == blob {
            identical += 1;
        } else if collapse_nil(&again) == collapse_nil(blob) {
            nil_only += 1;
        } else {
            mismatches.push(format!("{label}: {}", first_difference(&collapse_nil(blob), &collapse_nil(&again))));
        }
    }
    eprintln!("{} contract blobs: {identical} byte-identical, {nil_only} differ only in nil-vs-empty lists", blobs.len());
    assert!(mismatches.is_empty(), "blobs that do not re-encode identically: {mismatches:#?}");
}

#[test]
fn printed_snapshot_documents_round_trip_through_the_indenting_encoder() {
    let docs = printed_snapshots();
    assert!(!docs.is_empty(), "no printed snapshot documents found");
    let mut identical = 0;
    for (label, text) in &docs {
        let snap: Snapshot = serde_json::from_str(text).unwrap_or_else(|e| panic!("{label}: decode: {e}"));
        // The CLI prints the document indented by two spaces with a trailing newline.
        let mut again = gojson::to_vec_indent(&snap).expect("encode");
        again.push(b'\n');
        let again = String::from_utf8(again).expect("utf8");
        if &again == text {
            identical += 1;
        } else {
            let (want, got) = (collapse_nil(text), collapse_nil(&again));
            assert!(want == got, "{label}: re-encoded document differs {}", first_difference(&want, &got));
        }
    }
    eprintln!("{} printed documents, {identical} byte-identical", docs.len());
    assert!(identical > 0, "no printed document re-encoded byte for byte");
}

fn decode(json: &str) -> Snapshot {
    serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"))
}

#[test]
fn missing_and_empty_documents_read_as_the_zero_snapshot() {
    assert_eq!(decode("{}"), Snapshot::default());
    // `encoding/json` leaves a field alone for `null`, and ignores keys it does not know.
    assert_eq!(decode(r#"{"extra":1,"host":null}"#), Snapshot::default());
    let s = decode(r#"{"id":"x","apps":null,"warnings":null,"sysctls":null}"#);
    assert_eq!((s.id.as_str(), s.apps.is_none(), s.warnings.len()), ("x", true, 0));
    let s = decode(r#"{"apps":[]}"#);
    assert_eq!(s.apps, Some(Vec::new()));
}

fn time_machine(json: &str) -> Option<spectra_macos::timemachine::TimeMachineState> {
    decode(&format!(r#"{{"host":{{"time_machine":{json}}}}}"#)).host.time_machine
}

#[test]
fn time_machine_reads_back_what_it_writes() {
    // Go's zero state (a host without Time Machine) reads as `None`, which writes it back.
    let zero = r#"{"status":{"running":false,"percent":0,"first_backup":false},"destinations":null,"local_snapshots":null,"auto_backup_enabled":false,"scheduler_loaded":false,"collected_at":"0001-01-01T00:00:00Z"}"#;
    assert_eq!(time_machine(zero), None);
    assert_eq!(time_machine("null"), None);
    assert_eq!(decode("{}").host.time_machine, None);
    assert!(compact(&decode(&format!(r#"{{"host":{{"time_machine":{zero}}}}}"#))).contains(zero));
    // A collected state keeps what it holds, and a nil list inside it reads empty.
    let tm =
        time_machine(r#"{"destinations":null,"local_snapshots":[{"name":"a","date":"2026-11-20T09:00:00Z"}],"auto_backup_enabled":true}"#)
            .expect("collected state");
    assert!(tm.auto_backup_enabled && tm.destinations.is_empty());
    assert_eq!(tm.local_snapshots.len(), 1);
    // Missing fields are zero; an empty (non-nil) state is still a collected one.
    assert!(time_machine(r#"{"destinations":[],"local_snapshots":[]}"#).is_some());
}

#[test]
fn enums_with_custom_strings_read_go_values_and_null_as_the_default() {
    use spectra_host::memstate::PressureLevel;
    use spectra_host::storagestate::snapshots::SnapshotKind;
    use spectra_host::storagestate::spotlight::SpotlightStatus;
    use spectra_macos::startup::Scope;
    assert_eq!(serde_json::from_str::<PressureLevel>(r#""Warning""#).expect("decode"), PressureLevel::Warning);
    assert_eq!(serde_json::from_str::<PressureLevel>(r#""""#).expect("decode"), PressureLevel::Unset);
    assert_eq!(serde_json::from_str::<SpotlightStatus>(r#""no_index""#).expect("decode"), SpotlightStatus::NoIndex);
    assert_eq!(serde_json::from_str::<SnapshotKind>(r#""tm_local""#).expect("decode"), SnapshotKind::TmLocal);
    assert_eq!(serde_json::from_str::<Scope>(r#""user""#).expect("decode"), Scope::User);
    assert_eq!(serde_json::from_str::<Scope>(r#""system""#).expect("decode"), Scope::System);
    // Inside a snapshot: a missing or null value is the field's zero value.
    let s = decode(r#"{"host":{"memory":{"pressure_level":"Critical"}},"network":null,"storage":{"snapshots":null}}"#);
    assert_eq!(s.host.memory.pressure_level, PressureLevel::Critical);
    assert_eq!(decode("{}").host.memory.pressure_level, PressureLevel::default());
}

#[test]
fn go_time_and_duration_fields_read_go_text() {
    let s = decode(
        r#"{"taken_at":"2026-11-20T09:00:00.123456789+02:00","host_facts":{"uptime":93600000000000,"boot_time":"2026-11-19T07:00:00Z"}}"#,
    );
    assert_eq!(s.taken_at.to_string(), "2026-11-20T09:00:00.123456789+02:00");
    assert_eq!(s.host_facts.uptime.0, 93_600_000_000_000);
    assert_eq!(decode(r#"{"taken_at":null}"#).taken_at, spectra_base::gojson::GoTime::zero());
}

#[test]
fn nil_lists_and_missing_system_limits_read_empty() {
    let s = decode(
        r#"{"system_limits":{"pty":{"limit":511,"current":3},"partial_failures":null},"heap_dumps":[{"pid":7,"path":"/tmp/a.hprof"}]}"#,
    );
    assert_eq!((s.system_limits.pty.limit, s.system_limits.pty.current), (511, 3));
    assert!(s.system_limits.partial_failures.is_empty());
    assert_eq!((s.heap_dumps[0].pid, s.heap_dumps[0].dump.path.as_str()), (7, "/tmp/a.hprof"));
}

/// `go-written.db` holds rows the Go build's store wrote; their blobs read back too (they are
/// hand-trimmed, so only what they hold is checked, and the unknown `note` key is ignored).
#[test]
fn go_written_database_blobs_decode() {
    let dir = std::env::temp_dir().join(format!("spectra-decode-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let db = dir.join("go-written.db");
    std::fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/go-written.db"), &db).expect("copy fixture");
    let conn = rusqlite::Connection::open(&db).expect("open");
    let mut stmt = conn.prepare("SELECT id, snapshot_json FROM snapshots WHERE snapshot_json IS NOT NULL ORDER BY id").expect("prepare");
    let rows: Vec<(String, String)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).expect("query").collect::<Result<_, _>>().expect("rows");
    drop(stmt);
    drop(conn);
    std::fs::remove_dir_all(&dir).expect("cleanup");
    assert_eq!(rows.len(), 2);
    let a = decode(&rows[0].1);
    assert_eq!(a.id, "snap-a");
    assert_eq!(a.taken_at.to_string(), "2026-11-20T09:00:00.123456789Z");
    assert_eq!(decode(&rows[1].1), Snapshot { id: "snap-c".into(), ..Snapshot::default() });
}
