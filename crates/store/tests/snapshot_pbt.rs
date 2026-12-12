//! snapshot: JSON write -> read -> write is byte-identical; null fields read as zero.

use spectra_base::gojson::{self, GoTime};
use spectra_store::snapshot::{KIND_BASELINE, KIND_LIVE, Snapshot};
use spectra_store::snapshotquery;
use tear_pbt::prelude::*;

fn word() -> Gen<String> {
    gens::frequency([
        (3, gens::string_of(gens::constant_from(['a', 'b', '-', '.', '/']), 0..=4)),
        (1, gens::string_of(gens::constant_from(['"', '\\', '<', '>', '&', '\u{e9}', '\u{2028}', '\n', '\u{1}', '\u{1f600}']), 0..=3)),
    ])
}

fn time() -> Gen<GoTime> {
    let frac = gens::constant_from(["", ".5", ".000000001", ".123456789"]);
    let tz = gens::constant_from(["Z", "+05:30", "-08:00"]);
    gens::tuple((
        gens::u64_range(1971..=2400),
        gens::u64_range(1..=12),
        gens::u64_range(1..=28),
        gens::u64_range(0..=23),
        gens::u64_range(0..=59),
        frac,
        tz,
    ))
    .map(|(y, mo, d, h, mi, f, z)| GoTime::parse_rfc3339(&format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:09{f}{z}")).expect("valid time"))
}

fn snapshot() -> Gen<Snapshot> {
    let strs = gens::vec(word(), 0..=3);
    let maps = gens::btree_map(word(), word(), 0..=3);
    gens::tuple((
        word(),
        time(),
        gens::constant_from([KIND_LIVE, KIND_BASELINE, ""]),
        word(),
        maps,
        strs,
        gens::bool(),
        gens::tuple((gens::i64_range(i64::MIN..=i64::MAX), gens::u64_range(0..=u64::MAX), word())),
    ))
    .map(|(id, taken_at, kind, tag, sysctls, warnings, with_apps, (cores, ram, hostname))| {
        let mut s = Snapshot { id, taken_at, kind: kind.to_string(), tag, sysctls, warnings, ..Snapshot::default() };
        s.apps = with_apps.then(Vec::new);
        s.host.cpu_cores = cores;
        s.host.ram_bytes = ram;
        s.host.hostname = hostname;
        s
    })
}

#[tear_pbt::test]
fn snapshot_json_rewrites_byte_identically() {
    property(snapshot(), |cx, s| {
        let bytes = gojson::to_vec(&s).expect("encode");
        let back = snapshotquery::decode_snapshot(&bytes).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&bytes)));
        cx.collect(if s.apps.is_some() { "apps []" } else { "apps null" });
        prop_assert_eq!(gojson::to_vec(&back).expect("re-encode"), bytes);
        prop_assert_eq!(&back.id, &s.id);
        prop_assert_eq!(&back.sysctls, &s.sysctls);
        prop_assert_eq!(&back.warnings, &s.warnings);
        prop_assert_eq!(back.taken_at.instant, s.taken_at.instant);
        prop_assert!(snapshotquery::decodes_as_snapshot(&bytes).is_ok());
        // The indented form carries the same document.
        let pretty = gojson::to_vec_indent(&s).expect("indent");
        let again = snapshotquery::decode_snapshot(&pretty).expect("decodes");
        prop_assert_eq!(gojson::to_vec(&again).expect("re-encode"), bytes);
    })
    .check();
}

fn null_doc(names: &[&str]) -> String {
    let mut body: Vec<String> = names.iter().map(|n| format!("\"{n}\":null")).collect();
    body.sort();
    body.dedup();
    format!("{{{}}}", body.join(","))
}

#[tear_pbt::test]
fn null_composite_fields_read_as_the_zero_snapshot() {
    let fields = ["host", "host_facts", "toolchains", "sysctls", "processes", "jvms", "warnings", "network", "storage", "apps"];
    property(gens::vec(gens::constant_from(fields.to_vec()), 0..=6), |_cx, names| {
        let doc = null_doc(&names);
        let s = snapshotquery::decode_snapshot(doc.as_bytes()).unwrap_or_else(|e| panic!("{doc}: {e}"));
        prop_assert_eq!(s.id.as_str(), "");
        prop_assert!(s.warnings.is_empty() && s.sysctls.is_empty() && s.processes.is_empty());
        prop_assert!(snapshotquery::decode_snapshot(b"null").is_ok());
    })
    .check();
}

// Regression for #1298: Snapshot's id, kind, tag and taken_at lack `null_as_zero`, so `{"tag":null}` passes
// decodes_as_snapshot (Go accepts null for a string) but decode_snapshot fails with serde's error.
#[tear_pbt::test]
fn null_scalar_fields_read_as_zero_as_in_go() {
    property(gens::vec(gens::constant_from(["id", "kind", "tag", "taken_at"]), 1..=3), |_cx, names| {
        let doc = null_doc(&names);
        prop_assert!(snapshotquery::decodes_as_snapshot(doc.as_bytes()).is_ok(), "{doc}");
        let s = snapshotquery::decode_snapshot(doc.as_bytes()).unwrap_or_else(|e| panic!("{doc}: {e}"));
        prop_assert_eq!(s.id.as_str(), "");
    })
    .check();
}

#[tear_pbt::test]
fn decode_never_panics_on_json_soup() {
    let tok = gens::constant_from([
        "{",
        "}",
        "[",
        "]",
        ",",
        ":",
        "\"id\"",
        "\"host\"",
        "\"apps\"",
        "null",
        "1",
        "\"x\"",
        "true",
        "-1e999",
        "\"taken_at\"",
        "\"2026-01-01T00:00:00Z\"",
    ]);
    property(gens::vec(tok, 0..=12).map(|v| v.concat()), |cx, doc| {
        let a = snapshotquery::decodes_as_snapshot(doc.as_bytes());
        let b = snapshotquery::decode_snapshot(doc.as_bytes());
        cx.collect(if b.is_ok() { "ok" } else { "err" });
        // A document Go's checker refuses never decodes.
        if a.is_err() {
            prop_assert!(b.is_err(), "{doc}");
        }
    })
    .check();
}
