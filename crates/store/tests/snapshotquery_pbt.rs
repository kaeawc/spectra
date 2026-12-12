//! snapshotquery: diff operand parsing and validation, resolution against an in-memory reader,
//! and Go's Duration.String.

use std::collections::BTreeMap;

use spectra_base::goduration;
use spectra_base::gojson::{GoDuration, GoTime};
use spectra_store::snapshotquery::{self as q, DiffOptions, Operand, Reader};
use spectra_store::store::{Error, SnapshotRow};
use tear_pbt::prelude::*;

#[tear_pbt::test]
fn duration_string_is_go_duration_string() {
    let d = gens::frequency([
        (2, gens::i64_range(i64::MIN..=i64::MAX)),
        (3, gens::i64_range(-3_000_000_000..=3_000_000_000)),
        (2, gens::constant_from([0, 1, -1, 999, 1_000, 999_999, 1_000_000, 999_999_999, 3_600_000_000_000, i64::MIN, i64::MAX])),
    ]);
    property(d, |_cx, n| {
        prop_assert_eq!(q::duration_string(GoDuration(n)), goduration::format_duration(GoDuration(n)));
    })
    .check();
}

fn operand() -> Gen<String> {
    gens::constant_from(["", "a", "b", "live", "baseline", "id-1"]).map(String::from)
}

fn model_valid(o: &DiffOptions) -> bool {
    match o.since.0 {
        n if n < 0 => false,
        0 => o.baseline || (!o.a.is_empty() && !o.b.is_empty()),
        _ => o.a.is_empty() && o.b.is_empty() && !o.baseline,
    }
}

#[tear_pbt::test]
fn validate_matches_the_rule_list() {
    property(gens::tuple((operand(), operand(), gens::bool(), gens::i64_range(-2..=2))), |cx, (a, b, baseline, since)| {
        let o = DiffOptions { a, b, baseline, since: GoDuration(since) };
        cx.collect(model_valid(&o).to_string());
        prop_assert_eq!(o.validate().is_ok(), model_valid(&o), "{o:?}");
    })
    .check();
}

#[tear_pbt::test]
fn options_from_args_have_the_documented_shapes() {
    property(gens::tuple((gens::vec(operand(), 0..=4), gens::i64_range(-1..=1))), |cx, (args, since)| {
        let r = q::diff_options_from_args(&args, GoDuration(since));
        cx.collect(if r.is_ok() { "ok" } else { "err" });
        let baseline = args.first().is_some_and(|a| a == "baseline");
        let want_ok = since != 0 && args.is_empty() || since == 0 && (baseline && args.len() <= 3 || !baseline && args.len() == 2);
        prop_assert_eq!(r.is_ok(), want_ok, "{args:?} since {since}: {r:?}");
        if let Ok(o) = r {
            prop_assert_eq!(o.baseline, since == 0 && baseline);
            prop_assert_eq!(o.since, GoDuration(since));
            if since > 0 || (since == 0 && baseline) || args.len() == 2 && !args.iter().any(String::is_empty) {
                prop_assert!(o.validate().is_ok(), "{o:?}");
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn list_filters_by_kind_in_order() {
    property(gens::tuple((rows(), gens::constant_from(["", "live", "baseline", "other"]))), |_cx, (rs, kind)| {
        let r = mem(rs.clone());
        let got = q::list(&r, kind).expect("list");
        let want: Vec<SnapshotRow> = rs.into_iter().filter(|x| kind.is_empty() || x.kind == kind).collect();
        prop_assert_eq!(got, want);
        prop_assert_eq!(q::valid_kind(kind), kind != "other");
    })
    .check();
}

struct Mem {
    rows: Vec<SnapshotRow>,
    blobs: BTreeMap<String, Option<Vec<u8>>>,
}

impl Reader for Mem {
    fn list_snapshots(&self, _: &str) -> Result<Vec<SnapshotRow>, Error> {
        Ok(self.rows.clone())
    }
    fn get_snapshot(&self, id: &str) -> Result<SnapshotRow, Error> {
        self.rows.iter().find(|r| r.id == id).cloned().ok_or(Error::NotFound)
    }
    fn get_snapshot_json(&self, id: &str) -> Result<Option<Vec<u8>>, Error> {
        self.blobs.get(id).cloned().ok_or(Error::NotFound)
    }
    fn most_recent_snapshot_older_than(&self, _: GoTime) -> Result<Vec<u8>, Error> {
        Err(Error::NotFound)
    }
}

fn rows() -> Gen<Vec<SnapshotRow>> {
    gens::vec(gens::tuple((gens::constant_from(["live", "baseline"]), gens::constant_from(["", "gold", "v2"]))), 0..=5).map(|v| {
        v.into_iter()
            .enumerate()
            .map(|(i, (kind, name))| SnapshotRow { id: format!("s{i}"), kind: kind.into(), name: name.into(), ..SnapshotRow::default() })
            .collect()
    })
}

fn mem(rows: Vec<SnapshotRow>) -> Mem {
    // Every row's blob is a valid snapshot document naming its id; the last has none.
    let n = rows.len();
    let blobs = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.clone(), (i + 1 < n || n == 0).then(|| format!("{{\"id\":\"{}\"}}", r.id).into_bytes())))
        .collect();
    Mem { rows, blobs }
}

#[tear_pbt::test]
fn baselines_resolve_by_id_name_or_newest() {
    property(gens::tuple((rows(), gens::constant_from(["", "gold", "v2", "s0", "s1", "s2", "nope"]))), |cx, (rs, reference)| {
        let r = mem(rs.clone());
        let got = q::resolve_baseline(&r, reference);
        let blob = |id: &str| r.blobs.get(id).cloned().flatten();
        let by_id = rs.iter().find(|x| x.id == reference && !reference.is_empty());
        let want: Result<Option<Vec<u8>>, ()> = match by_id {
            Some(row) if row.kind == "baseline" => Ok(blob(&row.id)),
            Some(_) => Err(()),
            None => {
                let named = rs.iter().find(|x| x.kind == "baseline" && (reference.is_empty() || x.name == reference));
                named.map_or(Err(()), |row| Ok(blob(&row.id)))
            }
        };
        cx.collect(if got.is_ok() { "found" } else { "missing" });
        match (got, want) {
            (Ok(b), Ok(Some(w))) => prop_assert_eq!(b, w),
            (Err(_), Ok(None) | Err(())) => {}
            (g, w) => prop_assert!(false, "{reference:?}: got {g:?}, want {w:?}"),
        }
    })
    .check();
}

#[tear_pbt::test]
fn resolve_distinguishes_live_stored_and_missing() {
    property(gens::tuple((rows(), gens::constant_from(["live", "s0", "s1", "s9", ""]))), |_cx, (rs, id)| {
        let r = mem(rs.clone());
        match q::resolve(&r, id) {
            Ok(Operand::Live) => prop_assert_eq!(id, "live"),
            Ok(Operand::Stored(b)) => {
                prop_assert_eq!(&b, &format!("{{\"id\":\"{id}\"}}").into_bytes());
            }
            Err(e) => {
                let stored = r.blobs.get(id).cloned().flatten();
                prop_assert!(stored.is_none(), "{id}: {e}");
                if !r.blobs.contains_key(id) {
                    prop_assert_eq!(e.as_str(), "not found");
                } else {
                    prop_assert!(e.contains("no JSON blob"), "{e}");
                }
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn since_without_a_stored_snapshot_names_the_window() {
    property(gens::i64_range(1..=i64::MAX / 2), |_cx, n| {
        let r = mem(Vec::new());
        let o = DiffOptions { since: GoDuration(n), ..DiffOptions::default() };
        let now = GoTime::parse_rfc3339("2026-06-01T00:00:00Z").expect("time");
        let err = q::resolve_diff(&r, &o, now).expect_err("nothing stored");
        let want =
            format!("no stored snapshot older than {} exists; run `spectra snapshot create`", goduration::format_duration(GoDuration(n)));
        prop_assert!(err == want || err.contains("out of range") || err.contains("outside"), "{err}");
    })
    .check();
}
