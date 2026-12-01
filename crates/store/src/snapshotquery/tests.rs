use super::*;

const HOUR: GoDuration = GoDuration(3_600_000_000_000);

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn opts(a: &str, b: &str, baseline: bool, since: GoDuration) -> DiffOptions {
    DiffOptions { a: a.into(), b: b.into(), baseline, since }
}

#[test]
fn diff_options_from_args_matches_go() {
    let zero = GoDuration(0);
    let ok = [
        (args(&["a", "b"]), zero, opts("a", "b", false, zero)),
        (args(&["baseline"]), zero, opts("", "", true, zero)),
        (args(&["baseline", "rel"]), zero, opts("rel", "", true, zero)),
        (args(&["baseline", "rel", "snap"]), zero, opts("rel", "snap", true, zero)),
        (Vec::new(), HOUR, opts("", "", false, HOUR)),
    ];
    for (a, since, want) in ok {
        let got = diff_options_from_args(&a, since).unwrap_or_else(|e| panic!("{a:?}: {e}"));
        assert_eq!(got, want, "{a:?}");
        assert_eq!(got.validate(), Ok(()), "{a:?}: parsed options fail validation");
    }
    let bad = [
        (args(&["a"]), zero),
        (Vec::new(), zero),
        (args(&["a", "b", "c"]), zero),
        (args(&["baseline", "a", "b", "c"]), zero),
        (args(&["a", "b"]), HOUR),
    ];
    for (a, since) in bad {
        assert!(diff_options_from_args(&a, since).is_err(), "{a:?} since={since:?}");
    }
}

#[test]
fn valid_kind_matches_go() {
    for (kind, want) in [("", true), ("live", true), ("baseline", true), ("other", false)] {
        assert_eq!(valid_kind(kind), want, "{kind:?}");
    }
}

#[test]
fn validate_rejects_go_combinations() {
    assert_eq!(opts("", "", false, GoDuration(-1)).validate(), Err("since must be positive".into()));
    assert_eq!(opts("a", "", false, HOUR).validate(), Err("since cannot be combined with explicit snapshot IDs".into()));
    assert_eq!(opts("a", "", false, GoDuration(0)).validate(), Err("two snapshot IDs (or live) are required".into()));
}

/// A reader over fixed rows and blobs.
#[derive(Default)]
struct Fake {
    rows: Vec<SnapshotRow>,
    blobs: Vec<(String, Option<Vec<u8>>)>,
    older: Option<Vec<u8>>,
}

impl Reader for Fake {
    fn list_snapshots(&self, _: &str) -> Result<Vec<SnapshotRow>, Error> {
        Ok(self.rows.clone())
    }

    fn get_snapshot(&self, id: &str) -> Result<SnapshotRow, Error> {
        self.rows.iter().find(|r| r.id == id).cloned().ok_or(Error::NotFound)
    }

    fn get_snapshot_json(&self, id: &str) -> Result<Option<Vec<u8>>, Error> {
        self.blobs.iter().find(|(i, _)| i == id).map(|(_, b)| b.clone()).ok_or(Error::NotFound)
    }

    fn most_recent_snapshot_older_than(&self, _: GoTime) -> Result<Vec<u8>, Error> {
        self.older.clone().ok_or(Error::NotFound)
    }
}

fn row(id: &str, kind: &str, name: &str) -> SnapshotRow {
    SnapshotRow { id: id.into(), kind: kind.into(), name: name.into(), ..SnapshotRow::default() }
}

fn fake() -> Fake {
    Fake {
        rows: vec![row("b2", "baseline", "release"), row("l1", "live", ""), row("b1", "baseline", "old"), row("nb", "live", "")],
        blobs: vec![
            ("b2".into(), Some(b"{\"id\":\"b2\"}".to_vec())),
            ("b1".into(), Some(b"{\"id\":\"b1\"}".to_vec())),
            ("l1".into(), Some(b"{\"id\":\"l1\"}".to_vec())),
            ("nb".into(), None),
        ],
        older: None,
    }
}

#[test]
fn list_filters_by_kind() {
    let f = fake();
    assert_eq!(list(&f, "").expect("list").len(), 4);
    assert_eq!(list(&f, "baseline").expect("list").iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["b2", "b1"]);
    assert!(list(&Fake::default(), "live").expect("list").is_empty());
}

#[test]
fn resolve_and_load_report_gos_errors() {
    let f = fake();
    assert_eq!(resolve(&f, "live"), Ok(Operand::Live));
    assert_eq!(resolve(&f, "l1"), Ok(Operand::Stored(b"{\"id\":\"l1\"}".to_vec())));
    assert_eq!(load(&f, "missing"), Err("not found".into()));
    assert_eq!(load(&f, "nb"), Err("snapshot exists but has no JSON blob (was it taken before this version?)".into()));
}

#[test]
fn resolve_baseline_by_id_name_or_newest() {
    let f = fake();
    assert_eq!(resolve_baseline(&f, ""), Ok(b"{\"id\":\"b2\"}".to_vec()));
    assert_eq!(resolve_baseline(&f, "b1"), Ok(b"{\"id\":\"b1\"}".to_vec()));
    assert_eq!(resolve_baseline(&f, "old"), Ok(b"{\"id\":\"b1\"}".to_vec()));
    assert_eq!(resolve_baseline(&f, "l1"), Err("snapshot is \"live\", not baseline".into()));
    assert_eq!(resolve_baseline(&f, "nope"), Err("not found".into()));
    assert_eq!(resolve_baseline(&Fake::default(), ""), Err("no baselines stored".into()));
}

#[test]
fn resolve_diff_wraps_operand_errors() {
    let f = fake();
    let now = GoTime::parse_rfc3339("2026-11-23T10:00:00Z").expect("now");
    assert_eq!(resolve_diff(&f, &opts("l1", "x", false, GoDuration(0)), now), Err("snapshot \"x\": not found".into()));
    assert_eq!(resolve_diff(&f, &opts("", "", true, GoDuration(0)), now).map(|(_, b)| b), Ok(Operand::Live));
    assert_eq!(
        resolve_diff(&Fake::default(), &opts("", "", true, GoDuration(0)), now),
        Err("baseline \"latest\": no baselines stored".into())
    );
    assert_eq!(
        resolve_diff(&f, &opts("", "", false, HOUR), now),
        Err("no stored snapshot older than 1h0m0s exists; run `spectra snapshot create`".into())
    );
}

#[test]
fn duration_string_matches_go() {
    for (ns, want) in [(0, "0s"), (1_500_000, "1.5ms"), (90_000_000_000, "1m30s"), (3_600_000_000_000, "1h0m0s"), (-2_000, "-2µs")] {
        assert_eq!(duration_string(GoDuration(ns)), want);
    }
}
