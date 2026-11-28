//! Go's `analysis_test.go` and `histogram_test.go`.

use super::super::analysis::{self, RUNTIME_JVM, RUNTIME_NATIVE, Record, Snapshot};
use super::super::histogram::{compare_histograms, parse_histogram, rank_growth_suspects, rank_histogram_suspects};

struct TestRecord {
    id: &'static str,
    name: &'static str,
    count: i64,
    bytes: i64,
}

impl Record for TestRecord {
    fn identity(&self) -> String {
        self.id.into()
    }

    fn display_name(&self) -> String {
        self.name.into()
    }

    fn live_count(&self) -> i64 {
        self.count
    }

    fn shallow_bytes(&self) -> i64 {
        self.bytes
    }
}

struct TestSnapshot(Vec<TestRecord>);

impl Snapshot for TestSnapshot {
    fn runtime(&self) -> &str {
        RUNTIME_NATIVE
    }

    fn source(&self) -> &str {
        "malloc-history"
    }

    fn records(&self) -> Vec<&dyn Record> {
        self.0.iter().map(|r| r as &dyn Record).collect()
    }

    fn total_shallow_bytes(&self) -> i64 {
        0
    }
}

fn rec(id: &'static str, name: &'static str, count: i64, bytes: i64) -> TestRecord {
    TestRecord { id, name, count, bytes }
}

#[test]
fn default_analyzer_works_across_runtime_records() {
    let before = TestSnapshot(vec![rec("alloc:cache", "Cache allocations", 10, 1024), rec("alloc:old", "Old allocations", 1, 512)]);
    let after = TestSnapshot(vec![rec("alloc:cache", "Cache allocations", 14, 4096), rec("alloc:new", "New allocations", 2, 2048)]);
    let deltas = analysis::compare(Some(&before), Some(&after)).expect("compare");
    assert_eq!(deltas.len(), 3);
    assert_eq!((deltas[0].identity.as_str(), deltas[0].runtime.as_str(), deltas[0].delta_bytes), ("alloc:cache", RUNTIME_NATIVE, 3072));
    let largest = analysis::rank_largest(&after, 1);
    assert_eq!(largest.len(), 1);
    assert_eq!(largest[0].identity, "alloc:cache");
    let growth = analysis::rank_growth(Some(&before), Some(&after), 2).expect("growth");
    assert_eq!(growth.iter().map(|g| g.identity.as_str()).collect::<Vec<_>>(), ["alloc:cache", "alloc:new"]);
    assert!(analysis::rank_growth(Some(&before), Some(&after), 0).expect("none").is_empty());
}

#[test]
fn default_analyzer_rejects_nil_snapshots() {
    let snap = TestSnapshot(Vec::new());
    assert_eq!(analysis::compare(None, Some(&snap)).expect_err("nil"), "compare heap snapshots: nil snapshot");
}

#[test]
fn parse_histogram_rows_and_total() {
    let input = " num     #instances         #bytes  class name (module)
-------------------------------------------------------
   1:          321       1048576  [B (java.base@21.0.2)
   2:           12          4096  java.lang.String (java.base@21.0.2)
   3:            7          2048  com.example.Cache$Entry
Total          340       1054720
";
    let h = parse_histogram(input).expect("parse");
    assert_eq!(h.entries.len(), 3);
    let first = &h.entries[0];
    assert_eq!(
        (first.rank, first.instances, first.bytes, first.class_name.as_str(), first.module.as_str()),
        (1, 321, 1048576, "[B", "java.base@21.0.2")
    );
    assert_eq!((h.total.instances, h.total.bytes), (340, 1054720));
    assert!(h.skipped.is_empty());
}

#[test]
fn jvm_histogram_is_a_generic_snapshot() {
    let h = parse_histogram(" num     #instances         #bytes  class name\n   1:            2            64  java.lang.Object\nTotal            2            64\n").expect("parse");
    assert_eq!((h.runtime(), h.source()), (RUNTIME_JVM, "jcmd GC.class_histogram"));
    let records = h.records();
    assert_eq!(records.len(), 1);
    assert_eq!((records[0].identity(), records[0].shallow_bytes()), ("java.lang.Object".into(), 64));
    assert_eq!(h.total_shallow_bytes(), 64);
}

#[test]
fn parse_histogram_skips_non_rows() {
    let h = parse_histogram(
        "before full gc\n num     #instances         #bytes  class name\nnot a row\n   1:            2            64  java.lang.Object\n",
    )
    .expect("parse");
    assert_eq!(h.entries.len(), 1);
    assert_eq!(h.skipped, ["before full gc", "not a row"]);
}

#[test]
fn parse_histogram_errors_carry_go_text() {
    let err = parse_histogram("   1:  2  64  a.B\n   2:  x  64  a.C\n").expect_err("bad row");
    assert_eq!(err, "parse histogram instances on rank 2: strconv.ParseInt: parsing \"x\": invalid syntax");
    let err = parse_histogram("Total 1 y\n").expect_err("bad total");
    assert_eq!(err, "parse histogram total bytes: strconv.ParseInt: parsing \"y\": invalid syntax");
}

#[test]
fn compare_histograms_sorts_growth_first() {
    let before = parse_histogram(" num     #instances         #bytes  class name\n   1:           10          1000  com.example.Stable\n   2:            5           500  com.example.Grow\n   3:            2           200  com.example.Gone\n").expect("before");
    let after = parse_histogram(" num     #instances         #bytes  class name\n   1:           20          2500  com.example.Grow\n   2:           10          1000  com.example.Stable\n   3:            1            64  com.example.New\n").expect("after");
    let got = compare_histograms(&before, &after);
    assert_eq!(got.len(), 4);
    assert_eq!((got[0].class_name.as_str(), got[0].delta_bytes, got[0].delta_count), ("com.example.Grow", 2000, 15));
    assert_eq!((got[0].before_rank, got[0].after_rank), (2, 1));
    let last = got.last().expect("last");
    assert_eq!((last.class_name.as_str(), last.delta_bytes), ("com.example.Gone", -200));
}

#[test]
fn rank_suspects() {
    let before = parse_histogram(" num     #instances         #bytes  class name\n   1:           10          1000  a.Big\n   2:            5           500  b.Small\n").expect("before");
    let after = parse_histogram(" num     #instances         #bytes  class name\n   1:           20          3000  a.Big\n   2:           80          1600  c.Growing\n   3:            1             8  b.Small\n").expect("after");
    let largest = rank_histogram_suspects(&after, 2);
    assert_eq!(largest.iter().map(|s| s.class_name.as_str()).collect::<Vec<_>>(), ["a.Big", "c.Growing"]);
    let growth = rank_growth_suspects(&before, &after, 2);
    assert_eq!(
        (growth.len(), growth[0].class_name.as_str(), growth[0].delta_bytes, growth[1].class_name.as_str()),
        (2, "a.Big", 2000, "c.Growing")
    );
}
