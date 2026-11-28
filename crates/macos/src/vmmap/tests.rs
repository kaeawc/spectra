use super::*;

const SAMPLE_SUMMARY: &str = "Process:         Foo [4012]
Physical footprint:         1665K
Physical footprint (peak):  1681K

                                VIRTUAL RESIDENT    DIRTY  SWAPPED VOLATILE   NONVOL    EMPTY   REGION
REGION TYPE                        SIZE     SIZE     SIZE     SIZE     SIZE     SIZE     SIZE    COUNT (non-coalesced)
===========                     ======= ========    =====  ======= ========   ======    =====  =======
MALLOC guard page                   96K       0K       0K       0K       0K       0K       0K        6
MALLOC_SMALL                      40.0M     304K     304K       0K       0K       0K       0K        5         see MALLOC ZONE table below
Stack                             8176K      32K      32K       0K       0K       0K       0K        1
__DATA                             232K     232K     148K       0K       0K       0K       0K       46
unused but dirty shlib __DATA      112K     112K     112K       0K       0K       0K       0K       32
===========                     ======= ========    =====  ======= ========   ======    =====  =======
TOTAL                            929.0M   263.9M    1681K       8K       0K      16K       0K      299
                                 VIRTUAL   RESIDENT      DIRTY    SWAPPED ALLOCATION
MALLOC ZONE                         SIZE       SIZE       SIZE       SIZE      COUNT
DefaultMallocZone_0x1              176.0M       752K       752K         0K       2747
";

// Real `vmmap -summary` captures from macOS 26.6 (Go's testdata; Slack's starts with a
// malloc-zone warning).
const FINDER: &str = include_str!("../../../../internal/vmmap/testdata/finder_summary.txt");
const SLACK: &str = include_str!("../../../../internal/vmmap/testdata/slack_summary.txt");

const K: i64 = 1 << 10;
const M: f64 = (1 << 20) as f64;

fn mb(v: f64) -> i64 {
    (v * M) as i64
}

// Go: TestParseFootprintAndTotal.
#[test]
fn footprint_and_total() {
    let s = parse(SAMPLE_SUMMARY, 0);
    assert_eq!(s.footprint_bytes, 1665 * K);
    assert_eq!(s.footprint_peak_bytes, 1681 * K);
    assert_eq!((s.total_dirty_bytes, s.total_swapped_bytes), (1681 * K, 8 * K));
}

// Go: TestParseRegionsRankedByDirtyAndNamesWithSpaces.
#[test]
fn regions_ranked_by_dirty_and_names_with_spaces() {
    let s = parse(SAMPLE_SUMMARY, 0);
    assert!(s.regions.iter().all(|r| r.kind != "DefaultMallocZone_0x1" && r.kind != "TOTAL"), "region table bled past TOTAL");
    assert_eq!((s.regions[0].kind.as_str(), s.regions[0].dirty_bytes), ("MALLOC_SMALL", 304 * K));
    assert!(s.regions.iter().any(|r| r.kind == "unused but dirty shlib __DATA" && r.dirty_bytes == 112 * K), "{:?}", s.regions);
    assert_eq!(s.regions[0].virtual_bytes, mb(40.0));
}

// Go: TestParseTopN.
#[test]
fn top_n() {
    assert_eq!(parse(SAMPLE_SUMMARY, 2).regions.len(), 2);
    assert_eq!(parse(SAMPLE_SUMMARY, -1).regions.len(), 5, "a negative top keeps all, as Go's topN > 0 check");
}

// Go: TestParseSizes.
#[test]
fn sizes() {
    for (input, want) in [("0K", 0), ("16K", 16 * K), ("128.0M", mb(128.0)), ("2G", 2 << 30), ("512B", 512), ("", 0), ("junk", 0)] {
        assert_eq!(parse_size(input), want, "{input:?}");
    }
}

fn find(rs: &[Region], kind: &str) -> Region {
    rs.iter().find(|r| r.kind == kind).cloned().unwrap_or_else(|| panic!("region {kind:?} not parsed; got {rs:?}"))
}

fn region(kind: &str, virtual_bytes: i64, resident_bytes: i64, dirty_bytes: i64) -> Region {
    Region { kind: kind.into(), virtual_bytes, resident_bytes, dirty_bytes, swapped_bytes: 0 }
}

// Go: TestParseRealOutputKeepsColumnsForNumericTypeNames.
#[test]
fn real_output_keeps_columns_for_numeric_type_names() {
    let cases = [
        // The trailing 22 is part of the name, not the virtual size.
        (FINDER, region("Memory Tag 22", mb(64.0), 16 * K, 16 * K)),
        (SLACK, region("Memory Tag 253", 32 << 30, mb(71.5), mb(36.4))),
        (SLACK, region("Memory Tag 255 (reserved)", 320 * K, 0, 0)),
        // Bare byte counts without a unit suffix.
        (FINDER, region("__CTF", 824, 824, 0)),
        (FINDER, region("dyld private memory", 160 * K, 56, 56)),
        // Trailing annotation after the REGION COUNT column.
        (FINDER, region("MALLOC_SMALL", mb(74.3), mb(28.7), mb(27.5))),
    ];
    for (fixture, want) in cases {
        assert_eq!(find(&parse(fixture, 0).regions, &want.kind), want);
    }
}

// Go: TestParseRealOutputRegionsSumToTotal.
#[test]
fn real_output_regions_sum_to_total() {
    for fixture in [FINDER, SLACK] {
        let s = parse(fixture, 0);
        assert!(s.footprint_bytes != 0 && s.total_dirty_bytes != 0, "{s:?}");
        assert!(s.regions.iter().all(|r| !r.kind.is_empty() && r.kind != "TOTAL"));
        let dirty: i64 = s.regions.iter().map(|r| r.dirty_bytes).sum();
        let swapped: i64 = s.regions.iter().map(|r| r.swapped_bytes).sum();
        // Rows are rounded to 0.1M, so allow 1% drift from TOTAL.
        assert!((dirty - s.total_dirty_bytes).abs() <= s.total_dirty_bytes / 100, "dirty {dirty} vs {}", s.total_dirty_bytes);
        assert_eq!(swapped, s.total_swapped_bytes);
    }
}

#[test]
fn json_matches_go_shape() {
    // No table: Go's nil Regions is null, and a zero peak is omitted.
    let got = String::from_utf8(gojson::to_vec(&parse("Physical footprint: 2K\n", 0)).expect("json")).expect("utf8");
    assert_eq!(
        got,
        r#"{"footprint_bytes":2048,"regions":null,"total_virtual_bytes":0,"total_resident_bytes":0,"total_dirty_bytes":0,"total_swapped_bytes":0}"#
    );
}

#[test]
fn sizes_follow_go_parse_float() {
    assert_eq!(parse_size("1.5e1K"), 15 * K);
    assert_eq!(parse_size("-2K"), -2 * K);
    assert_eq!(parse_size("1e400"), 0, "a range error is 0, as Go's err != nil");
    assert_eq!(parse_size("infK"), i64::MAX);
    assert_eq!(parse_size("K"), 0);
    assert_eq!(parse_size(" 3M "), 3 << 20);
}

#[test]
fn row_needs_four_value_columns_and_a_name() {
    assert_eq!(parse_region_row("A 1K 2K 3K", 3), None);
    assert_eq!(parse_region_row("1K 2K 3K 4K", 4), None, "no name before the numbers");
    assert_eq!(parse_region_row("A x 1K 2K 3K", 4), None, "a non-size inside the value columns");
    assert_eq!(parse_region_row("A B 1K 2K 3K 4K 5 note", 5), Some(("A B".into(), [K, 2 * K, 3 * K, 4 * K])));
}
