use super::*;

const SAMPLE_VMMAP: &str = "==== Non-writable regions for process 47118
REGION TYPE                    START - END         [ VSIZE  RSDNT  DIRTY   SWAP] PRT/MAX SHRMOD PURGE    REGION DETAIL
__TEXT                      102300000-102388000    [  544K   528K     0K     0K] r-x/r-x SM=COW          /bin/zsh
shared memory               1023b8000-1023c0000    [   32K    32K    32K     0K] r--/r-- SM=SHM
MALLOC_TINY                 300000000-300100000    [ 1024K   256K   200K     0K] rw-/rwx SM=PRV
JIT region                  400000000-400100000    [ 1024K   512K   512K     0K] rwx/rwx SM=PRV
__DATA                      500000000-500010000    [   64K    64K    40K     0K] rw-/rw- SM=COW          /usr/lib/foo.dylib
";

const K: i64 = 1024;

// Go: TestParseComposition.
#[test]
fn composition() {
    let c = parse(SAMPLE_VMMAP, 0);
    assert_eq!(c.total_dirty_bytes, 784 * K);
    assert_eq!(c.shared_resident_bytes, 32 * K, "only the SM=SHM region");
    assert_eq!(c.file_backed_dirty_bytes, 40 * K);
    assert_eq!(c.anonymous_dirty_bytes, 744 * K);
    assert_eq!(c.executable_resident_bytes, 1040 * K);
}

// Go: TestParseRWXFlagged.
#[test]
fn rwx_flagged() {
    let c = parse(SAMPLE_VMMAP, 0);
    // MALLOC_TINY is rw-/rwx: only its maximum protection is RWX.
    assert_eq!(c.rwx_regions.len(), 1, "{:?}", c.rwx_regions);
    assert_eq!((c.rwx_regions[0].kind.as_str(), c.rwx_regions[0].prot.as_str()), ("JIT region", "rwx"));
}

// Go: TestParseTopDirty.
#[test]
fn top_dirty() {
    let c = parse(SAMPLE_VMMAP, 2);
    let kinds: Vec<&str> = c.top_dirty.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(kinds, ["JIT region", "MALLOC_TINY"]);
}

// Go: TestIsRWX.
#[test]
fn rwx_classification() {
    assert!(is_rwx("rwx") && !is_rwx("rw-") && !is_rwx("r-x") && !is_rwx("---"));
}

// Go: TestParseSize.
#[test]
fn sizes() {
    for (input, want) in [("0K", 0), ("544K", 544 * K), ("1.5M", (1.5 * (1 << 20) as f64) as i64), ("2G", 2 << 30), ("", 0)] {
        assert_eq!(parse_size(input), want, "{input:?}");
    }
}

#[test]
fn detail_is_sanitized_and_ties_order_by_address() {
    let out = "B  2000-3000 [ 4K 4K 4K 0K] rw-/rwx SM=PRV  /tmp/a\tb\x1b\n\
               A  1000-2000 [ 4K 4K 4K 0K] r--/r-- SM=ALI\n";
    let c = parse(out, 0);
    assert_eq!(c.top_dirty[0].addr_start, "1000");
    assert_eq!(c.top_dirty[1].detail, "/tmp/a b");
    assert_eq!(c.shared_resident_bytes, 4 * K);
    assert!(c.rwx_regions.is_empty());
}

#[test]
fn json_omits_empty_lists() {
    let got = String::from_utf8(gojson::to_vec(&parse("", 0)).expect("json")).expect("utf8");
    assert_eq!(
        got,
        r#"{"total_resident_bytes":0,"total_dirty_bytes":0,"shared_resident_bytes":0,"file_backed_dirty_bytes":0,"anonymous_dirty_bytes":0,"writable_resident_bytes":0,"executable_resident_bytes":0}"#
    );
}
