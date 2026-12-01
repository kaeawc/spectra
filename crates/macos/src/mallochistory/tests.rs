use super::*;

const ALL_BY_SIZE_OUT: &str = "Malloc stack logging: recording malloc and VM allocation stacks
8 calls for 131072 bytes: thread_7fff | start | main | foo | malloc
16 calls for 262144 bytes: thread_7fff | start | main | bar | operator new
2 calls for 4096 bytes: thread_7fff | start | helper | calloc
";

// Go: TestParseAllBySizeRankedByBytes.
#[test]
fn all_by_size_ranked_by_bytes() {
    let sites = parse_all_by_size(ALL_BY_SIZE_OUT, 0);
    assert_eq!(sites.len(), 3);
    assert_eq!((sites[0].bytes, sites[0].calls), (262144, 16));
    assert_eq!(sites[0].stack.last().map(String::as_str), Some("operator new"));
}

// Go: TestParseAllBySizeTopN.
#[test]
fn all_by_size_top_n() {
    assert_eq!(parse_all_by_size(ALL_BY_SIZE_OUT, 2).len(), 2);
}

// Go: TestParseAddress.
#[test]
fn address() {
    let out = "ALLOC 0x600000abcdef-0x600000abce00 [size=17]: thread_1 | start | main | leak | malloc\n\
               FREE  0x600000abcdef: thread_1 | start | teardown | free\n";
    let traces = parse_address(out);
    assert_eq!(traces.len(), 2);
    assert_eq!((traces[0].kind.as_str(), traces[0].frames.last().map(String::as_str)), ("ALLOC", Some("malloc")));
    assert_eq!(traces[1].kind, "FREE");
}

// Go: TestStackLoggingDisabled.
#[test]
fn stack_logging_disabled_texts() {
    for s in [
        "malloc_history: stack logging not enabled for this process",
        "Malloc stack logging was not enabled",
        "error: no malloc stack logging",
        "The target process has no stack logs.  Run it with the MallocStackLogging environment variable set to get stack logs.",
    ] {
        assert!(stack_logging_disabled(s), "{s:?}");
    }
    assert!(!stack_logging_disabled(ALL_BY_SIZE_OUT), "a real recording must not be flagged disabled");
}

// Go: TestSplitStackSanitizes.
#[test]
fn split_stack_sanitizes() {
    assert_eq!(split_stack("start | ma\x1bin |  | leak\x07 "), ["start", "main", "leak"]);
}

#[test]
fn go_regexp_classes_are_ascii() {
    // Go's \b is an ASCII word boundary: "ALLOCé" still has one after the C.
    assert_eq!(parse_address("ALLOCé x: a | b\n").len(), 1);
    assert!(parse_address("ALLOCATED x: a\n").is_empty());
    // Go's \s is [\t\n\f\r ]: a non-breaking space does not separate the count from "calls".
    assert!(parse_all_by_size("8\u{a0}calls for 1 bytes: a\n", 0).is_empty());
    // \d is ASCII, and a stack of only separators is Go's nil slice.
    assert!(parse_all_by_size("٣ calls for 1 bytes: a\n", 0).is_empty());
    let sites = parse_all_by_size("1 call for 99999999999999999999 bytes: |\n", 0);
    assert_eq!((sites[0].bytes, sites[0].stack.is_empty()), (i64::MAX, true));
}

#[test]
fn ties_rank_by_calls() {
    let sites = parse_all_by_size("1 call for 8 bytes: a\n3 calls for 8 bytes: b\n", 0);
    assert_eq!(sites[0].calls, 3);
}
