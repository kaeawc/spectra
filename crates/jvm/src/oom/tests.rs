//! Go's `oom_test.go`.

use super::*;
use crate::testfs::MapFs;

#[test]
fn classify_variants() {
    for (msg, want) in [
        ("Java heap space", Variant::HeapSpace),
        ("GC overhead limit exceeded", Variant::GcOverhead),
        ("Metaspace", Variant::Metaspace),
        ("Compressed class space", Variant::CompressedClassSpace),
        ("Direct buffer memory", Variant::DirectBuffer),
        ("unable to create new native thread", Variant::NativeThread),
        ("Requested array size exceeds VM limit", Variant::ArraySize),
        ("Map failed", Variant::NativeMemory),
        ("Out of swap space?", Variant::NativeMemory),
        ("some brand new message", Variant::Unknown),
    ] {
        assert_eq!(classify(msg), want, "{msg}");
    }
}

#[test]
fn compressed_class_space_before_metaspace() {
    assert_eq!(classify("Compressed class space"), Variant::CompressedClassSpace);
}

#[test]
fn scan_finds_multiple_occurrences() {
    let log = [
        "2026-08-31 10:00:00 INFO starting up",
        "Exception in thread \"main\" java.lang.OutOfMemoryError: Java heap space",
        "\tat com.acme.App.main(App.java:12)",
        "2026-08-31 10:05:00 WARN retry",
        "Caused by: java.lang.OutOfMemoryError: Metaspace",
    ]
    .join("\n");
    let events = scan(log.as_bytes());
    assert_eq!(events.len(), 2);
    assert_eq!((events[0].variant, events[0].line_no, events[0].message.as_str()), (Variant::HeapSpace, 2, "Java heap space"));
    assert_eq!((events[1].variant, events[1].line_no), (Variant::Metaspace, 5));
    let json = String::from_utf8(spectra_base::gojson::to_vec(&events[1]).expect("json")).expect("utf8");
    assert_eq!(json, r#"{"variant":"metaspace","message":"Metaspace","line_no":5}"#);
}

#[test]
fn scan_no_false_positive_on_plain_text() {
    assert!(scan("all good\nno errors here\n".as_bytes()).is_empty());
}

#[test]
fn scan_file_missing_dir_and_tail() {
    let padding = "x filler line to grow the file\n".repeat(1000);
    let content = format!("{padding}java.lang.OutOfMemoryError: Direct buffer memory\n");
    let fs = MapFs::new([("/logs/big.log", content.as_bytes())]);
    assert_eq!(scan_file(&fs, "/logs/nope.log", 1 << 20).expect_err("missing"), "open /logs/nope.log: no such file or directory");
    assert!(scan_file(&fs, "/logs", 0).expect("dir").is_empty());
    let events = scan_file(&fs, "/logs/big.log", 128).expect("tail");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].variant, Variant::DirectBuffer);
}

#[test]
fn every_variant_has_text() {
    for v in [
        Variant::HeapSpace,
        Variant::GcOverhead,
        Variant::Metaspace,
        Variant::CompressedClassSpace,
        Variant::DirectBuffer,
        Variant::NativeThread,
        Variant::ArraySize,
        Variant::NativeMemory,
        Variant::Unknown,
    ] {
        assert!(!v.human().is_empty() && !v.remediation().is_empty() && !v.as_str().is_empty());
    }
}
