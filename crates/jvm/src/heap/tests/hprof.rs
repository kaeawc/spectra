//! Go's `hprof_test.go`.

use super::super::hprof::{ARRAY_HEADER_BYTES, MAX_STRING_BYTES, parse_hprof};
use super::super::{ClassEntry, Histogram, Limits, parse_object_graph, rank_growth_suspects};
use super::Builder;
use crate::heap::analysis::{RUNTIME_JVM, Snapshot};

/// Go's `buildStandardDump`: 3 A and 2 B instances, an object array of A (4 elements), an int
/// array (10 elements), a root and a heap-dump info record; `a_extra` more A instances.
fn standard_dump(id_size: usize, a_extra: u64) -> Vec<u8> {
    let mut b = Builder::new(id_size);
    b.string_record(100, "com/acme/A");
    b.string_record(101, "com/acme/B");
    b.string_record(102, "[Lcom/acme/A;");
    b.load_class(1, 1, 100);
    b.load_class(2, 2, 101);
    b.load_class(3, 3, 102);
    let mut seg = Vec::new();
    b.heap_dump_info(&mut seg, 1, 100);
    b.root_sticky_class(&mut seg, 1);
    b.class_dump(&mut seg, 1, 24);
    b.class_dump(&mut seg, 2, 16);
    b.class_dump(&mut seg, 3, 0);
    for i in 0..3 + a_extra {
        b.instance_dump(&mut seg, 1000 + i, 1, 16);
    }
    b.instance_dump(&mut seg, 2000, 2, 8);
    b.instance_dump(&mut seg, 2001, 2, 8);
    b.object_array_dump(&mut seg, 3000, 4, 3);
    b.prim_array_dump(&mut seg, 4000, 10, 10, 4);
    b.heap_dump_segment(&seg);
    b.heap_dump_end();
    b.buf
}

fn entry<'a>(h: &'a Histogram, name: &str) -> &'a ClassEntry {
    h.entries.iter().find(|e| e.class_name == name).unwrap_or_else(|| panic!("{name} missing"))
}

#[test]
fn parse_hprof_histogram() {
    for id_size in [8usize, 4] {
        let h = parse_hprof(&standard_dump(id_size, 0)[..]).expect("parse");
        let a = entry(&h, "com.acme.A");
        assert_eq!((a.instances, a.bytes), (3, 72), "id {id_size}");
        let b = entry(&h, "com.acme.B");
        assert_eq!((b.instances, b.bytes), (2, 32));
        let oa = entry(&h, "[Lcom.acme.A;");
        assert_eq!((oa.instances, oa.bytes), (1, ARRAY_HEADER_BYTES + 4 * id_size as i64));
        let pa = entry(&h, "[I");
        assert_eq!((pa.instances, pa.bytes), (1, ARRAY_HEADER_BYTES + 40));
        let want = 72 + 32 + (ARRAY_HEADER_BYTES + 4 * id_size as i64) + (ARRAY_HEADER_BYTES + 40);
        assert_eq!((h.total.bytes, h.total.instances), (want, 7));
        assert_eq!((h.entries[0].class_name.as_str(), h.entries[0].rank), ("com.acme.A", 1));
    }
}

#[test]
fn parse_hprof_rejects_bad_header() {
    assert_eq!(parse_hprof(&b"NOT AN HPROF FILE"[..]).expect_err("bad"), "hprof: read header name: EOF");
    assert_eq!(parse_hprof(&b"NOT AN HPROF\0xxxxxxxxxxxx"[..]).expect_err("bad"), "hprof: not a JAVA PROFILE dump");
    let mut b = Builder::new(8);
    b.buf.truncate(19);
    b.u4(2);
    assert_eq!(parse_hprof(&b.buf[..]).expect_err("id size"), "hprof: unsupported identifier size 2");
}

#[test]
fn parse_hprof_rejects_unknown_sub_tag() {
    let mut b = Builder::new(8);
    b.heap_dump_segment(&[0x7A]);
    assert_eq!(parse_hprof(&b.buf[..]).expect_err("tag"), "hprof: unknown heap-dump sub-record tag 0x7a");
}

#[test]
fn parse_hprof_rejects_truncated_segment() {
    let mut b = Builder::new(8);
    b.u1(0x1C);
    b.u4(0);
    b.u4(64); // declared length, larger than the body
    let mut seg = Vec::new();
    b.root_sticky_class(&mut seg, 1);
    b.buf.extend(seg);
    let err = parse_hprof(&b.buf[..]).expect_err("truncated");
    assert_eq!(err, "hprof: truncated heap dump (55 of 64 bytes missing): unexpected EOF");
    let graph_err = parse_object_graph(&b.buf[..], Limits::default()).expect_err("truncated");
    assert_eq!(graph_err, "hprof: truncated heap dump: unexpected EOF");
}

#[test]
fn parse_hprof_rejects_oversized_string_record() {
    let mut b = Builder::new(8);
    b.u1(0x01);
    b.u4(0);
    b.u4(MAX_STRING_BYTES as u32 + 100);
    b.buf.extend(1u64.to_be_bytes());
    let err = parse_hprof(&b.buf[..]).expect_err("oversized");
    assert_eq!(err, format!("hprof: string record too large ({} bytes, max {MAX_STRING_BYTES})", MAX_STRING_BYTES + 92));
    assert_eq!(
        parse_object_graph(&b.buf[..], Limits::default()).expect_err("oversized"),
        format!("hprof: bad string length {}", MAX_STRING_BYTES + 92)
    );
}

#[test]
fn parse_hprof_short_records_report_go_errors() {
    // A record cut inside its header, and a skipped record cut inside its body.
    let mut b = Builder::new(8);
    b.u1(0x2C);
    b.u4(0);
    assert_eq!(parse_hprof(&b.buf[..]).expect_err("short"), "hprof: read record length: EOF");
    let mut b = Builder::new(8);
    b.u1(0x05);
    b.u4(0);
    b.u4(10);
    b.buf.extend([1, 2]);
    assert_eq!(parse_hprof(&b.buf[..]).expect_err("short"), "EOF");
    // A class dump cut mid-id inside a complete segment.
    let mut b = Builder::new(8);
    b.heap_dump_segment(&[0x20, 0, 0, 0]);
    assert_eq!(parse_hprof(&b.buf[..]).expect_err("short"), "unexpected EOF");
}

#[test]
fn parse_hprof_composes_with_analyzer() {
    let before = parse_hprof(&standard_dump(8, 0)[..]).expect("before");
    let after = parse_hprof(&standard_dump(8, 100)[..]).expect("after");
    let growth = crate::heap::analysis::rank_growth(Some(&before), Some(&after), 5).expect("growth");
    assert_eq!(growth[0].name, "com.acme.A");
    assert_eq!(growth[0].delta_count, 100);
    let suspects = rank_growth_suspects(&before, &after, 10);
    assert_eq!((suspects[0].class_name.as_str(), suspects[0].delta_count), ("com.acme.A", 100));
}

#[test]
fn hprof_histogram_is_a_snapshot() {
    let h = parse_hprof(&standard_dump(8, 0)[..]).expect("parse");
    assert_eq!(h.runtime(), RUNTIME_JVM);
    assert!(!h.records().is_empty());
}

#[test]
fn read_header_does_not_echo_content() {
    for input in ["TOP-SECRET-CONTENT\0rest".to_string(), format!("TOP-SECRET-CONTENT{}", "y".repeat(1 << 16))] {
        let err = parse_object_graph(input.as_bytes(), Limits::default()).expect_err("not hprof");
        assert!(!err.contains("TOP-SECRET"), "{err}");
    }
}

#[test]
fn empty_dump_histogram_json_is_null_entries() {
    let mut b = Builder::new(8);
    b.heap_dump_end();
    let h = parse_hprof(&b.buf[..]).expect("parse");
    let got = String::from_utf8(spectra_base::gojson::to_vec(&h).expect("json")).expect("utf8");
    assert_eq!(got, r#"{"entries":null,"total":{"rank":0,"instances":0,"bytes":0,"class_name":"Total"}}"#);
}
