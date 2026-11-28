//! Go's `leaks_test.go`.

use super::super::graph::{JAVA_LANG_CLASS, RootKind};
use super::super::hprof::{ARRAY_HEADER_BYTES, TYPE_BYTE};
use super::super::leaks::{DEFAULT_LEAK_THRESHOLD_PERCENT, LEAK_SUSPECT_CLASS, LEAK_SUSPECT_OBJECT, format_bytes};
use super::super::{LeakOptions, compute_retained, leak_suspects};
use super::{Synth, graph, step_ids};

/// Go's `buildCacheLeak`: class Cache --static--> map(100) -> table(101, Entry[50]) ->
/// entry(200+i) -> byte[1000] (300+i), plus small independently rooted noise.
fn cache_leak(id_size: usize) -> Synth {
    let mut s = Synth::new(id_size);
    s.class(1, "com/acme/Cache", 0, &[100]);
    s.class(2, "com/acme/Map", 24, &[]);
    s.class(3, "com/acme/Entry", 16, &[]);
    s.class(4, "[Lcom/acme/Entry;", 0, &[]);
    s.class(5, "com/acme/Noise", 8, &[]);
    s.obj(100, 2, &[101]);
    let mut entries = Vec::new();
    for i in 0..50 {
        entries.push(200 + i);
        s.obj(200 + i, 3, &[300 + i]);
        s.b.prim_array_dump(&mut s.seg, 300 + i, 1000, TYPE_BYTE, 1);
    }
    s.b.object_array_elems(&mut s.seg, 101, 4, &entries);
    for i in 0..20 {
        s.obj(500 + i, 5, &[]);
        s.root(500 + i);
    }
    s
}

#[test]
fn leak_suspects_static_cache() {
    for id_size in [8usize, 4] {
        let rep = leak_suspects(&cache_leak(id_size).parse(), LeakOptions::default());
        assert_eq!(rep.suspects.len(), 1, "{:?}", rep.suspects);
        let sus = &rep.suspects[0];
        let table = ARRAY_HEADER_BYTES + 50 * id_size as i64;
        let want = 24 + table + 50 * (16 + ARRAY_HEADER_BYTES + 1000);
        assert_eq!((sus.kind.as_str(), sus.class_name.as_str(), sus.retained_bytes), (LEAK_SUSPECT_OBJECT, "class com.acme.Cache", want));
        let acc = sus.accumulation.as_ref().expect("accumulation");
        assert_eq!((acc.id, acc.class_name.as_str(), acc.direct_children, acc.depth), (101, "[Lcom.acme.Entry;", 50, 2));
        let p = sus.path_to_root.as_ref().expect("path");
        assert_eq!(step_ids(p), [1, 100, 101]);
        assert_eq!(p.roots[0].kind, RootKind::StickyClass);
        for want in [
            "class com.acme.Cache (0x1) retains",
            "accumulates in [Lcom.acme.Entry; (0x65)",
            "across 50 directly dominated objects",
            "[sticky_class]",
        ] {
            assert!(sus.description.contains(want), "missing {want:?}: {}", sus.description);
        }
    }
}

#[test]
fn leak_suspects_class_group() {
    let mut s = Synth::new(8);
    s.class(1, "com/acme/Session", 32, &[]);
    s.class(2, "com/acme/Small", 8, &[]);
    for i in 0..30 {
        s.obj(100 + i, 1, &[200 + i]);
        s.b.prim_array_dump(&mut s.seg, 200 + i, 1000, TYPE_BYTE, 1);
        s.root(100 + i);
    }
    s.obj(400, 2, &[]);
    s.root(400);
    let rep = leak_suspects(&s.parse(), LeakOptions::default());
    assert_eq!(rep.suspects.len(), 1);
    let sus = &rep.suspects[0];
    assert_eq!((sus.kind.as_str(), sus.class_name.as_str(), sus.instances), (LEAK_SUSPECT_CLASS, "com.acme.Session", 30));
    assert_eq!(sus.retained_bytes, 30 * (32 + ARRAY_HEADER_BYTES + 1000));
    assert_eq!(sus.path_to_root.as_ref().expect("path").roots[0].kind, RootKind::JniGlobal);
    assert!(sus.description.contains("30 instances of com.acme.Session"), "{}", sus.description);
}

#[test]
fn leak_suspects_threshold_and_empty() {
    let snap = cache_leak(8).parse();
    assert!(leak_suspects(&snap, LeakOptions { threshold_percent: 100.0, ..LeakOptions::default() }).suspects.is_empty());
    let rep = leak_suspects(&compute_retained(graph(&[], &[])), LeakOptions::default());
    assert!(rep.suspects.is_empty());
    assert_eq!(rep.threshold_percent, DEFAULT_LEAK_THRESHOLD_PERCENT);
    let json = String::from_utf8(spectra_base::gojson::to_vec(&rep).expect("json")).expect("utf8");
    assert_eq!(json, r#"{"total_shallow_bytes":0,"reachable_objects":0,"reachable_bytes":0,"threshold_percent":10,"suspects":null}"#);
}

#[test]
fn leak_suspects_ignore_class_object_grouping() {
    let mut s = Synth::new(8);
    for i in 0..30u64 {
        s.class(1 + i, &format!("com/acme/Holder{i}"), 8, &[200 + i]);
        s.b.prim_array_dump(&mut s.seg, 200 + i, 1000, TYPE_BYTE, 1);
    }
    let rep = leak_suspects(&s.parse(), LeakOptions::default());
    assert!(rep.suspects.iter().all(|s| s.class_name != JAVA_LANG_CLASS));
    assert!(rep.suspects.is_empty());
}

#[test]
fn format_bytes_matches_go() {
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(1536), "1.5 KiB");
    assert_eq!(format_bytes(3 << 20), "3.0 MiB");
    assert_eq!(format_bytes(-5), "-5 B");
}
