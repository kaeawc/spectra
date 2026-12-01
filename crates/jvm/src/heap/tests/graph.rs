//! Go's `graph_test.go`, `dominators_test.go` and `paths_test.go`.

use std::collections::HashMap;

use super::super::graph::{GcRoot, JAVA_LANG_CLASS, Limits, ObjectGraph, RootKind, parse_object_graph};
use super::super::hprof::{
    ARRAY_HEADER_BYTES, ROOT_JAVA_FRAME, ROOT_JNI_LOCAL, ROOT_MONITOR_USED, ROOT_NATIVE_STACK, ROOT_THREAD_OBJECT, TYPE_INT, TYPE_OBJECT,
};
use super::super::{DominatorResult, RetainedSnapshot, compute_retained, dominators, rank_retained};
use super::{Builder, CLS_A, CLS_B, CLS_C, CLS_D, CLS_E, Synth, TNode, graph, node, standard_classes, step_ids};

fn graph_dump(id_size: usize) -> Vec<u8> {
    let mut b = Builder::new(id_size);
    b.string_record(100, "com/acme/A");
    b.string_record(101, "com/acme/B");
    b.string_record(102, "[Lcom/acme/A;");
    b.load_class(1, 1, 100);
    b.load_class(2, 2, 101);
    b.load_class(3, 3, 102);
    let mut seg = Vec::new();
    b.class_dump_fields(&mut seg, 1, 0, id_size as u32, &[], &[TYPE_OBJECT]);
    b.class_dump_fields(&mut seg, 2, 1, id_size as u32 + 4, &[], &[TYPE_INT]);
    b.class_dump_fields(&mut seg, 3, 0, 0, &[], &[]);
    let a = b.id_bytes(1001);
    b.instance_dump_data(&mut seg, 1000, 1, &a);
    let mut b_data = vec![0, 0, 0, 7];
    b_data.extend(b.id_bytes(1000));
    b.instance_dump_data(&mut seg, 1001, 2, &b_data);
    b.object_array_elems(&mut seg, 2000, 3, &[1000, 0]);
    b.prim_array_dump(&mut seg, 2001, 3, TYPE_INT, 4);
    b.root_jni_global(&mut seg, 1000);
    b.heap_dump_segment(&seg);
    b.heap_dump_end();
    b.buf
}

fn out_ids(g: &ObjectGraph, id: u64) -> Vec<u64> {
    g.index(id).map(|i| g.out(i).iter().map(|&o| g.id(o)).collect()).unwrap_or_default()
}

fn parse(data: &[u8]) -> ObjectGraph {
    parse_object_graph(data, Limits::default()).expect("parse")
}

#[test]
fn parse_object_graph_edges_and_roots() {
    for id_size in [8usize, 4] {
        let g = parse(&graph_dump(id_size));
        assert_eq!(g.unresolved, 0);
        let a = g.index(1000).expect("a");
        assert_eq!((g.class_name(a), g.shallow_size(a)), ("com.acme.A", id_size as i64));
        assert_eq!(out_ids(&g, 1000), [1, 1001], "instance: class object, then fields");
        assert_eq!(out_ids(&g, 1001), [2, 1000], "the superclass field at the right offset");
        assert_eq!(out_ids(&g, 2000), [1000], "null element dropped");
        assert_eq!(g.class_name(g.index(2000).expect("array")), "[Lcom.acme.A;");
        let p = g.index(2001).expect("prim");
        assert!(g.out(p).is_empty());
        assert_eq!(g.class_name(p), "[I");
        let cb = g.index(2).expect("class B");
        assert_eq!(g.display_name(cb), "class com.acme.B");
        assert_eq!(out_ids(&g, 2), [1]);
        assert_eq!(g.roots().iter().map(|&r| g.id(r)).collect::<Vec<_>>(), [1000]);
        assert_eq!(g.num_edges(), 6);
    }
}

#[test]
fn instance_before_class_dump() {
    for id_size in [8usize, 4] {
        let mut b = Builder::new(id_size);
        b.string_record(100, "com/acme/A");
        b.load_class(1, 1, 100);
        let mut seg = Vec::new();
        b.root_jni_global(&mut seg, 10);
        let r11 = b.id_bytes(11);
        b.instance_dump_data(&mut seg, 10, 1, &r11);
        let r0 = b.id_bytes(0);
        b.instance_dump_data(&mut seg, 11, 1, &r0);
        b.class_dump_fields(&mut seg, 1, 0, 24, &[], &[TYPE_OBJECT]);
        b.heap_dump_segment(&seg);
        let g = parse(&b.buf);
        assert_eq!(out_ids(&g, 10), [1, 11]);
        assert_eq!(g.shallow_size(g.index(10).expect("10")), 24);
    }
}

#[test]
fn unresolved_instances_are_counted() {
    let mut b = Builder::new(8);
    let mut seg = Vec::new();
    b.instance_dump_data(&mut seg, 10, 99, &[0; 8]);
    b.heap_dump_segment(&seg);
    let g = parse(&b.buf);
    assert_eq!(g.unresolved, 1);
    let i = g.index(10).expect("10");
    assert_eq!((g.class_name(i), g.shallow_size(i)), ("unknown-0x63", 8));
}

#[test]
fn parse_object_graph_rejects_bad_header() {
    assert!(parse_object_graph(&b"not an hprof"[..], Limits::default()).is_err());
}

fn want_retained(s: &RetainedSnapshot, want: &[(u64, i64)]) {
    for &(id, w) in want {
        let i = s.graph.index(id).unwrap_or_else(|| panic!("object 0x{id:x} missing"));
        assert_eq!(s.retained(i), w, "retained(0x{id:x})");
    }
}

type Scenario = (&'static str, fn(&mut Synth), &'static [(u64, i64)]);

#[test]
fn retained_from_hprof_scenarios() {
    let scenarios: [Scenario; 5] = [
        (
            "chain",
            |s| {
                s.obj(10, CLS_A, &[11]);
                s.obj(11, CLS_B, &[12]);
                s.obj(12, CLS_C, &[]);
                s.root(10);
            },
            &[(10, 7), (11, 6), (12, 4)],
        ),
        (
            "diamond",
            |s| {
                s.obj(10, CLS_A, &[11, 12]);
                s.obj(11, CLS_B, &[13]);
                s.obj(12, CLS_C, &[13]);
                s.obj(13, CLS_D, &[]);
                s.root(10);
            },
            &[(10, 15), (11, 2), (12, 4), (13, 8)],
        ),
        (
            "shared across roots",
            |s| {
                s.obj(10, CLS_A, &[13]);
                s.obj(11, CLS_B, &[13]);
                s.obj(13, CLS_D, &[]);
                s.root(10);
                s.root(11);
            },
            &[(10, 1), (11, 2), (13, 8)],
        ),
        (
            "cycle",
            |s| {
                s.obj(10, CLS_A, &[11]);
                s.obj(11, CLS_B, &[12]);
                s.obj(12, CLS_C, &[10]);
                s.root(10);
            },
            &[(10, 7), (11, 6), (12, 4)],
        ),
        (
            "unreachable",
            |s| {
                s.obj(10, CLS_A, &[]);
                s.obj(20, CLS_D, &[21]);
                s.obj(21, CLS_E, &[20]);
                s.root(10);
            },
            &[(10, 1), (20, 0), (21, 0)],
        ),
    ];
    for id_size in [8usize, 4] {
        for (name, build, want) in &scenarios {
            let mut s = Synth::new(id_size);
            standard_classes(&mut s);
            build(&mut s);
            let snap = s.parse();
            want_retained(&snap, want);
            assert!(snap.reachable_objects >= 5, "{name}: classes counted");
        }
    }
}

#[test]
fn retained_from_hprof_arrays() {
    for id_size in [8usize, 4] {
        let mut s = Synth::new(id_size);
        standard_classes(&mut s);
        s.class(9, "[LA;", 0, &[]);
        s.b.object_array_elems(&mut s.seg, 30, 9, &[10, 11, 0]);
        s.obj(10, CLS_A, &[31]);
        s.obj(11, CLS_B, &[]);
        s.b.prim_array_dump(&mut s.seg, 31, 5, TYPE_INT, 4);
        s.root(30);
        let snap = s.parse();
        let arr = ARRAY_HEADER_BYTES + 3 * id_size as i64;
        let prim = ARRAY_HEADER_BYTES + 20;
        want_retained(&snap, &[(30, arr + 1 + prim + 2), (10, 1 + prim), (11, 2), (31, prim)]);
        assert_eq!(snap.total_shallow_bytes, arr + prim + 1 + 2);
    }
}

#[test]
fn retained_from_hprof_static_field() {
    for id_size in [8usize, 4] {
        let mut s = Synth::new(id_size);
        standard_classes(&mut s);
        s.class(7, "com/acme/Cache", 0, &[40]);
        s.obj(40, CLS_E, &[41]);
        s.obj(41, CLS_D, &[]);
        let snap = s.parse();
        want_retained(&snap, &[(7, 24), (40, 24)]);
        let res = rank_retained(&snap, 1);
        assert_eq!(res.suspects.len(), 1);
        assert_eq!(res.suspects[0].class_name, "class com.acme.Cache");
        let all = rank_retained(&snap, 0);
        let class = all.classes.iter().find(|c| c.class_name == JAVA_LANG_CLASS).expect("java.lang.Class");
        assert_eq!((class.retained_bytes, class.instances), (24, 6));
    }
}

#[test]
fn object_and_edge_limits() {
    let err = parse_object_graph(&graph_dump(8)[..], Limits { max_objects: 2, ..Limits::default() }).expect_err("objects");
    assert_eq!(err, "hprof: heap has more than 2 objects, which exceeds the supported maximum");
    let err = parse_object_graph(&graph_dump(8)[..], Limits { max_edges: 1, ..Limits::default() }).expect_err("edges");
    assert_eq!(err, "hprof: heap has more than 1 references, which exceeds the supported maximum");
}

#[test]
fn superclass_cycle_terminates() {
    let mut b = Builder::new(8);
    b.string_record(100, "com/acme/A");
    b.string_record(101, "com/acme/B");
    b.load_class(1, 1, 100);
    b.load_class(2, 2, 101);
    let mut seg = Vec::new();
    b.class_dump_fields(&mut seg, 1, 2, 8, &[], &[]);
    b.class_dump_fields(&mut seg, 2, 1, 8, &[], &[]);
    b.instance_dump_data(&mut seg, 10, 1, &[]);
    b.root_jni_global(&mut seg, 10);
    b.heap_dump_segment(&seg);
    parse(&b.buf);
}

#[test]
fn oversized_instance_is_rejected() {
    for claimed in [0xFFFF_FFF0u32, 4096] {
        let mut b = Builder::new(8);
        let mut seg = vec![0x21];
        b.id_to(&mut seg, 10);
        seg.extend(0u32.to_be_bytes());
        b.id_to(&mut seg, 1);
        seg.extend(claimed.to_be_bytes());
        seg.extend([1, 2, 3, 4]);
        b.heap_dump_segment(&seg);
        let err = parse_object_graph(&b.buf[..], Limits::default()).expect_err("oversized");
        assert_eq!(
            err,
            format!("hprof: instance 0xa field data length {claimed} exceeds the remaining heap-dump segment or the 16777216 byte limit")
        );
    }
}

fn retained_by_id(res: &DominatorResult, id: u64) -> i64 {
    res.suspects.iter().find(|s| s.id == id).map_or(-1, |s| s.retained_bytes)
}

#[test]
fn dominators_diamond() {
    let g = graph(&[1], &[node(1, "A", 10, &[2, 3]), node(2, "B", 10, &[4]), node(3, "C", 10, &[4]), node(4, "D", 10, &[])]);
    let res = dominators(g, 0);
    assert_eq!((res.reachable_objects, res.reachable_bytes), (4, 40));
    assert_eq!(retained_by_id(&res, 1), 40);
    for id in [2, 3, 4] {
        assert_eq!(retained_by_id(&res, id), 10);
    }
    assert_eq!((res.suspects[0].id, res.suspects[0].percent_of_heap), (1, 100.0));
}

#[test]
fn dominators_cycle_unreachable_top_and_empty() {
    let res = dominators(graph(&[1], &[node(1, "A", 10, &[2]), node(2, "B", 10, &[1])]), 0);
    assert_eq!((retained_by_id(&res, 1), retained_by_id(&res, 2)), (20, 10));

    let res = dominators(graph(&[1], &[node(1, "A", 10, &[]), node(5, "Orphan", 7, &[])]), 0);
    assert_eq!(res.total_shallow_bytes, 17);
    assert_eq!((res.reachable_objects, res.reachable_bytes), (1, 10));
    assert_eq!(retained_by_id(&res, 5), -1);
    assert!(res.classes.iter().all(|c| c.class_name != "Orphan"));

    let res =
        dominators(graph(&[1, 2, 3, 4], &[node(1, "A", 30, &[]), node(2, "B", 20, &[]), node(3, "C", 10, &[]), node(4, "D", 20, &[])]), 2);
    assert_eq!((res.suspects.len(), res.classes.len()), (2, 2));
    assert_eq!((res.suspects[0].id, res.suspects[1].id), (1, 2), "equal retained sizes tie-break by id");
    assert_eq!((res.classes[0].class_name.as_str(), res.classes[1].class_name.as_str()), ("A", "B"));

    let res = dominators(graph(&[], &[]), 5);
    assert_eq!((res.reachable_objects, res.suspects.len(), res.classes.len()), (0, 0, 0));
    let json = String::from_utf8(spectra_base::gojson::to_vec(&res).expect("json")).expect("utf8");
    assert_eq!(json, r#"{"total_shallow_bytes":0,"reachable_objects":0,"reachable_bytes":0,"suspects":null}"#);
}

#[test]
fn class_retained_not_double_counted() {
    let g = graph(
        &[1],
        &[
            node(1, "Holder", 5, &[2]),
            node(2, "Node", 10, &[3]),
            node(3, "Node", 10, &[4]),
            node(4, "Node", 10, &[5]),
            node(5, "Leaf", 1, &[]),
        ],
    );
    let res = dominators(g, 0);
    let n = res.classes.iter().find(|c| c.class_name == "Node").expect("Node");
    assert_eq!((n.instances, n.shallow_bytes, n.retained_bytes), (3, 30, 31));
    assert_eq!((res.classes[0].class_name.as_str(), res.classes[0].retained_bytes), ("Holder", 36));
}

#[test]
fn dominators_deep_chain() {
    const N: u64 = 200_000;
    let nodes: Vec<TNode> =
        (0..N).map(|i| TNode { id: i + 1, class: "N", shallow: 1, out: if i + 1 < N { vec![i + 2] } else { Vec::new() } }).collect();
    let res = dominators(graph(&[1], &nodes), 1);
    assert_eq!((res.suspects[0].id, res.suspects[0].retained_bytes), (1, N as i64));
}

#[test]
fn immediate_dominator_accessors() {
    let g = graph(
        &[1, 2],
        &[node(1, "A", 1, &[3]), node(2, "B", 1, &[3]), node(3, "C", 1, &[4]), node(4, "D", 1, &[]), node(9, "Orphan", 1, &[])],
    );
    let idx: HashMap<u64, u32> = [1, 2, 3, 4, 9].into_iter().map(|id| (id, g.index(id).expect("id"))).collect();
    let s = compute_retained(g);
    assert_eq!(s.immediate_dominator(idx[&3]), None, "two roots reach C");
    assert_eq!(s.immediate_dominator(idx[&4]).map(|d| s.graph.id(d)), Some(3));
    assert!(!s.reachable(idx[&9]));
    assert_eq!(s.retained(idx[&9]), 0);
}

/// A small deterministic PRNG (xorshift64*) for the brute-force comparison.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }
}

/// Go's `bruteDominators`: by definition, v dominates w iff removing v makes w unreachable.
fn brute_dominators(n: usize, succ: &[Vec<usize>], roots: &[usize], shallow: &[i64]) -> (Vec<Option<usize>>, Vec<i64>, Vec<bool>) {
    let reach_without = |skip: Option<usize>| {
        let mut seen = vec![false; n];
        let mut stack: Vec<usize> = Vec::new();
        for &r in roots {
            if Some(r) != skip && !seen[r] {
                seen[r] = true;
                stack.push(r);
            }
        }
        while let Some(v) = stack.pop() {
            for &w in &succ[v] {
                if Some(w) != skip && !seen[w] {
                    seen[w] = true;
                    stack.push(w);
                }
            }
        }
        seen
    };
    let reach = reach_without(None);
    let mut dom = vec![vec![false; n]; n];
    for v in 0..n {
        if !reach[v] {
            continue;
        }
        let without = reach_without(Some(v));
        for w in 0..n {
            dom[v][w] = w != v && reach[w] && !without[w];
        }
    }
    let (mut idom, mut retained) = (vec![None; n], vec![0i64; n]);
    for w in 0..n {
        if !reach[w] {
            continue;
        }
        retained[w] = shallow[w];
        for v in 0..n {
            if dom[w][v] {
                retained[w] += shallow[v];
            }
            if dom[v][w] && idom[w].is_none_or(|i: usize| dom[i][v]) {
                idom[w] = Some(v);
            }
        }
    }
    (idom, retained, reach)
}

#[test]
fn lengauer_tarjan_matches_brute_force() {
    let mut rng = Rng(42);
    for iter in 0..300 {
        let n = 2 + rng.below(25);
        let mut succ = vec![Vec::new(); n];
        for _ in 0..rng.below(3 * n) {
            let (u, v) = (rng.below(n), rng.below(n));
            succ[u].push(v);
        }
        let roots: Vec<usize> = (0..1 + rng.below(3)).map(|_| rng.below(n)).collect();
        let shallow: Vec<i64> = (0..n).map(|_| 1 + rng.below(100) as i64).collect();
        let nodes: Vec<TNode> = (0..n)
            .map(|i| TNode { id: i as u64 + 1, class: "X", shallow: shallow[i], out: succ[i].iter().map(|&w| w as u64 + 1).collect() })
            .collect();
        let (want_idom, want_retained, reach) = brute_dominators(n, &succ, &roots, &shallow);
        let root_ids: Vec<u64> = roots.iter().map(|&r| r as u64 + 1).collect();
        let s = compute_retained(graph(&root_ids, &nodes));
        for i in 0..n {
            let obj = s.graph.index(i as u64 + 1).expect("node");
            assert_eq!(s.reachable(obj), reach[i], "iter {iter} node {i}");
            if !reach[i] {
                continue;
            }
            let got = s.immediate_dominator(obj).map(|d| s.graph.id(d) as usize - 1);
            assert_eq!(got, want_idom[i], "iter {iter} node {i}: idom (succ {succ:?} roots {roots:?})");
            assert_eq!(s.retained(obj), want_retained[i], "iter {iter} node {i}: retained");
        }
    }
}

#[test]
fn parse_gc_root_kinds() {
    for id_size in [8usize, 4] {
        let mut s = Synth::new(id_size);
        standard_classes(&mut s);
        for id in [10, 11, 12, 13] {
            s.obj(id, CLS_A, &[]);
        }
        s.obj(50, CLS_B, &[]);
        let b = &s.b;
        b.root_record(&mut s.seg, ROOT_JAVA_FRAME, 10, &[7, 0]);
        b.root_record(&mut s.seg, ROOT_THREAD_OBJECT, 50, &[7, 1]);
        b.root_record(&mut s.seg, ROOT_NATIVE_STACK, 11, &[7]);
        b.root_record(&mut s.seg, ROOT_MONITOR_USED, 12, &[]);
        b.root_record(&mut s.seg, ROOT_JNI_LOCAL, 13, &[9, 0]);
        s.root(10);
        let g = s.graph();
        let root = |kind, thread_id| (kind, thread_id);
        let want: [(u64, Vec<(RootKind, u64)>); 6] = [
            (10, vec![root(RootKind::JavaFrame, 50), root(RootKind::JniGlobal, 0)]),
            (11, vec![root(RootKind::NativeStack, 50)]),
            (12, vec![root(RootKind::MonitorUsed, 0)]),
            (13, vec![root(RootKind::JniLocal, 0)]),
            (50, vec![root(RootKind::ThreadObject, 0)]),
            (CLS_A, vec![root(RootKind::StickyClass, 0)]),
        ];
        for (id, w) in want {
            let got: Vec<(RootKind, u64)> = g.roots_of(g.index(id).expect("id")).iter().map(|r: &GcRoot| (r.kind, r.thread_id)).collect();
            assert_eq!(got, w, "id {id_size}: roots of 0x{id:x}");
        }
        assert_eq!(g.roots().len(), 10, "five objects and five sticky classes");
    }
}

#[test]
fn paths_to_gc_roots() {
    for id_size in [8usize, 4] {
        let mut s = Synth::new(id_size);
        standard_classes(&mut s);
        s.class(9, "com/acme/Holder", 0, &[20]);
        s.obj(20, CLS_A, &[21]);
        s.obj(21, CLS_B, &[22]);
        s.obj(22, CLS_C, &[23]);
        s.obj(23, CLS_D, &[]);
        s.obj(30, CLS_E, &[23]);
        s.b.root_record(&mut s.seg, ROOT_JAVA_FRAME, 30, &[1, 0]);
        let g = s.graph();
        let target = g.index(23).expect("target");
        let paths = g.paths_to_gc_roots(&[target], 5);
        assert_eq!(paths.len(), 2);
        assert_eq!(step_ids(&paths[0]), [30, 23]);
        assert_eq!(paths[0].roots[0].kind, RootKind::JavaFrame);
        assert_eq!(step_ids(&paths[1]), [9, 20, 21, 22, 23]);
        assert_eq!(paths[1].roots[0].kind, RootKind::StickyClass);
        assert!(paths[1].to_string().starts_with("[sticky_class] class com.acme.Holder (0x9) → A (0x14)"), "{}", paths[1]);
        assert_eq!(g.paths_to_gc_roots(&[target], 1).len(), 1);
        let by_class = g.paths_to_gc_roots(&g.instances_of("C"), 1);
        assert_eq!(by_class.len(), 1);
        assert_eq!(step_ids(&by_class[0]), [9, 20, 21, 22]);
        assert!(g.instances_of("Nope").is_empty());
    }
}

#[test]
fn paths_to_gc_roots_unreachable() {
    let mut s = Synth::new(8);
    standard_classes(&mut s);
    s.obj(40, CLS_A, &[41]);
    s.obj(41, CLS_B, &[]);
    let g = s.graph();
    assert!(g.paths_to_gc_roots(&[g.index(41).expect("orphan")], 3).is_empty());
    assert!(g.paths_to_gc_roots(&[], 3).is_empty());
}
