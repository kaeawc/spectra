//! `.hprof` dumps built from an object-graph model: the class histogram counts instances,
//! retained sizes equal a brute-force dominator computation, and truncated or corrupted streams
//! never panic.

use std::collections::{BTreeMap, HashSet};

use spectra_jvm::heap::{self, Limits, ObjectGraph, compute_retained, parse_hprof, parse_object_graph};
use tear_pbt::prelude::*;

const TYPE_INT: u8 = 10;
const TYPE_OBJECT: u8 = 2;

struct Dump {
    id_size: usize,
    buf: Vec<u8>,
}

impl Dump {
    fn new(id_size: usize) -> Dump {
        let mut d = Dump { id_size, buf: b"JAVA PROFILE 1.0.2\0".to_vec() };
        d.buf.extend((id_size as u32).to_be_bytes());
        d.buf.extend(0u64.to_be_bytes());
        d
    }

    fn id(&self, v: u64) -> Vec<u8> {
        if self.id_size == 4 { (v as u32).to_be_bytes().to_vec() } else { v.to_be_bytes().to_vec() }
    }

    fn record(&mut self, tag: u8, body: &[u8]) {
        self.buf.push(tag);
        self.buf.extend(0u32.to_be_bytes());
        self.buf.extend((body.len() as u32).to_be_bytes());
        self.buf.extend(body);
    }

    fn class(&mut self, seg: &mut Vec<u8>, id: u64, name: &str, size: u32) {
        let mut s = self.id(500 + id);
        s.extend(name.as_bytes());
        self.record(0x01, &s);
        let mut lc = (id as u32).to_be_bytes().to_vec();
        lc.extend(self.id(id));
        lc.extend(0u32.to_be_bytes());
        lc.extend(self.id(500 + id));
        self.record(0x02, &lc);
        seg.push(0x20);
        seg.extend(self.id(id));
        seg.extend(0u32.to_be_bytes());
        for _ in 0..6 {
            seg.extend(self.id(0));
        }
        seg.extend(size.to_be_bytes());
        seg.extend(0u16.to_be_bytes());
        seg.extend(0u16.to_be_bytes());
        seg.extend(3u16.to_be_bytes());
        for t in [TYPE_INT, TYPE_OBJECT, TYPE_OBJECT] {
            seg.extend(self.id(0));
            seg.push(t);
        }
        seg.push(0x05);
        seg.extend(self.id(id));
    }

    fn instance(&self, seg: &mut Vec<u8>, id: u64, class: u64, refs: [u64; 2]) {
        seg.push(0x21);
        seg.extend(self.id(id));
        seg.extend(0u32.to_be_bytes());
        seg.extend(self.id(class));
        seg.extend((4 + 2 * self.id_size as u32).to_be_bytes());
        seg.extend([0, 0, 0, 7]);
        for r in refs {
            seg.extend(self.id(r));
        }
    }

    fn root(&self, seg: &mut Vec<u8>, id: u64) {
        seg.push(0x01);
        seg.extend(self.id(id));
        seg.extend(self.id(0));
    }
}

#[derive(Clone, Debug)]
struct Model {
    id_size: usize,
    /// Per object: class (0..3) and two optional references to other objects.
    objs: Vec<(usize, [Option<usize>; 2])>,
    roots: Vec<usize>,
}

const SIZES: [u32; 3] = [8, 24, 100];
const BASE: u64 = 1000;

fn model() -> Gen<Model> {
    gens::usize_range(0..=7).flat_map(|n| {
        let r = move || gens::option(gens::usize_range(0..=n.max(1) - 1));
        gens::tuple((
            gens::constant_from([4usize, 8]),
            gens::vec(gens::tuple((gens::usize_range(0..=2), gens::tuple((r(), r())))), n..=n),
            gens::vec(gens::usize_range(0..=n.max(1) - 1), 0..=2),
        ))
        .map(move |(id_size, objs, roots)| Model {
            id_size,
            objs: objs.into_iter().map(|(c, (a, b))| (c, [a.filter(|_| n > 0), b.filter(|_| n > 0)])).collect(),
            roots: if n == 0 { Vec::new() } else { roots },
        })
    })
}

fn build(m: &Model) -> Vec<u8> {
    let mut d = Dump::new(m.id_size);
    let mut seg = Vec::new();
    for (i, size) in SIZES.iter().enumerate() {
        d.class(&mut seg, 1 + i as u64, &format!("C{i}"), *size);
    }
    for (i, (class, refs)) in m.objs.iter().enumerate() {
        let r = refs.map(|x| x.map_or(0, |j| BASE + j as u64));
        d.instance(&mut seg, BASE + i as u64, 1 + *class as u64, r);
    }
    for r in &m.roots {
        d.root(&mut seg, BASE + *r as u64);
    }
    d.record(0x1C, &seg);
    d.record(0x2C, &[]);
    d.buf
}

fn reach(g: &ObjectGraph, removed: Option<u32>) -> HashSet<u32> {
    let mut seen = HashSet::new();
    let mut stack: Vec<u32> = g.roots().iter().copied().filter(|r| Some(*r) != removed).collect();
    while let Some(x) = stack.pop() {
        if Some(x) == removed || !seen.insert(x) {
            continue;
        }
        stack.extend(g.out(x));
    }
    seen
}

#[tear_pbt::test]
fn retained_sizes_match_brute_force_dominators() {
    property(model(), |cx, m| {
        let g = parse_object_graph(&build(&m)[..], Limits::default()).expect("valid dump");
        let live = reach(&g, None);
        let s = compute_retained(g);
        let g = parse_object_graph(&build(&m)[..], Limits::default()).expect("valid dump");
        cx.collect(if live.len() > 4 { "large reachable set" } else { "small" });
        for i in 0..g.len() as u32 {
            prop_assert_eq!(s.reachable(i), live.contains(&i), "object {i}");
            if !live.contains(&i) {
                prop_assert_eq!(s.retained(i), 0);
                continue;
            }
            let without = reach(&g, Some(i));
            let dominated: i64 = live.iter().filter(|j| !without.contains(j)).map(|j| g.shallow_size(*j)).sum();
            prop_assert_eq!(s.retained(i), dominated, "object {i} in {m:?}");
            if let Some(d) = s.immediate_dominator(i) {
                prop_assert!(!reach(&g, Some(d)).contains(&i), "idom {d} of {i} does not dominate it");
                prop_assert!(s.retained(d) >= s.retained(i) + g.shallow_size(d));
            }
        }
        let top = rank_total(&s, &g);
        prop_assert!(top <= live.iter().map(|j| g.shallow_size(*j)).sum::<i64>());
    })
    .check();
}

fn rank_total(s: &heap::RetainedSnapshot, g: &ObjectGraph) -> i64 {
    heap::rank_retained(s, 0).suspects.iter().map(|x| x.retained_bytes).max().unwrap_or(0).min(g.len() as i64 * 1_000_000)
}

#[tear_pbt::test]
fn histogram_counts_instances_per_class() {
    property(model(), |_cx, m| {
        let h = parse_hprof(&build(&m)[..]).expect("valid dump");
        let mut want: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        for (c, _) in &m.objs {
            let e = want.entry(format!("C{c}")).or_default();
            e.0 += 1;
            e.1 += i64::from(SIZES[*c]);
        }
        let got: BTreeMap<String, (i64, i64)> =
            h.entries.iter().filter(|e| e.class_name.starts_with('C')).map(|e| (e.class_name.clone(), (e.instances, e.bytes))).collect();
        prop_assert_eq!(got, want);
        prop_assert!(h.entries.windows(2).all(|w| w[0].bytes >= w[1].bytes), "largest classes first");
    })
    .check();
}

#[tear_pbt::test]
fn truncated_dumps_never_panic() {
    property((model(), gens::usize_range(0..=4000)), |_cx, (m, cut)| {
        let data = build(&m);
        let data = &data[..cut.min(data.len())];
        let _ = parse_hprof(data);
        let _ = parse_object_graph(data, Limits::default());
    })
    .check();
}

#[tear_pbt::test]
fn corrupted_dumps_never_panic() {
    property((model(), gens::vec(gens::tuple((gens::usize_range(0..=2000), gens::u8_range(0..=255))), 1..=4)), |_cx, (m, edits)| {
        let mut data = build(&m);
        for (at, b) in edits {
            let n = data.len();
            data[at % n] = b;
        }
        if let Ok(g) = parse_object_graph(&data[..], Limits::default()) {
            let s = compute_retained(g);
            let _ = heap::rank_retained(&s, 3);
        }
        let _ = parse_hprof(&data[..]);
    })
    .check();
}

#[tear_pbt::test]
fn arbitrary_bytes_behind_a_valid_header_never_panic() {
    property(gens::bytes().max_len(64), |_cx, tail| {
        for id in [4usize, 8] {
            let mut d = Dump::new(id).buf;
            d.extend_from_slice(&tail);
            let _ = parse_hprof(&d[..]);
            let _ = parse_object_graph(&d[..], Limits::default());
        }
    })
    .check();
}
