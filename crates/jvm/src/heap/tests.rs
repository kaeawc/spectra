//! Go's `internal/heap` tests: `hprof_test.go`'s builder and the synthetic dumps the graph,
//! dominator, leak and path tests share.

mod analysis;
mod graph;
mod hprof;
mod leaks;

use super::graph::{ClassKey, Limits, ObjectGraph, RawRoot, RootKind, parse_object_graph};
use super::hprof::{TYPE_INT, TYPE_OBJECT};
use super::{RetainedSnapshot, compute_retained};

/// A spec-valid `.hprof` byte stream (Go's `hprofBuilder`); it doubles as documentation of the
/// record layout the parser reads.
pub(super) struct Builder {
    pub buf: Vec<u8>,
    pub id_size: usize,
}

impl Builder {
    pub fn new(id_size: usize) -> Builder {
        let mut b = Builder { buf: b"JAVA PROFILE 1.0.2\0".to_vec(), id_size };
        b.u4(id_size as u32);
        b.buf.extend(0u64.to_be_bytes());
        b
    }

    pub fn u1(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u4(&mut self, v: u32) {
        self.buf.extend(v.to_be_bytes());
    }

    pub fn id_bytes(&self, v: u64) -> Vec<u8> {
        if self.id_size == 4 { (v as u32).to_be_bytes().to_vec() } else { v.to_be_bytes().to_vec() }
    }

    pub fn id_to(&self, w: &mut Vec<u8>, v: u64) {
        w.extend(self.id_bytes(v));
    }

    pub fn record(&mut self, tag: u8, body: &[u8]) {
        self.u1(tag);
        self.u4(0);
        self.u4(body.len() as u32);
        self.buf.extend(body);
    }

    pub fn string_record(&mut self, id: u64, s: &str) {
        let mut body = self.id_bytes(id);
        body.extend(s.as_bytes());
        self.record(0x01, &body);
    }

    pub fn load_class(&mut self, serial: u32, class_obj_id: u64, name_id: u64) {
        let mut body = serial.to_be_bytes().to_vec();
        self.id_to(&mut body, class_obj_id);
        body.extend(0u32.to_be_bytes());
        self.id_to(&mut body, name_id);
        self.record(0x02, &body);
    }

    pub fn class_dump(&self, w: &mut Vec<u8>, class_obj_id: u64, inst_size: u32) {
        w.push(0x20);
        self.id_to(w, class_obj_id);
        w.extend(0u32.to_be_bytes());
        for _ in 0..6 {
            self.id_to(w, 0);
        }
        w.extend(inst_size.to_be_bytes());
        w.extend([0u8; 6]); // const pool, static and instance field counts
    }

    /// A CLASS_DUMP with a superclass, object-typed statics (after one int static) and instance
    /// field types (Go's `classDumpFields`).
    pub fn class_dump_fields(
        &self,
        w: &mut Vec<u8>,
        class_obj_id: u64,
        super_id: u64,
        inst_size: u32,
        statics: &[u64],
        field_types: &[u8],
    ) {
        w.push(0x20);
        self.id_to(w, class_obj_id);
        w.extend(0u32.to_be_bytes());
        self.id_to(w, super_id);
        for _ in 0..5 {
            self.id_to(w, 0);
        }
        w.extend(inst_size.to_be_bytes());
        w.extend(0u16.to_be_bytes());
        w.extend((statics.len() as u16 + 1).to_be_bytes());
        self.id_to(w, 0);
        w.push(TYPE_INT);
        w.extend(42u32.to_be_bytes());
        for &r in statics {
            self.id_to(w, 0);
            w.push(TYPE_OBJECT);
            self.id_to(w, r);
        }
        w.extend((field_types.len() as u16).to_be_bytes());
        for &ft in field_types {
            self.id_to(w, 0);
            w.push(ft);
        }
    }

    pub fn instance_dump(&self, w: &mut Vec<u8>, obj_id: u64, class_id: u64, nbytes: u32) {
        self.instance_dump_data(w, obj_id, class_id, &vec![0; nbytes as usize]);
    }

    pub fn instance_dump_data(&self, w: &mut Vec<u8>, obj_id: u64, class_id: u64, data: &[u8]) {
        w.push(0x21);
        self.id_to(w, obj_id);
        w.extend(0u32.to_be_bytes());
        self.id_to(w, class_id);
        w.extend((data.len() as u32).to_be_bytes());
        w.extend(data);
    }

    pub fn object_array_dump(&self, w: &mut Vec<u8>, obj_id: u64, num: u32, array_class_id: u64) {
        self.object_array_elems(w, obj_id, array_class_id, &vec![0; num as usize]);
    }

    pub fn object_array_elems(&self, w: &mut Vec<u8>, obj_id: u64, array_class_id: u64, elems: &[u64]) {
        w.push(0x22);
        self.id_to(w, obj_id);
        w.extend(0u32.to_be_bytes());
        w.extend((elems.len() as u32).to_be_bytes());
        self.id_to(w, array_class_id);
        for &e in elems {
            self.id_to(w, e);
        }
    }

    pub fn prim_array_dump(&self, w: &mut Vec<u8>, obj_id: u64, num: u32, elem_type: u8, elem_size: usize) {
        w.push(0x23);
        self.id_to(w, obj_id);
        w.extend(0u32.to_be_bytes());
        w.extend(num.to_be_bytes());
        w.push(elem_type);
        w.extend(vec![0u8; num as usize * elem_size]);
    }

    pub fn root_sticky_class(&self, w: &mut Vec<u8>, class_id: u64) {
        w.push(0x05);
        self.id_to(w, class_id);
    }

    pub fn root_jni_global(&self, w: &mut Vec<u8>, obj_id: u64) {
        w.push(0x01);
        self.id_to(w, obj_id);
        self.id_to(w, 0);
    }

    /// A ROOT_* record: the object id, then the u4 fields the tag needs.
    pub fn root_record(&self, w: &mut Vec<u8>, tag: u8, obj_id: u64, u4s: &[u32]) {
        w.push(tag);
        self.id_to(w, obj_id);
        for v in u4s {
            w.extend(v.to_be_bytes());
        }
    }

    pub fn heap_dump_info(&self, w: &mut Vec<u8>, heap_id: u32, name_id: u64) {
        w.push(0xFE);
        w.extend(heap_id.to_be_bytes());
        self.id_to(w, name_id);
    }

    pub fn heap_dump_segment(&mut self, body: &[u8]) {
        self.record(0x1C, body);
    }

    pub fn heap_dump_end(&mut self) {
        self.record(0x2C, &[]);
    }
}

/// Go's `synthDump`: every class has the layout `[int, object, object]` and is sticky-rooted;
/// an instance's shallow size is its class's declared size.
pub(super) struct Synth {
    pub b: Builder,
    pub seg: Vec<u8>,
    next_str: u64,
}

impl Synth {
    pub fn new(id_size: usize) -> Synth {
        Synth { b: Builder::new(id_size), seg: Vec::new(), next_str: 500 }
    }

    pub fn class(&mut self, id: u64, name: &str, inst_size: u32, statics: &[u64]) {
        self.next_str += 1;
        self.b.string_record(self.next_str, name);
        self.b.load_class(id as u32, id, self.next_str);
        self.b.class_dump_fields(&mut self.seg, id, 0, inst_size, statics, &[TYPE_INT, TYPE_OBJECT, TYPE_OBJECT]);
        self.b.root_sticky_class(&mut self.seg, id);
    }

    pub fn obj(&mut self, id: u64, class: u64, refs: &[u64]) {
        let mut data = vec![0, 0, 0, 7];
        for i in 0..2 {
            data.extend(self.b.id_bytes(refs.get(i).copied().unwrap_or(0)));
        }
        self.b.instance_dump_data(&mut self.seg, id, class, &data);
    }

    pub fn root(&mut self, id: u64) {
        self.b.root_jni_global(&mut self.seg, id);
    }

    pub fn finish(mut self) -> Vec<u8> {
        let seg = std::mem::take(&mut self.seg);
        self.b.heap_dump_segment(&seg);
        self.b.heap_dump_end();
        self.b.buf
    }

    pub fn graph(self) -> ObjectGraph {
        parse_object_graph(&self.finish()[..], Limits::default()).expect("parse object graph")
    }

    pub fn parse(self) -> RetainedSnapshot {
        compute_retained(self.graph())
    }
}

pub(super) const CLS_A: u64 = 1;
pub(super) const CLS_B: u64 = 2;
pub(super) const CLS_C: u64 = 3;
pub(super) const CLS_D: u64 = 4;
pub(super) const CLS_E: u64 = 5;

/// Shallow sizes are powers of two so every retained sum is unambiguous.
pub(super) fn standard_classes(s: &mut Synth) {
    s.class(CLS_A, "A", 1, &[]);
    s.class(CLS_B, "B", 2, &[]);
    s.class(CLS_C, "C", 4, &[]);
    s.class(CLS_D, "D", 8, &[]);
    s.class(CLS_E, "E", 16, &[]);
}

/// A test node (Go's `tnode`).
pub(super) struct TNode {
    pub id: u64,
    pub class: &'static str,
    pub shallow: i64,
    pub out: Vec<u64>,
}

pub(super) fn node(id: u64, class: &'static str, shallow: i64, out: &[u64]) -> TNode {
    TNode { id, class, shallow, out: out.to_vec() }
}

/// Go's `graph`: an object graph built directly, without HPROF.
pub(super) fn graph(roots: &[u64], nodes: &[TNode]) -> ObjectGraph {
    let mut b = super::graph::Builder::new(8, Limits::default());
    let mut classes: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    for n in nodes {
        let next = classes.len() as u64;
        let c = *classes.entry(n.class).or_insert_with(|| b.class_for(ClassKey { class_id: (1 << 62) + next, prim_type: 0 }, n.class));
        b.add_object(n.id, c, n.shallow, &n.out);
    }
    for &r in roots {
        b.add_root(RawRoot { id: r, kind: RootKind::JniGlobal, thread_serial: 0 });
    }
    b.build(|_| String::new())
}

pub(super) fn step_ids(p: &super::RootPath) -> Vec<u64> {
    p.steps.iter().map(|s| s.id).collect()
}
