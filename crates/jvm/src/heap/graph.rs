//! The HPROF object reference graph (Go's `graph.go` and `roots.go`) in a compact form: objects
//! numbered by ascending object id, out-edges in CSR arrays, and the GC-root records. Class
//! objects are nodes too, so static-field references (the usual way an application retains
//! memory) are part of the graph.

use std::collections::HashMap;
use std::io::Read;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use spectra_base::fs::Fs;
use spectra_base::gojson;
use spectra_host::gosort;

use super::hprof::{self, BUFFER, TYPE_OBJECT};
use crate::goio::{self, BinRead, Limited, ReadError, Reader};

/// The class every class object is an instance of.
pub const JAVA_LANG_CLASS: &str = "java.lang.Class";

/// The largest INSTANCE_DUMP field data read: far above any real object, and it keeps a crafted
/// length from forcing a multi-gigabyte allocation.
const MAX_INSTANCE_FIELD_BYTES: u32 = 16 << 20;

/// How large a graph the parser builds. Object and class indices are 32-bit (and the dominator
/// code adds one sentinel), so a dump with more objects or references is rejected; tests lower
/// the limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_objects: usize,
    pub max_edges: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_objects: i32::MAX as usize - 1, max_edges: i32::MAX as usize }
    }
}

/// Why the JVM treats an object as a GC root (Go's `RootKind`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RootKind {
    #[default]
    #[serde(rename = "unknown")]
    Unknown,
    #[serde(rename = "jni_global")]
    JniGlobal,
    #[serde(rename = "jni_local")]
    JniLocal,
    #[serde(rename = "java_frame")]
    JavaFrame,
    #[serde(rename = "native_stack")]
    NativeStack,
    #[serde(rename = "sticky_class")]
    StickyClass,
    #[serde(rename = "thread_block")]
    ThreadBlock,
    #[serde(rename = "monitor_used")]
    MonitorUsed,
    #[serde(rename = "thread_object")]
    ThreadObject,
    #[serde(rename = "interned_string")]
    InternedString,
    #[serde(rename = "finalizing")]
    Finalizing,
    #[serde(rename = "debugger")]
    Debugger,
    #[serde(rename = "reference_cleanup")]
    ReferenceCleanup,
    #[serde(rename = "vm_internal")]
    VmInternal,
    #[serde(rename = "jni_monitor")]
    JniMonitor,
}

impl RootKind {
    /// The JSON name.
    pub fn as_str(self) -> &'static str {
        match self {
            RootKind::Unknown => "unknown",
            RootKind::JniGlobal => "jni_global",
            RootKind::JniLocal => "jni_local",
            RootKind::JavaFrame => "java_frame",
            RootKind::NativeStack => "native_stack",
            RootKind::StickyClass => "sticky_class",
            RootKind::ThreadBlock => "thread_block",
            RootKind::MonitorUsed => "monitor_used",
            RootKind::ThreadObject => "thread_object",
            RootKind::InternedString => "interned_string",
            RootKind::Finalizing => "finalizing",
            RootKind::Debugger => "debugger",
            RootKind::ReferenceCleanup => "reference_cleanup",
            RootKind::VmInternal => "vm_internal",
            RootKind::JniMonitor => "jni_monitor",
        }
    }

    /// Go's `hasThreadSerial`: the record's second field is a thread serial number.
    fn has_thread_serial(self) -> bool {
        matches!(
            self,
            RootKind::JniLocal
                | RootKind::JavaFrame
                | RootKind::NativeStack
                | RootKind::ThreadBlock
                | RootKind::ThreadObject
                | RootKind::JniMonitor
        )
    }
}

/// One GC-root record (Go's `GCRoot`). `thread_id` is the thread object owning a thread-scoped
/// root when the dump names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GcRoot {
    #[serde(skip)]
    pub object: u32,
    pub kind: RootKind,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub thread_id: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RawRoot {
    pub id: u64,
    pub kind: RootKind,
    pub thread_serial: u32,
}

/// Go's `rootRecordLayout`: a ROOT_* sub-record's kind and body size after the tag (the rooted
/// object id, extra ids, then u4 fields).
fn root_record_layout(id_size: usize, tag: u8) -> Option<(RootKind, i64)> {
    let (kind, extra_ids, u4s) = match tag {
        hprof::ROOT_UNKNOWN => (RootKind::Unknown, 0, 0),
        hprof::ROOT_STICKY_CLASS => (RootKind::StickyClass, 0, 0),
        hprof::ROOT_MONITOR_USED => (RootKind::MonitorUsed, 0, 0),
        hprof::ROOT_INTERNED => (RootKind::InternedString, 0, 0),
        hprof::ROOT_FINALIZING => (RootKind::Finalizing, 0, 0),
        hprof::ROOT_DEBUGGER => (RootKind::Debugger, 0, 0),
        hprof::ROOT_REF_CLEANUP => (RootKind::ReferenceCleanup, 0, 0),
        hprof::ROOT_VM_INTERNAL => (RootKind::VmInternal, 0, 0),
        hprof::ROOT_JNI_GLOBAL => (RootKind::JniGlobal, 1, 0),
        hprof::ROOT_NATIVE_STACK => (RootKind::NativeStack, 0, 1),
        hprof::ROOT_THREAD_BLOCK => (RootKind::ThreadBlock, 0, 1),
        hprof::ROOT_JNI_LOCAL => (RootKind::JniLocal, 0, 2),
        hprof::ROOT_JAVA_FRAME => (RootKind::JavaFrame, 0, 2),
        hprof::ROOT_THREAD_OBJECT => (RootKind::ThreadObject, 0, 2),
        hprof::ROOT_JNI_MONITOR => (RootKind::JniMonitor, 0, 2),
        _ => return None,
    };
    Some((kind, id_size as i64 * (1 + extra_ids) + 4 * u4s))
}

/// The parsed object reference graph (Go's `ObjectGraph`).
#[derive(Debug, Default)]
pub struct ObjectGraph {
    pub id_size: usize,
    /// Instances whose class layout was never seen, so their references were not walked (0 for
    /// a well-formed dump).
    pub unresolved: i64,
    pub(crate) ids: Vec<u64>,
    pub(crate) class: Vec<u32>,
    pub(crate) shallow: Vec<i64>,
    pub(crate) out_start: Vec<usize>,
    pub(crate) out: Vec<u32>,
    pub(crate) roots: Vec<u32>,
    pub(crate) gc_roots: Vec<GcRoot>,
    /// The reverse CSR, built for path queries only.
    pub(crate) preds: OnceLock<(Vec<usize>, Vec<u32>)>,
    pub(crate) class_names: Vec<String>,
    pub(crate) class_obj_of: HashMap<u32, String>,
}

impl ObjectGraph {
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Object `i`'s HPROF id.
    pub fn id(&self, i: u32) -> u64 {
        self.ids[i as usize]
    }

    /// The index of HPROF object `id` (the first, for a duplicated id).
    pub fn index(&self, id: u64) -> Option<u32> {
        let j = self.ids.partition_point(|&k| k < id);
        (j < self.ids.len() && self.ids[j] == id).then_some(j as u32)
    }

    /// Object `i`'s class name (`java.lang.Class` for class objects).
    pub fn class_name(&self, i: u32) -> &str {
        &self.class_names[self.class[i as usize] as usize]
    }

    /// Object `i`'s class name, or `class X` for the class object of X.
    pub fn display_name(&self, i: u32) -> String {
        match self.class_obj_of.get(&i) {
            Some(name) => format!("class {name}"),
            None => self.class_name(i).to_string(),
        }
    }

    pub fn shallow_size(&self, i: u32) -> i64 {
        self.shallow[i as usize]
    }

    /// The objects `i` references.
    pub fn out(&self, i: u32) -> &[u32] {
        &self.out[self.out_start[i as usize]..self.out_start[i as usize + 1]]
    }

    /// The GC-rooted objects, deduplicated, in first-seen order.
    pub fn roots(&self) -> &[u32] {
        &self.roots
    }

    pub fn num_edges(&self) -> usize {
        self.out.len()
    }

    /// Every GC-root record whose object is in the dump, by object.
    pub fn gc_roots(&self) -> &[GcRoot] {
        &self.gc_roots
    }

    /// Object `i`'s GC-root records (empty when it is not a root).
    pub fn roots_of(&self, i: u32) -> &[GcRoot] {
        let lo = self.gc_roots.partition_point(|r| r.object < i);
        let hi = lo + self.gc_roots[lo..].iter().take_while(|r| r.object == i).count();
        &self.gc_roots[lo..hi]
    }

    fn resolve_edges(&mut self, b: &Builder, perm: &[u32]) {
        self.out = Vec::with_capacity(b.raw_edges.len());
        for (i, &p) in perm.iter().enumerate() {
            self.out_start[i] = self.out.len();
            let p = p as usize;
            for &r in &b.raw_edges[b.edge_off[p]..b.edge_off[p] + b.edge_cnt[p] as usize] {
                if let Some(t) = self.index(r) {
                    self.out.push(t);
                }
            }
        }
        self.out_start[perm.len()] = self.out.len();
    }

    /// Go's `resolveRoots`: the root records whose object is in the dump, sorted by object
    /// (stable), and the deduplicated rooted set in first-seen order.
    fn resolve_roots(&mut self, raw: &[RawRoot], thread_by_serial: &HashMap<u32, u64>) {
        let mut seen = vec![false; self.len()];
        for r in raw {
            let Some(i) = self.index(r.id) else { continue };
            let mut root = GcRoot { object: i, kind: r.kind, thread_id: 0 };
            if r.kind.has_thread_serial() && r.kind != RootKind::ThreadObject {
                root.thread_id = thread_by_serial.get(&r.thread_serial).copied().unwrap_or(0);
            }
            self.gc_roots.push(root);
            if !seen[i as usize] {
                seen[i as usize] = true;
                self.roots.push(i);
            }
        }
        self.gc_roots.sort_by_key(|r| r.object);
    }
}

/// A class-table entry: a dumped class object, or a primitive-array type by element type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct ClassKey {
    pub class_id: u64,
    pub prim_type: u8,
}

/// Objects in parse order with their raw (id-valued) references, resolved into an
/// [`ObjectGraph`] at the end (Go's `graphBuilder`).
pub(crate) struct Builder {
    id_size: usize,
    limits: Limits,
    ids: Vec<u64>,
    class: Vec<u32>,
    pub(crate) shallow: Vec<i64>,
    edge_off: Vec<usize>,
    edge_cnt: Vec<u32>,
    raw_edges: Vec<u64>,
    pub(crate) roots: Vec<RawRoot>,
    /// The first size-limit violation; the parser checks it after each record.
    pub(crate) err: Option<String>,
    /// ROOT_THREAD_OBJECT: thread serial → thread object id, so frame roots name their thread.
    thread_by_serial: HashMap<u32, u64>,
    class_idx: HashMap<ClassKey, u32>,
    class_keys: Vec<ClassKey>,
    /// Preset names; empty means resolve from LOAD_CLASS.
    class_names: Vec<String>,
}

impl Builder {
    pub(crate) fn new(id_size: usize, limits: Limits) -> Builder {
        Builder {
            id_size,
            limits,
            ids: Vec::new(),
            class: Vec::new(),
            shallow: Vec::new(),
            edge_off: Vec::new(),
            edge_cnt: Vec::new(),
            raw_edges: Vec::new(),
            roots: Vec::new(),
            err: None,
            thread_by_serial: HashMap::new(),
            class_idx: HashMap::new(),
            class_keys: Vec::new(),
            class_names: Vec::new(),
        }
    }

    pub(crate) fn class_for(&mut self, k: ClassKey, preset: &str) -> u32 {
        if let Some(&i) = self.class_idx.get(&k) {
            return i;
        }
        let i = self.class_keys.len() as u32;
        self.class_idx.insert(k, i);
        self.class_keys.push(k);
        self.class_names.push(preset.to_string());
        i
    }

    /// Appends an object and returns its parse-order index; `None` (and `err`) past the limit.
    pub(crate) fn add_object(&mut self, id: u64, class: u32, shallow: i64, refs: &[u64]) -> Option<usize> {
        let p = self.ids.len();
        if p >= self.limits.max_objects {
            if self.err.is_none() {
                self.err =
                    Some(format!("hprof: heap has more than {} objects, which exceeds the supported maximum", self.limits.max_objects));
            }
            return None;
        }
        self.ids.push(id);
        self.class.push(class);
        self.shallow.push(shallow);
        self.edge_off.push(self.raw_edges.len());
        self.edge_cnt.push(0);
        self.append_refs(Some(p), refs);
        Some(p)
    }

    /// Object `p`'s references (null ones dropped); at most once per object, after
    /// [`Builder::add_object`] with none, so its run stays contiguous.
    pub(crate) fn append_refs(&mut self, p: Option<usize>, refs: &[u64]) {
        let Some(p) = p else { return };
        if refs.is_empty() {
            return;
        }
        if self.raw_edges.len() + refs.len() > self.limits.max_edges {
            if self.err.is_none() {
                self.err =
                    Some(format!("hprof: heap has more than {} references, which exceeds the supported maximum", self.limits.max_edges));
            }
            return;
        }
        self.edge_off[p] = self.raw_edges.len();
        self.raw_edges.extend(refs.iter().copied().filter(|&r| r != 0));
        self.edge_cnt[p] = (self.raw_edges.len() - self.edge_off[p]) as u32;
    }

    pub(crate) fn add_root(&mut self, r: RawRoot) {
        self.roots.push(r);
    }

    /// Go's `build`: objects sorted by id, references resolved to indices (references to
    /// objects not in the dump dropped), roots resolved. `names` names the class-table entries
    /// without a preset name.
    pub(crate) fn build(&self, names: impl Fn(&ClassKey) -> String) -> ObjectGraph {
        let n = self.ids.len();
        let mut perm: Vec<u32> = (0..n as u32).collect();
        gosort::slice(&mut perm, |&x, &y| self.ids[x as usize] < self.ids[y as usize]);
        let mut g = ObjectGraph {
            id_size: self.id_size,
            ids: perm.iter().map(|&p| self.ids[p as usize]).collect(),
            class: perm.iter().map(|&p| self.class[p as usize]).collect(),
            shallow: perm.iter().map(|&p| self.shallow[p as usize]).collect(),
            out_start: vec![0; n + 1],
            ..ObjectGraph::default()
        };
        g.class_names = self
            .class_keys
            .iter()
            .zip(&self.class_names)
            .map(|(k, preset)| if preset.is_empty() { names(k) } else { preset.clone() })
            .collect();
        g.resolve_edges(self, &perm);
        g.resolve_roots(&self.roots, &self.thread_by_serial);
        for (i, k) in self.class_keys.iter().enumerate() {
            if k.prim_type != 0 || k.class_id == 0 {
                continue;
            }
            if let Some(obj) = g.index(k.class_id)
                && g.class_name(obj) == JAVA_LANG_CLASS
            {
                let name = g.class_names[i].clone();
                g.class_obj_of.insert(obj, name);
            }
        }
        g
    }
}

/// A class's instance-field types in declaration order and its superclass, so an
/// INSTANCE_DUMP's field bytes can be walked.
struct Layout {
    super_id: u64,
    field_types: Vec<u8>,
    inst_size: u32,
}

/// An instance read before its class dump; its field bytes wait for the end of the stream.
struct Pending {
    parse_idx: Option<usize>,
    class_id: u64,
    fields: Vec<u8>,
}

struct GraphState {
    id_size: usize,
    strings: HashMap<u64, Vec<u8>>,
    class_name_id: HashMap<u64, u64>,
    layouts: HashMap<u64, Layout>,
    pending: Vec<Pending>,
    b: Builder,
    class_class: u32,
}

/// Go's `ParseObjectGraphFile`: the graph of the `.hprof` file at `path`; a file that cannot be
/// opened is `open heap dump: open <path>: <errno>`.
pub fn parse_object_graph_file(fs: &dyn Fs, path: &str, limits: Limits) -> Result<ObjectGraph, String> {
    let f = goio::open(fs, path).map_err(|e| format!("open heap dump: {e}"))?;
    parse_object_graph(f, limits)
}

/// Go's `ParseObjectGraph`: a `.hprof` stream as its object reference graph and GC roots.
/// Instances whose class dump was already seen are reduced to their reference ids as they
/// stream past; only instances that precede their class dump are buffered until the end.
pub fn parse_object_graph(r: impl Read, limits: Limits) -> Result<ObjectGraph, String> {
    let mut hr = Reader::new(r, BUFFER);
    let id_size = hprof::read_header(&mut hr)?;
    let mut b = Builder::new(id_size, limits);
    let class_class = b.class_for(ClassKey::default(), JAVA_LANG_CLASS);
    let mut st = GraphState {
        id_size,
        strings: HashMap::new(),
        class_name_id: HashMap::new(),
        layouts: HashMap::new(),
        pending: Vec::new(),
        b,
        class_class,
    };
    while let Some((tag, length)) = hprof::next_record(&mut hr)? {
        st.read_record(&mut hr, tag, length)?;
        if let Some(e) = st.b.err.take() {
            return Err(e);
        }
    }
    Ok(st.finalize())
}

impl GraphState {
    fn read_record(&mut self, hr: &mut impl BinRead, tag: u8, length: i64) -> Result<(), String> {
        match tag {
            hprof::TAG_STRING => hprof::read_string(hr, self.id_size, length, &mut self.strings, false),
            hprof::TAG_LOAD_CLASS => hprof::read_load_class(hr, self.id_size, &mut self.class_name_id).map_err(|e| e.to_string()),
            hprof::TAG_HEAP_DUMP | hprof::TAG_HEAP_DUMP_SEGMENT => self.read_heap_dump(hr, length),
            _ => hr.skip(length).map_err(|e| e.to_string()),
        }
    }

    fn read_heap_dump(&mut self, hr: &mut impl BinRead, length: i64) -> Result<(), String> {
        let mut sub = Limited::new(hr, length.unsigned_abs());
        loop {
            let tag = match sub.u1() {
                Ok(t) => t,
                Err(ReadError::Eof) if sub.left() != 0 => return Err("hprof: truncated heap dump: unexpected EOF".into()),
                Err(ReadError::Eof) => return Ok(()),
                Err(e) => return Err(format!("hprof: heap-dump sub-tag: {e}")),
            };
            self.read_heap_sub(&mut sub, tag)?;
            if let Some(e) = self.b.err.take() {
                return Err(e);
            }
        }
    }

    fn read_heap_sub<P: BinRead + ?Sized>(&mut self, sub: &mut Limited<'_, P>, tag: u8) -> Result<(), String> {
        if let Some((kind, n)) = root_record_layout(self.id_size, tag) {
            return self.read_root(sub, kind, n).map_err(|e| e.to_string());
        }
        let r = match tag {
            hprof::CLASS_DUMP => self.read_class_dump(sub),
            hprof::INSTANCE_DUMP => return self.read_instance_dump(sub),
            hprof::OBJECT_ARRAY_DUMP => self.read_object_array(sub),
            hprof::PRIM_ARRAY_DUMP => self.read_prim_array(sub),
            hprof::HEAP_DUMP_INFO => sub.skip(4 + self.id_size as i64),
            _ => return Err(format!("hprof: unknown heap-dump sub-record tag 0x{tag:02x}")),
        };
        r.map_err(|e| e.to_string())
    }

    fn read_root(&mut self, sub: &mut impl BinRead, kind: RootKind, total: i64) -> Result<(), ReadError> {
        let obj_id = sub.id(self.id_size)?;
        let mut rest = total - self.id_size as i64;
        let mut serial = 0;
        if kind.has_thread_serial() {
            serial = sub.u4()?;
            rest -= 4;
        }
        if kind == RootKind::ThreadObject && obj_id != 0 {
            self.b.thread_by_serial.insert(serial, obj_id);
        }
        if obj_id != 0 {
            self.b.add_root(RawRoot { id: obj_id, kind, thread_serial: serial });
        }
        sub.skip(rest)
    }

    /// The class layout, and the class object as a node referencing its superclass, class
    /// loader and object-typed static fields. Class objects have no shallow size, so totals
    /// match the class histogram.
    fn read_class_dump(&mut self, sub: &mut impl BinRead) -> Result<(), ReadError> {
        let class_obj_id = sub.id(self.id_size)?;
        sub.u4()?; // stack trace serial
        let mut hdr = [0u64; 6]; // super, loader, signers, protection domain, reserved ×2
        for h in &mut hdr {
            *h = sub.id(self.id_size)?;
        }
        let inst_size = sub.u4()?;
        hprof::skip_class_pool(sub, self.id_size)?;
        let mut refs = vec![hdr[0], hdr[1]];
        self.read_static_refs(sub, &mut refs)?;
        let field_types = self.read_instance_field_types(sub)?;
        self.layouts.insert(class_obj_id, Layout { super_id: hdr[0], field_types, inst_size });
        self.b.class_for(ClassKey { class_id: class_obj_id, prim_type: 0 }, "");
        self.b.add_object(class_obj_id, self.class_class, 0, &refs);
        Ok(())
    }

    /// The static fields' object references (null ones included; the builder drops them).
    fn read_static_refs(&self, sub: &mut impl BinRead, refs: &mut Vec<u64>) -> Result<(), ReadError> {
        for _ in 0..sub.u2()? {
            sub.id(self.id_size)?; // field name string id
            let typ = sub.u1()?;
            if typ != TYPE_OBJECT {
                sub.skip(hprof::type_size(typ, self.id_size))?;
                continue;
            }
            refs.push(sub.id(self.id_size)?);
        }
        Ok(())
    }

    fn read_instance_field_types(&self, sub: &mut impl BinRead) -> Result<Vec<u8>, ReadError> {
        let count = sub.u2()?;
        let mut types = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            sub.id(self.id_size)?;
            types.push(sub.u1()?);
        }
        Ok(types)
    }

    fn read_instance_dump<P: BinRead + ?Sized>(&mut self, sub: &mut Limited<'_, P>) -> Result<(), String> {
        let e = |e: ReadError| e.to_string();
        let obj_id = sub.id(self.id_size).map_err(e)?;
        sub.u4().map_err(e)?;
        let class_id = sub.id(self.id_size).map_err(e)?;
        let nbytes = sub.u4().map_err(e)?;
        if nbytes > MAX_INSTANCE_FIELD_BYTES || u64::from(nbytes) > sub.left() {
            return Err(format!(
                "hprof: instance 0x{obj_id:x} field data length {nbytes} exceeds the remaining heap-dump segment or the {MAX_INSTANCE_FIELD_BYTES} byte limit"
            ));
        }
        let mut fields = vec![0u8; nbytes as usize];
        sub.read_full(&mut fields).map_err(e)?;
        let class = self.b.class_for(ClassKey { class_id, prim_type: 0 }, "");
        if let Some(layout) = self.layouts.get(&class_id) {
            let inst_size = layout.inst_size;
            let (refs, complete) = self.instance_refs(class_id, &fields);
            if complete {
                self.b.add_object(obj_id, class, i64::from(inst_size), &refs);
                return Ok(());
            }
        }
        let p = self.b.add_object(obj_id, class, i64::from(nbytes), &[]);
        self.pending.push(Pending { parse_idx: p, class_id, fields });
        Ok(())
    }

    fn read_object_array(&mut self, sub: &mut impl BinRead) -> Result<(), ReadError> {
        let obj_id = sub.id(self.id_size)?;
        sub.u4()?;
        let num = sub.u4()?;
        let array_class_id = sub.id(self.id_size)?;
        let mut refs = Vec::new();
        for _ in 0..num {
            refs.push(sub.id(self.id_size)?);
        }
        let class = self.b.class_for(ClassKey { class_id: array_class_id, prim_type: 0 }, "");
        let shallow = hprof::ARRAY_HEADER_BYTES + i64::from(num) * self.id_size as i64;
        self.b.add_object(obj_id, class, shallow, &refs);
        Ok(())
    }

    fn read_prim_array(&mut self, sub: &mut impl BinRead) -> Result<(), ReadError> {
        let obj_id = sub.id(self.id_size)?;
        sub.u4()?;
        let num = i64::from(sub.u4()?);
        let elem_type = sub.u1()?;
        let elem_size = hprof::type_size(elem_type, self.id_size);
        let class = self.b.class_for(ClassKey { class_id: 0, prim_type: elem_type }, hprof::prim_array_name(elem_type));
        self.b.add_object(obj_id, class, hprof::ARRAY_HEADER_BYTES + num * elem_size, &[]);
        sub.skip(num * elem_size)
    }

    /// Go's `instanceRefs`: the class object (an instance keeps it alive), then the object ids
    /// in the reference fields across the superclass chain. `false` when a class in the chain
    /// has no layout yet.
    fn instance_refs(&self, class_id: u64, fields: &[u8]) -> (Vec<u64>, bool) {
        let mut out = vec![class_id];
        let mut offset = 0usize;
        let (mut depth, mut c) = (0usize, class_id);
        while c != 0 {
            // A corrupt dump can make the superclass chain cyclic.
            if depth > self.layouts.len() {
                return (out, true);
            }
            let Some(layout) = self.layouts.get(&c) else { return (out, false) };
            for &typ in &layout.field_types {
                let size = hprof::type_size(typ, self.id_size) as usize;
                if offset + size > fields.len() {
                    return (out, true);
                }
                if typ == TYPE_OBJECT {
                    out.push(read_id(&fields[offset..offset + size], self.id_size));
                }
                offset += size;
            }
            c = layout.super_id;
            depth += 1;
        }
        (out, true)
    }

    /// Go's `finalize`: instances that preceded their class dump get their layout's size and
    /// references, then the graph is built. A limit hit here is not reported, as in Go.
    fn finalize(mut self) -> ObjectGraph {
        let pending = std::mem::take(&mut self.pending);
        for inst in &pending {
            let Some(layout) = self.layouts.get(&inst.class_id) else { continue };
            if let Some(p) = inst.parse_idx {
                self.b.shallow[p] = i64::from(layout.inst_size);
            }
            let (refs, _) = self.instance_refs(inst.class_id, &inst.fields);
            self.b.append_refs(inst.parse_idx, &refs);
        }
        let (strings, names) = (&self.strings, &self.class_name_id);
        let mut g = self.b.build(|k| hprof::class_name(strings, names, k.class_id));
        g.unresolved = pending.iter().filter(|inst| !self.layouts.contains_key(&inst.class_id)).count() as i64;
        g
    }
}

/// An id of `id_size` bytes, big-endian.
fn read_id(b: &[u8], id_size: usize) -> u64 {
    if id_size == 4 {
        u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    } else {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
}
