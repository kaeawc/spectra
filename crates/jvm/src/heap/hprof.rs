//! The HPROF binary format (Go's `hprof.go`): a `.hprof` heap dump streamed into a class
//! histogram (instance counts and shallow bytes per class), for dump-vs-live and dump-vs-dump
//! comparison. [`super::graph`] reads the same stream for the reference graph.
//!
//! The format is HotSpot's (`jcmd GC.heap_dump`, `jmap -dump`), `JAVA PROFILE 1.0.1` to `1.0.3`.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;

use spectra_base::fs::Fs;

use super::histogram::{ClassEntry, Histogram};
use crate::goio::{self, BinRead, Limited, ReadError, Reader, go_string};

// Top-level record tags.
pub(crate) const TAG_STRING: u8 = 0x01;
pub(crate) const TAG_LOAD_CLASS: u8 = 0x02;
pub(crate) const TAG_HEAP_DUMP: u8 = 0x0C;
pub(crate) const TAG_HEAP_DUMP_SEGMENT: u8 = 0x1C;

// Heap-dump sub-record tags.
pub(crate) const ROOT_JNI_GLOBAL: u8 = 0x01;
pub(crate) const ROOT_JNI_LOCAL: u8 = 0x02;
pub(crate) const ROOT_JAVA_FRAME: u8 = 0x03;
pub(crate) const ROOT_NATIVE_STACK: u8 = 0x04;
pub(crate) const ROOT_STICKY_CLASS: u8 = 0x05;
pub(crate) const ROOT_THREAD_BLOCK: u8 = 0x06;
pub(crate) const ROOT_MONITOR_USED: u8 = 0x07;
pub(crate) const ROOT_THREAD_OBJECT: u8 = 0x08;
pub(crate) const CLASS_DUMP: u8 = 0x20;
pub(crate) const INSTANCE_DUMP: u8 = 0x21;
pub(crate) const OBJECT_ARRAY_DUMP: u8 = 0x22;
pub(crate) const PRIM_ARRAY_DUMP: u8 = 0x23;
pub(crate) const ROOT_INTERNED: u8 = 0x89;
pub(crate) const ROOT_FINALIZING: u8 = 0x8A;
pub(crate) const ROOT_DEBUGGER: u8 = 0x8B;
pub(crate) const ROOT_REF_CLEANUP: u8 = 0x8C;
pub(crate) const ROOT_VM_INTERNAL: u8 = 0x8D;
pub(crate) const ROOT_JNI_MONITOR: u8 = 0x8E;
pub(crate) const HEAP_DUMP_INFO: u8 = 0xFE;
pub(crate) const ROOT_UNKNOWN: u8 = 0xFF;

// Basic types of CLASS_DUMP fields and PRIMITIVE_ARRAY_DUMP elements.
pub(crate) const TYPE_OBJECT: u8 = 2;
pub(crate) const TYPE_BOOLEAN: u8 = 4;
pub(crate) const TYPE_CHAR: u8 = 5;
pub(crate) const TYPE_FLOAT: u8 = 6;
pub(crate) const TYPE_DOUBLE: u8 = 7;
pub(crate) const TYPE_BYTE: u8 = 8;
pub(crate) const TYPE_SHORT: u8 = 9;
pub(crate) const TYPE_INT: u8 = 10;
pub(crate) const TYPE_LONG: u8 = 11;

/// The per-array object-header estimate added to array shallow sizes (array headers are not in
/// the dump; this is close to HotSpot's with compressed oops). Diffs are robust to it.
pub const ARRAY_HEADER_BYTES: i64 = 16;

/// The largest STRING_IN_UTF8 body read: symbol names are small, and the cap keeps a corrupt or
/// hostile length from driving a huge allocation.
pub const MAX_STRING_BYTES: i64 = 64 << 20;

/// The longest format name read; real ones are ~18 bytes (`JAVA PROFILE 1.0.2`).
const MAX_HEADER_NAME: usize = 32;

/// The read buffer, as Go's `bufio.NewReaderSize(r, 64*1024)`.
pub(crate) const BUFFER: usize = 64 * 1024;

/// Go's `ParseHPROFFile`: the `.hprof` file at `path`, streamed.
pub fn parse_hprof_file(fs: &dyn Fs, path: &str) -> Result<Histogram, String> {
    parse_hprof(goio::open(fs, path)?)
}

/// Go's `ParseHPROF`: a `.hprof` stream as a class histogram, largest classes first.
pub fn parse_hprof(r: impl Read) -> Result<Histogram, String> {
    let mut hr = Reader::new(r, BUFFER);
    let id_size = read_header(&mut hr)?;
    let mut st = HistState::default();
    while let Some((tag, length)) = next_record(&mut hr)? {
        match tag {
            TAG_STRING => read_string(&mut hr, id_size, length, &mut st.strings, true)?,
            TAG_LOAD_CLASS => read_load_class(&mut hr, id_size, &mut st.class_name_id).map_err(|e| e.to_string())?,
            TAG_HEAP_DUMP | TAG_HEAP_DUMP_SEGMENT => read_heap_dump(&mut hr, id_size, &mut st, length)?,
            // HEAP DUMP END has length 0; everything else is skipped whole.
            _ => hr.skip(length).map_err(|e| e.to_string())?,
        }
    }
    Ok(build_histogram(&st))
}

/// The next record's tag and length, or `None` at the end of the stream.
pub(crate) fn next_record(hr: &mut impl BinRead) -> Result<Option<(u8, i64)>, String> {
    let tag = match hr.u1() {
        Ok(t) => t,
        Err(ReadError::Eof) => return Ok(None),
        Err(e) => return Err(format!("hprof: read record tag: {e}")),
    };
    // The record's time (relative microseconds) is unused.
    hr.u4().map_err(|e| format!("hprof: read record time: {e}"))?;
    let length = hr.u4().map_err(|e| format!("hprof: read record length: {e}"))?;
    Ok(Some((tag, i64::from(length))))
}

/// Go's `readHPROFHeader`: the NUL-terminated format name, the identifier size (4 or 8) and the
/// timestamp. The error never echoes file bytes.
pub(crate) fn read_header(hr: &mut impl BinRead) -> Result<usize, String> {
    let mut name = Vec::with_capacity(MAX_HEADER_NAME);
    loop {
        let c = hr.u1().map_err(|e| format!("hprof: read header name: {e}"))?;
        if c == 0 {
            break;
        }
        if name.len() == MAX_HEADER_NAME {
            return Err(not_hprof());
        }
        name.push(c);
    }
    if !name.starts_with(b"JAVA PROFILE") {
        return Err(not_hprof());
    }
    let id_size = hr.u4().map_err(|e| format!("hprof: read id size: {e}"))?;
    if id_size != 4 && id_size != 8 {
        return Err(format!("hprof: unsupported identifier size {id_size}"));
    }
    hr.u8().map_err(|e| format!("hprof: read timestamp: {e}"))?;
    Ok(id_size as usize)
}

fn not_hprof() -> String {
    "hprof: not a JAVA PROFILE dump".into()
}

/// A STRING record: the string id and its bytes. `hist` selects the histogram parser's error
/// texts; the graph parser's differ.
pub(crate) fn read_string(
    hr: &mut impl BinRead,
    id_size: usize,
    length: i64,
    strings: &mut HashMap<u64, Vec<u8>>,
    hist: bool,
) -> Result<(), String> {
    let id = hr.id(id_size).map_err(|e| format!("hprof: string id: {e}"))?;
    let n = length - id_size as i64;
    if hist && n < 0 {
        return Err(format!("hprof: negative string length {n}"));
    }
    if hist && n > MAX_STRING_BYTES {
        return Err(format!("hprof: string record too large ({n} bytes, max {MAX_STRING_BYTES})"));
    }
    if !hist && !(0..=MAX_STRING_BYTES).contains(&n) {
        return Err(format!("hprof: bad string length {n}"));
    }
    let mut body = vec![0u8; n as usize];
    hr.read_full(&mut body).map_err(|e| format!("hprof: string body: {e}"))?;
    strings.insert(id, body);
    Ok(())
}

/// A LOAD CLASS record: the class object id and its name's string id.
pub(crate) fn read_load_class(hr: &mut impl BinRead, id_size: usize, class_name_id: &mut HashMap<u64, u64>) -> Result<(), ReadError> {
    hr.u4()?; // class serial number
    let class_obj_id = hr.id(id_size)?;
    hr.u4()?; // stack trace serial
    let name_id = hr.id(id_size)?;
    class_name_id.insert(class_obj_id, name_id);
    Ok(())
}

/// What a histogram needs from the stream.
#[derive(Default)]
struct HistState {
    strings: HashMap<u64, Vec<u8>>,
    class_name_id: HashMap<u64, u64>,
    class_inst_size: HashMap<u64, u32>,
    /// Ordered, so equal-size classes come out in one order on every run.
    inst_count: BTreeMap<u64, i64>,
    array_count: BTreeMap<u64, i64>,
    array_bytes: HashMap<u64, i64>,
    prim_count: BTreeMap<u8, i64>,
    prim_bytes: HashMap<u8, i64>,
}

/// Go's `readHeapDump`: the sub-records of one HEAP DUMP (SEGMENT), exactly `length` bytes. A
/// stream that ends first is a truncated dump.
fn read_heap_dump(hr: &mut impl BinRead, id_size: usize, st: &mut HistState, length: i64) -> Result<(), String> {
    let mut sub = Limited::new(hr, length.unsigned_abs());
    loop {
        let tag = match sub.u1() {
            Ok(t) => t,
            Err(ReadError::Eof) if sub.left() != 0 => {
                return Err(format!("hprof: truncated heap dump ({} of {length} bytes missing): unexpected EOF", sub.left()));
            }
            Err(ReadError::Eof) => return Ok(()),
            Err(e) => return Err(format!("hprof: heap-dump sub-tag: {e}")),
        };
        read_heap_sub(&mut sub, id_size, st, tag)?;
    }
}

fn read_heap_sub(sub: &mut impl BinRead, id_size: usize, st: &mut HistState, tag: u8) -> Result<(), String> {
    if let Some(n) = root_skip_bytes(id_size, tag) {
        return sub.skip(n).map_err(|e| e.to_string());
    }
    let r = match tag {
        CLASS_DUMP => read_class_dump(sub, id_size, st),
        INSTANCE_DUMP => read_instance_dump(sub, id_size, st),
        OBJECT_ARRAY_DUMP => read_object_array_dump(sub, id_size, st),
        PRIM_ARRAY_DUMP => read_prim_array_dump(sub, id_size, st),
        _ => return Err(format!("hprof: unknown heap-dump sub-record tag 0x{tag:02x}")),
    };
    r.map_err(|e| e.to_string())
}

/// Go's `hprofRootSkipBytes`: the body size of the root and info sub-records a histogram skips.
fn root_skip_bytes(id_size: usize, tag: u8) -> Option<i64> {
    let id = id_size as i64;
    match tag {
        ROOT_UNKNOWN | ROOT_STICKY_CLASS | ROOT_MONITOR_USED | ROOT_INTERNED | ROOT_FINALIZING | ROOT_DEBUGGER | ROOT_REF_CLEANUP
        | ROOT_VM_INTERNAL => Some(id),
        ROOT_JNI_GLOBAL => Some(id + id),
        ROOT_NATIVE_STACK | ROOT_THREAD_BLOCK => Some(id + 4),
        ROOT_JNI_LOCAL | ROOT_JAVA_FRAME | ROOT_THREAD_OBJECT | ROOT_JNI_MONITOR => Some(id + 8),
        HEAP_DUMP_INFO => Some(4 + id),
        _ => None,
    }
}

fn read_class_dump(sub: &mut impl BinRead, id_size: usize, st: &mut HistState) -> Result<(), ReadError> {
    let class_obj_id = sub.id(id_size)?;
    // Stack trace serial, then super, loader, signers, protection domain and two reserved ids.
    sub.u4()?;
    for _ in 0..6 {
        sub.id(id_size)?;
    }
    let inst_size = sub.u4()?;
    st.class_inst_size.insert(class_obj_id, inst_size);
    skip_class_pool(sub, id_size)?;
    skip_static_fields(sub, id_size)?;
    skip_instance_fields(sub, id_size)
}

/// The constant pool: a count, then `{u2 index, u1 type, value}` each.
pub(crate) fn skip_class_pool(sub: &mut impl BinRead, id_size: usize) -> Result<(), ReadError> {
    for _ in 0..sub.u2()? {
        sub.u2()?;
        let typ = sub.u1()?;
        sub.skip(type_size(typ, id_size))?;
    }
    Ok(())
}

fn skip_static_fields(sub: &mut impl BinRead, id_size: usize) -> Result<(), ReadError> {
    for _ in 0..sub.u2()? {
        sub.id(id_size)?;
        let typ = sub.u1()?;
        sub.skip(type_size(typ, id_size))?;
    }
    Ok(())
}

fn skip_instance_fields(sub: &mut impl BinRead, id_size: usize) -> Result<(), ReadError> {
    for _ in 0..sub.u2()? {
        sub.id(id_size)?;
        sub.u1()?;
    }
    Ok(())
}

fn read_instance_dump(sub: &mut impl BinRead, id_size: usize, st: &mut HistState) -> Result<(), ReadError> {
    sub.id(id_size)?; // object id
    sub.u4()?; // stack trace serial
    let class_id = sub.id(id_size)?;
    let nbytes = sub.u4()?;
    *st.inst_count.entry(class_id).or_default() += 1;
    sub.skip(i64::from(nbytes))
}

fn read_object_array_dump(sub: &mut impl BinRead, id_size: usize, st: &mut HistState) -> Result<(), ReadError> {
    sub.id(id_size)?;
    sub.u4()?;
    let num = i64::from(sub.u4()?);
    let array_class_id = sub.id(id_size)?;
    *st.array_count.entry(array_class_id).or_default() += 1;
    *st.array_bytes.entry(array_class_id).or_default() += ARRAY_HEADER_BYTES + num * id_size as i64;
    sub.skip(num * id_size as i64)
}

fn read_prim_array_dump(sub: &mut impl BinRead, id_size: usize, st: &mut HistState) -> Result<(), ReadError> {
    sub.id(id_size)?;
    sub.u4()?;
    let num = i64::from(sub.u4()?);
    let elem_type = sub.u1()?;
    let elem_size = type_size(elem_type, id_size);
    *st.prim_count.entry(elem_type).or_default() += 1;
    *st.prim_bytes.entry(elem_type).or_default() += ARRAY_HEADER_BYTES + num * elem_size;
    sub.skip(num * elem_size)
}

/// Go's `hprofTypeSize`; 0 for an unknown type.
pub(crate) fn type_size(typ: u8, id_size: usize) -> i64 {
    match typ {
        TYPE_OBJECT => id_size as i64,
        TYPE_BOOLEAN | TYPE_BYTE => 1,
        TYPE_CHAR | TYPE_SHORT => 2,
        TYPE_FLOAT | TYPE_INT => 4,
        TYPE_DOUBLE | TYPE_LONG => 8,
        _ => 0,
    }
}

/// Go's `className`: the dotted name, or `unknown-0x<id>` without a name.
pub(crate) fn class_name(strings: &HashMap<u64, Vec<u8>>, class_name_id: &HashMap<u64, u64>, class_obj_id: u64) -> String {
    match class_name_id.get(&class_obj_id).and_then(|n| strings.get(n)).filter(|s| !s.is_empty()) {
        Some(s) => go_string(s).replace('/', "."),
        None => format!("unknown-0x{class_obj_id:x}"),
    }
}

/// Go's `primArrayName`.
pub(crate) fn prim_array_name(elem_type: u8) -> &'static str {
    match elem_type {
        TYPE_BOOLEAN => "[Z",
        TYPE_CHAR => "[C",
        TYPE_FLOAT => "[F",
        TYPE_DOUBLE => "[D",
        TYPE_BYTE => "[B",
        TYPE_SHORT => "[S",
        TYPE_INT => "[I",
        TYPE_LONG => "[J",
        _ => "[?",
    }
}

fn build_histogram(st: &HistState) -> Histogram {
    let name = |id: u64| class_name(&st.strings, &st.class_name_id, id);
    let mut entries: Vec<ClassEntry> = Vec::new();
    for (&class_id, &count) in &st.inst_count {
        let size = i64::from(st.class_inst_size.get(&class_id).copied().unwrap_or(0));
        entries.push(ClassEntry { instances: count, bytes: count.wrapping_mul(size), class_name: name(class_id), ..ClassEntry::default() });
    }
    for (&id, &count) in &st.array_count {
        entries.push(ClassEntry {
            instances: count,
            bytes: st.array_bytes.get(&id).copied().unwrap_or(0),
            class_name: name(id),
            ..ClassEntry::default()
        });
    }
    for (&t, &count) in &st.prim_count {
        let bytes = st.prim_bytes.get(&t).copied().unwrap_or(0);
        entries.push(ClassEntry { instances: count, bytes, class_name: prim_array_name(t).into(), ..ClassEntry::default() });
    }
    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.class_name.cmp(&b.class_name)));
    let mut total = ClassEntry { class_name: "Total".into(), ..ClassEntry::default() };
    for (i, e) in entries.iter_mut().enumerate() {
        e.rank = i as i64 + 1;
        total.instances += e.instances;
        total.bytes = total.bytes.wrapping_add(e.bytes);
    }
    Histogram { entries, total, skipped: Vec::new() }
}
