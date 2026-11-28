//! The raw `.ips` header and body, decoded as Go's `json.Unmarshal` fills `ipsHeader` and
//! `ipsBody`: keys matched exactly or case-insensitively, unknown keys skipped, the first type
//! error reported with Go's text (innermost struct, field path, Go type).

use crate::gojsondecode::{self, Decoder, Field, Value, child_path, match_field};

#[derive(Clone, Debug, Default)]
pub struct Header {
    pub app_name: String,
    pub app_version: String,
    pub bundle_id: String,
    pub timestamp: String,
    pub os_version: String,
    pub bug_type: String,
    pub incident_id: String,
    pub name: String,
}

#[derive(Clone, Debug, Default)]
pub struct Body {
    pub proc_name: String,
    pub proc_path: String,
    pub pid: i64,
    pub exception: Exception,
    pub termination: Term,
    pub faulting_thread: i64,
    pub threads: Vec<Thread>,
    pub used_images: Vec<Image>,
    pub shared_cache: Cache,
}

#[derive(Clone, Debug, Default)]
pub struct Cache {
    pub base: u64,
    pub size: u64,
}

impl Cache {
    /// Go's `ipsCache.contains`.
    pub fn contains(&self, addr: u64) -> bool {
        self.size > 0 && addr >= self.base && addr - self.base < self.size
    }
}

#[derive(Clone, Debug, Default)]
pub struct Exception {
    pub typ: String,
    pub signal: String,
    pub codes: String,
    pub subtype: String,
}

#[derive(Clone, Debug, Default)]
pub struct Term {
    pub namespace: String,
    pub indicator: String,
    pub code: i64,
    pub by_proc: String,
    pub by_pid: i64,
}

#[derive(Clone, Debug, Default)]
pub struct Thread {
    pub id: i64,
    pub queue: String,
    pub name: String,
    pub triggered: bool,
    pub frames: Vec<Frame>,
}

#[derive(Clone, Debug, Default)]
pub struct Frame {
    pub image_index: i64,
    pub image_offset: i64,
    pub symbol: String,
    pub symbol_location: i64,
}

#[derive(Clone, Debug, Default)]
pub struct Image {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub uuid: String,
    pub arch: String,
    pub source: String,
}

fn fields<'v, 'a>(v: &'v Value<'a>) -> &'v [(String, Value<'a>)] {
    match v {
        Value::Object(f) => f,
        _ => &[],
    }
}

/// Decodes a top-level value of Go type `go_type` into `T` with `fill`.
fn top<T: Default + Send>(data: &[u8], go_type: &'static str, fill: fn(&mut Decoder, &Value<'_>, &mut T)) -> Result<T, String> {
    gojsondecode::decode(data, |v| {
        let mut d = Decoder::default();
        let mut out = T::default();
        match &v {
            Value::Object(_) => fill(&mut d, &v, &mut out),
            Value::Null => {}
            other => d.type_error(other.kind(), &Field::default(), go_type),
        }
        match d.first_error {
            Some(e) => Err(e),
            None => Ok(out),
        }
    })
}

/// `json.Unmarshal(data, &ipsHeader)`.
pub fn header(data: &[u8]) -> Result<Header, String> {
    top(data, "crashreport.ipsHeader", header_fields)
}

/// `json.Unmarshal(data, &ipsBody)`.
pub fn body(data: &[u8]) -> Result<Body, String> {
    top(data, "crashreport.ipsBody", body_fields)
}

const HEADER_FIELDS: &[&str] = &["app_name", "app_version", "bundleID", "timestamp", "os_version", "bug_type", "incident_id", "name"];

fn header_fields(d: &mut Decoder, v: &Value<'_>, h: &mut Header) {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, HEADER_FIELDS) else { continue };
        let ctx = Field { strukt: "ipsHeader", path: name };
        let dst = match name {
            "app_name" => &mut h.app_name,
            "app_version" => &mut h.app_version,
            "bundleID" => &mut h.bundle_id,
            "timestamp" => &mut h.timestamp,
            "os_version" => &mut h.os_version,
            "bug_type" => &mut h.bug_type,
            "incident_id" => &mut h.incident_id,
            _ => &mut h.name,
        };
        d.string(val, &ctx, dst);
    }
}

const BODY_FIELDS: &[&str] =
    &["procName", "procPath", "pid", "exception", "termination", "faultingThread", "threads", "usedImages", "sharedCache"];

fn body_fields(d: &mut Decoder, v: &Value<'_>, b: &mut Body) {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, BODY_FIELDS) else { continue };
        let ctx = Field { strukt: "ipsBody", path: name };
        match name {
            "procName" => d.string(val, &ctx, &mut b.proc_name),
            "procPath" => d.string(val, &ctx, &mut b.proc_path),
            "pid" => d.int(val, &ctx, "int", &mut b.pid),
            "exception" => object(d, val, &ctx, "crashreport.ipsException", |d, v| exception_fields(d, v, &mut b.exception)),
            "termination" => object(d, val, &ctx, "crashreport.ipsTerm", |d, v| term_fields(d, v, &mut b.termination)),
            "faultingThread" => d.int(val, &ctx, "int", &mut b.faulting_thread),
            "threads" => slice(d, val, &ctx, "crashreport.ipsThread", &mut b.threads, thread_fields),
            "usedImages" => slice(d, val, &ctx, "crashreport.ipsImage", &mut b.used_images, image_fields),
            _ => object(d, val, &ctx, "crashreport.ipsCache", |d, v| cache_fields(d, v, &mut b.shared_cache)),
        }
    }
}

fn exception_fields(d: &mut Decoder, v: &Value<'_>, e: &mut Exception) {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, &["type", "signal", "codes", "subtype"]) else { continue };
        let path = child_path("exception", name);
        let ctx = Field { strukt: "ipsException", path: &path };
        let dst = match name {
            "type" => &mut e.typ,
            "signal" => &mut e.signal,
            "codes" => &mut e.codes,
            _ => &mut e.subtype,
        };
        d.string(val, &ctx, dst);
    }
}

fn term_fields(d: &mut Decoder, v: &Value<'_>, t: &mut Term) {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, &["namespace", "indicator", "code", "byProc", "byPid"]) else { continue };
        let path = child_path("termination", name);
        let ctx = Field { strukt: "ipsTerm", path: &path };
        match name {
            "namespace" => d.string(val, &ctx, &mut t.namespace),
            "indicator" => d.string(val, &ctx, &mut t.indicator),
            "code" => d.int(val, &ctx, "int", &mut t.code),
            "byProc" => d.string(val, &ctx, &mut t.by_proc),
            _ => d.int(val, &ctx, "int", &mut t.by_pid),
        }
    }
}

fn cache_fields(d: &mut Decoder, v: &Value<'_>, c: &mut Cache) {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, &["base", "size"]) else { continue };
        let path = child_path("sharedCache", name);
        let ctx = Field { strukt: "ipsCache", path: &path };
        uint64(d, val, &ctx, if name == "base" { &mut c.base } else { &mut c.size });
    }
}

fn thread_fields(d: &mut Decoder, v: &Value<'_>, t: &mut Thread) {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, &["id", "queue", "name", "triggered", "frames"]) else { continue };
        let path = child_path("threads", name);
        let ctx = Field { strukt: "ipsThread", path: &path };
        match name {
            "id" => d.int(val, &ctx, "int64", &mut t.id),
            "queue" => d.string(val, &ctx, &mut t.queue),
            "name" => d.string(val, &ctx, &mut t.name),
            "triggered" => d.bool(val, &ctx, &mut t.triggered),
            _ => slice(d, val, &ctx, "crashreport.ipsFrame", &mut t.frames, frame_fields),
        }
    }
}

fn frame_fields(d: &mut Decoder, v: &Value<'_>, f: &mut Frame) {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, &["imageIndex", "imageOffset", "symbol", "symbolLocation"]) else { continue };
        let path = child_path("threads.frames", name);
        let ctx = Field { strukt: "ipsFrame", path: &path };
        match name {
            "imageIndex" => d.int(val, &ctx, "int", &mut f.image_index),
            "imageOffset" => d.int(val, &ctx, "int64", &mut f.image_offset),
            "symbol" => d.string(val, &ctx, &mut f.symbol),
            _ => d.int(val, &ctx, "int64", &mut f.symbol_location),
        }
    }
}

fn image_fields(d: &mut Decoder, v: &Value<'_>, im: &mut Image) {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, &["name", "path", "base", "uuid", "arch", "source"]) else { continue };
        let path = child_path("usedImages", name);
        let ctx = Field { strukt: "ipsImage", path: &path };
        match name {
            "name" => d.string(val, &ctx, &mut im.name),
            "path" => d.string(val, &ctx, &mut im.path),
            "base" => uint64(d, val, &ctx, &mut im.base),
            "uuid" => d.string(val, &ctx, &mut im.uuid),
            "arch" => d.string(val, &ctx, &mut im.arch),
            _ => d.string(val, &ctx, &mut im.source),
        }
    }
}

/// A struct field: an object decodes into it, `null` leaves it, anything else is a type error.
fn object(d: &mut Decoder, v: &Value<'_>, ctx: &Field<'_>, go_type: &str, f: impl FnOnce(&mut Decoder, &Value<'_>)) {
    match v {
        Value::Object(_) => f(d, v),
        Value::Null => {}
        other => d.type_error(other.kind(), ctx, go_type),
    }
}

/// A slice of structs: elements decode into the existing ones (Go reuses them), the slice is cut
/// to the array's length, and `null` empties it.
fn slice<T: Default>(
    d: &mut Decoder,
    v: &Value<'_>,
    ctx: &Field<'_>,
    elem_type: &str,
    dst: &mut Vec<T>,
    f: fn(&mut Decoder, &Value<'_>, &mut T),
) {
    match v {
        Value::Array(elems) => {
            for (i, e) in elems.iter().enumerate() {
                if i >= dst.len() {
                    dst.push(T::default());
                }
                match e {
                    Value::Object(_) => f(d, e, &mut dst[i]),
                    Value::Null => {}
                    other => d.type_error(other.kind(), ctx, elem_type),
                }
            }
            dst.truncate(elems.len());
        }
        Value::Null => dst.clear(),
        other => d.type_error(other.kind(), ctx, &format!("[]{elem_type}")),
    }
}

/// Go's `uint64` field: `strconv.ParseUint` of the literal, else a type error naming it.
fn uint64(d: &mut Decoder, v: &Value<'_>, ctx: &Field<'_>, dst: &mut u64) {
    match v {
        Value::Number(n) => match n.parse::<u64>() {
            Ok(u) if n.bytes().all(|b| b.is_ascii_digit()) => *dst = u,
            _ => d.type_error(&format!("number {n}"), ctx, "uint64"),
        },
        Value::Null => {}
        other => d.type_error(other.kind(), ctx, "uint64"),
    }
}
