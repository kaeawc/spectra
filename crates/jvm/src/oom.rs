//! `java.lang.OutOfMemoryError` occurrences in log text, classified by variant (Go's
//! `internal/oom`). Each variant has a distinct root cause and fix, so classification, not mere
//! detection, is the point.

use std::io::Read;

use serde::{Deserialize, Serialize};
use spectra_base::fs::{FileType, Fs};

use crate::goio::{self, Scanner, go_string};

/// A classified OutOfMemoryError kind (Go's `Variant`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Variant {
    #[serde(rename = "java_heap_space")]
    HeapSpace,
    #[serde(rename = "gc_overhead_limit")]
    GcOverhead,
    #[serde(rename = "metaspace")]
    Metaspace,
    #[serde(rename = "compressed_class_space")]
    CompressedClassSpace,
    #[serde(rename = "direct_buffer_memory")]
    DirectBuffer,
    #[serde(rename = "native_thread")]
    NativeThread,
    #[serde(rename = "array_size_vm_limit")]
    ArraySize,
    #[serde(rename = "native_memory")]
    NativeMemory,
    #[default]
    #[serde(rename = "unknown")]
    Unknown,
}

/// The exception name that anchors an occurrence.
const MARKER: &str = "java.lang.OutOfMemoryError";

/// The longest line scanned (Go's `bufio.Scanner` cap).
const MAX_LINE: usize = 1 << 20;

/// One occurrence (Go's `Event`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Event {
    pub variant: Variant,
    /// The text after the marker, trimmed.
    pub message: String,
    /// 1-based, within the scanned stream.
    pub line_no: i64,
}

/// Go's `Classify`. Order matters: "compressed class space" before "metaspace", and the
/// native-thread phrasing varies across JDKs.
pub fn classify(msg: &str) -> Variant {
    let m = spectra_macos::gostrings::go_to_lower(msg);
    let has = |s: &str| m.contains(s);
    if has("compressed class space") {
        Variant::CompressedClassSpace
    } else if has("metaspace") {
        Variant::Metaspace
    } else if has("java heap space") {
        Variant::HeapSpace
    } else if has("gc overhead limit") {
        Variant::GcOverhead
    } else if has("direct buffer memory") {
        Variant::DirectBuffer
    } else if has("native thread") {
        Variant::NativeThread
    } else if has("requested array size") {
        Variant::ArraySize
    } else if has("map failed") || has("out of swap") {
        Variant::NativeMemory
    } else {
        Variant::Unknown
    }
}

impl Variant {
    /// Go's `Variant` string.
    pub fn as_str(self) -> &'static str {
        match self {
            Variant::HeapSpace => "java_heap_space",
            Variant::GcOverhead => "gc_overhead_limit",
            Variant::Metaspace => "metaspace",
            Variant::CompressedClassSpace => "compressed_class_space",
            Variant::DirectBuffer => "direct_buffer_memory",
            Variant::NativeThread => "native_thread",
            Variant::ArraySize => "array_size_vm_limit",
            Variant::NativeMemory => "native_memory",
            Variant::Unknown => "unknown",
        }
    }

    /// Go's `Human`.
    pub fn human(self) -> &'static str {
        match self {
            Variant::HeapSpace => "Java heap space",
            Variant::GcOverhead => "GC overhead limit exceeded",
            Variant::Metaspace => "Metaspace",
            Variant::CompressedClassSpace => "Compressed class space",
            Variant::DirectBuffer => "Direct buffer memory",
            Variant::NativeThread => "unable to create native thread",
            Variant::ArraySize => "Requested array size exceeds VM limit",
            Variant::NativeMemory => "native memory (map failed / out of swap)",
            Variant::Unknown => "unknown",
        }
    }

    /// Go's `Remediation`: first-step guidance.
    pub fn remediation(self) -> &'static str {
        match self {
            Variant::HeapSpace | Variant::GcOverhead => {
                "Capture a heap dump/histogram to find the retained live set; raise -Xmx only if the live set is legitimately large."
            }
            Variant::Metaspace | Variant::CompressedClassSpace => {
                "Investigate a classloader leak (loaded-class count rising); raise -XX:MaxMetaspaceSize / -XX:CompressedClassSpaceSize if the class count is legitimately high."
            }
            Variant::DirectBuffer => {
                "Audit direct ByteBuffer / NIO usage and set -XX:MaxDirectMemorySize; direct buffers are freed only when their referents are GC'd."
            }
            Variant::NativeThread => {
                "This is thread/native exhaustion, not heap: reduce thread count or raise the OS/process thread limit; check -Xss."
            }
            Variant::ArraySize => {
                "A single allocation exceeded the VM array-size limit — usually a bug computing a size or a corrupt length."
            }
            Variant::NativeMemory => {
                "The OS could not satisfy a native mapping — check system memory/swap and native (off-heap) allocations with NMT."
            }
            Variant::Unknown => "Inspect the surrounding stack trace to identify the exhausted resource.",
        }
    }
}

/// Go's `Scan`: one event per line holding the marker. It never fails.
pub fn scan(r: impl Read) -> Vec<Event> {
    let mut events = Vec::new();
    let mut sc = Scanner::new(r, MAX_LINE);
    let mut line_no = 0;
    while let Some(raw) = sc.next_line() {
        line_no += 1;
        let text = go_string(&raw);
        let Some(idx) = text.find(MARKER) else { continue };
        let msg = text[idx + MARKER.len()..].trim();
        let msg = msg.strip_prefix(':').unwrap_or(msg).trim();
        events.push(Event { variant: classify(msg), message: msg.to_string(), line_no });
    }
    events
}

/// Go's `ScanFile`: the file at `path`, only its trailing `max_bytes` when larger (line numbers
/// are then relative to that tail). A missing file is an error; a non-regular one yields none.
pub fn scan_file(fs: &dyn Fs, path: &str, max_bytes: i64) -> Result<Vec<Event>, String> {
    let mut f = goio::open(fs, path)?;
    if f.file_type() != FileType::File {
        return Ok(Vec::new());
    }
    let size = i64::try_from(f.len()).unwrap_or(i64::MAX);
    if max_bytes > 0 && size > max_bytes {
        f.seek_to((size - max_bytes).unsigned_abs());
    }
    Ok(scan(f))
}

#[cfg(test)]
mod tests;
