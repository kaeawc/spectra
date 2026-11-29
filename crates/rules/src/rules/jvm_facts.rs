//! The parsed view of a JVM's VM args (Go's `jvm_facts.go`).

use spectra_jvm::jvm::Info;

/// Go's `VMArgsFacts`. Ratios are -1 when the flag is absent (0 is a valid value); sizes are
/// bytes, and 0 when absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VmArgsFacts {
    pub xmx_bytes: i64,
    pub xms_bytes: i64,
    pub max_metaspace_size_bytes: i64,
    pub compressed_class_space_size_bytes: i64,
    pub max_heap_free_ratio: i64,
    pub min_heap_free_ratio: i64,
    pub max_metaspace_free_ratio: i64,
    pub min_metaspace_free_ratio: i64,
    pub gc_algorithm: String,
    pub nmt_enabled: bool,
    pub heap_dump_on_oom: bool,
    /// Any flag that turns GC logging on: unified `-Xlog` with a gc (or all) selector, or the
    /// legacy `-verbose:gc` / `-XX:+PrintGC*` / `-Xloggc:` flags.
    pub gc_logging: bool,
    pub raw: String,
}

impl VmArgsFacts {
    /// Go's `XmxMB`: the `-Xmx` ceiling in MiB, or 0 when unset.
    pub fn xmx_mb(&self) -> i64 {
        if self.xmx_bytes <= 0 { 0 } else { self.xmx_bytes / (1024 * 1024) }
    }
}

const GC_ALGORITHMS: &[(&str, &str)] = &[
    ("-XX:+UseSerialGC", "Serial"),
    ("-XX:+UseParallelGC", "Parallel"),
    ("-XX:+UseG1GC", "G1"),
    ("-XX:+UseZGC", "Z"),
    ("-XX:+UseShenandoahGC", "Shenandoah"),
    ("-XX:+UseEpsilonGC", "Epsilon"),
];

/// Go's `ParseVMArgs`. An empty string gives zero facts with every ratio at -1.
pub fn parse_vm_args(raw: &str) -> VmArgsFacts {
    let mut f = VmArgsFacts {
        max_heap_free_ratio: -1,
        min_heap_free_ratio: -1,
        max_metaspace_free_ratio: -1,
        min_metaspace_free_ratio: -1,
        raw: raw.to_string(),
        ..VmArgsFacts::default()
    };
    if raw.is_empty() {
        return f;
    }
    f.nmt_enabled = nmt_enabled_in_args(raw);
    for tok in raw.split_whitespace() {
        if apply_vm_arg_token(&mut f, tok) {
            continue;
        }
        if let Some((_, name)) = GC_ALGORITHMS.iter().find(|(flag, _)| *flag == tok) {
            f.gc_algorithm = (*name).to_string();
            continue;
        }
        if tok == "-XX:+HeapDumpOnOutOfMemoryError" {
            f.heap_dump_on_oom = true;
            continue;
        }
        if enables_gc_logging(tok) {
            f.gc_logging = true;
        }
    }
    f
}

/// Go's `FactsFor`.
pub fn facts_for(j: &Info) -> VmArgsFacts {
    parse_vm_args(&j.vm_args)
}

/// Go's `jvm.NMTEnabledInArgs`: the last `-XX:NativeMemoryTracking=` is summary or detail.
pub(crate) fn nmt_enabled_in_args(vm_args: &str) -> bool {
    let mut enabled = false;
    for tok in vm_args.split_whitespace() {
        if let Some(v) = tok.strip_prefix("-XX:NativeMemoryTracking=") {
            enabled = v == "summary" || v == "detail";
        }
    }
    enabled
}

fn enables_gc_logging(tok: &str) -> bool {
    if tok == "-verbose:gc" || tok == "-Xlog" {
        return true;
    }
    if tok.starts_with("-XX:+PrintGC") || tok.starts_with("-Xloggc:") {
        return true;
    }
    match tok.strip_prefix("-Xlog:") {
        Some(spec) => xlog_selects_gc(spec),
        None => false,
    }
}

/// Whether the selector part of a unified `-Xlog` option (`gc*,safepoint=info:file=gc.log`)
/// names a gc or all tag set.
fn xlog_selects_gc(spec: &str) -> bool {
    let selectors = spec.split_once(':').map_or(spec, |(s, _)| s);
    for sel in selectors.split(',') {
        let (tag, level) = sel.split_once('=').unwrap_or((sel, ""));
        if level == "off" {
            continue;
        }
        let tag = tag.strip_suffix('*').unwrap_or(tag);
        if tag == "all" || tag == "gc" || tag.starts_with("gc+") {
            return true;
        }
    }
    false
}

fn apply_vm_arg_token(f: &mut VmArgsFacts, tok: &str) -> bool {
    if let Some(v) = tok.strip_prefix("-Xmx") {
        f.xmx_bytes = parse_size_suffix(v);
    } else if let Some(v) = tok.strip_prefix("-Xms") {
        f.xms_bytes = parse_size_suffix(v);
    } else if let Some(v) = tok.strip_prefix("-XX:MaxMetaspaceSize=") {
        f.max_metaspace_size_bytes = parse_size_suffix(v);
    } else if let Some(v) = tok.strip_prefix("-XX:CompressedClassSpaceSize=") {
        f.compressed_class_space_size_bytes = parse_size_suffix(v);
    } else if let Some(v) = tok.strip_prefix("-XX:MaxHeapFreeRatio=") {
        f.max_heap_free_ratio = atoi_or_neg1(v);
    } else if let Some(v) = tok.strip_prefix("-XX:MinHeapFreeRatio=") {
        f.min_heap_free_ratio = atoi_or_neg1(v);
    } else if let Some(v) = tok.strip_prefix("-XX:MaxMetaspaceFreeRatio=") {
        f.max_metaspace_free_ratio = atoi_or_neg1(v);
    } else if let Some(v) = tok.strip_prefix("-XX:MinMetaspaceFreeRatio=") {
        f.min_metaspace_free_ratio = atoi_or_neg1(v);
    } else {
        return false;
    }
    true
}

/// Go's `parseSizeSuffix`: bytes for a size with an optional k/m/g/t suffix; 0 on failure.
pub(crate) fn parse_size_suffix(raw: &str) -> i64 {
    let Some(&last) = raw.as_bytes().last() else { return 0 };
    let (mult, digits): (i64, &str) = match last {
        b'k' | b'K' => (1 << 10, &raw[..raw.len() - 1]),
        b'm' | b'M' => (1 << 20, &raw[..raw.len() - 1]),
        b'g' | b'G' => (1 << 30, &raw[..raw.len() - 1]),
        b't' | b'T' => (1 << 40, &raw[..raw.len() - 1]),
        _ => (1, raw),
    };
    let n = atoi(digits);
    if n == 0 { 0 } else { n.wrapping_mul(mult) }
}

fn atoi_or_neg1(s: &str) -> i64 {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return -1;
    }
    atoi(s)
}

/// Go's `atoi` helper: the leading decimal digits (Go's code points), wrapping like Go's `int`.
pub(crate) fn atoi(s: &str) -> i64 {
    let mut n: i64 = 0;
    for c in s.chars() {
        if !c.is_ascii_digit() {
            return n;
        }
        n = n.wrapping_mul(10).wrapping_add(i64::from(c as u8 - b'0'));
    }
    n
}
