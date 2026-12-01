//! An operator-facing interpretation of one JVM's state (Go's `explain.go`): GC counters, VM
//! arguments, VM-internal memory sections, soft references and, over repeated samples, the trend
//! that tells a leak from a high steady-state footprint.

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use spectra_base::clock::Sleeper;
use spectra_base::gojson;
use spectra_host::goerr;
use spectra_host::toolchain::JdkInstall;

use super::vm_memory::{DiagnosticSection, run_diagnostic};
use super::{CollectOptions, GcStats, Info, Seams, inspect_pid, jcmd, jdk_gone, jstat, nmt};
use crate::goio::{go_string, null_if_empty};

/// Go's `ExplainOptions` without its runner.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExplainOptions {
    /// `jstat` samples for the trend; more than one collects it.
    pub samples: i64,
    /// Between trend samples; not positive means a second.
    pub interval: Duration,
    /// Count `java.lang.ref.SoftReference` instances with a class histogram.
    pub soft_refs: bool,
    pub jdks: Vec<JdkInstall>,
}

/// `spectra jvm explain --json` (Go's `Explanation`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Explanation {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub main_class: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jdk_vendor: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub jdk_version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub java_home: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub vm_args: String,
    #[serde(serialize_with = "null_if_empty")]
    pub observations: Vec<Observation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trend: Option<ResourceTrend>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soft_refs: Option<SoftReferenceUse>,
}

/// One interpreted signal (Go's `Observation`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Observation {
    pub id: String,
    pub severity: String,
    pub summary: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub evidence: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub recommendation: String,
}

fn obs(id: &str, severity: &str, summary: impl Into<String>, evidence: impl Into<String>, recommendation: &str) -> Observation {
    Observation {
        id: id.into(),
        severity: severity.into(),
        summary: summary.into(),
        evidence: evidence.into(),
        recommendation: recommendation.into(),
    }
}

/// The counters compared across samples (Go's `ResourceTrend`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResourceTrend {
    pub samples: i64,
    pub interval_millis: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub old_used_start_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub old_used_end_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub metaspace_start_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub metaspace_end_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub full_gc_start: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub full_gc_end: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub total_gc_time_start: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub total_gc_time_end: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub old_used_delta_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub metaspace_delta_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub full_gc_delta: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub total_gc_time_delta: f64,
}

/// Live `SoftReference` instances in a class histogram (Go's `SoftReferenceUse`): a point in time,
/// not proof of retention across GC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SoftReferenceUse {
    pub instances: i64,
    pub bytes: i64,
}

/// Go's `ReadExplanation`: [`collect_explanation`] with the CLI's error text.
pub fn read_explanation(s: &Seams<'_>, sleeper: &dyn Sleeper, pid: i64, opts: &ExplainOptions) -> Result<Explanation, String> {
    collect_explanation(s, sleeper, pid, opts).map_err(|e| format!("explain failed for PID {pid}: {e}"))
}

/// Go's `CollectExplanation`.
pub fn collect_explanation(s: &Seams<'_>, sleeper: &dyn Sleeper, pid: i64, opts: &ExplainOptions) -> Result<Explanation, String> {
    let copts = CollectOptions { jdks: opts.jdks.clone(), ..CollectOptions::default() };
    let Some(info) = inspect_pid(s, pid, &copts) else {
        return Err(format!("JVM PID {pid} not found or not inspectable"));
    };
    let mut e = Explanation {
        pid: info.pid,
        main_class: info.main_class.clone(),
        jdk_vendor: info.jdk_vendor.clone(),
        jdk_version: info.jdk_version.clone(),
        java_home: info.java_home.clone(),
        vm_args: info.vm_args.clone(),
        ..Explanation::default()
    };
    if let Some(gc) = &info.gc {
        explain_gc(&mut e, gc);
    }
    explain_vm_args(&mut e, &info.vm_args);
    explain_jdk_gone(&mut e, &info);
    explain_memory_sections(&mut e, &collect_explain_memory(pid, s.runner));
    if opts.soft_refs {
        explain_soft_refs(&mut e, pid, s.runner);
    }
    if opts.samples > 1 {
        let trend = collect_trend(s.runner, sleeper, pid, opts.samples, opts.interval);
        explain_trend(&mut e, &trend);
        e.trend = Some(trend);
    } else {
        e.observations.push(obs(
            "trend-not-collected",
            "info",
            "Resource trends were not collected in this run.",
            "",
            "Run `spectra jvm explain --samples 6 --interval 10s <pid>` or use the daemon metrics history to distinguish a leak from a high steady-state footprint.",
        ));
    }
    Ok(e)
}

/// Go's `explainJDKGone`: a Gradle or Kotlin daemon on a JDK that left the disk, which builds keep
/// reconnecting to.
pub fn explain_jdk_gone(e: &mut Explanation, info: &Info) {
    let kind = jdk_gone::build_daemon_kind(&info.main_class);
    if kind.is_empty() || (!info.java_home_missing && !info.executable_deleted) {
        return;
    }
    let mut evidence = format!("java.home={} has no bin/java", goerr::quote(&info.java_home));
    if info.executable_deleted {
        evidence.push_str(&format!("; /proc/{}/exe is marked (deleted)", info.pid));
    }
    e.observations.push(Observation {
        id: "build-daemon-jdk-gone".into(),
        severity: "high".into(),
        summary: format!(
            "This {kind} runs on a JDK that no longer exists on disk, so builds that reuse it can fail when they spawn JDK tools such as jlink."
        ),
        evidence,
        recommendation: format!(
            "Let this daemon idle out, or stop just it with `kill {}`. Do not run `gradle --stop`: it stops every compatible daemon on the host.",
            info.pid
        ),
    });
}

/// Go's `explainMemory`: the sections explain reads (vm-memory's without the code heap).
struct ExplainMemory {
    metaspace: DiagnosticSection,
    native_memory: DiagnosticSection,
    class_loader_stats: DiagnosticSection,
    code_cache: DiagnosticSection,
}

fn collect_explain_memory(pid: i64, runner: &dyn spectra_base::proc::Runner) -> ExplainMemory {
    // Go collects the heap info too, but nothing reads it.
    let _heap_info = run_diagnostic(pid, runner, "GC.heap_info", &[]);
    ExplainMemory {
        metaspace: run_diagnostic(pid, runner, "VM.metaspace", &[]),
        native_memory: run_diagnostic(pid, runner, "VM.native_memory", &["summary"]),
        class_loader_stats: run_diagnostic(pid, runner, "VM.classloader_stats", &[]),
        code_cache: run_diagnostic(pid, runner, "Compiler.codecache", &[]),
    }
}

/// Go's `%.<prec>f`, with its `+Inf`, `-Inf` and `NaN`.
fn fixed(x: f64, prec: usize) -> String {
    if x.is_nan() {
        return "NaN".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    format!("{x:.prec$}")
}

/// Go's `%+.<prec>f`.
fn signed(x: f64, prec: usize) -> String {
    if x.is_nan() {
        return "+NaN".into();
    }
    if x.is_infinite() {
        return fixed(x, prec);
    }
    format!("{x:+.prec$}")
}

fn explain_gc(e: &mut Explanation, gc: &GcStats) {
    if gc.oc > 0.0 {
        let pct = gc.ou * 100.0 / gc.oc;
        let (severity, recommendation) = if pct >= 90.0 {
            (
                "warning",
                "Capture a heap histogram/JFR allocation profile and compare old-gen after full GC; a single high sample is pressure, not proof of a leak.",
            )
        } else {
            ("info", "")
        };
        e.observations.push(obs(
            "old-gen-occupancy",
            severity,
            format!("Old generation is {}% used.", fixed(pct, 0)),
            format!("{} KiB used / {} KiB capacity", fixed(gc.ou, 0), fixed(gc.oc, 0)),
            recommendation,
        ));
    }
    if gc.fgc > 0 {
        let severity = if gc.fgc >= 5 && gc.fgct >= 1.0 { "warning" } else { "info" };
        e.observations.push(obs(
            "full-gc-count",
            severity,
            format!("Full GC has run {} times.", gc.fgc),
            format!("{}s full-GC time, {}s total GC time", fixed(gc.fgct, 3), fixed(gc.gct, 3)),
            "",
        ));
    }
}

fn explain_vm_args(e: &mut Explanation, args: &str) {
    if args.is_empty() {
        e.observations.push(obs("vm-args-missing", "info", "VM arguments were not available.", "", ""));
        return;
    }
    if args.contains("-XX:+UseSerialGC") {
        e.observations.push(obs(
            "serial-gc",
            "info",
            "The JVM is using SerialGC.",
            "-XX:+UseSerialGC",
            "This can be intentional for small desktop helper processes; for server or IDE-scale workloads, compare with G1/ZGC under realistic load.",
        ));
    }
    if !args.contains("-XX:NativeMemoryTracking=") {
        e.observations.push(obs(
            "nmt-disabled-by-args",
            "info",
            "Native memory tracking was not enabled at startup.",
            "",
            "Start with `-XX:NativeMemoryTracking=summary` or `detail` when investigating native memory growth or fragmentation.",
        ));
    }
    if args.contains("-XX:+HeapDumpOnOutOfMemoryError") {
        e.observations.push(obs("oom-heap-dump-enabled", "good", "Heap dump on OOM is enabled.", "", ""));
    }
    let xmx = parse_memory_arg_mib(args, "-Xmx");
    if xmx > 0.0 {
        e.observations.push(obs("xmx", "info", format!("Maximum heap is {} MiB.", fixed(xmx, 0)), "-Xmx", ""));
    }
    let policy = parse_xx_number_arg(args, "SoftRefLRUPolicyMSPerMB");
    if policy >= 0.0 {
        e.observations.push(obs(
            "soft-ref-policy",
            "info",
            format!("Soft reference LRU policy is explicitly set to {} ms/MB.", fixed(policy, 0)),
            "-XX:SoftRefLRUPolicyMSPerMB",
            "",
        ));
    }
}

fn explain_memory_sections(e: &mut Explanation, mem: &ExplainMemory) {
    let meta = parse_metaspace_usage(&mem.metaspace.output);
    if meta.used_mib > 0.0 {
        let severity = if meta.used_pct >= 90.0 { "warning" } else { "info" };
        e.observations.push(obs(
            "metaspace-usage",
            severity,
            format!("Metaspace is {}% used within committed capacity.", fixed(meta.used_pct, 0)),
            format!(
                "{} MiB used, {} MiB committed, {} classloaders, {} classes",
                fixed(meta.used_mib, 2),
                fixed(meta.committed_mib, 2),
                meta.loaders,
                meta.classes
            ),
            "A metaspace leak requires growth over time, especially increasing classloader count after workload quiescence.",
        ));
    }
    let cls = parse_class_loader_total(&mem.class_loader_stats.output);
    if cls.classes > 0 {
        let mib = |b: i64| fixed(b as f64 / (1024.0 * 1024.0), 2);
        e.observations.push(obs(
            "classloader-footprint",
            "info",
            format!("{} classloaders account for {} loaded classes.", cls.loaders, cls.classes),
            format!("{} MiB metaspace chunks, {} MiB blocks", mib(cls.chunk_bytes), mib(cls.block_bytes)),
            "",
        ));
    }
    let code = parse_code_cache(&mem.code_cache.output);
    if code.size_kib > 0.0 {
        let severity = if code.used_pct >= 80.0 || code.full_count > 0 { "warning" } else { "info" };
        e.observations.push(obs(
            "code-cache-use",
            severity,
            format!("Code cache is {}% used.", fixed(code.used_pct, 0)),
            format!(
                "{} KiB used / {} KiB reserved; nmethods={}, adapters={}, full_count={}",
                fixed(code.used_kib, 0),
                fixed(code.size_kib, 0),
                code.nmethods,
                code.adapters,
                code.full_count
            ),
            "High nmethod use means JIT-compiled Java methods dominate code cache; adapters/non-nmethods are JVM glue. Investigate only if free space is low or full_count increases.",
        ));
    }
    let native = &mem.native_memory.output;
    if spectra_macos::gostrings::go_to_lower(native).contains("not enabled") {
        e.observations.push(obs(
            "native-memory-unknown",
            "unknown",
            "Native memory fragmentation cannot be evaluated because NMT is disabled.",
            "VM.native_memory summary reported that native memory tracking is not enabled.",
            "Reproduce with `-XX:NativeMemoryTracking=summary` for category growth, or `detail` when fragmentation/location matters.",
        ));
    } else if !native.is_empty() {
        e.observations.push(native_memory_observation(native));
    }
}

/// Go's `nativeMemoryObservation`: total committed native memory and the largest categories.
pub fn native_memory_observation(output: &str) -> Observation {
    let b = nmt::parse_summary(output);
    if b.categories.is_empty() {
        return obs("native-memory-available", "info", "Native memory tracking output is available for category analysis.", "", "");
    }
    let top: Vec<String> = b.categories.iter().take(5).map(|c| format!("{} {}MiB", c.name, c.committed_kib / 1024)).collect();
    obs(
        "native-memory-available",
        "info",
        format!("Native memory committed {}MiB across {} categories.", b.total_committed_kib / 1024, b.categories.len()),
        format!("Top by committed size: {}", top.join(", ")),
        "Compare category growth across two summaries to localize a native leak: Thread = stacks, Class = metaspace/classloaders, Code = JIT, Internal/Other = direct buffers & JNI.",
    )
}

fn explain_soft_refs(e: &mut Explanation, pid: i64, runner: &dyn spectra_base::proc::Runner) {
    let out = match jcmd::heap_histogram(pid, runner) {
        Ok(out) => out,
        Err(err) => {
            e.observations.push(obs("soft-refs-unknown", "unknown", "Soft reference use could not be checked.", err, ""));
            return;
        }
    };
    let refs = parse_soft_references(&go_string(&out));
    e.soft_refs = Some(refs);
    if refs.instances == 0 {
        e.observations.push(obs(
            "soft-refs-none",
            "good",
            "No live java.lang.ref.SoftReference instances were visible in the class histogram.",
            "",
            "",
        ));
        return;
    }
    e.observations.push(obs(
        "soft-refs-present",
        "info",
        format!("{} live SoftReference instances are present.", refs.instances),
        format!("{} bytes attributed to java.lang.ref.SoftReference objects", refs.bytes),
        "To prove whether they are kept, compare histograms before/after explicit GC or capture JFR reference statistics under memory pressure.",
    ));
}

/// Go's `collectTrend`: `samples` `jstat -gc` reads `interval` apart (a second when not positive);
/// the first and last that succeeded.
fn collect_trend(
    runner: &dyn spectra_base::proc::Runner,
    sleeper: &dyn Sleeper,
    pid: i64,
    samples: i64,
    interval: Duration,
) -> ResourceTrend {
    let interval = if interval.is_zero() { Duration::from_secs(1) } else { interval };
    let interval_millis = i64::try_from(interval.as_millis()).unwrap_or(i64::MAX);
    let (mut first, mut last): (Option<GcStats>, Option<GcStats>) = (None, None);
    for i in 0..samples {
        if let Ok(gc) = jstat::collect_gc_stats(pid, runner) {
            first.get_or_insert(gc);
            last = Some(gc);
        }
        if i != samples - 1 {
            sleeper.sleep(interval);
        }
    }
    let (Some(first), Some(last)) = (first, last) else {
        return ResourceTrend { samples, interval_millis, ..ResourceTrend::default() };
    };
    ResourceTrend {
        samples,
        interval_millis,
        old_used_start_kib: first.ou,
        old_used_end_kib: last.ou,
        metaspace_start_kib: first.mu,
        metaspace_end_kib: last.mu,
        full_gc_start: first.fgc,
        full_gc_end: last.fgc,
        total_gc_time_start: first.gct,
        total_gc_time_end: last.gct,
        old_used_delta_kib: last.ou - first.ou,
        metaspace_delta_kib: last.mu - first.mu,
        full_gc_delta: last.fgc.wrapping_sub(first.fgc),
        total_gc_time_delta: last.gct - first.gct,
    }
}

fn explain_trend(e: &mut Explanation, trend: &ResourceTrend) {
    if trend.samples < 2 {
        return;
    }
    let (mut severity, mut summary) = ("info", "Repeated GC samples did not show enough evidence for a JVM memory leak.");
    if trend.metaspace_delta_kib > 1024.0 {
        (severity, summary) = ("warning", "Metaspace increased during the sample window.");
    }
    if trend.old_used_delta_kib > 10240.0 && trend.full_gc_delta > 0 {
        (severity, summary) = ("warning", "Old generation increased despite full GC activity during the sample window.");
    }
    e.observations.push(obs(
        "resource-trend",
        severity,
        summary,
        format!(
            "old {} KiB, metaspace {} KiB, full GC {:+}, GC time {}s across {} samples",
            signed(trend.old_used_delta_kib, 0),
            signed(trend.metaspace_delta_kib, 0),
            trend.full_gc_delta,
            signed(trend.total_gc_time_delta, 3),
            trend.samples
        ),
        "",
    ));
}

/// Go's `strconv.Atoi`, keeping the value it returns with an error.
fn atoi(s: &str) -> i64 {
    goerr::parse_int(s).unwrap_or_else(|e| e.value)
}

/// Go's `strconv.ParseFloat(s, 64)`, keeping the value it returns with an error.
fn atof(s: &str) -> f64 {
    goerr::parse_float(s).unwrap_or_else(|e| e.value)
}

#[derive(Debug, Default, PartialEq)]
struct MetaspaceUsage {
    loaders: i64,
    classes: i64,
    used_mib: f64,
    committed_mib: f64,
    used_pct: f64,
}

static METASPACE_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"Total Usage - ([0-9]+) loaders, ([0-9]+) classes").expect("metaspace header regex"));
static BOTH_USAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Both:.*?([0-9.]+) MB[^,\n]*committed,[\t\n\x0C\r ]+([0-9.]+) MB[^,\n]*used").expect("metaspace usage regex")
});
static CODE_CACHE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"CodeCache: size=([0-9.]+)Kb, used=([0-9.]+)Kb").expect("code cache regex"));

fn parse_metaspace_usage(out: &str) -> MetaspaceUsage {
    let mut usage = MetaspaceUsage::default();
    if let Some(m) = METASPACE_HEADER.captures(out) {
        usage.loaders = atoi(&m[1]);
        usage.classes = atoi(&m[2]);
    }
    if let Some(m) = BOTH_USAGE.captures(out) {
        usage.committed_mib = atof(&m[1]);
        usage.used_mib = atof(&m[2]);
        if usage.committed_mib > 0.0 {
            usage.used_pct = usage.used_mib * 100.0 / usage.committed_mib;
        }
    }
    usage
}

#[derive(Debug, Default, PartialEq)]
struct ClassLoaderTotal {
    loaders: i64,
    classes: i64,
    chunk_bytes: i64,
    block_bytes: i64,
}

fn parse_class_loader_total(out: &str) -> ClassLoaderTotal {
    for line in out.split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 6 && f[0] == "Total" && f[1] == "=" {
            return ClassLoaderTotal { loaders: atoi(f[2]), classes: atoi(f[3]), chunk_bytes: atoi(f[4]), block_bytes: atoi(f[5]) };
        }
    }
    ClassLoaderTotal::default()
}

#[derive(Debug, Default, PartialEq)]
struct CodeCacheUse {
    size_kib: f64,
    used_kib: f64,
    used_pct: f64,
    nmethods: i64,
    adapters: i64,
    full_count: i64,
}

fn parse_code_cache(out: &str) -> CodeCacheUse {
    let mut code = CodeCacheUse::default();
    if let Some(m) = CODE_CACHE.captures(out) {
        code.size_kib = atof(&m[1]);
        code.used_kib = atof(&m[2]);
        if code.size_kib > 0.0 {
            code.used_pct = code.used_kib * 100.0 / code.size_kib;
        }
    }
    for line in out.split('\n') {
        for field in line.split_whitespace() {
            let Some((k, v)) = field.split_once('=') else { continue };
            let v = v.trim_end_matches(',');
            match k {
                "nmethods" => code.nmethods = atoi(v),
                "adapters" => code.adapters = atoi(v),
                "full_count" => code.full_count = atoi(v),
                _ => {}
            }
        }
    }
    code
}

/// Go's `parseSoftReferences`: the `java.lang.ref.SoftReference` rows of a class histogram.
pub fn parse_soft_references(out: &str) -> SoftReferenceUse {
    let mut refs = SoftReferenceUse::default();
    for line in out.split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[f.len() - 1] != "java.lang.ref.SoftReference" {
            continue;
        }
        refs.instances = refs.instances.wrapping_add(atoi(f[1]));
        refs.bytes = refs.bytes.wrapping_add(atoi(f[2]));
    }
    refs
}

fn parse_memory_arg_mib(args: &str, prefix: &str) -> f64 {
    args.split_whitespace().find_map(|f| f.strip_prefix(prefix)).map_or(0.0, memory_value_mib)
}

fn parse_xx_number_arg(args: &str, name: &str) -> f64 {
    let prefix = format!("-XX:{name}=");
    args.split_whitespace().filter_map(|f| f.strip_prefix(&prefix)).find_map(|v| goerr::parse_float(v).ok()).unwrap_or(-1.0)
}

fn memory_value_mib(raw: &str) -> f64 {
    let Some(&unit) = raw.as_bytes().last() else { return 0.0 };
    let (value, mult) = match unit {
        b'k' | b'K' => (&raw[..raw.len() - 1], 1.0 / 1024.0),
        b'm' | b'M' => (&raw[..raw.len() - 1], 1.0),
        b'g' | b'G' => (&raw[..raw.len() - 1], 1024.0),
        _ => (raw, 1.0),
    };
    goerr::parse_float(value).map_or(0.0, |n| n * mult)
}

#[cfg(test)]
mod tests;
