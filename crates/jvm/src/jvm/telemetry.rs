//! A JVM's inspection mapped into the runtime-neutral [`crate::telemetry`] shape, and the
//! chart-friendly sample (Go's `telemetry.go`). Go's periodic `TelemetrySampler` feeds the
//! daemon's live collector and lands with it (wave 8).

use std::collections::BTreeMap;

use serde::Serialize;
use spectra_base::clock::Clock;
use spectra_base::gojson::{self, GoTime};
use spectra_base::proc::Runner;

use super::agent::client::{AgentClient, AgentCounter, AgentProbes};
use super::vm_memory::{DiagnosticSection, VmMemoryDiagnostics, collect_vm_memory_diagnostics};
use super::{ClassStats, CollectOptions, GcStats, Info, Seams, collect_all};
use crate::telemetry::{Gc, GcPool, Heap, Process, RUNTIME_JVM, Section, Subject, Threads};

/// Go's `TelemetryOptions` without its embedded collect options.
#[derive(Clone, Copy, Default)]
pub struct TelemetryOptions<'a> {
    /// Embed the VM-internal diagnostic sections (verbose).
    pub include_diagnostics: bool,
    /// Fetches the attached agent's probes; `None` is Go's zero `AgentClient` (no probes).
    pub agent: Option<&'a AgentClient<'a>>,
}

/// Go's `CollectTelemetry`: every running JVM as telemetry.
pub fn collect_telemetry(s: &Seams<'_>, copts: &CollectOptions<'_>, opts: &TelemetryOptions<'_>, clock: &dyn Clock) -> Vec<Process> {
    collect_all(s, copts).iter().map(|info| telemetry_for_info(info, s.runner, clock, opts)).collect()
}

/// Go's `TelemetryForInfo`: `clock` stamps the record; `runner` runs the diagnostic commands when
/// they are asked for.
pub fn telemetry_for_info(info: &Info, runner: &dyn Runner, clock: &dyn Clock, opts: &TelemetryOptions<'_>) -> Process {
    let collected = GoTime::utc(clock.now());
    let mut proc = Process {
        runtime: RUNTIME_JVM.into(),
        pid: info.pid,
        identity: identity(info),
        config: config(info),
        collected,
        ..Process::default()
    };
    if info.thread_count > 0 {
        proc.threads = Some(Threads { live: info.thread_count, source: "jcmd Thread.print".into(), ..Threads::default() });
    }
    if let Some(gc) = &info.gc {
        proc.gc = Some(gc_from_stats(gc));
        proc.heap = Some(heap_from_stats(gc));
    }
    if let Some(classes) = &info.classes {
        proc.sections.push(Section { name: "jvm.class_stats".into(), output: class_stats_summary(classes), ..Section::default() });
    }
    if let Some(client) = opts.agent {
        apply_agent_probes(&mut proc, info.pid, client);
    }
    if opts.include_diagnostics {
        apply_vm_memory(&mut proc, &collect_vm_memory_diagnostics(info.pid, runner));
    }
    proc
}

fn compact(fields: impl IntoIterator<Item = (String, String)>) -> BTreeMap<String, String> {
    fields.into_iter().filter(|(_, v)| !v.is_empty()).collect()
}

fn identity(info: &Info) -> BTreeMap<String, String> {
    compact([
        ("main_class".to_string(), info.main_class.clone()),
        ("java_home".to_string(), info.java_home.clone()),
        ("jdk_vendor".to_string(), info.jdk_vendor.clone()),
        ("jdk_version".to_string(), info.jdk_version.clone()),
        ("jdk_install_id".to_string(), info.jdk_install_id.clone()),
        ("jdk_source".to_string(), info.jdk_source.clone()),
        ("jdk_path".to_string(), info.jdk_path.clone()),
    ])
}

fn config(info: &Info) -> BTreeMap<String, String> {
    let props = info.sys_props.iter().map(|(k, v)| (format!("sysprop.{k}"), v.clone()));
    compact([("vm_args".to_string(), info.vm_args.clone()), ("vm_flags".to_string(), info.vm_flags.clone())].into_iter().chain(props))
}

/// Go's `int64(seconds * 1000)`.
fn millis(seconds: f64) -> i64 {
    (seconds * 1000.0) as i64
}

/// Go's `kibToBytes`.
fn kib_to_bytes(kib: f64) -> i64 {
    if kib <= 0.0 { 0 } else { (kib * 1024.0) as i64 }
}

fn gc_from_stats(gc: &GcStats) -> Gc {
    let pool = |name: &str, cap: f64, used: f64, collections: i64, time: f64| GcPool {
        name: name.into(),
        capacity_bytes: kib_to_bytes(cap),
        used_bytes: kib_to_bytes(used),
        collections,
        collection_time: millis(time),
    };
    Gc {
        collections: gc.ygc.wrapping_add(gc.fgc),
        collection_time_ms: millis(gc.ygct + gc.fgct),
        source: "jstat -gc".into(),
        pools: vec![
            pool("survivor0", gc.s0c, gc.s0u, 0, 0.0),
            pool("survivor1", gc.s1c, gc.s1u, 0, 0.0),
            pool("eden", gc.ec, gc.eu, gc.ygc, gc.ygct),
            pool("old", gc.oc, gc.ou, gc.fgc, gc.fgct),
            pool("metaspace", gc.mc, gc.mu, 0, 0.0),
            pool("compressed_class_space", gc.ccsc, gc.ccsu, 0, 0.0),
        ],
    }
}

fn heap_from_stats(gc: &GcStats) -> Heap {
    Heap {
        used_bytes: kib_to_bytes(gc.s0u + gc.s1u + gc.eu + gc.ou + gc.mu + gc.ccsu),
        committed_bytes: kib_to_bytes(gc.s0c + gc.s1c + gc.ec + gc.oc + gc.mc + gc.ccsc),
        source: "jstat -gc".into(),
        ..Heap::default()
    }
}

fn apply_agent_probes(proc: &mut Process, pid: i64, client: &AgentClient<'_>) {
    let probes = match client.probes(pid) {
        Ok(p) => p,
        Err(e) => {
            proc.sections.push(Section { name: "jvm.agent.probes".into(), error: e, ..Section::default() });
            return;
        }
    };
    let r = probes.runtime;
    if r.total_memory > 0 || r.free_memory > 0 || r.max_memory > 0 {
        proc.heap = Some(Heap {
            used_bytes: r.total_memory.wrapping_sub(r.free_memory),
            committed_bytes: r.total_memory,
            max_bytes: r.max_memory,
            source: "spectra-agent probes".into(),
            ..Heap::default()
        });
    }
    if probes.threads.live > 0 {
        proc.threads = Some(Threads { live: probes.threads.live, source: "spectra-agent probes".into(), ..Threads::default() });
    }
}

fn apply_vm_memory(proc: &mut Process, d: &VmMemoryDiagnostics) {
    let mut add = |name: &str, s: &DiagnosticSection| {
        proc.sections.push(Section { name: name.into(), command: s.command.clone(), output: s.output.clone(), error: s.error.clone() });
    };
    add("jvm.heap_info", &d.heap_info);
    add("jvm.metaspace", &d.metaspace);
    add("jvm.native_memory", &d.native_memory);
    add("jvm.classloader_stats", &d.class_loader_stats);
    add("jvm.code_cache", &d.code_cache);
    let ch = &d.code_heap;
    if !ch.command.is_empty() || !ch.output.is_empty() || !ch.error.is_empty() {
        add("jvm.code_heap", ch);
    }
}

/// Go's `strconv.FormatFloat(f, 'f', -1, 64)`.
fn format_f(f: f64) -> String {
    if f.is_infinite() {
        return if f > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    format!("{f}")
}

fn class_stats_summary(s: &ClassStats) -> String {
    format!(
        "loaded={} loaded_kib={} unloaded={} unloaded_kib={} class_load_time={}",
        s.loaded,
        format_f(s.loaded_kib),
        s.unloaded,
        format_f(s.unloaded_kib),
        format_f(s.class_load_time)
    )
}

/// One chart-friendly observation of a JVM (Go's `TelemetrySample`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct TelemetrySample {
    pub taken_at: GoTime,
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub main_class: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub heap_used_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub heap_capacity_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub heap_max_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub metaspace_used_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub metaspace_capacity_kib: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub young_gc_count: i64,
    #[serde(rename = "young_gc_time_seconds", skip_serializing_if = "gojson::is_empty")]
    pub young_gc_time: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub full_gc_count: i64,
    #[serde(rename = "full_gc_time_seconds", skip_serializing_if = "gojson::is_empty")]
    pub full_gc_time: f64,
    #[serde(rename = "total_gc_time_seconds", skip_serializing_if = "gojson::is_empty")]
    pub total_gc_time: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub thread_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub agent_thread_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub loaded_class_count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub virtual_thread_count: i64,
    pub agent_attached: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

impl TelemetrySample {
    /// Go's `TelemetrySubject`.
    pub fn subject(&self) -> Subject {
        Subject { kind: "process".into(), runtime: RUNTIME_JVM.into(), pid: self.pid, name: self.main_class.clone(), ..Subject::default() }
    }
}

/// Go's `BuildTelemetrySample`: the inspection as a time-series point.
pub fn build_telemetry_sample(at: jiff::Timestamp, info: &Info, probes: Option<&AgentProbes>, err: Option<&str>) -> TelemetrySample {
    let mut s = TelemetrySample {
        taken_at: GoTime::utc(at),
        pid: info.pid,
        main_class: info.main_class.clone(),
        thread_count: info.thread_count,
        ..TelemetrySample::default()
    };
    if let Some(gc) = &info.gc {
        s.heap_used_kib = gc.eu + gc.ou;
        s.heap_capacity_kib = gc.ec + gc.oc;
        s.metaspace_used_kib = gc.mu;
        s.metaspace_capacity_kib = gc.mc;
        s.young_gc_count = gc.ygc;
        s.young_gc_time = gc.ygct;
        s.full_gc_count = gc.fgc;
        s.full_gc_time = gc.fgct;
        s.total_gc_time = gc.gct;
    }
    if let Some(p) = probes {
        s.agent_attached = true;
        s.heap_max_bytes = p.runtime.max_memory;
        s.agent_thread_count = p.threads.live;
        let counters = p.counters.as_deref().unwrap_or_default();
        s.loaded_class_count = int_counter(counters, "loaded_classes");
        s.virtual_thread_count = int_counter(counters, "virtual_threads");
    }
    if let Some(classes) = &info.classes {
        s.loaded_class_count = classes.loaded;
    }
    if let Some(e) = err {
        s.error = e.to_string();
    }
    s
}

/// Go's `intCounter`: the named counter's decoded number (always a `float64`), clamped to
/// `[0, MaxInt64]`.
fn int_counter(counters: &[AgentCounter], name: &str) -> i64 {
    for c in counters {
        if c.name != name || !c.error.is_empty() {
            continue;
        }
        if let Some(v) = c.value.as_ref().and_then(serde_json::Value::as_f64) {
            if v <= 0.0 {
                return 0;
            }
            if v > i64::MAX as f64 {
                return i64::MAX;
            }
            return v as i64;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use spectra_base::clock::FakeClock;

    use super::*;
    use crate::jvm::agent::client::{FixedTransport, RuntimeProbe, ThreadsProbe};
    use crate::testrun::{FnRunner, ok};

    fn at() -> jiff::Timestamp {
        "2026-05-07T12:00:00Z".parse().expect("time")
    }

    #[test]
    fn telemetry_for_info_maps_gc_heap_threads_and_identity() {
        let info = Info {
            pid: 412,
            main_class: "com.example.Main".into(),
            java_home: "/Library/Java/JavaVirtualMachines/temurin.jdk/Contents/Home".into(),
            jdk_vendor: "Eclipse Adoptium".into(),
            jdk_version: "21.0.3".into(),
            vm_args: "-Xmx2g".into(),
            thread_count: 37,
            sys_props: [("java.io.tmpdir".to_string(), "/tmp".to_string())].into_iter().collect(),
            gc: Some(GcStats {
                ec: 1024.0,
                eu: 512.0,
                oc: 2048.0,
                ou: 256.0,
                ygc: 7,
                ygct: 0.125,
                fgc: 1,
                fgct: 0.25,
                ..GcStats::default()
            }),
            classes: Some(ClassStats { loaded: 1234, loaded_kib: 18765.4, ..ClassStats::default() }),
            ..Info::default()
        };
        let clock = FakeClock::new(at());
        let run = FnRunner::new(|_, _| ok(""));
        let got = telemetry_for_info(&info, &run, &clock, &TelemetryOptions::default());
        assert_eq!(got.pid, 412);
        assert_eq!(got.identity["main_class"], "com.example.Main");
        assert_eq!((got.config["vm_args"].as_str(), got.config["sysprop.java.io.tmpdir"].as_str()), ("-Xmx2g", "/tmp"));
        assert_eq!(got.threads.as_ref().map(|t| t.live), Some(37));
        let gc = got.gc.as_ref().expect("gc");
        assert_eq!((gc.collections, gc.collection_time_ms), (8, 375));
        assert_eq!(got.heap.as_ref().map(|h| h.used_bytes), Some(768 * 1024));
        assert_eq!(got.sections.len(), 1);
        assert_eq!(got.sections[0].output, "loaded=1234 loaded_kib=18765.4 unloaded=0 unloaded_kib=0 class_load_time=0");
        assert_eq!(got.collected, GoTime::utc(at()));
        assert!(run.calls().is_empty());
    }

    #[test]
    fn agent_probes_and_diagnostics_fill_their_sections() {
        let run = FnRunner::new(|_, args: &[String]| {
            if args[1] == "VM.system_properties" { ok("1:\nspectra.agent.port=9\nspectra.agent.token=t\n") } else { ok("x\n") }
        });
        let t = FixedTransport::new(vec![crate::jvm::agent::client::Exchange {
            status: 200,
            response: r#"{"runtime":{"free_memory":10,"total_memory":30,"max_memory":99},"threads":{"live":4}}"#.into(),
            ..Default::default()
        }]);
        let client = AgentClient { runner: &run, transport: &t };
        let clock = FakeClock::new(at());
        let opts = TelemetryOptions { include_diagnostics: true, agent: Some(&client) };
        let got = telemetry_for_info(&Info { pid: 1, ..Info::default() }, &run, &clock, &opts);
        assert_eq!(got.heap.as_ref().map(|h| (h.used_bytes, h.max_bytes)), Some((20, 99)));
        assert_eq!(got.threads.as_ref().map(|t| t.live), Some(4));
        let names: Vec<&str> = got.sections.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            ["jvm.heap_info", "jvm.metaspace", "jvm.native_memory", "jvm.classloader_stats", "jvm.code_cache", "jvm.code_heap"]
        );
        let detached = AgentClient { runner: &FnRunner::new(|_, _| ok("")), transport: &t };
        let got =
            telemetry_for_info(&Info::default(), &run, &clock, &TelemetryOptions { agent: Some(&detached), ..TelemetryOptions::default() });
        assert_eq!(got.sections[0].error, "spectra agent is not attached to PID 0; run `spectra jvm attach 0` first");
    }

    #[test]
    fn build_sample_from_info_and_probes() {
        let info = Info {
            pid: 42,
            main_class: "example.Main".into(),
            thread_count: 12,
            gc: Some(GcStats {
                ec: 1000.0,
                eu: 400.0,
                oc: 9000.0,
                ou: 6000.0,
                mc: 500.0,
                mu: 250.0,
                ygc: 3,
                ygct: 0.12,
                fgc: 1,
                fgct: 0.5,
                gct: 0.62,
                ..GcStats::default()
            }),
            classes: Some(ClassStats { loaded: 4321, ..ClassStats::default() }),
            ..Info::default()
        };
        let counter = |name: &str, v: f64| AgentCounter { name: name.into(), value: Some(serde_json::json!(v)), ..AgentCounter::default() };
        let probes = AgentProbes {
            runtime: RuntimeProbe { max_memory: 1024, ..RuntimeProbe::default() },
            threads: ThreadsProbe { live: 13 },
            counters: Some(vec![counter("loaded_classes", 1234.0), counter("virtual_threads", 23.0)]),
            workflows: None,
        };
        let got = build_telemetry_sample(at(), &info, Some(&probes), None);
        assert_eq!((got.heap_used_kib, got.heap_capacity_kib), (6400.0, 10000.0));
        assert_eq!((got.metaspace_used_kib, got.metaspace_capacity_kib), (250.0, 500.0));
        assert!(got.agent_attached);
        assert_eq!((got.agent_thread_count, got.loaded_class_count, got.virtual_thread_count), (13, 4321, 23));
        let subject = got.subject();
        assert_eq!((subject.kind.as_str(), subject.runtime.as_str(), subject.pid), ("process", RUNTIME_JVM, 42));
        assert_eq!(int_counter(&[counter("x", -3.0)], "x"), 0);
        assert_eq!(int_counter(&[counter("x", 1e300)], "x"), i64::MAX);
    }
}
