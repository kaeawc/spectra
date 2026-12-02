//! Go's `explain_test.go`, plus the stale-JDK observation and Go's number formatting.

use std::sync::Mutex;

use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;

use super::*;
use crate::testfs::MapFs;
use crate::testrun::{Answer, FnRunner, fail, ok};

struct NoSleep(Mutex<Vec<Duration>>);

impl Sleeper for NoSleep {
    fn sleep(&self, d: Duration) {
        self.0.lock().expect("sleeps").push(d);
    }
}

fn no_sleep() -> NoSleep {
    NoSleep(Mutex::new(Vec::new()))
}

fn ids(e: &Explanation) -> Vec<&str> {
    e.observations.iter().map(|o| o.id.as_str()).collect()
}

fn state(name: &str, args: &[String]) -> Answer {
    match (name, args.get(1).map(String::as_str)) {
        ("jcmd", Some("VM.version")) => ok("OpenJDK 64-Bit Server VM version 21"),
        ("jcmd", Some("VM.system_properties")) => ok("java.home=/jdk\njava.vendor=Acme\njava.version=21.0.1\n"),
        ("jcmd", Some("VM.command_line")) => ok("VM Arguments:\njvm_args: -Xmx512m -XX:+UseSerialGC -XX:+HeapDumpOnOutOfMemoryError\n"),
        ("jcmd", Some("Thread.print")) => ok("\"main\" #1\n"),
        ("jcmd", Some("GC.heap_info")) => ok("tenured generation total 1000K, used 950K\n"),
        ("jcmd", Some("VM.metaspace")) => {
            ok("Total Usage - 12 loaders, 345 classes:\n       Both: 40.00 MB capacity, 39.00 MB (>99%) committed, 38.00 MB ( 97%) used\n")
        }
        ("jcmd", Some("VM.native_memory")) => ok("Native memory tracking is not enabled\n"),
        ("jcmd", Some("VM.classloader_stats")) => ok("Total = 12 345 41943040 39845888\n"),
        ("jcmd", Some("Compiler.codecache")) => ok(
            "CodeCache: size=245760Kb, used=12000Kb, max_used=13000Kb, free=233760Kb\n total_blobs=1000, nmethods=800, adapters=100, full_count=0\n",
        ),
        ("jcmd", Some("GC.class_histogram")) => ok("   7:           42           1344  java.lang.ref.SoftReference\n"),
        ("jstat", _) if args[0] == "-gc" => ok(
            "S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT GCT\n0.0 0.0 0.0 0.0 100.0 20.0 1000.0 950.0 40000.0 39000.0 1000.0 900.0 5 0.078 6 1.500 1.578\n",
        ),
        ("jstat", _) => ok("Loaded Bytes Unloaded Bytes Time\n1000 2000.0 0 0.0 0.1\n"),
        _ => fail(format!("unexpected: {name} {args:?}")),
    }
}

static NO_ENV: MapEnv = MapEnv(std::collections::BTreeMap::new());

fn seams<'a>(runner: &'a dyn spectra_base::proc::Runner, fs: &'a MapFs) -> Seams<'a> {
    Seams { os: Kind::Darwin, runner, fs, env: &NO_ENV }
}

#[test]
fn collect_interprets_jvm_state() {
    let (run, fs) = (FnRunner::new(state), MapFs::default());
    let opts = ExplainOptions { soft_refs: true, ..ExplainOptions::default() };
    let got = collect_explanation(&seams(&run, &fs), &no_sleep(), 42, &opts).expect("explain");
    assert_eq!((got.pid, got.jdk_version.as_str()), (42, "21.0.1"));
    assert_eq!(got.soft_refs, Some(SoftReferenceUse { instances: 42, bytes: 1344 }));
    assert_eq!(
        ids(&got),
        [
            "old-gen-occupancy",
            "full-gc-count",
            "serial-gc",
            "nmt-disabled-by-args",
            "oom-heap-dump-enabled",
            "xmx",
            "metaspace-usage",
            "classloader-footprint",
            "code-cache-use",
            "native-memory-unknown",
            "soft-refs-present",
            "trend-not-collected"
        ]
    );
    let by = |id: &str| got.observations.iter().find(|o| o.id == id).expect(id).clone();
    assert_eq!(by("old-gen-occupancy").summary, "Old generation is 95% used.");
    assert_eq!(by("old-gen-occupancy").severity, "warning");
    assert_eq!(by("full-gc-count").evidence, "1.500s full-GC time, 1.578s total GC time");
    assert_eq!(by("full-gc-count").severity, "warning");
    assert_eq!(by("xmx").summary, "Maximum heap is 512 MiB.");
    assert_eq!(by("metaspace-usage").evidence, "38.00 MiB used, 39.00 MiB committed, 12 classloaders, 345 classes");
    assert_eq!(by("classloader-footprint").evidence, "40.00 MiB metaspace chunks, 38.00 MiB blocks");
    assert_eq!(by("code-cache-use").evidence, "12000 KiB used / 245760 KiB reserved; nmethods=800, adapters=100, full_count=0");
}

#[test]
fn collect_trend_compares_first_and_last_samples() {
    let calls = Mutex::new(0);
    let run = FnRunner::new(|name: &str, args: &[String]| match (name, args.get(1).map(String::as_str)) {
        ("jcmd", Some("VM.version")) => ok("OpenJDK 64-Bit Server VM version 21"),
        ("jcmd", Some("VM.system_properties")) => ok("java.version=21\n"),
        ("jcmd", _) => ok(""),
        ("jstat", _) if args[0] == "-class" => ok("Loaded Bytes Unloaded Bytes Time\n1000 2000.0 0 0.0 0.1\n"),
        ("jstat", _) => {
            let mut n = calls.lock().expect("calls");
            *n += 1;
            let (ou, mu) = if *n > 2 { ("1200.0", "2500.0") } else { ("1000.0", "1000.0") };
            ok(format!(
                "S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT GCT\n0.0 0.0 0.0 0.0 100.0 20.0 10000.0 {ou} 4000.0 {mu} 1000.0 900.0 5 0.078 0 0.000 0.078\n"
            ))
        }
        _ => fail("unexpected"),
    });
    let fs = MapFs::default();
    let sleeper = no_sleep();
    let opts = ExplainOptions { samples: 2, ..ExplainOptions::default() };
    let got = collect_explanation(&seams(&run, &fs), &sleeper, 42, &opts).expect("explain");
    let trend = got.trend.expect("trend");
    assert_eq!(trend.metaspace_delta_kib, 1500.0);
    assert_eq!(trend.interval_millis, 1000);
    assert_eq!(*sleeper.0.lock().expect("sleeps"), [Duration::from_secs(1)]);
    let t = got.observations.iter().find(|o| o.id == "resource-trend").expect("resource-trend");
    assert_eq!(t.severity, "warning");
    assert_eq!(t.evidence, "old +200 KiB, metaspace +1500 KiB, full GC +0, GC time +0.000s across 2 samples");
}

#[test]
fn not_inspectable() {
    let run = FnRunner::new(|_, _| crate::testrun::exit(1, "No such process"));
    let fs = MapFs::default();
    let err = read_explanation(&seams(&run, &fs), &no_sleep(), 9, &ExplainOptions::default()).expect_err("gone");
    assert_eq!(err, "explain failed for PID 9: JVM PID 9 not found or not inspectable");
}

#[test]
fn parse_soft_references_sums_soft_reference_rows() {
    let got = parse_soft_references(
        " num     #instances         #bytes  class name\n   1:          100           3200  java.lang.ref.SoftReference\n   2:            3             96  java.lang.ref.WeakReference\n",
    );
    assert_eq!(got, SoftReferenceUse { instances: 100, bytes: 3200 });
}

#[test]
fn jdk_gone_observation_only_for_build_daemons() {
    let info = Info {
        pid: 7,
        main_class: "org.gradle.launcher.daemon.bootstrap.GradleDaemon".into(),
        java_home: "/gone/jdk".into(),
        java_home_missing: true,
        executable_deleted: true,
        ..Info::default()
    };
    let mut e = Explanation::default();
    explain_jdk_gone(&mut e, &info);
    assert_eq!(e.observations.len(), 1);
    assert_eq!(e.observations[0].evidence, "java.home=\"/gone/jdk\" has no bin/java; /proc/7/exe is marked (deleted)");
    let mut other = Explanation::default();
    explain_jdk_gone(&mut other, &Info { main_class: "com.example.Main".into(), ..info });
    assert!(other.observations.is_empty());
}

#[test]
fn memory_values_and_go_float_text() {
    assert_eq!(memory_value_mib("2g"), 2048.0);
    assert_eq!(memory_value_mib("512k"), 0.5);
    assert_eq!(memory_value_mib("1048576"), 1048576.0);
    assert_eq!(memory_value_mib("x"), 0.0);
    assert_eq!(parse_xx_number_arg("-XX:SoftRefLRUPolicyMSPerMB=bad -XX:SoftRefLRUPolicyMSPerMB=0", "SoftRefLRUPolicyMSPerMB"), 0.0);
    assert_eq!(parse_xx_number_arg("-Xmx1g", "SoftRefLRUPolicyMSPerMB"), -1.0);
    assert_eq!(
        (fixed(2.5, 0), fixed(f64::INFINITY, 0), signed(-0.4, 0), signed(0.0, 3)),
        ("2".into(), "+Inf".into(), "-0".into(), "+0.000".into())
    );
    let code = parse_code_cache("CodeCache: size=100Kb, used=90Kb\n nmethods=3,, full_count=2");
    assert_eq!((code.used_pct, code.nmethods, code.full_count), (90.0, 3, 2));
}
