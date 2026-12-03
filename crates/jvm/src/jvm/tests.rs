//! Go's `jvm_test.go`, `jstat_test.go`, `jps_status_test.go`, `capability_test.go` and
//! `static_cache_test.go`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, Output, RunError};
use spectra_host::toolchain::JdkInstall;

use super::static_cache::{StaticFacts, StaticKey, collect_static, process_start_times};
use super::*;
use crate::diag::{CAPABILITY_AVAILABLE, CAPABILITY_UNAVAILABLE, Capability};
use crate::testfs::MapFs;

/// A runner answering from a function of the command, counting every call.
struct FnRunner<F> {
    answer: F,
    calls: Mutex<Vec<Vec<String>>>,
}

impl<F: Fn(&str, &[String]) -> Result<String, String> + Send + Sync> FnRunner<F> {
    fn new(answer: F) -> Self {
        FnRunner { answer, calls: Mutex::new(Vec::new()) }
    }

    fn count(&self, name: &str, sub: &str) -> usize {
        self.calls.lock().expect("calls").iter().filter(|c| c[0] == name && c.get(2).is_some_and(|s| s == sub)).count()
    }
}

impl<F: Fn(&str, &[String]) -> Result<String, String> + Send + Sync> Runner for FnRunner<F> {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        self.calls.lock().expect("calls").push(std::iter::once(cmd.name.clone()).chain(cmd.args.iter().cloned()).collect());
        match (self.answer)(&cmd.name, &cmd.args) {
            Ok(stdout) => Ok(Output { stdout: stdout.into_bytes(), ..Output::default() }),
            Err(e) => Err(RunError::Spawn { cmd: cmd.display(), source: std::io::Error::other(e) }),
        }
    }
}

static NO_ENV: MapEnv = MapEnv(std::collections::BTreeMap::new());

fn seams<'a>(runner: &'a dyn Runner, fs: &'a MapFs) -> Seams<'a> {
    Seams { os: Kind::Darwin, runner, fs, env: &NO_ENV }
}

// --- jps ------------------------------------------------------------------------------------

#[test]
fn parse_jps_excludes_jps_itself() {
    let got =
        jps::parse_jps("12345 com.example.Main\n23456 org.gradle.launcher.daemon.bootstrap.GradleDaemon\n34567\n56789 sun.tools.jps.Jps\n");
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!(got[&12345], "com.example.Main");
    assert_eq!(got[&23456], "org.gradle.launcher.daemon.bootstrap.GradleDaemon");
    assert_eq!(got[&34567], "");
    assert!(!got.contains_key(&56789));
}

#[test]
fn parse_jps_excludes_module_prefixed_jps() {
    let got = jps::parse_jps("12345 com.example.Main\n67890 jdk.jcmd/sun.tools.jps.Jps\n45678 /opt/app/sun.tools-free/app.jar\n");
    assert!(!got.contains_key(&67890));
    assert_eq!(got[&12345], "com.example.Main");
    assert_eq!(got[&45678], "/opt/app/sun.tools-free/app.jar");
}

#[test]
fn parse_jps_empty() {
    assert!(jps::parse_jps("").is_empty());
}

#[test]
fn collect_all_status_reports_jps_availability() {
    let fs = MapFs::default();
    let missing = FnRunner::new(|_: &str, _: &[String]| Err("jps: not found".to_string()));
    assert!(!collect_all_status(&seams(&missing, &fs), &CollectOptions::default()).1);
    let empty = FnRunner::new(|_: &str, _: &[String]| Ok(String::new()));
    let (infos, avail) = collect_all_status(&seams(&empty, &fs), &CollectOptions::default());
    assert!(avail);
    assert!(infos.is_empty());
}

// --- jcmd -----------------------------------------------------------------------------------

#[test]
fn parse_sys_props_keeps_the_allowlist() {
    let got = jcmd::parse_sys_props(
        "java.home=/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home\njava.vendor=Eclipse Adoptium\njava.version=21.0.6\n\
         java.runtime.version=21.0.6+7-LTS\nos.arch=aarch64\nuser.home=/Users/user\njava.class.path=/some/long/path  <- not in allowlist\nignored.key=value\n",
    )
    .expect("props");
    assert_eq!(got["java.home"], "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home");
    assert_eq!(got["java.vendor"], "Eclipse Adoptium");
    assert_eq!(got["java.version"], "21.0.6");
    assert!(!got.contains_key("java.class.path"));
    assert!(!got.contains_key("ignored.key"));
}

#[test]
fn parse_sys_props_none_on_empty() {
    assert_eq!(jcmd::parse_sys_props("no matching lines here"), None);
}

#[test]
fn parse_command_line() {
    let (flags, args) = jcmd::parse_command_line(
        "VM Arguments:\njvm_args: -Xmx4g -Xms256m -XX:+UseG1GC\njava_command: com.example.Main arg1\njava_class_path (initial): /path/to/app.jar\nLauncher Type: SUN_STANDARD\n",
    );
    assert_eq!((flags.as_str(), args.as_str()), ("", "-Xmx4g -Xms256m -XX:+UseG1GC"));
    let (flags, args) = jcmd::parse_command_line(
        "VM Arguments:\njvm_args: -Xmx2g\nVM Flags: -XX:InitialHeapSize=268435456 -XX:MaxHeapSize=2147483648\njava_command: some.App\n",
    );
    assert_eq!(args, "-Xmx2g");
    assert_eq!(flags, "-XX:InitialHeapSize=268435456 -XX:MaxHeapSize=2147483648");
}

#[test]
fn count_threads() {
    let out = "2024-05-04 00:00:00\nFull thread dump OpenJDK 64-Bit Server VM (21.0.6+7-LTS mixed mode, sharing):\n\n\
\"main\" #1 prio=5 os_prio=31 cpu=320.93ms elapsed=3723.12s tid=0x00007f... nid=0x203 waiting on condition [0x70000...]\n   java.lang.Thread.State: TIMED_WAITING (sleeping)\n\n\
\"Reference Handler\" #2 daemon prio=10 os_prio=31 cpu=0.09ms elapsed=3723.11s tid=0x... nid=0x... waiting on condition [0x...]\n   java.lang.Thread.State: RUNNABLE\n\n\
\"Finalizer\" #3 daemon prio=8 os_prio=31 cpu=0.16ms elapsed=3723.11s tid=... nid=... in Object.wait() [...]\n\nJNI global refs: 42, weak refs: 1\n";
    assert_eq!(jcmd::count_threads(out), 3);
}

fn exact(name: &'static str, args: &'static [&'static str], out: &'static str) -> impl Fn(&str, &[String]) -> Result<String, String> {
    move |n, a| {
        if n == name && a.iter().map(String::as_str).eq(args.iter().copied()) {
            Ok(out.to_string())
        } else {
            Err(format!("unexpected: {n} {a:?}"))
        }
    }
}

#[test]
fn thread_dump_and_histogram_run_jcmd() {
    let want = "\"main\" #1 prio=5\n\"GC\" #2\n";
    let r = FnRunner::new(exact("jcmd", &["42", "Thread.print"], "\"main\" #1 prio=5\n\"GC\" #2\n"));
    assert_eq!(jcmd::thread_dump(42, &r).expect("dump"), want.as_bytes());
    let h = " num     #instances         #bytes  class name\n   1:          1234       9876543  [B\n";
    let r = FnRunner::new(exact(
        "jcmd",
        &["42", "GC.class_histogram"],
        " num     #instances         #bytes  class name\n   1:          1234       9876543  [B\n",
    ));
    assert_eq!(jcmd::heap_histogram(42, &r).expect("histogram"), h.as_bytes());
}

#[test]
fn heap_dump_runs_jcmd() {
    let r = FnRunner::new(exact("jcmd", &["42", "GC.heap_dump", "/tmp/test.hprof"], "Heap dump file created"));
    jcmd::heap_dump(42, "/tmp/test.hprof", &r).expect("heap dump");
}

#[test]
fn jfr_commands_run_jcmd() {
    let r = FnRunner::new(exact("jcmd", &["42", "JFR.start", "name=spectra"], "Started recording 1."));
    jcmd::jfr_start(42, "spectra", &r).expect("start");
    let r = FnRunner::new(exact("jcmd", &["42", "JFR.dump", "name=spectra", "filename=/tmp/x.jfr"], "Dumped recording \"spectra\""));
    jcmd::jfr_dump(42, "spectra", "/tmp/x.jfr", &r).expect("dump");
    let r = FnRunner::new(exact("jcmd", &["42", "JFR.stop", "name=spectra"], "Stopped recording \"spectra\"."));
    jcmd::jfr_stop(42, "spectra", "", &r).expect("stop");
    let r = FnRunner::new(exact(
        "jcmd",
        &["36387", "JFR.stop", "name=t", "filename=/tmp/t.jfr"],
        "36387:\nStopped recording \"t\", 404.9 kB written to:\n\n/tmp/t.jfr\n",
    ));
    jcmd::jfr_stop(36387, "t", "/tmp/t.jfr", &r).expect("stop with dump");
}

#[test]
fn jcmd_failures_with_zero_exit() {
    type Call = fn(&dyn Runner) -> Result<(), String>;
    let cases: [(&str, Call, &str); 6] = [
        (
            "36387:\nDumping heap to /nonexistent/dir/x.hprof ...\nUnable to create /nonexistent/dir/x.hprof: No such file or directory\n",
            |r| jcmd::heap_dump(36387, "/nonexistent/dir/x.hprof", r),
            "No such file or directory",
        ),
        (
            "36387:\nDumping heap to /tmp/ok.hprof ...\nUnable to create /tmp/ok.hprof: File exists\n",
            |r| jcmd::heap_dump(36387, "/tmp/ok.hprof", r),
            "File exists",
        ),
        (
            "36387:\nCould not start recording, not able to write to file /nonexistent/u.jfr. /nonexistent/u.jfr \n",
            |r| jcmd::jfr_start(36387, "u", r),
            "Could not start recording",
        ),
        (
            "36387:\nDump failed. Could not copy recording data. /nonexistent/x.jfr\n",
            |r| jcmd::jfr_dump(36387, "s", "/nonexistent/x.jfr", r),
            "Dump failed",
        ),
        (
            "36387:\nNo recordings to dump from. Use JFR.start to start a recording.\n",
            |r| jcmd::jfr_dump(36387, "nope", "/tmp/n.jfr", r),
            "No recordings",
        ),
        ("36387:\nCould not stop recording \"t\".\n", |r| jcmd::jfr_stop(36387, "t", "", r), "Could not stop recording"),
    ];
    for (out, call, want) in cases {
        let r = FnRunner::new(move |_: &str, _: &[String]| Ok(out.to_string()));
        let err = call(&r).expect_err(want);
        assert!(err.contains(want), "{err}");
        assert!(!err.contains("36387:"), "error kept the pid banner: {err}");
    }
    assert_eq!(jcmd::jcmd_message(b"36387:\n\n"), "no confirmation in output");
}

#[test]
fn run_reports_go_exec_errors() {
    let fake = spectra_base::proc::FakeRunner::new();
    fake.on(spectra_base::proc::match_exact("jps", &["-l"]), Output { stdout: b"partial".to_vec(), exit_code: 1, ..Output::default() });
    assert_eq!(run(&fake, "jps", &["-l"]), (b"partial".to_vec(), Some("exit status 1".to_string())));
    struct Missing;
    impl Runner for Missing {
        fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
            Err(RunError::Spawn { cmd: cmd.display(), source: std::io::Error::from(std::io::ErrorKind::NotFound) })
        }
    }
    assert_eq!(output(&Missing, "jcmd", &["1", "VM.version"]), Err("exec: \"jcmd\": executable file not found in $PATH".to_string()));
}

// --- jstat ----------------------------------------------------------------------------------

const G1: &str = " S0C    S1C    S0U    S1U      EC       EU        OC         OU       MC     MU    CCSC   CCSU   YGC     YGCT    FGC    FGCT     GCT\n 0.0    0.0    0.0    0.0   40960.0  20480.0  204800.0    4096.0  61440.0 59900.3 8064.0 7678.7     5    0.078   0      0.000    0.078";

#[test]
fn parse_gc_stats() {
    let s = jstat::parse_gc_stats(G1).expect("parse");
    assert_eq!((s.ec, s.eu, s.oc, s.ou, s.mc, s.mu), (40960.0, 20480.0, 204800.0, 4096.0, 61440.0, 59900.3));
    assert_eq!((s.ygc, s.ygct, s.fgc, s.gct), (5, 0.078, 0, 0.078));
}

#[test]
fn parse_class_stats() {
    let c =
        jstat::parse_class_stats("Loaded  Bytes  Unloaded  Bytes     Time\n  1234  2048.0        12    32.0     0.42\n").expect("parse");
    assert_eq!((c.loaded, c.loaded_kib, c.unloaded, c.unloaded_kib, c.class_load_time), (1234, 2048.0, 12, 32.0, 0.42));
}

#[test]
fn parse_gc_stats_survivor_spaces() {
    let s = jstat::parse_gc_stats(" S0C    S1C    S0U    S1U      EC       EU        OC         OU       MC     MU    CCSC   CCSU   YGC     YGCT    FGC    FGCT     GCT\n512.0  512.0  256.0    0.0   4096.0   2048.0   8192.0     1024.0  32768.0 30000.0 4096.0 3800.0    12    0.150   2      0.025    0.175").expect("parse");
    assert_eq!((s.s0c, s.s0u, s.ygc, s.fgc), (512.0, 256.0, 12, 2));
}

#[test]
fn parse_gc_stats_too_few_lines() {
    assert_eq!(jstat::parse_gc_stats("").expect_err("empty"), "jstat: unexpected output (got 1 lines)");
    assert!(jstat::parse_gc_stats("S0C S1C").is_err());
    assert_eq!(jstat::parse_gc_stats("A B\n1").expect_err("mismatch"), "jstat: header/value count mismatch (2 vs 1)");
}

#[test]
fn collect_gc_stats_runs_jstat() {
    let r = FnRunner::new(|n: &str, a: &[String]| {
        assert_eq!((n, a), ("jstat", &["-gc".to_string(), "42".to_string()][..]));
        Ok(G1.to_string())
    });
    assert_eq!(jstat::collect_gc_stats(42, &r).expect("stats").ygc, 5);
}

// --- capabilities ---------------------------------------------------------------------------

fn capability<'a>(caps: &'a [Capability], id: &str) -> &'a Capability {
    caps.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("{id} missing"))
}

#[test]
fn diagnostics_matrix_jdk25_virtual_thread_capabilities() {
    let m = diagnostics_matrix("25.0.2");
    assert_eq!(m.architecture, "jvm");
    let vt = capability(&m.capabilities, "jvm.thread_dump.virtual");
    assert_eq!(vt.status, CAPABILITY_AVAILABLE);
    assert_eq!(vt.command[2], "Thread.dump_to_file");
    assert_eq!(capability(&m.capabilities, "jvm.jfr.virtual_threads").status, CAPABILITY_AVAILABLE);
}

#[test]
fn diagnostics_provider_implements_generic_interface() {
    use crate::diag::Provider;
    let m = capability::DiagnosticsProvider { version: "24.0.2".into() }.diagnostics_matrix();
    assert_eq!((m.architecture.as_str(), m.version.as_str()), ("jvm", "24.0.2"));
}

#[test]
fn diagnostics_matrix_pre_jdk21_virtual_threads_unavailable() {
    let m = diagnostics_matrix("17.0.10");
    let vt = capability(&m.capabilities, "jvm.thread_dump.virtual");
    assert_eq!(vt.status, CAPABILITY_UNAVAILABLE);
    assert_eq!(vt.limitations, "Virtual threads are not a production feature before JDK 21.");
}

#[test]
fn parse_java_major_versions() {
    for (v, want) in [("1.8.0_402", 8), ("21.0.6+7-LTS", 21), ("24", 24), ("25.0.2", 25), ("bad-version", 0), ("", 0)] {
        assert_eq!(parse_java_major(v), want, "{v}");
    }
    for (v, want) in [
        ("", "unknown"),
        ("17", "pre-virtual-thread-production"),
        ("21.0.1", "virtual-thread-production-baseline"),
        ("24", "jdk24-virtual-thread-pinning-improvements"),
        ("27.0.1", "jdk27-virtual-thread-era"),
    ] {
        assert_eq!(virtual_thread_era(v), want, "{v}");
    }
}

// --- collect --------------------------------------------------------------------------------

fn server_runner(name: &str, args: &[String]) -> Result<String, String> {
    let sub = args.get(1).map_or("", String::as_str);
    match (name, sub) {
        ("jps", _) => Ok("4012 com.example.Server\n".into()),
        ("jcmd", "VM.system_properties") => {
            Ok("java.home=/usr/lib/jvm/temurin-21\njava.vendor=Eclipse Adoptium\njava.version=21.0.6\n".into())
        }
        ("jcmd", "VM.command_line") => Ok("VM Arguments:\njvm_args: -Xmx2g\njava_command: com.example.Server\n".into()),
        ("jcmd", "Thread.print") => Ok("\"main\" #1 prio=5\n\"GC Thread\" #2\n".into()),
        ("jstat", _) if args[0] == "-class" => Ok("Loaded Bytes Unloaded Bytes Time\n1234 2048.0 12 32.0 0.42\n".into()),
        ("jstat", _) => Ok(format!("{G1}\n")),
        _ => Err(format!("unexpected: {name} {args:?}")),
    }
}

#[test]
fn collect_all_no_jps() {
    let r = FnRunner::new(|n: &str, _: &[String]| Err(format!("command not found: {n}")));
    assert!(collect_all(&seams(&r, &MapFs::default()), &CollectOptions::default()).is_empty());
}

#[test]
fn collect_all_single_process() {
    let r = FnRunner::new(server_runner);
    let cache = StaticCache::new();
    let got = collect_all(&seams(&r, &MapFs::default()), &CollectOptions { static_cache: Some(&cache), ..CollectOptions::default() });
    assert_eq!(got.len(), 1);
    let info = &got[0];
    assert_eq!(
        (info.pid, info.main_class.as_str(), info.jdk_vendor.as_str(), info.jdk_version.as_str()),
        (4012, "com.example.Server", "Eclipse Adoptium", "21.0.6")
    );
    assert_eq!(info.posture, "virtual-thread-production-baseline");
    assert!(!info.diagnostics.capabilities.is_empty());
    assert_eq!((info.vm_args.as_str(), info.thread_count), ("-Xmx2g", 2));
    assert_eq!(info.sys_props["java.home"], "/usr/lib/jvm/temurin-21");
    assert_eq!(info.gc.map(|g| g.ygc), Some(5));
    assert_eq!(info.classes.map(|c| c.loaded), Some(1234));
    assert!(info.java_home_missing, "java.home has no bin/java in the empty fixture");
}

fn temurin() -> JdkInstall {
    JdkInstall {
        install_id: "system-eclipse-adoptium-21.0.6".into(),
        path: "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home".into(),
        source: "system".into(),
        ..JdkInstall::default()
    }
}

#[test]
fn collect_all_attributes_jdk_install() {
    let r = FnRunner::new(|n: &str, a: &[String]| {
        match (n, a.get(1).map(String::as_str)) {
        ("jps", _) => Ok("4012 com.example.Server\n".into()),
        ("jcmd", Some("VM.system_properties")) => Ok("java.home=/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home/\njava.vendor=Eclipse Adoptium\njava.version=21.0.6\n".into()),
        ("jcmd", Some("VM.command_line")) => Ok("jvm_args: -Xmx2g\n".into()),
        ("jcmd", Some("Thread.print")) => Ok("\"main\" #1 prio=5\n".into()),
        _ => Err(format!("unexpected: {n} {a:?}")),
    }
    });
    let fs = MapFs::new([("/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home/bin/java", &b""[..])]);
    let cache = StaticCache::new();
    let got =
        collect_all(&seams(&r, &fs), &CollectOptions { jdks: vec![temurin()], static_cache: Some(&cache), ..CollectOptions::default() });
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].jdk_install_id, "system-eclipse-adoptium-21.0.6");
    assert_eq!(got[0].jdk_source, "system");
    assert_eq!(got[0].jdk_path, "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home");
    assert!(!got[0].java_home_missing);
    assert_eq!((got[0].gc, got[0].classes), (None, None), "failed jstat leaves the counters out");
}

#[test]
fn attribute_jdks_updates_existing_infos() {
    let mut infos =
        vec![Info { pid: 4012, java_home: "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home".into(), ..Info::default() }];
    attribute_jdks(&mut infos, &[temurin()]);
    assert_eq!(infos[0].jdk_install_id, "system-eclipse-adoptium-21.0.6");
}

#[test]
fn detect_jdk_gone_reads_proc_exe_only_on_linux() {
    let fs = MapFs::new([("/jdk/bin/java", &b""[..])]).with_links([("/proc/7/exe", "/jdk/bin/java (deleted)")]);
    let mut info = Info { pid: 7, java_home: "/jdk".into(), ..Info::default() };
    jdk_gone::detect_jdk_gone(&mut info, Kind::Darwin, &fs);
    assert!(!info.java_home_missing && !info.executable_deleted);
    jdk_gone::detect_jdk_gone(&mut info, Kind::Linux, &fs);
    assert!(info.executable_deleted);
    let mut gone = Info { pid: 8, java_home: "/removed".into(), ..Info::default() };
    jdk_gone::detect_jdk_gone(&mut gone, Kind::Linux, &fs);
    assert!(gone.java_home_missing && !gone.executable_deleted);
    assert_eq!(jdk_gone::build_daemon_kind("org.gradle.launcher.daemon.bootstrap.GradleDaemon"), "Gradle daemon");
    assert_eq!(jdk_gone::build_daemon_kind("org.jetbrains.kotlin.daemon.KotlinCompileDaemon"), "Kotlin daemon");
    assert_eq!(jdk_gone::build_daemon_kind("svc.App"), "");
}

// --- static cache ---------------------------------------------------------------------------

fn thread_dump_of(n: u8) -> String {
    (0..n)
        .map(|i| {
            format!("\"T{}\" #1 prio=5 os_prio=0 tid=0x1 nid=0x1 runnable\n   java.lang.Thread.State: RUNNABLE\n\n", char::from(b'a' + i))
        })
        .collect()
}

struct StaticFake {
    start: Mutex<String>,
    threads: Mutex<String>,
}

impl StaticFake {
    fn set(&self, start: Option<&str>, threads: Option<u8>) {
        if let Some(v) = start {
            *self.start.lock().expect("start") = v.into();
        }
        if let Some(n) = threads {
            *self.threads.lock().expect("threads") = thread_dump_of(n);
        }
    }
}

type Answer = Result<String, String>;
type StaticRunner = FnRunner<Box<dyn Fn(&str, &[String]) -> Answer + Send + Sync>>;

fn static_fake(start: &str, threads: u8) -> (StaticRunner, std::sync::Arc<StaticFake>) {
    let state = std::sync::Arc::new(StaticFake { start: Mutex::new(start.into()), threads: Mutex::new(thread_dump_of(threads)) });
    let s = std::sync::Arc::clone(&state);
    let runner: StaticRunner = FnRunner::new(Box::new(move |n: &str, a: &[String]| {
        if n == "ps" {
            let start = s.start.lock().expect("start").clone();
            return if start.is_empty() { Err("ps failed".into()) } else { Ok(format!("7 {start}\n")) };
        }
        match (n, a.get(1).map(String::as_str)) {
            ("jcmd", Some("VM.version")) => Ok("7:\nJDK 21\n".into()),
            ("jcmd", Some("VM.system_properties")) => Ok("java.home=/jdk\njava.version=21\n".into()),
            ("jcmd", Some("VM.command_line")) => Ok("VM Arguments:\njvm_args: -Xmx1g\n".into()),
            ("jcmd", Some("Thread.print")) => Ok(s.threads.lock().expect("threads").clone()),
            _ => Err("unsupported".into()),
        }
    }));
    (runner, state)
}

#[test]
fn static_facts_cached_by_pid_and_start() {
    let (r, state) = static_fake("Sat Nov 21 10:00:00 2026", 2);
    let cache = StaticCache::new();
    let fs = MapFs::default();
    let opts = CollectOptions { static_cache: Some(&cache), ..CollectOptions::default() };
    let first = inspect_pid(&seams(&r, &fs), 7, &opts).expect("first");
    state.set(None, Some(3));
    let second = inspect_pid(&seams(&r, &fs), 7, &opts).expect("second");
    assert_eq!((r.count("jcmd", "VM.system_properties"), r.count("jcmd", "VM.command_line")), (1, 1));
    assert_eq!((second.java_home.as_str(), second.vm_args.as_str()), ("/jdk", "-Xmx1g"));
    assert_eq!((first.thread_count, second.thread_count, r.count("jcmd", "Thread.print")), (2, 3, 2));
    state.set(Some("Sat Nov 21 11:00:00 2026"), None); // pid reuse
    inspect_pid(&seams(&r, &fs), 7, &opts);
    assert_eq!((r.count("jcmd", "VM.system_properties"), r.count("jcmd", "VM.command_line")), (2, 2));
}

#[test]
fn static_cache_prune_and_cap() {
    let c = StaticCache::new();
    c.put(StaticKey { pid: 1, start: "a".into() }, StaticFacts::default());
    c.put(StaticKey { pid: 2, start: "b".into() }, StaticFacts::default());
    c.prune(&BTreeMap::from([(1, "a".to_string()), (2, "other".to_string())]));
    assert_eq!(c.len(), 1);
    for i in 0..static_cache::MAX_STATIC_CACHE_ENTRIES as i64 + 50 {
        c.put(StaticKey { pid: i + 10, start: "x".into() }, StaticFacts::default());
    }
    assert!(c.len() <= static_cache::MAX_STATIC_CACHE_ENTRIES);
}

#[test]
fn static_no_start_time_not_cached() {
    let (r, _state) = static_fake("", 1);
    let cache = StaticCache::new();
    let fs = MapFs::default();
    let opts = CollectOptions { static_cache: Some(&cache), ..CollectOptions::default() };
    inspect_pid(&seams(&r, &fs), 7, &opts);
    inspect_pid(&seams(&r, &fs), 7, &opts);
    assert_eq!(r.count("jcmd", "VM.system_properties"), 2);
}

#[test]
fn static_facts_cached_without_jvm_args() {
    let r = FnRunner::new(|n: &str, a: &[String]| match (n, a.get(1).map(String::as_str)) {
        ("jcmd", Some("VM.system_properties")) => Ok("java.home=/jdk\n".into()),
        ("jcmd", Some("VM.command_line")) => Ok("VM Arguments:\njava_command: Main\n".into()),
        _ => Err("unsupported".into()),
    });
    let cache = StaticCache::new();
    collect_static(7, "start", &r, &cache);
    collect_static(7, "start", &r, &cache);
    assert_eq!(r.count("jcmd", "VM.command_line"), 1);
}

#[test]
fn process_start_times_falls_back_per_pid() {
    let r = FnRunner::new(|_: &str, a: &[String]| match a.last().map(String::as_str) {
        Some("7") => Ok("7 Sat Nov 21 10:00:00 2026\n".into()),
        _ => Err("exit 1".into()),
    });
    let got = process_start_times(&r, &[7, 9]).expect("times");
    assert_eq!(got, BTreeMap::from([(7, "Sat Nov 21 10:00:00 2026".to_string())]));
    assert_eq!(process_start_times(&r, &[9]), None);
    assert_eq!(process_start_times(&r, &[]), None);
}

#[test]
fn prune_skipped_when_start_times_unknown() {
    let cache = StaticCache::new();
    let key = StaticKey { pid: 7, start: "s".into() };
    cache.put(key.clone(), StaticFacts { have_prop: true, have_args: true, ..StaticFacts::default() });
    let r = FnRunner::new(|n: &str, _: &[String]| if n == "jps" { Ok("7 Main\n".into()) } else { Err("fail".into()) });
    collect_all_status(&seams(&r, &MapFs::default()), &CollectOptions { static_cache: Some(&cache), ..CollectOptions::default() });
    assert!(cache.get(&key).is_some(), "cache wiped although start times were unknown");
}

#[test]
fn info_json_matches_go_field_order() {
    let info = Info { pid: 5, posture: "unknown".into(), diagnostics: diagnostics_matrix(""), ..Info::default() };
    let got = String::from_utf8(spectra_base::gojson::to_vec(&info).expect("json")).expect("utf8");
    assert!(got.starts_with(r#"{"pid":5,"posture":"unknown","diagnostics":{"architecture":"jvm","runtime":"HotSpot-compatible JVM","capabilities":[{"id":"jvm.jcmd","category":"tooling","status":"unknown","since":"8","command":["jcmd","\u003cpid\u003e","help"]"#), "{got}");
}

// --- /proc discovery (Linux without jps) ----------------------------------------------------

const UID_1000: &[u8] = b"Name:\tjava\nUid:\t1000\t1000\t1000\t1000\n";

/// A Linux host with no jps: a JRE-only JVM (pid 4012, `-jar`), a JDK JVM run by class name
/// (pid 4100), and a shell (pid 5000), all uid 1000 as is this process. Only `/opt/jdk-21` has
/// the JDK tools.
fn proc_fixture() -> MapFs {
    proc_fixture_as(UID_1000)
}

/// [`proc_fixture`] with this process's `/proc/self/status`.
fn proc_fixture_as(self_status: &'static [u8]) -> MapFs {
    MapFs::new([
        ("/proc/self/status", self_status),
        ("/proc/4012/status", UID_1000),
        ("/proc/4100/status", UID_1000),
        ("/proc/4012/cmdline", b"/usr/lib/jvm/jre-21/bin/java\0-Xmx2g\0-jar\0/opt/app/server.jar\0--port=9090\0".as_slice()),
        ("/proc/4100/cmdline", b"java\0-cp\0/opt/svc/lib/*\0-Dx=y\0com.example.Worker\0arg\0".as_slice()),
        ("/proc/5000/cmdline", b"bash\0".as_slice()),
        ("/proc/uptime", b"1.0 1.0\n".as_slice()),
        ("/usr/lib/jvm/jre-21/bin/java", b"".as_slice()),
        ("/opt/jdk-21/bin/java", b"".as_slice()),
        ("/opt/jdk-21/bin/jcmd", b"".as_slice()),
        ("/opt/jdk-21/bin/jstat", b"".as_slice()),
    ])
    .with_executables(["/usr/lib/jvm/jre-21/bin/java", "/opt/jdk-21/bin/java", "/opt/jdk-21/bin/jcmd", "/opt/jdk-21/bin/jstat"])
    .with_links([
        ("/proc/4012/exe", "/usr/lib/jvm/jre-21/bin/java"),
        ("/proc/4100/exe", "/opt/jdk-21/bin/java (deleted)"),
        ("/proc/5000/exe", "/usr/bin/bash"),
    ])
}

/// jps is missing and so is any `jcmd`/`jstat` on `$PATH`; only absolute JDK tool paths answer.
fn no_jps_runner(name: &str, args: &[String]) -> Result<String, String> {
    match name.strip_prefix("/opt/jdk-21/bin/") {
        Some(tool) => server_runner(tool, args),
        None if name == "ps" => Ok(String::new()),
        None => Err(format!("exec: {name:?}: executable file not found in $PATH")),
    }
}

fn linux<'a>(runner: &'a dyn Runner, fs: &'a MapFs, env: &'a MapEnv) -> Seams<'a> {
    Seams { os: Kind::Linux, runner, fs, env }
}

#[test]
fn collect_all_linux_without_jps_scans_proc() {
    let fs = proc_fixture();
    let env = MapEnv::new([("JAVA_HOME", "/opt/jdk-21")]);
    let r = FnRunner::new(no_jps_runner);
    let cache = StaticCache::new();
    let (got, available) =
        collect_all_status(&linux(&r, &fs, &env), &CollectOptions { static_cache: Some(&cache), ..CollectOptions::default() });
    assert!(available, "the /proc scan ran");
    let found: Vec<(i64, &str)> = got.iter().map(|i| (i.pid, i.main_class.as_str())).collect();
    assert_eq!(found, [(4012, "/opt/app/server.jar"), (4100, "com.example.Worker")]);
    for info in &got {
        assert_eq!((info.jdk_version.as_str(), info.thread_count), ("21.0.6", 2), "pid {}", info.pid);
        assert_eq!(info.gc.map(|g| g.ygc), Some(5), "pid {}", info.pid);
    }
    assert!(got[1].executable_deleted, "the deleted-exe probe still runs");
    let calls = r.calls.lock().expect("calls").clone();
    assert!(calls.iter().all(|c| c[0] != "jcmd" && c[0] != "jstat"), "no $PATH tool lookups once a JDK is found: {calls:?}");
}

#[test]
fn proc_jvm_tools_prefer_the_jvms_own_bin() {
    let fs = proc_fixture();
    let same = procscan::Trust::SameUser;
    let env = MapEnv::new([("JAVA_HOME", "/elsewhere/jdk-17")]);
    assert_eq!(
        procscan::ToolPaths::resolve(&fs, &env, "/opt/jdk-21/bin", same),
        procscan::ToolPaths { jcmd: Some("/opt/jdk-21/bin/jcmd".into()), jstat: Some("/opt/jdk-21/bin/jstat".into()) }
    );
    let env = MapEnv::new([("JAVA_HOME", "/opt/jdk-21")]);
    assert_eq!(procscan::ToolPaths::resolve(&fs, &env, "/usr/lib/jvm/jre-21/bin", same).jcmd.as_deref(), Some("/opt/jdk-21/bin/jcmd"));
    assert_eq!(procscan::ToolPaths::resolve(&fs, &NO_ENV, "/usr/lib/jvm/jre-21/bin", same), procscan::ToolPaths::default());
}

// #1063: a candidate without execute bits would fail execve with EACCES; the next one runs.
#[test]
fn proc_jvm_tools_skip_a_non_executable_candidate() {
    let fs = MapFs::new([("/jre/bin/jcmd", b"".as_slice()), ("/jre/bin/jstat", b"".as_slice()), ("/jdk/bin/jcmd", b"".as_slice())])
        .with_executables(["/jre/bin/jstat", "/jdk/bin/jcmd"]);
    let env = MapEnv::new([("JAVA_HOME", "/jdk")]);
    assert_eq!(
        procscan::ToolPaths::resolve(&fs, &env, "/jre/bin", procscan::Trust::SameUser),
        procscan::ToolPaths { jcmd: Some("/jdk/bin/jcmd".into()), jstat: Some("/jre/bin/jstat".into()) }
    );
    let root_owned = procscan::ToolPaths::resolve(&fs, &env, "/jre/bin", procscan::Trust::RootOwned);
    assert_eq!(root_owned.jcmd.as_deref(), Some("/jdk/bin/jcmd"), "root needs an execute bit too");
    let none = MapFs::new([("/jre/bin/jcmd", b"".as_slice())]);
    assert_eq!(procscan::ToolPaths::resolve(&none, &NO_ENV, "/jre/bin", procscan::Trust::SameUser), procscan::ToolPaths::default());
}

#[test]
fn proc_jvm_trust_follows_uids() {
    use procscan::Trust;
    assert_eq!(Trust::of(Some(1000), Some(1000)), Trust::SameUser);
    assert_eq!(Trust::of(Some(0), Some(0)), Trust::RootOwned);
    assert_eq!(Trust::of(Some(0), Some(1000)), Trust::RootOwned);
    assert_eq!(Trust::of(Some(0), None), Trust::RootOwned);
    assert_eq!(Trust::of(Some(1000), Some(1001)), Trust::PathOnly);
    assert_eq!(Trust::of(Some(1000), None), Trust::PathOnly);
    assert_eq!(Trust::of(None, Some(1000)), Trust::PathOnly);
}

/// jps is missing; `jcmd`/`jstat` answer whether run by bare name or by absolute path.
fn no_jps_any_tool(name: &str, args: &[String]) -> Result<String, String> {
    match name {
        "jps" => Err(format!("exec: {name:?}: executable file not found in $PATH")),
        "ps" => Ok(String::new()),
        _ => server_runner(name.rsplit('/').next().unwrap_or(name), args),
    }
}

type ToolFn = fn(&str, &[String]) -> Result<String, String>;

const UID_0: &[u8] = b"Name:\tspectra\nUid:\t0\t0\t0\t0\n";

/// Running as root (`sudo spectra jvm`) with one JVM (pid 4100, uid 1000) started from
/// `/opt/jdk-21/bin`, which `owners` may hand to the user or loosen.
fn root_scan(owners: &[(&'static str, u32, u32)], env: &MapEnv) -> FnRunner<ToolFn> {
    root_scan_as(UID_1000, owners, env)
}

/// [`root_scan`] with the JVM's `/proc/4100/status` given.
fn root_scan_as(jvm_status: &'static [u8], owners: &[(&'static str, u32, u32)], env: &MapEnv) -> FnRunner<ToolFn> {
    let fs = MapFs::new([
        ("/proc/self/status", UID_0),
        ("/proc/4100/status", jvm_status),
        ("/proc/4100/cmdline", b"java\0com.example.Worker\0".as_slice()),
        ("/proc/uptime", b"1.0 1.0\n".as_slice()),
        ("/opt/jdk-21/bin/java", b"".as_slice()),
        ("/opt/jdk-21/bin/jcmd", b"".as_slice()),
        ("/opt/jdk-21/bin/jstat", b"".as_slice()),
        ("/home/u/jdk/bin/jcmd", b"".as_slice()),
        ("/home/u/jdk/bin/jstat", b"".as_slice()),
    ])
    .with_executables([
        "/opt/jdk-21/bin/java",
        "/opt/jdk-21/bin/jcmd",
        "/opt/jdk-21/bin/jstat",
        "/home/u/jdk/bin/jcmd",
        "/home/u/jdk/bin/jstat",
    ])
    .with_links([("/proc/4100/exe", "/opt/jdk-21/bin/java")])
    .with_owners(owners.iter().copied())
    .with_owners([("/home/u", 1000, 0o755), ("/home/u/jdk", 1000, 0o755), ("/home/u/jdk/bin", 1000, 0o755)]);
    let r = FnRunner::new(no_jps_any_tool as ToolFn);
    collect_all(&linux(&r, &fs, env), &CollectOptions { static_cache: Some(&StaticCache::new()), ..CollectOptions::default() });
    r
}

#[test]
fn proc_scan_as_root_runs_root_owned_jdk_tools() {
    let r = root_scan(&[], &NO_ENV);
    assert_eq!(r.count("/opt/jdk-21/bin/jcmd", "Thread.print"), 1);
    assert_eq!(r.count("jcmd", "Thread.print"), 0);
}

#[test]
fn proc_scan_as_root_skips_a_user_owned_tool_dir() {
    for owners in [
        [("/opt/jdk-21/bin", 1000, 0o755)],
        [("/opt/jdk-21", 1000, 0o755)],
        [("/opt/jdk-21/bin/jcmd", 1000, 0o755)],
        [("/opt", 1000, 0o755)],
    ] {
        let r = root_scan(&owners, &NO_ENV);
        assert_eq!(r.count("/opt/jdk-21/bin/jcmd", "Thread.print"), 0, "{owners:?}");
        assert_eq!(r.count("jcmd", "Thread.print"), 1, "{owners:?}");
    }
}

#[test]
fn proc_scan_as_root_skips_a_group_or_world_writable_tool_dir() {
    for owners in [[("/opt/jdk-21/bin", 0, 0o775)], [("/opt/jdk-21", 0, 0o757)], [("/opt/jdk-21/bin/jcmd", 0, 0o664)], [("/", 0, 0o1777)]] {
        let r = root_scan(&owners, &NO_ENV);
        assert_eq!(r.count("/opt/jdk-21/bin/jcmd", "Thread.print"), 0, "{owners:?}");
        assert_eq!(r.count("jcmd", "Thread.print"), 1, "{owners:?}");
    }
}

#[test]
fn proc_scan_as_root_for_a_root_jvm_still_checks_ownership() {
    let r = root_scan_as(UID_0, &[], &NO_ENV);
    assert_eq!(r.count("/opt/jdk-21/bin/jcmd", "Thread.print"), 1);
    for owners in [[("/opt/jdk-21/bin", 0, 0o775)], [("/opt/jdk-21", 1000, 0o755)]] {
        let r = root_scan_as(UID_0, &owners, &NO_ENV);
        assert_eq!(r.count("/opt/jdk-21/bin/jcmd", "Thread.print"), 0, "{owners:?}");
        assert_eq!(r.count("jcmd", "Thread.print"), 1, "{owners:?}");
    }
    let env = MapEnv::new([("JAVA_HOME", "/home/u/jdk")]);
    let r = root_scan_as(UID_0, &[("/opt/jdk-21/bin", 1000, 0o755)], &env);
    assert_eq!(r.count("/home/u/jdk/bin/jcmd", "Thread.print"), 0);
    assert_eq!(r.count("jcmd", "Thread.print"), 1);
}

#[test]
fn proc_scan_as_root_skips_a_user_owned_java_home() {
    let env = MapEnv::new([("JAVA_HOME", "/home/u/jdk")]);
    let r = root_scan(&[("/opt/jdk-21/bin", 1000, 0o755)], &env);
    assert_eq!(r.count("/home/u/jdk/bin/jcmd", "Thread.print"), 0);
    assert_eq!(r.count("jcmd", "Thread.print"), 1);
}

#[test]
fn proc_scan_as_the_same_user_trusts_their_own_tool_dir() {
    let fs = proc_fixture().with_owners([("/opt/jdk-21", 1000, 0o775), ("/opt/jdk-21/bin", 1000, 0o777)]);
    let r = FnRunner::new(no_jps_any_tool);
    collect_all(&linux(&r, &fs, &NO_ENV), &CollectOptions { static_cache: Some(&StaticCache::new()), ..CollectOptions::default() });
    assert_eq!(r.count("/opt/jdk-21/bin/jcmd", "Thread.print"), 1);
}

#[test]
fn proc_scan_for_another_users_jvm_keeps_path_tools() {
    let fs = proc_fixture_as(b"Uid:\t1001\t1001\t1001\t1001\n");
    let r = FnRunner::new(no_jps_any_tool);
    collect_all(&linux(&r, &fs, &NO_ENV), &CollectOptions { static_cache: Some(&StaticCache::new()), ..CollectOptions::default() });
    assert_eq!(r.count("/opt/jdk-21/bin/jcmd", "Thread.print"), 0);
    assert_eq!(r.count("jcmd", "Thread.print"), 2);
}

#[test]
fn collect_all_linux_without_jps_or_jdk_falls_back_to_path() {
    let fs = proc_fixture();
    let r = FnRunner::new(|n: &str, a: &[String]| if n == "jps" { Err("not found".into()) } else { server_runner(n, a) });
    let (got, available) = collect_all_status(
        &linux(&r, &fs, &NO_ENV),
        &CollectOptions { static_cache: Some(&StaticCache::new()), ..CollectOptions::default() },
    );
    assert!(available);
    assert_eq!(got.iter().map(|i| i.pid).collect::<Vec<_>>(), [4012, 4100]);
    // 4100's own bin has jcmd; 4012 (JRE) has none, so it keeps the $PATH name.
    assert_eq!(r.count("jcmd", "Thread.print"), 1);
    assert_eq!(r.count("/opt/jdk-21/bin/jcmd", "Thread.print"), 1);
}

#[test]
fn collect_all_linux_with_jps_ignores_proc() {
    let fs = proc_fixture();
    let env = MapEnv::new([("JAVA_HOME", "/opt/jdk-21")]);
    let r = FnRunner::new(server_runner);
    let got = collect_all(&linux(&r, &fs, &env), &CollectOptions { static_cache: Some(&StaticCache::new()), ..CollectOptions::default() });
    assert_eq!(got.iter().map(|i| (i.pid, i.main_class.as_str())).collect::<Vec<_>>(), [(4012, "com.example.Server")]);
    let calls = r.calls.lock().expect("calls").clone();
    assert!(calls.iter().all(|c| !c[0].starts_with('/')), "jps-discovered JVMs keep $PATH tool names: {calls:?}");
}

#[test]
fn collect_all_darwin_without_jps_stays_empty() {
    let fs = proc_fixture();
    let env = MapEnv::new([("JAVA_HOME", "/opt/jdk-21")]);
    let r = FnRunner::new(no_jps_runner);
    let (got, available) = collect_all_status(&Seams { os: Kind::Darwin, runner: &r, fs: &fs, env: &env }, &CollectOptions::default());
    assert!(got.is_empty());
    assert!(!available);
}

#[test]
fn collect_all_linux_without_jps_or_proc_is_unavailable() {
    let r = FnRunner::new(no_jps_runner);
    let (got, available) = collect_all_status(&linux(&r, &MapFs::default(), &NO_ENV), &CollectOptions::default());
    assert!(got.is_empty());
    assert!(!available);
}

#[test]
fn proc_main_class_matches_jps_l() {
    let argv = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
    for (cmd, want) in [
        ("java -jar app.jar --x", "app.jar"),
        ("java -cp a:b -Xmx1g com.example.Main x", "com.example.Main"),
        ("java --class-path a com.example.Main", "com.example.Main"),
        ("java -p mods -m app/com.example.Main", "app/com.example.Main"),
        ("java --module=app/com.example.Main", "app/com.example.Main"),
        ("java @args.txt com.example.Main", "com.example.Main"),
        ("java -version", ""),
        ("java", ""),
    ] {
        assert_eq!(procscan::main_class(&argv(cmd)), want, "{cmd}");
    }
}

#[test]
fn proc_scan_skips_jdk_tools_and_non_java() {
    let fs = MapFs::new([
        ("/proc/10/cmdline", b"java\0-m\0jdk.jcmd/sun.tools.jcmd.JCmd\0".as_slice()),
        ("/proc/11/cmdline", b"java\0sun.tools.jps.Jps\0".as_slice()),
        ("/proc/12/cmdline", b"javaw\0Main\0".as_slice()),
        ("/proc/13/cmdline", b"java\0Main\0".as_slice()),
    ])
    .with_links([
        ("/proc/10/exe", "/opt/jdk/bin/java"),
        ("/proc/11/exe", "/opt/jdk/bin/java"),
        ("/proc/12/exe", "/opt/jdk/bin/javaw"),
        ("/proc/13/exe", "/opt/jdk/bin/java"),
    ]);
    let got = procscan::discover(&fs).expect("proc listed");
    assert_eq!(
        got.into_iter().collect::<Vec<_>>(),
        [(13, procscan::ProcJvm { main_class: "Main".into(), exe_dir: "/opt/jdk/bin".into(), uid: None })]
    );
}

#[test]
fn inspect_pid_says_why_a_pid_is_unreachable() {
    use spectra_base::proc::{FakeRunner, match_exact};
    let fs = MapFs::default();
    let why = |r: &FakeRunner| inspect_pid_why(&seams(r, &fs), 7, &CollectOptions::default()).expect_err("unreachable");
    let gone = FakeRunner::new();
    gone.on(
        match_exact("jcmd", &["7", "VM.version"]),
        Output { stdout: b"7:\nNo such process\n".to_vec(), exit_code: 1, ..Output::default() },
    );
    assert_eq!(why(&gone), Unreachable::NoProcess);
    let gone_stderr = FakeRunner::new();
    gone_stderr.on(
        match_exact("jcmd", &["7", "VM.version"]),
        Output { stderr: b"7: No such process\n".to_vec(), exit_code: 1, ..Output::default() },
    );
    assert_eq!(why(&gone_stderr), Unreachable::NoProcess);
    let attach = FakeRunner::new();
    attach.on(
        match_exact("jcmd", &["7", "VM.version"]),
        Output {
            stdout: b"7:\ncom.sun.tools.attach.AttachNotSupportedException: Unable to open socket file\n".to_vec(),
            exit_code: 1,
            ..Output::default()
        },
    );
    assert_eq!(why(&attach), Unreachable::NoAttach);
    let missing = FakeRunner::new();
    missing.on_error(match_exact("jcmd", &["7", "VM.version"]), "exec: \"jcmd\": executable file not found in $PATH");
    assert_eq!(why(&missing), Unreachable::NoJcmd);
    assert_eq!(Unreachable::NoProcess.to_string(), "process not found");
}
