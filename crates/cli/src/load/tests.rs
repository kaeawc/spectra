//! Ported from Go's `cmd/spectra/load_test.go`, `load_devices_test.go` and
//! `load_sample_test.go`. Go injected a process table; here the `/proc` tree and everything else
//! `load` reads is a fixture behind the context's seams, so the whole command runs.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::{Clock, FakeClock, Sleeper};
use spectra_base::env::MapEnv;
use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};
use spectra_base::hostos::Kind;
use spectra_host::hostload::FixedLoad;
use spectra_host::process::FixedProcesses;

use super::*;

/// Seconds after the epoch that the fixture host booted; the clock reads `BOOT + 1001`, so a
/// process that started at tick 100 (one second after boot) has been alive for 1000s.
const BOOT: i64 = 1_000_000;

/// An in-memory filesystem: files, symlinks, and the directories they imply.
#[derive(Default)]
struct MemFs {
    files: Mutex<BTreeMap<String, String>>,
    links: Mutex<BTreeMap<String, String>>,
}

impl MemFs {
    fn set(&self, path: &str, content: impl Into<String>) {
        self.files.lock().expect("lock").insert(path.to_string(), content.into());
    }

    fn link(&self, path: &str, target: &str) {
        self.links.lock().expect("lock").insert(path.to_string(), target.to_string());
    }
}

fn info(file_type: FileType) -> FileInfo {
    FileInfo { file_type, len: 0, mode: 0o644, modified: None, dev: 0, ino: 0, ctime: None, uid: 0, nlink: 1, blocks: 0 }
}

fn not_found() -> io::Error {
    io::Error::from_raw_os_error(2)
}

impl Fs for MemFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let key = path.to_str().unwrap_or_default();
        self.files.lock().expect("lock").get(key).map(|s| s.clone().into_bytes()).ok_or_else(not_found)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let prefix = format!("{}/", path.to_str().unwrap_or_default().trim_end_matches('/'));
        let mut names = std::collections::BTreeSet::new();
        for k in self.files.lock().expect("lock").keys().chain(self.links.lock().expect("lock").keys()) {
            if let Some(rest) = k.strip_prefix(&prefix) {
                names.insert(rest.split('/').next().unwrap_or_default().to_string());
            }
        }
        Ok(names.into_iter().map(|name| DirEntry { name, file_type: FileType::Dir }).collect())
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let key = path.to_str().unwrap_or_default();
        if self.files.lock().expect("lock").contains_key(key) {
            return Ok(info(FileType::File));
        }
        let prefix = format!("{}/", key.trim_end_matches('/'));
        let implied =
            self.files.lock().expect("lock").keys().chain(self.links.lock().expect("lock").keys()).any(|k| k.starts_with(&prefix));
        if implied { Ok(info(FileType::Dir)) } else { Err(not_found()) }
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        if self.links.lock().expect("lock").contains_key(path.to_str().unwrap_or_default()) {
            return Ok(info(FileType::Symlink));
        }
        self.metadata(path)
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        self.links.lock().expect("lock").get(path.to_str().unwrap_or_default()).map(PathBuf::from).ok_or_else(not_found)
    }
}

fn stat(pid: i64, comm: &str, ppid: i64, ticks: i64, start: i64, rss_pages: i64) -> String {
    format!("{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 0 0 0 0 0 {ticks} 0 0 0 20 0 1 0 {start} 31000000 {rss_pages}\n")
}

/// One `/proc/<pid>` of the fixture.
struct Proc<'a> {
    pid: i64,
    comm: &'a str,
    ppid: i64,
    ticks: i64,
    start: i64,
    rss_kib: i64,
    cmdline: &'a str,
    cwd: Option<&'a str>,
}

fn add_proc(fs: &MemFs, p: &Proc<'_>) {
    let pid = p.pid;
    fs.set(&format!("/proc/{pid}/stat"), stat(pid, p.comm, p.ppid, p.ticks, p.start, p.rss_kib / 4));
    fs.set(&format!("/proc/{pid}/cmdline"), format!("{}\0", p.cmdline.replace(' ', "\0")));
    fs.set(&format!("/proc/{pid}/status"), format!("Name:\t{}\nUid:\t0\t0\t0\t0\n", p.comm));
    if let Some(c) = p.cwd {
        fs.link(&format!("/proc/{pid}/cwd"), c);
    }
}

fn proc<'a>(pid: i64, comm: &'a str, ppid: i64, ticks: i64, start: i64, cwd: Option<&'a str>) -> Proc<'a> {
    Proc { pid, comm, ppid, ticks, start, rss_kib: 1024, cmdline: comm, cwd }
}

/// A Linux host: `go` at 90% CPU in worktree /r/wt1, `mystery` at 5% with no readable cwd.
fn linux_fs(load: &str, meminfo: &str) -> Arc<MemFs> {
    let fs = Arc::new(MemFs::default());
    fs.set("/proc/stat", format!("cpu  1 2 3 4\nbtime {BOOT}\n"));
    fs.set("/proc/loadavg", load);
    if !meminfo.is_empty() {
        fs.set("/proc/meminfo", meminfo);
    }
    fs.set("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    fs.set("/r/wt1/.git", "gitdir: elsewhere\n");
    add_proc(&fs, &Proc { cmdline: "go test", ..proc(10, "go", 1, 90_000, 100, Some("/r/wt1/sub")) });
    add_proc(&fs, &Proc { rss_kib: 2048, ..proc(11, "mystery", 1, 5_000, 100, None) });
    fs
}

fn ctx_on(fs: Arc<MemFs>) -> (Ctx, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new(Timestamp::from_second(BOOT + 1001).expect("time")));
    let ctx = Ctx {
        os: Kind::Linux,
        env: Arc::new(MapEnv::default()),
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        sleeper: Arc::new(spectra_base::clock::FakeSleeper::new()),
        fs,
        processes: Arc::new(FixedProcesses { page_size: 4096, ..FixedProcesses::default() }),
        load: Arc::new(FixedLoad { cpus: 4, cwd: "/".into(), ..FixedLoad::default() }),
        tz: jiff::tz::TimeZone::UTC,
        reports: Arc::new(crate::reports::NoDaemon),
        ..Ctx::system("v-test")
    };
    (ctx, clock)
}

fn run_with(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn run_load(fs: &Arc<MemFs>, args: &[&str]) -> (i32, String, String) {
    let mut a = vec!["load"];
    a.extend_from_slice(args);
    run_with(&ctx_on(Arc::clone(fs)).0, &a)
}

fn json(out: &str) -> serde_json::Value {
    serde_json::from_str(out).unwrap_or_else(|e| panic!("{e}\n{out}"))
}

const MEM16: &str = "MemAvailable: 16777216 kB\n";

/// name, loadavg, meminfo, extra flags, wanted exit code, wanted verdict
type ExitCase = (&'static str, &'static str, &'static str, &'static [&'static str], i32, &'static str);

// Go: TestRunLoadExitCodesAndJSON.
#[test]
fn exit_codes_and_json() {
    let cases: [ExitCase; 5] = [
        ("admit", "1.00 1 1 1/1 1", MEM16, &[], 0, "admit"),
        ("hold on load", "6.00 1 1 1/1 1", MEM16, &[], 3, "hold"),
        ("backoff", "1.00 1 1 1/1 1", "MemAvailable: 2097152 kB\n", &[], 4, "backoff"),
        ("unknown memory fails closed", "1.00 1 1 1/1 1", "", &[], 3, "hold"),
        ("flag moves limit", "6.00 1 1 1/1 1", MEM16, &["--max-load-per-cpu", "2"], 0, "admit"),
    ];
    for (name, load, mem, extra, want, verdict) in cases {
        let fs = linux_fs(load, mem);
        let mut args = vec!["--json", "--root", "/r", "--sample", "0"];
        args.extend_from_slice(extra);
        let (code, out, err) = run_load(&fs, &args);
        assert_eq!(code, want, "{name}: stderr={err}");
        let m = json(&out);
        assert_eq!(m["verdict"], verdict, "{name}");
        for k in [
            "reason",
            "exit_code",
            "load1",
            "load_limit",
            "cpus",
            "available_gb",
            "cause",
            "top_cpu",
            "top_rss",
            "families",
            "dirs",
            "unknown",
            "elapsed_ms",
        ] {
            assert!(m.get(k).is_some(), "{name}: missing json field {k:?} in {out}");
        }
        assert_eq!((m["cause"]["kind"].as_str(), m["cause"]["worktree"].as_str()), (Some("roots"), Some("wt1")), "{name}: {}", m["cause"]);
        if name == "unknown memory fails closed" {
            assert!(m["available_gb"].is_null(), "available_gb should be null, got {}", m["available_gb"]);
        }
    }
}

// Go: TestRunLoadTextAndUsage.
#[test]
fn text_and_usage() {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM16);
    let (code, out, _) = run_load(&fs, &["--sample", "0"]);
    assert_eq!(code, 0);
    for want in ["verdict  ADMIT", "top-cpu", "unknown (cwd unreadable)", "elapsed"] {
        assert!(out.contains(want), "text output lacks {want:?}:\n{out}");
    }
    assert_eq!(run_load(&fs, &["--top", "0"]).0, 2, "usage exit");
    assert_eq!(run_load(&fs, &["--bogus"]).0, 2, "bad flag exit");
    let bad = linux_fs("garbage", "");
    let (code, _, err) = run_load(&bad, &[]);
    assert_eq!(code, 1, "error exit");
    assert!(err.starts_with("spectra load: parse loadavg \"garbage\""), "{err}");
}

// Go: TestRunLoadCgroup.
#[test]
fn cgroup_limits_show_beside_the_host_figures() {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM16);
    for (k, v) in [
        ("/proc/self/cgroup", "0::/job\n"),
        ("/sys/fs/cgroup/job/cgroup.controllers", "cpu memory\n"),
        ("/sys/fs/cgroup/job/cpu.max", "200000 100000\n"),
        ("/sys/fs/cgroup/job/memory.max", "6442450944\n"),
        ("/sys/fs/cgroup/job/memory.current", "2147483648\n"),
        ("/sys/fs/cgroup/job/memory.stat", "inactive_file 0\n"),
        ("/sys/fs/cgroup/job/cpu.pressure", "some avg10=3.00 avg60=0 avg300=0 total=0\n"),
        ("/sys/fs/cgroup/job/memory.pressure", "some avg10=1.00 avg60=0 avg300=0 total=0\n"),
    ] {
        fs.set(k, v);
    }
    let (code, out, err) = run_load(&fs, &["--json", "--sample", "0"]);
    // #1021: the cgroup's 4 GiB, not the host's 16, is what the verdict weighs.
    assert_eq!(code, 3, "{err}");
    let m = json(&out);
    assert_eq!(m["reason"].as_str(), Some("cgroup available memory 4.0 GiB is below the minimum 8.0 GiB"));
    // The load limit stays the host's (1.5 x 4 CPUs): load1 is host-wide, the 2-CPU quota is not.
    assert_eq!(m["load_limit"].as_f64(), Some(6.0));
    assert_eq!((m["cpus"].as_i64(), m["available_gb"].as_f64()), (Some(4), Some(16.0)), "host fields changed");
    let cg = &m["cgroup"];
    assert_eq!(
        (cg["version"].as_i64(), cg["path"].as_str(), cg["cpu_quota_cpus"].as_f64(), cg["memory_available_bytes"].as_u64()),
        (Some(2), Some("/job"), Some(2.0), Some(4 << 30))
    );
    assert_eq!((m["effective_cpus"].as_f64(), m["effective_available_bytes"].as_u64()), (Some(2.0), Some(4 << 30)));

    let (code, out, _) = run_load(&fs, &["--sample", "0"]);
    assert_eq!(code, 3);
    let want = "cgroup   v2 /job  cpu quota 2.00  memory limit 6.0 GiB (4.0 available)  effective 2.00 CPUs  effective 4.0 GiB available  psi cpu 3.00% memory 1.00%\n";
    assert!(out.contains(want), "text output lacks {want:?}:\n{out}");
}

const MEM64: &str = "MemAvailable: 67108864 kB\n";

/// The keys of a JSON object, for pinning the document's shape.
fn keys(v: &serde_json::Value) -> Vec<String> {
    v.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default()
}

// #1021: memory.max=512M on a host with 64 GiB free admitted on the host figure; the cgroup's
// slice now decides, and only the cgroup fields join the JSON.
#[test]
fn a_cgroup_memory_limit_binds_the_verdict() {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM64);
    let (code, out, err) = run_load(&fs, &["--json", "--sample", "0"]);
    assert_eq!(code, 0, "{err}");
    let before = json(&out);
    assert_eq!(before["verdict"].as_str(), Some("admit"));
    assert!(before.get("cgroup").is_none(), "no cgroup on an unlimited host");

    for (k, v) in [
        ("/proc/self/cgroup", "0::/job\n"),
        ("/sys/fs/cgroup/job/cgroup.controllers", "cpu memory\n"),
        ("/sys/fs/cgroup/job/memory.max", "536870912\n"),
        ("/sys/fs/cgroup/job/memory.current", "268435456\n"),
        ("/sys/fs/cgroup/job/memory.stat", "inactive_file 0\n"),
    ] {
        fs.set(k, v);
    }
    let (code, out, err) = run_load(&fs, &["--json", "--sample", "0"]);
    assert_eq!(code, 4, "{err}");
    let after = json(&out);
    assert_eq!((after["verdict"].as_str(), after["exit_code"].as_i64()), (Some("backoff"), Some(4)));
    assert_eq!(after["reason"].as_str(), Some("cgroup available memory 0.2 GiB is below the backoff threshold 4.0 GiB"));
    assert_eq!((after["cpus"].as_i64(), after["available_gb"].as_f64(), after["load_limit"].as_f64()), (Some(4), Some(64.0), Some(6.0)));
    assert_eq!(after["effective_available_bytes"].as_u64(), Some(256 << 20));
    let mut want = keys(&before);
    want.extend(["cgroup".to_string(), "effective_available_bytes".to_string()]);
    let mut got = keys(&after);
    want.sort();
    got.sort();
    assert_eq!(got, want, "only the cgroup fields join the document");

    let (code, out, _) = run_load(&fs, &["--sample", "0"]);
    assert_eq!(code, 4);
    assert!(out.starts_with("verdict  BACKOFF  cgroup available memory 0.2 GiB"), "{out}");
}

// Active page cache is reclaimable too: a cgroup whose usage is mostly file cache (active or
// inactive) has that cache counted as available, as the host's MemAvailable does.
#[test]
fn cgroup_page_cache_counts_as_available() {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM64);
    for (k, v) in [
        ("/proc/self/cgroup", "0::/job\n"),
        ("/sys/fs/cgroup/job/cgroup.controllers", "cpu memory\n"),
        ("/sys/fs/cgroup/job/memory.max", "17179869184\n"),
        ("/sys/fs/cgroup/job/memory.current", "15032385536\n"),
        ("/sys/fs/cgroup/job/memory.stat", "anon 1073741824\nfile 13958643712\nactive_file 12884901888\ninactive_file 1073741824\n"),
    ] {
        fs.set(k, v);
    }
    let (code, out, err) = run_load(&fs, &["--json", "--sample", "0"]);
    assert_eq!(code, 0, "{err}\n{out}");
    let m = json(&out);
    assert_eq!(m["verdict"].as_str(), Some("admit"));
    assert_eq!(m["cgroup"]["memory_available_bytes"].as_u64(), Some(15 << 30));
    assert_eq!(
        m["reason"].as_str(),
        Some("1-minute load 1.00 is below the limit 6.00 and cgroup available memory 15.0 GiB is at least 8.0 GiB")
    );
}

// #1021: a kernel thread's comm is a name, not a path.
#[test]
fn kernel_thread_families_keep_the_full_name() {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM16);
    add_proc(&fs, &proc(20, "kworker/0:0H-events_highpri", 2, 200_000, 100, None));
    fs.set("/proc/20/cmdline", "");
    let (code, out, err) = run_load(&fs, &["--json", "--sample", "0"]);
    assert_eq!(code, 0, "{err}");
    let m = json(&out);
    let names: Vec<&str> = m["families"].as_array().into_iter().flatten().filter_map(|f| f["name"].as_str()).collect();
    assert!(names.contains(&"kworker/0:0H-events_highpri"), "{names:?}");
    assert!(!names.iter().any(|n| *n == "0:0H-events_highpri" || *n == "0"), "{names:?}");
}

// Go: TestRunLoadRelativeRoot.
#[test]
fn a_relative_root_is_made_absolute_and_reported_as_typed() {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM16);
    let (code, out, err) = run_load(&fs, &["--json", "--root", "r", "--sample", "0"]);
    assert_eq!(code, 0, "{err}");
    let c = &json(&out)["cause"];
    assert_eq!((c["kind"].as_str(), c["root"].as_str(), c["worktree"].as_str()), (Some("roots"), Some("r"), Some("wt1")), "{c}");
}

/// Linux processes for the device tests: a lane in /r/wt1 that started an emulator (launcher and
/// qemu) 2 minutes ago, and a bare qemu with an AVD 10 minutes ago.
fn device_fs() -> Arc<MemFs> {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM16);
    let ticks_ago = |secs: i64| 100 * (1001 - secs);
    add_proc(&fs, &Proc { cmdline: "emulator -avd Phone", ..proc(20, "emulator", 10, 100, ticks_ago(120), Some("/")) });
    add_proc(&fs, &proc(21, "qemu-system-x86_64", 20, 4_000, ticks_ago(120), Some("/")));
    add_proc(
        &fs,
        &Proc { cmdline: "qemu-system-aarch64 -avd Tablet", ..proc(30, "qemu-system-aarch64", 1, 100, ticks_ago(600), Some("/")) },
    );
    fs
}

// Go: TestRunLoadDevicesJSON.
#[test]
fn devices_json_and_text() {
    let fs = device_fs();
    for (extra, recent) in [(&[][..], 1), (&["--boot-window", "30m"][..], 2)] {
        let mut args = vec!["--json", "--root", "/r", "--sample", "0"];
        args.extend_from_slice(extra);
        let (code, out, err) = run_load(&fs, &args);
        assert_eq!(code, 0, "{err}");
        let m = json(&out);
        let d = &m["devices"];
        assert_eq!(
            (d["emulators"].as_i64(), d["simulators"].as_i64(), d["booted"].as_i64(), d["booted_recently"].as_i64()),
            (Some(2), Some(0), Some(2), Some(recent)),
            "args {extra:?}: {d}"
        );
        // pid 10 runs in /r/wt1, so the emulator it started belongs to /r.
        let by_root = d["by_root"].as_array().expect("by_root");
        assert_eq!((by_root.len(), by_root[0]["root"].as_str(), by_root[0]["booted"].as_i64()), (1, Some("/r"), Some(1)), "{by_root:?}");
    }
    let (code, out, _) = run_load(&fs, &["--sample", "0"]);
    assert_eq!(code, 0);
    for want in ["devices  2 booted (0 simulators, 2 emulators), 1 in the last 5m0s", "device   emulator  Phone  pid 21", "Tablet"] {
        assert!(out.contains(want), "text lacks {want:?}:\n{out}");
    }
    assert_eq!(run_load(&fs, &["--boot-window", "0s"]).0, 2, "zero window exit");
}

// Go: TestRunLoadCIRunnerCause.
#[test]
fn a_ci_runner_can_be_the_cause() {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM16);
    add_proc(&fs, &proc(40, "Runner.Worker", 1, 1_000, 100, None));
    add_proc(&fs, &proc(41, "swift-frontend", 40, 250_000, 100, None));
    let (code, out, err) = run_load(&fs, &["--json", "--root", "/r", "--sample", "0"]);
    assert_eq!(code, 0, "{err}");
    let m = json(&out);
    assert_eq!((m["cause"]["kind"].as_str(), m["cause"]["runner"].as_str()), (Some("ci-runner"), Some("GitHub Actions")), "{}", m["cause"]);
    assert_eq!(m["families"][0]["kind"], "ci-runner");
}

// Go: TestRunLoadIndexingSpotlightUnsupportedOnLinux.
#[test]
fn spotlight_is_unsupported_on_linux() {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM16);
    add_proc(&fs, &proc(50, "tracker-miner-fs-3", 1, 1_200_000, 100, None));
    let (code, out, err) = run_load(&fs, &["--json", "--root", "/r", "--sample", "0"]);
    assert_eq!(code, 0, "{err}");
    let m = json(&out);
    assert_eq!(m["cause"]["kind"], "indexing", "{}", m["cause"]);
    let s = m["spotlight"].as_array().expect("spotlight");
    assert!(s.len() == 1 && !s[0]["unsupported"].as_str().unwrap_or_default().is_empty() && s[0]["excluded"].is_null(), "{s:?}");
    let (_, text, _) = run_load(&fs, &["--root", "/r", "--sample", "0"]);
    assert!(text.contains("spotlight /r  ") && text.contains("unsupported on host OS (linux)"), "text:\n{text}");
}

/// A sleeper that moves the fixture's counters, then the clock.
struct Burn {
    fs: Arc<MemFs>,
    clock: Arc<FakeClock>,
    cpu: Mutex<i64>,
}

impl Sleeper for Burn {
    fn sleep(&self, d: Duration) {
        let mut cpu = self.cpu.lock().expect("lock");
        *cpu += 25;
        self.fs.set("/proc/10/stat", stat(10, "go", 1, 90_000 + *cpu, 100, 256));
        self.clock.advance(d);
    }
}

fn sampled() -> Ctx {
    let fs = linux_fs("1.00 1 1 1/1 1", MEM16);
    let (mut ctx, clock) = ctx_on(Arc::clone(&fs));
    ctx.sleeper = Arc::new(Burn { fs, clock, cpu: Mutex::new(0) });
    ctx
}

// Go: TestRunLoadSampleWindow.
#[test]
fn the_sample_window_replaces_lifetime_cpu() {
    let (code, out, err) = run_with(&sampled(), &["load", "--json"]);
    assert_eq!(code, 0, "{err}");
    let m = json(&out);
    let top = &m["top_cpu"][0];
    assert_eq!(
        (m["cpu_window_ms"].as_i64(), m["cpu_basis"].as_str(), top["pid"].as_i64(), top["cpu_pct"].as_f64()),
        (Some(500), Some("window"), Some(10), Some(50.0)),
        "{out}"
    );
    assert_eq!(m["elapsed_ms"], 500);

    let (code, text, _) = run_with(&sampled(), &["load"]);
    assert!(code == 0 && text.contains("measured over a 500 ms window"), "text lacks window (exit {code}):\n{text}");

    let (code, out, _) = run_with(&sampled(), &["load", "--json", "--sample", "0"]);
    assert_eq!(code, 0);
    let m = json(&out);
    assert_eq!(
        (m["cpu_window_ms"].as_i64(), m["top_cpu"][0]["cpu_pct"].as_f64()),
        (Some(0), Some(90.0)),
        "--sample 0 keeps lifetime values"
    );

    let fs = linux_fs("1 1 1 1/1 1", MEM16);
    let (code, text, _) = run_load(&fs, &["--sample", "0"]);
    assert!(code == 0 && text.contains("lifetime average"), "text should say lifetime:\n{text}");
    assert_eq!(run_load(&fs, &["--sample", "-1s"]).0, 2, "negative sample exit");
}

fn sample_report() -> Report {
    let fs = linux_fs("1 1 1 1/1 1", MEM16);
    let (ctx, _) = ctx_on(fs);
    crate::load::collect(&ctx, &Options { sample: GoDuration(0), ..Options::default() }).expect("report")
}

// Go: TestRunLoadBasisAndAlignment.
#[test]
fn the_text_labels_align_and_the_basis_is_named() {
    let fs = linux_fs("1 1 1 1/1 1", MEM16);
    let (code, out, _) = run_load(&fs, &["--json", "--sample", "0"]);
    assert_eq!(code, 0);
    assert!(json(&out)["cpu_basis"].as_str().is_some_and(|b| !b.is_empty()), "cpu_basis missing: {out}");
    for basis in ["window", "recent", "lifetime"] {
        let r = Report {
            verdict: "admit".into(),
            cpu_basis: basis.into(),
            cpu_window_ms: 500,
            cause: spectra_host::hostload::Cause { kind: "none".into(), detail: "x".into(), ..Default::default() },
            ..sample_report()
        };
        let mut w = Vec::new();
        write_text(&mut w, &r);
        let text = String::from_utf8(w).expect("utf8");
        for line in text.trim().lines() {
            for label in ["verdict", "load", "memory", "cpu", "cause"] {
                if line.starts_with(&format!("{label} ")) {
                    assert!(
                        line.starts_with(&format!("{label}{}", " ".repeat(9 - label.len()))),
                        "label {label:?} not padded to 9 columns: {line:?}"
                    );
                    assert_ne!(line.as_bytes()[9], b' ', "value not at column 10: {line:?}");
                }
            }
        }
        if basis == "recent" {
            assert!(text.contains("recent average"), "recent text wrong: {text}");
        }
    }
}

#[test]
fn the_api_rejects_invalid_options_and_reports_unreadable_load() {
    let fs = linux_fs("1 1 1 1/1 1", MEM16);
    let (ctx, _) = ctx_on(Arc::clone(&fs));
    assert_eq!(
        crate::load::collect(&ctx, &Options { top: 0, ..Options::default() }).expect_err("an error"),
        Error::Invalid(InvalidOptions)
    );
    assert!(Error::Invalid(InvalidOptions).to_string().starts_with("invalid load options: need top >= 1"));
    let bad = linux_fs("x", "");
    bad.files.lock().expect("lock").remove("/proc/loadavg");
    let (ctx, _) = ctx_on(bad);
    let err = crate::load::collect(&ctx, &Options::default()).expect_err("an error");
    assert!(matches!(&err, Error::Measure(m) if m.starts_with("read /proc/loadavg: open /proc/loadavg: ")), "{err}");
}

#[test]
fn a_non_finite_limit_fails_the_json_as_go_does() {
    let fs = linux_fs("1 1 1 1/1 1", MEM16);
    let (code, out, err) = run_load(&fs, &["--json", "--sample", "0", "--max-load-per-cpu", "inf"]);
    assert_eq!(err, "spectra load: json: unsupported value: +Inf\n");
    assert_eq!((code, out), (1, crate::jsonerror::expected("load", 1, &err)));
    let (code, text, _) = run_load(&fs, &["--sample", "0", "--max-load-per-cpu", "inf"]);
    assert_eq!(code, 0);
    assert!(text.contains("below the limit +Inf"), "{text}");
}

#[test]
fn root_is_repeatable_and_no_daemon_is_accepted() {
    let fs = linux_fs("1 1 1 1/1 1", MEM16);
    let (code, out, err) = run_load(&fs, &["--json", "--sample", "0", "--no-daemon", "--root", "/x", "--root=/r"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(json(&out)["cause"]["root"], "/r", "the second root leads: {}", json(&out)["cause"]);
}
