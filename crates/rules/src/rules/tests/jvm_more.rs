//! Ports of `build_daemon_jdk_test.go`, `build_daemon_toolchain_test.go` and
//! `fd_pressure_test.go`.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde_json::json;
use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};
use spectra_host::pressure::gopath;
use spectra_jvm::jvm::Info;
use spectra_store::snapshot::{FdSample, Snapshot};

use super::{run, snap};
use crate::rules::build_daemon::build_daemon_jdk_mismatch;
use crate::rules::{Finding, Severity};

fn de<T: DeserializeOwned>(v: serde_json::Value) -> T {
    serde_json::from_value(v).expect("json")
}

fn base() -> Snapshot {
    snap(json!({"id": "snap-test", "kind": "live", "host": {"hostname": "test-mac", "ram_bytes": 16u64 << 30}}))
}

// --- build_daemon_jdk_test.go ---

#[test]
fn build_daemon_jdk_gone() {
    const GRADLE: &str = "org.gradle.launcher.daemon.bootstrap.GradleDaemon";
    const KOTLIN: &str = "org.jetbrains.kotlin.daemon.KotlinCompileDaemon";
    let mut s = base();
    s.jvms = de(json!([
        {"pid": 1, "main_class": GRADLE, "java_home": "/gone/jdk", "java_home_missing": true},
        {"pid": 2, "main_class": KOTLIN, "java_home": "/gone/jdk", "executable_deleted": true},
        {"pid": 3, "main_class": GRADLE, "java_home": "/ok/jdk"},
        {"pid": 4, "main_class": "svc.App", "java_home": "/gone/jdk", "java_home_missing": true}
    ]));
    let got = run("build-daemon-jdk-gone", &s);
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got[0].message.contains("Gradle daemon") && got[1].message.contains("Kotlin daemon"), "{got:?}");
    assert!(
        got[0].severity == Severity::High && got[0].fix.contains("kill 1") && got[0].fix.contains("Do not run `gradle --stop`"),
        "{:?}",
        got[0]
    );
}

// --- build_daemon_toolchain_test.go ---

/// Go's `fakeFS`: the files, and every ancestor directory listing them.
struct FakeFs {
    files: BTreeMap<String, String>,
    dirs: BTreeMap<String, Vec<DirEntry>>,
}

impl FakeFs {
    fn new(files: &BTreeMap<String, String>) -> FakeFs {
        let mut dirs: BTreeMap<String, Vec<DirEntry>> = BTreeMap::new();
        for p in files.keys() {
            let (mut d, name) = (gopath::dir(p), gopath::base(p));
            dirs.entry(d.clone()).or_default().push(DirEntry { name, file_type: FileType::File });
            while d != "/" && d != "." {
                let parent = gopath::dir(&d);
                let base = gopath::base(&d);
                let list = dirs.entry(parent.clone()).or_default();
                if !list.iter().any(|e| e.name == base) {
                    list.push(DirEntry { name: base, file_type: FileType::Dir });
                }
                d = parent;
            }
        }
        for v in dirs.values_mut() {
            v.sort_by(|a, b| a.name.cmp(&b.name));
        }
        FakeFs { files: files.clone(), dirs }
    }
}

fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "not found")
}

impl Fs for FakeFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.files.get(path.to_str().unwrap_or("")).map(|s| s.as_bytes().to_vec()).ok_or_else(not_found)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        self.dirs.get(path.to_str().unwrap_or("")).cloned().ok_or_else(not_found)
    }

    fn metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(not_found())
    }

    fn symlink_metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(not_found())
    }

    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(not_found())
    }
}

const GRADLE_MAIN: &str = "org.gradle.launcher.daemon.bootstrap.GradleDaemon";
const MAX_FILE_SIZE: usize = 256 << 10;
const MAX_DEPTH: usize = 12;

fn daemon(version: &str, cwd: &str) -> Info {
    de(json!({"pid": 42, "main_class": GRADLE_MAIN, "java_home": format!("/jdks/{version}"), "jdk_version": version,
        "sys_props": {"user.dir": cwd, "user.home": "/home/u"}}))
}

fn files(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect()
}

fn mismatch(files: &BTreeMap<String, String>, jvms: Vec<Info>) -> Vec<Finding> {
    let mut s = base();
    s.jvms = jvms;
    build_daemon_jdk_mismatch(Arc::new(FakeFs::new(files)), "/home/u").matches(&s)
}

fn run_daemon(files: &BTreeMap<String, String>, j: Info) -> Vec<Finding> {
    mismatch(files, vec![j])
}

#[test]
fn build_daemon_toolchain_pin_files() {
    const PROJ: &str = "/work/app";
    let cases = [
        ("gradle.properties", format!("{PROJ}/gradle.properties"), "# c\norg.gradle.java.home=/jdks/11\n", "gradle.properties:2"),
        ("java-version", format!("{PROJ}/.java-version"), "11\n", ".java-version:1"),
        ("tool-versions", format!("{PROJ}/.tool-versions"), "nodejs 20\njava temurin-11.0.2\n", ".tool-versions:2"),
        ("sdkmanrc", format!("{PROJ}/.sdkmanrc"), "# x\njava=11.0.2-tem\n", ".sdkmanrc:2"),
        (
            "user gradle.properties",
            "/home/u/.gradle/gradle.properties".to_string(),
            "org.gradle.java.home=/jdks/11\n",
            "gradle.properties:1",
        ),
    ];
    for (name, file, body, want_line) in cases {
        let fs = files(&[(&file, body), ("/work/app/settings.gradle.kts", "")]);
        let got = run_daemon(&fs, daemon("17.0.9", PROJ));
        assert!(got.len() == 1 && got[0].severity == Severity::Medium, "{name}: {got:?}");
        assert!(
            got[0].message.contains(want_line) && got[0].fix.contains("kill 42") && got[0].fix.contains("Do not run `gradle --stop`"),
            "{name}: {:?}",
            got[0]
        );
    }
}

#[test]
fn build_daemon_toolchain_matching_version_no_finding() {
    let fs = files(&[
        ("/w/settings.gradle", ""),
        ("/w/.java-version", "17\n"),
        ("/w/.tool-versions", "java corretto-17.0.1\n"),
        ("/w/build.gradle.kts", "kotlin { jvmToolchain(17) }\n"),
        ("/w/gradle.properties", "org.gradle.java.home=/jdks/17.0.9\n"),
    ]);
    let got = run_daemon(&fs, daemon("17.0.9", "/w"));
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn build_daemon_toolchain_no_project_files() {
    let fs = files(&[("/w/README", "x")]);
    assert!(run_daemon(&fs, daemon("17.0.9", "/w/sub")).is_empty());
    assert!(run_daemon(&fs, daemon("17.0.9", "")).is_empty());
}

#[test]
fn build_daemon_toolchain_pin_path_same_major_via_release() {
    let mut fs = files(&[
        ("/w/settings.gradle", ""),
        ("/w/gradle.properties", "org.gradle.java.home=/link/jdk\n"),
        ("/link/jdk/release", "JAVA_VERSION=\"17.0.1\"\n"),
    ]);
    assert!(run_daemon(&fs, daemon("17.0.9", "/w")).is_empty());
    fs.insert("/link/jdk/release".into(), "JAVA_VERSION=\"21.0.1\"\n".into());
    let got = run_daemon(&fs, daemon("17.0.9", "/w"));
    assert!(got.len() == 1 && got[0].severity == Severity::Medium, "{got:?}");
}

#[test]
fn build_daemon_toolchain_only_is_low() {
    let fs = files(&[
        ("/w/settings.gradle.kts", ""),
        ("/w/app/build.gradle.kts", "java {\n  toolchain {\n    languageVersion.set(JavaLanguageVersion.of(21))\n  }\n}\n"),
        ("/w/buildSrc/src/main/kotlin/conv.gradle.kts", "kotlin { jvmToolchain(21) }\n"),
    ]);
    let got = run_daemon(&fs, daemon("17.0.9", "/w/app"));
    assert!(got.len() == 1 && got[0].severity == Severity::Low, "{got:?}");
    let m = &got[0].message;
    assert!(m.contains("usually fine") && m.contains("app/build.gradle.kts:3") && m.contains("conv.gradle.kts:1"), "{m}");
}

#[test]
fn build_daemon_toolchain_block_forms() {
    let cases = [
        ("assign", "java.toolchain.languageVersion = JavaLanguageVersion.of(21)\n"),
        ("set", "toolchain { languageVersion.set(JavaLanguageVersion.of(21)) }\n"),
        ("jvmToolchain", "kotlin {\n jvmToolchain(21)\n}\n"),
        ("javaVersion", "java {\n toolchain {\n  languageVersion = JavaLanguageVersion.of(21)\n }\n}\n"),
        ("versionInTC", "toolchain {\n  sourceCompat = JavaVersion.VERSION_21\n}\n"),
    ];
    for (name, body) in cases {
        let fs = files(&[("/w/settings.gradle", ""), ("/w/build.gradle", body)]);
        let got = run_daemon(&fs, daemon("17.0.9", "/w"));
        assert!(got.len() == 1 && got[0].severity == Severity::Low, "{name}: {got:?}");
    }
    let fs = files(&[("/w/settings.gradle", ""), ("/w/build.gradle", "sourceCompatibility = JavaVersion.VERSION_21\n")]);
    assert!(run_daemon(&fs, daemon("17.0.9", "/w")).is_empty());
}

#[test]
fn build_daemon_toolchain_precedence() {
    let mut fs = files(&[
        ("/w/settings.gradle", ""),
        ("/w/build.gradle", "kotlin { jvmToolchain(21) }\n"),
        ("/w/.sdkmanrc", "java=8.0.1-tem\n"),
        ("/w/.tool-versions", "java 11\n"),
        ("/w/.java-version", "1.8\n"),
        ("/w/gradle.properties", "org.gradle.java.home=/jdks/21\n"),
        ("/home/u/.gradle/gradle.properties", "org.gradle.java.home=/jdks/17.0.9\n"),
    ]);
    assert!(run_daemon(&fs, daemon("17.0.9", "/w")).is_empty(), "user gradle.properties should win");
    fs.remove("/home/u/.gradle/gradle.properties");
    let got = run_daemon(&fs, daemon("17.0.9", "/w"));
    assert!(got.len() == 1 && got[0].message.contains("gradle.properties:1"), "{got:?}");
    fs.remove("/w/gradle.properties");
    let got = run_daemon(&fs, daemon("17.0.9", "/w"));
    assert!(got.len() == 1 && got[0].message.contains(".java-version:1") && got[0].message.contains("pins JDK 8"), "{got:?}");
    fs.remove("/w/.java-version");
    let got = run_daemon(&fs, daemon("17.0.9", "/w"));
    assert!(got.len() == 1 && got[0].message.contains(".tool-versions:1"), "{got:?}");
}

#[test]
fn build_daemon_toolchain_walks_up_to_settings() {
    let fs = files(&[("/r/settings.gradle", ""), ("/r/.java-version", "11\n"), ("/above/.java-version", "8\n")]);
    let got = run_daemon(&fs, daemon("17.0.9", "/r/a/b"));
    assert!(got.len() == 1 && got[0].message.contains("/r/.java-version"), "{got:?}");
}

#[test]
fn build_daemon_toolchain_bounds() {
    let big = format!("11\n{}", "#".repeat(MAX_FILE_SIZE + 10));
    let fs = files(&[("/w/settings.gradle", ""), ("/w/.java-version", &big)]);
    assert!(run_daemon(&fs, daemon("17.0.9", "/w")).is_empty(), "oversized file must be skipped");

    let cwd = format!("/p{}", "/d".repeat(MAX_DEPTH + 2));
    let fs = files(&[("/p/.java-version", "11\n"), (&format!("{cwd}/x"), "")]);
    assert!(run_daemon(&fs, daemon("17.0.9", &cwd)).is_empty(), "depth bound exceeded");
}

#[test]
fn build_daemon_toolchain_ignores_other_jvms_and_unknown_version() {
    let mut fs = files(&[("/w/settings.gradle", ""), ("/w/.java-version", "11\n")]);
    let mut other = daemon("17.0.9", "/w");
    other.main_class = "svc.App".into();
    let mut unknown = daemon("", "/w");
    unknown.java_home = String::new();
    assert!(mismatch(&fs, vec![other, unknown]).is_empty());
    fs.insert("/jdks/x/release".into(), "JAVA_VERSION=\"17.0.9\"\n".into());
    let mut j = daemon("", "/w");
    j.java_home = "/jdks/x".into();
    assert_eq!(run_daemon(&fs, j).len(), 1, "release fallback");
}

#[test]
fn parse_java_major() {
    // Go tests the private parseJavaMajor; here each version is the daemon's JDK against a
    // .java-version pin of `want`: equal majors are quiet, and a different pin fires, naming the
    // parsed major. An unparseable version (0) never fires.
    let cases = [("17.0.9", 17), ("1.8.0_392", 8), ("21", 21), ("temurin-21.0.2", 21), ("17.0.9-tem", 17), ("system", 0), ("", 0)];
    for (version, want) in cases {
        let mut j = daemon(version, "/w");
        j.java_home = String::new();
        let pin = if want == 0 { 11 } else { want };
        let fs = files(&[("/w/settings.gradle", ""), ("/w/.java-version", &format!("{pin}\n"))]);
        assert!(run_daemon(&fs, j.clone()).is_empty(), "{version}: same major should be quiet");
        if want != 0 {
            let other = if want == 99 { 98 } else { want + 1 };
            let fs = files(&[("/w/settings.gradle", ""), ("/w/.java-version", &format!("{other}\n"))]);
            let got = run_daemon(&fs, j);
            assert!(got.len() == 1 && got[0].message.contains(&format!("runs on JDK {want} ")), "{version}: {got:?}");
        }
    }
}

// --- fd_pressure_test.go ---

fn fd_snap(soft: i64, maxfiles: &str, procs: &[(i64, &str, i64)]) -> Snapshot {
    let mut s = base();
    s.fd_limit.soft = soft;
    s.processes =
        de(serde_json::Value::Array(procs.iter().map(|(pid, name, fds)| json!({"pid": pid, "command": name, "open_fds": fds})).collect()));
    if !maxfiles.is_empty() {
        s.sysctls.insert("kern.maxfiles".into(), maxfiles.into());
    }
    s
}

fn fd_hist(pid: i64, counts: &[i64]) -> Vec<FdSample> {
    counts.iter().map(|c| FdSample { pid, open_fds: *c, ..FdSample::default() }).collect()
}

fn fd(s: &Snapshot) -> Vec<Finding> {
    run("fd-pressure", s)
}

#[test]
fn fd_pressure_per_process() {
    let cases = [
        ("below warn threshold", 1000, 799, None),
        ("exactly at warn threshold", 1000, 800, Some(Severity::Medium)),
        ("mid warn band", 256, 240, Some(Severity::Medium)),
        ("just below critical", 1000, 949, Some(Severity::Medium)),
        ("exactly at critical", 1000, 950, Some(Severity::High)),
        ("above critical", 256, 256, Some(Severity::High)),
        ("soft limit zero", 0, 100000, None),
        ("open fds zero", 1000, 0, None),
    ];
    for (name, soft, open, want) in cases {
        let f = fd(&fd_snap(soft, "", &[(42, "leaky", open)]));
        match want {
            None => assert!(f.is_empty(), "{name}: {f:?}"),
            Some(sev) => {
                assert_eq!(f.len(), 1, "{name}: {f:?}");
                assert_eq!(f[0].severity, sev, "{name}");
                assert_eq!(f[0].subject, "PID 42 (leaky)", "{name}");
                assert_eq!(f[0].rule_id, "fd-pressure", "{name}");
            }
        }
    }
}

#[test]
fn fd_pressure_system_wide() {
    let cases: [(&str, &str, &[i64], bool); 7] = [
        ("sum at 80% of maxfiles", "1000", &[500, 300], true),
        ("sum above maxfiles", "1000", &[700, 500], true),
        ("sum below 80%", "1000", &[400, 300], false),
        ("maxfiles missing", "", &[5000, 5000], false),
        ("maxfiles unparseable", "unlimited", &[5000, 5000], false),
        ("maxfiles zero", "0", &[5000, 5000], false),
        ("no open fds", "1000", &[0, 0], false),
    ];
    for (name, maxfiles, open, want) in cases {
        let procs: Vec<(i64, &str, i64)> = open.iter().enumerate().map(|(i, c)| (100 + i as i64, "proc", *c)).collect();
        let f = fd(&fd_snap(0, maxfiles, &procs));
        if !want {
            assert!(f.is_empty(), "{name}: {f:?}");
            continue;
        }
        assert_eq!(f.len(), 1, "{name}: {f:?}");
        assert_eq!(f[0].subject, "system file table", "{name}");
        assert_eq!(f[0].severity, Severity::High, "{name}");
    }
}

#[test]
fn fd_pressure_rising_leak() {
    let mut s = fd_snap(1000, "", &[(42, "leaky", 850)]);
    s.fd_history = fd_hist(42, &[600, 720, 850]);
    let f = fd(&s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].severity, Severity::High);
    assert!(f[0].message.contains("leak"), "{}", f[0].message);
}

#[test]
fn fd_pressure_steady_state() {
    let mut s = fd_snap(1000, "", &[(42, "steady", 850)]);
    s.fd_history = fd_hist(42, &[850, 850, 850]);
    let f = fd(&s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].severity, Severity::Medium);
    assert!(!f[0].message.contains("probable file-descriptor leak"), "{}", f[0].message);
}

#[test]
fn fd_pressure_early_leak() {
    let mut s = fd_snap(1000, "", &[(42, "early", 400)]);
    s.fd_history = fd_hist(42, &[100, 250, 400]);
    let f = fd(&s);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].severity, Severity::Medium);
    assert!(f[0].message.contains("early file-descriptor leak"), "{}", f[0].message);
}

#[test]
fn fd_pressure_below_threshold_steady_no_finding() {
    let mut s = fd_snap(1000, "", &[(42, "quiet", 400)]);
    s.fd_history = fd_hist(42, &[400, 400, 400]);
    assert!(fd(&s).is_empty());
}

#[test]
fn fd_pressure_rising_unknown_limit_no_finding() {
    let mut s = fd_snap(0, "", &[(42, "leaky", 400)]);
    s.fd_history = fd_hist(42, &[100, 250, 400]);
    assert!(fd(&s).is_empty());
}

#[test]
fn fd_pressure_no_history_unchanged() {
    let f = fd(&fd_snap(1000, "", &[(42, "leaky", 850)]));
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].severity, Severity::Medium);
    assert_eq!(f[0].message, "open_fds=850 is 85% of the default fd soft limit (1000); process may be approaching descriptor exhaustion.");
}

#[test]
fn fd_pressure_both_findings() {
    let f = fd(&fd_snap(1000, "2000", &[(1, "a", 990), (2, "b", 900)]));
    assert_eq!(f.len(), 3, "{f:?}");
    assert!(f.iter().any(|x| x.subject == "system file table"), "{f:?}");
}
