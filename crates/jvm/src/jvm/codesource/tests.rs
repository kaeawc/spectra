//! Go's `codesource_test.go`, `classpath_test.go` and `code_source_finder_test.go`.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use spectra_base::clock::FakeClock;
use spectra_base::fs::{DirEntry, FileInfo};
use spectra_base::gojson::GoTime;

use super::*;
use crate::jvm::classpath::parse_launch_args;
use crate::jvm::finder::CodeSourceFinder;
use crate::jvm::reads::ThreadDumpReport;
use crate::jvm::threads::{parse_thread_dump, summarize_threads};
use crate::testfs::MapFs;

/// A zip holding `entries` (empty bodies, stored) and, when given, a deflated manifest.
pub(crate) fn jar(manifest: &str, entries: &[&str]) -> Vec<u8> {
    let mut files: Vec<(String, u16, Vec<u8>)> = Vec::new();
    if !manifest.is_empty() {
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(manifest.as_bytes()).expect("deflate");
        files.push(("META-INF/MANIFEST.MF".into(), 8, enc.finish().expect("deflate")));
    }
    files.extend(entries.iter().map(|e| (e.to_string(), 0, Vec::new())));
    let (mut out, mut dir) = (Vec::new(), Vec::new());
    for (name, method, data) in &files {
        let offset = out.len() as u32;
        out.extend(0x0403_4b50u32.to_le_bytes());
        out.extend([20, 0, 0, 0]);
        out.extend(method.to_le_bytes());
        out.extend([0; 8]); // time, date, crc
        out.extend((data.len() as u32).to_le_bytes());
        out.extend([0; 4]);
        out.extend((name.len() as u16).to_le_bytes());
        out.extend([0, 0]);
        out.extend(name.as_bytes());
        out.extend(data);
        dir.extend(0x0201_4b50u32.to_le_bytes());
        dir.extend([20, 0, 20, 0, 0, 0]);
        dir.extend(method.to_le_bytes());
        dir.extend([0; 8]);
        dir.extend((data.len() as u32).to_le_bytes());
        dir.extend([0; 4]);
        dir.extend((name.len() as u16).to_le_bytes());
        dir.extend([0; 12]);
        dir.extend(offset.to_le_bytes());
        dir.extend(name.as_bytes());
    }
    let dir_off = out.len() as u32;
    out.extend(&dir);
    out.extend(0x0605_4b50u32.to_le_bytes());
    out.extend([0; 4]);
    out.extend((files.len() as u16).to_le_bytes());
    out.extend((files.len() as u16).to_le_bytes());
    out.extend((dir.len() as u32).to_le_bytes());
    out.extend(dir_off.to_le_bytes());
    out.extend([0, 0]);
    out
}

/// [`MapFs`] that counts archive opens (the end-record read) and can bump a file's mtime.
struct TestFs {
    inner: MapFs,
    opens: Mutex<BTreeMap<PathBuf, usize>>,
    mtimes: Mutex<BTreeMap<PathBuf, (i64, u32)>>,
}

impl TestFs {
    fn new(files: Vec<(String, Vec<u8>)>) -> TestFs {
        let inner = MapFs::new(files.iter().map(|(p, c)| (p.as_str(), c.as_slice())));
        TestFs { inner, opens: Mutex::default(), mtimes: Mutex::default() }
    }

    fn opens(&self, p: &str) -> usize {
        self.opens.lock().expect("opens").get(Path::new(p)).copied().unwrap_or(0)
    }
}

impl Fs for TestFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        self.inner.read_dir(path)
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let mut m = self.inner.metadata(path)?;
        if let Some(t) = self.mtimes.lock().expect("mtimes").get(path) {
            m.modified = Some(*t);
        }
        Ok(m)
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.metadata(path)
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        self.inner.read_link(path)
    }

    fn read_at(&self, path: &Path, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.inner.metadata(path)?.len;
        if offset == len.saturating_sub(buf.len() as u64) && buf.len() as u64 == len.min(1024) {
            *self.opens.lock().expect("opens").entry(path.to_path_buf()).or_default() += 1;
        }
        self.inner.read_at(path, offset, buf)
    }
}

const ROOT: &str = "/work";

fn class_file() -> Vec<u8> {
    vec![0xca, 0xfe, 0xba, 0xbe]
}

fn seams<'a>(fs: &'a dyn Fs, clock: &'a FakeClock) -> Seams<'a> {
    Seams { fs, clock }
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn clock() -> FakeClock {
    FakeClock::new(jiff::Timestamp::new(1000, 0).expect("ts"))
}

#[test]
fn resolve_class_path() {
    let app = format!("{ROOT}/app.jar");
    let dep = format!("{ROOT}/lib/dep.jar");
    let classes = format!("{ROOT}/classes");
    let b_file = format!("{classes}/com/example/B.class");
    let fs = TestFs::new(vec![
        (app.clone(), jar("", &["com/example/A.class", "com/example/Shadowed.class", "com/example/A$Inner.class"])),
        (dep.clone(), jar("", &["org/dep/D.class"])),
        (format!("{ROOT}/lib/notes.txt"), jar("", &[])),
        (b_file.clone(), class_file()),
        (format!("{classes}/com/example/Shadowed.class"), class_file()),
    ]);
    let r = Resolver::new();
    let clk = clock();
    let cp =
        LaunchClassPath { explicit: true, class_path: strs(&["classes", "app.jar", "lib/*", "missing.jar"]), ..LaunchClassPath::default() };
    let wanted = strs(&[
        "com.example.A",
        "com.example.A$Inner",
        "com.example.B",
        "org.dep.D",
        "com.example.Shadowed",
        "com.example.Missing",
        "java.lang.Thread",
    ]);
    let got = r.resolve(&seams(&fs, &clk), &cp, ROOT, &wanted).expect("resolved");
    let want: BTreeMap<String, CodeSource> = [
        ("com.example.A", CodeSource { jar: app.clone(), jar_entry: "com/example/A.class".into(), ..CodeSource::default() }),
        ("com.example.A$Inner", CodeSource { jar: app.clone(), jar_entry: "com/example/A$Inner.class".into(), ..CodeSource::default() }),
        ("com.example.B", CodeSource { class_dir: classes.clone(), class_file: b_file, ..CodeSource::default() }),
        ("org.dep.D", CodeSource { jar: dep.clone(), jar_entry: "org/dep/D.class".into(), ..CodeSource::default() }),
        (
            "com.example.Shadowed",
            CodeSource { class_dir: classes.clone(), class_file: format!("{classes}/com/example/Shadowed.class"), ..CodeSource::default() },
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    assert_eq!(got, want);
    assert_eq!((fs.opens(&app), fs.opens(&dep)), (1, 1), "each jar indexed once");

    r.resolve(&seams(&fs, &clk), &cp, ROOT, &strs(&["com.example.A"]));
    assert_eq!(fs.opens(&app), 1, "jar re-read despite cache");
    fs.mtimes.lock().expect("mtimes").insert(PathBuf::from(&app), (1_800_000_000, 0));
    r.resolve(&seams(&fs, &clk), &cp, ROOT, &strs(&["com.example.A"]));
    assert_eq!(fs.opens(&app), 2, "changed jar not re-indexed");
}

#[test]
fn resolve_executable_jar_and_manifest() {
    let extra = format!("{ROOT}/lib/extra lib.jar");
    let boot = format!("{ROOT}/boot.jar");
    // Class-Path is wrapped onto a 72-byte continuation line.
    let manifest = "Manifest-Version: 1.0\r\nMain-Class: com.example.Boot\r\nClass-Path: lib/extra%20lib.jar http://example.com/r\r\n emote.jar\r\n\r\nName: x\r\nClass-Path: ignored.jar\r\n";
    let fs = TestFs::new(vec![
        (extra.clone(), jar("", &["org/extra/E.class"])),
        (boot.clone(), jar(manifest, &["BOOT-INF/classes/com/example/Boot.class", "org/springframework/boot/loader/Launcher.class"])),
    ]);
    let clk = clock();
    let got = Resolver::new()
        .resolve(
            &seams(&fs, &clk),
            &LaunchClassPath { jar: "boot.jar".into(), explicit: true, ..LaunchClassPath::default() },
            ROOT,
            &strs(&["com.example.Boot", "org.springframework.boot.loader.Launcher", "org.extra.E", "com.example.Nope"]),
        )
        .expect("resolved");
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!(
        got["com.example.Boot"],
        CodeSource { jar: boot.clone(), jar_entry: "BOOT-INF/classes/com/example/Boot.class".into(), ..CodeSource::default() }
    );
    assert_eq!(got["org.springframework.boot.loader.Launcher"].jar_entry, "org/springframework/boot/loader/Launcher.class");
    assert_eq!(got["org.extra.E"], CodeSource { jar: extra, jar_entry: "org/extra/E.class".into(), ..CodeSource::default() });
}

#[test]
fn resolve_bounds() {
    let app = format!("{ROOT}/app.jar");
    let fs = TestFs::new(vec![(app.clone(), jar("", &["a/A.class", "a/B.class", "a/C.class"]))]);
    let cp = LaunchClassPath { explicit: true, class_path: vec![app], ..LaunchClassPath::default() };
    let clk = clock();
    let s = seams(&fs, &clk);
    let r = Resolver::with_limits(Limits { max_jar_entries: 2, ..DEFAULT_LIMITS });
    assert_eq!(r.resolve(&s, &cp, "", &strs(&["a.A"])), None, "jar over the entry bound was indexed");
    let r = Resolver::with_limits(Limits { max_classes: 1, ..DEFAULT_LIMITS });
    assert_eq!(r.resolve(&s, &cp, "", &strs(&["a.A", "a.B"])).map(|m| m.len()), Some(1));
    // A zero budget: the clock is past the deadline only once it moves.
    let r = Resolver::with_limits(Limits { budget: std::time::Duration::ZERO, ..DEFAULT_LIMITS });
    assert_eq!(r.resolve(&s, &cp, "", &strs(&["a.A", "a.B", "a.C"])).map(|m| m.len()), Some(3));
    struct Jumping(Mutex<i64>);
    impl spectra_base::clock::Clock for Jumping {
        fn now(&self) -> jiff::Timestamp {
            let mut n = self.0.lock().expect("n");
            *n += 1;
            jiff::Timestamp::new(if *n > 2 { 1000 + 3600 } else { 1000 }, 0).expect("ts")
        }
    }
    let jumping = Jumping(Mutex::new(0));
    let r = Resolver::new();
    assert_eq!(
        r.resolve(&Seams { fs: &fs, clock: &jumping }, &cp, "", &strs(&["a.A", "a.B", "a.C"])).map(|m| m.len()),
        Some(1),
        "time budget ignored"
    );
    let rel = LaunchClassPath { explicit: true, class_path: strs(&["app.jar"]), ..LaunchClassPath::default() };
    assert_eq!(Resolver::new().resolve(&s, &rel, "", &strs(&["a.A"])), None, "relative entry resolved without cwd");
    assert_eq!(Resolver::new().resolve(&s, &cp, "", &[]), None);
}

const CODE_SOURCE_DUMP: &str = "\"main\" #1 prio=5 os_prio=31 tid=0x1 nid=0x103 runnable
   java.lang.Thread.State: RUNNABLE
\tat com.example.App.serve(App.java:42)
\tat com.example.dep.Pool.take(Pool.java:7)
\tat com.example.Generated$$Lambda/0x000000080100a000.run(Unknown Source)
\tat java.base@21.0.1/java.lang.Thread.run(Thread.java:1583)
";

#[test]
fn code_sources_for_dump() {
    let app = format!("{ROOT}/app.jar");
    let fs = TestFs::new(vec![(app.clone(), jar("", &["com/example/A.class"]))]);
    let dump = parse_thread_dump(
        "\"main\" #1 prio=5 os_prio=31 tid=0x1 nid=0x103 runnable\n   java.lang.Thread.State: RUNNABLE\n\tat com.example.A.run(A.java:10)\n\tat com.example.A$$Lambda/0x000000080100a000.run(Unknown Source)\n\tat java.base@21/java.lang.Thread.run(Thread.java:1583)\n\t- locked <0x1> (a com.example.A)\n",
        GoTime::zero(),
    );
    let clk = clock();
    let got = Resolver::new()
        .code_sources_for_dump(
            &seams(&fs, &clk),
            &dump,
            &LaunchClassPath { explicit: true, class_path: vec![app.clone()], ..LaunchClassPath::default() },
            "",
        )
        .expect("found");
    assert_eq!(got.len(), 1);
    assert_eq!(got["com.example.A"].jar, app);
}

#[test]
fn thread_dump_code_sources() {
    let app = format!("{ROOT}/app.jar");
    let fs = TestFs::new(vec![(app.clone(), jar("", &["com/example/App.class"]))]);
    let cwd_calls = Mutex::new(0);
    let argv = |_: i64| Ok(strs(&["/opt/jdk/bin/java", "-Xmx1g", "-cp", "app.jar:missing/*", "com.example.App"]));
    let cwd = |_: i64| {
        *cwd_calls.lock().expect("calls") += 1;
        Ok(ROOT.to_string())
    };
    let resolver = Resolver::new();
    let finder = CodeSourceFinder { argv: &argv, cwd: &cwd, resolver: &resolver };
    let dump = parse_thread_dump(CODE_SOURCE_DUMP, GoTime::utc(jiff::Timestamp::UNIX_EPOCH));
    let clk = clock();
    let got = finder.find(&seams(&fs, &clk), 77, &dump).expect("found");
    assert_eq!(got.len(), 1);
    assert_eq!(got["com.example.App"], CodeSource { jar: app.clone(), jar_entry: "com/example/App.class".into(), ..CodeSource::default() });
    assert_eq!(*cwd_calls.lock().expect("calls"), 1, "relative class path reads the cwd once");
    let report = ThreadDumpReport { summary: summarize_threads(&dump), dump, code_sources: Some(got) };
    let json = String::from_utf8(spectra_base::gojson::to_vec(&report).expect("json")).expect("utf8");
    assert!(
        json.contains(&format!(r#""code_sources":{{"com.example.App":{{"jar":"{app}","jar_entry":"com/example/App.class"}}}}"#)),
        "{json}"
    );
}

#[test]
fn thread_dump_code_sources_unknown_launch() {
    let fs = TestFs::new(vec![]);
    let dump = parse_thread_dump(CODE_SOURCE_DUMP, GoTime::zero());
    let resolver = Resolver::new();
    let no_cwd = |_: i64| -> Result<String, String> { panic!("cwd read for an unusable launch") };
    let unreadable = |_: i64| -> Result<Vec<String>, String> { Err("operation not permitted".into()) };
    let argfile = |_: i64| -> Result<Vec<String>, String> { Ok(strs(&["java", "@/tmp/argfile"])) };
    let native = |_: i64| -> Result<Vec<String>, String> { Ok(strs(&["/opt/idea/bin/idea"])) };
    let clk = clock();
    for argv in [&unreadable as &dyn Fn(i64) -> Result<Vec<String>, String>, &argfile, &native] {
        let finder = CodeSourceFinder { argv, cwd: &no_cwd, resolver: &resolver };
        assert_eq!(finder.find(&seams(&fs, &clk), 77, &dump), None);
    }
}

// --- classpath ------------------------------------------------------------------------------

#[test]
fn parse_launch_args_cases() {
    let cp = |paths: &[&str]| LaunchClassPath { class_path: strs(paths), explicit: true, ..LaunchClassPath::default() };
    let unknown = LaunchClassPath { unknown: true, ..LaunchClassPath::default() };
    let cases: Vec<(&str, Vec<String>, LaunchClassPath)> = vec![
        (
            "cp",
            strs(&["/usr/bin/java", "-Xmx1g", "-cp", "/app/a.jar:lib/*:classes", "com.example.Main", "-cp", "ignored"]),
            cp(&["/app/a.jar", "lib/*", "classes"]),
        ),
        ("classpath long form", strs(&["java", "--class-path=/x.jar", "Main"]), cp(&["/x.jar"])),
        ("module path value skipped", strs(&["java", "--add-modules", "ALL-SYSTEM", "-classpath", "/y", "Main"]), cp(&["/y"])),
        (
            "jar overrides cp",
            strs(&["java", "-cp", "/ignored", "-jar", "app.jar", "--port", "8080"]),
            LaunchClassPath { jar: "app.jar".into(), explicit: true, ..LaunchClassPath::default() },
        ),
        ("default dot", strs(&["/opt/jdk/bin/java", "-Dx=y", "Main"]), LaunchClassPath::default()),
        ("argfile", strs(&["java", "@/tmp/args", "Main"]), unknown.clone()),
        ("jar without value", strs(&["java", "-jar"]), unknown.clone()),
        ("native launcher", strs(&["/Applications/IntelliJ IDEA.app/Contents/MacOS/idea"]), unknown.clone()),
        ("native launcher with cp", strs(&["gradle-daemon", "-cp", "/g.jar", "Main"]), cp(&["/g.jar"])),
        ("empty", Vec::new(), unknown),
    ];
    for (name, argv, want) in cases {
        assert_eq!(parse_launch_args(&argv), want, "{name}");
    }
}

#[test]
fn needs_cwd() {
    let lcp = |jar: &str, explicit: bool, cp: &[&str]| LaunchClassPath { jar: jar.into(), explicit, class_path: strs(cp), unknown: false };
    for cp in [lcp("app.jar", false, &[]), lcp("", false, &[]), lcp("", true, &["/a.jar", "lib/*"])] {
        assert!(cp.needs_cwd(), "{cp:?}");
    }
    for cp in [lcp("/app.jar", false, &[]), lcp("", true, &["/a.jar"])] {
        assert!(!cp.needs_cwd(), "{cp:?}");
    }
}

#[test]
fn frame_classes() {
    for (frame, want) in [
        ("at com.example.A.run(A.java:10)", "com.example.A"),
        ("at java.base@21.0.1/java.lang.Thread.run(Thread.java:1583)", "java.lang.Thread"),
        ("at app//com.example.Outer$Inner.lambda$go$0(Outer.java:5)", "com.example.Outer$Inner"),
        ("at com.example.A.<init>(A.java:3)", "com.example.A"),
        ("at Main.main(Main.java:1)", "Main"),
        ("at java.base/jdk.internal.misc.Unsafe.park(Native Method)", "jdk.internal.misc.Unsafe"),
        ("at com.example.A$$Lambda/0x000000080100a000.run(Unknown Source)", ""),
        ("at com.example.A$$Lambda$14/0x0000000800c03000.accept(Unknown Src)", ""),
        ("- locked <0x1> (a java.lang.Object)", ""),
        ("java.lang.Thread.State: RUNNABLE", ""),
    ] {
        assert_eq!(crate::jvm::classpath::frame_class(frame).unwrap_or_default(), want, "{frame}");
    }
}

#[test]
fn manifest_refs_and_urls() {
    assert_eq!(manifest_ref("lib/extra%20lib.jar", "/w"), Some("/w/lib/extra lib.jar".into()));
    assert_eq!(manifest_ref("file:/abs/x.jar", "/w"), Some("/abs/x.jar".into()));
    assert_eq!(manifest_ref("file:///abs/y.jar", "/w"), Some("/abs/y.jar".into()));
    assert_eq!(manifest_ref("http://example.com/r", "/w"), None);
    assert_eq!(manifest_ref("file:rel.jar", "/w"), None, "opaque file URL has no path");
    assert_eq!(manifest_ref("1a:b.jar", "/w"), None, "colon in the first segment");
    assert_eq!(manifest_ref("bad%zz.jar", "/w"), None);
    assert_eq!(manifest_ref("../up.jar?x#y", "/w/lib"), Some("/w/up.jar".into()));
    assert!(is_jar("/x/A.JAR") && is_jar("/x/b.zip") && !is_jar("/x/c.jarx") && !is_jar("/x.jar/c"));
}
