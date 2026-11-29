use std::sync::Arc;

use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::idgen::Sequence;

use super::*;

const UID: u32 = 501;
const NOW: &str = "2026-11-20T12:00:00Z";

fn store() -> (Artifacts, Arc<MemArtifactFs>) {
    let clock: Arc<FakeClock> = Arc::new(FakeClock::new(NOW.parse().expect("time")));
    let fs = Arc::new(MemArtifactFs::new(UID, clock.clone()));
    let a = Artifacts::new(Config {
        fs: fs.clone(),
        env: Arc::new(MapEnv::new([("HOME", "/Users/user")])),
        clock,
        ids: Arc::new(Sequence::new("id")),
        uid: UID,
    });
    (a, fs)
}

fn p(s: &str) -> &Path {
    Path::new(s)
}

#[test]
fn ids_and_uris() {
    assert!(valid_id("sample-20-1.txt") && valid_id("a") && valid_id(&"a".repeat(128)));
    assert!(!valid_id("") && !valid_id(".hidden") && !valid_id("a/b") && !valid_id("a..b") && !valid_id(&"a".repeat(129)));
    assert_eq!(parse_uri("spectra://artifact/sample/x.txt"), Some(("sample", "x.txt")));
    assert_eq!(parse_uri("spectra://artifact/nope/x.txt"), None);
    assert_eq!(parse_uri("spectra://artifact/sample/a/b"), None);
    assert_eq!(parse_uri("spectra://artifact/sample"), None);
    assert_eq!(flamegraph_ext(""), ".html");
    assert_eq!(flamegraph_ext("/tmp/x.SVG"), ".svg");
    assert_eq!(flamegraph_ext("/tmp/x.bin"), "");
    assert_eq!(mime_for_ext(".HTML"), "text/html");
}

#[test]
fn link_is_the_sdks_resource_link() {
    let l = Link {
        uri: "spectra://artifact/sample/a".into(),
        name: "a".into(),
        description: "d<>".into(),
        mime_type: "text/plain".into(),
        size: 5,
    };
    let Content::Raw(r) = l.content() else { panic!("raw") };
    assert_eq!(
        r.get(),
        r#"{"type":"resource_link","mimeType":"text/plain","uri":"spectra://artifact/sample/a","name":"a","description":"d\u003c\u003e","size":5}"#
    );
    let z = Link { size: 0, mime_type: String::new(), ..l };
    let Content::Raw(r) = z.content() else { panic!("raw") };
    assert!(!r.get().contains("size") && !r.get().contains("mimeType"));
}

#[test]
fn save_creates_checked_directories_and_reads_back() {
    let (a, fs) = store();
    fs.dir(p("/Users/user"), 0o755, UID);
    let link = a.save(KIND_SAMPLE, "sample-20", ".txt", "Sample", b"Call graph").expect("saved");
    assert_eq!(link.name, "sample-20-20261120T120000Z-id-1.txt");
    assert_eq!(link.uri, format!("spectra://artifact/sample/{}", link.name));
    assert_eq!((link.mime_type.as_str(), link.size), ("text/plain", 10));
    for d in ["/Users/user/.spectra", "/Users/user/.spectra/artifacts", "/Users/user/.spectra/artifacts/sample"] {
        assert_eq!(fs.mode(p(d)), Some(0o700), "{d}");
    }
    let got = a.read(&link.uri, &NoSnapshots).expect("read");
    assert_eq!(got.text.as_deref(), Some("Call graph"));
    assert_eq!(got.mime_type, "text/plain");
    // A blob goes out as bytes.
    let bin = a.save(KIND_SAMPLE, "s", ".bin", "", &[0, 1, 2]).expect("saved");
    assert_eq!(a.read(&bin.uri, &NoSnapshots).expect("read").blob, Some(vec![0, 1, 2]));
}

#[test]
fn reads_refuse_unsafe_paths() {
    let (a, fs) = store();
    let a = a.with_dir("/art");
    fs.dir(p("/art"), 0o700, UID);
    fs.dir(p("/art/sample"), 0o700, UID);
    fs.file(p("/art/sample/real.txt"), b"report", 0o600);
    fs.symlink(p("/art/sample/alias.txt"), p("/art/sample/real.txt"));
    fs.file_at(p("/art/sample/other.txt"), b"x", 0o600, 0, "2026-11-20T00:00:00Z".parse().expect("t"));
    assert_eq!(a.read("spectra://artifact/sample/real.txt", &NoSnapshots).expect("real").text.as_deref(), Some("report"));
    for bad in ["alias.txt", "other.txt", "missing.txt", "..%2fx", ".hidden"] {
        assert_eq!(a.read(&format!("spectra://artifact/sample/{bad}"), &NoSnapshots), Err(NotFound), "{bad}");
    }
    // A group-writable kind directory is refused; the root is tightened instead.
    fs.chmod(p("/art/sample"), 0o770).expect("chmod");
    assert_eq!(a.read("spectra://artifact/sample/real.txt", &NoSnapshots), Err(NotFound));
    fs.chmod(p("/art/sample"), 0o700).expect("chmod");
    fs.chmod(p("/art"), 0o777).expect("chmod");
    assert!(a.read("spectra://artifact/sample/real.txt", &NoSnapshots).is_ok());
    assert_eq!(fs.mode(p("/art")), Some(0o700));
}

#[test]
fn symlinked_directories_are_refused() {
    let (a, fs) = store();
    fs.dir(p("/Users/user/.spectra/artifacts"), 0o700, UID);
    fs.dir(p("/Users/user/.spectra"), 0o700, UID);
    fs.dir(p("/secret/sample"), 0o700, UID);
    fs.file(p("/secret/sample/id_rsa"), b"PRIVATE KEY", 0o600);
    fs.symlink(p("/Users/user/.spectra/artifacts/sample"), p("/secret/sample"));
    assert_eq!(a.read("spectra://artifact/sample/id_rsa", &NoSnapshots), Err(NotFound));
    assert!(a.save(KIND_SAMPLE, "s", ".txt", "", b"x").is_none());
    assert!(a.list_ids(KIND_SAMPLE, "").is_empty());
}

#[test]
fn staged_captures_publish_and_copy() {
    let (a, fs) = store();
    let a = a.with_dir("/art").with_limits(0, 4);
    let st = a.new_staged("flamegraph-20", ".html").expect("staged");
    assert_eq!(st.staging, p("/art/.staging"));
    assert_eq!(a.staged_size(&st.staging, &st.id), None, "empty captures are removed");
    assert!(fs.contents(&st.path).is_none());
    let st = a.new_staged("flamegraph-20", ".html").expect("staged");
    fs.file(&st.path, b"<svg/>", 0o600);
    assert_eq!(a.staged_size(&st.staging, &st.id), Some(6));
    assert!(a.copy_to(&st.staging, &st.id, p("/dest/x.html")).is_err(), "over the 4-byte copy cap");
    assert!(fs.contents(p("/dest/x.html")).is_none());
    let a = a.with_limits(0, 0);
    fs.dir(p("/dest"), 0o700, UID);
    a.copy_to(&st.staging, &st.id, p("/dest/x.html")).expect("copy");
    assert_eq!(fs.contents(p("/dest/x.html")).as_deref(), Some(&b"<svg/>"[..]));
    let link = a.publish_staged(KIND_FLAMEGRAPH, &st.staging, &st.id, "Flamegraph", 6).expect("published");
    assert_eq!((link.mime_type.as_str(), link.size), ("text/html", 6));
    assert_eq!(a.read(&link.uri, &NoSnapshots).expect("read").text.as_deref(), Some("<svg/>"));
}

#[test]
fn retention_sweeps_old_then_oldest() {
    let (a, fs) = store();
    let a = a.with_dir("/art").with_limits(100, 0);
    let now: Timestamp = NOW.parse().expect("t");
    for (name, age_h) in [("old.txt", 8 * 24), ("a.txt", 3), ("b.txt", 2), ("c.txt", 1)] {
        let at = now.checked_sub(jiff::SignedDuration::from_hours(age_h)).expect("t");
        fs.file_at(&Path::new("/art/sample").join(name), &[b'x'; 40], 0o600, UID, at);
    }
    fs.dir(p("/art"), 0o700, UID);
    fs.dir(p("/art/sample"), 0o700, UID);
    let link = a.save(KIND_SAMPLE, "sample-20", ".txt", "", b"Call graph\nmain\n").expect("saved");
    let mut left = fs.names(p("/art/sample"));
    left.sort();
    assert_eq!(left, vec!["b.txt".to_string(), "c.txt".to_string(), link.name.clone()]);
}

#[test]
fn heap_links_serve_metadata_only() {
    let (a, fs) = store();
    let a = a.with_dir("/art");
    fs.file(p("/dumps/app.hprof"), &[0u8; 1000], 0o600);
    let link = a.register_heap_dump(20, "/dumps/app.hprof").expect("link");
    assert_eq!((link.size, link.mime_type.as_str()), (1000, "application/json"));
    let got = a.read(&link.uri, &NoSnapshots).expect("read");
    assert_eq!(
        got.text.as_deref(),
        Some(
            r#"{"created":"2026-11-20T12:00:00Z","exists":true,"kind":"heap","message":"heap dumps can hold secrets and are large; the dump is not served. Analyze it with jvm heap_leak_suspects using dest=path and confirm_sensitive=true.","path":"/dumps/app.hprof","pid":20,"served":false,"size_bytes":1000}"#
        )
    );
    assert!(a.register_heap_dump(20, "/dumps/none.hprof").is_none());
    fs.remove(p("/dumps/app.hprof")).expect("rm");
    let gone = a.read(&link.uri, &NoSnapshots).expect("read");
    assert!(gone.text.as_deref().is_some_and(|t| t.contains(r#""exists":false"#) && t.contains(r#""size_bytes":1000"#)));
}

#[test]
fn over_the_cap_answers_with_the_path() {
    let (a, fs) = store();
    let a = a.with_dir("/art");
    fs.dir(p("/art/sample"), 0o700, UID);
    fs.file(p("/art/sample/big.txt"), &vec![b'x'; MAX_BLOB + 1], 0o600);
    fs.file(p("/art/sample/fit.txt"), &vec![b'x'; MAX_BLOB], 0o600);
    let got = a.read("spectra://artifact/sample/big.txt", &NoSnapshots).expect("read");
    assert_eq!(
        got.text.as_deref(),
        Some(&*format!(
            r#"{{"max_bytes":{MAX_BLOB},"message":"artifact is larger than the resource size cap; read it from the local path","path":"/art/sample/big.txt","size_bytes":{},"truncated":true}}"#,
            MAX_BLOB + 1
        ))
    );
    assert_eq!(got.mime_type, "application/json");
    assert_eq!(a.read("spectra://artifact/sample/fit.txt", &NoSnapshots).expect("read").text.map(|t| t.len()), Some(MAX_BLOB));
}

#[test]
fn list_ids_is_newest_first() {
    let (a, fs) = store();
    let a = a.with_dir("/art");
    fs.dir(p("/art/sample"), 0o700, UID);
    for n in ["s-2026-a.txt", "s-2027-b.txt", "t-1.txt"] {
        fs.file(&Path::new("/art/sample").join(n), b"x", 0o600);
    }
    assert_eq!(a.list_ids(KIND_SAMPLE, "s-"), vec!["s-2027-b.txt".to_string(), "s-2026-a.txt".to_string()]);
    assert!(a.list_ids(KIND_HEAP, "").is_empty());
}

#[test]
fn os_fs_round_trip() {
    use spectra_base::clock::SystemClock;
    let dir = std::env::temp_dir().join(format!("spectra-mcp-artifacts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let uid = OsArtifactFs.lstat(&dir).expect("stat").uid;
    let a = Artifacts::new(Config {
        fs: Arc::new(OsArtifactFs),
        env: Arc::new(MapEnv::new([("HOME", "/nonexistent")])),
        clock: Arc::new(SystemClock),
        ids: Arc::new(Sequence::new("id")),
        uid,
    })
    .with_dir(dir.join("artifacts"));
    let link = a.save(KIND_SAMPLE, "s", ".txt", "", b"hello").expect("saved");
    assert_eq!(a.read(&link.uri, &NoSnapshots).expect("read").text.as_deref(), Some("hello"));
    let sub = dir.join("artifacts/sample");
    std::os::unix::fs::symlink(sub.join(&link.name), sub.join("alias.txt")).expect("symlink");
    assert_eq!(a.read("spectra://artifact/sample/alias.txt", &NoSnapshots), Err(NotFound));
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn a_relative_heap_path_is_made_absolute() {
    let (a, fs) = store();
    let a = a.with_dir("/art").with_cwd(|| Some("/work/app".to_string()));
    fs.file(p("/work/app/dumps/app.hprof"), &[0u8; 10], 0o600);
    fs.file(p("/abs/x.hprof"), &[0u8; 10], 0o600);
    let rel = a.register_heap_dump(20, "dumps/app.hprof").expect("link");
    assert!(a.read(&rel.uri, &NoSnapshots).expect("read").text.is_some_and(|t| t.contains(r#""path":"/work/app/dumps/app.hprof""#)));
    let abs = a.register_heap_dump(21, "/abs/../abs/x.hprof").expect("link");
    assert!(a.read(&abs.uri, &NoSnapshots).expect("read").text.is_some_and(|t| t.contains(r#""path":"/abs/x.hprof""#)));
    // No working directory: a relative path cannot be linked.
    let (b, fs2) = store();
    fs2.file(p("/dumps/x.hprof"), b"x", 0o600);
    assert!(b.with_dir("/art").register_heap_dump(22, "dumps/x.hprof").is_none());
}
