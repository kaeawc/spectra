//! Go's `artifact_test.go`, with the manifest in a [`MemWriter`] and the file to size in a
//! fixture tree.

use std::collections::BTreeMap;
use std::path::PathBuf;

use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::{DirEntry, FileInfo};

use super::*;

/// One file of `len` bytes; everything else is missing.
struct OneFile(&'static str, u64);

impl Fs for OneFile {
    fn read(&self, _: &Path) -> io::Result<Vec<u8>> {
        Err(io::Error::from_raw_os_error(2))
    }

    fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
        Err(io::Error::from_raw_os_error(2))
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        if path != Path::new(self.0) {
            return Err(io::Error::from_raw_os_error(2));
        }
        Ok(FileInfo {
            file_type: FileType::File,
            len: self.1,
            mode: 0o600,
            modified: None,
            dev: 0,
            ino: 0,
            ctime: None,
            uid: 0,
            nlink: 1,
            blocks: 0,
        })
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.metadata(path)
    }

    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(io::Error::from_raw_os_error(22))
    }
}

fn at(s: &str) -> jiff::Timestamp {
    s.parse().expect("timestamp")
}

#[test]
fn manager_record_defaults_and_persists() {
    let mem = MemWriter::default();
    let store = JsonStore::new("/home/user/.spectra/artifacts.json", Reads::Mem(&mem), &mem);
    let clock = FakeClock::new(at("2026-05-07T12:00:00Z"));
    let fs = OneFile("/d/heap.hprof", 4);
    let mgr = Manager { store: &store, clock: &clock, fs: &fs };
    let rec = mgr
        .record(Record {
            kind: KIND_HEAP_DUMP.into(),
            source: "cli".into(),
            command: "spectra jvm heap-dump".into(),
            path: "/d/heap.hprof".into(),
            pid: 42,
            ..Record::default()
        })
        .expect("record");
    assert_eq!(rec.id, "art-fc86d4ab60380478", "Go's stableID");
    assert_eq!(rec.sensitivity, SENSITIVITY_VERY_HIGH);
    assert_eq!(rec.size_bytes, 4);
    assert_eq!(rec.created_at.instant, at("2026-05-07T12:00:00Z"));
    let records = store.list().expect("list");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, rec.id);
    let writes = mem.writes();
    assert_eq!(
        writes.iter().map(|w| (w.op.as_str(), w.path.as_str(), w.mode.as_str())).collect::<Vec<_>>(),
        [("mkdir_all", "/home/user/.spectra", "0700"), ("write", "/home/user/.spectra/artifacts.json", "0600")]
    );
    assert_eq!(
        writes[1].data,
        "[\n  {\n    \"id\": \"art-fc86d4ab60380478\",\n    \"kind\": \"heap_dump\",\n    \"sensitivity\": \"very-high\",\n    \"source\": \"cli\",\n    \"command\": \"spectra jvm heap-dump\",\n    \"path\": \"/d/heap.hprof\",\n    \"pid\": 42,\n    \"size_bytes\": 4,\n    \"created_at\": \"2026-05-07T12:00:00Z\"\n  }\n]\n"
    );
    assert_eq!(mgr.record(Record::default()).expect_err("no kind"), "artifact: kind is required");
}

#[test]
fn stable_id_covers_metadata_and_nanoseconds() {
    let rec = Record {
        kind: KIND_JFR_RECORDING.into(),
        created_at: GoTime::utc(at("2026-05-07T12:00:00.5Z")),
        metadata: BTreeMap::from([("b".to_string(), "2".to_string()), ("a".to_string(), "1".to_string())]),
        ..Record::default()
    };
    assert_eq!(stable_id(&rec), "art-821e1300a7fdf0cc");
}

#[test]
fn json_store_append_preserves_existing_records() {
    let mem = MemWriter::default();
    let store = JsonStore::new("/m/artifacts.json", Reads::Mem(&mem), &mem);
    for (id, kind, secs) in [("one", KIND_JFR_RECORDING, 1), ("two", KIND_PROCESS_SAMPLE, 2)] {
        let rec = Record {
            id: id.into(),
            kind: kind.into(),
            created_at: GoTime::utc(jiff::Timestamp::from_second(secs).expect("ts")),
            ..Record::default()
        };
        store.append(&rec).expect("append");
    }
    let ids: Vec<String> = store.list().expect("list").into_iter().map(|r| r.id).collect();
    assert_eq!(ids, ["one", "two"]);
}

#[test]
fn json_store_reads_from_the_filesystem() {
    struct Manifest(Vec<u8>);
    impl Fs for Manifest {
        fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
            match path.to_str() {
                Some("/m/artifacts.json") => Ok(self.0.clone()),
                Some("/m/dir") => Err(io::Error::from_raw_os_error(21)),
                _ => Err(io::Error::from_raw_os_error(2)),
            }
        }
        fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
            Err(io::Error::from_raw_os_error(2))
        }
        fn metadata(&self, _: &Path) -> io::Result<FileInfo> {
            Err(io::Error::from_raw_os_error(2))
        }
        fn symlink_metadata(&self, _: &Path) -> io::Result<FileInfo> {
            Err(io::Error::from_raw_os_error(2))
        }
        fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
            Err(io::Error::from_raw_os_error(22))
        }
    }
    let mem = MemWriter::default();
    let fs = Manifest(br#"[{"id":"x","kind":"jfr","sensitivity":"medium-high","created_at":"2026-01-02T03:04:05Z"}]"#.to_vec());
    let store = JsonStore::new("/m/artifacts.json", Reads::Fs(&fs), &mem);
    assert_eq!(store.list().expect("list")[0].id, "x");
    assert!(JsonStore::new("/m/none.json", Reads::Fs(&fs), &mem).list().expect("missing").is_empty());
    let err = JsonStore::new("/m/dir", Reads::Fs(&fs), &mem).list().expect_err("dir");
    assert_eq!(err, "artifact manifest read: read /m/dir: is a directory");
    let bad = Manifest(b"{".to_vec());
    assert!(JsonStore::new("/m/artifacts.json", Reads::Fs(&bad), &mem).list().expect_err("bad").starts_with("artifact manifest decode: "));
    let null = Manifest(b"null".to_vec());
    assert!(JsonStore::new("/m/artifacts.json", Reads::Fs(&null), &mem).list().expect("null").is_empty());
    assert!(mem.writes().is_empty(), "reads never write");
}

#[test]
fn fake_recorder_snapshots_and_fails() {
    let fake = FakeRecorder::default();
    fake.record(Record { kind: KIND_PACKET_CAPTURE.into(), ..Record::default() }).expect("record");
    let mut got = fake.snapshot();
    assert_eq!(got[0].kind, KIND_PACKET_CAPTURE);
    got[0].kind = "mutated".into();
    assert_eq!(fake.snapshot()[0].kind, KIND_PACKET_CAPTURE);
    let failing = FakeRecorder { err: Some("boom".into()), ..FakeRecorder::default() };
    assert_eq!(failing.record(Record::default()).expect_err("err"), "boom");
}

#[test]
fn policy_authorize() {
    let rec = Record { kind: KIND_HEAP_DUMP.into(), ..Record::default() };
    let p = |m: &str| Policy { mode: m.into() };
    assert_eq!(
        p("").authorize(&rec, false).expect_err("confirm"),
        "heap_dump requires confirm_sensitive=true under artifact policy \"confirm\""
    );
    assert!(p("").authorize(&rec, true).is_ok());
    assert_eq!(p(POLICY_DENY).authorize(&rec, true).expect_err("deny"), "artifact policy denies heap_dump artifacts");
    assert!(p(POLICY_ALLOW).authorize(&rec, false).is_ok());
    assert_eq!(p("bogus").validate().expect_err("bogus"), "artifact policy \"bogus\" must be one of: confirm, deny, allow");
    assert_eq!(p("bogus").authorize(&rec, true).expect_err("bogus"), "artifact policy \"bogus\" must be one of: confirm, deny, allow");
}

#[test]
fn default_sensitivities_and_manifest_path() {
    for (kind, want) in [
        (KIND_HEAP_DUMP, SENSITIVITY_VERY_HIGH),
        (KIND_CORE_DUMP, SENSITIVITY_VERY_HIGH),
        (KIND_DB_SAMPLE, SENSITIVITY_VERY_HIGH),
        (KIND_PACKET_CAPTURE, SENSITIVITY_HIGH),
        (KIND_THREAD_DUMP, SENSITIVITY_MEDIUM_HIGH),
        (KIND_FLAMEGRAPH, SENSITIVITY_MEDIUM_HIGH),
        (KIND_PROCESS_SAMPLE, SENSITIVITY_MEDIUM),
        ("other", SENSITIVITY_MEDIUM),
    ] {
        assert_eq!(default_sensitivity(kind), want, "{kind}");
    }
    let env = MapEnv(BTreeMap::from([("HOME".to_string(), "/Users/user".to_string())]));
    assert_eq!(default_manifest_path(&env).expect("path"), "/Users/user/.spectra/artifacts.json");
    assert_eq!(default_manifest_path(&MapEnv(BTreeMap::new())).expect_err("no home"), "$HOME is not defined");
}

#[test]
fn manifest_decode_errors_are_encoding_json_texts() {
    for (data, want) in [
        ("{}", "json: cannot unmarshal object into Go value of type []artifact.Record"),
        ("[1]", "json: cannot unmarshal number into Go value of type artifact.Record"),
        (r#"[{"id":5}]"#, "json: cannot unmarshal number into Go struct field Record.id of type string"),
        (r#"[{"pid":"a"}]"#, "json: cannot unmarshal string into Go struct field Record.pid of type int"),
        (r#"[{"size_bytes":1.5}]"#, "json: cannot unmarshal number 1.5 into Go struct field Record.size_bytes of type int64"),
        (r#"[{"ID":true}]"#, "json: cannot unmarshal bool into Go struct field Record.id of type string"),
        (r#"[{"metadata":{"a":1}}]"#, "json: cannot unmarshal number into Go struct field Record.metadata of type string"),
        (r#"[{"metadata":[]}]"#, "json: cannot unmarshal array into Go struct field Record.metadata of type map[string]string"),
        (r#"[{"id":5,"created_at":5}]"#, "Time.UnmarshalJSON: input is not a JSON string"),
        ("[}", "invalid character '}' looking for beginning of value"),
    ] {
        let mem = MemWriter::default();
        mem.write_atomic("/m.json", data.as_bytes(), 0o600).expect("ok");
        let store = JsonStore::new("/m.json", Reads::Mem(&mem), &mem);
        assert_eq!(store.list().expect_err("fails"), format!("artifact manifest decode: {want}"), "{data}");
    }
}
