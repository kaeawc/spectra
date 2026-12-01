use super::*;

/// Go's `buildASAR`: the 16-byte pickle prefix (only the length at offset 12 is read) around a
/// header directory.
fn build_asar(header: &str) -> Vec<u8> {
    let n = header.len() as u32;
    let mut buf = Vec::new();
    for v in [4, n + 8, n + 4, n] {
        buf.extend_from_slice(&u32::to_le_bytes(v));
    }
    buf.extend_from_slice(header.as_bytes());
    buf
}

const SAMPLE_HEADER: &str = r#"{"files":{
  "main.js":{"size":100,"offset":"0","integrity":{"algorithm":"SHA256","hash":"aaa"}},
  "node_modules":{"files":{"keytar":{"files":{"build":{"files":{
    "keytar.node":{"size":2000,"offset":"100","unpacked":true,"integrity":{"algorithm":"SHA256","hash":"bbb"}}
  }}}}}}
}}"#;

fn entry(path: &str, size: i64, sha: &str, unpacked: bool) -> FileEntry {
    FileEntry { path: path.into(), size, sha256: sha.into(), unpacked }
}

// Go: TestParseInventory.
#[test]
fn parse_inventory() {
    let a = parse(&build_asar(SAMPLE_HEADER)).expect("parse");
    assert_eq!(a.files, [entry("main.js", 100, "aaa", false), entry("node_modules/keytar/build/keytar.node", 2000, "bbb", true)]);
}

// Go: TestNativeModulePaths.
#[test]
fn native_module_paths() {
    let a = parse(&build_asar(SAMPLE_HEADER)).expect("parse");
    assert_eq!(a.native_module_paths(), ["node_modules/keytar/build/keytar.node"]);
}

// Go: TestParseTooShort, TestParseImplausibleLength, TestParseLengthExceedsData.
#[test]
fn parse_rejects_bad_prefixes() {
    assert_eq!(parse(b"tiny").expect_err("short"), "asar: too short (4 bytes)");
    let mut buf = vec![0u8; 16];
    buf[12..].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(parse(&buf).expect_err("huge"), "asar: implausible header size 4294967295");
    let mut buf = vec![0u8; 20];
    buf[12..16].copy_from_slice(&1000u32.to_le_bytes());
    assert_eq!(parse(&buf).expect_err("exceeds"), "asar: header size 1000 exceeds data (20 bytes)");
    assert_eq!(parse(&[0u8; 16]).expect_err("zero"), "asar: implausible header size 0");
}

// Go: TestDiffArchives.
#[test]
fn diff_archives_added_removed_changed() {
    let old = parse(&build_asar(
        r#"{"files":{"main.js":{"size":100,"integrity":{"hash":"aaa"}},"gone.js":{"size":10,"integrity":{"hash":"xxx"}}}}"#,
    ))
    .expect("old");
    let new = parse(&build_asar(
        r#"{"files":{"main.js":{"size":120,"integrity":{"hash":"ccc"}},"new.js":{"size":50,"integrity":{"hash":"ddd"}}}}"#,
    ))
    .expect("new");
    let d = diff_archives(&old, &new);
    assert!(!d.is_empty());
    assert_eq!(d.added, [entry("new.js", 50, "ddd", false)]);
    assert_eq!(d.removed, [entry("gone.js", 10, "xxx", false)]);
    assert_eq!(d.changed, [entry("main.js", 120, "ccc", false)]);
}

// Go: TestDiffIdentical.
#[test]
fn diff_identical_is_empty() {
    let a = parse(&build_asar(SAMPLE_HEADER)).expect("a");
    assert!(diff_archives(&a, &a.clone()).is_empty());
}

#[test]
fn changed_falls_back_to_size_without_both_hashes() {
    assert!(changed(&entry("a", 1, "", false), &entry("a", 2, "x", false)));
    assert!(!changed(&entry("a", 1, "", false), &entry("a", 1, "x", false)));
    assert!(!changed(&entry("a", 1, "x", false), &entry("a", 2, "x", false)), "equal hashes win over size");
}

#[test]
fn header_json_decodes_as_go_does() {
    let cases: &[(&str, Result<Vec<FileEntry>, &str>)] = &[
        (r#"{"files":{"a":{"size":"x"}}}"#, Err("json: cannot unmarshal string into Go struct field rawNode.files.size of type int64")),
        (
            r#"{"files":{"d":{"files":{"a":{"size":"x"}}}}}"#,
            Err("json: cannot unmarshal string into Go struct field rawNode.files.files.size of type int64"),
        ),
        (r#"{"files":{"a":{"size":1.5}}}"#, Err("json: cannot unmarshal number 1.5 into Go struct field rawNode.files.size of type int64")),
        (r#"{"files":{"a":{"offset":5}}}"#, Err("json: cannot unmarshal number into Go struct field rawNode.files.offset of type string")),
        (
            r#"{"files":{"a":{"integrity":{"hash":5},"size":1}}}"#,
            Err("json: cannot unmarshal number into Go struct field rawIntegrity.files.integrity.hash of type string"),
        ),
        (
            r#"{"files":{"a":{"integrity":"z","size":1}}}"#,
            Err("json: cannot unmarshal string into Go struct field rawNode.files.integrity of type asar.rawIntegrity"),
        ),
        (r#"{"files":[1]}"#, Err("json: cannot unmarshal array into Go struct field rawHeader.files of type map[string]asar.rawNode")),
        (r#"{"files":{"a":5}}"#, Err("json: cannot unmarshal number into Go struct field rawHeader.files of type asar.rawNode")),
        ("[1]", Err("json: cannot unmarshal array into Go value of type asar.rawHeader")),
        (
            r#"{"files":{"b":{"size":"x"},"a":{"size":true}}}"#,
            Err("json: cannot unmarshal string into Go struct field rawNode.files.size of type int64"),
        ),
        (r#"{"files":{"a":{"size":1,}}}"#, Err("invalid character '}' looking for beginning of object key string")),
        ("null", Ok(vec![])),
        (r#"{"files":{"a":{"SIZE":3,"ſize":4}}}"#, Ok(vec![entry("a", 4, "", false)])),
        (r#"{"files":{"a":{"size":-0}}}"#, Ok(vec![entry("a", 0, "", false)])),
        (r#"{"files":{"a":{"size":1,"size":null}},"FILES":{"b":{"size":2}}}"#, Ok(vec![entry("b", 2, "", false)])),
        (
            r#"{"files":{"a":{"size":1,"integrity":{"hash":"h"},"integrity":{"algorithm":"x"}},"aé\ud800":{"size":1}}}"#,
            Ok(vec![entry("a", 1, "h", false), entry("aé\u{fffd}", 1, "", false)]),
        ),
        (r#"{"files":{"a":{"size":1}},"files":null}"#, Ok(vec![])),
    ];
    for (json, want) in cases {
        let got = parse(&build_asar(json)).map(|a| a.files);
        let want = want.clone().map_err(|e| format!("asar: parse header json: {e}"));
        assert_eq!(got, want, "{json}");
    }
}

#[test]
fn parse_file_reads_only_the_header() {
    struct Mem(Vec<u8>);
    impl Fs for Mem {
        fn read(&self, _: &Path) -> std::io::Result<Vec<u8>> {
            panic!("parse_file must read windows, not the whole archive")
        }
        fn read_dir(&self, _: &Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
            unimplemented!()
        }
        fn metadata(&self, _: &Path) -> std::io::Result<spectra_base::fs::FileInfo> {
            unimplemented!()
        }
        fn symlink_metadata(&self, _: &Path) -> std::io::Result<spectra_base::fs::FileInfo> {
            unimplemented!()
        }
        fn read_link(&self, _: &Path) -> std::io::Result<std::path::PathBuf> {
            unimplemented!()
        }
        fn read_at(&self, _: &Path, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let start = (offset as usize).min(self.0.len());
            let n = (self.0.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
    }
    let mut data = build_asar(SAMPLE_HEADER);
    data.extend_from_slice(b"payload");
    assert_eq!(parse_file(&Mem(data), "/x").expect("parse").files.len(), 2);
    assert_eq!(parse_file(&Mem(Vec::new()), "/x").expect_err("empty"), "asar: read header prefix: EOF");
    assert_eq!(parse_file(&Mem(b"tiny".to_vec()), "/x").expect_err("short"), "asar: read header prefix: unexpected EOF");
    let cut = build_asar(SAMPLE_HEADER)[..40].to_vec();
    assert_eq!(parse_file(&Mem(cut), "/x").expect_err("cut"), "asar: read header json: unexpected EOF");
    let missing = parse_file(&spectra_base::fs::RootedFs::new("/nonexistent-asar-root"), "/a/app.asar").expect_err("missing");
    assert_eq!(missing, "open /a/app.asar: no such file or directory");
}
