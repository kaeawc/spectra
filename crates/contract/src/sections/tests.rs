use super::*;

const GOLDEN: &str = "[\n  {\n    \"pid\": 1,\n    \"cmd\": \"a \\\"b\\\"\"\n  }\n]\n";

struct Root(std::path::PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let dir = std::env::temp_dir().join(format!("spectra-contract-sections-{tag}-{}", std::process::id()));
        let case = dir.join("k").join("procs");
        std::fs::create_dir_all(&case).expect("mkdir");
        spectra_base::fsutil::write_file_atomic(&case.join("expected.stdout"), GOLDEN.as_bytes(), 0o644).expect("write");
        Root(dir)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn expand_lays_the_section_out_where_it_goes() {
    let root = Root::new("expand");
    let indented = "{\n  \"id\": 1,\n  \"processes\": \"$section:k/procs\",\n  \"power\": {}\n}\n";
    assert_eq!(
        expand(indented, &root.0),
        "{\n  \"id\": 1,\n  \"processes\": [\n    {\n      \"pid\": 1,\n      \"cmd\": \"a \\\"b\\\"\"\n    }\n  ],\n  \"power\": {}\n}\n"
    );
    let compact = "{\"raw\":{\"processes\":\"$section:k/procs\",\"power\":{}}}\n";
    assert_eq!(expand(compact, &root.0), "{\"raw\":{\"processes\":[{\"pid\":1,\"cmd\":\"a \\\"b\\\"\"}],\"power\":{}}}\n");
    // An indented document inside a JSON string, as an MCP tool's text carries it.
    let escaped = "{\"text\":\"{\\n  \\\"raw\\\": {\\n    \\\"processes\\\": \\\"$section:k/procs\\\"\\n  }\\n}\"}\n";
    let inner =
        "{\n  \"raw\": {\n    \"processes\": [\n      {\n        \"pid\": 1,\n        \"cmd\": \"a \\\"b\\\"\"\n      }\n    ]\n  }\n}";
    let want = format!("{{\"text\":{}}}\n", String::from_utf8(spectra_base::gojson::to_vec(inner).expect("encode")).expect("utf8"));
    assert_eq!(expand(escaped, &root.0), want);
}

#[test]
fn tokenize_undoes_expand() {
    let root = Root::new("tokenize");
    let old = "{\"a\":{},\"processes\":\"$section:k/procs\",\"b\":{\n  \"processes\": \"$section:k/procs\"\n}}\n";
    let got = expand(old, &root.0).replace("\"a\":{}", "\"a\":{\"new\":true}");
    let back = tokenize(&got, old, &root.0).expect("tokenize");
    assert_eq!(back, old.replace("\"a\":{}", "\"a\":{\"new\":true}"));
    // A section the output shows differently from its golden can't be put back.
    let stale = got.replace("\"pid\":1", "\"pid\":2");
    let err = tokenize(&stale, old, &root.0).expect_err("stale");
    assert!(err.contains("k/procs") && err.contains("re-record"), "{err}");
}

#[test]
fn tokenize_needs_the_key_not_just_an_equal_value() {
    let root = Root::new("anchor");
    std::fs::create_dir_all(root.0.join("k").join("empty")).expect("mkdir");
    spectra_base::fsutil::write_file_atomic(&root.0.join("k/empty/expected.stdout"), b"{}\n", 0o644).expect("write");
    let old = "{\"a\":{},\"fd_limit\":\"$section:k/empty\"}\n";
    assert_eq!(tokenize("{\"a\":{},\"fd_limit\":{}}\n", old, &root.0).expect("tokenize"), old);
}

#[test]
fn section_of_reads_one_top_level_value() {
    let doc = b"{\n  \"id\": 1,\n  \"processes\": [\n    {\n      \"pid\": 1\n    }\n  ]\n}\n";
    assert_eq!(section_of(doc, "processes").expect("section"), b"[\n  {\n    \"pid\": 1\n  }\n]\n");
    assert_eq!(section_of(doc, "id").expect("section"), b"1\n");
    assert!(section_of(doc, "storage").expect_err("missing").contains("storage"));
}

#[test]
fn compact_keeps_whitespace_inside_strings() {
    assert_eq!(compact("{\n  \"a b\": \"c \\\" d\",\n  \"e\": [\n    1\n  ]\n}"), "{\"a b\":\"c \\\" d\",\"e\":[1]}");
}
