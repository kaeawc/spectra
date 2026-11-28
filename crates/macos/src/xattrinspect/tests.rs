use std::collections::BTreeMap;

use super::*;

// Go: TestParseQuarantine.
#[test]
fn parse_quarantine_record() {
    let q = parse_quarantine("0083;66d1a400;Safari;A1B2C3D4-0000\n").expect("valid record");
    assert_eq!((q.agent.as_str(), q.flags.as_str()), ("Safari", "0083"));
    assert_eq!(q.timestamp, "2024-08-30T10:50:40Z");
    assert_eq!(parse_quarantine("garbage"), None);
    let q = parse_quarantine("0081;00000000;;").expect("record");
    assert_eq!(q, Quarantine { flags: "0081".into(), ..Quarantine::default() });
    assert_eq!(parse_quarantine("1;zz;a").expect("record").timestamp, "");
    assert_eq!(parse_quarantine("1;-1;a").expect("record").timestamp, "");
}

#[test]
fn rfc3339_matches_go_far_from_the_epoch() {
    assert_eq!(rfc3339_utc(1), "1970-01-01T00:00:01Z");
    assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
    assert_eq!(rfc3339_utc(253_402_300_799), "9999-12-31T23:59:59Z");
    assert_eq!(rfc3339_utc(253_402_300_800), "10000-01-01T00:00:00Z");
    assert_eq!(parse_hex_i64("7fffffffffffffff"), Some(i64::MAX));
    assert_eq!(parse_hex_i64("8000000000000000"), None);
    assert_eq!(parse_hex_i64("-8000000000000000"), Some(i64::MIN));
    assert_eq!(parse_hex_i64("0x10"), None);
}

// Go: TestExtractURLs.
#[test]
fn extract_urls_dedupes_in_order() {
    let raw = b"bplist00\x00\x00https://example.com/app.dmg\x00\x08https://example.com/\x00\x00https://example.com/app.dmg";
    assert_eq!(extract_urls(raw), ["https://example.com/app.dmg", "https://example.com/"]);
    assert_eq!(extract_urls(b"http://a b  \x01https://\x00http://x\x7fy"), ["http://a b", "http://x"]);
    assert_eq!(extract_urls(b"https://e.com/\xff\x00"), ["https://e.com/\u{fffd}"]);
}

// Go: TestClassifyAttr.
#[test]
fn classify_attrs() {
    let cases = [
        (ATTR_QUARANTINE, "quarantine"),
        (ATTR_PROVENANCE, "provenance"),
        (ATTR_WHERE_FROMS, "where-froms"),
        ("com.apple.macl", "security"),
        ("com.apple.cs.CodeDirectory", "security"),
        ("com.apple.security.something", "security"),
        ("com.apple.FinderInfo", "other"),
        ("com.apple.lastuseddate#PS", "other"),
    ];
    for (name, want) in cases {
        assert_eq!(classify_attr(name), want, "{name}");
    }
}

// Go: TestAppleDoubleSibling.
#[test]
fn apple_double_sibling_path() {
    assert_eq!(apple_double_sibling("/a/b/file.dmg"), "/a/b/._file.dmg");
    assert_eq!(apple_double_sibling("file"), "._file");
}

/// Go's `fakeXattr`: canned `xattr` output.
#[derive(Default)]
struct FakeXattr {
    names: String,
    values: BTreeMap<&'static str, &'static [u8]>,
    exists: Vec<&'static str>,
    fail_list: bool,
    fail_files: bool,
}

impl Deps for FakeXattr {
    fn run(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        match args {
            [_] if self.fail_list => Err("no xattr".into()),
            [_] => Ok(self.names.clone().into_bytes()),
            ["-p", attr, _] => self.values.get(attr).map(|v| v.to_vec()).ok_or_else(|| "no such attr".into()),
            _ => Err("unexpected args".into()),
        }
    }
    fn files(&self, root: &str) -> Result<Vec<String>, String> {
        if self.fail_files { Err("stat failed".into()) } else { Ok(vec![root.to_string()]) }
    }
    fn exists(&self, path: &str) -> bool {
        self.exists.contains(&path)
    }
}

// Go: TestInspectFileFull.
#[test]
fn inspect_file_full() {
    let f = FakeXattr {
        names: "com.apple.quarantine\ncom.apple.metadata:kMDItemWhereFroms\ncom.apple.provenance\n".into(),
        values: BTreeMap::from([
            (ATTR_QUARANTINE, &b"0083;66d1a400;Firefox;X"[..]),
            (ATTR_WHERE_FROMS, &b"bplist00\x00https://dl.example.com/tool.pkg\x00"[..]),
        ]),
        exists: vec!["/dir/._tool.pkg"],
        ..FakeXattr::default()
    };
    let rep = inspect(&["/dir/tool.pkg".into()], &f);
    assert_eq!(rep.scanned, 1);
    let fr = &rep.files()[0];
    assert_eq!(fr.quarantine.as_ref().map(|q| q.agent.as_str()), Some("Firefox"));
    assert_eq!(fr.where_froms, ["https://dl.example.com/tool.pkg"]);
    assert!(fr.apple_double);
    assert_eq!((rep.quarantined, rep.with_where_froms, rep.provenanced, rep.with_apple_double), (1, 1, 1, 1));
}

// Go: TestInspectCountsPresentButUnparseableAttrs.
#[test]
fn inspect_counts_present_but_unparseable_attrs() {
    let f = FakeXattr {
        names: "com.apple.quarantine\ncom.apple.metadata:kMDItemWhereFroms\n".into(),
        values: BTreeMap::from([(ATTR_QUARANTINE, &b"garbage"[..]), (ATTR_WHERE_FROMS, &b"bplist00\x00file:///local/only\x00"[..])]),
        ..FakeXattr::default()
    };
    let rep = inspect(&["/dir/file".into()], &f);
    let fr = &rep.files()[0];
    assert_eq!(fr.quarantine, None);
    assert!(fr.where_froms.is_empty());
    assert_eq!((rep.quarantined, rep.with_where_froms), (1, 1));
}

// Go: TestInspectFileError.
#[test]
fn inspect_file_error() {
    let rep = inspect(&["/missing".into()], &FakeXattr { fail_list: true, ..FakeXattr::default() });
    assert_eq!(rep.files()[0].error, "xattr /missing: no xattr");
}

// Go: TestInspectFilesExpansionError.
#[test]
fn inspect_files_expansion_error() {
    let rep = inspect(&["/nope".into()], &FakeXattr { fail_files: true, ..FakeXattr::default() });
    assert_eq!(rep.files()[0].error, "scan /nope: stat failed");
    assert_eq!(rep.scanned, 1);
}

#[test]
fn sorted_attrs_by_name() {
    let fr = FileReport {
        attrs: vec![Attr { name: "b".into(), class: "other".into() }, Attr { name: "a".into(), class: "other".into() }],
        ..FileReport::default()
    };
    let names: Vec<String> = sorted_attrs(&fr).into_iter().map(|a| a.name).collect();
    assert_eq!(names, ["a", "b"]);
}

#[test]
fn go_string_replaces_each_invalid_byte() {
    assert_eq!(go_string(b"a\xf0\x9f\x98b"), "a\u{fffd}\u{fffd}\u{fffd}b");
    assert_eq!(go_string("é".as_bytes()), "é");
}
