//! asar: headers built from a file-tree model parse back to the sorted inventory; truncation and
//! garbage never panic; diff_archives is mirror-symmetric.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use spectra_macos::asar::{self, Archive, FileEntry};
use tear_pbt::prelude::*;

type Model = BTreeMap<String, (i64, Option<String>, bool)>;

fn path() -> Gen<String> {
    gens::vec(gens::constant_from(["d0", "d1", "d2"]), 0..=2).flat_map(|dirs| {
        gens::constant_from(["f0", "f1", "x.node", "a b"]).map(move |f| dirs.iter().chain([&f]).copied().collect::<Vec<_>>().join("/"))
    })
}

fn model() -> Gen<Model> {
    let entry =
        gens::tuple((gens::i64_range(0..=1 << 40), gens::option(gens::constant_from(["aa", "bb", "cc"]).map(String::from)), gens::bool()));
    gens::btree_map(path(), entry, 0..=8).map(|m| {
        // A file name never doubles as a directory: drop "d0/f0"-style conflicts by prefix.
        m.into_iter().collect()
    })
}

fn insert(tree: &mut serde_json::Map<String, Value>, parts: &[&str], leaf: Value) {
    let entry = tree.entry(parts[0].to_string()).or_insert_with(|| json!({ "files": {} }));
    if parts.len() == 1 {
        *entry = leaf;
        return;
    }
    let files = entry.get_mut("files").and_then(Value::as_object_mut).expect("directory");
    insert(files, &parts[1..], leaf);
}

fn header(m: &Model) -> Vec<u8> {
    let mut files = serde_json::Map::new();
    for (p, (size, sha, unpacked)) in m {
        let mut leaf = json!({ "size": size, "offset": "0" });
        if let Some(h) = sha {
            leaf["integrity"] = json!({ "algorithm": "SHA256", "hash": h });
        }
        if *unpacked {
            leaf["unpacked"] = json!(true);
        }
        let parts: Vec<&str> = p.split('/').collect();
        insert(&mut files, &parts, leaf);
    }
    let body = serde_json::to_vec(&json!({ "files": files })).expect("serialize");
    let n = body.len() as u32;
    let mut out = Vec::new();
    for w in [4, n + 8, n + 4, n] {
        out.extend_from_slice(&u32::to_le_bytes(w));
    }
    out.extend_from_slice(&body);
    out
}

fn expected(m: &Model) -> Vec<FileEntry> {
    m.iter()
        .map(|(p, (size, sha, unpacked))| FileEntry {
            path: p.clone(),
            size: *size,
            sha256: sha.clone().unwrap_or_default(),
            unpacked: *unpacked,
        })
        .collect()
}

/// A model where no path is both a file and the parent directory of another.
fn consistent(m: &Model) -> bool {
    m.keys().all(|a| !m.keys().any(|b| b.starts_with(&format!("{a}/"))))
}

#[tear_pbt::test]
fn header_round_trips_and_is_sorted() {
    property(model(), |cx, m| {
        if !consistent(&m) {
            return;
        }
        let data = header(&m);
        let a = asar::parse(&data).expect("valid header");
        cx.collect(if m.is_empty() { "empty" } else { "files" });
        prop_assert_eq!(a.files.clone(), expected(&m));
        prop_assert!(a.files.windows(2).all(|w| w[0].path < w[1].path));
        let nodes: Vec<String> = a.files.iter().filter(|f| f.path.ends_with(".node")).map(|f| f.path.clone()).collect();
        prop_assert_eq!(a.native_module_paths(), nodes);
    })
    .check();
}

#[tear_pbt::test]
fn every_truncation_is_an_error_not_a_panic() {
    property(model(), |_cx, m| {
        if !consistent(&m) {
            return;
        }
        let data = header(&m);
        for k in 0..data.len() {
            prop_assert!(asar::parse(&data[..k]).is_err(), "prefix {k} of {}", data.len());
        }
    })
    .check();
}

#[tear_pbt::test]
fn arbitrary_bytes_with_a_plausible_prefix_never_panic() {
    let soup = gens::vec(
        gens::constant_from([
            "{",
            "}",
            "\"files\"",
            ":",
            ",",
            "\"size\"",
            "-1",
            "9999999999999999999",
            "null",
            "[]",
            "\"x\"",
            "true",
            "\"unpacked\"",
            "\"integrity\"",
        ]),
        0..=12,
    )
    .map(|t| t.concat());
    property(soup, |_cx, body| {
        let n = body.len() as u32;
        let mut data = Vec::new();
        for w in [4, n + 8, n + 4, n] {
            data.extend_from_slice(&u32::to_le_bytes(w));
        }
        data.extend_from_slice(body.as_bytes());
        let _ = asar::parse(&data);
    })
    .check();
}

#[tear_pbt::test]
fn raw_bytes_never_panic() {
    property(gens::bytes().max_len(40), |_cx, b| {
        let _ = asar::parse(&b);
    })
    .check();
}

fn archive(m: &Model) -> Archive {
    Archive { files: expected(m) }
}

fn paths(v: &[FileEntry]) -> Vec<&str> {
    v.iter().map(|f| f.path.as_str()).collect()
}

#[tear_pbt::test]
fn diff_is_mirror_symmetric() {
    property((model(), model()), |cx, (ma, mb)| {
        let (a, b) = (archive(&ma), archive(&mb));
        let ab = asar::diff_archives(&a, &b);
        let ba = asar::diff_archives(&b, &a);
        cx.collect(if ab.is_empty() { "identical" } else { "differs" });
        prop_assert_eq!(paths(&ab.added), paths(&ba.removed));
        prop_assert_eq!(paths(&ab.removed), paths(&ba.added));
        prop_assert_eq!(paths(&ab.changed), paths(&ba.changed));
        for l in [&ab.added, &ab.removed, &ab.changed] {
            prop_assert!(l.windows(2).all(|w| w[0].path < w[1].path));
        }
        prop_assert!(asar::diff_archives(&a, &a).is_empty());
        let in_a = |p: &str| ma.contains_key(p);
        prop_assert!(ab.changed.iter().all(|f| in_a(&f.path) && mb.contains_key(&f.path)));
        prop_assert!(ab.added.iter().all(|f| !in_a(&f.path) && mb.contains_key(&f.path)));
    })
    .check();
}
