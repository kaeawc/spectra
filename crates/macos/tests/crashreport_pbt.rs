//! crashreport: `.ips` documents built from a model decode to matching threads and frames;
//! surrounding white space never changes the result; truncation, mutation and extreme numbers
//! never panic.

use serde_json::{Value, json};
use spectra_macos::crashreport::{self, Error};
use tear_pbt::prelude::*;

fn num() -> Gen<i64> {
    gens::frequency([(3, gens::i64_range(-3..=300)), (1, gens::constant_from([i64::MIN, i64::MAX, 0, -1, 1 << 40, u32::MAX as i64]))])
}

fn base() -> Gen<u64> {
    gens::frequency([(3, gens::u64_range(0..=0x2_0000_0000)), (1, gens::constant_from([u64::MAX, u64::MAX - 1, 1 << 63, 0]))])
}

fn frame() -> Gen<Value> {
    gens::tuple((num(), num(), gens::constant_from(["", "main", "-[A b]"]), num()))
        .map(|(i, off, sym, loc)| json!({ "imageIndex": i, "imageOffset": off, "symbol": sym, "symbolLocation": loc }))
}

fn thread() -> Gen<Value> {
    gens::tuple((gens::vec(frame(), 0..=3), gens::bool(), gens::constant_from(["", "com.apple.main-thread"])))
        .map(|(frames, triggered, queue)| json!({ "id": 7, "queue": queue, "name": "t", "triggered": triggered, "frames": frames }))
}

fn image() -> Gen<Value> {
    gens::tuple((base(), gens::constant_from(["", "S", "A"]), gens::constant_from(["/lib/a", "", "/b"])))
        .map(|(b, source, path)| json!({ "name": "img", "path": path, "base": b, "uuid": "U", "arch": "arm64", "source": source }))
}

fn doc() -> Gen<(Vec<u8>, usize, i64)> {
    let exc = gens::constant_from(["EXC_BAD_ACCESS", "EXC_RESOURCE", "EXC_CRASH", "", "EXC_X"]);
    gens::tuple((
        gens::vec(thread(), 0..=3),
        gens::vec(image(), 0..=3),
        exc,
        gens::constant_from(["309", "288", "", "999"]),
        gens::i64_range(-1..=4),
        gens::tuple((base(), base())),
    ))
    .map(|(threads, images, exc, bug, faulting, (cb, cs))| {
        let n = threads.len();
        let head = json!({ "app_name": "App", "bug_type": bug, "bundleID": "com.x", "incident_id": "I", "os_version": "macOS 15", "timestamp": "t" });
        let body = json!({
            "procName": "App", "pid": 12, "faultingThread": faulting, "threads": threads, "usedImages": images,
            "exception": { "type": exc, "signal": "SIGSEGV", "codes": "limit: 50% over 60 s" },
            "termination": { "indicator": "x" }, "sharedCache": { "base": cb, "size": cs },
        });
        (format!("{head}\n{body}\n").into_bytes(), n, faulting)
    })
}

#[tear_pbt::test]
fn threads_and_frames_match_the_document() {
    property(doc(), |cx, (data, n, faulting)| {
        let r = crashreport::parse(&data).expect("generated .ips decodes");
        prop_assert_eq!(r.threads.len(), n);
        for (i, t) in r.threads.iter().enumerate() {
            prop_assert_eq!(t.index, i as i64);
            prop_assert_eq!(t.frames.len(), t.frame_details.len());
            prop_assert!(t.index != faulting || t.triggered, "faulting thread not marked");
        }
        if let Some(t) = r.threads.get(usize::try_from(faulting).unwrap_or(usize::MAX)) {
            prop_assert!(t.triggered);
        }
        cx.collect(if r.resource.is_some() { "resource kill" } else { "plain" });
        prop_assert_eq!(r.resource.is_some(), r.exception.starts_with("EXC_RESOURCE"));
        prop_assert_eq!(r.pid, 12);
    })
    .check();
}

fn spaces() -> Gen<String> {
    gens::string_of(gens::constant_from([' ', '\t', '\n', '\r', '\u{a0}', '\u{85}', '\u{2003}', '\u{b}']), 0..=4)
}

/// Only JSON white space may follow the body: Go's decoder rejects a trailing U+00A0.
fn json_spaces() -> Gen<String> {
    gens::string_of(gens::constant_from([' ', '\t', '\n', '\r']), 0..=4)
}

#[tear_pbt::test]
fn surrounding_white_space_is_ignored() {
    property((doc(), spaces(), json_spaces()), |_cx, ((data, ..), pre, post)| {
        let mut wrapped = pre.into_bytes();
        wrapped.extend_from_slice(&data);
        wrapped.extend_from_slice(post.as_bytes());
        // The header line must still start the document: a leading newline moves the split.
        if wrapped.first() != Some(&b'{') && wrapped[..wrapped.iter().position(|&b| b == b'{').unwrap_or(0)].contains(&b'\n') {
            return;
        }
        prop_assert_eq!(crashreport::parse(&wrapped), crashreport::parse(&data));
    })
    .check();
}

#[tear_pbt::test]
fn non_json_is_legacy_and_empty_is_an_error() {
    property(gens::string_of(gens::constant_from(['a', ' ', '\n', '{', '\u{a0}', '1']), 0..=8), |_cx, s| {
        let r = crashreport::parse(s.as_bytes());
        let t = s.trim_matches(|c: char| c.is_whitespace());
        if t.is_empty() {
            prop_assert!(matches!(r, Err(Error::Other(_))));
        } else if !t.starts_with('{') {
            prop_assert_eq!(r, Err(Error::Legacy));
        }
    })
    .check();
}

#[tear_pbt::test]
fn truncation_and_mutation_never_panic() {
    property((doc(), gens::usize_range(0..=400), gens::u8_range(0..=255)), |_cx, ((mut data, ..), at, byte)| {
        let _ = crashreport::parse(&data[..at.min(data.len())]);
        if !data.is_empty() {
            let i = at % data.len();
            data[i] = byte;
        }
        let _ = crashreport::parse(&data);
    })
    .check();
}

#[tear_pbt::test]
fn arbitrary_bytes_never_panic() {
    property(gens::bytes().max_len(48), |_cx, b| {
        let _ = crashreport::parse(&b);
        let _ = crashreport::parse(&[b"{}\n".as_slice(), &b].concat());
    })
    .check();
}

#[tear_pbt::test]
fn crash_kind_names_the_bug_type() {
    property(gens::string().max_len(5), |_cx, s| {
        let k = crashreport::crash_kind(&s);
        prop_assert!(k.starts_with("crash") || k.starts_with("hang"));
        if !matches!(s.as_str(), "309" | "385" | "108" | "109" | "288" | "") {
            prop_assert!(k.ends_with(&format!("{s})")));
        }
    })
    .check();
}
