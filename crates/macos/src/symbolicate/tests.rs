use std::cell::RefCell;

use super::*;

fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_string()).collect()
}

fn req(binary: &str, load: &str, addrs: &[&str]) -> Request {
    Request { binary: binary.into(), load_address: load.into(), addresses: strs(addrs), ..Request::default() }
}

fn returning(out: &str) -> impl Fn(&[String]) -> std::result::Result<Vec<u8>, String> + '_ {
    move |_| Ok(out.as_bytes().to_vec())
}

// Go: TestSymbolicateParsesFrames.
#[test]
fn parses_frames() {
    let atos = "-[AppDelegate applicationDidFinishLaunching:] (in MyApp) (AppDelegate.m:42)\nmain (in MyApp) + 128\n0x000000010a4b31f4";
    let res =
        symbolicate(&req("/MyApp", "0x10a400000", &["0x10a4b31a0", "0x10a4b3200", "0x000000010a4b31f4"]), &returning(atos)).expect("ok");
    assert_eq!(res.frames.len(), 3);
    let f0 = &res.frames[0];
    assert!(f0.resolved && f0.symbol == "-[AppDelegate applicationDidFinishLaunching:]" && f0.location == "AppDelegate.m:42", "{f0:?}");
    let f1 = &res.frames[1];
    assert!(f1.resolved && f1.symbol == "main + 128" && f1.location.is_empty(), "{f1:?}");
    assert!(!res.frames[2].resolved, "atos echoed the address");
}

// Go: TestSymbolicateFullPath.
#[test]
fn full_path() {
    let got = RefCell::new(Vec::new());
    let run = |args: &[String]| {
        *got.borrow_mut() = args.to_vec();
        Ok(b"main (in MyApp) (/src/My App/main.swift:42:7)\n".to_vec())
    };
    let res = symbolicate(&Request { full_path: true, ..req("/b", "0x1", &["0x2"]) }, &run).expect("ok");
    assert!(got.borrow().contains(&"-fullPath".to_string()));
    assert_eq!((res.frames[0].symbol.as_str(), res.frames[0].location.as_str()), ("main", "/src/My App/main.swift:42:7"));
}

// Go: TestSymbolicatePassesArch.
#[test]
fn passes_arch() {
    let got = RefCell::new(Vec::new());
    let run = |args: &[String]| {
        *got.borrow_mut() = args.to_vec();
        Ok(b"sym\n".to_vec())
    };
    symbolicate(&Request { arch: "arm64".into(), ..req("/b", "0x1", &["0x2"]) }, &run).expect("ok");
    assert_eq!(*got.borrow(), strs(&["-o", "/b", "-l", "0x1", "-arch", "arm64", "0x2"]));
}

// Go: TestSymbolicateValidation and TestSymbolicateRejectsBadLoadAddress.
#[test]
fn validation() {
    for r in [req("", "0x1", &["0x2"]), req("/b", "", &["0x2"]), req("/b", "0x1", &[])] {
        assert!(symbolicate(&r, &returning("")).is_err(), "{r:?}");
    }
    let ran = RefCell::new(false);
    let run = |_: &[String]| {
        *ran.borrow_mut() = true;
        Ok(Vec::new())
    };
    let err = symbolicate(&req("/b", "not-an-address", &["0x2"]), &run).expect_err("bad load");
    assert_eq!(err, "symbolicate: invalid load address \"not-an-address\" (want a hex value like 0x10a400000)");
    assert!(!*ran.borrow(), "atos must not run when the load address is invalid");
    assert!(symbolicate(&req("/b", "10a400000", &["0x2"]), &returning("s\n")).is_ok(), "bare hex");
}

// Go: TestSymbolicatePreservesBlankLines.
#[test]
fn preserves_blank_lines() {
    let res = symbolicate(&req("/b", "0x1", &["0xa", "0xb", "0xc"]), &returning("symbol-A\n\nsymbol-C\n")).expect("ok");
    assert_eq!(res.frames[0].symbol, "symbol-A");
    assert!(!res.frames[1].resolved);
    assert_eq!(res.frames[2].symbol, "symbol-C");
}

// Go: TestSymbolicateRunnerError.
#[test]
fn runner_error() {
    let run = |_: &[String]| Err("atos: no such file".to_string());
    assert_eq!(symbolicate(&req("/b", "0x1", &["0x2"]), &run).expect_err("fails"), "symbolicate: atos failed: atos: no such file");
}

// Go: TestSymbolicateFewerLinesThanAddresses.
#[test]
fn fewer_lines_than_addresses() {
    let res = symbolicate(&req("/b", "0x1", &["0xa", "0xb"]), &returning("foo (in B) (F.c:1)\n")).expect("ok");
    assert!(res.frames[0].resolved && !res.frames[1].resolved);
    assert_eq!(res.frames[1].raw, "");
}

#[test]
fn hex_address() {
    for (s, want) in [("0x10", true), (" 0X1f ", true), ("ff", true), ("0x", false), ("+1", false), ("0xg", false), ("0x0X1", true)] {
        assert_eq!(is_hex_address(s), want, "{s}");
    }
}
