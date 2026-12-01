use std::collections::HashMap;

use super::*;

/// Go's `testdata/legacy.golden.json`, shared with the Go tests.
const LEGACY_GOLDEN: &str = include_str!("../../../../internal/spindump/testdata/legacy.golden.json");

const SAMPLE_REPORT: &str = "Date/Time:        2026-08-30 12:00:00 -0700
Duration:         2.01s
Steps:            201

Process:          Foo [4012]
Path:             /Applications/Foo.app/Contents/MacOS/Foo
Architecture:     arm64

  201  Thread_1001   DispatchQueue_1: com.apple.main-thread  (serial)
    201  start + 1903 (dyld + 21631) [0x1a2b3c4d]
      201  main + 128 (Foo + 4096) [0x104a01000]
        150  -[Renderer draw:] + 44 (Foo + 8192) [0x104a02000]
          150  CGContextFillRects + 12 (CoreGraphics + 100) [0x1b0000000]
        51  -[Renderer idle] + 8 (Foo + 9000) [0x104a03000]

Process:          bar [55]
Path:             /usr/bin/bar

  40  Thread_2002
    40  poll + 10 (libsystem_kernel.dylib + 20) [0x1c0000000]
";

fn processes(r: &Report) -> &[ProcessReport] {
    r.processes.as_deref().unwrap_or_default()
}

// Go: TestParseProcessesAndDuration.
#[test]
fn parse_processes_and_duration() {
    let rep = parse(SAMPLE_REPORT);
    assert_eq!(rep.duration, "2.01s");
    let ps = processes(&rep);
    assert_eq!(ps.len(), 2);
    assert_eq!((ps[0].name.as_str(), ps[0].pid), ("Foo", 4012));
}

// Go: TestParseHeaviestRankedAndThreadHeadersExcluded.
#[test]
fn parse_heaviest_ranked_and_thread_headers_excluded() {
    let rep = parse(SAMPLE_REPORT);
    let foo = &processes(&rep)[0];
    assert!(!foo.heaviest.is_empty());
    for f in &foo.heaviest {
        assert!(!f.symbol.is_empty() && !is_thread_header(&f.symbol), "thread header leaked: {:?}", f.symbol);
    }
    assert_eq!(foo.heaviest[0].samples, 201, "{:?}", foo.heaviest[0]);
    assert!(foo.heaviest.iter().any(|f| f.symbol == "-[Renderer draw:]" && f.samples == 150), "{:?}", foo.heaviest);
}

// Go: TestParseStripsControlBytes.
#[test]
fn parse_strips_control_bytes() {
    let rep = parse("Process:          Ev\x1b[31mil [7]\n  9  Thread_1\n    9  bad\x07sym + 1 (X + 1) [0x1]\n");
    let ps = processes(&rep);
    assert_eq!(ps.len(), 1);
    assert!(!ps[0].name.contains('\x1b'), "{:?}", ps[0].name);
    for f in &ps[0].heaviest {
        assert!(!f.symbol.contains('\x07'), "{:?}", f.symbol);
    }
}

// Go: TestParseEmptyReport.
#[test]
fn parse_empty_report() {
    let rep = parse("");
    assert!(processes(&rep).is_empty());
    // Go's nil slice: `null`.
    assert_eq!(gojson::to_vec(&rep).expect("json"), b"{\"processes\":null}");
}

// Go: TestFrameSymbolStripping.
#[test]
fn frame_symbol_stripping() {
    for (input, want) in [
        ("main + 128 (Foo + 4096) [0x104a01000]", "main"),
        ("-[Renderer draw:] + 44 (Foo + 8192) [0x1]", "-[Renderer draw:]"),
        ("poll + 10 (libsystem_kernel.dylib + 20) [0x1]", "poll"),
        ("symbol_without_qualifiers", "symbol_without_qualifiers"),
    ] {
        assert_eq!(frame_symbol(input), want, "{input}");
    }
}

const IMAGES_REPORT: &str = "Date/Time:        2026-11-20 10:15:02.118 -0800
OS Version:       macOS 15.1 (Build 24B83)
Architecture:     arm64e
Duration:         2.01s
Steps:            201

Process:          Foo [4012]
UUID:             8A2D1D4C-5E6F-3A2B-9C0D-1E2F3A4B5C6D
Path:             /Applications/Foo.app/Contents/MacOS/Foo
Identifier:       com.example.foo
Version:          2.3 (230)
Architecture:     arm64
Footprint:        41.2 MB
Num samples:      201 (1-201)

  Thread 0x1a2b    DispatchQueue \"com.apple.main-thread\"(1)    201 samples (1-201)    priority 46 (base 46)
  201  start + 6076 (dyld + 27544) [0x1a2b06b98]
    201  main + 128 (Foo + 4224) [0x104a01080]
      150  -[Renderer draw:] + 44 (Foo + 8236) [0x104a0202c]
        150  CGContextFillRects + 12 (CoreGraphics + 100) [0x1b0000064]
      51  ??? [0x2c0001234]

  Binary Images:
           0x104a00000 -        0x104a0ffff  com.example.foo 2.3 (230)          <8A2D1D4C-5E6F-3A2B-9C0D-1E2F3A4B5C6D>  /Applications/Foo.app/Contents/MacOS/Foo
           0x1a2b00000 -                ???  dyld 1231.3 (1231.3)               <B1C2D3E4-F5A6-3B7C-8D9E-0F1A2B3C4D5E>  /usr/lib/dyld
           0x1b0000000 -        0x1b05fffff  com.apple.CoreGraphics 2.0 (1856)  <C2D3E4F5-A6B7-3C8D-9E0F-1A2B3C4D5E6F>  /System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics

Process:          bar [55]
Path:             /usr/bin/bar

  Thread 0x3c4d    40 samples (1-40)    priority 31 (base 31)
  40  poll + 10 (libsystem_kernel.dylib + 20) [0x1c0000014]

  Binary Images:
           0x1c0000000 -        0x1c003ffff  libsystem_kernel.dylib (11215.41.3) <D3E4F5A6-B7C8-3D9E-0F1A-2B3C4D5E6F70>  /usr/lib/system/libsystem_kernel.dylib
";

fn heaviest_by_symbol(p: &ProcessReport) -> HashMap<String, Frame> {
    p.heaviest.iter().map(|f| (f.symbol.clone(), f.clone())).collect()
}

fn loc(image: &str, path: &str, uuid: &str, arch: &str, base: &str, off: &str, addr: &str) -> Location {
    Location {
        image: image.into(),
        image_path: path.into(),
        image_uuid: uuid.into(),
        arch: arch.into(),
        image_base: base.into(),
        image_offset: off.into(),
        address: addr.into(),
    }
}

// Go: TestParseFrameImages.
#[test]
fn parse_frame_images() {
    let rep = parse(IMAGES_REPORT);
    let ps = processes(&rep);
    assert_eq!(ps.len(), 2);
    let foo = heaviest_by_symbol(&ps[0]);
    let want = [
        (
            "main",
            loc(
                "Foo",
                "/Applications/Foo.app/Contents/MacOS/Foo",
                "8A2D1D4C-5E6F-3A2B-9C0D-1E2F3A4B5C6D",
                "arm64",
                "0x104a00000",
                "0x1080",
                "0x104a01080",
            ),
        ),
        ("start", loc("dyld", "/usr/lib/dyld", "B1C2D3E4-F5A6-3B7C-8D9E-0F1A2B3C4D5E", "arm64", "0x1a2b00000", "0x6b98", "0x1a2b06b98")),
        (
            "CGContextFillRects",
            loc(
                "CoreGraphics",
                "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics",
                "C2D3E4F5-A6B7-3C8D-9E0F-1A2B3C4D5E6F",
                "arm64",
                "0x1b0000000",
                "0x64",
                "0x1b0000064",
            ),
        ),
    ];
    for (sym, w) in want {
        assert_eq!(foo[sym].location, w, "{sym}");
    }
    // 0x2c0001234 lies past CoreGraphics' end, the last image.
    assert!(foo["???"].location.is_zero(), "{:?}", foo["???"]);
    // The second process's images are its own, and it falls back to the report's architecture.
    let poll = &heaviest_by_symbol(&ps[1])["poll"];
    assert_eq!(
        (poll.location.image_offset.as_str(), poll.location.arch.as_str(), poll.location.image.as_str()),
        ("0x14", "arm64e", "libsystem_kernel.dylib")
    );
}

// Go: TestParseUnknownFramesOmitFields.
#[test]
fn parse_unknown_frames_omit_fields() {
    let f = Frame { symbol: "x".into(), samples: 1, location: Location::default() };
    assert_eq!(gojson::to_vec(&f).expect("json"), br#"{"symbol":"x","samples":1}"#);
}

// Go: TestParseLegacyJSONByteIdentical.
#[test]
fn parse_legacy_json_byte_identical() {
    let mut got = gojson::to_vec_indent(&parse(SAMPLE_REPORT)).expect("json");
    got.push(b'\n');
    assert_eq!(String::from_utf8(got).expect("utf8"), LEGACY_GOLDEN);
}

#[test]
fn located_frames_inline_the_location_after_samples() {
    let rep = parse(IMAGES_REPORT);
    let json = String::from_utf8(gojson::to_vec(&processes(&rep)[1].heaviest[0]).expect("json")).expect("utf8");
    assert_eq!(
        json,
        r#"{"symbol":"poll","samples":40,"image":"libsystem_kernel.dylib","image_path":"/usr/lib/system/libsystem_kernel.dylib","image_uuid":"D3E4F5A6-B7C8-3D9E-0F1A-2B3C4D5E6F70","arch":"arm64e","image_base":"0x1c0000000","image_offset":"0x14","address":"0x1c0000014"}"#
    );
}

#[test]
fn the_first_duration_wins_and_a_larger_repeat_replaces_a_symbol() {
    let rep = parse("Duration: 1s\nDuration: 9s\nProcess: P [1]\n  5  f [0x10]\n  9  f\n  7  f [0x20]\n");
    assert_eq!(rep.duration, "1s");
    let f = &processes(&rep)[0].heaviest[0];
    assert_eq!((f.symbol.as_str(), f.samples), ("f", 9));
}
