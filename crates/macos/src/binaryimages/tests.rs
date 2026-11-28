use super::*;

fn img(name: &str, path: &str, uuid: &str, start: u64, end: u64) -> Image {
    Image { name: name.into(), path: path.into(), uuid: uuid.into(), start, end }
}

// Go: TestParseLine.
#[test]
fn parse_line_table() {
    let cases = [
        (
            "       0x18e0b2000 -        0x18f4f6fff  com.apple.AppKit (6.9 - 2487.20.107) <0b4a1d3e-5c6f-3a2b-9c0d-1e2f3a4b5c6d> /System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
            img(
                "AppKit",
                "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
                "0B4A1D3E-5C6F-3A2B-9C0D-1E2F3A4B5C6D",
                0x18e0b2000,
                0x18f4f6fff,
            ),
        ),
        (
            "       0x104f00000 -        0x104f0ffff +com.example.Helper (1.0 - 1) <11111111-2222-3333-4444-555555555555> /Applications/Example.app/Contents/MacOS/Helper Tool",
            img(
                "Helper Tool",
                "/Applications/Example.app/Contents/MacOS/Helper Tool",
                "11111111-2222-3333-4444-555555555555",
                0x104f00000,
                0x104f0ffff,
            ),
        ),
        (
            "           0x1a2b00000 -                ???  dyld 1231.3 (1231.3)               <B1C2D3E4-F5A6-3B7C-8D9E-0F1A2B3C4D5E>  /usr/lib/dyld",
            img("dyld", "/usr/lib/dyld", "B1C2D3E4-F5A6-3B7C-8D9E-0F1A2B3C4D5E", 0x1a2b00000, 0),
        ),
        (
            "   *0xfffffe0007004000 - 0xfffffe0007c0ffff  kernel.release.t8103 (11215.41.3) <D3E4F5A6-B7C8-3D9E-0F1A-2B3C4D5E6F70>",
            img("kernel.release.t8103", "", "D3E4F5A6-B7C8-3D9E-0F1A-2B3C4D5E6F70", 0xfffffe0007004000, 0xfffffe0007c0ffff),
        ),
    ];
    for (line, want) in cases {
        assert_eq!(parse_line(line), Some(want), "{line}");
    }
    for bad in
        ["", "Binary Images:", "  100 main  (in App) + 1  [0x1]", "0x2000 - 0x1000 backwards <11111111-2222-3333-4444-555555555555> /x"]
    {
        assert_eq!(parse_line(bad), None, "{bad}");
    }
}

// Go: TestLookup.
#[test]
fn lookup_table() {
    let table =
        Table::new(&[img("b", "/b", "", 0x3000, 0), img("a", "/a", "U", 0x1000, 0x1fff), img("c", "/c", "", 0x5000, 0x5fff)], "X86-64");
    let cases: [(u64, &str, &str); 7] = [
        (0x1000, "a", "0x0"),
        (0x1fff, "a", "0xfff"),
        (0x2000, "", ""),
        (0x0fff, "", ""),
        (0x4abc, "b", "0x1abc"),
        (0x5010, "c", "0x10"),
        (0x6000, "", ""),
    ];
    for (addr, image, offset) in cases {
        let loc = table.lookup(addr);
        assert_eq!(loc.is_some(), !image.is_empty(), "{addr:#x}");
        let loc = loc.unwrap_or_default();
        assert_eq!((loc.image.as_str(), loc.image_offset.as_str()), (image, offset), "{addr:#x}");
    }
    let want = Location {
        image: "a".into(),
        image_path: "/a".into(),
        image_uuid: "U".into(),
        arch: "x86_64".into(),
        image_base: "0x1000".into(),
        image_offset: "0x10".into(),
        address: "0x1010".into(),
    };
    assert_eq!(table.lookup(0x1010), Some(want));
    let empty = Table::default();
    assert!(empty.lookup(1).is_none() && empty.is_empty());
}

// Go: TestLookupFrame.
#[test]
fn lookup_frame() {
    let table = Table::new(&[img("Foo", "/Foo", "", 0x104a00000, 0x104afffff)], "arm64e");
    let loc = table.lookup_frame("main + 128 (Foo + 4096) [0x104a01000]").expect("frame");
    assert_eq!((loc.image_offset.as_str(), loc.arch.as_str()), ("0x1000", "arm64e"));
    assert!(table.lookup_frame("Thread_1   DispatchQueue_1").is_none());
}

// Go: TestFromReport.
#[test]
fn from_report_stops_at_the_first_non_image_line() {
    let report = "Process:         X [1]\nCode Type:       ARM64\n\nCall graph:\n    1 main  (in X) + 1  [0x1010]\n\nBinary Images:\n       0x1000 -        0x1fff  X (1.0) <11111111-2222-3333-4444-555555555555> /x/X\n\nSome trailer\n       0x9000 -        0x9fff  late <11111111-2222-3333-4444-555555555556> /late\n";
    let table = from_report(report);
    assert_eq!(table.len(), 1);
    let loc = table.lookup(0x1010).expect("lookup");
    assert_eq!((loc.arch.as_str(), loc.image.as_str()), ("arm64", "X"));
    assert_eq!(from_report("no images").len(), 0);
}

// Go: TestNormalizeArch.
#[test]
fn normalize_arch_table() {
    for (input, want) in [("ARM64", "arm64"), ("arm64e", "arm64e"), ("X86-64", "x86_64"), ("x86_64h", "x86_64h"), ("???", ""), ("", "")] {
        assert_eq!(normalize_arch(input), want, "{input}");
    }
}

#[test]
fn location_json_omits_empty_fields() {
    assert!(Location::default().is_zero());
    let loc = Location { image_offset: "0x1".into(), ..Location::default() };
    assert_eq!(String::from_utf8(gojson::to_vec(&loc).expect("json")).expect("utf8"), r#"{"image_offset":"0x1"}"#);
}
