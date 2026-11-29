use std::collections::HashMap;

use super::*;

// A small call graph: main splits into two leaves with different self time, plus main has some
// self time of its own.
const SAMPLE_GRAPH: &str = "Analysis of sampling ...

Call graph:
    100 Thread_1   DispatchQueue_1: main-thread  (serial)
      100 start  (in dyld) + 10  [0x1]
        100 main  (in App) + 20  [0x2]
          60 work  (in App) + 4  [0x3]
          30 idle  (in App) + 8  [0x4]

Total number in stack:
      100 something else
";

fn by_leaf(folded: Vec<Folded>) -> HashMap<String, Folded> {
    folded.into_iter().map(|f| (f.frames.last().cloned().unwrap_or_default(), f)).collect()
}

fn svg_text(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).expect("utf8 svg")
}

// Go: TestFoldSelfCounts.
#[test]
fn fold_self_counts() {
    let leaves = by_leaf(fold(SAMPLE_GRAPH));
    assert_eq!(leaves["work"].count, 60);
    assert_eq!(leaves["idle"].count, 30);
    assert_eq!(leaves["main"].count, 10, "100 - 60 - 30");
    assert_eq!(leaves["work"].frames.join(";"), "Thread_1;start;main;work");
}

// Go: TestFoldIgnoresNonGraph.
#[test]
fn fold_ignores_non_graph() {
    assert!(fold("no call graph here\njust text\n").is_empty());
}

// Go: TestCleanSymbol.
#[test]
fn clean_symbol_table() {
    for (input, want) in [
        ("main  (in App) + 20  [0x2]", "main"),
        ("start  (in dyld) + 6076  [0x19037eb98]", "start"),
        ("???  (in zsh)  load address 0x1 + 0x2  [0x3]", "???"),
        ("Thread_75376767   DispatchQueue_1: com.apple.main-thread", "Thread_75376767"),
    ] {
        assert_eq!(clean_symbol(input), want, "{input}");
    }
}

// Go: TestRenderSVGDeterministicAndSafe.
#[test]
fn render_svg_deterministic_and_safe() {
    let folded = fold(SAMPLE_GRAPH);
    let a = svg_text(&render_svg(&folded, "t"));
    assert_eq!(a, svg_text(&render_svg(&folded, "t")), "not deterministic");
    assert!(a.starts_with("<svg") && a.contains("</svg>"));
    assert!(a.contains("<title>work (60 samples"), "{a}");
    for bad in ["href", "src=", "<script", "<image", "url(", "<foreignObject"] {
        assert!(!a.contains(bad), "SVG contains {bad:?}");
    }
}

// Go: TestRenderSVGEscapesXML.
#[test]
fn render_svg_escapes_xml() {
    let folded = [Folded { frames: vec!["a<b>&\"c".into()], count: 5, frame_details: Vec::new() }];
    let svg = svg_text(&render_svg(&folded, "x"));
    assert!(!svg.contains("<b>"), "{svg}");
    assert!(svg.contains("a&lt;b&gt;&amp;&quot;c"), "{svg}");
}

// `sample`'s tree-drawing indentation for a branching thread: spaces plus +, ! and :.
const REAL_BRANCH_GRAPH: &str = "Analysis of sampling ...

Call graph:
    100 Thread_1   DispatchQueue_1: com.apple.main-thread  (serial)
    + 60 main.workerA  (in burn) + 92  [0x1]
    + ! 60 hashLoop  (in burn) + 10  [0x2]
    + 40 main.workerB  (in burn) + 80  [0x3]
    +   40 sortLoop  (in burn) + 8  [0x4]
    100 Thread_2
    + 100 runtime.usleep  (in burn) + 20  [0x5]
    + ! 100 __semwait_signal  (in libsystem_kernel.dylib) + 8  [0x6]

Total number in stack:
      100 something
";

// Go: TestFoldBranchingSampleFormat.
#[test]
fn fold_branching_sample_format() {
    let folded = fold(REAL_BRANCH_GRAPH);
    assert!(folded.len() >= 3, "{folded:?}");
    let leaves = by_leaf(folded);
    assert_eq!((leaves["hashLoop"].count, leaves["hashLoop"].frames.join(";")), (60, "Thread_1;main.workerA;hashLoop".into()));
    assert_eq!((leaves["sortLoop"].count, leaves["sortLoop"].frames.join(";")), (40, "Thread_1;main.workerB;sortLoop".into()));
    assert_eq!((leaves["__semwait_signal"].count, leaves["__semwait_signal"].frames[0].as_str()), (100, "Thread_2"));
}

const IMAGES_SECTION: &str = "
Binary Images:
       0x100000000 -        0x100003fff +com.example.App (1.0 - 1) <11111111-2222-3333-4444-555555555555> /Applications/App.app/Contents/MacOS/App
";

const GRAPH_WITH_ADDRS: &str = "Code Type:       X86-64

Call graph:
    100 Thread_1   DispatchQueue_1: main-thread  (serial)
      100 start  (in dyld) + 10  [0x7ff800001000]
        100 main  (in App) + 20  [0x100001000]
          60 work  (in App) + 4  [0x100002010]

Total number in stack:
      100 something else
";

// Go: TestFoldFrameDetails.
#[test]
fn fold_frame_details() {
    let leaves = by_leaf(fold(&format!("{GRAPH_WITH_ADDRS}{IMAGES_SECTION}")));
    let work = &leaves["work"];
    assert_eq!(work.frame_details.len(), 4, "{:?}", work.frame_details);
    assert!(work.frame_details[0].is_zero() && work.frame_details[1].is_zero(), "{:?}", &work.frame_details[..2]);
    let d = &work.frame_details[3];
    assert_eq!(
        d,
        &Location {
            image: "App".into(),
            image_path: "/Applications/App.app/Contents/MacOS/App".into(),
            image_uuid: "11111111-2222-3333-4444-555555555555".into(),
            arch: "x86_64".into(),
            image_base: "0x100000000".into(),
            image_offset: "0x2010".into(),
            address: "0x100002010".into(),
        }
    );
    assert_eq!(leaves["main"].frame_details[2].image_offset, "0x1000");
}

// Go: TestFoldWithoutImagesHasNoDetails.
#[test]
fn fold_without_images_has_no_details() {
    for f in fold(GRAPH_WITH_ADDRS) {
        assert!(f.frame_details.is_empty(), "{f:?}");
    }
}

// Go: TestRenderSVGIgnoresFrameDetails.
#[test]
fn render_svg_ignores_frame_details() {
    let with = render_svg(&fold(&format!("{GRAPH_WITH_ADDRS}{IMAGES_SECTION}")), "t");
    assert_eq!(with, render_svg(&fold(GRAPH_WITH_ADDRS), "t"));
    assert!(svg_text(&with).contains("<title>work (60 samples"));
}

#[test]
fn render_svg_matches_go_bytes() {
    // Go's RenderSVG(Fold(sampleGraph), "t"), byte for byte.
    let want = concat!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="104" viewBox="0 0 1200 104" font-family="Menlo,Consolas,monospace" font-size="11">"##,
        r##"<rect width="1200" height="104" fill="#ffffff"/><text x="12" y="14" font-size="13" fill="#111">t</text>"##,
    );
    let got = svg_text(&render_svg(&fold(SAMPLE_GRAPH), "t"));
    assert!(got.starts_with(want), "{got}");
    assert!(got.contains(r#"<rect x="12.00" y="76" width="1176.00" height="15""#), "{got}");
    assert!(got.contains(r#"<rect x="12.00" y="28" width="705.60" height="15""#), "{got}");
    assert!(got.contains(r##"<text x="719.60" y="40" fill="#000">idle</text>"##), "{got}");
}

#[test]
fn clip_cuts_bytes_like_go() {
    assert_eq!(clip(b"abcdef", 0), b"");
    assert_eq!(clip(b"abcdef", 6), b"abcdef");
    assert_eq!(clip(b"abcdef", 1), b"a");
    assert_eq!(clip(b"abcdef", 4), "abc…".as_bytes());
    // A cut inside a multi-byte character keeps the partial bytes, as Go's s[:n-1] does.
    assert_eq!(clip("é日本".as_bytes(), 4), ["é".as_bytes(), &"日".as_bytes()[..1], "…".as_bytes()].concat());
}

#[test]
fn warm_color_is_fnv32a() {
    // fnv32a("") is the offset basis 0x811c9dc5.
    assert_eq!(fnv32a(b""), 0x811c_9dc5);
    assert_eq!(fnv32a(b"a"), 0xe40c_292c);
    let v = 0xe40c_292cu32;
    assert_eq!(warm_color("a"), format!("#{:02x}{:02x}{:02x}", 205 + v % 50, (v >> 8) % 230, (v >> 16) % 55));
}

#[test]
fn counts_out_of_range_clamp_like_atoi() {
    assert_eq!(atoi_digits("99999999999999999999"), i64::MAX);
    assert_eq!(atoi_digits("0000000000000000000007"), 7);
}

#[test]
fn sanitize_drops_control_bytes() {
    assert_eq!(sanitize("a\tb\x1b[31mc\x7f"), "a b[31mc");
}
