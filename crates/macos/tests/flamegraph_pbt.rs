//! flamegraph: fold a sample(1) call graph built from a tree model; the SVG is deterministic,
//! balanced and escapes the title; symbol cleaning and colors stay in their ranges.

use spectra_macos::flamegraph::{self, Folded};
use tear_pbt::prelude::*;

#[derive(Clone, Debug)]
struct Node {
    sym: &'static str,
    own: i64,
    kids: Vec<Node>,
}

fn sym() -> Gen<&'static str> {
    gens::constant_from(["main", "start", "work_1", "$s4Foo3baryyF", "-[NSApp run]", "CFRunLoopRun"])
}

fn level(inner: Gen<Node>) -> Gen<Node> {
    gens::tuple((sym(), gens::i64_range(0..=5), gens::vec(inner, 0..=2))).map(|(sym, own, kids)| Node { sym, own, kids })
}

fn node(depth: u32) -> Gen<Node> {
    let mut g = level(gens::constant(leaf()));
    for _ in 0..depth {
        g = level(g);
    }
    g
}

fn leaf() -> Node {
    Node { sym: "leaf", own: 1, kids: Vec::new() }
}

fn total(n: &Node) -> i64 {
    n.own + n.kids.iter().map(total).sum::<i64>()
}

fn emit(n: &Node, depth: usize, out: &mut String) {
    out.push_str(&format!("{}{} {} (in libfoo.dylib) + 12\n", " ".repeat(4 + depth * 2), total(n), n.sym));
    n.kids.iter().for_each(|k| emit(k, depth + 1, out));
}

fn collect(n: &Node, path: &mut Vec<String>, out: &mut Vec<(Vec<String>, i64)>) {
    path.push(n.sym.to_string());
    if n.own > 0 {
        out.push((path.clone(), n.own));
    }
    n.kids.iter().for_each(|k| collect(k, path, out));
    path.pop();
}

#[tear_pbt::test]
fn fold_recovers_self_counts_of_the_tree() {
    property(gens::vec(node(3), 1..=3), |cx, roots| {
        // A thread's nodes only fold under one root: render each root as its own call graph.
        for root in roots {
            let mut text = String::from("Sampling process\n\nCall graph:\n");
            emit(&root, 0, &mut text);
            text.push_str("\nTotal number in stack (recursive counted multiple, when >=5):\n");
            let mut got: Vec<(Vec<String>, i64)> = flamegraph::fold(&text).into_iter().map(|f| (f.frames, f.count)).collect();
            let mut want = Vec::new();
            collect(&root, &mut Vec::new(), &mut want);
            got.sort();
            want.sort();
            cx.collect(if want.len() > 1 { "several stacks" } else { "few stacks" });
            prop_assert_eq!(got.clone(), want, "{text}");
            prop_assert_eq!(got.iter().map(|g| g.1).sum::<i64>(), total(&root));
        }
    })
    .check();
}

fn folded() -> Gen<Folded> {
    gens::tuple((gens::vec(gens::string().max_len(6), 0..=4), gens::i64_range(i64::MIN..=i64::MAX))).map(|(frames, count)| Folded {
        frames,
        count,
        frame_details: Vec::new(),
    })
}

fn tagged(svg: &[u8], tag: &str) -> usize {
    String::from_utf8_lossy(svg).matches(tag).count()
}

#[tear_pbt::test]
fn svg_is_deterministic_balanced_and_escaped() {
    property(
        (gens::vec(folded(), 0..=6), gens::string_of(gens::constant_from(['a', '<', '>', '&', '"', '\u{e9}']), 0..=6)),
        |_cx, (fs, title)| {
            let svg = flamegraph::render_svg(&fs, &title);
            prop_assert_eq!(&svg, &flamegraph::render_svg(&fs, &title));
            prop_assert!(svg.starts_with(b"<svg ") && svg.ends_with(b"</svg>"));
            prop_assert_eq!(tagged(&svg, "<g>"), tagged(&svg, "</g>"));
            prop_assert_eq!(tagged(&svg, "<title>"), tagged(&svg, "</title>"));
            // The title is the first text element; its content never carries a raw markup character.
            let s = String::from_utf8_lossy(&svg);
            let start = s.find("fill=\"#111\">").expect("title text") + "fill=\"#111\">".len();
            let body = &s[start..s[start..].find("</text>").map(|i| start + i).expect("closed")];
            prop_assert!(
                !body.contains(['<', '>', '"'])
                    && !body.replace("&amp;", "").replace("&lt;", "").replace("&gt;", "").replace("&quot;", "").contains('&'),
                "{body}"
            );
        },
    )
    .check();
}

#[tear_pbt::test]
fn warm_color_stays_warm_and_stable() {
    property(gens::string().max_len(10), |_cx, s| {
        let c = flamegraph::warm_color(&s);
        prop_assert_eq!(c.clone(), flamegraph::warm_color(&s));
        prop_assert!(c.len() == 7 && c.starts_with('#'), "{c}");
        let r = u8::from_str_radix(&c[1..3], 16).expect("hex");
        prop_assert!(r >= 205, "{c}");
        prop_assert!(u8::from_str_radix(&c[5..7], 16).expect("hex") < 55, "{c}");
    })
    .check();
}

#[tear_pbt::test]
fn clean_symbol_never_leaves_controls_or_decorations() {
    property(
        gens::string_of(gens::constant_from(['a', 'b', ' ', '\t', '\u{1}', '(', ')', '[', ']', '+', '0', '7', 'i', 'n', '\u{e9}']), 0..=16),
        |_cx, s| {
            let c = flamegraph::clean_symbol(&s);
            prop_assert!(c.chars().all(|ch| ch >= ' ' && ch != '\u{7f}'), "{c:?}");
            prop_assert!(!c.contains(" (in ") && !c.contains('\t'), "{s:?} -> {c:?}");
            prop_assert!(c.len() <= s.len() + s.matches('\t').count(), "{s:?} -> {c:?}");
        },
    )
    .check();
}

#[tear_pbt::test]
fn fold_soup_never_panics() {
    let words = [
        "Call graph:",
        "    5 main  (in x) + 1",
        "      !  3 foo",
        "  : 9999999999999999999999 big",
        "+ ! | 2 deep",
        "",
        "Total number",
        "0 zero",
        "[0x10]",
    ];
    property(gens::vec(gens::constant_from(words), 0..=10).map(|l| l.join("\n")), |_cx, text| {
        for f in flamegraph::fold(&text) {
            prop_assert!(f.count > 0 && !f.frames.is_empty());
        }
    })
    .check();
}
