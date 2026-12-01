//! A native `sample(1)` call graph folded into stacks, and the self-contained SVG flamegraph
//! drawn from them (Go's `internal/flamegraph`). Pure text work, so it runs on any host.
//!
//! The SVG is bytes, not a `String`: Go clips a long label at a byte offset, which can split a
//! multi-byte character, and the file must carry the same bytes.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use spectra_base::gojson;

use crate::binaryimages::{self, Location};

/// One collapsed stack (root to leaf) and its self sample count (Go's `Folded`).
/// `frame_details` is parallel to `frames`, present only when the report's Binary Images
/// section placed at least one frame in a known image.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Folded {
    pub frames: Vec<String>,
    pub count: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub frame_details: Vec<Location>,
}

/// Where `sample`'s call tree starts.
const CALL_GRAPH_START: &str = "Call graph:";

// Go's `\s`, `\S` and `\d` are ASCII; the regex crate's are Unicode, so they are spelled out.
/// An indented `<count> <symbol...>` call-graph line. A branching thread's indentation carries
/// `+`, `!`, `:` and `|` tree characters, so the indent run includes them.
static FRAME_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([\t\n\f\r +!:|]+)([0-9]+)[\t\n\f\r ]+(.*[^\t\n\f\r ])[\t\n\f\r ]*$").expect("frame line pattern"));
static OFFSET_TAIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\t\n\f\r ]+\+[\t\n\f\r ]+[0-9]+$").expect("offset pattern"));

/// One entry on the ancestry stack while folding.
struct FoldNode {
    indent: usize,
    sym: String,
    loc: Location,
    count: i64,
    child_sum: i64,
}

/// Go's `strconv.Atoi` on a run of ASCII digits, its error ignored: an out-of-range count is
/// clamped to the largest int, as Go returns it.
pub(crate) fn atoi_digits(s: &str) -> i64 {
    s.parse().unwrap_or(i64::MAX)
}

/// Go's `Fold`: a `sample` report's call graph as folded stacks whose weight is each frame's self
/// time (its sample count minus its children's).
pub fn fold(sample_output: &str) -> Vec<Folded> {
    let mut folded = Vec::new();
    let mut stack: Vec<FoldNode> = Vec::new();
    let images = binaryimages::from_report(sample_output);
    let pop = |stack: &mut Vec<FoldNode>, folded: &mut Vec<Folded>| {
        let self_count = {
            let n = stack.last().expect("non-empty stack");
            n.count.wrapping_sub(n.child_sum)
        };
        if self_count > 0 {
            folded.push(fold_stack(stack, self_count));
        }
        let n = stack.pop().expect("non-empty stack");
        if let Some(parent) = stack.last_mut() {
            parent.child_sum = parent.child_sum.wrapping_add(n.count);
        }
    };
    let mut in_graph = false;
    for line in sample_output.split('\n') {
        if !in_graph {
            if line.trim().starts_with(CALL_GRAPH_START) {
                in_graph = true;
            }
            continue;
        }
        let Some(m) = FRAME_LINE.captures(line) else {
            // The call graph ends at the first non-frame line after it started.
            if !line.trim().is_empty() {
                break;
            }
            continue;
        };
        let indent = m[1].len();
        let count = atoi_digits(&m[2]);
        let sym = clean_symbol(&m[3]);
        while stack.last().is_some_and(|n| n.indent >= indent) {
            pop(&mut stack, &mut folded);
        }
        let loc = images.lookup_frame(&m[3]).unwrap_or_default();
        stack.push(FoldNode { indent, sym, loc, count, child_sum: 0 });
    }
    while !stack.is_empty() {
        pop(&mut stack, &mut folded);
    }
    folded
}

/// Go's `foldStack`: the symbols root to leaf and, when any is known, the locations.
fn fold_stack(stack: &[FoldNode], count: i64) -> Folded {
    let frames = stack.iter().map(|n| n.sym.clone()).collect();
    let known = stack.iter().any(|n| !n.loc.is_zero());
    let frame_details = if known { stack.iter().map(|n| n.loc.clone()).collect() } else { Vec::new() };
    Folded { frames, count, frame_details }
}

/// Go's `cleanSymbol`: a call-graph frame's text reduced to a bare symbol name.
pub fn clean_symbol(s: &str) -> String {
    let mut s = s;
    if let Some(i) = s.find("  (in ") {
        s = &s[..i];
    } else if let Some(i) = s.find(" (in ") {
        s = &s[..i];
    } else if let Some(i) = s.find("   ") {
        // A thread header line ("Thread_123   DispatchQueue..."): keep the first column.
        s = &s[..i];
    }
    if let Some(i) = s.find("  [") {
        s = &s[..i];
    }
    let s = OFFSET_TAIL.replace(s, "");
    sanitize(s.trim())
}

/// Go's `sanitize`: tabs become spaces, other control characters are dropped.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .filter_map(|r| match r {
            '\t' => Some(' '),
            r if (r as u32) < 0x20 || r == '\u{7f}' => None,
            r => Some(r),
        })
        .collect()
}

const SVG_WIDTH: i64 = 1200;
const ROW_HEIGHT: i64 = 16;
const PADDING: i64 = 12;
const MIN_LABEL_W: f64 = 40.0;

/// A merged flamegraph tree node.
struct Node {
    sym: String,
    count: i64,
    children: HashMap<String, usize>,
    order: Vec<String>,
}

/// The merged tree; index 0 is the synthetic root.
struct Tree {
    nodes: Vec<Node>,
}

impl Tree {
    fn new_node(&mut self, sym: &str) -> usize {
        self.nodes.push(Node { sym: sym.to_string(), count: 0, children: HashMap::new(), order: Vec::new() });
        self.nodes.len() - 1
    }

    fn child(&mut self, parent: usize, sym: &str) -> usize {
        if let Some(&c) = self.nodes[parent].children.get(sym) {
            return c;
        }
        let c = self.new_node(sym);
        let p = &mut self.nodes[parent];
        p.children.insert(sym.to_string(), c);
        p.order.push(sym.to_string());
        c
    }

    /// Go's `treeDepth`: the depth below `n`, the synthetic root not counted.
    fn depth(&self, n: usize) -> i64 {
        let deepest = self.nodes[n].children.values().map(|&c| self.depth(c)).max().unwrap_or(0);
        if self.nodes[n].sym == "root" { deepest } else { deepest + 1 }
    }

    /// Go's `sortedChildren`: heaviest first, ties by name.
    fn sorted_children(&self, n: usize) -> Vec<usize> {
        let node = &self.nodes[n];
        let mut c: Vec<usize> = node.order.iter().map(|s| node.children[s]).collect();
        c.sort_by(|&a, &b| {
            let (a, b) = (&self.nodes[a], &self.nodes[b]);
            b.count.cmp(&a.count).then_with(|| a.sym.cmp(&b.sym))
        });
        c
    }
}

/// What one render lays out against.
struct Layout {
    total: i64,
    height: i64,
}

/// Go's `RenderSVG`: a self-contained SVG flamegraph of `folded`. The same input always yields
/// the same bytes.
pub fn render_svg(folded: &[Folded], title: &str) -> Vec<u8> {
    let mut tree = Tree { nodes: Vec::new() };
    let root = tree.new_node("root");
    for f in folded {
        tree.nodes[root].count = tree.nodes[root].count.wrapping_add(f.count);
        let mut cur = root;
        for frame in &f.frames {
            let c = tree.child(cur, frame);
            tree.nodes[c].count = tree.nodes[c].count.wrapping_add(f.count);
            cur = c;
        }
    }
    if tree.nodes[root].count == 0 {
        tree.nodes[root].count = 1; // avoid dividing by zero on an empty graph
    }
    let depth = tree.depth(root);
    let height = depth * ROW_HEIGHT + 2 * PADDING + ROW_HEIGHT;
    let mut b = Vec::new();
    b.extend_from_slice(
        format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_WIDTH}" height="{height}" viewBox="0 0 {SVG_WIDTH} {height}" font-family="Menlo,Consolas,monospace" font-size="11">"#
        )
        .as_bytes(),
    );
    b.extend_from_slice(format!(r##"<rect width="{SVG_WIDTH}" height="{height}" fill="#ffffff"/>"##).as_bytes());
    b.extend_from_slice(format!(r##"<text x="{PADDING}" y="{}" font-size="13" fill="#111">"##, PADDING + 2).as_bytes());
    b.extend_from_slice(&escape_xml(title.as_bytes()));
    b.extend_from_slice(b"</text>");
    let usable = (SVG_WIDTH - 2 * PADDING) as f64;
    let layout = Layout { total: tree.nodes[root].count, height };
    // The synthetic root's children form the bottom row (depth 0).
    render_row(&mut b, &tree, root, PADDING as f64, usable, 0, &layout);
    b.extend_from_slice(b"</svg>");
    b
}

/// Go's `renderRow`: a node's children left to right, widths proportional to their sample
/// counts, then their children; depth grows upward from the bottom.
fn render_row(b: &mut Vec<u8>, tree: &Tree, parent: usize, x: f64, width: f64, depth: i64, layout: &Layout) {
    if tree.nodes[parent].order.is_empty() {
        return;
    }
    let mut child_x = x;
    for c in tree.sorted_children(parent) {
        let w = width * tree.nodes[c].count as f64 / tree.nodes[parent].count as f64;
        let y = (layout.height - PADDING) as f64 - (depth + 1) as f64 * ROW_HEIGHT as f64;
        draw_frame(b, &tree.nodes[c], child_x, y, w, layout.total);
        render_row(b, tree, c, child_x, w, depth + 1, layout);
        child_x += w;
    }
}

/// Go's `drawFrame`.
fn draw_frame(b: &mut Vec<u8>, n: &Node, x: f64, y: f64, w: f64, total: i64) {
    if w < 0.4 {
        return; // too thin to see
    }
    let pct = 100.0 * n.count as f64 / total as f64;
    let y = y as i64;
    b.extend_from_slice(b"<g><title>");
    b.extend_from_slice(&escape_xml(n.sym.as_bytes()));
    b.extend_from_slice(
        format!(
            r##" ({} samples, {pct:.1}%)</title><rect x="{x:.2}" y="{y}" width="{w:.2}" height="{}" fill="{}" stroke="#ffffff" stroke-width="0.5"/>"##,
            n.count,
            ROW_HEIGHT - 1,
            warm_color(&n.sym)
        )
        .as_bytes(),
    );
    if w >= MIN_LABEL_W {
        b.extend_from_slice(format!(r##"<text x="{:.2}" y="{}" fill="#000">"##, x + 2.0, y + ROW_HEIGHT - 4).as_bytes());
        b.extend_from_slice(&escape_xml(&clip(n.sym.as_bytes(), (w / 6.0) as i64)));
        b.extend_from_slice(b"</text>");
    }
    b.extend_from_slice(b"</g>");
}

/// Go's `warmColor`: a stable flamegraph-style warm color from the symbol's FNV-1a hash.
pub fn warm_color(sym: &str) -> String {
    let v = fnv32a(sym.as_bytes());
    let r = 205 + v % 50;
    let g = (v >> 8) % 230;
    let bl = (v >> 16) % 55;
    format!("#{r:02x}{g:02x}{bl:02x}")
}

/// 32-bit FNV-1a (Go's `hash/fnv.New32a`).
fn fnv32a(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |h, &c| (h ^ u32::from(c)).wrapping_mul(0x0100_0193))
}

/// Go's `clip`: `s` cut to `n` bytes, the last replaced by an ellipsis. The cut is at a byte, as
/// Go's slice is, so it can split a character.
fn clip(s: &[u8], n: i64) -> Vec<u8> {
    if n < 1 {
        return Vec::new();
    }
    let n = usize::try_from(n).unwrap_or(usize::MAX);
    if s.len() <= n {
        return s.to_vec();
    }
    if n <= 1 {
        return s[..n].to_vec();
    }
    let mut out = s[..n - 1].to_vec();
    out.extend_from_slice("…".as_bytes());
    out
}

/// Go's `escapeXML`: `&`, `<`, `>` and `"` as entities.
fn escape_xml(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &c in s {
        match c {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'"' => out.extend_from_slice(b"&quot;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests;
