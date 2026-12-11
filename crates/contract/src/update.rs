//! `SPECTRA_CONTRACT_UPDATE=1`: re-record the cases a run differs from.
//!
//! With the variable set, [`crate::Case::check`] writes Rust's output over the layer it compared
//! (`expected.stdout`, `expected.stderr` or `expected.exit`) instead of failing, and prints the
//! change as a line diff on stderr. A case that refers to the MCP surface or to section cases
//! keeps its placeholders (see [`crate::sections`]); a listed known divergence is left alone. It
//! is refused when `CI` is set: the cases are reviewed in the PR that re-records them, never
//! blessed by a build.

use spectra_base::env::{Env, SystemEnv};

pub const VAR: &str = "SPECTRA_CONTRACT_UPDATE";

/// True when `env` asks for re-recording. Panics when it does under CI.
pub fn requested(env: &dyn Env) -> bool {
    let on = env.var(VAR).is_some_and(|v| !v.is_empty() && v != "0");
    assert!(!(on && env.var("CI").is_some_and(|v| !v.is_empty())), "{VAR} re-records cases; it is refused in CI");
    on
}

/// [`requested`] for the process environment, read once.
pub fn enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| requested(&SystemEnv))
}

/// The most changed lines [`diff`] prints before summarising the rest.
const SHOWN: usize = 200;
/// Above this many cells, [`diff`] shows the changed middle as one removal and one addition
/// rather than aligning it.
const ALIGN_LIMIT: usize = 4_000_000;

/// A line diff of `want` to `got`: `-` and `+` lines under `@@ -<line> +<line>` headers.
pub fn diff(want: &[u8], got: &[u8]) -> String {
    let want = String::from_utf8_lossy(want);
    let got = String::from_utf8_lossy(got);
    let (a, b): (Vec<&str>, Vec<&str>) = (want.split_inclusive('\n').collect(), got.split_inclusive('\n').collect());
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let tail = a[head..].iter().rev().zip(b[head..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (a_mid, b_mid) = (&a[head..a.len() - tail], &b[head..b.len() - tail]);
    let ops = if a_mid.len().saturating_mul(b_mid.len()) > ALIGN_LIMIT { replace_all(a_mid, b_mid) } else { align(a_mid, b_mid) };
    render(&ops, head)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op<'a> {
    Same,
    Del(&'a str),
    Add(&'a str),
}

fn replace_all<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<Op<'a>> {
    a.iter().map(|l| Op::Del(l)).chain(b.iter().map(|l| Op::Add(l))).collect()
}

/// Longest-common-subsequence alignment of two line lists.
fn align<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<Op<'a>> {
    let w = b.len() + 1;
    let mut lcs = vec![0u32; (a.len() + 1) * w];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i * w + j] = if a[i] == b[j] { lcs[(i + 1) * w + j + 1] + 1 } else { lcs[(i + 1) * w + j].max(lcs[i * w + j + 1]) };
        }
    }
    let (mut i, mut j, mut ops) = (0, 0, Vec::with_capacity(a.len() + b.len()));
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            ops.push(Op::Same);
            (i, j) = (i + 1, j + 1);
        } else if i < a.len() && (j == b.len() || lcs[(i + 1) * w + j] >= lcs[i * w + j + 1]) {
            ops.push(Op::Del(a[i]));
            i += 1;
        } else {
            ops.push(Op::Add(b[j]));
            j += 1;
        }
    }
    ops
}

fn render(ops: &[Op], head: usize) -> String {
    let (mut out, mut shown, mut hidden) = (String::new(), 0, 0);
    let (mut line_a, mut line_b, mut in_hunk) = (head + 1, head + 1, false);
    for op in ops {
        let (sign, text) = match op {
            Op::Same => {
                (line_a, line_b, in_hunk) = (line_a + 1, line_b + 1, false);
                continue;
            }
            Op::Del(t) => ('-', *t),
            Op::Add(t) => ('+', *t),
        };
        if shown == SHOWN {
            hidden += 1;
            continue;
        }
        if !in_hunk {
            out.push_str(&format!("@@ -{line_a} +{line_b}\n"));
            in_hunk = true;
        }
        out.push(sign);
        out.push_str(text.strip_suffix('\n').unwrap_or(text));
        out.push('\n');
        shown += 1;
        if sign == '-' { line_a += 1 } else { line_b += 1 }
    }
    if hidden > 0 {
        out.push_str(&format!("... {hidden} more changed lines\n"));
    }
    out
}

#[cfg(test)]
mod tests;
