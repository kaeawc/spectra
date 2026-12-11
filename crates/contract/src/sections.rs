//! Section goldens: one collector's output, one file.
//!
//! An aggregate case (a whole snapshot) writes the JSON string `"$section:<kind>/<name>"` in its
//! `expected.stdout` where one top-level value goes, and [`expand`] puts back the named case's
//! `expected.stdout` there. That golden holds the value as `MarshalIndent(v, "", "  ")` prints it
//! at the top level; the placeholder's surroundings say how to lay it out:
//!
//! - indented (`  "processes": "$section:..."` on its own line): re-indented to that line's depth;
//! - inside an indented document carried as a JSON string (`\"processes\": \"$section:...\"`,
//!   an MCP tool's `text`): re-indented, then escaped as a string's contents;
//! - anywhere else: compact, as `Marshal` prints it.
//!
//! So a collector change re-records its own section case, and the aggregates that show it stay
//! as they are. [`tokenize`] is the reverse, for `SPECTRA_CONTRACT_UPDATE` (see [`crate::update`]).

use std::path::Path;

use spectra_base::fs::{Fs, OsFs};

const MARK: &str = "$section:";

/// How a placeholder's value is laid out.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Layout {
    Indented(String),
    Escaped(String),
    Compact,
}

/// One placeholder in an `expected.stdout`.
#[derive(Debug)]
struct Slot {
    /// The placeholder, quotes (and their escapes) included.
    span: std::ops::Range<usize>,
    /// `<kind>/<name>` of the section case.
    from: String,
    layout: Layout,
    /// The key and separator before the placeholder (`"processes": `), which [`tokenize`] looks
    /// for so a value equal to another (`{}`) can't be taken for it.
    anchor: String,
}

/// True when `raw` refers to a section case.
pub(crate) fn refers(raw: &str) -> bool {
    raw.contains(MARK)
}

fn slots(raw: &str) -> Vec<Slot> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = raw[from..].find(MARK) {
        let at = from + i;
        let slot = slot_at(raw, at).unwrap_or_else(|e| panic!("{MARK} placeholder at byte {at}: {e}"));
        from = slot.span.end;
        out.push(slot);
    }
    out
}

fn slot_at(raw: &str, mark: usize) -> Result<Slot, String> {
    let escaped = raw[..mark].ends_with("\\\"");
    let quote = if escaped { "\\\"" } else { "\"" };
    let start = mark - quote.len();
    let name_end = raw[mark + MARK.len()..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.')))
        .map_or(raw.len(), |n| mark + MARK.len() + n);
    if !raw[name_end..].starts_with(quote) {
        return Err("unterminated".into());
    }
    let from = raw[mark + MARK.len()..name_end].to_string();
    let anchor = anchor_before(&raw[..start], quote).ok_or("no key before it")?;
    Ok(Slot { span: start..name_end + quote.len(), from, layout: layout_at(raw, start, escaped), anchor })
}

/// `"key": ` (or `\"key\": `, or `"key":`) right before `before`'s end.
fn anchor_before(before: &str, quote: &str) -> Option<String> {
    let sep = before.len() - before.trim_end_matches([' ', ':']).len();
    let key_end = before.len() - sep;
    let body = before[..key_end].strip_suffix(quote)?;
    let open = body.rfind(quote)?;
    Some(before[open..].to_string())
}

fn layout_at(raw: &str, start: usize, escaped: bool) -> Layout {
    let line = &raw[raw[..start].rfind('\n').map_or(0, |n| n + 1)..start];
    if escaped {
        if let Some(n) = line.rfind("\\n") {
            return Layout::Escaped(leading_spaces(&line[n + 2..]));
        }
        return Layout::Compact;
    }
    let indent = leading_spaces(line);
    if line[indent.len()..].starts_with('"') && !line.contains(['{', '[', ',']) { Layout::Indented(indent) } else { Layout::Compact }
}

fn leading_spaces(s: &str) -> String {
    s.chars().take_while(|c| *c == ' ').collect()
}

/// The section golden laid out for `layout`.
fn render(golden: &str, layout: &Layout) -> String {
    let golden = golden.strip_suffix('\n').unwrap_or(golden);
    match layout {
        Layout::Indented(indent) => golden.replace('\n', &format!("\n{indent}")),
        Layout::Escaped(indent) => {
            let quoted = spectra_base::gojson::to_vec(&golden.replace('\n', &format!("\n{indent}"))).expect("string encodes");
            let quoted = String::from_utf8(quoted).expect("utf8");
            quoted[1..quoted.len() - 1].to_string()
        }
        Layout::Compact => compact(golden),
    }
}

/// Indented JSON without the indentation: Go's `Indent` only adds whitespace between tokens.
fn compact(indented: &str) -> String {
    let (mut out, mut in_string, mut escape) = (String::with_capacity(indented.len()), false, false);
    for c in indented.chars() {
        if in_string {
            in_string = escape || c != '"';
            escape = !escape && c == '\\';
        } else if c == '"' {
            in_string = true;
        } else if c.is_ascii_whitespace() {
            continue;
        }
        out.push(c);
    }
    out
}

fn golden(cases: &Path, from: &str) -> String {
    let path = cases.join(from).join("expected.stdout");
    let raw = OsFs.read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    String::from_utf8(raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `raw` with every placeholder replaced by its section case's golden; `cases` is the
/// `contract/cases` directory the names are under.
pub(crate) fn expand(raw: &str, cases: &Path) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last = 0;
    for slot in slots(raw) {
        out.push_str(&raw[last..slot.span.start]);
        out.push_str(&render(&golden(cases, &slot.from), &slot.layout));
        last = slot.span.end;
    }
    out.push_str(&raw[last..]);
    out
}

/// The reverse of [`expand`]: `got` with each section that `old` (the recorded `expected.stdout`)
/// refers to put back as its placeholder, in order. `Err` names the first section `got` doesn't
/// show as its golden has it, which happens when that section's case hasn't been re-recorded yet.
pub(crate) fn tokenize(got: &str, old: &str, cases: &Path) -> Result<String, String> {
    let mut out = String::with_capacity(got.len());
    let mut last = 0;
    for slot in slots(old) {
        let value = render(&golden(cases, &slot.from), &slot.layout);
        let needle = format!("{}{value}", slot.anchor);
        let at = got[last..]
            .find(&needle)
            .ok_or_else(|| format!("output doesn't hold {} as its golden has it: re-record that case first, then run again", slot.from))?;
        let value_start = last + at + slot.anchor.len();
        out.push_str(&got[last..value_start]);
        out.push_str(&old[slot.span.clone()]);
        last = value_start + value.len();
    }
    out.push_str(&got[last..]);
    Ok(out)
}

/// The value of top-level `key` in an indented JSON object, laid out as a section golden (the
/// top level, a trailing newline).
pub fn section_of(indented: &[u8], key: &str) -> Result<Vec<u8>, String> {
    let fields: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_slice(indented).map_err(|e| format!("not a JSON object: {e}"))?;
    let value = fields.get(key).ok_or_else(|| format!("no top-level {key:?}"))?;
    let mut out = value.get().replace("\n  ", "\n").into_bytes();
    out.push(b'\n');
    Ok(out)
}

#[cfg(test)]
mod tests;
