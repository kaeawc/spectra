//! A YAML node tree with line numbers (the part of `gopkg.in/yaml.v3`'s `yaml.Node` and its
//! `Decode` the rule and profile loaders use), built from saphyr-parser events.

use std::collections::HashMap;

use saphyr_parser::{Event, Parser, ScalarStyle};

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Kind {
    /// A scalar and its resolved short tag (`!!str`, `!!int`, `!!null`, ...).
    Scalar(String, &'static str),
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Node {
    pub(crate) kind: Kind,
    /// 1-based, as yaml.v3's `Node.Line`.
    pub(crate) line: usize,
}

impl Node {
    pub(crate) fn is_map(&self) -> bool {
        matches!(self.kind, Kind::Map(_))
    }

    /// The value of a scalar key.
    pub(crate) fn scalar(&self) -> Option<&str> {
        match &self.kind {
            Kind::Scalar(v, _) => Some(v),
            _ => None,
        }
    }

    pub(crate) fn pairs(&self) -> &[(Node, Node)] {
        match &self.kind {
            Kind::Map(p) => p,
            _ => &[],
        }
    }

    fn short_tag(&self) -> &'static str {
        match &self.kind {
            Kind::Scalar(_, tag) => tag,
            Kind::Seq(_) => "!!seq",
            Kind::Map(_) => "!!map",
        }
    }

    /// yaml.v3's type-error text for decoding this node into `target`.
    fn type_error(&self, target: &str) -> String {
        let value = match &self.kind {
            Kind::Scalar(v, _) if v.chars().count() > 10 => format!(" `{}...`", v.chars().take(7).collect::<String>()),
            Kind::Scalar(v, _) => format!(" `{v}`"),
            _ => String::new(),
        };
        format!("line {}: cannot unmarshal {}{value} into {target}", self.line, self.short_tag())
    }

    /// Decodes into a Go `string`: any scalar's text, `""` for null.
    pub(crate) fn decode_string(&self, errs: &mut Vec<String>) -> String {
        match &self.kind {
            Kind::Scalar(_, "!!null") => String::new(),
            Kind::Scalar(v, _) => v.clone(),
            _ => {
                errs.push(self.type_error("string"));
                String::new()
            }
        }
    }

    /// Decodes into a Go `[]string`.
    pub(crate) fn decode_strings(&self, errs: &mut Vec<String>) -> Vec<String> {
        match &self.kind {
            Kind::Scalar(_, "!!null") => Vec::new(),
            Kind::Seq(items) => items.iter().map(|i| i.decode_string(errs)).collect(),
            _ => {
                errs.push(self.type_error("[]string"));
                Vec::new()
            }
        }
    }
}

/// yaml.v3's duplicate-key check, run before a mapping is decoded into a struct: one error per
/// later repeat of a key.
pub(crate) fn duplicate_keys(node: &Node) -> Vec<String> {
    let pairs = node.pairs();
    let mut errs = Vec::new();
    for (i, (ki, _)) in pairs.iter().enumerate() {
        for (kj, _) in &pairs[i + 1..] {
            if let (Kind::Scalar(a, _), Kind::Scalar(b, _)) = (&ki.kind, &kj.kind)
                && a == b
            {
                errs.push(format!("line {}: mapping key {} already defined at line {}", kj.line, super::gofmt::quote(b), ki.line));
            }
        }
    }
    errs
}

/// yaml.v3's message for a struct decode that collected type errors.
pub(crate) fn unmarshal_errors(errs: &[String]) -> String {
    format!("yaml: unmarshal errors:\n  {}", errs.join("\n  "))
}

/// Resolves a plain scalar's tag the way yaml.v3 does for the forms rule files meet.
fn resolve_plain(v: &str) -> &'static str {
    match v {
        "" | "~" | "null" | "Null" | "NULL" => return "!!null",
        "true" | "True" | "TRUE" | "false" | "False" | "FALSE" => return "!!bool",
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" | "-.inf" | "-.Inf" | "-.INF" | ".nan" | ".NaN" | ".NAN" => {
            return "!!float";
        }
        _ => {}
    }
    let digits = v.strip_prefix(['+', '-']).unwrap_or(v).replace('_', "");
    let is_int = !digits.is_empty()
        && (digits.bytes().all(|c| c.is_ascii_digit())
            || digits.strip_prefix("0x").is_some_and(|h| !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit()))
            || digits.strip_prefix("0o").is_some_and(|o| !o.is_empty() && o.bytes().all(|c| (b'0'..=b'7').contains(&c)))
            || digits.strip_prefix("0b").is_some_and(|b| !b.is_empty() && b.bytes().all(|c| c == b'0' || c == b'1')));
    if is_int {
        return "!!int";
    }
    if digits.parse::<f64>().is_ok() && digits.bytes().any(|c| c.is_ascii_digit()) && !digits.contains(['i', 'n', 'N', 'I']) {
        return "!!float";
    }
    "!!str"
}

fn scalar_tag(value: &str, style: ScalarStyle, tag: Option<&saphyr_parser::Tag>) -> &'static str {
    if let Some(t) = tag
        && t.handle == "tag:yaml.org,2002:"
    {
        return match t.suffix.as_str() {
            "str" => "!!str",
            "int" => "!!int",
            "float" => "!!float",
            "bool" => "!!bool",
            "null" => "!!null",
            "binary" => "!!binary",
            _ => "!!str",
        };
    }
    match style {
        ScalarStyle::Plain => resolve_plain(value),
        _ => "!!str",
    }
}

enum Frame {
    Seq(Vec<Node>, usize, usize),
    Map(Vec<(Node, Node)>, Option<Node>, usize, usize),
}

/// Parses the first document (Go's `yaml.NewDecoder(...).Decode(&root)`): its root node, or
/// `None` for an empty stream. The error is yaml.v3-shaped: `yaml: line N: <problem>`.
pub(crate) fn parse(text: &str) -> Result<Option<Node>, String> {
    let mut anchors: HashMap<usize, Node> = HashMap::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Node> = None;
    for ev in Parser::new_from_str(text) {
        let (event, span) = ev.map_err(|e| format!("yaml: line {}: {}", e.marker().line(), e.info()))?;
        let line = span.start.line();
        let finished = match event {
            Event::Scalar(value, style, anchor, tag) => {
                let tag = scalar_tag(&value, style, tag.as_deref());
                Some((Node { kind: Kind::Scalar(value.into_owned(), tag), line }, anchor))
            }
            Event::Alias(id) => match anchors.get(&id) {
                Some(n) => Some((n.clone(), 0)),
                None => return Err(format!("yaml: line {line}: unknown anchor referenced")),
            },
            Event::SequenceStart(anchor, _) => {
                stack.push(Frame::Seq(Vec::new(), anchor, line));
                None
            }
            Event::MappingStart(anchor, _) => {
                stack.push(Frame::Map(Vec::new(), None, anchor, line));
                None
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Frame::Seq(items, anchor, l)) => Some((Node { kind: Kind::Seq(items), line: l }, anchor)),
                _ => None,
            },
            Event::MappingEnd => match stack.pop() {
                Some(Frame::Map(pairs, _, anchor, l)) => Some((Node { kind: Kind::Map(pairs), line: l }, anchor)),
                _ => None,
            },
            Event::DocumentEnd => {
                if root.is_some() {
                    break;
                }
                None
            }
            _ => None,
        };
        let Some((node, anchor)) = finished else { continue };
        if anchor != 0 {
            anchors.insert(anchor, node.clone());
        }
        match stack.last_mut() {
            Some(Frame::Seq(items, ..)) => items.push(node),
            Some(Frame::Map(pairs, key, ..)) => match key.take() {
                Some(k) => pairs.push((k, node)),
                None => *key = Some(node),
            },
            None => {
                root = Some(node);
            }
        }
    }
    Ok(root)
}
