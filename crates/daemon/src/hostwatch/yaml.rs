//! A small YAML tree for `watch.yml` (the part of `gopkg.in/yaml.v3`'s decode the host-watch
//! config meets), built from saphyr-parser events. Scalars keep their text and whether they were
//! plain, which is what yaml.v3 resolves types from.

use std::collections::HashMap;

use saphyr_parser::{Event, Parser, ScalarStyle};

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Kind {
    /// A scalar's text and whether it was written plain (unquoted).
    Scalar(String, bool),
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Node {
    pub(super) kind: Kind,
    /// 1-based, as yaml.v3's `Node.Line`.
    pub(super) line: usize,
}

impl Node {
    /// Whether this is a plain `null`, `~` or empty scalar.
    pub(super) fn is_null(&self) -> bool {
        matches!(&self.kind, Kind::Scalar(v, true) if matches!(v.as_str(), "" | "~" | "null" | "Null" | "NULL"))
    }

    pub(super) fn scalar(&self) -> Option<&str> {
        match &self.kind {
            Kind::Scalar(v, _) => Some(v),
            _ => None,
        }
    }
}

enum Frame {
    Seq(Vec<Node>, usize, usize),
    Map(Vec<(Node, Node)>, Option<Node>, usize, usize),
}

/// Parses the first document: its root node, or `None` for an empty stream (which yaml.v3's
/// `Decode` reports as `EOF`). The error is yaml.v3-shaped: `yaml: line N: <problem>`.
pub(super) fn parse(text: &str) -> Result<Option<Node>, String> {
    let mut anchors: HashMap<usize, Node> = HashMap::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Node> = None;
    for ev in Parser::new_from_str(text) {
        let (event, span) = ev.map_err(|e| format!("yaml: line {}: {}", e.marker().line(), e.info()))?;
        let line = span.start.line();
        let finished = match event {
            Event::Scalar(value, style, anchor, _) => {
                Some((Node { kind: Kind::Scalar(value.into_owned(), style == ScalarStyle::Plain), line }, anchor))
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
            Event::DocumentEnd if root.is_some() => break,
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
            None => root = Some(node),
        }
    }
    Ok(root)
}
