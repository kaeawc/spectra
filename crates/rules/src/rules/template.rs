//! The subset of Go's `text/template` (with `Option("missingkey=zero")`) that YAML rule
//! messages, fixes and subjects use (orchestrator decision 3): text, `{{ }}` actions with trim
//! markers, comments, field chains, `if`/`else`/`else if`/`end`, `with`, `range` over lists (and
//! maps, by sorted key), pipes and parentheses, string/number/bool literals, and the functions
//! `printf`, `len`, `index`, `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `and`, `or`, `not`. A missing map
//! key reads as nil, and printing nil prints Go's `<no value>`.
//!
//! Any other construct (variables, `define`/`template`/`block`, `break`/`continue`, other
//! built-in functions) is a parse error that names it.

use std::collections::BTreeMap;

use super::data::Data;
use super::printf::sprintf;

#[derive(Clone, Debug, PartialEq)]
enum Arg {
    /// `.` or `.a.b`.
    Field(Vec<String>),
    /// A parenthesized pipeline, optionally followed by a field chain: `(index .m "k").name`.
    Sub(Box<Pipeline>, Vec<String>),
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Nil,
    Func(String),
}

#[derive(Clone, Debug, PartialEq)]
struct Command {
    args: Vec<Arg>,
}

#[derive(Clone, Debug, PartialEq)]
struct Pipeline {
    cmds: Vec<Command>,
}

#[derive(Clone, Debug, PartialEq)]
enum Node {
    Text(String),
    Action(Pipeline),
    If(Pipeline, Vec<Node>, Vec<Node>),
    With(Pipeline, Vec<Node>, Vec<Node>),
    Range(Pipeline, Vec<Node>, Vec<Node>),
}

/// A parsed template.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Template {
    nodes: Vec<Node>,
}

const FUNCS: [&str; 12] = ["printf", "len", "index", "eq", "ne", "lt", "le", "gt", "ge", "and", "or", "not"];
const GO_ONLY_FUNCS: [&str; 7] = ["html", "js", "urlquery", "print", "println", "call", "slice"];

/// One lexed piece: text, or an action's inner source with its starting line.
enum Piece {
    Text(String),
    Action(String, usize),
}

fn lex(src: &str, name: &str) -> Result<Vec<Piece>, String> {
    let mut pieces = Vec::new();
    let mut rest = src;
    let mut line = 1;
    let mut trim_next = false;
    while !rest.is_empty() {
        let Some(open) = rest.find("{{") else {
            push_text(&mut pieces, rest, trim_next, false);
            break;
        };
        let after = &rest[open + 2..];
        let left_trim = after.starts_with("- ") || after.starts_with("-\t") || after.starts_with("-\n") || after.starts_with("-\r");
        push_text(&mut pieces, &rest[..open], trim_next, left_trim);
        line += rest[..open].matches('\n').count();
        let inner_start = if left_trim { &after[2..] } else { after };
        let (inner, consumed, right_trim) = find_close(inner_start).ok_or_else(|| format!("template: {name}:{line}: unclosed action"))?;
        let inner = inner.to_string();
        let action_line = line;
        line += inner.matches('\n').count();
        let skipped = if left_trim { 2 } else { 0 };
        rest = &after[skipped + consumed..];
        trim_next = right_trim;
        pieces.push(Piece::Action(inner, action_line));
    }
    Ok(pieces)
}

fn push_text(pieces: &mut Vec<Piece>, text: &str, trim_left: bool, trim_right: bool) {
    let mut t = text;
    if trim_left {
        t = t.trim_start_matches([' ', '\t', '\r', '\n']);
    }
    if trim_right {
        t = t.trim_end_matches([' ', '\t', '\r', '\n']);
    }
    if !t.is_empty() {
        pieces.push(Piece::Text(t.to_string()));
    }
}

/// The action's text up to `}}` (outside quotes), how much was consumed, and whether it ends
/// with the ` -}}` trim marker.
fn find_close(s: &str) -> Option<(&str, usize, bool)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == b'\\' && q != b'`' {
                    i += 1;
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if c == b'"' || c == b'`' || c == b'\'' {
                    quote = Some(c);
                } else if s[i..].starts_with("}}") {
                    let inner = &s[..i];
                    let trimmed = inner.strip_suffix(" -").or_else(|| inner.strip_suffix("\t-")).or_else(|| inner.strip_suffix("\n-"));
                    return Some(match trimmed {
                        Some(t) => (t, i + 2, true),
                        None => (inner, i + 2, false),
                    });
                } else if s[i..].starts_with("/*") {
                    let end = s[i + 2..].find("*/")?;
                    i += end + 4;
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Dot,
    Field(String),
    /// A field written right after another field or a `)`, with no space: `.a.b`, `(x).b`.
    Chain(String),
    Ident(String),
    Str(String),
    Num(String),
    Char(i64),
    LParen,
    RParen,
    Pipe,
    Var(String),
    Assign,
}

fn tokenize(src: &str, name: &str, line: usize) -> Result<Vec<Tok>, String> {
    let err = |m: String| format!("template: {name}:{line}: {m}");
    let chars: Vec<char> = src.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        let joined = i > 0 && !chars[i - 1].is_whitespace() && matches!(toks.last(), Some(Tok::Field(_) | Tok::Chain(_) | Tok::RParen));
        let (tok, next) = next_token(&chars, i, joined).map_err(err)?;
        toks.push(tok);
        i = next;
    }
    Ok(toks)
}

/// The end of the identifier characters starting at `i`.
fn word_end(chars: &[char], mut i: usize) -> usize {
    while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
        i += 1;
    }
    i
}

/// The token at `chars[i]` and the index after it.
fn next_token(chars: &[char], i: usize, joined: bool) -> Result<(Tok, usize), String> {
    let c = chars[i];
    let text = |a: usize, b: usize| chars[a..b].iter().collect::<String>();
    Ok(match c {
        '(' => (Tok::LParen, i + 1),
        ')' => (Tok::RParen, i + 1),
        '|' => (Tok::Pipe, i + 1),
        ',' | ':' | '=' => (Tok::Assign, if c == ':' && chars.get(i + 1) == Some(&'=') { i + 2 } else { i + 1 }),
        '.' if chars.get(i + 1).is_some_and(|n| n.is_alphanumeric() || *n == '_') => {
            let end = word_end(chars, i + 1);
            let name = text(i + 1, end);
            (if joined { Tok::Chain(name) } else { Tok::Field(name) }, end)
        }
        '.' => (Tok::Dot, i + 1),
        '$' => {
            let end = word_end(chars, i + 1);
            (Tok::Var(text(i, end)), end)
        }
        '"' => {
            let (s, n) = unquote_interpreted(&chars[i..]).ok_or("unterminated quoted string")?;
            (Tok::Str(s), i + n)
        }
        '`' => {
            let end = chars[i + 1..].iter().position(|c| *c == '`').ok_or("unterminated raw quoted string")?;
            (Tok::Str(text(i + 1, i + 1 + end)), i + end + 2)
        }
        '\'' => {
            let (s, n) = unquote_interpreted(&chars[i..]).ok_or("unterminated character constant")?;
            let mut it = s.chars();
            match (it.next(), it.next()) {
                (Some(ch), None) => (Tok::Char(i64::from(u32::from(ch))), i + n),
                _ => return Err(format!("malformed character constant: {}", text(i, i + n))),
            }
        }
        c if c.is_ascii_digit() || ((c == '-' || c == '+') && chars.get(i + 1).is_some_and(char::is_ascii_digit)) => {
            let mut end = i + 1;
            while end < chars.len() && (chars[end].is_ascii_alphanumeric() || matches!(chars[end], '.' | '_' | '+' | '-')) {
                if matches!(chars[end], '+' | '-') && !matches!(chars[end - 1], 'e' | 'E' | 'p' | 'P') {
                    break;
                }
                end += 1;
            }
            (Tok::Num(text(i, end)), end)
        }
        c if c.is_alphabetic() || c == '_' => {
            let end = word_end(chars, i);
            (Tok::Ident(text(i, end)), end)
        }
        other => return Err(format!("unexpected {} in command", super::gofmt::quote(&other.to_string()))),
    })
}

/// A Go interpreted string or rune literal starting at `chars[0]`: its value and length.
fn unquote_interpreted(chars: &[char]) -> Option<(String, usize)> {
    let q = chars[0];
    let mut out = String::new();
    let mut i = 1;
    while i < chars.len() {
        let c = chars[i];
        if c == q {
            return Some((out, i + 1));
        }
        if c == '\n' {
            return None;
        }
        if c == '\\' {
            i += 1;
            let e = *chars.get(i)?;
            match e {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'a' => out.push('\u{7}'),
                'b' => out.push('\u{8}'),
                'f' => out.push('\u{c}'),
                'v' => out.push('\u{b}'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                'x' | 'u' | 'U' => {
                    let n = match e {
                        'x' => 2,
                        'u' => 4,
                        _ => 8,
                    };
                    let hex: String = chars.get(i + 1..i + 1 + n)?.iter().collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                    i += n;
                }
                '0'..='7' => {
                    let oct: String = chars.get(i..i + 3)?.iter().collect();
                    out.push(char::from_u32(u32::from_str_radix(&oct, 8).ok()?)?);
                    i += 2;
                }
                _ => return None,
            }
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    None
}

struct Parser<'a> {
    name: &'a str,
    pieces: Vec<Piece>,
    pos: usize,
    /// The template's last line, where Go reports an unexpected EOF.
    last_line: usize,
}

enum Block {
    End,
    Else(Option<Pipeline>),
}

impl Parser<'_> {
    fn err(&self, line: usize, msg: &str) -> String {
        format!("template: {}:{line}: {msg}", self.name)
    }

    /// Nodes up to `{{end}}`/`{{else}}` (`nested`) or the end of input.
    fn nodes(&mut self, nested: Option<&str>) -> Result<(Vec<Node>, Option<Block>), String> {
        let mut out = Vec::new();
        while self.pos < self.pieces.len() {
            let piece = std::mem::replace(&mut self.pieces[self.pos], Piece::Text(String::new()));
            self.pos += 1;
            let (src, line) = match piece {
                Piece::Text(t) => {
                    out.push(Node::Text(t));
                    continue;
                }
                Piece::Action(src, line) => (src, line),
            };
            let trimmed = src.trim();
            if trimmed.starts_with("/*") {
                if !trimmed.ends_with("*/") {
                    return Err(self.err(line, "unclosed comment"));
                }
                continue;
            }
            let toks = tokenize(trimmed, self.name, line)?;
            let keyword = match toks.first() {
                Some(Tok::Ident(k)) => k.as_str(),
                _ => "",
            };
            match keyword {
                "end" => {
                    if nested.is_none() {
                        return Err(self.err(line, "unexpected {{end}}"));
                    }
                    return Ok((out, Some(Block::End)));
                }
                "else" => {
                    if nested.is_none() {
                        return Err(self.err(line, "unexpected {{else}}"));
                    }
                    let rest = &toks[1..];
                    return match rest.first() {
                        None => Ok((out, Some(Block::Else(None)))),
                        Some(Tok::Ident(k)) if k == "if" => Ok((out, Some(Block::Else(Some(self.pipeline(&rest[1..], line, "if")?))))),
                        Some(Tok::Ident(k)) if k == "with" => Err(self.err(line, "{{else with}} is not supported by this build")),
                        _ => Err(self.err(line, "unexpected token after else")),
                    };
                }
                "if" | "with" | "range" => {
                    let pipe = self.pipeline(&toks[1..], line, keyword)?;
                    let node = self.block(keyword, pipe, line)?;
                    out.push(node);
                }
                "define" | "template" | "block" | "break" | "continue" => {
                    return Err(self.err(line, &format!("{{{{{keyword}}}}} is not supported by this build")));
                }
                _ => out.push(Node::Action(self.pipeline(&toks, line, "command")?)),
            }
        }
        if nested.is_some() {
            return Err(self.err(self.last_line, "unexpected EOF"));
        }
        Ok((out, None))
    }

    fn block(&mut self, keyword: &str, pipe: Pipeline, line: usize) -> Result<Node, String> {
        let (body, end) = self.nodes(Some(keyword))?;
        let else_body = match end {
            Some(Block::End) => Vec::new(),
            Some(Block::Else(None)) => match self.nodes(Some(keyword))? {
                (b, Some(Block::End)) => b,
                _ => return Err(self.err(line, &format!("expected end; found else in {keyword}"))),
            },
            Some(Block::Else(Some(cond))) => {
                if keyword != "if" {
                    return Err(self.err(line, "{{else if}} after with or range is not supported by this build"));
                }
                vec![self.block("if", cond, line)?]
            }
            None => return Err(self.err(line, &format!("unexpected EOF in {keyword}"))),
        };
        Ok(match keyword {
            "if" => Node::If(pipe, body, else_body),
            "with" => Node::With(pipe, body, else_body),
            _ => Node::Range(pipe, body, else_body),
        })
    }

    fn pipeline(&self, toks: &[Tok], line: usize, ctx: &str) -> Result<Pipeline, String> {
        if toks.iter().any(|t| matches!(t, Tok::Var(_) | Tok::Assign)) {
            return Err(self.err(line, "template variables ($x) are not supported by this build"));
        }
        if toks.is_empty() {
            return Err(self.err(line, &format!("missing value for {ctx}")));
        }
        let mut pos = 0;
        let pipe = self.parse_pipe(toks, &mut pos, line)?;
        if pos < toks.len() {
            return Err(self.err(line, &format!("unexpected {:?} in operand", toks[pos])));
        }
        Ok(pipe)
    }

    fn parse_pipe(&self, toks: &[Tok], pos: &mut usize, line: usize) -> Result<Pipeline, String> {
        let mut cmds = Vec::new();
        loop {
            let mut args = Vec::new();
            while *pos < toks.len() && !matches!(toks[*pos], Tok::Pipe | Tok::RParen) {
                args.push(self.parse_arg(toks, pos, line)?);
            }
            if args.is_empty() {
                return Err(self.err(line, "missing command"));
            }
            if args.len() > 1 && !matches!(args[0], Arg::Func(_)) {
                return Err(self.err(line, &format!("can't give argument to non-function {}", describe(&args[0]))));
            }
            if matches!(args[0], Arg::Nil) {
                return Err(self.err(line, "nil is not a command"));
            }
            cmds.push(Command { args });
            if *pos < toks.len() && toks[*pos] == Tok::Pipe {
                *pos += 1;
                continue;
            }
            return Ok(Pipeline { cmds });
        }
    }

    fn fields(toks: &[Tok], pos: &mut usize) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(Tok::Chain(f)) = toks.get(*pos) {
            out.push(f.clone());
            *pos += 1;
        }
        out
    }

    fn parse_arg(&self, toks: &[Tok], pos: &mut usize, line: usize) -> Result<Arg, String> {
        let tok = toks[*pos].clone();
        *pos += 1;
        Ok(match tok {
            Tok::Dot => Arg::Field(Vec::new()),
            Tok::Field(f) => {
                let mut chain = vec![f];
                chain.extend(Self::fields(toks, pos));
                Arg::Field(chain)
            }
            Tok::Str(s) => Arg::Str(s),
            Tok::Char(c) => Arg::Int(c),
            Tok::Num(n) => parse_number(&n).ok_or_else(|| self.err(line, &format!("bad number syntax: {}", super::gofmt::quote(&n))))?,
            Tok::LParen => {
                let pipe = self.parse_pipe(toks, pos, line)?;
                if toks.get(*pos) != Some(&Tok::RParen) {
                    return Err(self.err(line, "unclosed left paren"));
                }
                *pos += 1;
                Arg::Sub(Box::new(pipe), Self::fields(toks, pos))
            }
            Tok::Ident(id) => match id.as_str() {
                "true" => Arg::Bool(true),
                "false" => Arg::Bool(false),
                "nil" => Arg::Nil,
                f if FUNCS.contains(&f) => Arg::Func(id),
                f if GO_ONLY_FUNCS.contains(&f) => {
                    return Err(self.err(line, &format!("function {} is not supported by this build", super::gofmt::quote(f))));
                }
                "if" | "else" | "end" | "with" | "range" | "define" | "template" | "block" | "break" | "continue" => {
                    return Err(self.err(line, &format!("unexpected <{id}> in command")));
                }
                _ => return Err(self.err(line, &format!("function {} not defined", super::gofmt::quote(&id)))),
            },
            Tok::RParen => return Err(self.err(line, "unexpected right paren")),
            Tok::Chain(f) => return Err(self.err(line, &format!("unexpected .{f} in operand"))),
            Tok::Pipe => return Err(self.err(line, "missing command")),
            Tok::Var(_) | Tok::Assign => return Err(self.err(line, "template variables ($x) are not supported by this build")),
        })
    }
}

fn describe(a: &Arg) -> String {
    match a {
        Arg::Field(f) if f.is_empty() => ".".into(),
        Arg::Field(f) => format!(".{}", f.join(".")),
        Arg::Str(s) => super::gofmt::quote(s),
        Arg::Int(n) => n.to_string(),
        Arg::Float(f) => super::gofmt::format_g(*f),
        Arg::Bool(b) => b.to_string(),
        Arg::Nil => "nil".into(),
        Arg::Func(f) => f.clone(),
        Arg::Sub(..) => "(...)".into(),
    }
}

/// A Go template number constant: an int when it is integral, else a float64.
fn parse_number(n: &str) -> Option<Arg> {
    let clean = n.replace('_', "");
    let (neg, body) = match clean.strip_prefix('-') {
        Some(b) => (true, b.to_string()),
        None => (false, clean.strip_prefix('+').unwrap_or(&clean).to_string()),
    };
    let radix = |p: &str, r: u32| -> Option<i64> {
        let v = i64::from_str_radix(body.strip_prefix(p).or_else(|| body.strip_prefix(&p.to_uppercase()))?, r).ok()?;
        Some(if neg { -v } else { v })
    };
    if let Some(v) = radix("0x", 16).or_else(|| radix("0o", 8)).or_else(|| radix("0b", 2)) {
        return Some(Arg::Int(v));
    }
    if let Ok(v) = body.parse::<i64>() {
        return Some(Arg::Int(if neg { -v } else { v }));
    }
    let f: f64 = body.parse().ok()?;
    let f = if neg { -f } else { f };
    if f.fract() == 0.0 && f.abs() < 9.2e18 && !body.contains(['.', 'e', 'E']) {
        return Some(Arg::Int(f as i64));
    }
    Some(Arg::Float(f))
}

impl Template {
    /// Go's `template.New(name).Option("missingkey=zero").Parse(src)`.
    pub(crate) fn parse(name: &str, src: &str) -> Result<Template, String> {
        let pieces = lex(src, name)?;
        let last_line = 1 + src.matches('\n').count();
        let mut p = Parser { name, pieces, pos: 0, last_line };
        let (nodes, _) = p.nodes(None)?;
        Ok(Template { nodes })
    }

    /// Go's `Execute`; `None` is an execution error (Go's renderer then prints "").
    pub(crate) fn execute(&self, data: &Data) -> Option<String> {
        let mut out = String::new();
        exec_nodes(&self.nodes, data, &mut out)?;
        Some(out)
    }
}

fn exec_nodes(nodes: &[Node], dot: &Data, out: &mut String) -> Option<()> {
    for node in nodes {
        match node {
            Node::Text(t) => out.push_str(t),
            Node::Action(p) => {
                let v = eval_pipeline(p, dot)?;
                match v {
                    Data::Null => out.push_str("<no value>"),
                    other => out.push_str(&other.go_v()?),
                }
            }
            Node::If(p, body, else_body) => {
                let v = eval_pipeline(p, dot)?;
                exec_nodes(if v.truthy() { body } else { else_body }, dot, out)?;
            }
            Node::With(p, body, else_body) => {
                let v = eval_pipeline(p, dot)?;
                if v.truthy() {
                    exec_nodes(body, &v, out)?;
                } else {
                    exec_nodes(else_body, dot, out)?;
                }
            }
            Node::Range(p, body, else_body) => {
                let v = eval_pipeline(p, dot)?;
                let items: Vec<Data> = match v {
                    Data::List(items, _) => items,
                    Data::Map(m, _) => m.into_values().collect(),
                    Data::Null => Vec::new(),
                    _ => return None,
                };
                if items.is_empty() {
                    exec_nodes(else_body, dot, out)?;
                }
                for item in &items {
                    exec_nodes(body, item, out)?;
                }
            }
        }
    }
    Some(())
}

fn eval_pipeline(p: &Pipeline, dot: &Data) -> Option<Data> {
    let mut last: Option<Data> = None;
    for cmd in &p.cmds {
        last = Some(eval_command(cmd, dot, last)?);
    }
    last
}

/// A missing key reads as the zero value of the map's element type (`missingkey=zero`): ""
/// for a `map[string]string`, nil for a `map[string]interface {}`.
fn map_get(mut m: BTreeMap<String, Data>, elem: &str, key: &str) -> Data {
    m.remove(key).unwrap_or_else(|| if elem == "string" { Data::String(String::new()) } else { Data::Null })
}

fn field_chain(mut v: Data, chain: &[String]) -> Option<Data> {
    for f in chain {
        v = match v {
            Data::Map(m, elem) => map_get(m, elem, f),
            // Go: "nil pointer evaluating interface {}.f", or a field of a non-map: errors.
            _ => return None,
        };
    }
    Some(v)
}

fn eval_arg(a: &Arg, dot: &Data) -> Option<Data> {
    match a {
        Arg::Field(chain) => field_chain(dot.clone(), chain),
        Arg::Sub(p, chain) => field_chain(eval_pipeline(p, dot)?, chain),
        Arg::Str(s) => Some(Data::str(s)),
        Arg::Int(n) => Some(Data::Int(*n)),
        Arg::Float(f) => Some(Data::Double(*f)),
        Arg::Bool(b) => Some(Data::Bool(*b)),
        Arg::Nil => Some(Data::Null),
        Arg::Func(f) => call(f, &[], dot, None),
    }
}

fn eval_command(cmd: &Command, dot: &Data, piped: Option<Data>) -> Option<Data> {
    match &cmd.args[0] {
        Arg::Func(f) => call(f, &cmd.args[1..], dot, piped),
        single => {
            // Go: a non-function command cannot take the piped value.
            if piped.is_some() {
                return None;
            }
            eval_arg(single, dot)
        }
    }
}

fn call(f: &str, args: &[Arg], dot: &Data, piped: Option<Data>) -> Option<Data> {
    if f == "and" || f == "or" {
        return and_or(f == "and", args, dot, piped);
    }
    let mut vals: Vec<Data> = args.iter().map(|a| eval_arg(a, dot)).collect::<Option<_>>()?;
    if let Some(p) = piped {
        vals.push(p);
    }
    match f {
        "printf" => {
            let (fmt, rest) = vals.split_first()?;
            let Data::String(fmt) = fmt else { return None };
            sprintf(fmt, rest).map(Data::String)
        }
        "len" => match vals.as_slice() {
            [Data::String(s)] => Some(Data::Int(s.len() as i64)),
            [Data::List(items, _)] => Some(Data::Int(items.len() as i64)),
            [Data::Map(m, _)] => Some(Data::Int(m.len() as i64)),
            _ => None,
        },
        "index" => {
            let (first, keys) = vals.split_first()?;
            keys.iter().try_fold(first.clone(), index)
        }
        "not" => match vals.as_slice() {
            [v] => Some(Data::Bool(!v.truthy())),
            _ => None,
        },
        "eq" => {
            let (first, rest) = vals.split_first()?;
            if rest.is_empty() {
                return None;
            }
            for v in rest {
                if eq(first, v)? {
                    return Some(Data::Bool(true));
                }
            }
            Some(Data::Bool(false))
        }
        "ne" => match vals.as_slice() {
            [a, b] => eq(a, b).map(|e| Data::Bool(!e)),
            _ => None,
        },
        "lt" | "le" | "gt" | "ge" => match vals.as_slice() {
            [a, b] => ordered(f, a, b),
            _ => None,
        },
        _ => None,
    }
}

/// Go's `and`/`or` (lazy since Go 1.18): the first argument that decides the result, else the
/// last.
fn and_or(is_and: bool, args: &[Arg], dot: &Data, piped: Option<Data>) -> Option<Data> {
    if args.is_empty() && piped.is_none() {
        return None;
    }
    let mut last = None;
    for a in args {
        let v = eval_arg(a, dot)?;
        if v.truthy() != is_and {
            return Some(v);
        }
        last = Some(v);
    }
    piped.or(last)
}

fn ordered(f: &str, a: &Data, b: &Data) -> Option<Data> {
    use std::cmp::Ordering;
    let ord = compare(a, b)?;
    Some(Data::Bool(match f {
        "lt" => ord == Ordering::Less,
        "le" => ord != Ordering::Greater,
        "gt" => ord == Ordering::Greater,
        _ => ord != Ordering::Less,
    }))
}

fn index(v: Data, k: &Data) -> Option<Data> {
    match v {
        Data::List(items, _) => {
            let i = int_of(k)?;
            usize::try_from(i).ok().and_then(|i| items.get(i).cloned())
        }
        Data::String(s) => {
            let i = usize::try_from(int_of(k)?).ok()?;
            s.as_bytes().get(i).map(|b| Data::Uint(u64::from(*b)))
        }
        Data::Map(m, elem) => match k {
            Data::String(key) => Some(map_get(m, elem, key)),
            _ => None,
        },
        _ => None,
    }
}

fn int_of(k: &Data) -> Option<i64> {
    match k {
        Data::Int(n) | Data::Int64(n) => Some(*n),
        Data::Uint(n) => i64::try_from(*n).ok(),
        _ => None,
    }
}

/// Go's `basicKind` classes.
#[derive(PartialEq)]
enum Basic<'a> {
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(&'a str),
}

fn basic(d: &Data) -> Option<Basic<'_>> {
    Some(match d {
        Data::Bool(b) => Basic::Bool(*b),
        Data::Int(n) | Data::Int64(n) => Basic::Int(*n),
        Data::Uint(n) => Basic::Uint(*n),
        Data::Double(f) => Basic::Float(*f),
        Data::String(s) => Basic::Str(s),
        _ => return None,
    })
}

/// Go's `eq` for one pair: `None` is a comparison error.
fn eq(a: &Data, b: &Data) -> Option<bool> {
    match (a, b) {
        (Data::Null, Data::Null) => return Some(true),
        (Data::Null, _) | (_, Data::Null) => return Some(false),
        _ => {}
    }
    match (basic(a)?, basic(b)?) {
        (Basic::Int(x), Basic::Uint(y)) | (Basic::Uint(y), Basic::Int(x)) => Some(x >= 0 && x as u64 == y),
        (Basic::Bool(x), Basic::Bool(y)) => Some(x == y),
        (Basic::Int(x), Basic::Int(y)) => Some(x == y),
        (Basic::Uint(x), Basic::Uint(y)) => Some(x == y),
        (Basic::Float(x), Basic::Float(y)) => Some(x == y),
        (Basic::Str(x), Basic::Str(y)) => Some(x == y),
        _ => None,
    }
}

/// Go's `lt` ordering: numbers and strings; bools and mixed kinds are errors.
fn compare(a: &Data, b: &Data) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    match (basic(a)?, basic(b)?) {
        (Basic::Int(x), Basic::Uint(y)) => Some(if x < 0 { Ordering::Less } else { (x as u64).cmp(&y) }),
        (Basic::Uint(x), Basic::Int(y)) => Some(if y < 0 { Ordering::Greater } else { x.cmp(&(y as u64)) }),
        (Basic::Int(x), Basic::Int(y)) => Some(x.cmp(&y)),
        (Basic::Uint(x), Basic::Uint(y)) => Some(x.cmp(&y)),
        (Basic::Float(x), Basic::Float(y)) => {
            // Go: lt is `<`, so NaN compares as neither less nor equal.
            Some(if x < y {
                Ordering::Less
            } else if x == y {
                Ordering::Equal
            } else {
                Ordering::Greater
            })
        }
        (Basic::Str(x), Basic::Str(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

/// The template data for one finding: the projection, plus `item` for a per-item rule.
pub(crate) fn data_with_item(activation: &BTreeMap<String, Data>, item: Option<&Data>) -> Data {
    let mut m = activation.clone();
    if let Some(item) = item {
        m.insert("item".into(), item.clone());
    }
    Data::Map(m, "interface {}")
}
