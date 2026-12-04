//! Go's `regexp.Compile` over the `regex` crate. Both take RE2 syntax, but they part in places a
//! Go-parity filter can hit:
//!
//! - Go's `\d`, `\s`, `\w` and `\b` are ASCII; the crate's are Unicode.
//! - Go reads `\Q...\E`, `\x{...}` past the crate's escapes, `{,5}`, `a{` and `a{x}` (literal
//!   braces), and `^*` the way RE2 does; the crate refuses or reads some of them otherwise.
//! - Go refuses `a**`, `x{1001}`, `((a{100}){100}){100}`, `\8`, `(?x)` and more that the crate
//!   takes, and words every error as ``error parsing regexp: <code>: `<expr>` ``.
//!
//! [`translate`] is a port of Go's `regexp/syntax` parser (Perl flags, as `regexp.Compile` uses):
//! it raises Go's errors with Go's expressions, including the nesting, repeat and size limits, and
//! writes the pattern out again in the crate's syntax with Go's meaning (ASCII classes, literals
//! escaped, Go's flags restated in full). Go's tree shape is kept only as far as the limits need:
//! literal runs merge and alternations of single characters fold into classes as Go does, but
//! alternations are not prefix-factored and class rune counts are not tracked, so the size limit
//! can trip at a slightly different point than Go's, and the 32M-rune class limit is not checked.
//!
//! One more gap, from leaning on the crate after Go's checks pass: class and case-fold membership
//! comes from the crate's Unicode tables (16.0), not Go 1.26's (15.0). `\p{Han}`, `\P{Assigned}`
//! and `(?i)` differ on code points assigned since 15.0: `\p{Han}` matches U+2EBF0 and `(?i)ɤ`
//! matches U+A7CB here, and neither does in Go (#984).

pub use regex::Regex;
use regex::RegexBuilder;

const FOLD_CASE: u8 = 1;
const ONE_LINE: u8 = 1 << 1;
const DOT_NL: u8 = 1 << 2;
const NON_GREEDY: u8 = 1 << 3;

/// Go's `maxHeight`.
const MAX_HEIGHT: usize = 1000;
/// Go's `maxSize`: 128 MB of 40-byte instructions.
const MAX_SIZE: i64 = (128 << 20) / 40;
/// The crate's compiled-size budget, Go's 128 MB.
const CRATE_SIZE_LIMIT: usize = 128 << 20;
/// Off: [`translate`] already applied Go's [`MAX_HEIGHT`]. The crate counts a level for each
/// group, but Go builds no node for a non-capturing group and takes them nested to any depth.
/// They leave no node in the crate's compiled tree either, so its depth stays bounded by Go's.
const CRATE_NEST_LIMIT: u32 = u32::MAX;

/// Go's `syntax.Error`: `code` is the `ErrorCode` text, `expr` the offending expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    pub expr: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "error parsing regexp: {}: `{}`", self.code, self.expr)
    }
}

impl std::error::Error for Error {}

const ERR_INVALID_CHAR_RANGE: &str = "invalid character class range";
const ERR_INVALID_ESCAPE: &str = "invalid escape sequence";
const ERR_INVALID_NAMED_CAPTURE: &str = "invalid named capture";
const ERR_INVALID_PERL_OP: &str = "invalid or unsupported Perl syntax";
const ERR_INVALID_REPEAT_OP: &str = "invalid nested repetition operator";
const ERR_INVALID_REPEAT_SIZE: &str = "invalid repeat count";
const ERR_MISSING_BRACKET: &str = "missing closing ]";
const ERR_MISSING_PAREN: &str = "missing closing )";
const ERR_MISSING_REPEAT_ARGUMENT: &str = "missing argument to repetition operator";
const ERR_TRAILING_BACKSLASH: &str = "trailing backslash at end of expression";
const ERR_UNEXPECTED_PAREN: &str = "unexpected )";
const ERR_NESTING_DEPTH: &str = "expression nests too deeply";
const ERR_LARGE: &str = "expression too large";

fn err<T>(code: &'static str, expr: &str) -> Result<T, Error> {
    Err(Error { code, expr: expr.to_string() })
}

/// Compiles `pattern` as Go's `regexp.Compile` does; `Err` is Go's error text.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    let translated = translate(pattern).map_err(|e| e.to_string())?;
    RegexBuilder::new(&translated).size_limit(CRATE_SIZE_LIMIT).nest_limit(CRATE_NEST_LIMIT).build().map_err(|e| {
        // Go took the pattern; only the crate's own budgets are left to refuse it.
        let code = if matches!(e, regex::Error::CompiledTooBig(_)) { ERR_LARGE } else { "invalid regexp" };
        Error { code, expr: pattern.to_string() }.to_string()
    })
}

/// Parses `pattern` as Go's `regexp/syntax` does with Perl flags and returns the same pattern in
/// the `regex` crate's syntax.
pub fn translate(pattern: &str) -> Result<String, Error> {
    let mut p = Parser {
        flags: ONE_LINE,
        stack: Vec::new(),
        num_cap: 0,
        whole: pattern,
        allocated: 0,
        free: 0,
        repeats: 0,
        size_tracking: false,
        height_tracking: false,
        out: String::with_capacity(pattern.len() * 2),
        pending_flags: None,
        last_atom: 0,
        group_starts: Vec::new(),
        wraps: Vec::new(),
    };
    p.parse(pattern)?;
    if p.wraps.is_empty() {
        return Ok(p.out);
    }
    p.wraps.sort_unstable();
    let mut out = String::with_capacity(p.out.len() + 3 * p.wraps.len());
    let mut from = 0;
    for at in p.wraps {
        out.push_str(&p.out[from..at]);
        out.push_str("(?:");
        from = at;
    }
    out.push_str(&p.out[from..]);
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Op {
    NoMatch,
    EmptyMatch,
    Literal,
    CharClass,
    AnyCharNotNl,
    AnyChar,
    BeginLine,
    EndLine,
    BeginText,
    EndText,
    WordBoundary,
    NoWordBoundary,
    Capture,
    Star,
    Plus,
    Quest,
    Repeat,
    Concat,
    Alternate,
    LeftParen,
    VerticalBar,
}

/// A node of Go's parse tree, with only what the limits and Go's stack moves need.
#[derive(Debug)]
struct Node {
    op: Op,
    flags: u8,
    subs: Vec<Node>,
    /// Runes in a literal.
    runes: i64,
    /// The rune of a one-rune literal, for Go's merge of `a|a`.
    rune: Option<u32>,
    min: i32,
    max: i32,
    capturing: bool,
    height: usize,
    size: i64,
}

impl Node {
    fn finish(&mut self) {
        self.height = 1 + self.subs.iter().map(|s| s.height).max().unwrap_or(0);
        let sub = self.subs.first().map_or(0, |s| s.size);
        let size = match self.op {
            Op::Literal => self.runes,
            Op::Capture | Op::Star => 2 + sub,
            Op::Plus | Op::Quest => 1 + sub,
            Op::Concat => self.subs.iter().map(|s| s.size).fold(0, i64::saturating_add),
            Op::Alternate => {
                let n = self.subs.len() as i64;
                self.subs.iter().map(|s| s.size).fold(0, i64::saturating_add).saturating_add(if n > 1 { n - 1 } else { 0 })
            }
            Op::Repeat if self.max == -1 => {
                if self.min == 0 {
                    2 + sub
                } else {
                    i64::from(self.min).saturating_mul(sub).saturating_add(1)
                }
            }
            Op::Repeat => i64::from(self.max).saturating_mul(sub).saturating_add(i64::from(self.max - self.min)),
            _ => 0,
        };
        self.size = size.max(1);
    }

    fn is_char_class(&self) -> bool {
        (self.op == Op::Literal && self.runes == 1) || matches!(self.op, Op::CharClass | Op::AnyCharNotNl | Op::AnyChar)
    }
}

struct Parser<'a> {
    flags: u8,
    stack: Vec<Node>,
    num_cap: u32,
    whole: &'a str,
    /// Go's `numRegexp`: nodes allocated, not counting those taken back off the free list.
    allocated: i64,
    free: i64,
    repeats: i64,
    size_tracking: bool,
    height_tracking: bool,
    out: String,
    /// A flag-only group (`(?i)`), written before the next atom so a repetition that follows it
    /// still applies to the atom before it, as in Go.
    pending_flags: Option<String>,
    /// Where the last atom written starts, for a repetition that has to wrap it.
    last_atom: usize,
    /// Where each open group starts.
    group_starts: Vec<usize>,
    /// Where a `(?:` goes in `out`, spliced in once at the end so each wrap costs no copy of
    /// what follows it.
    wraps: Vec<usize>,
}

impl<'a> Parser<'a> {
    fn new_node(&mut self, op: Op) -> Node {
        if self.free > 0 {
            self.free -= 1;
        } else {
            self.allocated += 1;
        }
        Node { op, flags: self.flags, subs: Vec::new(), runes: 0, rune: None, min: 0, max: 0, capturing: false, height: 1, size: 1 }
    }

    fn reuse(&mut self) {
        self.free += 1;
    }

    fn emit(&mut self, s: &str) {
        if let Some(flags) = self.pending_flags.take() {
            self.out.push_str(&flags);
        }
        self.last_atom = self.out.len();
        self.out.push_str(s);
    }

    /// Go's flags restated for the crate, every flag on or off: `(?i-msU`.
    fn crate_flags(flags: u8) -> String {
        let mut on = String::new();
        let mut off = String::new();
        for (c, set) in
            [('i', flags & FOLD_CASE != 0), ('m', flags & ONE_LINE == 0), ('s', flags & DOT_NL != 0), ('U', flags & NON_GREEDY != 0)]
        {
            if set { on.push(c) } else { off.push(c) }
        }
        if off.is_empty() { format!("(?{on}") } else { format!("(?{on}-{off}") }
    }

    fn check_limits(&mut self, top: usize) -> Result<(), Error> {
        self.check_size(top)?;
        self.check_height(top)
    }

    fn check_size(&mut self, top: usize) -> Result<(), Error> {
        if !self.size_tracking {
            if self.repeats == 0 {
                self.repeats = 1;
            }
            let re = &self.stack[top];
            if re.op == Op::Repeat {
                let mut n = if re.max == -1 { re.min } else { re.max };
                if n <= 0 {
                    n = 1;
                }
                if i64::from(n) > MAX_SIZE / self.repeats {
                    self.repeats = MAX_SIZE;
                } else {
                    self.repeats *= i64::from(n);
                }
            }
            if self.allocated < MAX_SIZE / self.repeats {
                return Ok(());
            }
            self.size_tracking = true;
            if self.stack.iter().any(|re| re.size > MAX_SIZE) {
                return err(ERR_LARGE, self.whole);
            }
        }
        if self.stack[top].size > MAX_SIZE {
            return err(ERR_LARGE, self.whole);
        }
        Ok(())
    }

    fn check_height(&mut self, top: usize) -> Result<(), Error> {
        if self.allocated < MAX_HEIGHT as i64 {
            return Ok(());
        }
        if !self.height_tracking {
            self.height_tracking = true;
            if self.stack.iter().any(|re| re.height > MAX_HEIGHT) {
                return err(ERR_NESTING_DEPTH, self.whole);
            }
        }
        if self.stack[top].height > MAX_HEIGHT {
            return err(ERR_NESTING_DEPTH, self.whole);
        }
        Ok(())
    }

    fn push(&mut self, mut re: Node) -> Result<(), Error> {
        re.finish();
        self.maybe_concat();
        self.stack.push(re);
        self.check_limits(self.stack.len() - 1)
    }

    /// Go's incremental concatenation: two literals with the same case folding on top of the
    /// stack become one.
    fn maybe_concat(&mut self) {
        let n = self.stack.len();
        if n < 2 {
            return;
        }
        let (re2, re1) = (&self.stack[n - 2], &self.stack[n - 1]);
        if re1.op != Op::Literal || re2.op != Op::Literal || re1.flags & FOLD_CASE != re2.flags & FOLD_CASE {
            return;
        }
        let runes = re1.runes;
        self.stack.pop();
        let re2 = &mut self.stack[n - 2];
        re2.runes += runes;
        re2.rune = None;
        re2.finish();
        self.reuse();
    }

    fn literal(&mut self, r: u32) -> Result<(), Error> {
        let mut re = self.new_node(Op::Literal);
        re.runes = 1;
        re.rune = Some(r);
        self.push(re)?;
        self.emit(&escape_rune(r));
        Ok(())
    }

    fn op(&mut self, op: Op, text: &str) -> Result<(), Error> {
        let re = self.new_node(op);
        self.push(re)?;
        self.emit(text);
        Ok(())
    }

    /// Go's `repeat`: `before` starts at the operator, `after` follows it. Returns `after` past a
    /// non-greedy `?` and whether there was one.
    fn repeat(
        &mut self,
        op: Op,
        min: i32,
        max: i32,
        before: &'a str,
        after: &'a str,
        last_repeat: Option<&'a str>,
    ) -> Result<(&'a str, bool, bool), Error> {
        let mut flags = self.flags;
        let mut after = after;
        let lazy = after.starts_with('?');
        if lazy {
            after = &after[1..];
            flags ^= NON_GREEDY;
        }
        if let Some(last) = last_repeat {
            return err(ERR_INVALID_REPEAT_OP, &last[..last.len() - after.len()]);
        }
        let operator = &before[..before.len() - after.len()];
        let wrap = self.stack.last().is_some_and(|top| matches!(top.op, Op::Star | Op::Plus | Op::Quest | Op::Repeat));
        match self.stack.last() {
            Some(top) if top.op < Op::LeftParen => {}
            _ => return err(ERR_MISSING_REPEAT_ARGUMENT, operator),
        }
        let sub = self.stack.pop().unwrap_or_else(|| unreachable!("checked above"));
        let mut re = self.new_node(op);
        re.min = min;
        re.max = max;
        re.flags = flags;
        re.subs.push(sub);
        re.finish();
        self.stack.push(re);
        let top = self.stack.len() - 1;
        self.check_limits(top)?;
        if op == Op::Repeat && (min >= 2 || max >= 2) && !repeat_is_valid(&self.stack[top], 1000) {
            return err(ERR_INVALID_REPEAT_SIZE, operator);
        }
        Ok((after, lazy, wrap))
    }

    fn pseudo_start(&self) -> usize {
        self.stack.iter().rposition(|re| re.op >= Op::LeftParen).map_or(0, |i| i + 1)
    }

    fn concat(&mut self) -> Result<(), Error> {
        self.maybe_concat();
        let subs = self.stack.split_off(self.pseudo_start());
        if subs.is_empty() {
            let re = self.new_node(Op::EmptyMatch);
            return self.push(re);
        }
        let re = self.collapse(subs, Op::Concat);
        self.push(re)
    }

    fn alternate(&mut self) -> Result<(), Error> {
        let subs = self.stack.split_off(self.pseudo_start());
        if subs.is_empty() {
            let re = self.new_node(Op::NoMatch);
            return self.push(re);
        }
        let re = self.collapse(subs, Op::Alternate);
        self.push(re)
    }

    fn collapse(&mut self, subs: Vec<Node>, op: Op) -> Node {
        let mut subs = subs;
        if subs.len() == 1 {
            return subs.pop().unwrap_or_else(|| unreachable!("one element"));
        }
        let mut re = self.new_node(op);
        for sub in subs {
            if sub.op == op {
                re.subs.extend(sub.subs);
                self.reuse();
            } else {
                re.subs.push(sub);
            }
        }
        if op == Op::Alternate && re.subs.len() == 1 {
            self.reuse();
            return re.subs.pop().unwrap_or_else(|| unreachable!("one element"));
        }
        re.finish();
        re
    }

    fn parse_vertical_bar(&mut self) -> Result<(), Error> {
        self.concat()?;
        if !self.swap_vertical_bar() {
            let re = self.new_node(Op::VerticalBar);
            self.push(re)?;
        }
        self.emit("|");
        Ok(())
    }

    fn swap_vertical_bar(&mut self) -> bool {
        let n = self.stack.len();
        if n >= 3 && self.stack[n - 2].op == Op::VerticalBar && self.stack[n - 1].is_char_class() && self.stack[n - 3].is_char_class() {
            let re1 = self.stack.pop().unwrap_or_else(|| unreachable!("n >= 3"));
            let re3 = &mut self.stack[n - 3];
            let (dst_op, dst_rune, dst_flags, src) = if re1.op > re3.op {
                (re1.op, re1.rune, re1.flags, (re3.op, re3.rune, re3.flags))
            } else {
                (re3.op, re3.rune, re3.flags, (re1.op, re1.rune, re1.flags))
            };
            let (src_op, src_rune, src_flags) = src;
            let merged = match dst_op {
                Op::AnyCharNotNl if src_op == Op::Literal && src_rune == Some(u32::from('\n')) => Op::AnyChar,
                Op::Literal if src_rune == dst_rune && src_flags == dst_flags => Op::Literal,
                Op::Literal => Op::CharClass,
                op => op,
            };
            if merged != Op::Literal {
                re3.rune = None;
                re3.runes = 0;
            } else {
                re3.rune = dst_rune;
                re3.runes = 1;
            }
            re3.op = merged;
            re3.flags = dst_flags;
            re3.finish();
            self.reuse();
            return true;
        }
        if n >= 2 && self.stack[n - 2].op == Op::VerticalBar {
            self.stack.swap(n - 1, n - 2);
            return true;
        }
        false
    }

    fn parse_right_paren(&mut self) -> Result<(), Error> {
        self.concat()?;
        if self.swap_vertical_bar() {
            self.stack.pop();
        }
        self.alternate()?;
        if self.stack.len() < 2 {
            return err(ERR_UNEXPECTED_PAREN, self.whole);
        }
        let re1 = self.stack.pop().unwrap_or_else(|| unreachable!("len >= 2"));
        let mut re2 = self.stack.pop().unwrap_or_else(|| unreachable!("len >= 2"));
        if re2.op != Op::LeftParen {
            return err(ERR_UNEXPECTED_PAREN, self.whole);
        }
        self.flags = re2.flags;
        self.pending_flags = None;
        self.out.push(')');
        self.last_atom = self.group_starts.pop().unwrap_or_default();
        if !re2.capturing {
            return self.push(re1);
        }
        re2.op = Op::Capture;
        re2.subs.push(re1);
        self.push(re2)
    }

    fn left_paren(&mut self, capturing: bool, text: &str) -> Result<(), Error> {
        let mut re = self.new_node(Op::LeftParen);
        re.capturing = capturing;
        self.push(re)?;
        self.emit(text);
        self.group_starts.push(self.last_atom);
        Ok(())
    }

    /// Writes a repetition operator. Go applies one that follows a flag group or an empty `\Q\E`
    /// to the repetition before them (`a*(?i)*`); the crate needs that one wrapped.
    fn emit_repeat(&mut self, operator: &str, lazy: bool, wrap: bool) {
        if wrap {
            self.wraps.push(self.last_atom);
            self.out.push(')');
        }
        self.out.push_str(operator);
        if lazy {
            self.out.push('?');
        }
    }

    fn parse(&mut self, s: &'a str) -> Result<(), Error> {
        let mut t = s;
        let mut last_repeat: Option<&'a str> = None;
        while let Some(&b) = t.as_bytes().first() {
            let mut repeat = None;
            match b {
                b'(' if t.as_bytes().get(1) == Some(&b'?') => t = self.parse_perl_flags(t)?,
                b'(' => {
                    self.num_cap += 1;
                    self.left_paren(true, "(")?;
                    t = &t[1..];
                }
                b'|' => {
                    self.parse_vertical_bar()?;
                    t = &t[1..];
                }
                b')' => {
                    self.parse_right_paren()?;
                    t = &t[1..];
                }
                b'^' => {
                    self.op(if self.flags & ONE_LINE != 0 { Op::BeginText } else { Op::BeginLine }, "^")?;
                    t = &t[1..];
                }
                b'$' => {
                    self.op(if self.flags & ONE_LINE != 0 { Op::EndText } else { Op::EndLine }, "$")?;
                    t = &t[1..];
                }
                b'.' => {
                    self.op(if self.flags & DOT_NL != 0 { Op::AnyChar } else { Op::AnyCharNotNl }, ".")?;
                    t = &t[1..];
                }
                b'[' => t = self.parse_class(t)?,
                b'*' | b'+' | b'?' => {
                    let op = match b {
                        b'*' => Op::Star,
                        b'+' => Op::Plus,
                        _ => Op::Quest,
                    };
                    let (after, lazy, wrap) = self.repeat(op, 0, 0, t, &t[1..], last_repeat)?;
                    self.emit_repeat(&t[..1], lazy, wrap);
                    repeat = Some(t);
                    t = after;
                }
                b'{' => match parse_repeat(t) {
                    None => {
                        self.literal(u32::from('{'))?;
                        t = &t[1..];
                    }
                    Some((min, max, after)) => {
                        if !(0..=1000).contains(&min) || max > 1000 || (max >= 0 && min > max) {
                            return err(ERR_INVALID_REPEAT_SIZE, &t[..t.len() - after.len()]);
                        }
                        let (rest, lazy, wrap) = self.repeat(Op::Repeat, min, max, t, after, last_repeat)?;
                        let text = match max {
                            -1 => format!("{{{min},}}"),
                            m if m == min => format!("{{{min}}}"),
                            m => format!("{{{min},{m}}}"),
                        };
                        self.emit_repeat(&text, lazy, wrap);
                        repeat = Some(t);
                        t = rest;
                    }
                },
                b'\\' => t = self.parse_backslash(t)?,
                _ => {
                    let c = t.chars().next().unwrap_or_else(|| unreachable!("t is not empty"));
                    self.literal(u32::from(c))?;
                    t = &t[c.len_utf8()..];
                }
            }
            last_repeat = repeat;
        }
        self.concat()?;
        if self.swap_vertical_bar() {
            self.stack.pop();
        }
        self.alternate()?;
        if self.stack.len() != 1 {
            return err(ERR_MISSING_PAREN, s);
        }
        Ok(())
    }

    /// A `\` outside a class: an assertion, `\Q...\E`, a class escape or one escaped rune.
    fn parse_backslash(&mut self, t: &'a str) -> Result<&'a str, Error> {
        match t.as_bytes().get(1) {
            Some(b'A') => return self.op(Op::BeginText, r"\A").map(|()| &t[2..]),
            Some(b'b') => return self.op(Op::WordBoundary, r"(?-u:\b)").map(|()| &t[2..]),
            Some(b'B') => return self.op(Op::NoWordBoundary, r"(?-u:\B)").map(|()| &t[2..]),
            Some(b'C') => return err(ERR_INVALID_ESCAPE, &t[..2]),
            Some(b'Q') => {
                let (lit, rest) = t[2..].split_once(r"\E").unwrap_or((&t[2..], ""));
                for c in lit.chars() {
                    self.literal(u32::from(c))?;
                }
                return Ok(rest);
            }
            Some(b'z') => return self.op(Op::EndText, r"\z").map(|()| &t[2..]),
            _ => {}
        }
        let re = self.new_node(Op::CharClass);
        if let Some((class, rest)) = parse_unicode_class(t)? {
            self.push(re)?;
            self.emit(&class);
            return Ok(rest);
        }
        if let Some((class, rest)) = perl_class(t) {
            self.push(re)?;
            self.emit(class);
            return Ok(rest);
        }
        self.reuse();
        let (r, rest) = parse_escape(t)?;
        self.literal(r)?;
        Ok(rest)
    }

    /// Go's `parsePerlFlags`: a named capture, a non-capturing group or a flag change.
    fn parse_perl_flags(&mut self, s: &'a str) -> Result<&'a str, Error> {
        let b = s.as_bytes();
        let starts_with_p = s.len() > 4 && b[2] == b'P' && b[3] == b'<';
        let starts_with_name = s.len() > 3 && b[2] == b'<';
        if starts_with_p || starts_with_name {
            let expr_start = if starts_with_name { 3 } else { 4 };
            let Some(end) = s.find('>') else { return err(ERR_INVALID_NAMED_CAPTURE, s) };
            let capture = &s[..end + 1];
            let name = &s[expr_start..end];
            if name.is_empty() || !name.bytes().all(|c| c == b'_' || c.is_ascii_alphanumeric()) {
                return err(ERR_INVALID_NAMED_CAPTURE, capture);
            }
            self.num_cap += 1;
            self.left_paren(true, "(")?;
            return Ok(&s[end + 1..]);
        }
        let mut t = &s[2..];
        let mut flags = self.flags;
        let mut negated = false;
        let mut saw_flag = false;
        while let Some(c) = t.chars().next() {
            t = &t[c.len_utf8()..];
            let bit = match c {
                'i' => FOLD_CASE,
                'm' => ONE_LINE,
                's' => DOT_NL,
                'U' => NON_GREEDY,
                '-' if !negated => {
                    negated = true;
                    saw_flag = false;
                    continue;
                }
                ':' | ')' => {
                    if negated && !saw_flag {
                        break;
                    }
                    if c == ':' {
                        self.left_paren(false, &format!("{}:", Self::crate_flags(flags)))?;
                    } else {
                        let text = format!("{})", Self::crate_flags(flags));
                        self.pending_flags = Some(text);
                    }
                    self.flags = flags;
                    return Ok(t);
                }
                _ => break,
            };
            // `m` clears Go's OneLine; the others set their flag. `-` reverses each.
            if (bit == ONE_LINE) != negated {
                flags &= !bit;
            } else {
                flags |= bit;
            }
            saw_flag = true;
        }
        err(ERR_INVALID_PERL_OP, &s[..s.len() - t.len()])
    }

    /// Go's `parseClass`: the class at the start of `s`, pushed and written out.
    fn parse_class(&mut self, s: &'a str) -> Result<&'a str, Error> {
        let mut t = &s[1..];
        let re = self.new_node(Op::CharClass);
        let negated = t.starts_with('^');
        if negated {
            t = &t[1..];
        }
        let mut items = String::new();
        let mut first = true;
        while t.is_empty() || !t.starts_with(']') || first {
            first = false;
            if t.len() > 2
                && t.starts_with("[:")
                && let Some((class, rest)) = parse_named_class(t)?
            {
                items.push_str(class);
                t = rest;
                continue;
            }
            if let Some((class, rest)) = parse_unicode_class(t)? {
                items.push_str(&class);
                t = rest;
                continue;
            }
            if let Some((class, rest)) = perl_class(t) {
                items.push_str(class);
                t = rest;
                continue;
            }
            let rng = t;
            let (lo, rest) = parse_class_char(t, s)?;
            t = rest;
            let mut hi = lo;
            if t.len() >= 2 && t.as_bytes()[0] == b'-' && t.as_bytes()[1] != b']' {
                let (h, rest) = parse_class_char(&t[1..], s)?;
                t = rest;
                hi = h;
                if hi < lo {
                    return err(ERR_INVALID_CHAR_RANGE, &rng[..rng.len() - t.len()]);
                }
            }
            push_range(&mut items, lo, hi);
        }
        t = &t[1..];
        self.push(re)?;
        let class = match (items.is_empty(), negated) {
            // Only surrogates, which no text holds.
            (true, false) => r"[^\x00-\x{10FFFF}]".to_string(),
            (true, true) => r"[\x00-\x{10FFFF}]".to_string(),
            (false, false) => format!("[{items}]"),
            (false, true) => format!("[^{items}]"),
        };
        self.emit(&class);
        Ok(t)
    }
}

fn repeat_is_valid(re: &Node, n: i32) -> bool {
    let mut n = n;
    if re.op == Op::Repeat {
        let mut m = re.max;
        if m == 0 {
            return true;
        }
        if m < 0 {
            m = re.min;
        }
        if m > n {
            return false;
        }
        if m > 0 {
            n /= m;
        }
    }
    re.subs.iter().all(|sub| repeat_is_valid(sub, n))
}

/// Go's `parseRepeat`: `{n}`, `{n,}` or `{n,m}` at the start of `s` as `(min, max, rest)`, `max`
/// -1 for no limit and `min` -1 for a number too big; `None` when it is no repeat (a literal `{`).
fn parse_repeat(s: &str) -> Option<(i32, i32, &str)> {
    let s = s.strip_prefix('{')?;
    let (mut min, s) = parse_int(s)?;
    let max;
    let s = match s.strip_prefix(',') {
        None => {
            max = min;
            s
        }
        Some("") => return None,
        Some(rest) if rest.starts_with('}') => {
            max = -1;
            rest
        }
        Some(rest) => {
            let (m, rest) = parse_int(rest)?;
            if m < 0 {
                min = -1;
            }
            max = m;
            rest
        }
    };
    s.strip_prefix('}').map(|rest| (min, max, rest))
}

/// Go's `parseInt`: a decimal with no leading zero; -1 when it reaches 10^8.
fn parse_int(s: &str) -> Option<(i32, &str)> {
    let b = s.as_bytes();
    if b.first().is_none_or(|c| !c.is_ascii_digit()) || (b.len() >= 2 && b[0] == b'0' && b[1].is_ascii_digit()) {
        return None;
    }
    let digits = b.iter().take_while(|c| c.is_ascii_digit()).count();
    let mut n: i32 = 0;
    for &c in &b[..digits] {
        if n >= 100_000_000 {
            n = -1;
            break;
        }
        n = n * 10 + i32::from(c - b'0');
    }
    Some((n, &s[digits..]))
}

fn unhex(c: char) -> Option<u32> {
    c.to_digit(16)
}

/// Go's `parseEscape`: the rune a `\` escape at the start of `s` stands for.
fn parse_escape(s: &str) -> Result<(u32, &str), Error> {
    let mut t = &s[1..];
    let Some(c) = t.chars().next() else { return err(ERR_TRAILING_BACKSLASH, "") };
    t = &t[c.len_utf8()..];
    let octal = |t: &str| t.as_bytes().first().is_some_and(|b| (b'0'..=b'7').contains(b));
    match c {
        '1'..='7' if !octal(t) => {}
        '0'..='7' => {
            let mut r = u32::from(c) - u32::from('0');
            for _ in 1..3 {
                if !octal(t) {
                    break;
                }
                r = r * 8 + u32::from(t.as_bytes()[0] - b'0');
                t = &t[1..];
            }
            return Ok((r, t));
        }
        'x' => {
            if let Some(r) = hex_escape(&mut t) {
                return Ok((r, t));
            }
        }
        'a' => return Ok((0x07, t)),
        'f' => return Ok((0x0C, t)),
        'n' => return Ok((u32::from('\n'), t)),
        'r' => return Ok((u32::from('\r'), t)),
        't' => return Ok((u32::from('\t'), t)),
        'v' => return Ok((0x0B, t)),
        c if c.is_ascii() && !c.is_ascii_alphanumeric() => return Ok((u32::from(c), t)),
        _ => {}
    }
    err(ERR_INVALID_ESCAPE, &s[..s.len() - t.len()])
}

/// The rest of a `\x` escape (`41` or `{10FFFF}`), consuming from `t` as Go's parser does even
/// when it fails, so the error names what was read.
fn hex_escape(t: &mut &str) -> Option<u32> {
    let mut next = || {
        let c = t.chars().next();
        *t = c.map_or("", |c| &t[c.len_utf8()..]);
        c
    };
    let c = next()?;
    if c == '{' {
        let mut r: u32 = 0;
        let mut nhex = 0;
        loop {
            let c = next()?;
            if c == '}' {
                break;
            }
            r = r * 16 + unhex(c)?;
            if r > 0x10FFFF {
                return None;
            }
            nhex += 1;
        }
        return (nhex > 0).then_some(r);
    }
    let x = unhex(c);
    let y = next().and_then(unhex);
    Some(x? * 16 + y?)
}

fn parse_class_char<'s>(s: &'s str, whole_class: &str) -> Result<(u32, &'s str), Error> {
    match s.chars().next() {
        None => err(ERR_MISSING_BRACKET, whole_class),
        Some('\\') => parse_escape(s),
        Some(c) => Ok((u32::from(c), &s[c.len_utf8()..])),
    }
}

/// Go's Perl classes, ASCII as Go has them.
fn perl_class(s: &str) -> Option<(&'static str, &str)> {
    let class = match s.as_bytes().get(..2)? {
        br"\d" => "[0-9]",
        br"\D" => "[^0-9]",
        br"\s" => r"[\t\n\x0C\r ]",
        br"\S" => r"[^\t\n\x0C\r ]",
        br"\w" => "[0-9A-Za-z_]",
        br"\W" => "[^0-9A-Za-z_]",
        _ => return None,
    };
    Some((class, &s[2..]))
}

const POSIX_CLASSES: [&str; 14] =
    ["alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "word", "xdigit"];

/// Go's `parseNamedClass`: `[:alpha:]` or `[:^alpha:]` at the start of `s`, which the crate
/// reads the same way inside a class.
fn parse_named_class(s: &str) -> Result<Option<(&str, &str)>, Error> {
    let Some(i) = s.get(2..).and_then(|rest| rest.find(":]")) else { return Ok(None) };
    let (name, rest) = s.split_at(i + 4);
    let bare = &name[2..name.len() - 2];
    if !POSIX_CLASSES.contains(&bare.strip_prefix('^').unwrap_or(bare)) {
        return err(ERR_INVALID_CHAR_RANGE, name);
    }
    Ok(Some((name, rest)))
}

/// Go's `parseUnicodeClass`: `\pL`, `\p{Greek}`, `\P{^Greek}` at the start of `s`, as the
/// crate's `\p{gc=L}` or `\P{sc=Greek}`.
fn parse_unicode_class(s: &str) -> Result<Option<(String, &str)>, Error> {
    let b = s.as_bytes();
    if b.len() < 2 || b[0] != b'\\' || (b[1] != b'p' && b[1] != b'P') {
        return Ok(None);
    }
    let mut positive = b[1] == b'p';
    let t = &s[2..];
    let (seq, mut name, rest) = match t.chars().next() {
        Some('{') => {
            let Some(end) = s.find('}') else { return err(ERR_INVALID_CHAR_RANGE, s) };
            (&s[..end + 1], &s[3..end], &s[end + 1..])
        }
        c => {
            let len = 2 + c.map_or(0, char::len_utf8);
            (&s[..len], &s[2..len], &s[len..])
        }
    };
    if let Some(n) = name.strip_prefix('^') {
        positive = !positive;
        name = n;
    }
    let Some((table, sign)) = unicode_table(name) else { return err(ERR_INVALID_CHAR_RANGE, seq) };
    if !sign {
        positive = !positive;
    }
    if table == "gc=Cs" {
        // Surrogates, which no text holds and the crate does not name.
        return Ok(Some((if positive { r"[^\x00-\x{10FFFF}]" } else { r"[\x00-\x{10FFFF}]" }.to_string(), rest)));
    }
    Ok(Some((format!("\\{}{{{table}}}", if positive { 'p' } else { 'P' }), rest)))
}

/// Go's `canonicalName`: underscores, spaces and hyphens dropped, the first letter upper case and
/// the rest lower.
fn canonical_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut first = true;
    for c in name.chars() {
        match c {
            '_' | '-' | ' ' => {}
            c if first => {
                out.push(c.to_ascii_uppercase());
                first = false;
            }
            c => out.push(c.to_ascii_lowercase()),
        }
    }
    out
}

/// Go 1.26's `unicode.Categories` keys.
const CATEGORIES: &[&str] = &[
    "C", "Cc", "Cf", "Cn", "Co", "Cs", "L", "LC", "Ll", "Lm", "Lo", "Lt", "Lu", "M", "Mc", "Me", "Mn", "N", "Nd", "Nl", "No", "P", "Pc",
    "Pd", "Pe", "Pf", "Pi", "Po", "Ps", "S", "Sc", "Sk", "Sm", "So", "Z", "Zl", "Zp", "Zs",
];

/// Go 1.26's `unicode.Scripts` keys (Unicode 15.0). Go looks them up by canonical name, so the
/// ones with an underscore or inner capital (`Old_Italic`, `SignWriting`) never match there.
const SCRIPTS: &[&str] = &[
    "Adlam",
    "Ahom",
    "Anatolian_Hieroglyphs",
    "Arabic",
    "Armenian",
    "Avestan",
    "Balinese",
    "Bamum",
    "Bassa_Vah",
    "Batak",
    "Bengali",
    "Bhaiksuki",
    "Bopomofo",
    "Brahmi",
    "Braille",
    "Buginese",
    "Buhid",
    "Canadian_Aboriginal",
    "Carian",
    "Caucasian_Albanian",
    "Chakma",
    "Cham",
    "Cherokee",
    "Chorasmian",
    "Common",
    "Coptic",
    "Cuneiform",
    "Cypriot",
    "Cypro_Minoan",
    "Cyrillic",
    "Deseret",
    "Devanagari",
    "Dives_Akuru",
    "Dogra",
    "Duployan",
    "Egyptian_Hieroglyphs",
    "Elbasan",
    "Elymaic",
    "Ethiopic",
    "Georgian",
    "Glagolitic",
    "Gothic",
    "Grantha",
    "Greek",
    "Gujarati",
    "Gunjala_Gondi",
    "Gurmukhi",
    "Han",
    "Hangul",
    "Hanifi_Rohingya",
    "Hanunoo",
    "Hatran",
    "Hebrew",
    "Hiragana",
    "Imperial_Aramaic",
    "Inherited",
    "Inscriptional_Pahlavi",
    "Inscriptional_Parthian",
    "Javanese",
    "Kaithi",
    "Kannada",
    "Katakana",
    "Kawi",
    "Kayah_Li",
    "Kharoshthi",
    "Khitan_Small_Script",
    "Khmer",
    "Khojki",
    "Khudawadi",
    "Lao",
    "Latin",
    "Lepcha",
    "Limbu",
    "Linear_A",
    "Linear_B",
    "Lisu",
    "Lycian",
    "Lydian",
    "Mahajani",
    "Makasar",
    "Malayalam",
    "Mandaic",
    "Manichaean",
    "Marchen",
    "Masaram_Gondi",
    "Medefaidrin",
    "Meetei_Mayek",
    "Mende_Kikakui",
    "Meroitic_Cursive",
    "Meroitic_Hieroglyphs",
    "Miao",
    "Modi",
    "Mongolian",
    "Mro",
    "Multani",
    "Myanmar",
    "Nabataean",
    "Nag_Mundari",
    "Nandinagari",
    "New_Tai_Lue",
    "Newa",
    "Nko",
    "Nushu",
    "Nyiakeng_Puachue_Hmong",
    "Ogham",
    "Ol_Chiki",
    "Old_Hungarian",
    "Old_Italic",
    "Old_North_Arabian",
    "Old_Permic",
    "Old_Persian",
    "Old_Sogdian",
    "Old_South_Arabian",
    "Old_Turkic",
    "Old_Uyghur",
    "Oriya",
    "Osage",
    "Osmanya",
    "Pahawh_Hmong",
    "Palmyrene",
    "Pau_Cin_Hau",
    "Phags_Pa",
    "Phoenician",
    "Psalter_Pahlavi",
    "Rejang",
    "Runic",
    "Samaritan",
    "Saurashtra",
    "Sharada",
    "Shavian",
    "Siddham",
    "SignWriting",
    "Sinhala",
    "Sogdian",
    "Sora_Sompeng",
    "Soyombo",
    "Sundanese",
    "Syloti_Nagri",
    "Syriac",
    "Tagalog",
    "Tagbanwa",
    "Tai_Le",
    "Tai_Tham",
    "Tai_Viet",
    "Takri",
    "Tamil",
    "Tangsa",
    "Tangut",
    "Telugu",
    "Thaana",
    "Thai",
    "Tibetan",
    "Tifinagh",
    "Tirhuta",
    "Toto",
    "Ugaritic",
    "Vai",
    "Vithkuqi",
    "Wancho",
    "Warang_Citi",
    "Yezidi",
    "Yi",
    "Zanabazar_Square",
];

/// Go 1.26's `unicode.CategoryAliases`.
const CATEGORY_ALIASES: &[(&str, &str)] = &[
    ("Cased_Letter", "LC"),
    ("Close_Punctuation", "Pe"),
    ("Combining_Mark", "M"),
    ("Connector_Punctuation", "Pc"),
    ("Control", "Cc"),
    ("Currency_Symbol", "Sc"),
    ("Dash_Punctuation", "Pd"),
    ("Decimal_Number", "Nd"),
    ("Enclosing_Mark", "Me"),
    ("Final_Punctuation", "Pf"),
    ("Format", "Cf"),
    ("Initial_Punctuation", "Pi"),
    ("Letter", "L"),
    ("Letter_Number", "Nl"),
    ("Line_Separator", "Zl"),
    ("Lowercase_Letter", "Ll"),
    ("Mark", "M"),
    ("Math_Symbol", "Sm"),
    ("Modifier_Letter", "Lm"),
    ("Modifier_Symbol", "Sk"),
    ("Nonspacing_Mark", "Mn"),
    ("Number", "N"),
    ("Open_Punctuation", "Ps"),
    ("Other", "C"),
    ("Other_Letter", "Lo"),
    ("Other_Number", "No"),
    ("Other_Punctuation", "Po"),
    ("Other_Symbol", "So"),
    ("Paragraph_Separator", "Zp"),
    ("Private_Use", "Co"),
    ("Punctuation", "P"),
    ("Separator", "Z"),
    ("Space_Separator", "Zs"),
    ("Spacing_Mark", "Mc"),
    ("Surrogate", "Cs"),
    ("Symbol", "S"),
    ("Titlecase_Letter", "Lt"),
    ("Unassigned", "Cn"),
    ("Uppercase_Letter", "Lu"),
    ("cntrl", "Cc"),
    ("digit", "Nd"),
    ("punct", "P"),
];

/// Go's `unicodeTable`: the crate's name for the table Go finds for `name`, and whether it is
/// used as is (`false`: inverted, as Go's `Assigned` is unassigned inverted).
fn unicode_table(name: &str) -> Option<(String, bool)> {
    let name = canonical_name(name);
    match name.as_str() {
        "Any" => return Some(("Any".into(), true)),
        "Assigned" => return Some(("gc=Cn".into(), false)),
        "Ascii" => return Some(("ASCII".into(), true)),
        "Lc" => return Some(("gc=LC".into(), true)),
        _ => {}
    }
    if let Some(cat) = CATEGORIES.iter().find(|&&c| c == name) {
        return Some((format!("gc={cat}"), true));
    }
    if let Some(script) = SCRIPTS.iter().find(|&&s| s == name) {
        return Some((format!("sc={script}"), true));
    }
    CATEGORY_ALIASES.iter().find(|(alias, _)| canonical_name(alias) == name).map(|(_, cat)| (format!("gc={cat}"), true))
}

/// One escaped rune, or a class no text matches for a surrogate (Go keeps those as runes).
fn escape_rune(r: u32) -> String {
    char::from_u32(r).map_or_else(|| r"[^\x00-\x{10FFFF}]".to_string(), |c| regex::escape(c.encode_utf8(&mut [0; 4])))
}

/// `lo-hi` inside a class, with the surrogates (which no text holds) cut out.
fn push_range(items: &mut String, lo: u32, hi: u32) {
    let (lo, hi) = (if (0xD800..=0xDFFF).contains(&lo) { 0xE000 } else { lo }, if (0xD800..=0xDFFF).contains(&hi) { 0xD7FF } else { hi });
    if lo > hi {
        return;
    }
    items.push_str(&escape_rune(lo));
    if hi != lo {
        items.push('-');
        items.push_str(&escape_rune(hi));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn go_err(pattern: &str) -> Option<String> {
        compile(pattern).err()
    }

    #[test]
    fn errors_read_like_go() {
        let nested = format!("{}a{}", "(".repeat(1001), ")".repeat(1001));
        for (pattern, want) in [
            ("[", "missing closing ]: `[`"),
            ("a[bc", "missing closing ]: `[bc`"),
            ("a(b", "missing closing ): `a(b`"),
            ("a)", "unexpected ): `a)`"),
            ("*a", "missing argument to repetition operator: `*`"),
            ("a|*", "missing argument to repetition operator: `*`"),
            ("(?i)*", "missing argument to repetition operator: `*`"),
            ("\\", "trailing backslash at end of expression: ``"),
            ("a**", "invalid nested repetition operator: `**`"),
            ("a+*", "invalid nested repetition operator: `+*`"),
            ("a*?*", "invalid nested repetition operator: `*?*`"),
            ("a**?", "invalid nested repetition operator: `**?`"),
            ("a{2}*", "invalid nested repetition operator: `{2}*`"),
            ("a*{2}", "invalid nested repetition operator: `*{2}`"),
            ("a{2,1}", "invalid repeat count: `{2,1}`"),
            ("x{1001}", "invalid repeat count: `{1001}`"),
            ("x{1,1001}?", "invalid repeat count: `{1,1001}`"),
            ("x{100000000}", "invalid repeat count: `{100000000}`"),
            ("((a{100}){100}){100}", "invalid repeat count: `{100}`"),
            ("(?P<n", "invalid named capture: `(?P<n`"),
            ("a(?P<>x)", "invalid named capture: `(?P<>`"),
            ("(?P<a-b>x)", "invalid named capture: `(?P<a-b>`"),
            ("[z-a]", "invalid character class range: `z-a`"),
            ("[a-c0-9x-b]", "invalid character class range: `x-b`"),
            ("[[:foo:]]", "invalid character class range: `[:foo:]`"),
            (r"\p{Foo}", r"invalid character class range: `\p{Foo}`"),
            (r"\p{Old_Italic}", r"invalid character class range: `\p{Old_Italic}`"),
            (r"\pé", r"invalid character class range: `\pé`"),
            (r"\p", r"invalid character class range: `\p`"),
            (r"\p{", r"invalid character class range: `\p{`"),
            (r"\8", r"invalid escape sequence: `\8`"),
            (r"\C", r"invalid escape sequence: `\C`"),
            (r"\Z", r"invalid escape sequence: `\Z`"),
            (r"\xZ", r"invalid escape sequence: `\xZ`"),
            (r"\x{41", r"invalid escape sequence: `\x{41`"),
            (r"\x{110000}", r"invalid escape sequence: `\x{110000`"),
            (r"[a-\d]", r"invalid escape sequence: `\d`"),
            ("(?i", "invalid or unsupported Perl syntax: `(?i`"),
            ("(?z)", "invalid or unsupported Perl syntax: `(?z`"),
            ("(?x)", "invalid or unsupported Perl syntax: `(?x`"),
            ("(?i-)", "invalid or unsupported Perl syntax: `(?i-)`"),
            ("(?=a)", "invalid or unsupported Perl syntax: `(?=`"),
            ("(?<=a)", "invalid named capture: `(?<=a)`"),
            ("(?!a)", "invalid or unsupported Perl syntax: `(?!`"),
        ] {
            assert_eq!(go_err(pattern).as_deref(), Some(format!("error parsing regexp: {want}").as_str()), "{pattern}");
        }
        assert_eq!(go_err(&nested), Some(format!("error parsing regexp: expression nests too deeply: `{nested}`")));
        let large = format!("a{{1000}}b{{1000}}(?:{}){{1000}}", "x".repeat(3356));
        assert_eq!(go_err(&large), Some(format!("error parsing regexp: expression too large: `{large}`")));
    }

    #[test]
    fn go_accepts_what_the_crate_alone_refuses() {
        for (pattern, hit, miss) in [
            ("a{,5}", "a{,5}", "aaaaa"),
            ("a{", "xa{", "a"),
            ("a{x}", "a{x}", "ax"),
            ("x{01}", "x{01}", "x"),
            ("x{1,01}", "x{1,01}", "x"),
            (r"\Q.\E", "a.b", "ab"),
            (r"\Qfault %d\E", "fault %d", "fault 3"),
            (r"\Qa*", "a*", "aa"),
            ("^*a", "a", "b"),
            ("(?P<n>a)(?P<n>b)", "ab", "a"),
            ("(?P<1>a)", "a", "b"),
            ("(?)a", "a", "b"),
            (r"\_", "_", "a"),
            (r"\x{41}\101", "AA", "A"),
            (r"\p{greek}", "α", "a"),
            (r"\p{Cased_Letter}", "a", "1"),
            (r"\P{^L}", "a", "1"),
            (r"[^\p{Assigned}]", "\u{0378}", "a"),
        ] {
            let re = compile(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert!(re.is_match(hit), "{pattern} misses {hit:?}");
            assert!(!re.is_match(miss), "{pattern} matches {miss:?}");
        }
    }

    #[test]
    fn perl_classes_and_boundaries_are_ascii() {
        for (pattern, hit, miss) in [
            (r"\d", "3", "٣"),
            (r"caf\w", "cafe", "café"),
            (r"and\scaf", "and caf", "and\u{a0}caf"),
            (r"\bcaf\b", "café", "cafe"),
            (r"[\d]", "3", "٣"),
            (r"\D", "٣", "3"),
            (r"[[:alpha:]]", "a", "é"),
        ] {
            let re = compile(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert!(re.is_match(hit), "{pattern} misses {hit:?}");
            assert!(!re.is_match(miss), "{pattern} matches {miss:?}");
        }
    }

    #[test]
    fn flags_scope_as_in_go() {
        for (pattern, hit, miss) in [
            ("(?i)a", "A", "b"),
            ("(?i:a)b", "Ab", "AB"),
            ("(?i)a(?-i)b", "Ab", "AB"),
            ("((?i)a)b", "Ab", "AB"),
            ("(?s).", "\n", ""),
            (".", "x", "\n"),
            ("(?m)^b", "a\nb", "ab"),
            ("^b", "b", "a\nb"),
            ("^a+(?i)?$", "", "b"),
            ("^a*(?i)*b$", "aab", "ba"),
            ("^a\\Q\\E*$", "", "b"),
            ("^(ab)*(?i)*(?s)+c$", "ababc", "abac"),
            ("(?i)a|b", "B", "c"),
        ] {
            let re = compile(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert!(re.is_match(hit), "{pattern} misses {hit:?}");
            assert!(miss.is_empty() || !re.is_match(miss), "{pattern} matches {miss:?}");
        }
    }

    #[test]
    fn unicode_tables_are_the_crates_not_gos() {
        // Go 1.26 matches neither (Unicode 15.0); the crate's 16.0 tables match both. If a crate
        // bump changes this, update the module docs and the Rust port design's note (#984).
        for (pattern, hit) in [(r"\p{Han}", "\u{2EBF0}"), ("(?i)\u{264}", "\u{A7CB}")] {
            let re = compile(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert!(re.is_match(hit), "{pattern} misses {hit:?}");
        }
    }

    #[test]
    fn non_capturing_groups_nest_as_deep_as_go_takes() {
        let wrap = |open: &str, inner: &str, close: &str, n: usize| format!("{}{inner}{}", open.repeat(n), close.repeat(n));
        for (pattern, hit) in [
            (wrap("(?:", "a", ")", 4001), "a".to_string()),
            (wrap("(?:", "a", ")", 100_000), "a".to_string()),
            (wrap("(?i:", "a", ")", 4001), "A".to_string()),
            (wrap("(?:x", "a", ")", 4001), format!("{}a", "x".repeat(4001))),
            (wrap("(?:x|", "a", ")", 4001), "a".to_string()),
            (wrap("(?:", "(a)?", ")", 4001), "a".to_string()),
        ] {
            let head = &pattern[..8];
            let re = compile(&pattern).unwrap_or_else(|e| panic!("{head}...: {}", &e[..80]));
            assert!(re.is_match(&hit), "{head}... misses");
        }
        let deep = wrap("(?:", "a", ")*", 4001);
        assert_eq!(go_err(&deep), Some(format!("error parsing regexp: expression nests too deeply: `{deep}`")));
    }

    #[test]
    fn largest_unicode_repeats_compile_as_in_go() {
        for (pattern, hit) in [
            (r"\pL{1000}", "a".repeat(1000)),
            (r"(?i)\pL{1000}", "A".repeat(1000)),
            (r"\PL{1000}", "1".repeat(1000)),
            (r"(?s).{1000}", "\n".repeat(1000)),
            (r"\pL{1000}\pL{1000}\pL{1000}", "a".repeat(3000)),
        ] {
            let re = compile(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert!(re.is_match(&hit), "{pattern} misses");
            assert!(!re.is_match(&hit[1..]), "{pattern} matches one short");
        }
        assert_eq!(go_err(r"(?:\pL{1000}){2}").as_deref(), Some("error parsing regexp: invalid repeat count: `{2}`"));
    }

    #[test]
    fn every_unicode_name_go_takes_compiles() {
        let names =
            CATEGORIES.iter().chain(SCRIPTS.iter()).map(|s| (*s).to_string()).chain(CATEGORY_ALIASES.iter().map(|(a, _)| (*a).to_string()));
        for name in names.chain(["Any", "Assigned", "ASCII", "lc"].map(String::from)) {
            let pattern = format!(r"\p{{{name}}}");
            match unicode_table(&name) {
                Some(_) => assert!(compile(&pattern).is_ok(), "{pattern}: {:?}", compile(&pattern).err()),
                None => assert!(canonical_name(&name) != name, "{name}"),
            }
        }
    }
}
