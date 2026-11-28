//! The streaming Label scan of a plist too large to parse (Go's `startup/plistlabel.go`), over a
//! small XML tokenizer that reports errors in `encoding/xml`'s words for the cases a plist hits:
//! a truncated document, a mismatched or stray end tag.

/// Why the scan found no label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// The top-level dict has no Label (Go's `errNoLabel`).
    NoLabel,
    /// Anything else, as Go's error text.
    Other(String),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanError::NoLabel => f.write_str(super::NO_LABEL),
            ScanError::Other(s) => f.write_str(s),
        }
    }
}

enum Token {
    Start(String),
    End,
    Text(String),
}

/// A pull tokenizer over XML bytes: elements, character data and the markup a plist carries
/// (`<?xml?>`, `<!DOCTYPE>`, comments, CDATA).
struct Tokenizer<'a> {
    b: &'a [u8],
    pos: usize,
    line: usize,
    stack: Vec<String>,
    /// A self-closing element's end, returned after its start.
    pending_end: bool,
}

impl<'a> Tokenizer<'a> {
    fn new(b: &'a [u8]) -> Self {
        Tokenizer { b, pos: 0, line: 1, stack: Vec::new(), pending_end: false }
    }

    fn syntax(&self, msg: &str) -> String {
        format!("XML syntax error on line {}: {msg}", self.line)
    }

    fn advance(&mut self, n: usize) {
        let end = (self.pos + n).min(self.b.len());
        self.line += self.b[self.pos..end].iter().filter(|&&c| c == b'\n').count();
        self.pos = end;
    }

    /// Skips to just past `pat`; an unexpected EOF when it never comes.
    fn skip_past(&mut self, pat: &[u8]) -> Result<(), String> {
        match self.b[self.pos..].windows(pat.len()).position(|w| w == pat) {
            Some(i) => {
                self.advance(i + pat.len());
                Ok(())
            }
            None => {
                self.advance(self.b.len() - self.pos);
                Err(self.syntax("unexpected EOF"))
            }
        }
    }

    /// The next token; `Ok(None)` at a clean end of input.
    fn next(&mut self) -> Result<Option<Token>, String> {
        if std::mem::take(&mut self.pending_end) {
            self.stack.pop();
            return Ok(Some(Token::End));
        }
        loop {
            if self.pos >= self.b.len() {
                if self.stack.is_empty() {
                    return Ok(None);
                }
                return Err(self.syntax("unexpected EOF"));
            }
            if self.b[self.pos] != b'<' {
                let end = self.b[self.pos..].iter().position(|&c| c == b'<').map_or(self.b.len(), |i| self.pos + i);
                let text = unescape(&String::from_utf8_lossy(&self.b[self.pos..end]));
                self.advance(end - self.pos);
                return Ok(Some(Token::Text(text)));
            }
            let rest = &self.b[self.pos..];
            if rest.starts_with(b"<?") {
                self.skip_past(b"?>")?;
            } else if rest.starts_with(b"<!--") {
                self.skip_past(b"-->")?;
            } else if rest.starts_with(b"<![CDATA[") {
                let start = self.pos + 9;
                self.skip_past(b"]]>")?;
                return Ok(Some(Token::Text(String::from_utf8_lossy(&self.b[start..self.pos - 3]).into_owned())));
            } else if rest.starts_with(b"<!") {
                self.skip_past(b">")?;
            } else if rest.starts_with(b"</") {
                return self.end_tag().map(Some);
            } else {
                return self.start_tag().map(Some);
            }
        }
    }

    fn name_at(&self, from: usize) -> (String, usize) {
        let n = self.b[from..].iter().take_while(|&&c| !(c.is_ascii_whitespace() || c == b'>' || c == b'/')).count();
        let full = String::from_utf8_lossy(&self.b[from..from + n]).into_owned();
        // encoding/xml keeps the local part of a prefixed name.
        let local = full.rsplit_once(':').map_or(full.clone(), |(_, l)| l.to_string());
        (local, n)
    }

    fn end_tag(&mut self) -> Result<Token, String> {
        let (name, n) = self.name_at(self.pos + 2);
        self.advance(2 + n);
        self.skip_past(b">")?;
        match self.stack.pop() {
            None => Err(self.syntax(&format!("unexpected end element </{name}>"))),
            Some(open) if open != name => Err(self.syntax(&format!("element <{open}> closed by </{name}>"))),
            Some(_) => Ok(Token::End),
        }
    }

    fn start_tag(&mut self) -> Result<Token, String> {
        let (name, n) = self.name_at(self.pos + 1);
        if name.is_empty() {
            return Err(self.syntax("expected element name after <"));
        }
        self.advance(1 + n);
        // Attributes: skip to the closing `>`, honouring quotes.
        let mut quote: Option<u8> = None;
        loop {
            let Some(&c) = self.b.get(self.pos) else { return Err(self.syntax("unexpected EOF")) };
            match (quote, c) {
                (Some(q), c) if c == q => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(c),
                (None, b'>') => {
                    let self_closing = self.pos > 0 && self.b[self.pos - 1] == b'/';
                    self.advance(1);
                    self.stack.push(name.clone());
                    if self_closing {
                        self.pending_end = true;
                    }
                    return Ok(Token::Start(name));
                }
                _ => {}
            }
            self.advance(1);
        }
    }

    /// Go's `Decoder.Skip`: consumes tokens up to the end of the element just started.
    fn skip(&mut self) -> Result<(), String> {
        let mut depth = 1;
        while depth > 0 {
            match self.next()? {
                Some(Token::Start(_)) => depth += 1,
                Some(Token::End) => depth -= 1,
                Some(Token::Text(_)) => {}
                None => return Err(self.syntax("unexpected EOF")),
            }
        }
        Ok(())
    }

    /// Go's `DecodeElement(&s, start)` for a string: the element's own character data, with
    /// nested elements skipped.
    fn element_text(&mut self) -> Result<String, String> {
        let mut out = String::new();
        loop {
            match self.next()? {
                Some(Token::Text(t)) => out.push_str(&t),
                Some(Token::Start(_)) => self.skip()?,
                Some(Token::End) => return Ok(out),
                None => return Err(self.syntax("unexpected EOF")),
            }
        }
    }
}

/// The five predefined entities and numeric character references.
fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let ent = &tail[1..end];
        let ch = match ent {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .map(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').map(|d| d.parse().ok()))
                .flatten()
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=end]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The string value of the top-level dict's Label key, every other value skipped (Go's
/// `scanPlistLabel`). Binary plists are not scanned: their offset table is at the end.
pub fn scan_plist_label(data: &[u8]) -> Result<String, ScanError> {
    if data.starts_with(b"bplist00") {
        return Err(ScanError::Other("binary plist: the label scan reads XML plists only".into()));
    }
    let scan = |e: String| ScanError::Other(format!("scan: {e}"));
    let mut t = Tokenizer::new(data);
    let (mut depth, mut is_label, mut label) = (0, false, String::new());
    loop {
        let tok = match t.next() {
            Ok(Some(tok)) => tok,
            Ok(None) => return Err(scan("EOF".into())),
            Err(e) => return Err(scan(e)),
        };
        match tok {
            Token::Start(name) => {
                depth += 1;
                if depth == 1 && name != "plist" {
                    return Err(ScanError::Other(format!("root element is <{name}>, not <plist>")));
                }
                if depth == 2 && name != "dict" {
                    return Err(ScanError::Other(format!("top-level value is <{name}>, not a dict")));
                }
                if depth < 3 {
                    continue;
                }
                depth -= 1;
                scan_entry(&mut t, &name, &mut is_label, &mut label)?;
            }
            Token::End => {
                depth -= 1;
                if depth == 1 {
                    return if label.is_empty() { Err(ScanError::NoLabel) } else { Ok(label) };
                }
            }
            Token::Text(_) => {}
        }
    }
}

/// One element of the top-level dict: a key, or the value after one. The last Label wins, as it
/// does when the plist is parsed.
fn scan_entry(t: &mut Tokenizer<'_>, name: &str, is_label: &mut bool, label: &mut String) -> Result<(), ScanError> {
    if *is_label {
        *is_label = false;
        if name != "string" {
            return Err(ScanError::Other(format!("the Label value is a <{name}>, not a string")));
        }
        *label = t.element_text().map_err(|e| ScanError::Other(format!("label value: {e}")))?;
    } else if name == "key" {
        let k = t.element_text().map_err(|e| ScanError::Other(format!("key: {e}")))?;
        *is_label = k == "Label";
    } else {
        t.skip().map_err(|e| ScanError::Other(format!("scan: {e}")))?;
    }
    Ok(())
}
