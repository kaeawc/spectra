//! Go's `encoding/csv` reader with `FieldsPerRecord = -1` and the other options at their
//! defaults, as far as nettop's output needs it: comma-separated, `"quoted"` fields with `""`
//! escapes that may span lines, `\r\n` read as `\n`, empty lines skipped. Go's callers stop at
//! the first error, so a malformed record ends [`records`] there.

/// Every record of `input` up to the end or the first record Go's reader rejects.
pub fn records(input: &str) -> Vec<Vec<String>> {
    let mut r = Reader { rest: input };
    let mut out = Vec::new();
    while let Some(Ok(rec)) = r.next_record() {
        out.push(rec);
    }
    out
}

struct Reader<'a> {
    rest: &'a str,
}

/// A bare `"` in an unquoted field, or a stray `"` in a quoted one.
struct ParseError;

impl<'a> Reader<'a> {
    /// The next line with `\r\n` turned into `\n`; the last line gets a `\n` too.
    fn read_line(&mut self) -> Option<String> {
        if self.rest.is_empty() {
            return None;
        }
        let (line, rest) = match self.rest.find('\n') {
            Some(i) => (&self.rest[..=i], &self.rest[i + 1..]),
            None => (self.rest, ""),
        };
        self.rest = rest;
        let mut line = line.to_string();
        if line.ends_with("\r\n") {
            line.truncate(line.len() - 2);
            line.push('\n');
        } else if !line.ends_with('\n') {
            // Go drops a trailing \r before EOF.
            if line.ends_with('\r') {
                line.pop();
            }
            line.push('\n');
        }
        Some(line)
    }

    fn next_record(&mut self) -> Option<Result<Vec<String>, ParseError>> {
        let mut line = loop {
            let line = self.read_line()?;
            if line != "\n" {
                break line;
            }
        };
        let mut fields = Vec::new();
        loop {
            if let Some(quoted) = line.strip_prefix('"') {
                let (field, rest) = match self.quoted_field(quoted.to_string()) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                fields.push(field);
                match rest {
                    Some(rest) => line = rest,
                    None => return Some(Ok(fields)),
                }
                continue;
            }
            let end = line.find(',');
            let field = match end {
                Some(i) => &line[..i],
                None => line.strip_suffix('\n').unwrap_or(&line),
            };
            if field.contains('"') {
                return Some(Err(ParseError));
            }
            fields.push(field.to_string());
            match end {
                Some(i) => line = line[i + 1..].to_string(),
                None => return Some(Ok(fields)),
            }
        }
    }

    /// A quoted field starting after its opening quote: the field, and what follows its comma
    /// (`None` when the record ended).
    fn quoted_field(&mut self, mut line: String) -> Result<(String, Option<String>), ParseError> {
        let mut field = String::new();
        loop {
            match line.find('"') {
                Some(i) => {
                    field.push_str(&line[..i]);
                    let after = &line[i + 1..];
                    if let Some(rest) = after.strip_prefix('"') {
                        field.push('"');
                        line = rest.to_string();
                    } else if let Some(rest) = after.strip_prefix(',') {
                        return Ok((field, Some(rest.to_string())));
                    } else if after == "\n" || after.is_empty() {
                        return Ok((field, None));
                    } else {
                        return Err(ParseError);
                    }
                }
                None => {
                    // The field continues on the next line; at EOF Go reports ErrQuote.
                    field.push_str(&line);
                    line = self.read_line().ok_or(ParseError)?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::records;

    fn strs(rows: &[&[&str]]) -> Vec<Vec<String>> {
        rows.iter().map(|r| r.iter().map(|s| (*s).to_string()).collect()).collect()
    }

    #[test]
    fn plain_records_with_empty_fields() {
        assert_eq!(records(",bytes_in,bytes_out,\ncurl.1,5,6,\n"), strs(&[&["", "bytes_in", "bytes_out", ""], &["curl.1", "5", "6", ""]]));
    }

    #[test]
    fn crlf_blank_lines_and_no_final_newline() {
        assert_eq!(records("a,b\r\n\n\r\nc,d"), strs(&[&["a", "b"], &["c", "d"]]));
    }

    #[test]
    fn quoted_fields_escape_and_span_lines() {
        assert_eq!(records("\"a,\"\"b\",c\n\"x\ny\",z\n"), strs(&[&["a,\"b", "c"], &["x\ny", "z"]]));
    }

    #[test]
    fn a_bare_quote_stops_reading() {
        assert_eq!(records("a,b\nna\"me.1,2,3\nc,d\n"), strs(&[&["a", "b"]]));
        assert_eq!(records("\"a\"x,b\nc\n"), strs(&[]));
        assert_eq!(records("\"open\n"), strs(&[]));
    }
}
