//! Go's `encoding/json` decoding as the helper uses it, error texts included: `json.Unmarshal`
//! into the request and the flat parameter structs, and the strict `json.Decoder` the launchd
//! methods use (unknown fields refused, one value only). Raw members (`json.RawMessage`) keep
//! their exact bytes.

use spectra_base::gojsondecode::{check_valid, match_field};

/// The kind of a raw JSON value, as Go's `UnmarshalTypeError` names it.
fn kind_name(raw: &[u8]) -> &'static str {
    match raw.first() {
        Some(b'{') => "object",
        Some(b'[') => "array",
        Some(b'"') => "string",
        Some(b't' | b'f') => "bool",
        Some(b'n') => "null",
        _ => "number",
    }
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

fn skip_space(data: &[u8], mut i: usize) -> usize {
    while i < data.len() && is_space(data[i]) {
        i += 1;
    }
    i
}

/// The end of the string starting at `data[start] == '"'`, or `None` when it does not close.
fn string_end(data: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < data.len() {
        match data[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// The end of the JSON value starting at `start` (no leading space), or `None` when the input
/// ends inside it. The value's syntax is not checked; callers check it first.
fn value_end(data: &[u8], start: usize) -> Option<usize> {
    match *data.get(start)? {
        b'"' => string_end(data, start),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut i = start;
            while i < data.len() {
                match data[i] {
                    b'"' => {
                        i = string_end(data, i)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < data.len() && !matches!(data[i], b',' | b'}' | b']' | b':') && !is_space(data[i]) {
                i += 1;
            }
            Some(i)
        }
    }
}

/// A decoded JSON string literal; invalid UTF-8 and lone surrogates become U+FFFD as in Go.
fn unquote(raw: &[u8]) -> String {
    serde_json::from_slice::<String>(raw).unwrap_or_else(|_| {
        let text = String::from_utf8_lossy(raw);
        serde_json::from_str::<String>(&text).unwrap_or_else(|_| text.trim_matches('"').to_string())
    })
}

/// The members of a valid JSON object, in document order, with their raw values.
fn object_members(raw: &[u8]) -> Vec<(String, &[u8])> {
    let mut out = Vec::new();
    let mut i = skip_space(raw, 1);
    while i < raw.len() && raw[i] == b'"' {
        let Some(kend) = string_end(raw, i) else { break };
        let key = unquote(&raw[i..kend]);
        i = skip_space(raw, kend);
        i = skip_space(raw, i + 1); // past ':'
        let Some(vend) = value_end(raw, i) else { break };
        out.push((key, &raw[i..vend]));
        i = skip_space(raw, vend);
        if raw.get(i) == Some(&b',') {
            i = skip_space(raw, i + 1);
        }
    }
    out
}

/// A Go struct's identity for error messages: `name` is `reflect.Type.Name()` (empty for an
/// anonymous struct), `type_string` is `reflect.Type.String()`.
pub struct Spec {
    pub name: &'static str,
    pub type_string: &'static str,
    pub fields: &'static [&'static str],
}

/// Decodes field values and keeps the first error, as Go's `decodeState.saveError` does.
pub struct Fields<'s> {
    spec: &'s Spec,
    field: &'static str,
    err: Option<String>,
}

impl Fields<'_> {
    fn save(&mut self, value: &str, go_type: &str) {
        if self.err.is_none() {
            self.err =
                Some(format!("json: cannot unmarshal {value} into Go struct field {}.{} of type {go_type}", self.spec.name, self.field));
        }
    }

    fn save_plain(&mut self, msg: String) {
        if self.err.is_none() {
            self.err = Some(msg);
        }
    }

    /// A Go `string` field: `None` for `null` (the field keeps its value).
    pub fn string(&mut self, raw: &[u8]) -> Option<String> {
        match kind_name(raw) {
            "string" => Some(unquote(raw)),
            "null" => None,
            other => {
                self.save(other, "string");
                None
            }
        }
    }

    /// A Go `int` (64-bit) field: `None` for `null` or an error.
    pub fn int(&mut self, raw: &[u8]) -> Option<i64> {
        match kind_name(raw) {
            "number" => {
                let text = String::from_utf8_lossy(raw);
                match text.parse::<i64>() {
                    Ok(n) if !text.starts_with('+') => Some(n),
                    _ => {
                        self.save(&format!("number {text}"), "int");
                        None
                    }
                }
            }
            "null" => None,
            other => {
                self.save(other, "int");
                None
            }
        }
    }

    /// A Go `[]string` field: `Some(None)` for `null` (the slice is set to nil), `None` when it
    /// failed to decode at all. A `null` element keeps what the slice held there.
    pub fn strings(&mut self, raw: &[u8], current: &Option<Vec<String>>) -> Option<Option<Vec<String>>> {
        match kind_name(raw) {
            "array" => {
                let mut out = current.clone().unwrap_or_default();
                let mut n = 0;
                let mut i = skip_space(raw, 1);
                while i < raw.len() && raw[i] != b']' {
                    let Some(end) = value_end(raw, i) else { break };
                    if n >= out.len() {
                        out.push(String::new());
                    }
                    if let Some(s) = self.string(&raw[i..end]) {
                        out[n] = s;
                    }
                    n += 1;
                    i = skip_space(raw, end);
                    if raw.get(i) == Some(&b',') {
                        i = skip_space(raw, i + 1);
                    }
                }
                out.truncate(n);
                Some(Some(out))
            }
            "null" => Some(None),
            other => {
                self.save(other, "[]string");
                None
            }
        }
    }
}

/// Decodes the members of an object into a struct of `spec`; `strict` refuses unknown fields.
fn decode_object(raw: &[u8], spec: &Spec, strict: bool, set: &mut dyn FnMut(&'static str, &[u8], &mut Fields<'_>)) -> Result<(), String> {
    let mut f = Fields { spec, field: "", err: None };
    match kind_name(raw) {
        "object" => {
            for (key, value) in object_members(raw) {
                match match_field(&key, spec.fields) {
                    Some(name) => {
                        f.field = name;
                        set(name, value, &mut f);
                    }
                    None if strict => f.save_plain(format!("json: unknown field {}", spectra_host::goerr::quote(&key))),
                    None => {}
                }
            }
        }
        "null" => {}
        other => f.save_plain(format!("json: cannot unmarshal {other} into Go value of type {}", spec.type_string)),
    }
    f.err.map_or(Ok(()), Err)
}

/// Go's `json.Unmarshal(data, &v)` for a struct of `spec`: a syntax error first, then each
/// member handed to `set`, and the first type error.
pub fn unmarshal(data: &[u8], spec: &Spec, set: &mut dyn FnMut(&'static str, &[u8], &mut Fields<'_>)) -> Result<(), String> {
    check_valid(data)?;
    let start = skip_space(data, 0);
    let end = value_end(data, start).unwrap_or(data.len());
    decode_object(&data[start..end], spec, false, set)
}

/// The params helper `decodeStrict`: Go's `json.Decoder` with `DisallowUnknownFields`,
/// decoding exactly one value. Its errors are the decoder's (`EOF`, `unexpected EOF`, syntax),
/// then type and unknown-field errors, then "trailing data after params".
pub fn decode_strict(data: &[u8], spec: &Spec, set: &mut dyn FnMut(&'static str, &[u8], &mut Fields<'_>)) -> Result<(), String> {
    let start = skip_space(data, 0);
    if start == data.len() {
        return Err("EOF".into());
    }
    let end = match check_valid(data) {
        Ok(()) => value_end(data, start).unwrap_or(data.len()),
        Err(e) if e == "unexpected end of JSON input" => return Err("unexpected EOF".into()),
        Err(e) => {
            // The first value may be whole with something after it: an object or array ends at
            // its closing bracket; a scalar needs a space after it, as Go's decoder reads it.
            let end = value_end(data, start).filter(|&end| check_valid(&data[start..end]).is_ok()).ok_or_else(|| e.clone())?;
            let closed = matches!(data[start], b'{' | b'[');
            if !closed && !data.get(end).copied().is_some_and(is_space) {
                return Err(e);
            }
            end
        }
    };
    decode_object(&data[start..end], spec, true, set)?;
    if skip_space(data, end) < data.len() {
        return Err("trailing data after params".into());
    }
    Ok(())
}

/// One request as Go's `json.Unmarshal` into `helper.Request` reads it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Request<'a> {
    pub jsonrpc: String,
    /// The raw id (`json.RawMessage`), `None` when absent.
    pub id: Option<&'a [u8]>,
    pub method: String,
    pub params: Option<&'a [u8]>,
}

const REQUEST: Spec = Spec { name: "Request", type_string: "helper.Request", fields: &["jsonrpc", "id", "method", "params"] };

/// Go's `json.Unmarshal(raw, &req)`; any error is a parse error to the dispatcher.
pub fn parse_request(data: &[u8]) -> Result<Request<'_>, String> {
    check_valid(data)?;
    let start = skip_space(data, 0);
    let end = value_end(data, start).unwrap_or(data.len());
    let raw = &data[start..end];
    let mut req = Request::default();
    let mut f = Fields { spec: &REQUEST, field: "", err: None };
    match kind_name(raw) {
        "object" => {
            for (key, value) in object_members(raw) {
                let Some(name) = match_field(&key, REQUEST.fields) else { continue };
                f.field = name;
                match name {
                    "jsonrpc" => req.jsonrpc = f.string(value).unwrap_or(req.jsonrpc),
                    "method" => req.method = f.string(value).unwrap_or(req.method),
                    "id" => req.id = Some(value),
                    _ => req.params = Some(value),
                }
            }
        }
        "null" => {}
        other => f.save_plain(format!("json: cannot unmarshal {other} into Go value of type {}", REQUEST.type_string)),
    }
    f.err.map_or(Ok(req), Err)
}

/// Go's `json.Marshal` of a `json.RawMessage`: the text compacted, with `<`, `>`, `&`, U+2028
/// and U+2029 escaped; `None` (a nil message) is `null`.
pub fn compact(raw: Option<&[u8]>) -> Vec<u8> {
    let Some(raw) = raw else { return b"null".to_vec() };
    let mut out = Vec::with_capacity(raw.len());
    let mut in_string = false;
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i];
        if in_string {
            match c {
                b'\\' => {
                    out.extend_from_slice(&raw[i..(i + 2).min(raw.len())]);
                    i += 2;
                    continue;
                }
                b'"' => in_string = false,
                b'<' | b'>' | b'&' => {
                    out.extend_from_slice(format!("\\u00{c:02x}").as_bytes());
                    i += 1;
                    continue;
                }
                0xE2 if raw.get(i + 1) == Some(&0x80) && matches!(raw.get(i + 2), Some(0xA8 | 0xA9)) => {
                    out.extend_from_slice(if raw[i + 2] == 0xA8 { b"\\u2028" } else { b"\\u2029" });
                    i += 3;
                    continue;
                }
                _ => {}
            }
            out.push(c);
        } else if !is_space(c) {
            if c == b'"' {
                in_string = true;
            }
            out.push(c);
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests;
