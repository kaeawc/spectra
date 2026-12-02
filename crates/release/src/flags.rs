//! Go's `flag` package, as the Go tool parsed its arguments: `-name value`, `--name value`,
//! `-name=value`, parsing stops at the first non-flag argument or after `--`, and the errors
//! carry Go's text. Every flag here takes a value; none is boolean.

use std::collections::BTreeMap;

/// What a flag holds.
enum Slot {
    Str(String),
    Int(i64),
    List(Vec<String>),
}

/// A set of flags for one subcommand.
#[derive(Default)]
pub struct FlagSet {
    slots: BTreeMap<&'static str, Slot>,
    args: Vec<String>,
}

impl FlagSet {
    pub fn string(mut self, name: &'static str) -> Self {
        self.slots.insert(name, Slot::Str(String::new()));
        self
    }

    pub fn int(mut self, name: &'static str) -> Self {
        self.slots.insert(name, Slot::Int(0));
        self
    }

    /// A repeatable flag: each use appends (Go's `flag.Var` with a list value).
    pub fn list(mut self, name: &'static str) -> Self {
        self.slots.insert(name, Slot::List(Vec::new()));
        self
    }

    pub fn str(&self, name: &str) -> &str {
        match self.slots.get(name) {
            Some(Slot::Str(s)) => s,
            _ => "",
        }
    }

    pub fn get_int(&self, name: &str) -> i64 {
        match self.slots.get(name) {
            Some(Slot::Int(n)) => *n,
            _ => 0,
        }
    }

    pub fn get_list(&self, name: &str) -> &[String] {
        match self.slots.get(name) {
            Some(Slot::List(v)) => v,
            _ => &[],
        }
    }

    /// The arguments left after the flags.
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Go's `FlagSet.Parse`.
    pub fn parse(&mut self, args: &[String]) -> Result<(), String> {
        let mut rest = args;
        while let Some(s) = rest.first() {
            if s.len() < 2 || !s.starts_with('-') {
                break;
            }
            let minuses = if s.as_bytes()[1] == b'-' { 2 } else { 1 };
            if s == "--" {
                rest = &rest[1..];
                break;
            }
            let name = &s[minuses..];
            if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
                return Err(format!("bad flag syntax: {s}"));
            }
            rest = &rest[1..];
            let (name, mut value) = match name[1..].find('=') {
                Some(i) => (&name[..=i], Some(name[i + 2..].to_string())),
                None => (name, None),
            };
            let Some(slot) = self.slots.get_mut(name) else {
                if name == "help" || name == "h" {
                    return Err("flag: help requested".to_string());
                }
                return Err(format!("flag provided but not defined: -{name}"));
            };
            if value.is_none()
                && let Some((next, after)) = rest.split_first()
            {
                value = Some(next.clone());
                rest = after;
            }
            let Some(value) = value else {
                return Err(format!("flag needs an argument: -{name}"));
            };
            set(slot, &value).map_err(|e| format!("invalid value {} for flag -{name}: {e}", quote(&value)))?;
        }
        self.args = rest.to_vec();
        Ok(())
    }
}

fn set(slot: &mut Slot, value: &str) -> Result<(), &'static str> {
    match slot {
        Slot::Str(s) => *s = value.to_string(),
        Slot::List(v) => v.push(value.to_string()),
        Slot::Int(n) => *n = parse_int(value)?,
    }
    Ok(())
}

/// Go's `strconv.ParseInt(s, 0, 64)` with `flag`'s error words: an optional sign, then a `0x`,
/// `0o`, `0b` or `0` (octal) prefix, and `_` between digits.
pub fn parse_int(s: &str) -> Result<i64, &'static str> {
    const SYNTAX: &str = "parse error";
    const RANGE: &str = "value out of range";
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let lower = body.to_ascii_lowercase();
    let (base, digits) = if let Some(d) = lower.strip_prefix("0x") {
        (16, d)
    } else if let Some(d) = lower.strip_prefix("0o") {
        (8, d)
    } else if let Some(d) = lower.strip_prefix("0b") {
        (2, d)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, &lower[1..])
    } else {
        (10, lower.as_str())
    };
    if digits.is_empty() && base != 8 {
        return Err(SYNTAX);
    }
    let mut n: u64 = 0;
    let mut underscores = false;
    for c in digits.chars() {
        if c == '_' {
            underscores = true;
            continue;
        }
        let d = c.to_digit(base).ok_or(SYNTAX)?;
        n = n.checked_mul(u64::from(base)).and_then(|n| n.checked_add(u64::from(d))).ok_or(RANGE)?;
    }
    if underscores && !underscore_ok(s) {
        return Err(SYNTAX);
    }
    let limit = if neg { i64::MIN.unsigned_abs() } else { i64::MAX.unsigned_abs() };
    if n > limit {
        return Err(RANGE);
    }
    Ok(if neg { 0i64.wrapping_sub_unsigned(n) } else { i64::try_from(n).map_err(|_| RANGE)? })
}

/// Go's `underscoreOK`: underscores only between digits, or between a base prefix and a digit.
fn underscore_ok(s: &str) -> bool {
    let b = s.strip_prefix(['+', '-']).unwrap_or(s).as_bytes();
    let (mut i, mut saw, mut hex) = (0, b'^', false);
    if b.len() >= 2 && b[0] == b'0' && matches!(b[1].to_ascii_lowercase(), b'b' | b'o' | b'x') {
        (i, saw, hex) = (2, b'0', b[1].eq_ignore_ascii_case(&b'x'));
    }
    for &c in &b[i..] {
        if c.is_ascii_digit() || (hex && c.is_ascii_hexdigit()) {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
    }
    saw != b'_'
}

/// Go's `%q` of a flag value.
pub fn quote(s: &str) -> String {
    spectra_protocol::release::go_quote(s)
}

#[cfg(test)]
mod tests;
