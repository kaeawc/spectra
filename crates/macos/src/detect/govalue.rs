//! Go's views of decoded JSON: `plistScalar` (the text `plutil -extract <key> raw` printed) and
//! `fmt`'s `%v` of a `map[string]any` value, with `strconv`'s shortest `'g'` floats.

use serde_json::Value;

/// The string form of a top-level plist value, as Go's `plistScalar` gives it: strings as they
/// are, integral numbers without a fraction, other numbers in `'g'` form, `true`/`false`, and
/// `%v` for anything else; "" for a missing key or `null`.
pub fn plist_scalar(dict: Option<&serde_json::Map<String, Value>>, key: &str) -> String {
    match dict.and_then(|d| d.get(key)) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => {
            let f = n.as_f64().unwrap_or(0.0);
            if f.fract() == 0.0 && f.abs() < 9.223_372_036_854_775e18 { format!("{}", f as i64) } else { format_g(f) }
        }
        Some(Value::Bool(b)) => b.to_string(),
        Some(v) => go_v(v),
    }
}

/// `fmt.Sprintf("%v", v)` for a value `encoding/json` decoded into `any`.
pub fn go_v(v: &Value) -> String {
    match v {
        Value::Null => "<nil>".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => format_g(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => s.clone(),
        Value::Array(items) => format!("[{}]", items.iter().map(go_v).collect::<Vec<_>>().join(" ")),
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys.iter().map(|k| format!("{k}:{}", go_v(&m[k.as_str()]))).collect();
            format!("map[{}]", parts.join(" "))
        }
    }
}

/// `strconv.FormatFloat(f, 'g', -1, 64)`: the shortest digits that round-trip, in `%e` form when
/// the decimal exponent is below -4 or at least 6 (Go's precision for shortest output).
pub fn format_g(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    // Rust's `{:e}` is the shortest round-trip mantissa: `-1.2345e-7`.
    let e = format!("{f:e}");
    let (mantissa, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let neg = mantissa.starts_with('-');
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let sign = if neg { "-" } else { "" };
    if !(-4..6).contains(&exp) {
        let (first, rest) = digits.split_at(1);
        let frac = if rest.is_empty() { String::new() } else { format!(".{rest}") };
        let esign = if exp < 0 { '-' } else { '+' };
        return format!("{sign}{first}{frac}e{esign}{:02}", exp.unsigned_abs());
    }
    let dp = exp + 1;
    let nd = digits.len() as i32;
    let body = if dp <= 0 {
        format!("0.{}{digits}", "0".repeat(dp.unsigned_abs() as usize))
    } else if dp >= nd {
        format!("{digits}{}", "0".repeat((dp - nd) as usize))
    } else {
        let (int, frac) = digits.split_at(dp as usize);
        format!("{int}.{frac}")
    };
    format!("{sign}{body}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn format_g_matches_strconv() {
        for (f, want) in [
            (1.5, "1.5"),
            (1e6, "1e+06"),
            (123456.0, "123456"),
            (1234567.5, "1.2345675e+06"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (-2.25, "-2.25"),
            (1e21, "1e+21"),
            (0.1, "0.1"),
        ] {
            assert_eq!(format_g(f), want, "{f}");
        }
    }

    #[test]
    fn plist_scalar_matches_go() {
        let d = json!({"s": "x", "i": 42, "f": 1.25, "b": true, "n": null, "a": ["p", 1, false], "m": {"z": 1, "a": "b"}});
        let m = d.as_object();
        assert_eq!(plist_scalar(m, "s"), "x");
        assert_eq!(plist_scalar(m, "i"), "42");
        assert_eq!(plist_scalar(m, "f"), "1.25");
        assert_eq!(plist_scalar(m, "b"), "true");
        assert_eq!(plist_scalar(m, "n"), "");
        assert_eq!(plist_scalar(m, "missing"), "");
        assert_eq!(plist_scalar(m, "a"), "[p 1 false]");
        assert_eq!(plist_scalar(m, "m"), "map[a:b z:1]");
        assert_eq!(plist_scalar(None, "s"), "");
    }
}
