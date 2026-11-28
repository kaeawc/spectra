//! Reading a plan file the way Go's `json.Unmarshal(data, &plan)` does (`readUninstallPlan`), so
//! a hand-edited or broken plan fails with Go's text: the scanner's syntax errors, the first
//! `UnmarshalTypeError` (innermost struct, field path, Go type), keys matched exactly or
//! case-insensitively, and `time.Time`'s own errors, which stop the decode at once.

use spectra_base::gojson::GoTime;

use super::{App, Item, Plan, Process};
use crate::gojsondecode::{Decoder, Field, Value, child_path, decode, match_field};

/// Decodes `data` into a [`Plan`]. The error is Go's text.
pub fn decode_plan(data: &[u8]) -> Result<Plan, String> {
    decode(data, |v| {
        let mut d = Decoder::default();
        let mut plan = empty_plan();
        match &v {
            Value::Object(_) => plan_fields(&mut d, &v, &mut plan)?,
            Value::Null => {}
            other => d.type_error(other.kind(), &Field::default(), "uninstall.Plan"),
        }
        match d.first_error {
            Some(e) => Err(e),
            None => Ok(plan),
        }
    })
}

fn empty_plan() -> Plan {
    Plan {
        schema: String::new(),
        created_at: GoTime::zero(),
        home: String::new(),
        uid: 0,
        app: App::default(),
        items: Vec::new(),
        processes: Vec::new(),
        launchd_labels: Vec::new(),
        limitations: Vec::new(),
        warnings: Vec::new(),
    }
}

fn fields<'v, 'a>(v: &'v Value<'a>) -> &'v [(String, Value<'a>)] {
    match v {
        Value::Object(f) => f,
        _ => &[],
    }
}

const PLAN_FIELDS: &[&str] =
    &["schema", "created_at", "home", "uid", "app", "items", "processes", "launchd_labels", "limitations", "warnings"];

fn plan_fields(d: &mut Decoder, v: &Value<'_>, p: &mut Plan) -> Result<(), String> {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, PLAN_FIELDS) else { continue };
        let ctx = Field { strukt: "Plan", path: name };
        match name {
            "schema" => d.string(val, &ctx, &mut p.schema),
            "created_at" => time(val, &mut p.created_at)?,
            "home" => d.string(val, &ctx, &mut p.home),
            "uid" => d.int(val, &ctx, "int64", &mut p.uid),
            "app" => object(d, val, &ctx, "uninstall.App", |d, v| app_fields(d, v, "app", &mut p.app))?,
            "items" => slice(d, val, &ctx, "[]uninstall.Item", &mut p.items, |d, v, it| item_fields(d, v, "items", it))?,
            "processes" => slice(d, val, &ctx, "[]uninstall.Process", &mut p.processes, |d, v, pr| process_fields(d, v, "processes", pr))?,
            "launchd_labels" => strings(d, val, &ctx, &mut p.launchd_labels),
            "limitations" => strings(d, val, &ctx, &mut p.limitations),
            _ => strings(d, val, &ctx, &mut p.warnings),
        }
    }
    Ok(())
}

const APP_FIELDS: &[&str] = &[
    "path",
    "bundle_id",
    "name",
    "version",
    "team_id",
    "apple_signed",
    "helper_bundle_ids",
    "declared_launchd_labels",
    "app_groups",
    "receipts",
    "display_names",
];

fn app_fields(d: &mut Decoder, v: &Value<'_>, parent: &str, a: &mut App) -> Result<(), String> {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, APP_FIELDS) else { continue };
        let path = child_path(parent, name);
        let ctx = Field { strukt: "App", path: &path };
        match name {
            "path" => d.string(val, &ctx, &mut a.path),
            "bundle_id" => d.string(val, &ctx, &mut a.bundle_id),
            "name" => d.string(val, &ctx, &mut a.name),
            "version" => d.string(val, &ctx, &mut a.version),
            "team_id" => d.string(val, &ctx, &mut a.team_id),
            "apple_signed" => d.bool(val, &ctx, &mut a.apple_signed),
            "helper_bundle_ids" => strings(d, val, &ctx, &mut a.helper_ids),
            "declared_launchd_labels" => strings(d, val, &ctx, &mut a.declared_jobs),
            "app_groups" => strings(d, val, &ctx, &mut a.app_groups),
            "receipts" => strings(d, val, &ctx, &mut a.receipts),
            _ => strings(d, val, &ctx, &mut a.display_names),
        }
    }
    Ok(())
}

const ITEM_FIELDS: &[&str] = &[
    "path",
    "kind",
    "size_bytes",
    "owner_uid",
    "removable_by_user",
    "reason",
    "shared",
    "confidence",
    "action",
    "symlink",
    "detail",
    "command",
    "note",
];

fn item_fields(d: &mut Decoder, v: &Value<'_>, parent: &str, it: &mut Item) -> Result<(), String> {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, ITEM_FIELDS) else { continue };
        let path = child_path(parent, name);
        let ctx = Field { strukt: "Item", path: &path };
        match name {
            "path" => d.string(val, &ctx, &mut it.path),
            "kind" => typed_string(d, val, &ctx, "uninstall.Kind", &mut it.kind),
            "size_bytes" => uint64(d, val, &ctx, &mut it.size_bytes),
            "owner_uid" => d.int(val, &ctx, "int64", &mut it.owner_uid),
            "removable_by_user" => d.bool(val, &ctx, &mut it.removable_by_user),
            "reason" => typed_string(d, val, &ctx, "uninstall.Reason", &mut it.reason),
            "shared" => d.bool(val, &ctx, &mut it.shared),
            "confidence" => d.string(val, &ctx, &mut it.confidence),
            "action" => typed_string(d, val, &ctx, "uninstall.Action", &mut it.action),
            "symlink" => d.bool(val, &ctx, &mut it.symlink),
            "detail" => d.string(val, &ctx, &mut it.detail),
            "command" => d.string(val, &ctx, &mut it.command),
            _ => d.string(val, &ctx, &mut it.note),
        }
    }
    Ok(())
}

fn process_fields(d: &mut Decoder, v: &Value<'_>, parent: &str, p: &mut Process) -> Result<(), String> {
    for (key, val) in fields(v) {
        let Some(name) = match_field(key, &["pid", "name", "start_time"]) else { continue };
        let path = child_path(parent, name);
        let ctx = Field { strukt: "Process", path: &path };
        match name {
            "pid" => d.int(val, &ctx, "int", &mut p.pid),
            "name" => d.string(val, &ctx, &mut p.name),
            _ => time(val, &mut p.start_time)?,
        }
    }
    Ok(())
}

/// A struct field: an object decodes into it, `null` leaves it, anything else is a type error.
fn object(
    d: &mut Decoder,
    v: &Value<'_>,
    ctx: &Field<'_>,
    go_type: &str,
    f: impl FnOnce(&mut Decoder, &Value<'_>) -> Result<(), String>,
) -> Result<(), String> {
    match v {
        Value::Object(_) => f(d, v),
        Value::Null => Ok(()),
        other => {
            d.type_error(other.kind(), ctx, go_type);
            Ok(())
        }
    }
}

/// A slice of structs: elements decode into the existing ones (as Go reuses them), the slice is
/// cut to the array's length, and `null` empties it.
fn slice<T: Default>(
    d: &mut Decoder,
    v: &Value<'_>,
    ctx: &Field<'_>,
    go_type: &str,
    dst: &mut Vec<T>,
    mut f: impl FnMut(&mut Decoder, &Value<'_>, &mut T) -> Result<(), String>,
) -> Result<(), String> {
    match v {
        Value::Array(elems) => {
            for (i, e) in elems.iter().enumerate() {
                if i >= dst.len() {
                    dst.push(T::default());
                }
                match e {
                    Value::Object(_) => f(d, e, &mut dst[i])?,
                    Value::Null => {}
                    other => d.type_error(other.kind(), ctx, go_type.trim_start_matches("[]")),
                }
            }
            dst.truncate(elems.len());
        }
        Value::Null => dst.clear(),
        other => d.type_error(other.kind(), ctx, go_type),
    }
    Ok(())
}

fn strings(d: &mut Decoder, v: &Value<'_>, ctx: &Field<'_>, dst: &mut Vec<String>) {
    let mut opt = Some(std::mem::take(dst));
    d.strings(v, ctx, &mut opt);
    *dst = opt.unwrap_or_default();
}

/// A string-kinded named type (`uninstall.Kind`): Go's string rules with its own type name.
fn typed_string(d: &mut Decoder, v: &Value<'_>, ctx: &Field<'_>, go_type: &str, dst: &mut String) {
    match v {
        Value::String(s) => dst.clone_from(s),
        Value::Null => {}
        other => d.type_error(other.kind(), ctx, go_type),
    }
}

/// Go's `uint64` field: `strconv.ParseUint` of the literal, else a type error naming it.
fn uint64(d: &mut Decoder, v: &Value<'_>, ctx: &Field<'_>, dst: &mut u64) {
    match v {
        Value::Number(n) => match n.parse::<u64>() {
            Ok(u) if n.bytes().all(|b| b.is_ascii_digit()) => *dst = u,
            _ => d.type_error(&format!("number {n}"), ctx, "uint64"),
        },
        Value::Null => {}
        other => d.type_error(other.kind(), ctx, "uint64"),
    }
}

/// Go's `time.Time.UnmarshalJSON`: `null` leaves it, a non-string fails, a string must parse as
/// `time.Parse(time.RFC3339, s)` does. Its error ends the decode.
fn time(v: &Value<'_>, dst: &mut GoTime) -> Result<(), String> {
    match v {
        Value::Null => Ok(()),
        Value::String(s) => {
            go_parse_rfc3339(s)?;
            if let Ok(t) = GoTime::parse_rfc3339(s) {
                *dst = t;
            }
            Ok(())
        }
        _ => Err("Time.UnmarshalJSON: input is not a JSON string".to_string()),
    }
}

/// Go's `time.quote`: non-ASCII, invalid and control bytes as `\x..`, `"` and `\` escaped.
fn time_quote(s: &[u8]) -> String {
    let mut out = String::from("\"");
    let hex = |out: &mut String, bytes: &[u8]| bytes.iter().for_each(|b| out.push_str(&format!("\\x{b:02x}")));
    for chunk in s.utf8_chunks() {
        for c in chunk.valid().chars() {
            if (c as u32) >= 0x80 || c < ' ' {
                let mut buf = [0u8; 4];
                hex(&mut out, c.encode_utf8(&mut buf).as_bytes());
            } else {
                if c == '"' || c == '\\' {
                    out.push('\\');
                }
                out.push(c);
            }
        }
        hex(&mut out, chunk.invalid());
    }
    out.push('"');
    out
}

const RFC3339: &str = "2006-01-02T15:04:05Z07:00";

fn is_digit(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

/// Go's `getnum`: one or two digits (two when `fixed`), and the rest.
fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    if !is_digit(s, 0) {
        return None;
    }
    if !is_digit(s, 1) {
        return (!fixed).then(|| (i64::from(s[0] - b'0'), &s[1..]));
    }
    Some((i64::from(s[0] - b'0') * 10 + i64::from(s[1] - b'0'), &s[2..]))
}

fn days_in(month: i64, year: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The date fields Go validates after the walk.
struct Date {
    year: i64,
    month: i64,
    day: i64,
}

/// One numeric field of the layout: whether it parsed, and the range it broke.
fn number(field: &str, v: &mut &[u8], date: &mut Date) -> (bool, &'static str) {
    if field == "2006" {
        if v.len() < 4 || !v[..4].iter().all(u8::is_ascii_digit) {
            return (false, "");
        }
        date.year = v[..4].iter().fold(0, |n, b| n * 10 + i64::from(b - b'0'));
        *v = &v[4..];
        return (true, "");
    }
    let Some((n, rest)) = getnum(v, field != "15") else { return (false, "") };
    *v = rest;
    let range = match field {
        "01" if !(1..=12).contains(&n) => "month",
        "15" if n >= 24 => "hour",
        "04" if n >= 60 => "minute",
        "05" if n >= 60 => "second",
        _ => "",
    };
    match field {
        "01" => date.month = n,
        "02" => date.day = n,
        _ => {}
    }
    // A fractional second the layout does not name is still taken.
    if field == "05" && range.is_empty() && v.len() >= 2 && matches!(v[0], b'.' | b',') && is_digit(v, 1) {
        let n = 2 + v[2..].iter().take_while(|b| b.is_ascii_digit()).count();
        *v = &v[n..];
    }
    (true, range)
}

/// The `Z07:00` field: `Z`, or a sign, two hour digits, a colon and two minute digits.
fn zone(v: &mut &[u8]) -> (bool, &'static str) {
    if v.first() == Some(&b'Z') {
        *v = &v[1..];
        return (true, "");
    }
    if v.len() < 6 || v[3] != b':' {
        return (false, "");
    }
    let (sign, hour, min) = (v[0], &v[1..3], &v[4..6]);
    *v = &v[6..];
    let hr = getnum(hour, true);
    let mm = hr.and_then(|_| getnum(min, true));
    let mut range = "";
    if hr.is_some_and(|(h, _)| h > 24) {
        range = "time zone offset hour";
    }
    if mm.is_some_and(|(m, _)| m > 60) {
        range = "time zone offset minute";
    }
    (hr.is_some() && mm.is_some() && matches!(sign, b'+' | b'-'), range)
}

/// Whether Go's `time.Parse(time.RFC3339, value)` accepts `value`, with its error text when not.
/// The layout's chunks are walked as Go's `parse` walks them: a literal prefix, then a field;
/// a field that fails names the field's layout and what was left of the value, a value out of
/// range says so, and the day is checked against the month last.
pub fn go_parse_rfc3339(value: &str) -> Result<(), String> {
    let err = |layout_elem: &str, value_elem: &[u8], message: &str| {
        let q = |b: &[u8]| time_quote(b);
        if message.is_empty() {
            format!(
                "parsing time {} as {}: cannot parse {} as {}",
                q(value.as_bytes()),
                q(RFC3339.as_bytes()),
                q(value_elem),
                q(layout_elem.as_bytes())
            )
        } else {
            format!("parsing time {}{message}", q(value.as_bytes()))
        }
    };
    // (prefix, field) pairs of the layout.
    let chunks = [("", "2006"), ("-", "01"), ("-", "02"), ("T", "15"), (":", "04"), (":", "05"), ("", "Z07:00")];
    let mut v = value.as_bytes();
    let mut date = Date { year: 0, month: 1, day: 1 };
    for (prefix, field) in chunks {
        for p in prefix.bytes() {
            if v.first() != Some(&p) {
                return Err(err(prefix, v, ""));
            }
            v = &v[1..];
        }
        let hold = v;
        let (ok, range) = if field == "Z07:00" { zone(&mut v) } else { number(field, &mut v, &mut date) };
        if !range.is_empty() {
            return Err(err(field, v, &format!(": {range} out of range")));
        }
        if !ok {
            return Err(err(field, hold, ""));
        }
    }
    if !v.is_empty() {
        return Err(err("", v, &format!(": extra text: {}", time_quote(v))));
    }
    if date.day < 1 || date.day > days_in(date.month, date.year) {
        return Err(err("", v, ": day out of range"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The texts Go 1.26's json.Unmarshal into uninstall.Plan prints for each input.
    #[test]
    fn decode_errors_match_go() {
        let cases: &[(&str, &str)] = &[
            (r#"{"items":[{"kind":5}]}"#, "json: cannot unmarshal number into Go struct field Item.items.kind of type uninstall.Kind"),
            (
                r#"{"items":[{"size_bytes":-1}]}"#,
                "json: cannot unmarshal number -1 into Go struct field Item.items.size_bytes of type uint64",
            ),
            (
                r#"{"items":[{"size_bytes":1.5}]}"#,
                "json: cannot unmarshal number 1.5 into Go struct field Item.items.size_bytes of type uint64",
            ),
            (r#"{"uid":"x","app":{"helper_bundle_ids":[1]}}"#, "json: cannot unmarshal string into Go struct field Plan.uid of type int64"),
            (
                r#"{"app":{"helper_bundle_ids":"x"}}"#,
                "json: cannot unmarshal string into Go struct field App.app.helper_bundle_ids of type []string",
            ),
            (r#"{"created_at":5}"#, "Time.UnmarshalJSON: input is not a JSON string"),
            (r#"{"created_at":"x"}"#, r#"parsing time "x" as "2006-01-02T15:04:05Z07:00": cannot parse "x" as "2006""#),
            (r#"{"created_at":"2026-13-01T00:00:00Z"}"#, r#"parsing time "2026-13-01T00:00:00Z": month out of range"#),
            (r#"{"uid":"x","created_at":"bad"}"#, r#"parsing time "bad" as "2006-01-02T15:04:05Z07:00": cannot parse "bad" as "2006""#),
            (
                r#"{"processes":[{"pid":1,"start_time":"2026-01-01T00:00:00"}]}"#,
                r#"parsing time "2026-01-01T00:00:00" as "2006-01-02T15:04:05Z07:00": cannot parse "" as "Z07:00""#,
            ),
            (r#"{"items":{}}"#, "json: cannot unmarshal object into Go struct field Plan.items of type []uninstall.Item"),
            (r#"{"app":[]}"#, "json: cannot unmarshal array into Go struct field Plan.app of type uninstall.App"),
            ("[]", "json: cannot unmarshal array into Go value of type uninstall.Plan"),
            (r#"{"uid":1e3}"#, "json: cannot unmarshal number 1e3 into Go struct field Plan.uid of type int64"),
            (r#"{"items":[{"symlink":"t"}]}"#, "json: cannot unmarshal string into Go struct field Item.items.symlink of type bool"),
            ("nul", "invalid character ' ' in literal null (expecting 'l')"),
            (r#"{"schema":"a"} x"#, "invalid character 'x' after top-level value"),
            (
                r#"{"created_at":"2026-01-01 00:00:00Z"}"#,
                r#"parsing time "2026-01-01 00:00:00Z" as "2006-01-02T15:04:05Z07:00": cannot parse " 00:00:00Z" as "T""#,
            ),
        ];
        for (input, want) in cases {
            assert_eq!(decode_plan(input.as_bytes()).expect_err(input), *want, "{input}");
        }
    }

    #[test]
    fn decode_matches_keys_like_go() {
        let p =
            decode_plan(br#"{"-":true,"SCHEMA":"a","created_at":"2026-01-01T00:00:00.5+01:00","items":[{"Path":"/x"}]}"#).expect("plan");
        assert_eq!(p.schema, "a");
        assert_eq!(p.items[0].path, "/x");
        assert!(go_parse_rfc3339("2026-02-29T00:00:00Z").is_err_and(|e| e.ends_with(": day out of range")));
        assert!(go_parse_rfc3339("2024-02-29T1:00:00Z").is_ok(), "Go's Parse takes a one-digit hour");
        assert_eq!(
            go_parse_rfc3339("2026-01-01T00:00:00+25:00").expect_err("tz"),
            r#"parsing time "2026-01-01T00:00:00+25:00": time zone offset hour out of range"#
        );
    }
}
