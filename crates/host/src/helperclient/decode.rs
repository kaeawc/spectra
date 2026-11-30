//! Go's `json.Unmarshal` into the launchd results, so a result of the wrong shape fails with Go's
//! `UnmarshalTypeError` text (innermost struct, field path, Go type) and a `null` slice stays nil.

use spectra_base::gojsondecode::{self, Decoder, Field, Value, child_path, match_field};

use super::wire::{Command, LaunchdChangeResult, LaunchdPrepareResult, LaunchdState, LaunchdTarget};

/// Calls `field` for each member of an object that names one of `fields` (Go's matching), or
/// records the type error for anything else but `null`.
fn object<'v>(
    d: &mut Decoder,
    v: &Value<'v>,
    at: &Field<'_>,
    go_type: &str,
    fields: &[&'static str],
    mut field: impl FnMut(&mut Decoder, &'static str, &Value<'v>),
) {
    match v {
        Value::Object(kv) => {
            for (k, val) in kv {
                if let Some(name) = match_field(k, fields) {
                    field(d, name, val);
                }
            }
        }
        Value::Null => {}
        other => d.type_error(other.kind(), at, go_type),
    }
}

/// A Go pointer-to-struct field: `null` sets it to nil, anything else decodes into it (allocated
/// when nil).
fn pointer<T: Default>(v: &Value<'_>, dst: &mut Option<T>, decode: impl FnOnce(&mut T)) {
    if matches!(v, Value::Null) {
        *dst = None;
        return;
    }
    decode(dst.get_or_insert_with(T::default));
}

/// A Go `[]string` field with nil and empty alike.
fn strings(d: &mut Decoder, v: &Value<'_>, at: &Field<'_>, dst: &mut Vec<String>) {
    let mut cur = Some(std::mem::take(dst));
    d.strings(v, at, &mut cur);
    *dst = cur.unwrap_or_default();
}

/// A Go `[][]string` field with nil and empty alike.
fn string_lists(d: &mut Decoder, v: &Value<'_>, at: &Field<'_>, dst: &mut Vec<Vec<String>>) {
    match v {
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                if i >= dst.len() {
                    dst.push(Vec::new());
                }
                strings(d, item, at, &mut dst[i]);
            }
            dst.truncate(items.len());
        }
        Value::Null => dst.clear(),
        other => d.type_error(other.kind(), at, "[][]string"),
    }
}

const TARGET_FIELDS: &[&str] = &["plist_path", "plist_sha256", "program", "bundle_path", "bundle_id", "team_id"];

fn target(d: &mut Decoder, v: &Value<'_>, at: &Field<'_>, t: &mut LaunchdTarget) {
    let path = at.path;
    object(d, v, at, "helper.LaunchdTarget", TARGET_FIELDS, |d, name, val| {
        let p = child_path(path, name);
        let f = Field { strukt: "LaunchdTarget", path: &p };
        let dst = match name {
            "plist_path" => &mut t.plist_path,
            "plist_sha256" => &mut t.plist_sha256,
            "program" => &mut t.program,
            "bundle_path" => &mut t.bundle_path,
            "bundle_id" => &mut t.bundle_id,
            _ => &mut t.team_id,
        };
        d.string(val, &f, dst);
    });
}

const STATE_FIELDS: &[&str] = &["loaded", "running", "disabled", "pid", "path", "program"];

fn state(d: &mut Decoder, v: &Value<'_>, at: &Field<'_>, s: &mut LaunchdState) {
    let path = at.path;
    object(d, v, at, "helper.LaunchdState", STATE_FIELDS, |d, name, val| {
        let p = child_path(path, name);
        let f = Field { strukt: "LaunchdState", path: &p };
        match name {
            "loaded" => d.bool(val, &f, &mut s.loaded),
            "running" => d.bool(val, &f, &mut s.running),
            "disabled" => d.bool(val, &f, &mut s.disabled),
            "pid" => d.int(val, &f, "int", &mut s.pid),
            "path" => d.string(val, &f, &mut s.path),
            _ => d.string(val, &f, &mut s.program),
        }
    });
}

const COMMAND_FIELDS: &[&str] = &["argv", "exit_code", "stderr"];

fn commands(d: &mut Decoder, v: &Value<'_>, at: &Field<'_>, dst: &mut Option<Vec<Command>>) {
    match v {
        Value::Array(items) => {
            let out = dst.get_or_insert_with(Vec::new);
            for (i, item) in items.iter().enumerate() {
                if i >= out.len() {
                    out.push(Command::default());
                }
                let c = &mut out[i];
                object(d, item, at, "startup.Command", COMMAND_FIELDS, |d, name, val| {
                    let p = child_path(at.path, name);
                    let f = Field { strukt: "Command", path: &p };
                    match name {
                        "argv" => strings(d, val, &f, &mut c.argv),
                        "exit_code" => d.int(val, &f, "int", &mut c.exit_code),
                        _ => d.string(val, &f, &mut c.stderr),
                    }
                });
            }
            out.truncate(items.len());
        }
        Value::Null => *dst = None,
        other => d.type_error(other.kind(), at, "[]startup.Command"),
    }
}

const PREPARE_FIELDS: &[&str] =
    &["label", "action", "refused", "reason", "message", "suggested_commands", "token", "expires_at", "target", "before", "planned"];

fn prepare(v: Value<'_>) -> Result<LaunchdPrepareResult, String> {
    let mut d = Decoder::default();
    let mut r = LaunchdPrepareResult::default();
    object(&mut d, &v, &Field::default(), "helper.LaunchdPrepareResult", PREPARE_FIELDS, |d, name, val| {
        let f = Field { strukt: "LaunchdPrepareResult", path: name };
        match name {
            "label" => d.string(val, &f, &mut r.label),
            "action" => d.string(val, &f, &mut r.action),
            "refused" => d.bool(val, &f, &mut r.refused),
            "reason" => d.string(val, &f, &mut r.reason),
            "message" => d.string(val, &f, &mut r.message),
            "suggested_commands" => strings(d, val, &f, &mut r.suggested),
            "token" => d.string(val, &f, &mut r.token),
            "expires_at" => d.string(val, &f, &mut r.expires_at),
            "target" => pointer(val, &mut r.target, |t| target(d, val, &f, t)),
            "before" => pointer(val, &mut r.before, |s| state(d, val, &f, s)),
            _ => string_lists(d, val, &f, &mut r.planned),
        }
    });
    d.first_error.map_or(Ok(r), Err)
}

const CHANGE_FIELDS: &[&str] = &[
    "action",
    "label",
    "domain",
    "via",
    "refused",
    "reason",
    "message",
    "suggested_commands",
    "target",
    "commands",
    "skipped",
    "pending",
    "before",
    "after",
    "mismatch",
    "outcome",
];

fn change(v: Value<'_>) -> Result<LaunchdChangeResult, String> {
    let mut d = Decoder::default();
    let mut r = LaunchdChangeResult::default();
    object(&mut d, &v, &Field::default(), "helper.LaunchdChangeResult", CHANGE_FIELDS, |d, name, val| {
        let f = Field { strukt: "LaunchdChangeResult", path: name };
        match name {
            "action" => d.string(val, &f, &mut r.action),
            "label" => d.string(val, &f, &mut r.label),
            "domain" => d.string(val, &f, &mut r.domain),
            "via" => d.string(val, &f, &mut r.via),
            "refused" => d.bool(val, &f, &mut r.refused),
            "reason" => d.string(val, &f, &mut r.reason),
            "message" => d.string(val, &f, &mut r.message),
            "suggested_commands" => strings(d, val, &f, &mut r.suggested),
            "target" => pointer(val, &mut r.target, |t| target(d, val, &f, t)),
            "commands" => commands(d, val, &f, &mut r.commands),
            "skipped" => string_lists(d, val, &f, &mut r.skipped),
            "pending" => d.bool(val, &f, &mut r.pending),
            "before" => pointer(val, &mut r.before, |s| state(d, val, &f, s)),
            "after" => pointer(val, &mut r.after, |s| state(d, val, &f, s)),
            "mismatch" => d.string(val, &f, &mut r.mismatch),
            _ => d.string(val, &f, &mut r.outcome),
        }
    });
    d.first_error.map_or(Ok(r), Err)
}

/// Go's `json.Unmarshal(raw, &LaunchdPrepareResult{})`.
pub fn prepare_result(raw: &[u8]) -> Result<LaunchdPrepareResult, String> {
    gojsondecode::decode(raw, prepare)
}

/// Go's `json.Unmarshal(raw, &LaunchdChangeResult{})`.
pub fn change_result(raw: &[u8]) -> Result<LaunchdChangeResult, String> {
    gojsondecode::decode(raw, change)
}

#[cfg(test)]
mod tests {
    use super::{change_result, prepare_result};

    /// Go's texts, from `json.Unmarshal` into `helper.LaunchdPrepareResult` and `LaunchdChangeResult`.
    #[test]
    fn type_errors_match_go() {
        let prefix = "json: cannot unmarshal ";
        for (input, want) in [
            (r#"{"target":5}"#, "number into Go struct field LaunchdPrepareResult.target of type helper.LaunchdTarget"),
            (r#"{"target":{"team_id":true}}"#, "bool into Go struct field LaunchdTarget.target.team_id of type string"),
            (r#"{"before":{"pid":1.5}}"#, "number 1.5 into Go struct field LaunchdState.before.pid of type int"),
            (r#"{"planned":[["a",1]]}"#, "number into Go struct field LaunchdPrepareResult.planned of type string"),
            (r#"{"planned":"x"}"#, "string into Go struct field LaunchdPrepareResult.planned of type [][]string"),
            ("[]", "array into Go value of type helper.LaunchdPrepareResult"),
            (r#"{"LABEL":"x","label":3}"#, "number into Go struct field LaunchdPrepareResult.label of type string"),
        ] {
            assert_eq!(prepare_result(input.as_bytes()).expect_err(input), format!("{prefix}{want}"), "{input}");
        }
        for (input, want) in [
            (r#"{"commands":[5]}"#, "number into Go struct field LaunchdChangeResult.commands of type startup.Command"),
            (r#"{"commands":[{"argv":[1]}]}"#, "number into Go struct field Command.commands.argv of type string"),
            (r#"{"commands":[{"exit_code":"x"}]}"#, "string into Go struct field Command.commands.exit_code of type int"),
            (r#"{"after":[]}"#, "array into Go struct field LaunchdChangeResult.after of type helper.LaunchdState"),
            (r#"{"skipped":[3]}"#, "number into Go struct field LaunchdChangeResult.skipped of type []string"),
            (r#"{"target":{"program":1}}"#, "number into Go struct field LaunchdTarget.target.program of type string"),
        ] {
            assert_eq!(change_result(input.as_bytes()).expect_err(input), format!("{prefix}{want}"), "{input}");
        }
    }

    #[test]
    fn null_and_missing_commands_stay_nil() {
        assert_eq!(change_result(br#"{"commands":null}"#).expect("null").commands, None);
        assert_eq!(change_result(b"{}").expect("missing").commands, None);
        assert_eq!(change_result(br#"{"commands":[]}"#).expect("empty").commands, Some(Vec::new()));
        assert_eq!(change_result(b"null").expect("null result"), Default::default());
        assert_eq!(prepare_result(b"").expect_err("empty"), "unexpected end of JSON input");
    }
}
