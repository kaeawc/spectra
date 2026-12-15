//! The 2026-07-28 sessionless requests (SEP-2575): a call whose params carry the protocol
//! version in `_meta` is served without `initialize`, and its result is annotated with the
//! server's identity and `resultType` (go-sdk's `validateRequestMeta`, `setCompleteResultType`
//! and `annotateServerInfo`).

use std::collections::HashMap;

use serde_json::value::RawValue;

use crate::surface::CAPABILITIES;
use crate::wire::{self, CODE_INVALID_PARAMS, RpcError, kind};

const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

/// The first revision without `initialize`.
const SESSIONLESS_FROM: &str = "2026-07-28";

/// go-sdk's `CodeUnsupportedProtocolVersion`.
const CODE_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

/// The revisions the server serves, newest first (go-sdk's `Server.protocolVersions`).
pub const SERVED_VERSIONS: [&str; 5] = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The members of a JSON object, exact keys, the last duplicate winning; `None` when `raw` is
/// not an object.
fn object(raw: &str) -> Option<HashMap<String, Box<RawValue>>> {
    if kind(raw) != "object" {
        return None;
    }
    serde_json::from_str(raw).ok()
}

/// Go's `validateRequestMeta` for a call: the revision it asks for when it follows the sessionless
/// protocol, `None` for a legacy call. A call
/// without `_meta`, without a string `protocolVersion` in it, or with one before 2026-07-28 is a
/// legacy call. Otherwise `clientCapabilities` must be an object and `clientInfo`, when present,
/// a valid implementation, and the revision must be one the server serves.
pub fn validate(params: Option<&RawValue>) -> Result<Option<String>, RpcError> {
    let Some(params) = params else { return Ok(None) };
    let Some(meta) = object(params.get()).and_then(|p| p.get("_meta").and_then(|m| object(m.get()))) else { return Ok(None) };
    let Some(version) = meta.get(META_PROTOCOL_VERSION).and_then(|v| serde_json::from_str::<String>(v.get()).ok()) else {
        return Ok(None);
    };
    if version.as_str() < SESSIONLESS_FROM {
        return Ok(None);
    }
    if let Some(info) = meta.get(META_CLIENT_INFO)
        && !valid_implementation(info.get())
    {
        return Err(RpcError::new(CODE_INVALID_PARAMS, format!("invalid _meta field {}", wire::quote(META_CLIENT_INFO))));
    }
    if !meta.get(META_CLIENT_CAPABILITIES).is_some_and(|c| kind(c.get()) == "object") {
        return Err(RpcError::new(
            CODE_INVALID_PARAMS,
            format!("missing or invalid _meta field {}", wire::quote(META_CLIENT_CAPABILITIES)),
        ));
    }
    if !SERVED_VERSIONS.contains(&version.as_str()) {
        let supported: Vec<String> = SERVED_VERSIONS.iter().map(|v| wire::json_string(v, true)).collect();
        let data = format!(r#"{{"supported":[{}],"requested":{}}}"#, supported.join(","), wire::json_string(&version, true));
        return Err(RpcError::with_data(CODE_UNSUPPORTED_PROTOCOL_VERSION, "unsupported protocol version", data));
    }
    Ok(Some(version))
}

/// Whether `raw` decodes into go-sdk's `Implementation`: an object whose string members are
/// strings (`null` leaves one unset) and whose `icons` is an array or `null`.
fn valid_implementation(raw: &str) -> bool {
    let Some(members) = object(raw) else { return false };
    members.iter().all(|(k, v)| match k.as_str() {
        "name" | "title" | "description" | "version" | "websiteUrl" => matches!(kind(v.get()), "string" | "null"),
        "icons" => matches!(kind(v.get()), "array" | "null"),
        _ => true,
    })
}

/// Where `resultType` sits in a result: go-sdk marshals list-like results with it first (after
/// `_meta`), and call, prompt and resource-read results with it last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// `{"resultType":"complete","_meta":{...},<members>}`
    Front,
    /// `{"_meta":{...},<members>,"resultType":"complete"}`
    Back,
}

/// How a method's result is marshaled for a sessionless request; `None` for a result that is
/// left as it is (an empty result).
pub fn shape(method: &str) -> Option<Shape> {
    match method {
        "tools/list" | "resources/list" | "resources/templates/list" | "prompts/list" | "server/discover" | "completion/complete" => {
            Some(Shape::Front)
        }
        "tools/call" | "prompts/get" | "resources/read" => Some(Shape::Back),
        _ => None,
    }
}

/// `result` (a JSON object as the legacy reply writes it) with the sessionless annotations.
pub fn annotate(method: &str, version: &str, result: &RawValue) -> Box<RawValue> {
    let (Some(shape), Some(body)) = (shape(method), result.get().strip_prefix('{').and_then(|r| r.strip_suffix('}'))) else {
        return result.to_owned();
    };
    // A result that already carries its `resultType` (a task creation) keeps it: appending
    // another would corrupt the result with a duplicate member.
    if object(result.get()).is_some_and(|m| m.contains_key("resultType")) {
        return result.to_owned();
    }
    let meta = format!(
        r#""_meta":{{"io.modelcontextprotocol/serverInfo":{{"name":"spectra-mcp","version":{}}}}}"#,
        wire::json_string(version, true)
    );
    let sep = if body.is_empty() { "" } else { "," };
    let out = match shape {
        Shape::Front => format!(r#"{{"resultType":"complete",{meta}{sep}{body}}}"#),
        Shape::Back => format!(r#"{{{meta}{sep}{body},"resultType":"complete"}}"#),
    };
    RawValue::from_string(out).unwrap_or_else(|_| result.to_owned())
}

/// A `tools/call`, `prompts/get` or `resources/read` result for a client that asked for
/// 2026-07-28 or later at `initialize`: `resultType` last (go-sdk's `handleMultiRoundTripResult`).
pub fn with_result_type(result: &RawValue) -> Box<RawValue> {
    let Some(body) = result.get().strip_suffix('}') else { return result.to_owned() };
    let sep = if body.ends_with('{') { "" } else { "," };
    RawValue::from_string(format!(r#"{body}{sep}"resultType":"complete"}}"#)).unwrap_or_else(|_| result.to_owned())
}

/// The result of `server/discover`: what the server serves. The capabilities are
/// [`CAPABILITIES`] plus the Tasks extension, which only discovery advertises (sessionful
/// negotiation tops out where the extension is not defined).
pub fn discover() -> Box<RawValue> {
    let versions: Vec<String> = SERVED_VERSIONS.iter().map(|v| wire::json_string(v, false)).collect();
    let caps = CAPABILITIES.strip_suffix('}').unwrap_or(CAPABILITIES);
    let capabilities = format!("{caps},\"extensions\":{{\"io.modelcontextprotocol/tasks\":{{}}}}}}");
    let body = format!(r#"{{"ttlMs":0,"cacheScope":"public","supportedVersions":[{}],"capabilities":{capabilities}}}"#, versions.join(","));
    RawValue::from_string(body).unwrap_or_else(|_| crate::result::empty_object())
}

#[cfg(test)]
mod tests;
