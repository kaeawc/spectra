//! `resources/list`, `resources/templates/list` and `resources/read` (Go's `resources.go`, the
//! artifact template in `artifacts.go` and go-sdk's list and read handling).
//!
//! The SDK lists its features in key order (a resource by URI, a template by its URI template)
//! and pages by a cursor, the base64 of a gob-encoded `pageToken`; it reads a resource through
//! the handler registered for the URI, and a URI no resource or template matches is a
//! `Resource not found` error that names it.

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::gojson;

use crate::artifacts::{self, ReadContents};
use crate::params::{self, Fields};
use crate::result::raw;
use crate::wire::{CODE_INVALID_PARAMS, RpcError, quote};

pub const FIRING_ALERTS_URI: &str = "spectra://alerts/firing";
pub const HOST_HEALTH_URI: &str = "spectra://host/health";
pub const CAPABILITIES_URI: &str = "spectra://capabilities";
pub const WORKFLOWS_URI: &str = "spectra://workflows/debugging";

/// A resource the server lists (Go's `resourceDefinitions`).
#[derive(Serialize)]
pub struct Resource {
    pub description: &'static str,
    #[serde(rename = "mimeType")]
    pub mime_type: &'static str,
    pub name: &'static str,
    pub uri: &'static str,
}

/// The listed resources in the SDK's order: by URI.
pub const RESOURCES: [Resource; 4] = [
    Resource {
        uri: FIRING_ALERTS_URI,
        name: "Firing Alerts",
        description: "Current daemon alerts in JSON.",
        mime_type: "application/json",
    },
    Resource {
        uri: CAPABILITIES_URI,
        name: "Capabilities",
        description: "Tool list and when to use each one.",
        mime_type: "text/markdown",
    },
    Resource {
        uri: HOST_HEALTH_URI,
        name: "Host Health",
        description: "Compact host load, memory pressure and thermal state in JSON.",
        mime_type: "application/json",
    },
    Resource {
        uri: WORKFLOWS_URI,
        name: "Debug Workflows",
        description: "Short app, JVM, network, and baseline workflows.",
        mime_type: "text/markdown",
    },
];

/// A resource template the server lists.
#[derive(Serialize)]
pub struct Template {
    pub description: &'static str,
    pub name: &'static str,
    pub title: &'static str,
    #[serde(rename = "uriTemplate")]
    pub uri_template: &'static str,
}

/// The artifact template (Go's `artifactTemplates`).
pub const TEMPLATES: [Template; 1] = [Template {
    name: "Artifact",
    title: "Spectra artifact",
    description: "A sample report, flamegraph, heap dump record or stored snapshot Spectra produced. kind is one of sample, flamegraph, heap, snapshot; tool results link these.",
    uri_template: artifacts::URI_TEMPLATE,
}];

/// Go's `knownResource`: whether `uri` is one of the listed resources.
pub fn known(uri: &str) -> bool {
    RESOURCES.iter().any(|r| r.uri == uri)
}

/// Whether a subscription to `uri` is a live one (Go's `liveURIs`).
pub fn live(uri: &str) -> bool {
    uri == FIRING_ALERTS_URI || uri == HOST_HEALTH_URI
}

/// Go's `readResourceText`: the markdown resources.
pub fn static_text(uri: &str) -> Option<&'static str> {
    match uri {
        CAPABILITIES_URI => Some(
            "# Capabilities

- triage: start here
- inspect_app: explain one app bundle
- snapshot: create, list, get, diff
- diagnose: run rules
- process: live processes
- jvm: JVM debug
- network: routes, DNS, sockets
- toolchain: JDKs, runtimes, build tools
- issues: track findings

Ask:
- What looks wrong with this app?
- What changed since the baseline?
- Why is this JVM slow?
- What is this app connected to?
",
        ),
        WORKFLOWS_URI => Some(
            "# Debug Workflows

Start with triage.

Then use:
- inspect_app for bundle facts
- process for live state
- jvm for Java/HotSpot
- network for routes, DNS, VPN, sockets
- snapshot diff for \"what changed?\"

Heap dumps and flamegraphs require confirm_sensitive=true.
",
        ),
        _ => None,
    }
}

/// go-sdk's `paginateList` over features sorted by key: the ones above the cursor's key (a page
/// is 1000 items, more than the server has, so there is never a next cursor). An undecodable
/// cursor is `ErrInvalidParams`.
pub fn page<'a, T>(items: &'a [T], key: impl Fn(&T) -> &str, cursor: &str) -> Result<&'a [T], RpcError> {
    if cursor.is_empty() {
        return Ok(items);
    }
    let Some(after) = params::decode_cursor(cursor) else { return Err(RpcError::new(CODE_INVALID_PARAMS, "invalid params")) };
    let start = items.iter().position(|i| key(i) > after.as_str()).unwrap_or(items.len());
    Ok(&items[start..])
}

#[derive(Serialize)]
struct ListResources<'a> {
    #[serde(rename = "ttlMs")]
    ttl_ms: i64,
    #[serde(rename = "cacheScope")]
    cache_scope: &'static str,
    resources: &'a [Resource],
}

#[derive(Serialize)]
struct ListTemplates<'a> {
    #[serde(rename = "ttlMs")]
    ttl_ms: i64,
    #[serde(rename = "cacheScope")]
    cache_scope: &'static str,
    #[serde(rename = "resourceTemplates")]
    templates: &'a [Template],
}

/// The reply bytes of a value as `json.Marshal` writes it.
pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Box<RawValue>, RpcError> {
    gojson::to_vec(value).map(raw).map_err(|e| RpcError::new(0, e.to_string()))
}

/// `resources/list`.
pub fn list(fields: &Fields) -> Result<Box<RawValue>, RpcError> {
    let resources = page(&RESOURCES, |r| r.uri, params::cursor(fields))?;
    encode(&ListResources { ttl_ms: 0, cache_scope: "public", resources })
}

/// `resources/templates/list`.
pub fn list_templates(fields: &Fields) -> Result<Box<RawValue>, RpcError> {
    let templates = page(&TEMPLATES, |t| t.uri_template, params::cursor(fields))?;
    encode(&ListTemplates { ttl_ms: 0, cache_scope: "public", templates })
}

/// `sdk.ResourceNotFoundError`: `-32602` with the URI as data.
pub fn not_found(uri: &str) -> RpcError {
    RpcError::with_data(CODE_INVALID_PARAMS, "Resource not found", format!("{{\"uri\":{}}}", quote(uri)))
}

/// What a read answers with, before the cache hints and `resultType` are added.
pub struct Read {
    pub contents: Vec<ReadContents>,
    /// `jsonResource`'s hints for the live resources: a TTL and a `private` scope.
    pub ttl_ms: i64,
    pub cache_scope: &'static str,
}

impl Read {
    /// A read with the SDK's default hints.
    pub fn of(contents: ReadContents) -> Read {
        Read { contents: vec![contents], ttl_ms: 0, cache_scope: "public" }
    }

    /// Go's `jsonResource`: a JSON document, cached for `ttl_ms` by this client only.
    pub fn json(uri: &str, doc: &[u8], ttl_ms: i64) -> Read {
        let contents = ReadContents::new(uri, "application/json", doc.to_vec());
        Read { contents: vec![contents], ttl_ms, cache_scope: "private" }
    }
}

#[derive(Serialize)]
struct WireContents<'a> {
    uri: &'a str,
    #[serde(rename = "mimeType", skip_serializing_if = "str::is_empty")]
    mime_type: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    text: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    blob: Option<String>,
}

#[derive(Serialize)]
struct WireRead<'a> {
    #[serde(rename = "ttlMs")]
    ttl_ms: i64,
    #[serde(rename = "cacheScope")]
    cache_scope: &'a str,
    contents: Vec<WireContents<'a>>,
    #[serde(rename = "resultType", skip_serializing_if = "Option::is_none")]
    result_type: Option<&'static str>,
}

/// The `result` of `resources/read`; `complete` adds `"resultType":"complete"` after the
/// contents, as a client at 2026-07-28 or later gets it.
pub fn encode_read(read: &Read, complete: bool) -> Result<Box<RawValue>, RpcError> {
    let contents = read
        .contents
        .iter()
        .map(|c| WireContents {
            uri: &c.uri,
            mime_type: &c.mime_type,
            text: c.text.as_deref().unwrap_or(""),
            blob: c.blob.as_deref().map(base64_std),
        })
        .collect();
    encode(&WireRead { ttl_ms: read.ttl_ms, cache_scope: read.cache_scope, contents, result_type: complete.then_some("complete") })
}

/// `base64.StdEncoding.EncodeToString`.
pub fn base64_std(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut acc = 0u32;
        for i in 0..3 {
            acc = (acc << 8) | u32::from(chunk.get(i).copied().unwrap_or(0));
        }
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((acc >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The static reply of `uri` (a markdown resource), if it is one.
pub fn read_static(uri: &str) -> Option<Read> {
    let text = static_text(uri)?;
    Some(Read::of(ReadContents { uri: uri.to_string(), mime_type: "text/markdown".to_string(), text: Some(text.to_string()), blob: None }))
}

#[cfg(test)]
mod tests;
