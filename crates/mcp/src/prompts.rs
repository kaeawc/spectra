//! `prompts/list` and `prompts/get` (Go's `prompts.go` and go-sdk's prompt handling): three
//! prompts whose text is an instruction followed by the arguments the client passed.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::gojson;

use crate::params::{self, Fields};
use crate::resources::{encode, page};
use crate::wire::{CODE_INVALID_PARAMS, RpcError, quote};

/// One argument of a prompt.
#[derive(Serialize)]
pub struct Argument {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
}

/// A prompt the server lists (Go's `promptDefinitions`).
#[derive(Serialize)]
pub struct Prompt {
    pub arguments: &'static [Argument],
    pub description: &'static str,
    pub name: &'static str,
    #[serde(skip)]
    pub instructions: &'static str,
}

/// The prompts in the SDK's order: by name.
pub const PROMPTS: [Prompt; 3] = [
    Prompt {
        name: "baseline-diff-review",
        description: "Review changes between two snapshots.",
        arguments: &[
            Argument { name: "id_a", description: "Baseline snapshot ID.", required: true },
            Argument { name: "id_b", description: "New snapshot ID.", required: true },
        ],
        instructions: "Use snapshot operation=diff. Summarize changed apps, processes, JVMs, network, and toolchains. Give next actions.",
    },
    Prompt {
        name: "incident-triage",
        description: "Triage an app, PID, host, or symptom.",
        arguments: &[Argument { name: "target", description: "App path, PID, bundle ID, host, or symptom.", required: true }],
        instructions: "Start with triage. Then use diagnose, process, network, jvm, or toolchain only when the evidence points there.",
    },
    Prompt {
        name: "jvm-memory-debug",
        description: "Debug JVM heap, GC, and native memory.",
        arguments: &[Argument { name: "pid", description: "JVM PID.", required: true }],
        instructions: "Use jvm inspect, gc_stats, vm_memory, and explain first. Request heap_dump or flamegraph only with confirm_sensitive=true.",
    },
];

#[derive(Serialize)]
struct ListPrompts<'a> {
    #[serde(rename = "ttlMs")]
    ttl_ms: i64,
    #[serde(rename = "cacheScope")]
    cache_scope: &'static str,
    prompts: &'a [Prompt],
}

/// `prompts/list`.
pub fn list(fields: &Fields) -> Result<Box<RawValue>, RpcError> {
    let prompts = page(&PROMPTS, |p| p.name, params::cursor(fields))?;
    encode(&ListPrompts { ttl_ms: 0, cache_scope: "public", prompts })
}

#[derive(Serialize)]
struct Text<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    text: &'a str,
}

#[derive(Serialize)]
struct Message<'a> {
    content: Text<'a>,
    role: &'static str,
}

#[derive(Serialize)]
struct GetPrompt<'a> {
    description: &'a str,
    messages: [Message<'a>; 1],
    #[serde(rename = "resultType", skip_serializing_if = "Option::is_none")]
    result_type: Option<&'static str>,
}

/// `prompts/get`: the instruction, then the arguments as indented JSON (`null` when the request
/// had none). `complete` adds `"resultType":"complete"` for a client at 2026-07-28 or later.
pub fn get(fields: &Fields, complete: bool) -> Result<Box<RawValue>, RpcError> {
    let name = fields.str("name");
    let Some(prompt) = PROMPTS.iter().find(|p| p.name == name) else {
        return Err(RpcError::new(CODE_INVALID_PARAMS, format!("unknown prompt {}", quote(name))));
    };
    let args: Option<&BTreeMap<String, String>> = fields.map("arguments");
    let doc = gojson::to_vec_indent(&args).map_err(|e| RpcError::new(0, e.to_string()))?;
    let text = format!("{}\n\nContext:\n{}", prompt.instructions, String::from_utf8_lossy(&doc));
    encode(&GetPrompt {
        description: prompt.instructions,
        messages: [Message { content: Text { kind: "text", text: &text }, role: "user" }],
        result_type: complete.then_some("complete"),
    })
}

#[cfg(test)]
mod tests;
