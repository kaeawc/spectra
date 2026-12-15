//! The MCP Tasks extension (`io.modelcontextprotocol/tasks`, SEP-2663) over the job store:
//! server-directed creations from `tools/call`, and polling (`tasks/get`, `tasks/cancel`,
//! `tasks/update`) for clients that declare the extension on the request. A job maps onto a
//! task with its job-only fields dropped; a tool's error result is a completed task carrying
//! that result, never a failed one — only a job that ended with no result fails.

use std::sync::Arc;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::gojson::{self, GoTime};

use crate::ctx::Cancel;
use crate::jobs::{JobRecord, JobStatus, JobStore, Owner};
use crate::registry::{Registry, not_ported};
use crate::result::{ToolResult, encode_call_result, raw, tool_error};
use crate::wire::{CODE_INVALID_PARAMS, RpcError, quote};

/// The extension's name, as clients declare it and `server/discover` advertises it.
pub const EXTENSION: &str = "io.modelcontextprotocol/tasks";

/// The error for a `tasks/*` call from a client that did not declare the extension on that
/// request: a server must not return a task result to such a client.
pub fn missing_capability() -> RpcError {
    RpcError::with_data(
        -32021,
        "Missing required client capability",
        r#"{"requiredCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}"#.to_string(),
    )
}

/// The error for a task the caller does not own (or that expired): invalid params, with no hint
/// whether the id ever existed.
fn unknown_task(task_id: &str) -> RpcError {
    RpcError::new(CODE_INVALID_PARAMS, format!("unknown task {}", quote(task_id)))
}

/// Starts `tool` as a job for a task creation, mirroring `job_start`: the registry's validator
/// runs first, so an argument or limit failure is the same tool-error result `job_start` would
/// give, before any task exists.
pub fn start(
    store: &Arc<JobStore>,
    registry: &Registry,
    request: &Cancel,
    owner: Owner,
    tool: &str,
    args: Option<Box<RawValue>>,
) -> Result<JobRecord, ToolResult> {
    let Some((handler, validate)) = registry.job(tool) else { return Err(not_ported(tool)) };
    let op = validate(args.as_deref())?;
    store.start(request, owner, tool, &op, args, handler).map_err(|e| tool_error(format!("job_start: {e}")))
}

#[derive(Serialize)]
struct TaskError<'a> {
    code: i64,
    message: &'a str,
}

#[derive(Serialize)]
struct TaskResult<'a> {
    #[serde(rename = "resultType")]
    result_type: &'a str,
    #[serde(rename = "taskId")]
    task_id: &'a str,
    status: &'a str,
    #[serde(rename = "statusMessage", skip_serializing_if = "str::is_empty")]
    status_message: &'a str,
    #[serde(rename = "createdAt")]
    created_at: GoTime,
    #[serde(rename = "lastUpdatedAt")]
    last_updated_at: GoTime,
    #[serde(rename = "ttlMs")]
    ttl_ms: i64,
    #[serde(rename = "pollIntervalMs")]
    poll_interval_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Box<RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<TaskError<'a>>,
}

fn wire<'a>(
    rec: &'a JobRecord,
    result_type: &'a str,
    status: &'a str,
    result: Option<Box<RawValue>>,
    error: Option<TaskError<'a>>,
) -> TaskResult<'a> {
    TaskResult {
        result_type,
        task_id: &rec.job_id,
        status,
        status_message: &rec.status_message,
        created_at: rec.created_at,
        last_updated_at: rec.last_updated_at,
        ttl_ms: rec.ttl,
        poll_interval_ms: rec.poll_interval,
        result,
        error,
    }
}

fn encode(wire: &TaskResult<'_>) -> Box<RawValue> {
    raw(gojson::to_vec(wire).unwrap_or_else(|_| b"{}".to_vec()))
}

/// The `CreateTaskResult` of a `tools/call` that started a task: the task fields only.
pub fn create_result(rec: &JobRecord) -> Box<RawValue> {
    encode(&wire(rec, "task", rec.status.as_str(), None, None))
}

/// The `DetailedTask` of `tasks/get`: a completed task inlines the stored tool result exactly
/// as a `tools/call` reply would carry it (a tool's error result included), and only a job
/// that failed with no result is a failed task, with the error as a JSON-RPC error object.
pub fn detailed_result(rec: &JobRecord, stored: Option<ToolResult>) -> Box<RawValue> {
    let (status, result, error) = match (rec.status, stored) {
        (JobStatus::Failed, Some(res)) => ("completed", Some(encode_call_result(&res)), None),
        (JobStatus::Failed, None) => (
            "failed",
            None,
            Some(TaskError { code: -32603, message: if rec.status_message.is_empty() { "job failed" } else { &rec.status_message } }),
        ),
        (JobStatus::Completed, Some(res)) => ("completed", Some(encode_call_result(&res)), None),
        (_, _) => (rec.status.as_str(), None, None),
    };
    encode(&wire(rec, "complete", status, result, error))
}

/// The empty acknowledgement of `tasks/cancel` and `tasks/update`.
pub fn ack() -> Box<RawValue> {
    raw(br#"{"resultType":"complete"}"#.to_vec())
}

/// `tasks/get` for `owner`: the job's snapshot, without consuming its result.
pub fn get(store: &JobStore, owner: Owner, task_id: &str) -> Result<Box<RawValue>, RpcError> {
    let (rec, stored) = store.snapshot(owner, task_id).map_err(|_| unknown_task(task_id))?;
    Ok(detailed_result(&rec, stored))
}

/// `tasks/cancel` for `owner`: cancelling a known task acks (idempotently, even when it is
/// already terminal); an unknown task is invalid params.
pub fn cancel(store: &JobStore, owner: Owner, task_id: &str) -> Result<Box<RawValue>, RpcError> {
    match store.cancel(owner, task_id) {
        Ok(_) => Ok(ack()),
        Err(_) if store.status(owner, task_id).is_ok() => Ok(ack()),
        Err(_) => Err(unknown_task(task_id)),
    }
}

/// `tasks/update` for `owner`: this server never asks for input, so a known task acks whatever
/// responses arrived; an unknown task is invalid params.
pub fn update(store: &JobStore, owner: Owner, task_id: &str) -> Result<Box<RawValue>, RpcError> {
    match store.status(owner, task_id) {
        Ok(_) => Ok(ack()),
        Err(_) => Err(unknown_task(task_id)),
    }
}

#[cfg(test)]
mod tests;
