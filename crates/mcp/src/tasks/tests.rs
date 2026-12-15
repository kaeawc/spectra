//! The Tasks extension's job-store mapping: task statuses for tool errors and over-limit
//! results, and owner scoping.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::ctx::CallCtx;
use crate::jobs::JobConfig;
use crate::result::{tool_error, tool_text};

fn store(cfg: JobConfig) -> Arc<JobStore> {
    JobStore::new(cfg)
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let c = Cancel::new();
    for _ in 0..2000 {
        if cond() {
            return;
        }
        c.wait_timeout(Duration::from_millis(5));
    }
    panic!("timed out waiting for {what}");
}

fn run(store: &Arc<JobStore>, owner: Owner, handler: impl Fn(&CallCtx, Option<&RawValue>) -> ToolResult + Send + Sync + 'static) -> String {
    store.start(&Cancel::new(), owner, "spawns", "", None, Arc::new(handler)).expect("start").job_id
}

fn parsed(reply: &RawValue) -> serde_json::Value {
    serde_json::from_str(reply.get()).expect("task JSON")
}

#[test]
fn a_tool_error_result_is_a_completed_task_carrying_that_result() {
    let st = store(JobConfig::default());
    let id = run(&st, 1, |_, _| tool_error("boom"));
    wait_for("the job to end", || st.snapshot(1, &id).expect("snapshot").0.status != JobStatus::Working);
    let task = parsed(get(&st, 1, &id).expect("get").as_ref());
    assert_eq!(task["resultType"], "complete");
    assert_eq!(task["status"], "completed");
    assert_eq!(task["result"]["isError"], true);
    assert_eq!(task["result"]["content"][0]["text"], "boom");
    assert!(task.get("error").is_none(), "a tool error is not a failed task: {task}");
    st.close();
}

#[test]
fn a_result_over_the_limit_fails_the_task_with_a_jsonrpc_error() {
    let st = store(JobConfig { max_result_bytes: 16, ..JobConfig::default() });
    let id = run(&st, 1, |_, _| tool_text(&BTreeMap::from([("summary", "a long enough summary to overflow")])));
    wait_for("the job to end", || st.snapshot(1, &id).expect("snapshot").0.status != JobStatus::Working);
    let task = parsed(get(&st, 1, &id).expect("get").as_ref());
    assert_eq!(task["status"], "failed");
    assert_eq!(task["error"]["code"], -32603);
    assert!(task["error"]["message"].as_str().unwrap_or("").contains("over the 16-byte job limit"), "{task}");
    assert_eq!(task["statusMessage"], task["error"]["message"]);
    assert!(task.get("result").is_none(), "no result on a failed task: {task}");
    st.close();
}

#[test]
fn another_owners_task_is_unknown() {
    let st = store(JobConfig::default());
    let id = run(&st, 1, |_, _| tool_text(&BTreeMap::from([("summary", "ok")])));
    wait_for("the job to end", || st.snapshot(1, &id).expect("snapshot").0.status != JobStatus::Working);
    assert!(get(&st, 1, &id).is_ok());
    for reply in [get(&st, 2, &id).map(|_| ()), cancel(&st, 2, &id).map(|_| ()), update(&st, 2, &id).map(|_| ())] {
        let err = reply.expect_err("unknown to another owner");
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("unknown task"), "{}", err.message);
    }
    // Cancelling one's own terminal task still acks, and tasks/update acks any known task.
    assert!(cancel(&st, 1, &id).is_ok());
    assert!(update(&st, 1, &id).is_ok());
    st.close();
}
