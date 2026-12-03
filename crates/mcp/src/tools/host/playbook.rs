//! `playbook`: the built-in diagnostic playbooks, listed or fetched by id (Go's `toolPlaybook`).

use serde_json::value::RawValue;

use crate::args::{Arg, Ty};
use crate::result::{ToolResult, tool_error, tool_text};
use crate::tools::host::decode;
use crate::tools::{Deps, Envelope};

const ARGS: &[Arg] = &[Arg::new("operation", "Operation", Ty::Str), Arg::new("id", "ID", Ty::Str)];

pub(super) fn playbook(deps: &Deps, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match a.string("operation").as_str() {
        "list" | "" => {
            let list = spectra_cli::playbook::list(deps.os());
            tool_text(&Envelope {
                summary: format!("found {} diagnostic playbook(s)", list.len()),
                evidence: Vec::new(),
                next_actions: vec!["Use playbook operation=get id=<id> for a full command plan.".to_string()],
                raw: Some(&list),
                timestamp: deps.now(),
            })
        }
        "get" => {
            let id = a.string("id");
            if id.is_empty() {
                return tool_error("playbook get requires id");
            }
            match spectra_cli::playbook::get(&id) {
                Some(pb) => deps.envelope(format!("loaded playbook {id}"), Some(&pb)),
                None => tool_error(format!("unknown playbook id: {id}")),
            }
        }
        other => tool_error(format!("unknown playbook operation: {other}")),
    }
}
