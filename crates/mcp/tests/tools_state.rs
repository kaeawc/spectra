//! Replays the `tool-state-*` cases of `contract/cases/mcp/`: the `services`, `logs`, `updates`,
//! `timemachine` and `network` tools called over stdio, recorded from the Go server
//! (`internal/mcp/contract_state_test.go`). The Go recorder ran the real collectors over the
//! case's recorded subprocess answers (`calls.json`) and files (`root/`, with `tree.json` for
//! file times and denials); the replay serves the same inputs through the command layer's
//! seams.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::{Input, assert_case, fixture_ctx, tool_cases};
use jiff::tz::{Offset, TimeZone};
use serde::Deserialize;
use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_cli::api::Ctx;
use spectra_contract::Case;
use spectra_host::process::FixedProcesses;

/// What the recorder put under `host` in `case.json`.
#[derive(Deserialize)]
struct Host {
    os: String,
    /// The zone `time.Local` was pinned to, in seconds east of UTC.
    tz_offset: i32,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

fn host(case: &Case) -> Host {
    let input: Input = case.input();
    serde_json::from_value(input.host.expect("host")).expect("host fields")
}

fn ctx(case: &Case) -> Ctx {
    let h = host(case);
    let os = match h.os.as_str() {
        "darwin" => Kind::Darwin,
        "linux" => Kind::Linux,
        other => panic!("{}: os {other}", case.name),
    };
    Ctx {
        env: Arc::new(MapEnv(h.env)),
        fs: Arc::new(case.tree_fs()),
        tz: TimeZone::fixed(Offset::from_seconds(h.tz_offset).expect("tz_offset")),
        processes: Arc::new(FixedProcesses { memory_bytes: 16 << 30, page_size: 4096, ..FixedProcesses::default() }),
        ..fixture_ctx(case, os)
    }
}

#[test]
fn state_tool_cases_match_go() {
    let cases = tool_cases("state");
    assert!(cases.len() >= 30, "expected the recorded state cases, found {}", cases.len());
    let mut failed = Vec::new();
    for case in &cases {
        let reg = spectra_mcp::tools::registry(ctx(case));
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assert_case(case, reg))).is_err() {
            failed.push(case.name.clone());
        }
    }
    assert!(failed.is_empty(), "{} of {} state cases differ from Go: {}", failed.len(), cases.len(), failed.join(", "));
}
