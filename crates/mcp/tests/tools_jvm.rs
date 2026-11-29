//! Replays the `jvm` tool cases of `contract/cases/mcp/` (`tool-jvm-*`, recorded by
//! `internal/mcp/contract_jvm_test.go`): every operation's reply must be Go's bytes.
//!
//! Each case replays the JDK tools' answers in order from `calls.json` (a command a recording ran
//! twice gets its recorded answers in turn), the fixture tree from `root/`, and the spectra
//! agent's HTTP answers from `agent.json`; the agent requests the Rust handlers send must be the
//! ones Go sent.

mod common;

use std::sync::Arc;

use common::{assert_case, fixture_ctx};
use serde::Deserialize;
use spectra_base::clock::FakeSleeper;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::hostos::Kind;
use spectra_cli::api::Ctx;
use spectra_contract::Case;
use spectra_jvm::jvm::agent::FixedAgent;
use spectra_jvm::jvm::agent::client::{Exchange, FixedTransport};

/// What the recorder put under `host` in `case.json`.
#[derive(Deserialize)]
struct Host {
    os: String,
    /// `time.Local` while recording: a fixed zone this many seconds east of UTC.
    tz_offset: i32,
}

#[derive(Deserialize)]
struct Input {
    host: Host,
}

fn kind(os: &str) -> Kind {
    match os {
        "darwin" => Kind::Darwin,
        "linux" => Kind::Linux,
        other => panic!("unknown os {other}"),
    }
}

/// The agent exchanges Go recorded (`agent.json`); a case without one never reached the agent.
fn recorded(case: &Case) -> Vec<Exchange> {
    let Ok(raw) = OsFs.read(&case.dir.join("agent.json")) else { return Vec::new() };
    let all: Option<Vec<Exchange>> = serde_json::from_slice(&raw).expect("agent.json");
    all.unwrap_or_default()
}

/// Runs one case; `Err` names it and what differed.
fn run_case(case: &Case) -> Result<(), String> {
    let input: Input = case.input();
    let recorded = recorded(case);
    let agent = Arc::new(FixedAgent { executable: None, transport: FixedTransport::new(recorded.clone()) });
    let sleeper = Arc::new(FakeSleeper::new());
    let offset = jiff::tz::Offset::from_seconds(input.host.tz_offset).expect("tz_offset");
    let ctx = Ctx {
        arch: "arm64".into(),
        tz: jiff::tz::TimeZone::fixed(offset),
        runner: Arc::new(case.sequenced_runner()),
        sleeper: Arc::clone(&sleeper) as Arc<dyn spectra_base::clock::Sleeper>,
        jvm_agent: Arc::clone(&agent) as Arc<dyn spectra_jvm::jvm::agent::AgentSource>,
        ..fixture_ctx(case, kind(&input.host.os))
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assert_case(case, spectra_mcp::tools::registry(ctx))))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))?;
    let sent = agent.transport.log();
    if sent != recorded {
        return Err(format!("{}: agent requests differ from Go's\n  go:   {recorded:?}\n  rust: {sent:?}", case.name));
    }
    Ok(())
}

/// The `tool-jvm-*` cases, found under this crate's own `contract/cases/mcp`.
fn jvm_cases() -> Vec<Case> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/cases/mcp");
    let entries = OsFs.read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let cases: Vec<Case> = entries
        .into_iter()
        .filter(|e| e.file_type == spectra_base::fs::FileType::Dir && e.name.starts_with("tool-jvm-"))
        .map(|e| Case { name: e.name.clone(), dir: dir.join(&e.name) })
        .collect();
    assert!(!cases.is_empty(), "no MCP cases named tool-jvm-*");
    cases
}

#[test]
fn jvm_tool_matches_go() {
    let cases = jvm_cases();
    let failed: Vec<String> = cases.iter().filter_map(|case| run_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} jvm cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}
