//! Replays the `jvm` tool cases of `contract/cases/mcp/` (`tool-jvm-*`, recorded by
//! `internal/mcp/contract_jvm_test.go`): every operation's reply must be Go's bytes.
//!
//! Each case replays the JDK tools' answers in order from `calls.json` (a command a recording ran
//! twice gets its recorded answers in turn), the fixture tree from `root/`, and the spectra
//! agent's HTTP answers from `agent.json`; the agent requests the Rust handlers send must be the
//! ones Go sent.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{NOW, assert_case, fixture_ctx};
use serde::Deserialize;
use spectra_base::clock::{FakeClock, FakeSleeper};
use spectra_base::fs::{FileType, Fs, OsFs};
use spectra_base::hostos::Kind;
use spectra_base::idgen::IdGen;
use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_cli::api::Ctx;
use spectra_contract::{Case, SequencedRunner};
use spectra_jvm::jvm::agent::FixedAgent;
use spectra_jvm::jvm::agent::client::{Exchange, FixedTransport};
use spectra_mcp::artifacts::{Artifacts, Config, MemArtifactFs};

/// The directory artifact cases work in (the recorder's `ctJVMWork`).
const WORK: &str = "/tmp/spectra-mcp-contract";
/// Who owns the artifact files.
const UID: u32 = 501;

/// What the recorder put under `host` in `case.json`.
#[derive(Deserialize)]
struct Host {
    os: String,
    /// `time.Local` while recording: a fixed zone this many seconds east of UTC.
    tz_offset: i32,
    /// Where the artifact store lived: `""` (a directory the case never reads), `fixed` or
    /// `broken` (a directory that cannot be made).
    #[serde(default)]
    artifacts: String,
    /// The flamegraph asprof wrote for each pid it succeeded for.
    #[serde(default)]
    captures: BTreeMap<String, String>,
}

/// The recorder's artifact ids: a counter in the first eight digits of 32.
#[derive(Default)]
struct Ids(AtomicU64);

impl IdGen for Ids {
    fn next(&self) -> String {
        format!("{:08x}{}", self.0.fetch_add(1, Ordering::SeqCst) + 1, "0".repeat(24))
    }
}

/// The replayed `calls.json`, plus what asprof leaves behind: the capture file it was told to
/// write with `-f` when it succeeds for a pid with a recorded capture.
struct Replay {
    inner: SequencedRunner,
    fs: Arc<MemArtifactFs>,
    captures: BTreeMap<String, String>,
}

impl Runner for Replay {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        let out = self.inner.run(cmd)?;
        if cmd.name == "asprof"
            && out.exit_code == 0
            && let Some(content) = cmd.args.last().and_then(|pid| self.captures.get(pid))
            && let Some(i) = cmd.args.iter().position(|a| a == "-f")
        {
            self.fs.file(Path::new(&cmd.args[i + 1]), content.as_bytes(), 0o600);
        }
        Ok(out)
    }
}

/// Copies the case's `root/tmp/spectra-mcp-contract` tree into the in-memory artifact filesystem:
/// the files the recorder left on the machine (dumps jcmd wrote, files dest copies go next to).
fn seed(fs: &MemArtifactFs, case: &Case) {
    fn walk(fs: &MemArtifactFs, host: &Path, at: &Path) {
        for e in OsFs.read_dir(host).unwrap_or_default() {
            let (host, at) = (host.join(&e.name), at.join(&e.name));
            match e.file_type {
                FileType::Dir => walk(fs, &host, &at),
                FileType::Symlink => fs.symlink(&at, &OsFs.read_link(&host).expect("link")),
                _ => fs.file(&at, &OsFs.read(&host).expect("file"), 0o600),
            }
        }
    }
    walk(fs, &case.dir.join("root").join(WORK.trim_start_matches('/')), Path::new(WORK));
}

/// The artifact store a case ran against, in memory.
fn artifact_store(case: &Case, host: &Host) -> (Artifacts, Arc<MemArtifactFs>) {
    let clock = Arc::new(FakeClock::new(NOW.parse().expect("timestamp")));
    let fs = Arc::new(MemArtifactFs::new(UID, clock.clone()));
    seed(&fs, case);
    let work = Path::new(WORK);
    let dir = if host.artifacts == "broken" { work.join("blocker/artifacts") } else { work.join("artifacts") };
    if host.artifacts != "broken" {
        fs.dir(&dir, 0o700, UID);
    }
    let store = Artifacts::new(Config { fs: fs.clone(), env: Arc::new(case.env()), clock, ids: Arc::new(Ids::default()), uid: UID });
    (store.with_dir(dir), fs)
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
    let (store, mem) = artifact_store(case, &input.host);
    let replay = Replay { inner: case.sequenced_runner(), fs: mem, captures: input.host.captures.clone() };
    let ctx = Ctx {
        arch: "arm64".into(),
        tz: jiff::tz::TimeZone::fixed(offset),
        runner: Arc::new(replay),
        sleeper: Arc::clone(&sleeper) as Arc<dyn spectra_base::clock::Sleeper>,
        jvm_agent: Arc::clone(&agent) as Arc<dyn spectra_jvm::jvm::agent::AgentSource>,
        ..fixture_ctx(case, kind(&input.host.os))
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assert_case(case, spectra_mcp::tools::registry_with(ctx, store))))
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
    assert_eq!(cases.len(), 25, "jvm: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} jvm cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}
