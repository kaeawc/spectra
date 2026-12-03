//! - `jvm-gc-stats/` and the other `jvm` subcommands (`vm-memory`, `jmx`, `explain`, `jfr`, `heap-dump`,
//!   `flamegraph`, `attach`, `mbeans`, `probe`), with artifact writes checked against the recording.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::fs::{Fs, OsFs};
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{ArtifactWrite, assert_case, inspect_ctx, jvm_case_ctx, replay_cases, run};

/// A case that makes its directories for real (Go's recorder did too): its `$HOME` sits under a
/// non-directory, so nothing is ever created.
#[derive(Deserialize)]
struct RealMkdirInput {
    #[serde(default)]
    real_mkdir: bool,
}

/// The manifest writer of a `real_mkdir` case: every write is logged in the `MemWriter`, and the
/// directory is then really made, so its error is the operating system's, in Go's text.
struct OsMkdir {
    log: Arc<spectra_host::artifact::MemWriter>,
}

impl spectra_host::artifact::ManifestWriter for OsMkdir {
    fn mkdir_all(&self, path: &str, mode: u32) -> Result<(), String> {
        self.log.mkdir_all(path, mode)?;
        spectra_host::artifact::OsWriter.mkdir_all(path, mode)
    }

    fn write_atomic(&self, path: &str, data: &[u8], mode: u32) -> std::io::Result<()> {
        self.log.write_atomic(path, data, mode)
    }
}

/// Runs one case of the rest of `spectra jvm`: the JVM seams of [`jvm_case_ctx`] with JDK tools
/// replayed in order, manifest and directory writes logged in a `MemWriter`, and the agent's
/// HTTP answers replayed from `agent.json`; stdout, stderr, the exit code, every write and every
/// agent request must match the Go build's.
fn run_jvm_rest_case(case: &Case) -> Result<(), String> {
    use spectra_jvm::jvm::agent::client::{Exchange, FixedTransport};
    let read = |name: &str| OsFs.read(&case.dir.join(name)).unwrap_or_else(|e| panic!("{}/{name}: {e}", case.dir.display()));
    let recorded: Option<Vec<Exchange>> = serde_json::from_slice(&read("agent.json")).expect("agent.json");
    let recorded = recorded.unwrap_or_default();
    let mutations: Option<Vec<ArtifactWrite>> = serde_json::from_slice(&read("mutations.json")).expect("mutations.json");
    let writer = Arc::new(spectra_host::artifact::MemWriter::default());
    let real_mkdir = OsMkdir { log: Arc::clone(&writer) };
    let agent = Arc::new(spectra_jvm::jvm::agent::FixedAgent { executable: None, transport: FixedTransport::new(recorded.clone()) });
    let (base, args) = jvm_case_ctx(case);
    let input: RealMkdirInput = case.input();
    let artifacts: Arc<dyn spectra_host::artifact::ManifestWriter> =
        if input.real_mkdir { Arc::new(real_mkdir) } else { Arc::clone(&writer) as Arc<dyn spectra_host::artifact::ManifestWriter> };
    let ctx = Ctx {
        runner: Arc::new(case.sequenced_runner()),
        artifacts,
        jvm_agent: Arc::clone(&agent) as Arc<dyn spectra_jvm::jvm::agent::AgentSource>,
        ..base
    };
    let (code, out, err) = run(&ctx, &args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_default())?;
    let got: Vec<ArtifactWrite> =
        writer.writes().into_iter().map(|w| ArtifactWrite { op: w.op, path: w.path, mode: w.mode, data: w.data }).collect();
    let want = mutations.unwrap_or_default();
    if want != got {
        return Err(format!("{}: writes differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    let sent = agent.transport.log();
    if recorded != sent {
        return Err(format!("{}: agent requests differ from the Go build\n  go:   {recorded:?}\n  rust: {sent:?}", case.name));
    }
    Ok(())
}

fn replay_jvm_rest(kind: &str, count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|case| run_jvm_rest_case(case).err()).collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra jvm gc-stats`, JSON and text: rounding, a failing, missing and truncated jstat, Linux,
/// and its flag errors.
#[test]
fn jvm_gc_stats_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-gc-stats", 13);
}

/// `spectra jvm vm-memory`: every section, NMT off and on, an unreachable JVM (exit 1 after the
/// report), a missing jcmd, Linux, and its flag errors.
#[test]
fn jvm_vm_memory_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-vm-memory", 12);
}

/// `spectra jvm jmx status|start-local`, JSON and text, failures, an unknown subcommand and its
/// usage and flag errors.
#[test]
fn jvm_jmx_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-jmx", 14);
}

/// `spectra jvm explain`: every observation, soft references, NMT on and off, trends over sampled
/// `jstat` answers (growing, flat, failing), a gone JVM, Linux, and its flag errors.
#[test]
fn jvm_explain_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-explain", 21);
}

/// `spectra jvm jfr`: start, dump (to `--out` and the default path, with the manifest record) and
/// stop, jcmd refusals, `summary`, `analyze` and `view` over recorded `jfr` output, and every
/// usage and flag error.
#[test]
fn jvm_jfr_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-jfr", 37);
}

/// `spectra jvm heap-dump`: `--out` (sized from the fixture) and the default path with the
/// manifest appended (to an existing one too), no `$HOME`, jcmd refusals and failures, flag errors.
#[test]
fn jvm_heap_dump_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-heap-dump", 17);
}

/// `spectra jvm flamegraph`: the default path and `--out`, events, async-profiler failures, no
/// `$HOME`, and its flag errors.
#[test]
fn jvm_flamegraph_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-flamegraph", 14);
}

/// `spectra jvm attach`: the jar from `--agent`, `SPECTRA_AGENT_JAR` or `./agent/`, HTTP and Unix
/// transports with counters and workflows, java failures, an unpublished status, flag errors.
#[test]
fn jvm_attach_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-attach", 19);
}

/// `spectra jvm mbeans` over replayed agent answers: the catalog, the Unix socket, not attached,
/// refused, unauthorized, non-JSON and mistyped answers, and its flag errors.
#[test]
fn jvm_mbeans_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-mbeans", 16);
}

/// `spectra jvm mbean-read`: scalar, composite, array and null values, attribute errors, escaped
/// object names, a 404, a control character, not attached, and its usage errors.
#[test]
fn jvm_mbean_read_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-mbean-read", 15);
}

/// `spectra jvm mbean-invoke` over replayed agent answers (nothing invoked on a live JVM): results,
/// operation errors, the POST body's HTML escaping, a 405, not attached, usage errors.
#[test]
fn jvm_mbean_invoke_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-mbean-invoke", 12);
}

/// `spectra jvm probe`: runtime, threads, counters and workflows (values and errors), the Unix
/// socket, not attached, refused, a 500, a mistyped answer, Linux, and its flag errors.
#[test]
fn jvm_probe_matches_go_through_dispatch() {
    replay_jvm_rest("jvm-probe", 14);
}

/// `spectra vmmap`, JSON and text, over recorded `vmmap --summary` answers (combined stdout and
/// stderr, as Go's `CombinedOutput`): ranking and `--top`, numeric and annotated type names, an
/// empty table, odd size tokens, permission and tool failures, usage and flag errors, Linux.
#[test]
fn vmmap_matches_go_through_dispatch() {
    replay_cases("vmmap", 31, &inspect_ctx);
}
