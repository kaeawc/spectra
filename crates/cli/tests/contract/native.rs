//! - `sample/`, `flamegraph/`, `hang/` and `spindump/`: the native profiling commands on recorded runs.

use std::sync::Arc;

use spectra_base::fs::{Fs, OsFs};
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{NativeInput, assert_case, inspect_ctx, run};

/// Runs one native case: `inspect`'s inputs (tree, calls, env, clock, zone), `sample(1)`'s report
/// file and the written files through a logging `FixtureFiles`, and the artifact manifest through
/// a `MemWriter`. Stdout, stderr, the exit code and every file operation, in order, match Go's.
fn run_native_case(case: &Case) -> Result<(), String> {
    use spectra_macos::nativeprofile::{FileOp, FixtureFiles};
    let (base, args) = inspect_ctx(case);
    let input: NativeInput = case.input();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let files = FixtureFiles {
        reads: Box::new(case.tree_fs()),
        temp: input.temp,
        create_error: (!input.create_error.is_empty()).then_some(input.create_error),
        write_errors: input.write_errors.unwrap_or_default(),
        log: Arc::clone(&log),
    };
    let writer = Arc::new(spectra_host::artifact::MemWriter::default());
    let ctx = Ctx { native: Arc::new(files), artifacts: Arc::clone(&writer) as Arc<dyn spectra_host::artifact::ManifestWriter>, ..base };
    let (code, out, err) = run(&ctx, &args);
    std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
        .map_err(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))?;
    let mut got: Vec<FileOp> = log.lock().expect("log").clone();
    got.extend(writer.writes().into_iter().map(|w| FileOp { op: w.op, path: w.path, mode: w.mode, data: w.data, ..FileOp::default() }));
    let raw = OsFs.read(&case.dir.join("mutations.json")).map_err(|e| format!("{}: mutations.json: {e}", case.name))?;
    let want: Option<Vec<FileOp>> = serde_json::from_slice(&raw).map_err(|e| format!("{}: mutations.json: {e}", case.name))?;
    let want = want.unwrap_or_default();
    if want != got {
        return Err(format!("{}: file operations differ from the Go build\n  go:   {want:?}\n  rust: {got:?}", case.name));
    }
    Ok(())
}

fn replay_native(kind: &str, count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: a case was added or removed");
    let failed: Vec<String> = cases.iter().filter_map(|c| run_native_case(c).err()).collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra sample --no-cache`, JSON and text, over recorded `sample(1)` answers and the report
/// it wrote: stack caps, flag values and their defaults, the artifact manifest (new, appended,
/// unreadable, no home), refusals, a missing tool, lost reports, usage and flag errors, Linux.
#[test]
fn sample_matches_go_through_dispatch() {
    replay_native("sample", 34);
}

/// `spectra flamegraph`: inputs and captures, default and explicit outputs, JSON with frame
/// details, thin frames, clipped (mid-character) and escaped labels, byte-identical SVGs in
/// `mutations.json`, failures, usage and flag errors, Linux.
#[test]
fn flamegraph_matches_go_through_dispatch() {
    replay_native("flamegraph", 27);
}

/// `spectra hang`, JSON and text: every verdict and its exit code, long frames, captures and
/// their failures, unreadable inputs, usage and flag errors, Linux.
#[test]
fn hang_matches_go_through_dispatch() {
    replay_native("hang", 28);
}

/// `spectra spindump`, JSON and text: saved reports, scripted captures (plain, `--sudo`,
/// `--out`), every root refusal, failed and missing tools, refused writes, usage and flag
/// errors, Linux. spindump needs root, so no capture ran live.
#[test]
fn spindump_matches_go_through_dispatch() {
    replay_native("spindump", 29);
}
