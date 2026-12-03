//! - `playbook/`: `spectra playbook` over the built-in catalog, and the fseventsd-leak analysis
//!   over recorded snapshots, backupd log answers and stdin.

use std::sync::Arc;

use serde::Deserialize;
use spectra_cli::Ctx;

use super::{assert_case, darwin_os, kind_of, run};

#[derive(Deserialize)]
struct PlaybookInput {
    args: Vec<String>,
    /// The catalog's list depends on the OS; recorded cases are macOS unless they say otherwise.
    #[serde(default = "darwin_os")]
    os: String,
    snapshot: String,
    logs: String,
    logs_error: String,
    stdin: String,
}

/// `spectra playbook`: the catalog listed, shown, as JSON and as a command plan, and the
/// fseventsd-leak analysis over a recorded snapshot and backupd log answer (or its error), with
/// the `--auto-fix` confirmation read from the recorded stdin: stdout, stderr and exit code.
#[test]
fn playbook_matches_go() {
    let cases = spectra_contract::cases("playbook");
    assert_eq!(cases.len(), 37, "playbook cases");
    for case in &cases {
        let input: PlaybookInput = case.input();
        let snapshot = spectra_store::snapshotquery::decode_snapshot(input.snapshot.as_bytes()).expect("snapshot");
        let logs =
            if input.logs_error.is_empty() { Ok(serde_json::from_str(&input.logs).expect("logs")) } else { Err(input.logs_error.clone()) };
        let ctx = Ctx {
            playbook: Arc::new(spectra_cli::playbook::FixedSource { snapshot, logs }),
            stdin: Arc::new(spectra_cli::api::FixedStdin(input.stdin.clone().into_bytes())),
            os: kind_of(&input.os),
            ..Ctx::system("test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
    }
}
