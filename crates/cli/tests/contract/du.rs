//! - `du/`: `spectra du` on recorded answers and a stepping clock.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::hostos::Kind;

use super::{Interrupted, SteppingClock, assert_case, ctx, run};

/// A `du` case: what Go injected (`cmd/spectra/contract_du_test.go`).
#[derive(Deserialize)]
struct DuInput {
    args: Vec<String>,
    cwd: String,
    now: String,
    step_ms: u64,
    interrupted: bool,
}

/// `spectra du`, JSON and text, on a fixture tree (`tree.json` over `root/`): allocated against
/// apparent sizes, hard links, symlinks, unreadable and other-filesystem directories, limits,
/// relative and symlinked roots, an interrupted walk, and every flag and usage error: stdout,
/// stderr and exit code, byte for byte.
#[test]
fn du_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("du");
    assert_eq!(cases.len(), 36, "the recorded du cases");
    for case in &cases {
        let input: DuInput = case.input();
        let now: jiff::Timestamp = input.now.parse().expect("now");
        let mut c = ctx(case, Kind::Linux, "test");
        c.fs = Arc::new(case.tree_fs());
        c.clock = Arc::new(SteppingClock { next: std::sync::Mutex::new(now), step: std::time::Duration::from_millis(input.step_ms) });
        c.load = Arc::new(spectra_host::hostload::FixedLoad { cwd: input.cwd.clone(), ..Default::default() });
        if input.interrupted {
            c.interrupt = Arc::new(Interrupted);
        }
        let (code, out, err) = run(&c, &input.args);
        assert_case(case, code, &out, &err);
    }
}
