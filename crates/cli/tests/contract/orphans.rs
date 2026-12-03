//! - `orphans/`: leftovers by worktree with the daemon's recorded origins.

use std::sync::Arc;

use serde::Deserialize;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{OriginsInput, host_ctx, replay_cases};

/// A case's recorded daemon answer, or Go's "no daemon" when it recorded none.
fn origins_ctx(case: &Case) -> (Ctx, Vec<String>) {
    #[derive(Deserialize)]
    struct Recorded {
        #[serde(default)]
        origins: Option<OriginsInput>,
    }
    let recorded: Recorded = case.input();
    let source = match recorded.origins {
        Some(mut o) => {
            o.response.resolve();
            spectra_host::orphans::OriginSource { response: o.response, unavailable: o.unavailable }
        }
        None => spectra_host::orphans::OriginSource {
            unavailable: spectra_host::orphans::origin::ORIGIN_NO_DAEMON.to_string(),
            ..Default::default()
        },
    };
    let (ctx, args) = host_ctx(case);
    (Ctx { origins: Arc::new(spectra_host::orphans::origin::FixedOrigins(source)), ..ctx }, args)
}

/// `spectra orphans`, JSON and text, on macOS `ps` and `lsof` answers and Linux `/proc` trees:
/// worktree grouping, removed worktrees and cwds, daemonize-by-design tools, `--pids`, the
/// daemon's recorded origins (and their absence), and its flag errors.
#[test]
fn orphans_matches_go_through_dispatch() {
    replay_cases("orphans", 27, &origins_ctx);
}
