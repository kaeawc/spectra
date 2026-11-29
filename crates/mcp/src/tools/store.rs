//! The local database as the tool handlers open it (Go's `openStore` and `loadStoredSnapshot`).

use spectra_store::snapshot::Snapshot;
use spectra_store::snapshotquery;
use spectra_store::store::{self, Db};

use crate::tools::Deps;
use crate::wire::quote;

/// Go's `openStore`: `~/.spectra/spectra.db` (through `ctx.local`) stamped by the context's
/// clock and ids, so a recording that pins them gets the same rows. `Err` is the tool error.
pub(super) fn open_store(deps: &Deps) -> Result<Db, String> {
    let path = store::default_path(deps.cli.env.as_ref()).map_err(|e| e.to_string())?;
    let opts = store::Options { clock: Some(deps.cli.clock.clone()), ids: Some(deps.cli.ids.clone()) };
    Db::open_with_options(&deps.cli.local.path(&path), opts).map_err(|e| e.to_string())
}

/// Go's `loadStoredSnapshot`: the stored snapshot `id`, decoded from its JSON blob.
pub(super) fn load_stored(deps: &Deps, id: &str) -> Result<Snapshot, String> {
    let db = open_store(deps)?;
    let raw = db.get_snapshot_json(id).map_err(|e| e.to_string())?.unwrap_or_default();
    if raw.is_empty() {
        return Err(format!("snapshot {} has no JSON payload", quote(id)));
    }
    let bad = |e: String| format!("unmarshal snapshot {}: {e}", quote(id));
    snapshotquery::decodes_as_snapshot(&raw).map_err(bad)?;
    serde_json::from_slice::<Option<Snapshot>>(&raw).map_err(|e| bad(e.to_string())).map(Option::unwrap_or_default)
}
