//! Store and output helpers shared by commands that are always built (`crash`, `playbook`) and
//! by the rules-gated ones (`fleet`, `bisect`, `reconcile`, `rules`, `issues`).

use std::io::Write;

use spectra_store::snapshot::Snapshot;
use spectra_store::snapshotquery;
use spectra_store::store::{self, Db, HostRow};

use crate::api::Ctx;

#[cfg(test)]
mod tests;

/// Go's `store.DefaultPath` and `store.Open` with the loaders' error texts.
pub(crate) fn open_store(ctx: &Ctx) -> Result<Db, String> {
    let path = store::default_path(ctx.env.as_ref()).map_err(|e| format!("resolve store path: {e}"))?;
    Db::open(&ctx.local.path(&path)).map_err(|e| format!("open store {}: {e}", path.display()))
}

/// Go's `json.Unmarshal` of a stored blob into a `snapshot.Snapshot`.
pub(crate) fn decode_snapshot(raw: &[u8]) -> Result<Snapshot, String> {
    snapshotquery::decodes_as_snapshot(raw)?;
    snapshotquery::decode::<Snapshot>(raw)
}

/// Go's `resolveBisectHost`.
pub fn resolve_host(rows: &[HostRow], hostname: &str) -> Result<HostRow, String> {
    if rows.is_empty() {
        return Err("no hosts in the store \u{2014} run `spectra snapshot` first".into());
    }
    if !hostname.is_empty() {
        return rows
            .iter()
            .find(|r| r.hostname == hostname)
            .cloned()
            .ok_or_else(|| format!("no stored host named {}", spectra_host::goerr::quote(hostname)));
    }
    match rows {
        [only] => Ok(only.clone()),
        _ => Err("multiple hosts stored \u{2014} specify --host <hostname>".into()),
    }
}

/// Go's `json.NewEncoder` with `SetIndent("", "  ")`.
pub(crate) fn encode<T: serde::Serialize + ?Sized>(w: &mut dyn Write, v: &T) -> Result<(), spectra_base::gojson::Error> {
    spectra_base::gojson::Encoder { indent: true, escape_html: true }.encode(w, v)
}
