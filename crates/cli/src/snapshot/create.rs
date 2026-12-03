//! `spectra snapshot [create]` (Go's `runSnapshot` and `saveSnapshotNamed`).

use spectra_store::snapshot::{KIND_BASELINE, KIND_LIVE, Snapshot};
use spectra_store::store;

use super::{Error, Report, collect, encoder, open_db, print, quote};
use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;

/// What `spectra snapshot` captures and keeps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreateOptions {
    pub collect: collect::Options,
    /// `--baseline`: stored as an immutable baseline, never auto-pruned.
    pub baseline: bool,
    /// The human label stored with it.
    pub name: String,
    /// Stores it in the local database (Go's default; `--no-store` turns it off).
    pub store: bool,
}

/// Go's `snapshot.Build`, the baseline kind, and `saveSnapshotNamed` unless `opts.store` is off.
pub fn create(ctx: &Ctx, opts: &CreateOptions) -> Report {
    let mut snap = collect::build(ctx, &opts.collect);
    if opts.baseline {
        snap.kind = KIND_BASELINE.to_string();
    }
    let persist_error = if opts.store { save_named(ctx, &snap, &opts.name).err().map(|e| e.to_string()) } else { None };
    Report::Created { snapshot: Box::new(snap), persist_error }
}

/// Go's `saveSnapshotNamed` and `saveSnapshotToRegistry`: the snapshot, its processes, login
/// items and grants, then a best-effort prune of old live snapshots. Public so a caller that
/// builds with `store: false` (the desktop, which bounds the build by a deadline) can store the
/// snapshot only once the build finished in time.
pub fn save_named(ctx: &Ctx, snap: &Snapshot, name: &str) -> Result<(), Error> {
    let db = open_db(ctx)?;
    let mut input = store::from_snapshot(snap);
    input.name = name.to_string();
    db.save_snapshot(&input)?;
    db.save_snapshot_processes(&snap.id, &store::processes_from_snapshot(snap))?;
    db.save_login_items(&snap.id, &store::login_items_from_snapshot(snap))?;
    db.save_granted_perms(&snap.id, &store::granted_perms_from_snapshot(snap))?;
    if snap.kind == KIND_LIVE {
        let _ = db.prune_snapshots(100);
    }
    Ok(())
}

/// Go's `snapshotNameFromArgs`.
fn name_from_args(baseline: bool, explicit: &str, args: &[String]) -> Option<String> {
    match args {
        [] => Some(explicit.to_string()),
        [name] if baseline && explicit.is_empty() => Some(name.clone()),
        _ => None,
    }
}

/// Go's `runSnapshot` (and `runSnapshotCreate`).
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra snapshot");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let network = fs.bool("network", false, "Extract embedded URL hosts (slower; scans app.asar)");
    let gatekeeper = fs.bool(
        "assess-gatekeeper",
        false,
        "Run the real spctl Gatekeeper assessment (slow; serialized, 15s timeout per app). Default infers it from the code signature",
    );
    let no_apps = fs.bool("no-apps", false, "Skip the apps inventory; capture host info only");
    let no_store = fs.bool("no-store", false, "Do not persist the snapshot to the local database");
    let baseline = fs.bool("baseline", false, "Save as a baseline (immutable; never auto-pruned)");
    let name = fs.string("name", "", "Human label for the snapshot (most useful with --baseline)");
    let fresh = fs.bool("fresh", false, "Re-walk ~/Library instead of using a footprint cached within the last 10 minutes");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let Some(snap_name) = name_from_args(baseline.get(), &name.get(), fs.args()) else {
        let _ = writeln!(cli.stderr, "usage: spectra snapshot [--baseline [name]] [--name name]");
        return 2;
    };
    let opts = CreateOptions {
        collect: collect::Options {
            scan_network: network.get(),
            assess_gatekeeper: gatekeeper.get(),
            skip_apps: no_apps.get(),
            fresh: fresh.get(),
        },
        baseline: baseline.get(),
        name: snap_name.clone(),
        store: !no_store.get(),
    };
    let Ok(Report::Created { snapshot, persist_error }) = crate::snapshot::collect(cli.ctx, &super::Options::Create(opts.clone())) else {
        return 1;
    };
    if opts.store {
        if let Some(e) = persist_error {
            let _ = writeln!(cli.stderr, "warning: could not persist snapshot: {e}");
        }
        if opts.baseline && !snap_name.is_empty() {
            let _ = writeln!(cli.stderr, "baseline {} saved as {}", quote(&snap_name), snapshot.id);
        }
    }
    if as_json.get() {
        let _ = encoder().encode(&mut *cli.stdout, &*snapshot);
        return 0;
    }
    let _ = print::write_built(cli.stdout, &snapshot);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn name_from_args_matches_go() {
        assert_eq!(name_from_args(false, "", &[]), Some(String::new()));
        assert_eq!(name_from_args(true, "n", &[]), Some("n".into()));
        assert_eq!(name_from_args(true, "", &s(&["rel"])), Some("rel".into()));
        assert_eq!(name_from_args(false, "", &s(&["rel"])), None);
        assert_eq!(name_from_args(true, "n", &s(&["rel"])), None);
        assert_eq!(name_from_args(true, "", &s(&["a", "b"])), None);
    }
}
