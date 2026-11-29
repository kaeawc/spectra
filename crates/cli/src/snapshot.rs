//! `spectra snapshot` (Go's `cmd/spectra/snapshot.go`): capture a structured snapshot and store
//! it in the local database (`~/.spectra/spectra.db`, opened through `ctx.local`), and the
//! read-only views over stored ones: `list`, `show`, `prune`, `baseline list|drop` and `diff`.
//!
//! `snapshot diff` parses, validates and resolves its operands as Go does; the comparison itself
//! (Go's `internal/diff`) is wave 7.3 (#805), so a diff whose operands resolve ends in
//! [`crate::dispatch::EXIT_NOT_PORTED`].

pub mod collect;
mod create;
mod print;
mod query;

use spectra_base::gojson::Encoder;
use spectra_store::snapshot::{KIND_BASELINE, Snapshot};
use spectra_store::snapshotquery::{self, DiffOptions, Operand};
use spectra_store::store::{self, AppRow, Db, SnapshotRow};

use crate::api::{Cli, Ctx};

pub use create::CreateOptions;
pub use print::{reindent, write_snapshot, write_snapshot_json};

/// What [`crate::api::snapshot`] does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Options {
    /// Capture a snapshot and, unless told not to, store it (`spectra snapshot [create]`).
    Create(CreateOptions),
    /// The stored snapshots, newest first; `kind` keeps only `live` or `baseline` when set.
    List { kind: String },
    /// One stored snapshot by id.
    Show { id: String },
    /// Delete untagged live snapshots beyond the newest `keep` per machine.
    Prune { keep: i64 },
    /// The stored baselines.
    BaselineList,
    /// Delete one baseline by id.
    BaselineDrop { id: String },
    /// Resolve two snapshots to compare (the comparison itself is #805).
    Diff(DiffOptions),
}

/// What [`crate::api::snapshot`] reports.
#[derive(Clone, Debug, PartialEq)]
pub enum Report {
    /// The captured snapshot, and why storing it failed (Go's warning) when it did.
    Created {
        snapshot: Box<Snapshot>,
        persist_error: Option<String>,
    },
    List(Vec<SnapshotRow>),
    Show(Shown),
    /// How many live snapshots were deleted.
    Pruned {
        deleted: i64,
        keep: i64,
    },
    /// Go's nil slice when there are none.
    Baselines(Vec<SnapshotRow>),
    Dropped {
        id: String,
    },
}

/// A stored snapshot: its full JSON when it has a blob that decodes, otherwise the row and its
/// apps (Go's `runSnapshotShowFallback`).
#[derive(Clone, Debug, PartialEq)]
pub enum Shown {
    /// The stored JSON, compact as Go marshalled it.
    Full(Vec<u8>),
    Fallback {
        row: SnapshotRow,
        apps: Vec<AppRow>,
    },
}

/// A failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The text Go prints on stderr before exiting 1.
    Message(String),
    /// Both diff operands resolved, but comparing them is not ported yet (#805).
    DiffNotPorted { a: Operand, b: Operand },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Message(m) => f.write_str(m),
            Error::DiffNotPorted { .. } => f.write_str(DIFF_NOT_PORTED),
        }
    }
}

impl std::error::Error for Error {}

/// What a diff whose operands resolved prints: the comparison is wave 7.3.
pub const DIFF_NOT_PORTED: &str =
    "spectra snapshot diff: comparing snapshots is not yet ported to the Rust build (#805); use the Go build of spectra for this command";

impl From<store::Error> for Error {
    fn from(e: store::Error) -> Error {
        Error::Message(e.to_string())
    }
}

fn msg(s: impl Into<String>) -> Error {
    Error::Message(s.into())
}

/// Go's `store.DefaultPath` and `store.Open`, through `ctx.local`.
pub fn open_db(ctx: &Ctx) -> Result<Db, Error> {
    let path = store::default_path(ctx.env.as_ref())?;
    Ok(Db::open(&ctx.local.path(&path))?)
}

fn quote(s: &str) -> String {
    spectra_host::goerr::quote(s)
}

/// Runs `opts` (Go's `runSnapshot*` without the printing).
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, Error> {
    match opts {
        Options::Create(o) => Ok(create::create(ctx, o)),
        Options::List { kind } => Ok(Report::List(snapshotquery::list(&open_db(ctx)?, kind).map_err(Error::Message)?)),
        Options::Show { id } => show(ctx, id).map(Report::Show),
        Options::Prune { keep } => Ok(Report::Pruned { deleted: open_db(ctx)?.prune_snapshots(*keep)?, keep: *keep }),
        Options::BaselineList => {
            let rows = open_db(ctx)?.list_snapshots("")?;
            Ok(Report::Baselines(rows.into_iter().filter(|r| r.kind == KIND_BASELINE).collect()))
        }
        Options::BaselineDrop { id } => drop_baseline(ctx, id),
        Options::Diff(o) => diff(ctx, o),
    }
}

fn show(ctx: &Ctx, id: &str) -> Result<Shown, Error> {
    let db = open_db(ctx)?;
    let row = match db.get_snapshot(id) {
        Err(store::Error::NotFound) => return Err(msg(format!("snapshot {} not found", quote(id)))),
        other => other?,
    };
    if let Ok(Some(raw)) = db.get_snapshot_json(id)
        && !raw.is_empty()
        && snapshotquery::decodes_as_snapshot(&raw).is_ok()
        && print::view(&raw).is_ok()
    {
        return Ok(Shown::Full(raw));
    }
    let apps = db.get_snapshot_apps(id)?;
    Ok(Shown::Fallback { row, apps })
}

fn drop_baseline(ctx: &Ctx, id: &str) -> Result<Report, Error> {
    let db = open_db(ctx)?;
    let row = match db.get_snapshot(id) {
        Err(store::Error::NotFound) => return Err(msg(format!("baseline {} not found", quote(id)))),
        other => other?,
    };
    if row.kind != KIND_BASELINE {
        return Err(msg(format!(
            "{} is a {} snapshot, not a baseline \u{2014} use 'snapshot prune' for live snapshots",
            quote(id),
            quote(&row.kind)
        )));
    }
    db.delete_snapshot(id)?;
    Ok(Report::Dropped { id: id.to_string() })
}

fn diff(ctx: &Ctx, o: &DiffOptions) -> Result<Report, Error> {
    let db = open_db(ctx)?;
    let now = spectra_base::gojson::GoTime::utc(ctx.clock.now());
    let (a, b) = snapshotquery::resolve_diff(&db, o, now).map_err(Error::Message)?;
    Err(Error::DiffNotPorted { a, b })
}

/// Go's `runSnapshot`: the sub-subcommands, or a capture.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    if let Some(first) = args.first()
        && !first.starts_with('-')
    {
        let rest = &args[1..];
        match first.as_str() {
            "create" => return create::run(cli, rest),
            "list" => return query::run_list(cli, rest),
            "show" => return query::run_show(cli, rest),
            "diff" => return query::run_diff(cli, rest),
            "prune" => return query::run_prune(cli, rest),
            "baseline" => return query::run_baseline(cli, rest),
            _ => {}
        }
    }
    create::run(cli, args)
}

/// Go's `json.NewEncoder(w)` with `SetIndent("", "  ")`.
fn encoder() -> Encoder {
    Encoder { indent: true, escape_html: true }
}
