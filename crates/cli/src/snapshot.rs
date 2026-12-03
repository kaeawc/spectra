//! `spectra snapshot` (Go's `cmd/spectra/snapshot.go`): capture a structured snapshot and store
//! it in the local database (`~/.spectra/spectra.db`, opened through `ctx.local`), and the
//! read-only views over stored ones: `list`, `show`, `prune`, `baseline list|drop` and `diff`.
//!
//! `snapshot diff` (and the `diff` and `baseline` aliases) resolves its operands as Go does and
//! compares them with [`spectra_store::diff`]; a `live` operand is captured through
//! [`Ctx::live_snapshot`].

pub mod collect;
mod create;
mod print;
mod query;

pub(crate) use query::{run_baseline, run_diff};

use spectra_base::gojson::Encoder;
use spectra_protocol::{INTERFACE_SNAPSHOT, SCHEMA_SNAPSHOT};
use spectra_store::diff::{self as snapshot_diff, Result as DiffResult};
use spectra_store::snapshot::{KIND_BASELINE, Snapshot};
use spectra_store::snapshotquery::{self, DiffOptions, Operand};
use spectra_store::store::{self, AppRow, Db, SnapshotRow};

use crate::api::{Cli, Ctx};
use crate::command::{Command, Interface};

pub use create::{CreateOptions, save_named};
pub use print::{reindent, write_snapshot, write_snapshot_json};

/// What [`crate::snapshot::collect()`] does.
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
    /// Compare two snapshots.
    Diff(DiffOptions),
}

/// What [`crate::snapshot::collect()`] reports.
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
    /// The comparison of two snapshots.
    Diff(DiffResult),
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
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Message(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

impl From<store::Error> for Error {
    fn from(e: store::Error) -> Error {
        Error::Message(e.to_string())
    }
}

fn msg(s: impl Into<String>) -> Error {
    Error::Message(s.into())
}

/// Captures the snapshot a diff's `live` operand names (Go's `collectLiveSnapshot`), and the
/// live snapshots `spectra rules` and `spectra issues check` evaluate.
pub trait LiveSnapshot: Send + Sync {
    fn capture(&self, ctx: &Ctx) -> Snapshot;

    /// Go's `buildLiveRulesSnapshot`: the on-disk caches, a stale `~/Library` footprint
    /// accepted, and the thread dumps and Gatekeeper assessment `opts` asks for.
    fn capture_for_rules(&self, ctx: &Ctx, opts: &RulesLiveOptions) -> Snapshot {
        let _ = opts;
        self.capture(ctx)
    }

    /// A long-lived server's capture (Go's MCP `defaultSnapshotCollector`): `extras` says how old
    /// a `~/Library` footprint may be and whether the detect cache is skipped, and the footprint
    /// cache is kept across calls so one background walk refreshes it.
    fn capture_served(&self, ctx: &Ctx, opts: &collect::Options, extras: &collect::Extras) -> Snapshot {
        let _ = (opts, extras);
        self.capture(ctx)
    }
}

/// What `spectra rules` asks of a live snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RulesLiveOptions {
    /// `--thread-dump-pid`.
    pub thread_dump_pids: Vec<i64>,
    /// `--assess-gatekeeper`.
    pub assess_gatekeeper: bool,
}

/// The real capture: `snapshot.Build` with only the version set, through `ctx`'s seams.
#[derive(Debug, Default)]
pub struct HostLive {
    /// The footprint cache [`LiveSnapshot::capture_served`] keeps across calls.
    served: collect::ServedFootprint,
}

impl LiveSnapshot for HostLive {
    fn capture(&self, ctx: &Ctx) -> Snapshot {
        collect::live(ctx)
    }

    fn capture_for_rules(&self, ctx: &Ctx, opts: &RulesLiveOptions) -> Snapshot {
        let extras = collect::Extras::rules(opts.thread_dump_pids.clone());
        collect::build_with(ctx, &collect::Options { assess_gatekeeper: opts.assess_gatekeeper, ..collect::Options::default() }, &extras)
    }

    fn capture_served(&self, ctx: &Ctx, opts: &collect::Options, extras: &collect::Extras) -> Snapshot {
        collect::build_served(ctx, &self.served, opts, extras)
    }
}

/// A fixed capture, for recorded cases.
#[derive(Clone, Debug)]
pub struct FixedLive(pub Snapshot);

impl LiveSnapshot for FixedLive {
    fn capture(&self, _: &Ctx) -> Snapshot {
        self.0.clone()
    }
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

/// Go's `snapshotquery.Diff`: the two operands `o` names, a `live` one captured now, compared.
fn diff(ctx: &Ctx, o: &DiffOptions) -> Result<Report, Error> {
    diff_with(ctx, &open_db(ctx)?, o)
}

/// [`diff`] over `reader`, the store the daemon already holds.
pub fn diff_with(ctx: &Ctx, reader: &dyn snapshotquery::Reader, o: &DiffOptions) -> Result<Report, Error> {
    let now = spectra_base::gojson::GoTime::utc(ctx.clock.now());
    let (a, b) = snapshotquery::resolve_diff(reader, o, now).map_err(Error::Message)?;
    let (a, b) = (operand(ctx, a)?, operand(ctx, b)?);
    Ok(Report::Diff(snapshot_diff::compare(&a, &b)))
}

fn operand(ctx: &Ctx, o: Operand) -> Result<Snapshot, Error> {
    match o {
        Operand::Live => Ok(ctx.live_snapshot.capture(ctx)),
        Operand::Stored(raw) => snapshotquery::decode_snapshot(&raw).map_err(|e| msg(format!("unmarshal: {e}"))),
    }
}

/// The `snapshot` command.
pub const COMMAND: Command = Command::new("snapshot", 30, "Capture a structured snapshot of host + installed apps", run)
    .interfaces(&[Interface::json(30, INTERFACE_SNAPSHOT, SCHEMA_SNAPSHOT, 1, &["snapshot", "--json", "[--no-apps]"])]);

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
