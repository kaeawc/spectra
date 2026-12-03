//! `spectra db` (`cmd/spectra/db.go`): read-only discovery and inspection of the databases
//! apps connect to, through [`spectra_store::dbinspect`]. Connections go through `ctx.db`,
//! which has every engine (PostgreSQL, MySQL/MariaDB, SQLite, MongoDB and Redis) built in; an
//! engine a connector lacks (a build without the store's `db` feature) takes the
//! not-yet-ported path.

/// What `spectra db overview` reports for `dsn` through `ctx.db` (Go's `dbinspect.CollectOverview`).
pub fn overview(
    ctx: &Ctx,
    dsn: &str,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::Overview, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::collect_overview(ctx.db.as_ref(), dsn, o)
}

/// What `spectra db schema` reports (Go's `dbinspect.CollectSchema`); empty `schema` means every
/// user schema.
pub fn schema(
    ctx: &Ctx,
    dsn: &str,
    schema: &str,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::SchemaReport, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::collect_schema(ctx.db.as_ref(), dsn, schema, o)
}

/// What `spectra db relations` reports (Go's `dbinspect.CollectRelations`).
pub fn relations(
    ctx: &Ctx,
    dsn: &str,
    schema: &str,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::RelationsReport, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::collect_relations(ctx.db.as_ref(), dsn, schema, o)
}

/// What `spectra db stats` reports (Go's `dbinspect.CollectStats`).
pub fn stats(
    ctx: &Ctx,
    dsn: &str,
    schema: &str,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::StatsReport, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::collect_stats(ctx.db.as_ref(), dsn, schema, o)
}

/// What `spectra db sample` reads: up to `limit` rows of `table` (Go's `dbinspect.SampleTable`).
/// Row data may contain PII; the CLI files it in the sensitive-artifact manifest
/// ([`crate::db::record_sample`]).
pub fn sample(
    ctx: &Ctx,
    dsn: &str,
    table: &str,
    limit: i64,
    o: &spectra_store::dbinspect::Options,
) -> Result<spectra_store::dbinspect::SampleReport, spectra_store::dbinspect::Error> {
    spectra_store::dbinspect::sample_table(ctx.db.as_ref(), dsn, table, limit, o)
}

#[cfg(test)]
mod tests;

use std::io::{self, Write};

use spectra_host::artifact::{self, Record};
use spectra_store::dbinspect::{
    self, Cell, Column, Discovery, Error, Options, Overview, RelationsReport, SampleReport, SchemaReport, StatsReport,
};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::dispatch::not_yet_ported;
use crate::flags::FlagSet;
use crate::network::top::human_size;
use crate::process::truncate;
use crate::storage::encode;

const DSN_USAGE: &str = "Connection string (default: SPECTRA_DB_DSN, DATABASE_URL, then PG* env vars)";
const SCHEMA_USAGE: &str = "Limit to one schema (default: all user schemas)";
const JSON_USAGE: &str = "Emit JSON instead of a human summary";

/// The `db` command.
pub const COMMAND: Command =
    Command::new("db", 50, "Discover and inspect databases apps connect to (read-only; postgres, mysql, sqlite, mongodb, redis)", run);

/// Go's `runDB`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let handler: Option<fn(&mut Cli<'_>, &[String]) -> i32> = match args.first().map(String::as_str) {
        Some("discover") => Some(run_discover),
        Some("overview") => Some(run_overview),
        Some("schema") => Some(run_schema),
        Some("relations") => Some(run_relations),
        Some("stats") => Some(run_stats),
        Some("sample") => Some(run_sample),
        _ => None,
    };
    if let Some(h) = handler {
        return h(cli, &args[1..]);
    }
    for line in [
        "usage: spectra db <discover|overview|schema|relations|stats|sample> [flags]",
        "  discover   Find database connections and env credentials on this host",
        "  overview   Server version, database size, schemas (read-only session)",
        "  schema     Tables with columns and indexes",
        "  relations  Foreign-key relationships between tables",
        "  stats      Per-table scan, row, and vacuum health (estimates only)",
        "  sample     Read up to N rows from one table (row data may contain PII)",
    ] {
        let _ = writeln!(cli.stderr, "{line}");
    }
    2
}

/// Go's `resolveDBDSN`: `--dsn`, then `SPECTRA_DB_DSN`, then `DATABASE_URL`. Empty is still
/// usable: the postgres connector falls back to the `PG*` variables.
pub fn resolve_dsn(ctx: &Ctx, flag: &str) -> String {
    if !flag.is_empty() {
        return flag.to_string();
    }
    let var = |k: &str| ctx.env.var(k).filter(|v| !v.is_empty());
    var("SPECTRA_DB_DSN").or_else(|| var("DATABASE_URL")).unwrap_or_default()
}

/// What `spectra db discover` finds: live sockets to database ports, connection env vars and
/// open SQLite files (Go's `Discovery` as `runDBDiscover` builds it).
pub fn discover(ctx: &Ctx) -> Discovery {
    let conns = spectra_host::netstate::collect_connections(ctx.runner.as_ref());
    Discovery {
        connections: dbinspect::discover_connections(&conns),
        env: dbinspect::discover_env(|k| ctx.env.var(k).unwrap_or_default()),
        sqlite_files: dbinspect::discover_sqlite_files(ctx.runner.as_ref()),
    }
}

fn run_discover(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra db discover");
    let as_json = fs.bool("json", false, JSON_USAGE);
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let d = discover(cli.ctx);
    if as_json.get() {
        encode(cli.stdout, &d);
        return 0;
    }
    let _ = write_discovery(cli.stdout, &d);
    0
}

/// The flags `overview`, `schema`, `relations` and `stats` share, parsed; `None` is exit 2.
struct Parsed {
    dsn: String,
    schema: String,
    json: bool,
}

fn parse(cli: &mut Cli<'_>, name: &str, args: &[String], with_schema: bool) -> Option<Parsed> {
    let mut fs = FlagSet::new(name);
    let dsn = fs.string("dsn", "", DSN_USAGE);
    let schema = with_schema.then(|| fs.string("schema", "", SCHEMA_USAGE));
    let as_json = fs.bool("json", false, JSON_USAGE);
    fs.parse(args, cli.stderr).ok()?;
    Some(Parsed { dsn: resolve_dsn(cli.ctx, &dsn.get()), schema: schema.map(|s| s.get()).unwrap_or_default(), json: as_json.get() })
}

/// An inspection's error: Go's text on stderr and exit 1, or the not-yet-ported path.
fn fail(cli: &mut Cli<'_>, sub: &str, e: &Error) -> i32 {
    match e {
        Error::NotPorted(engine) => not_yet_ported(cli, &format!("db {sub} ({engine})")),
        Error::Msg(m) => {
            let _ = writeln!(cli.stderr, "{m}");
            1
        }
    }
}

fn finish<T: serde::Serialize>(
    cli: &mut Cli<'_>,
    sub: &str,
    json: bool,
    r: Result<T, Error>,
    text: fn(&mut dyn Write, &T) -> io::Result<()>,
) -> i32 {
    match r {
        Err(e) => fail(cli, sub, &e),
        Ok(v) if json => {
            encode(cli.stdout, &v);
            0
        }
        Ok(v) => {
            let _ = text(cli.stdout, &v);
            0
        }
    }
}

fn run_overview(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(p) = parse(cli, "spectra db overview", args, false) else { return 2 };
    let r = overview(cli.ctx, &p.dsn, &Options::default());
    finish(cli, "overview", p.json, r, write_overview)
}

fn run_schema(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(p) = parse(cli, "spectra db schema", args, true) else { return 2 };
    let r = schema(cli.ctx, &p.dsn, &p.schema, &Options::default());
    finish(cli, "schema", p.json, r, write_schema)
}

fn run_relations(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(p) = parse(cli, "spectra db relations", args, true) else { return 2 };
    let r = relations(cli.ctx, &p.dsn, &p.schema, &Options::default());
    finish(cli, "relations", p.json, r, write_relations)
}

fn run_stats(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(p) = parse(cli, "spectra db stats", args, true) else { return 2 };
    let r = stats(cli.ctx, &p.dsn, &p.schema, &Options::default());
    finish(cli, "stats", p.json, r, write_stats)
}

fn run_sample(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra db sample");
    let dsn = fs.string("dsn", "", DSN_USAGE);
    let limit = fs.int("limit", 10, "Maximum rows to read (capped at 500)");
    let as_json = fs.bool("json", false, JSON_USAGE);
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra db sample [--dsn <dsn>] [--limit 10] [--json] <table>");
        return 2;
    }
    let dsn = resolve_dsn(cli.ctx, &dsn.get());
    let report = match sample(cli.ctx, &dsn, fs.arg(0), limit.get(), &Options::default()) {
        Ok(r) => r,
        Err(e) => return fail(cli, "sample", &e),
    };
    if let Some(e) = record_sample(cli.ctx, &report) {
        let _ = writeln!(cli.stderr, "artifact manifest: {e}");
    }
    if as_json.get() {
        encode(cli.stdout, &report);
        return 0;
    }
    let _ = write_sample(cli.stdout, &report);
    0
}

/// Files the sample in the sensitive-artifact manifest (Go's `recordArtifactCLI`); the error
/// is what follows `artifact manifest: `.
pub fn record_sample(ctx: &Ctx, r: &SampleReport) -> Option<String> {
    let mut rec = Record {
        kind: artifact::KIND_DB_SAMPLE.into(),
        sensitivity: artifact::SENSITIVITY_VERY_HIGH.into(),
        source: "cli".into(),
        command: "spectra db sample".into(),
        ..Record::default()
    };
    rec.metadata.insert("table".into(), format!("{}.{}", r.schema, r.table));
    crate::jvm::artifacts::record_artifact(ctx, rec)
}

/// Go's `printDBDiscovery`.
pub fn write_discovery(out: &mut dyn Write, d: &Discovery) -> io::Result<()> {
    writeln!(out, "=== Database discovery ===")?;
    if d.connections.is_empty() && d.env.is_empty() && d.sqlite_files.is_empty() {
        return writeln!(out, "no database connections, connection env vars, or open sqlite files found");
    }
    if !d.connections.is_empty() {
        writeln!(out, "live connections ({}):", d.connections.len())?;
        writeln!(out, "  {:<10}  {:<7}  {:<20}  {:<26}  STATE", "ENGINE", "PID", "COMMAND", "REMOTE")?;
        writeln!(out, "  {}", "-".repeat(76))?;
        for c in &d.connections {
            writeln!(
                out,
                "  {:<10}  {:<7}  {:<20}  {:<26}  {}",
                c.engine.as_str(),
                c.pid,
                truncate(&c.command, 20),
                truncate(&c.remote_addr, 26),
                c.state
            )?;
        }
    }
    if !d.env.is_empty() {
        writeln!(out, "\nconnection env vars ({}):", d.env.len())?;
        for h in &d.env {
            let engine = if h.engine.as_str().is_empty() { String::new() } else { format!(" ({})", h.engine) };
            writeln!(out, "  {:<16} {}{engine}", h.name, h.value)?;
        }
    }
    if !d.sqlite_files.is_empty() {
        writeln!(out, "\nopen sqlite files ({}):", d.sqlite_files.len())?;
        writeln!(out, "  {:<7}  {:<20}  PATH", "PID", "COMMAND")?;
        writeln!(out, "  {}", "-".repeat(76))?;
        for f in &d.sqlite_files {
            writeln!(out, "  {:<7}  {:<20}  {}", f.pid, truncate(&f.command, 20), f.path)?;
        }
    }
    Ok(())
}

fn dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// Go's `printDBOverview`.
pub fn write_overview(out: &mut dyn Write, o: &Overview) -> io::Result<()> {
    writeln!(out, "Engine          {}", o.engine)?;
    writeln!(out, "Server version  {}", dash(&o.server_version))?;
    writeln!(out, "Database        {}", dash(&o.database))?;
    writeln!(out, "User            {}", dash(&o.user))?;
    writeln!(out, "Read-only       {}", o.read_only_session)?;
    writeln!(out, "Size            {}", human_size(o.size_bytes))?;
    writeln!(out, "Connections     {} / {}", o.connections, o.max_connections)?;
    if !o.schemas.is_empty() {
        writeln!(out, "\nSchemas:")?;
        for s in &o.schemas {
            writeln!(out, "  {:<30}  {} tables", s.name, s.table_count)?;
        }
    }
    Ok(())
}

/// Go's `printDBSchema`.
pub fn write_schema(out: &mut dyn Write, r: &SchemaReport) -> io::Result<()> {
    let tables = r.tables.as_deref().unwrap_or_default();
    writeln!(out, "Tables: {}", tables.len())?;
    for t in tables {
        writeln!(out, "\n{}.{} ({}, ~{} rows, {})", t.schema, t.name, t.kind, t.estimated_rows, human_size(t.total_bytes))?;
        for c in &t.columns {
            write_column(out, c)?;
        }
        for idx in &t.indexes {
            let flags = if idx.primary {
                " [primary]"
            } else if idx.unique {
                " [unique]"
            } else {
                ""
            };
            writeln!(out, "  index {}{flags}", idx.name)?;
        }
    }
    Ok(())
}

fn write_column(out: &mut dyn Write, c: &Column) -> io::Result<()> {
    let mut notes = Vec::new();
    if c.primary_key {
        notes.push("pk".to_string());
    }
    if !c.nullable {
        notes.push("not null".into());
    }
    if !c.default.is_empty() {
        notes.push(format!("default {}", truncate(&c.default, 40)));
    }
    let suffix = if notes.is_empty() { String::new() } else { format!("  ({})", notes.join(", ")) };
    writeln!(out, "  {:<30} {}{suffix}", c.name, c.type_)
}

/// Go's `printDBRelations`.
pub fn write_relations(out: &mut dyn Write, r: &RelationsReport) -> io::Result<()> {
    let fks = r.foreign_keys.as_deref().unwrap_or_default();
    writeln!(out, "Foreign keys: {}", fks.len())?;
    for fk in fks {
        let join = |c: &Option<Vec<String>>| c.as_deref().unwrap_or_default().join(",");
        write!(
            out,
            "  {}.{}({}) -> {}.{}({})",
            fk.from_schema,
            fk.from_table,
            join(&fk.from_columns),
            fk.to_schema,
            fk.to_table,
            join(&fk.to_columns)
        )?;
        if !fk.on_delete.is_empty() && fk.on_delete != "no action" {
            write!(out, " on delete {}", fk.on_delete)?;
        }
        writeln!(out, "  [{}]", fk.name)?;
    }
    Ok(())
}

/// Go's `printDBStats`.
pub fn write_stats(out: &mut dyn Write, r: &StatsReport) -> io::Result<()> {
    writeln!(out, "{:<36} {:>10} {:>10} {:>10} {:>10} {:>10}  LAST VACUUM", "TABLE", "SIZE", "LIVE", "DEAD", "SEQSCAN", "IDXSCAN")?;
    writeln!(out, "{}", "-".repeat(110))?;
    for t in r.tables.as_deref().unwrap_or_default() {
        writeln!(
            out,
            "{:<36} {:>10} {:>10} {:>10} {:>10} {:>10}  {}",
            truncate(&format!("{}.{}", t.schema, t.name), 36),
            human_size(t.total_bytes),
            t.live_rows,
            t.dead_rows,
            t.seq_scans,
            t.idx_scans,
            dash(&t.last_vacuum)
        )?;
    }
    Ok(())
}

/// Go's `printDBSample`.
pub fn write_sample(out: &mut dyn Write, r: &SampleReport) -> io::Result<()> {
    let rows = r.rows.as_deref().unwrap_or_default();
    writeln!(out, "Sample of {}.{} (limit {}, {} rows)", r.schema, r.table, r.limit, rows.len())?;
    writeln!(out, "{}", r.columns.as_deref().unwrap_or_default().join(" | "))?;
    writeln!(out, "{}", "-".repeat(80))?;
    for row in rows {
        let cells: Vec<String> = row.iter().map(|c| if *c == Cell::Null { "NULL".into() } else { truncate(&c.go_v(), 60) }).collect();
        writeln!(out, "{}", cells.join(" | "))?;
    }
    Ok(())
}
