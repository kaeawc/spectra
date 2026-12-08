//! The `db` tool (Go's `toolDB` and `toolDBSample`): read-only discovery and inspection of the
//! databases apps connect to, through `spectra_cli::db`.
//!
//! Every engine the connector reaches is served (PostgreSQL, MySQL, SQLite, MongoDB, Redis). An
//! engine whose connector has no client (a build without the `db` feature) answers a tool error
//! saying it is not yet ported to the Rust build.

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_store::dbinspect::{Error, Options};

use super::rules::envelope;
use crate::args::{Arg, Ty, decode_named_args};
use crate::ctx::CallCtx;
use crate::registry::Registry;
use crate::result::{ToolResult, tool_error};
use crate::tools::Deps;

/// Go's `dbToolParams`, a named struct, which shows in its decode errors.
const PARAMS: &str = "dbToolParams";

const ARGS: &[Arg] = &[
    Arg::new("operation", "Operation", Ty::Str),
    Arg::new("dsn", "DSN", Ty::Str),
    Arg::new("schema", "Schema", Ty::Str),
    Arg::new("table", "Table", Ty::Str),
    Arg::new("limit", "Limit", Ty::Int),
    Arg::new("confirm_sensitive", "ConfirmSensitive", Ty::Bool),
];

/// Registers this module's tool.
pub fn register(reg: &mut Registry, deps: &Deps) {
    let d = deps.clone();
    let _ = reg.register("db", move |ctx, raw| tool(&d.bind(ctx), ctx, raw));
}

fn done<R: Serialize>(deps: &Deps, summary: String, report: R) -> ToolResult {
    envelope(deps, summary, Vec::new(), Vec::new(), Some(report))
}

/// An inspection's error: Go's text, or the answer for an engine this build cannot reach yet.
fn fail(op: &str, e: &Error) -> ToolResult {
    match e {
        Error::NotPorted(engine) => tool_error(format!(
            "spectra-mcp db {op} ({engine}): not yet ported to the Rust build; use the Go build of spectra-mcp for this tool"
        )),
        Error::Msg(m) => tool_error(m.clone()),
    }
}

fn tool(deps: &Deps, _: &CallCtx, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode_named_args(raw, PARAMS, ARGS) {
        Ok(a) => a,
        Err(e) => return tool_error(e),
    };
    let (dsn, schema) = (a.string("dsn"), a.string("schema"));
    let opts = Options::default();
    let op = a.string("operation");
    match op.as_str() {
        "discover" | "" => {
            let found = spectra_cli::db::discover(&deps.cli);
            let summary = format!(
                "found {} live database connection(s), {} connection env var(s), and {} open sqlite file(s)",
                found.connections.len(),
                found.env.len(),
                found.sqlite_files.len()
            );
            done(deps, summary, found)
        }
        "overview" => match spectra_cli::db::overview(&deps.cli, &dsn, &opts) {
            Ok(o) => {
                let summary = format!(
                    "postgres {} database {}: {} schema(s), {}/{} connections",
                    o.server_version,
                    crate::wire::quote(&o.database),
                    o.schemas.len(),
                    o.connections,
                    o.max_connections
                );
                done(deps, summary, o)
            }
            Err(e) => fail(&op, &e),
        },
        "schema" => match spectra_cli::db::schema(&deps.cli, &dsn, &schema, &opts) {
            Ok(r) => done(deps, format!("found {} relation(s)", r.tables.as_ref().map_or(0, Vec::len)), r),
            Err(e) => fail(&op, &e),
        },
        "relations" => match spectra_cli::db::relations(&deps.cli, &dsn, &schema, &opts) {
            Ok(r) => done(deps, format!("found {} foreign key(s)", r.foreign_keys.as_ref().map_or(0, Vec::len)), r),
            Err(e) => fail(&op, &e),
        },
        "stats" => match spectra_cli::db::stats(&deps.cli, &dsn, &schema, &opts) {
            Ok(r) => done(deps, format!("collected stats for {} table(s)", r.tables.as_ref().map_or(0, Vec::len)), r),
            Err(e) => fail(&op, &e),
        },
        "sample" => sample(deps, &a, &dsn, &opts),
        other => tool_error(format!("unknown db operation: {other}")),
    }
}

/// Go's `toolDBSample`: rows may hold secrets and PII, so the caller must confirm. Unlike the
/// CLI, the tool files no sensitive-artifact record.
fn sample(deps: &Deps, a: &crate::args::Args, dsn: &str, opts: &Options) -> ToolResult {
    let table = a.string("table");
    if table.is_empty() {
        return tool_error("db sample requires {\"table\": \"<schema.table>\"}");
    }
    if !a.bool("confirm_sensitive") {
        return tool_error("db sample requires {\"confirm_sensitive\": true} because row data may contain secrets and PII");
    }
    match spectra_cli::db::sample(&deps.cli, dsn, &table, a.int("limit"), opts) {
        Ok(r) => {
            let summary = format!("sampled {} row(s) from {}.{}", r.rows.as_ref().map_or(0, Vec::len), r.schema, r.table);
            done(deps, summary, r)
        }
        Err(e) => fail("sample", &e),
    }
}
