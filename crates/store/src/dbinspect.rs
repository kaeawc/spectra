//! Read-only discovery and inspection of the databases an app under debug talks to (Go's
//! `internal/dbinspect`): schema, relationships and health statistics without disturbing the
//! running workload. Every session is read-only by construction (the connector forces it, with
//! statement and lock timeouts) and only catalog or `SELECT` queries are issued.
//!
//! The collectors run against [`Conn`], a synchronous query surface over order-preserving
//! [`Value`]s; [`Connector`] opens one for a DSN, so tests and recorded cases replay canned
//! catalogs while [`HostConnector`] talks to real servers. MongoDB and Redis don't fit a SQL
//! surface, so they get their own narrow seams, [`MongoRunner`] and [`RedisRunner`]. The built-in
//! connectors are tokio-postgres for PostgreSQL, rusqlite for SQLite, and spectra's own minimal
//! read-only wire clients ([`crate::dbwire`]) for MySQL/MariaDB, MongoDB and Redis; all but
//! SQLite sit behind the `db` feature.

mod discover;
mod mongo;
mod mysql;
#[cfg(feature = "db")]
mod pg;
#[cfg(feature = "db")]
mod pg_tls;
#[cfg(feature = "db")]
mod pg_types;
mod postgres;
pub(crate) mod redact;
mod redis;
mod sqlite;
mod sqlite_time;
pub(crate) mod url;
mod value;

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod tests_mongo;
#[cfg(test)]
mod tests_mysql;
#[cfg(all(test, feature = "db"))]
mod tests_pg_tls;
#[cfg(test)]
mod tests_redis;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde::{Serialize, Serializer};
use spectra_base::env::Env;
use spectra_base::gojson;

pub use discover::{
    Candidate, Discovery, EnvHint, FileCandidate, discover_connections, discover_env, discover_sqlite_files, parse_lsof_sqlite_files,
};
pub use mongo::{Bson, Doc, MongoRunner, display_bson};
pub use redact::redact_dsn;
pub use redis::{RedisRunner, RedisValue};
pub use sqlite::{SqlitePaths, connect_sqlite, sqlite_path};
#[cfg(feature = "db")]
pub(crate) use value::format_g as format_float;
pub use value::{Cell, Row, Value, display_value};

/// A database engine spectra can inspect or discover (Go's `Engine`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Engine {
    /// Go's empty engine: inferred, or none.
    #[default]
    None,
    Postgres,
    MySql,
    Sqlite,
    Mongo,
    Redis,
}

impl Engine {
    /// The JSON and text spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Engine::None => "",
            Engine::Postgres => "postgres",
            Engine::MySql => "mysql",
            Engine::Sqlite => "sqlite",
            Engine::Mongo => "mongodb",
            Engine::Redis => "redis",
        }
    }
}

impl fmt::Display for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Engine {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl gojson::GoEmpty for Engine {
    fn go_empty(&self) -> bool {
        *self == Engine::None
    }
}

/// Why an inspection failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The engine's collectors or connector are not in the Rust build yet.
    NotPorted(Engine),
    /// Go's error text.
    Msg(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotPorted(e) => write!(f, "dbinspect: the {e} engine is not yet ported to the Rust build"),
            Error::Msg(m) => f.write_str(m),
        }
    }
}

impl From<String> for Error {
    fn from(m: String) -> Self {
        Error::Msg(m)
    }
}

/// A query's result: its columns and rows, read in full, and the error that ended the cursor
/// early (Go's `rows.Err()`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
    pub err: Option<String>,
}

impl Rows {
    /// Go's `rows.Err()` as a result.
    pub fn finish(&self) -> Result<(), Error> {
        match &self.err {
            Some(e) => Err(Error::Msg(e.clone())),
            None => Ok(()),
        }
    }
}

/// The subset of a database connection the inspector needs (Go's `Conn`/`Rows`). Closing is
/// dropping.
pub trait Conn {
    /// Runs one read-only query with bind parameters.
    fn query(&mut self, sql: &str, args: &[Value]) -> Result<Rows, String>;
}

/// Opens read-only connections (Go's `Options.Connect`). `timeout` bounds the whole operation.
/// Its [`SqlitePaths`] say where an SQLite path is on disk, for `storage db-check` too.
pub trait Connector: SqlitePaths {
    /// Opens a SQL-shaped session: postgres, MySQL or SQLite.
    fn connect(&self, engine: Engine, dsn: &str, timeout: Duration) -> Result<Box<dyn Conn>, Error>;

    /// Opens a MongoDB client (Go's `Options.ConnectMongo`).
    fn connect_mongo(&self, _dsn: &str, _timeout: Duration) -> Result<Box<dyn MongoRunner>, Error> {
        Err(Error::NotPorted(Engine::Mongo))
    }

    /// Opens a Redis client (Go's `Options.ConnectRedis`).
    fn connect_redis(&self, _dsn: &str, _timeout: Duration) -> Result<Box<dyn RedisRunner>, Error> {
        Err(Error::NotPorted(Engine::Redis))
    }
}

/// The built-in connectors: tokio-postgres for postgres (unset DSN fields come from the libpq
/// `PG*` variables in `env`), rusqlite for SQLite, and the [`crate::dbwire`] clients for MySQL,
/// MongoDB and Redis. Without the `db` feature only SQLite is built in.
#[derive(Clone)]
pub struct HostConnector {
    pub env: Arc<dyn Env>,
}

impl Connector for HostConnector {
    fn connect(&self, engine: Engine, dsn: &str, timeout: Duration) -> Result<Box<dyn Conn>, Error> {
        match engine {
            Engine::Sqlite => connect_sqlite(dsn, self),
            Engine::Postgres | Engine::None => connect_postgres(dsn, self.env.as_ref(), timeout),
            Engine::MySql => connect_mysql(dsn, timeout),
            other => Err(Error::NotPorted(other)),
        }
    }

    fn connect_mongo(&self, dsn: &str, timeout: Duration) -> Result<Box<dyn MongoRunner>, Error> {
        #[cfg(feature = "db")]
        return crate::dbwire::mongo::connect(dsn, timeout);
        #[cfg(not(feature = "db"))]
        {
            let _ = (dsn, timeout);
            Err(Error::NotPorted(Engine::Mongo))
        }
    }

    fn connect_redis(&self, dsn: &str, timeout: Duration) -> Result<Box<dyn RedisRunner>, Error> {
        #[cfg(feature = "db")]
        return crate::dbwire::redis::connect(dsn, timeout);
        #[cfg(not(feature = "db"))]
        {
            let _ = (dsn, timeout);
            Err(Error::NotPorted(Engine::Redis))
        }
    }
}

impl SqlitePaths for HostConnector {
    fn host_path(&self, path: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(path)
    }
}

/// Whether `dsn` parses as a postgres DSN: the error the connector prints before it dials, for the
/// contract fixtures' connector, which reports that and never connects.
#[cfg(feature = "db")]
pub fn check_postgres_dsn(dsn: &str, env: &dyn Env) -> Result<(), Error> {
    pg::config(dsn, env).map(|_| ())
}

#[cfg(feature = "db")]
fn connect_postgres(dsn: &str, env: &dyn Env, timeout: Duration) -> Result<Box<dyn Conn>, Error> {
    pg::connect(dsn, env, timeout)
}

#[cfg(feature = "db")]
fn connect_mysql(dsn: &str, timeout: Duration) -> Result<Box<dyn Conn>, Error> {
    crate::dbwire::mysql::connect(dsn, timeout)
}

#[cfg(not(feature = "db"))]
fn connect_mysql(_dsn: &str, _timeout: Duration) -> Result<Box<dyn Conn>, Error> {
    Err(Error::NotPorted(Engine::MySql))
}

#[cfg(not(feature = "db"))]
fn connect_postgres(_dsn: &str, _env: &dyn Env, _timeout: Duration) -> Result<Box<dyn Conn>, Error> {
    Err(Error::NotPorted(Engine::Postgres))
}

/// How an inspection runs (Go's `Options`, with the connectors in [`Connector`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Forces the engine instead of inferring it from the DSN.
    pub engine: Engine,
    /// Bounds the whole operation (connect and queries); zero means 10s.
    pub timeout: Duration,
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SAMPLE_LIMIT: i64 = 10;
const MAX_SAMPLE_LIMIT: i64 = 500;

/// A one-page summary of the server and database (Go's `Overview`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Overview {
    pub engine: Engine,
    pub server_version: String,
    pub database: String,
    pub user: String,
    pub read_only_session: bool,
    pub size_bytes: i64,
    pub connections: i64,
    pub max_connections: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub schemas: Vec<SchemaSummary>,
}

/// One user schema and how many tables it holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SchemaSummary {
    pub name: String,
    pub table_count: i64,
}

/// One column of a table or view.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Column {
    pub name: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub nullable: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub default: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub primary_key: bool,
}

/// One index on a table.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Index {
    pub name: String,
    pub definition: String,
    pub unique: bool,
    pub primary: bool,
}

/// One relation: table, view, materialized view or foreign table.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Table {
    pub schema: String,
    pub name: String,
    pub kind: String,
    pub estimated_rows: i64,
    pub total_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub columns: Vec<Column>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub indexes: Vec<Index>,
}

/// The structural picture of one database. `None` tables is Go's nil slice (`null`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SchemaReport {
    pub engine: Engine,
    pub tables: Option<Vec<Table>>,
}

/// One foreign-key relationship. `None` column lists are Go's nil slices (`null`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ForeignKey {
    pub name: String,
    pub from_schema: String,
    pub from_table: String,
    pub from_columns: Option<Vec<String>>,
    pub to_schema: String,
    pub to_table: String,
    pub to_columns: Option<Vec<String>>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub on_delete: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub on_update: String,
}

/// Every foreign-key relationship in scope.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RelationsReport {
    pub engine: Engine,
    pub foreign_keys: Option<Vec<ForeignKey>>,
}

/// Planner and vacuum health for one table; row counts are estimates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TableStats {
    pub schema: String,
    pub name: String,
    pub seq_scans: i64,
    pub idx_scans: i64,
    pub live_rows: i64,
    pub dead_rows: i64,
    pub total_bytes: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub last_vacuum: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub last_analyze: String,
}

/// Per-table health, largest tables first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct StatsReport {
    pub engine: Engine,
    pub tables: Option<Vec<TableStats>>,
}

/// A bounded row sample from one table. Row data may contain customer PII.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct SampleReport {
    pub engine: Engine,
    pub schema: String,
    pub table: String,
    pub limit: i64,
    pub columns: Option<Vec<String>>,
    pub rows: Option<Vec<Vec<Cell>>>,
}

/// Go's `sqliteFileSuffixes`: a bare path with one of these is an SQLite database.
pub(crate) const SQLITE_FILE_SUFFIXES: [&str; 4] = [".db", ".sqlite", ".sqlite3", ".db3"];

/// Go's `engineFromScheme`.
pub fn engine_from_scheme(dsn: &str) -> Engine {
    let Some((scheme, _)) = dsn.split_once("://") else { return Engine::None };
    match scheme.to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" => Engine::Postgres,
        "mysql" => Engine::MySql,
        "sqlite" | "file" => Engine::Sqlite,
        "mongodb" | "mongodb+srv" => Engine::Mongo,
        "redis" | "rediss" => Engine::Redis,
        _ => Engine::None,
    }
}

/// Go's `resolveEngine`: the forced engine, then the URL scheme, then go-sql-driver's
/// `user@tcp(host)/db`, then a bare SQLite path; everything else is postgres.
pub fn resolve_engine(dsn: &str, o: &Options) -> Engine {
    if o.engine != Engine::None {
        return o.engine;
    }
    let e = engine_from_scheme(dsn);
    if e != Engine::None {
        return e;
    }
    if dsn.contains("@tcp(") || dsn.contains("@unix(") {
        return Engine::MySql;
    }
    if SQLITE_FILE_SUFFIXES.iter().any(|s| dsn.ends_with(s)) {
        return Engine::Sqlite;
    }
    Engine::Postgres
}

/// Go's `withConn`: a bounded read-only session for `fn`, closed afterwards.
fn with_conn<T>(
    c: &dyn Connector,
    engine: Engine,
    dsn: &str,
    o: &Options,
    f: impl FnOnce(&mut dyn Conn) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut conn = c.connect(engine, dsn, timeout(o))?;
    f(conn.as_mut())
}

/// Go's `withDefaults` for the timeout.
fn timeout(o: &Options) -> Duration {
    if o.timeout.is_zero() { DEFAULT_TIMEOUT } else { o.timeout }
}

/// Go's `CollectOverview`.
pub fn collect_overview(c: &dyn Connector, dsn: &str, o: &Options) -> Result<Overview, Error> {
    match resolve_engine(dsn, o) {
        Engine::Sqlite => with_conn(c, Engine::Sqlite, dsn, o, sqlite::overview),
        Engine::Postgres => with_conn(c, Engine::Postgres, dsn, o, postgres::overview),
        Engine::MySql => with_conn(c, Engine::MySql, dsn, o, mysql::overview),
        Engine::Mongo => mongo::with_mongo(c, dsn, o, |m| mongo::overview(m, dsn)),
        Engine::Redis => redis::with_redis(c, dsn, o, |r| redis::overview(r, dsn)),
        Engine::None => Err(Error::NotPorted(Engine::None)),
    }
}

/// Go's `CollectSchema`; `schema` limits scope, empty means every user schema.
pub fn collect_schema(c: &dyn Connector, dsn: &str, schema: &str, o: &Options) -> Result<SchemaReport, Error> {
    match resolve_engine(dsn, o) {
        Engine::Sqlite if !sqlite::schema_in_scope(schema) => Ok(SchemaReport { engine: Engine::Sqlite, tables: None }),
        Engine::Sqlite => with_conn(c, Engine::Sqlite, dsn, o, sqlite::schema),
        Engine::Postgres => with_conn(c, Engine::Postgres, dsn, o, |conn| postgres::schema(conn, schema)),
        Engine::MySql => with_conn(c, Engine::MySql, dsn, o, |conn| mysql::schema(conn, schema)),
        Engine::Mongo => mongo::with_mongo(c, dsn, o, |m| mongo::schema(m, dsn, schema)),
        Engine::Redis => redis::with_redis(c, dsn, o, |r| redis::schema(r, dsn)),
        Engine::None => Err(Error::NotPorted(Engine::None)),
    }
}

/// Go's `CollectRelations`.
pub fn collect_relations(c: &dyn Connector, dsn: &str, schema: &str, o: &Options) -> Result<RelationsReport, Error> {
    match resolve_engine(dsn, o) {
        Engine::Sqlite if !sqlite::schema_in_scope(schema) => Ok(RelationsReport { engine: Engine::Sqlite, foreign_keys: None }),
        Engine::Sqlite => with_conn(c, Engine::Sqlite, dsn, o, sqlite::relations),
        Engine::Postgres => with_conn(c, Engine::Postgres, dsn, o, |conn| postgres::relations(conn, schema)),
        Engine::MySql => with_conn(c, Engine::MySql, dsn, o, |conn| mysql::relations(conn, schema)),
        Engine::Mongo => mongo::with_mongo(c, dsn, o, |_| Ok(mongo::relations())),
        Engine::Redis => redis::with_redis(c, dsn, o, |_| Ok(redis::relations())),
        Engine::None => Err(Error::NotPorted(Engine::None)),
    }
}

/// Go's `CollectStats`.
pub fn collect_stats(c: &dyn Connector, dsn: &str, schema: &str, o: &Options) -> Result<StatsReport, Error> {
    match resolve_engine(dsn, o) {
        Engine::Sqlite if !sqlite::schema_in_scope(schema) => Ok(StatsReport { engine: Engine::Sqlite, tables: None }),
        Engine::Sqlite => with_conn(c, Engine::Sqlite, dsn, o, sqlite::stats),
        Engine::Postgres => with_conn(c, Engine::Postgres, dsn, o, |conn| postgres::stats(conn, schema)),
        Engine::MySql => with_conn(c, Engine::MySql, dsn, o, |conn| mysql::stats(conn, schema)),
        Engine::Mongo => mongo::with_mongo(c, dsn, o, |m| mongo::stats(m, dsn, schema)),
        Engine::Redis => redis::with_redis(c, dsn, o, redis::stats),
        Engine::None => Err(Error::NotPorted(Engine::None)),
    }
}

/// Go's `SampleTable`: up to `limit` rows (10 when not positive, at most 500).
pub fn sample_table(c: &dyn Connector, dsn: &str, table: &str, limit: i64, o: &Options) -> Result<SampleReport, Error> {
    let limit = if limit <= 0 { DEFAULT_SAMPLE_LIMIT } else { limit.min(MAX_SAMPLE_LIMIT) };
    match resolve_engine(dsn, o) {
        Engine::Sqlite => with_conn(c, Engine::Sqlite, dsn, o, |conn| sqlite::sample(conn, table, limit)),
        Engine::Postgres => with_conn(c, Engine::Postgres, dsn, o, |conn| postgres::sample(conn, table, limit)),
        Engine::MySql => with_conn(c, Engine::MySql, dsn, o, |conn| mysql::sample(conn, table, limit)),
        Engine::Mongo => mongo::with_mongo(c, dsn, o, |m| mongo::sample(m, dsn, table, limit)),
        Engine::Redis => redis::with_redis(c, dsn, o, |r| redis::sample(r, dsn, table, limit)),
        Engine::None => Err(Error::NotPorted(Engine::None)),
    }
}

/// Go's `quoteIdent`: double-quoted, embedded quotes doubled.
pub(crate) fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Go's `%q` of a string, for the not-found and resolve errors.
pub(crate) fn go_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
