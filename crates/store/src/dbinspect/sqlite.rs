//! Go's `sqlite.go` and `sqlite_conn.go`: catalog reads through `sqlite_schema` and pragma
//! table-valued functions on a read-only rusqlite connection. There is a single schema
//! (`main`; ATTACH is never issued), so any other schema filter yields an empty report.

use std::collections::BTreeMap;
use std::path::PathBuf;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};

use super::postgres::fill_sample;
use super::sqlite_time;
use super::value::Scan;
use super::{
    Column, Conn, Engine, Error, ForeignKey, Index, Overview, RelationsReport, Rows, SampleReport, SchemaReport, SchemaSummary,
    StatsReport, Table, TableStats, Value, go_quote, quote_ident, redact_dsn,
};

const MAIN: &str = "main";

/// Go's `sqliteSchemaInScope`.
pub(crate) fn schema_in_scope(schema: &str) -> bool {
    schema.is_empty() || schema == MAIN
}

/// Where an SQLite DSN's path is on disk: the path itself on the host, or under a fixture
/// root in tests and recorded cases.
pub trait SqlitePaths: Send + Sync {
    fn host_path(&self, path: &str) -> PathBuf;
}

/// Go's `sqliteDriverDSN` without the driver's spelling: the file path of an `sqlite://` URL, a
/// `file:` URI (its query dropped, so a caller's `mode=rw` never survives) or a bare path.
pub fn sqlite_path(dsn: &str) -> Result<String, Error> {
    let path = if let Some(rest) = dsn.strip_prefix("sqlite://") {
        // url.Parse: the query and fragment go, the authority is up to the first slash, and
        // the path is unescaped.
        let rest = rest.split(['?', '#']).next().unwrap_or_default();
        let (host, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let path =
            percent_decode(path).ok_or_else(|| Error::Msg(format!("dbinspect: parse dsn {}: invalid URL escape", redact_dsn(dsn))))?;
        if path.is_empty() { host.to_string() } else { format!("{host}{path}") }
    } else if let Some(rest) = dsn.strip_prefix("file:") {
        rest.split('?').next().unwrap_or_default().to_string()
    } else {
        dsn.to_string()
    };
    if path.is_empty() {
        return Err(Error::Msg(format!("dbinspect: sqlite dsn {} has no file path", redact_dsn(dsn))));
    }
    Ok(path)
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(s.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Go's `ConnectSQLite`: one read-only connection (opened read-only, `query_only` on, a 2s
/// busy timeout so inspection fails fast instead of holding locks against the owning app).
pub fn connect_sqlite(dsn: &str, paths: &dyn SqlitePaths) -> Result<Box<dyn Conn>, Error> {
    let path = sqlite_path(dsn)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    // The driver's wording, which never names the file (the DSN is redacted like any other).
    let open_err = |e: rusqlite::Error| Error::Msg(format!("dbinspect: open sqlite database {}: {}", redact_dsn(dsn), driver_error(&e)));
    let conn = Connection::open_with_flags(paths.host_path(&path), flags).map_err(open_err)?;
    conn.execute_batch("PRAGMA query_only = 1; PRAGMA busy_timeout = 2000;").map_err(open_err)?;
    // modernc reads the file while opening, so a file that is not a database fails here, not on
    // the first catalog query.
    conn.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(())).map_err(open_err)?;
    Ok(Box::new(SqliteConn(conn)))
}

/// modernc's `errstr`: SQLite's message for the result code, then the code (`unable to open
/// database file (14)`). rusqlite appends the file name to some of these.
fn driver_error(e: &rusqlite::Error) -> String {
    match e {
        rusqlite::Error::SqliteFailure(f, _) => format!("{} ({})", rusqlite::ffi::code_to_str(f.extended_code), f.extended_code),
        e => e.to_string(),
    }
}

struct SqliteConn(Connection);

impl Conn for SqliteConn {
    fn query(&mut self, sql: &str, args: &[Value]) -> Result<Rows, String> {
        let mut stmt = self.0.prepare(sql).map_err(|e| e.to_string())?;
        let columns: Vec<String> = stmt.column_names().map(str::to_string).collect();
        // modernc turns the text of DATE, DATETIME and TIMESTAMP columns into times when it
        // parses as one.
        let time_columns: Vec<bool> = stmt
            .columns()
            .map(|c| c.decl_type().is_some_and(|t| matches!(t.to_uppercase().as_str(), "DATE" | "DATETIME" | "TIMESTAMP")))
            .collect();
        let params: Vec<rusqlite::types::Value> = args.iter().map(to_sql).collect();
        let mut rows = stmt.query(rusqlite::params_from_iter(params)).map_err(|e| e.to_string())?;
        let mut out = Rows { columns, ..Rows::default() };
        loop {
            match rows.next() {
                Ok(Some(row)) => {
                    let mut vals = Vec::with_capacity(out.columns.len());
                    for (i, &time) in time_columns.iter().enumerate() {
                        vals.push(match row.get_ref(i) {
                            Ok(v) => from_sql(v, time),
                            Err(e) => return Err(e.to_string()),
                        });
                    }
                    out.rows.push(vals);
                }
                Ok(None) => break,
                // The driver runs the first step in Query, so its failure is the query's.
                Err(e) if out.rows.is_empty() => return Err(e.to_string()),
                Err(e) => {
                    out.err = Some(e.to_string());
                    break;
                }
            }
        }
        Ok(out)
    }
}

fn to_sql(v: &Value) -> rusqlite::types::Value {
    use rusqlite::types::Value as V;
    match v {
        Value::Null => V::Null,
        Value::Bool(b) => V::Integer(i64::from(*b)),
        Value::Int(i) => V::Integer(*i),
        Value::Float(f) => V::Real(*f),
        Value::Text(s) | Value::Json(s) => V::Text(s.clone()),
        Value::Bytes(b) => V::Blob(b.clone()),
        Value::Time(t) => V::Text(t.to_string()),
        Value::Strings(list) => V::Text(list.join(",")),
    }
}

fn from_sql(v: ValueRef<'_>, time: bool) -> Value {
    match v {
        ValueRef::Text(t) if time => {
            let text = String::from_utf8_lossy(t).into_owned();
            sqlite_time::parse_time(&text).map_or(Value::Text(text), Value::Time)
        }
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::Int(i),
        ValueRef::Real(f) => Value::Float(f),
        ValueRef::Text(t) => Value::Text(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::Bytes(b.to_vec()),
    }
}

const OVERVIEW_QUERY: &str = r"
SELECT sqlite_version(),
       IFNULL((SELECT file FROM pragma_database_list() WHERE name = 'main'), ''),
       (SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()),
       (SELECT query_only FROM pragma_query_only()),
       (SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\')";

fn err(context: &str, e: impl std::fmt::Display) -> Error {
    Error::Msg(format!("dbinspect: {context}: {e}"))
}

/// Go's `sqliteOverview`.
pub(crate) fn overview(conn: &mut dyn Conn) -> Result<Overview, Error> {
    let rows = conn.query(OVERVIEW_QUERY, &[]).map_err(|e| err("sqlite overview query", e))?;
    let Some(row) = rows.rows.first() else {
        let e = rows.err.clone().unwrap_or_else(|| "%!w(<nil>)".into());
        return Err(Error::Msg(format!("dbinspect: sqlite overview query returned no rows: {e}")));
    };
    let mut out = Overview { engine: Engine::Sqlite, ..Overview::default() };
    let (query_only, tables) = (|| {
        out.server_version = row.text(0)?;
        out.database = row.text(1)?;
        out.size_bytes = row.int(2)?;
        Ok::<_, Error>((row.int(3)?, row.int(4)?))
    })()
    .map_err(|e| err("scan sqlite overview", e))?;
    out.read_only_session = query_only == 1;
    out.schemas = vec![SchemaSummary { name: MAIN.into(), table_count: tables }];
    rows.finish()?;
    Ok(out)
}

const TABLES_QUERY: &str = r"
SELECT name, type FROM sqlite_schema
WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite\_%' ESCAPE '\'
ORDER BY name";

const COLUMNS_QUERY: &str = r#"
SELECT name, IFNULL(type, ''), "notnull", IFNULL(dflt_value, ''), pk
FROM pragma_table_info(?)"#;

const INDEX_LIST_QUERY: &str = r#"
SELECT il.name, il."unique", il.origin, IFNULL(m.sql, '')
FROM pragma_index_list(?) il
LEFT JOIN sqlite_schema m ON m.name = il.name AND m.type = 'index'
ORDER BY il.name"#;

fn collect_tables(conn: &mut dyn Conn) -> Result<Vec<Table>, Error> {
    let rows = conn.query(TABLES_QUERY, &[]).map_err(|e| err("sqlite tables query", e))?;
    let mut out = Vec::new();
    for row in &rows.rows {
        let t = (|| Ok::<_, Error>(Table { schema: MAIN.into(), name: row.text(0)?, kind: row.text(1)?, ..Table::default() }))()
            .map_err(|e| err("scan sqlite table", e))?;
        out.push(t);
    }
    rows.finish()?;
    Ok(out)
}

/// Go's `sqliteSchema` (scope already checked).
pub(crate) fn schema(conn: &mut dyn Conn) -> Result<SchemaReport, Error> {
    let mut tables = collect_tables(conn)?;
    for t in &mut tables {
        attach_columns(conn, t)?;
        attach_indexes(conn, t)?;
    }
    Ok(SchemaReport { engine: Engine::Sqlite, tables: (!tables.is_empty()).then_some(tables) })
}

fn attach_columns(conn: &mut dyn Conn, t: &mut Table) -> Result<(), Error> {
    let rows = conn.query(COLUMNS_QUERY, &[Value::Text(t.name.clone())]).map_err(|e| err(&format!("sqlite columns for {}", t.name), e))?;
    for row in &rows.rows {
        let col = (|| {
            Ok::<_, Error>(Column {
                name: row.text(0)?,
                type_: row.text(1)?,
                nullable: row.int(2)? == 0,
                default: row.text(3)?,
                primary_key: row.int(4)? > 0,
            })
        })()
        .map_err(|e| err("scan sqlite column", e))?;
        t.columns.push(col);
    }
    rows.finish()
}

fn attach_indexes(conn: &mut dyn Conn, t: &mut Table) -> Result<(), Error> {
    let rows =
        conn.query(INDEX_LIST_QUERY, &[Value::Text(t.name.clone())]).map_err(|e| err(&format!("sqlite indexes for {}", t.name), e))?;
    for row in &rows.rows {
        let idx = (|| {
            let origin = row.text(2)?;
            let mut definition = row.text(3)?;
            if definition.is_empty() {
                definition = format!("auto index ({origin})");
            }
            // origin: "c" = CREATE INDEX, "u" = UNIQUE constraint, "pk" = primary key.
            Ok::<_, Error>(Index { name: row.text(0)?, definition, unique: row.int(1)? == 1, primary: origin == "pk" })
        })()
        .map_err(|e| err("scan sqlite index", e))?;
        t.indexes.push(idx);
    }
    rows.finish()
}

const FOREIGN_KEYS_QUERY: &str = r#"
SELECT id, "table", "from", IFNULL("to", ''), on_delete, on_update
FROM pragma_foreign_key_list(?)
ORDER BY id, seq"#;

/// Go's `sqliteRelations` (scope already checked).
pub(crate) fn relations(conn: &mut dyn Conn) -> Result<RelationsReport, Error> {
    let tables = collect_tables(conn)?;
    let mut fks = Vec::new();
    for t in tables.iter().filter(|t| t.kind == "table") {
        fks.extend(collect_foreign_keys(conn, &t.name)?);
    }
    Ok(RelationsReport { engine: Engine::Sqlite, foreign_keys: (!fks.is_empty()).then_some(fks) })
}

/// Go's `collectSQLiteForeignKeys`: one row per column ordered by (id, seq), consecutive rows
/// of an id folded into one key named `<table>_fk_<id>` (SQLite foreign keys are unnamed).
fn collect_foreign_keys(conn: &mut dyn Conn, table: &str) -> Result<Vec<ForeignKey>, Error> {
    let rows =
        conn.query(FOREIGN_KEYS_QUERY, &[Value::Text(table.into())]).map_err(|e| err(&format!("sqlite foreign keys for {table}"), e))?;
    let mut out: Vec<ForeignKey> = Vec::new();
    let mut last_id = -1;
    for row in &rows.rows {
        let (id, to_table, from_col, to_col, on_delete, on_update) =
            (|| Ok::<_, Error>((row.int(0)?, row.text(1)?, row.text(2)?, row.text(3)?, row.text(4)?, row.text(5)?)))()
                .map_err(|e| err("scan sqlite foreign key", e))?;
        if id != last_id || out.is_empty() {
            out.push(ForeignKey {
                name: format!("{table}_fk_{id}"),
                from_schema: MAIN.into(),
                from_table: table.into(),
                to_schema: MAIN.into(),
                to_table,
                on_delete: on_delete.to_lowercase(),
                on_update: on_update.to_lowercase(),
                ..ForeignKey::default()
            });
            last_id = id;
        }
        let Some(fk) = out.last_mut() else { continue };
        fk.from_columns.get_or_insert_with(Vec::new).push(from_col);
        if !to_col.is_empty() {
            fk.to_columns.get_or_insert_with(Vec::new).push(to_col);
        }
    }
    rows.finish()?;
    Ok(out)
}

/// On-disk bytes per table from the `dbstat` virtual table; a query error means sizes are
/// unavailable, not failure.
const DBSTAT_QUERY: &str = "
SELECT name, CAST(SUM(pgsize) AS INTEGER) FROM dbstat GROUP BY name";

/// ANALYZE output, when present; the first integer of `stat` is the approximate row count.
const STAT1_QUERY: &str = "
SELECT tbl, CAST(stat AS TEXT) FROM sqlite_stat1";

/// Go's `sqliteStats` (scope already checked): largest first, stable.
pub(crate) fn stats(conn: &mut dyn Conn) -> Result<StatsReport, Error> {
    let tables = collect_tables(conn)?;
    let sizes = name_values(conn, DBSTAT_QUERY, parse_int64);
    let estimates = name_values(conn, STAT1_QUERY, parse_stat_rows);
    let mut out: Vec<TableStats> = tables
        .iter()
        .filter(|t| t.kind == "table")
        .map(|t| TableStats {
            schema: MAIN.into(),
            name: t.name.clone(),
            live_rows: estimates.get(&t.name).copied().unwrap_or(0),
            total_bytes: sizes.get(&t.name).copied().unwrap_or(0),
            ..TableStats::default()
        })
        .collect();
    out.sort_by_key(|t| std::cmp::Reverse(t.total_bytes));
    Ok(StatsReport { engine: Engine::Sqlite, tables: (!out.is_empty()).then_some(out) })
}

/// Go's `sqliteNameValues`: an optional (name, value) query folded per name with max; a query
/// error is an empty map, a scan error stops with what was read.
fn name_values(conn: &mut dyn Conn, sql: &str, parse: fn(&str) -> i64) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    let Ok(rows) = conn.query(sql, &[]) else { return out };
    for row in &rows.rows {
        let (Ok(name), Ok(value)) = (row.text(0), row.text(1)) else { return out };
        let v = parse(&value);
        let cur = out.entry(name).or_insert(0);
        if v > *cur {
            *cur = v;
        }
    }
    out
}

fn parse_int64(s: &str) -> i64 {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    s.parse().unwrap_or(0)
}

/// Go's `parseStatRows`: the leading integer of an `sqlite_stat1` stat (`10000 12 3` → 10000).
fn parse_stat_rows(stat: &str) -> i64 {
    let trimmed = stat.trim();
    parse_int64(trimmed.split_once(' ').map_or(trimmed, |(first, _)| first))
}

const RESOLVE_TABLE_QUERY: &str = "
SELECT name FROM sqlite_schema
WHERE type IN ('table', 'view') AND name = ?";

/// Go's `sqliteSample`; `limit` is already bounded.
pub(crate) fn sample(conn: &mut dyn Conn, table: &str, limit: i64) -> Result<SampleReport, Error> {
    let mut out = SampleReport { engine: Engine::Sqlite, schema: MAIN.into(), limit, ..SampleReport::default() };
    let name = resolve_table(conn, table)?;
    out.table = name.clone();
    let sql = format!("SELECT * FROM {} LIMIT ?", quote_ident(&name));
    let rows = conn.query(&sql, &[Value::Int(limit)]).map_err(|e| err(&format!("sample {name}"), e))?;
    fill_sample(&mut out, rows)?;
    Ok(out)
}

/// Go's `resolveSQLiteTable`: `table` or `main.table` to the catalog's own spelling.
fn resolve_table(conn: &mut dyn Conn, table: &str) -> Result<String, Error> {
    let name = table.strip_prefix("main.").unwrap_or(table);
    let rows =
        conn.query(RESOLVE_TABLE_QUERY, &[Value::Text(name.into())]).map_err(|e| err(&format!("resolve table {}", go_quote(table)), e))?;
    let Some(row) = rows.rows.first() else {
        if let Some(e) = &rows.err {
            return Err(err(&format!("resolve table {}", go_quote(table)), e));
        }
        return Err(Error::Msg(format!("dbinspect: table {} not found", go_quote(table))));
    };
    row.text(0).map_err(|e| err("scan resolved table", e))
}
