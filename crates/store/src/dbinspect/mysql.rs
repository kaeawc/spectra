//! Go's `mysql.go`: catalog reads from `information_schema` only, with bind parameters for every
//! caller-supplied filter. Identifiers interpolated into SQL (sampling) are resolved against
//! `information_schema.TABLES` first and then backtick-escaped.

use std::collections::BTreeMap;

use super::postgres::{fill_sample, go_err};
use super::value::Scan;
use super::{
    Column, Conn, Engine, Error, ForeignKey, Index, Overview, RelationsReport, Rows, SampleReport, SchemaReport, SchemaSummary,
    StatsReport, Table, TableStats, Value, go_quote,
};

/// Excludes the system schemas.
const SCHEMA_FILTER: &str = "table_schema NOT IN ('mysql','information_schema','performance_schema','sys')";

pub(crate) const OVERVIEW_QUERY: &str = "
SELECT VERSION(), IFNULL(DATABASE(), ''), CURRENT_USER(),
       CAST(IFNULL((SELECT SUM(data_length + index_length)
                    FROM information_schema.TABLES
                    WHERE table_schema = DATABASE()), 0) AS SIGNED),
       (SELECT COUNT(*) FROM information_schema.PROCESSLIST),
       @@global.max_connections";

fn schema_summary_query() -> String {
    format!(
        "
SELECT table_schema, CAST(COUNT(*) AS SIGNED)
FROM information_schema.TABLES
WHERE table_type = 'BASE TABLE' AND {SCHEMA_FILTER}
GROUP BY table_schema
ORDER BY table_schema"
    )
}

fn err(context: &str, e: impl std::fmt::Display) -> Error {
    Error::Msg(format!("dbinspect: {context}: {e}"))
}

fn query(conn: &mut dyn Conn, sql: &str, args: &[Value], context: &str) -> Result<Rows, Error> {
    conn.query(sql, args).map_err(|e| err(context, e))
}

/// Go's `mysqlOverview`.
pub(crate) fn overview(conn: &mut dyn Conn) -> Result<Overview, Error> {
    let mut out = Overview { engine: Engine::MySql, ..Overview::default() };
    let rows = query(conn, OVERVIEW_QUERY, &[], "mysql overview query")?;
    let Some(row) = rows.rows.first() else {
        return Err(Error::Msg(format!("dbinspect: mysql overview query returned no rows: {}", go_err(&rows.err))));
    };
    let mut scan = || -> Result<(), Error> {
        out.server_version = row.text(0)?;
        out.database = row.text(1)?;
        out.user = row.text(2)?;
        out.size_bytes = row.int(3)?;
        out.connections = row.int(4)?;
        out.max_connections = row.int(5)?;
        Ok(())
    };
    scan().map_err(|e| err("scan mysql overview", e))?;
    rows.finish()?;
    out.read_only_session = session_read_only(conn);
    let rows = query(conn, &schema_summary_query(), &[], "mysql schema summary query")?;
    for row in &rows.rows {
        let s = (|| Ok::<_, Error>(SchemaSummary { name: row.text(0)?, table_count: row.int(1)? }))()
            .map_err(|e| err("scan mysql schema summary", e))?;
        out.schemas.push(s);
    }
    rows.finish()?;
    Ok(out)
}

/// Go's `mysqlSessionReadOnly`: MySQL and MariaDB spell the variable differently, and failing
/// to read it is not failing to be read-only (the connector enforced it), so errors report
/// false only.
fn session_read_only(conn: &mut dyn Conn) -> bool {
    for q in ["SELECT @@session.transaction_read_only", "SELECT @@session.tx_read_only"] {
        let Ok(rows) = conn.query(q, &[]) else { continue };
        if let Some(Ok(flag)) = rows.rows.first().map(|r| r.int(0)) {
            return flag == 1;
        }
    }
    false
}

fn tables_query() -> String {
    format!(
        "
SELECT table_schema, table_name,
       CASE table_type
            WHEN 'BASE TABLE' THEN 'table'
            WHEN 'VIEW' THEN 'view'
            ELSE LOWER(table_type)
       END,
       CAST(IFNULL(table_rows, 0) AS SIGNED),
       CAST(IFNULL(data_length + index_length, 0) AS SIGNED)
FROM information_schema.TABLES
WHERE {SCHEMA_FILTER}
  AND (? = '' OR table_schema = ?)
ORDER BY table_schema, table_name"
    )
}

fn columns_query() -> String {
    format!(
        "
SELECT table_schema, table_name, column_name, column_type,
       is_nullable, IFNULL(column_default, ''), column_key
FROM information_schema.COLUMNS
WHERE {SCHEMA_FILTER}
  AND (? = '' OR table_schema = ?)
ORDER BY table_schema, table_name, ordinal_position"
    )
}

fn indexes_query() -> String {
    format!(
        "
SELECT table_schema, table_name, index_name,
       GROUP_CONCAT(column_name ORDER BY seq_in_index SEPARATOR ', '),
       CAST(MIN(non_unique) AS SIGNED)
FROM information_schema.STATISTICS
WHERE {SCHEMA_FILTER}
  AND (? = '' OR table_schema = ?)
GROUP BY table_schema, table_name, index_name
ORDER BY table_schema, table_name, index_name"
    )
}

/// Go's `mysqlSchema`.
pub(crate) fn schema(conn: &mut dyn Conn, schema: &str) -> Result<SchemaReport, Error> {
    let args = [Value::Text(schema.into()), Value::Text(schema.into())];
    let rows = query(conn, &tables_query(), &args, "mysql tables query")?;
    let mut tables: Vec<Table> = Vec::new();
    let mut by_name: BTreeMap<String, usize> = BTreeMap::new();
    for row in &rows.rows {
        let t = (|| {
            Ok::<_, Error>(Table {
                schema: row.text(0)?,
                name: row.text(1)?,
                kind: row.text(2)?,
                estimated_rows: row.int(3)?,
                total_bytes: row.int(4)?,
                ..Table::default()
            })
        })()
        .map_err(|e| err("scan mysql table", e))?;
        by_name.insert(format!("{}.{}", t.schema, t.name), tables.len());
        tables.push(t);
    }
    rows.finish()?;

    let rows = query(conn, &columns_query(), &args, "mysql columns query")?;
    for row in &rows.rows {
        let (key, col) = (|| {
            let key = format!("{}.{}", row.text(0)?, row.text(1)?);
            let name = row.text(2)?;
            let type_ = row.text(3)?;
            let nullable = row.text(4)?;
            let default = row.text(5)?;
            let pk = row.text(6)?;
            let col = Column { name, type_, nullable: nullable.eq_ignore_ascii_case("YES"), default, primary_key: pk == "PRI" };
            Ok::<_, Error>((key, col))
        })()
        .map_err(|e| err("scan mysql column", e))?;
        if let Some(&i) = by_name.get(&key) {
            tables[i].columns.push(col);
        }
    }
    rows.finish()?;

    let rows = query(conn, &indexes_query(), &args, "mysql indexes query")?;
    for row in &rows.rows {
        let (key, idx) = (|| {
            let key = format!("{}.{}", row.text(0)?, row.text(1)?);
            let name = row.text(2)?;
            let columns = row.text(3)?;
            let non_unique = row.int(4)?;
            let mut idx = Index { primary: name == "PRIMARY", unique: non_unique == 0, name, definition: String::new() };
            idx.definition = index_definition(&idx, &columns);
            Ok::<_, Error>((key, idx))
        })()
        .map_err(|e| err("scan mysql index", e))?;
        if let Some(&i) = by_name.get(&key) {
            tables[i].indexes.push(idx);
        }
    }
    rows.finish()?;
    Ok(SchemaReport { engine: Engine::MySql, tables: (!tables.is_empty()).then_some(tables) })
}

/// Go's `mysqlIndexDefinition`: `information_schema` has no `pg_get_indexdef`.
pub(crate) fn index_definition(idx: &Index, columns: &str) -> String {
    if idx.primary {
        format!("PRIMARY KEY ({columns})")
    } else if idx.unique {
        format!("UNIQUE INDEX {} ({columns})", idx.name)
    } else {
        format!("INDEX {} ({columns})", idx.name)
    }
}

const FOREIGN_KEYS_QUERY: &str = "
SELECT rc.constraint_name, rc.constraint_schema, rc.table_name,
       GROUP_CONCAT(kcu.column_name ORDER BY kcu.ordinal_position SEPARATOR ','),
       rc.unique_constraint_schema, rc.referenced_table_name,
       GROUP_CONCAT(kcu.referenced_column_name ORDER BY kcu.ordinal_position SEPARATOR ','),
       rc.delete_rule, rc.update_rule
FROM information_schema.REFERENTIAL_CONSTRAINTS rc
JOIN information_schema.KEY_COLUMN_USAGE kcu
  ON kcu.constraint_schema = rc.constraint_schema
 AND kcu.constraint_name = rc.constraint_name
 AND kcu.table_name = rc.table_name
WHERE (? = '' OR rc.constraint_schema = ?)
GROUP BY rc.constraint_name, rc.constraint_schema, rc.table_name,
         rc.unique_constraint_schema, rc.referenced_table_name,
         rc.delete_rule, rc.update_rule
ORDER BY rc.constraint_schema, rc.table_name, rc.constraint_name";

/// Go's `mysqlRelations`.
pub(crate) fn relations(conn: &mut dyn Conn, schema: &str) -> Result<RelationsReport, Error> {
    let args = [Value::Text(schema.into()), Value::Text(schema.into())];
    let rows = query(conn, FOREIGN_KEYS_QUERY, &args, "mysql foreign keys query")?;
    let mut fks = Vec::new();
    for row in &rows.rows {
        let fk = (|| {
            let split = |s: String| Some(s.split(',').map(str::to_string).collect::<Vec<_>>());
            Ok::<_, Error>(ForeignKey {
                name: row.text(0)?,
                from_schema: row.text(1)?,
                from_table: row.text(2)?,
                from_columns: split(row.text(3)?),
                to_schema: row.text(4)?,
                to_table: row.text(5)?,
                to_columns: split(row.text(6)?),
                on_delete: row.text(7)?.to_lowercase(),
                on_update: row.text(8)?.to_lowercase(),
            })
        })()
        .map_err(|e| err("scan mysql foreign key", e))?;
        fks.push(fk);
    }
    rows.finish()?;
    Ok(RelationsReport { engine: Engine::MySql, foreign_keys: (!fks.is_empty()).then_some(fks) })
}

/// Size and row estimates; without `performance_schema` there are no scan counters, so those
/// stay zero.
fn stats_query() -> String {
    format!(
        "
SELECT table_schema, table_name,
       CAST(IFNULL(table_rows, 0) AS SIGNED),
       CAST(IFNULL(data_length + index_length, 0) AS SIGNED)
FROM information_schema.TABLES
WHERE table_type = 'BASE TABLE' AND {SCHEMA_FILTER}
  AND (? = '' OR table_schema = ?)
ORDER BY (data_length + index_length) DESC, table_schema, table_name
LIMIT 500"
    )
}

/// Go's `mysqlStats`.
pub(crate) fn stats(conn: &mut dyn Conn, schema: &str) -> Result<StatsReport, Error> {
    let args = [Value::Text(schema.into()), Value::Text(schema.into())];
    let rows = query(conn, &stats_query(), &args, "mysql table stats query")?;
    let mut tables = Vec::new();
    for row in &rows.rows {
        let t = (|| {
            Ok::<_, Error>(TableStats {
                schema: row.text(0)?,
                name: row.text(1)?,
                live_rows: row.int(2)?,
                total_bytes: row.int(3)?,
                ..TableStats::default()
            })
        })()
        .map_err(|e| err("scan mysql table stats", e))?;
        tables.push(t);
    }
    rows.finish()?;
    Ok(StatsReport { engine: Engine::MySql, tables: (!tables.is_empty()).then_some(tables) })
}

/// Go's `mysqlSample`; `limit` is already bounded.
pub(crate) fn sample(conn: &mut dyn Conn, table: &str, limit: i64) -> Result<SampleReport, Error> {
    let mut out = SampleReport { engine: Engine::MySql, limit, ..SampleReport::default() };
    let (schema, name) = resolve_table(conn, table)?;
    out.schema = schema;
    out.table = name;
    let sql = format!("SELECT * FROM {}.{} LIMIT ?", quote_ident(&out.schema), quote_ident(&out.table));
    let rows = conn.query(&sql, &[Value::Int(out.limit)]).map_err(|e| err(&format!("sample {}.{}", out.schema, out.table), e))?;
    fill_sample(&mut out, rows)?;
    Ok(out)
}

/// Go's `resolveMySQLTable`: `db.table` or `table` (current database) mapped to the catalog's
/// own spelling.
fn resolve_table(conn: &mut dyn Conn, table: &str) -> Result<(String, String), Error> {
    let (sql, args) = match table.split_once('.') {
        Some((schema, name)) => (
            "SELECT table_schema, table_name FROM information_schema.TABLES\nWHERE table_schema = ? AND table_name = ?",
            vec![Value::Text(schema.into()), Value::Text(name.into())],
        ),
        None => (
            "SELECT table_schema, table_name FROM information_schema.TABLES\nWHERE table_schema = DATABASE() AND table_name = ?",
            vec![Value::Text(table.into())],
        ),
    };
    let context = || format!("resolve table {}", go_quote(table));
    let rows = conn.query(sql, &args).map_err(|e| err(&context(), e))?;
    let Some(row) = rows.rows.first() else {
        if let Some(e) = &rows.err {
            return Err(err(&context(), e));
        }
        return Err(Error::Msg(format!("dbinspect: table {} not found", go_quote(table))));
    };
    (|| Ok::<_, Error>((row.text(0)?, row.text(1)?)))().map_err(|e| err("scan resolved table", e))
}

/// Go's `quoteMySQLIdent`: backtick-quoted, embedded backticks doubled.
pub(crate) fn quote_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}
