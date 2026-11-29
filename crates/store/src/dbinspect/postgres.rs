//! Go's `postgres.go`: catalog reads from `pg_catalog` only, with bind parameters for every
//! caller-supplied filter. Identifiers interpolated into SQL (sampling) are resolved against
//! `pg_class` first and then quote-escaped.

use std::collections::BTreeMap;

use super::value::Scan;
use super::{
    Column, Conn, Engine, Error, ForeignKey, Index, Overview, RelationsReport, SampleReport, SchemaReport, SchemaSummary, StatsReport,
    Table, TableStats, Value, display_value, go_quote, quote_ident,
};

/// Excludes system schemas; `pg_`-prefixed names are reserved, so the LIKE hides no user table.
const USER_SCHEMA_FILTER: &str = r"n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\_%'";

pub(crate) const OVERVIEW_QUERY: &str = "
SELECT current_setting('server_version'),
       current_database()::text,
       current_user::text,
       current_setting('transaction_read_only') = 'on',
       pg_database_size(current_database()),
       (SELECT count(*) FROM pg_stat_activity),
       current_setting('max_connections')::int";

fn schema_summary_query() -> String {
    format!(
        "
SELECT n.nspname, count(c.oid)::int
FROM pg_namespace n
LEFT JOIN pg_class c ON c.relnamespace = n.oid AND c.relkind IN ('r','p')
WHERE {USER_SCHEMA_FILTER}
GROUP BY n.nspname
ORDER BY n.nspname"
    )
}

fn err(context: &str, e: impl std::fmt::Display) -> Error {
    Error::Msg(format!("dbinspect: {context}: {e}"))
}

fn query(conn: &mut dyn Conn, sql: &str, args: &[Value], context: &str) -> Result<super::Rows, Error> {
    conn.query(sql, args).map_err(|e| err(context, e))
}

/// Go's `postgresOverview`.
pub(crate) fn overview(conn: &mut dyn Conn) -> Result<Overview, Error> {
    let mut out = Overview { engine: Engine::Postgres, ..Overview::default() };
    let rows = query(conn, OVERVIEW_QUERY, &[], "overview query")?;
    let Some(row) = rows.rows.first() else {
        return Err(Error::Msg(format!("dbinspect: overview query returned no rows: {}", go_err(&rows.err))));
    };
    let mut scan = || -> Result<(), Error> {
        out.server_version = row.text(0)?;
        out.database = row.text(1)?;
        out.user = row.text(2)?;
        out.read_only_session = row.boolean(3)?;
        out.size_bytes = row.int(4)?;
        out.connections = row.int(5)?;
        out.max_connections = row.int(6)?;
        Ok(())
    };
    scan().map_err(|e| err("scan overview", e))?;
    rows.finish()?;
    let rows = query(conn, &schema_summary_query(), &[], "schema summary query")?;
    for row in &rows.rows {
        let s = (|| Ok::<_, Error>(SchemaSummary { name: row.text(0)?, table_count: row.int(1)? }))()
            .map_err(|e| err("scan schema summary", e))?;
        out.schemas.push(s);
    }
    rows.finish()?;
    Ok(out)
}

/// Go's `%v` of a nil error.
pub(crate) fn go_err(e: &Option<String>) -> String {
    e.clone().unwrap_or_else(|| "%!w(<nil>)".into())
}

fn tables_query() -> String {
    format!(
        "
SELECT n.nspname, c.relname,
       CASE c.relkind
            WHEN 'r' THEN 'table'
            WHEN 'p' THEN 'partitioned table'
            WHEN 'v' THEN 'view'
            WHEN 'm' THEN 'materialized view'
            WHEN 'f' THEN 'foreign table'
       END,
       GREATEST(c.reltuples, 0)::bigint,
       CASE WHEN c.relkind IN ('r','m') THEN pg_total_relation_size(c.oid) ELSE 0 END
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r','p','v','m','f')
  AND {USER_SCHEMA_FILTER}
  AND ($1 = '' OR n.nspname = $1)
ORDER BY n.nspname, c.relname"
    )
}

fn columns_query() -> String {
    format!(
        "
SELECT n.nspname, c.relname, a.attname,
       pg_catalog.format_type(a.atttypid, a.atttypmod),
       NOT a.attnotnull,
       COALESCE(pg_get_expr(ad.adbin, ad.adrelid), ''),
       COALESCE((SELECT TRUE FROM pg_index i
                 WHERE i.indrelid = c.oid AND i.indisprimary AND a.attnum = ANY(i.indkey)), FALSE)
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
WHERE a.attnum > 0 AND NOT a.attisdropped
  AND c.relkind IN ('r','p','v','m','f')
  AND {USER_SCHEMA_FILTER}
  AND ($1 = '' OR n.nspname = $1)
ORDER BY n.nspname, c.relname, a.attnum"
    )
}

fn indexes_query() -> String {
    format!(
        "
SELECT n.nspname, c.relname, ic.relname,
       pg_get_indexdef(i.indexrelid),
       i.indisunique, i.indisprimary
FROM pg_index i
JOIN pg_class c ON c.oid = i.indrelid
JOIN pg_class ic ON ic.oid = i.indexrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE {USER_SCHEMA_FILTER}
  AND ($1 = '' OR n.nspname = $1)
ORDER BY n.nspname, c.relname, ic.relname"
    )
}

/// Go's `postgresSchema`.
pub(crate) fn schema(conn: &mut dyn Conn, schema: &str) -> Result<SchemaReport, Error> {
    let arg = [Value::Text(schema.into())];
    let rows = query(conn, &tables_query(), &arg, "tables query")?;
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
        .map_err(|e| err("scan table", e))?;
        // Go's map keeps the last table of a name; appends go to that one.
        by_name.insert(format!("{}.{}", t.schema, t.name), tables.len());
        tables.push(t);
    }
    rows.finish()?;

    let rows = query(conn, &columns_query(), &arg, "columns query")?;
    for row in &rows.rows {
        let (key, col) = (|| {
            let key = format!("{}.{}", row.text(0)?, row.text(1)?);
            let col = Column {
                name: row.text(2)?,
                type_: row.text(3)?,
                nullable: row.boolean(4)?,
                default: row.text(5)?,
                primary_key: row.boolean(6)?,
            };
            Ok::<_, Error>((key, col))
        })()
        .map_err(|e| err("scan column", e))?;
        if let Some(&i) = by_name.get(&key) {
            tables[i].columns.push(col);
        }
    }
    rows.finish()?;

    let rows = query(conn, &indexes_query(), &arg, "indexes query")?;
    for row in &rows.rows {
        let (key, idx) = (|| {
            let key = format!("{}.{}", row.text(0)?, row.text(1)?);
            let idx = Index { name: row.text(2)?, definition: row.text(3)?, unique: row.boolean(4)?, primary: row.boolean(5)? };
            Ok::<_, Error>((key, idx))
        })()
        .map_err(|e| err("scan index", e))?;
        if let Some(&i) = by_name.get(&key) {
            tables[i].indexes.push(idx);
        }
    }
    rows.finish()?;
    Ok(SchemaReport { engine: Engine::Postgres, tables: (!tables.is_empty()).then_some(tables) })
}

const FOREIGN_KEYS_QUERY: &str = "
SELECT con.conname,
       fn.nspname, fc.relname,
       (SELECT array_agg(a.attname ORDER BY x.ord)
          FROM unnest(con.conkey) WITH ORDINALITY AS x(attnum, ord)
          JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = x.attnum),
       tn.nspname, tc.relname,
       (SELECT array_agg(a.attname ORDER BY x.ord)
          FROM unnest(con.confkey) WITH ORDINALITY AS x(attnum, ord)
          JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = x.attnum),
       con.confdeltype::text, con.confupdtype::text
FROM pg_constraint con
JOIN pg_class fc ON fc.oid = con.conrelid
JOIN pg_namespace fn ON fn.oid = fc.relnamespace
JOIN pg_class tc ON tc.oid = con.confrelid
JOIN pg_namespace tn ON tn.oid = tc.relnamespace
WHERE con.contype = 'f'
  AND ($1 = '' OR fn.nspname = $1)
ORDER BY fn.nspname, fc.relname, con.conname";

/// Go's `postgresRelations`.
pub(crate) fn relations(conn: &mut dyn Conn, schema: &str) -> Result<RelationsReport, Error> {
    let rows = query(conn, FOREIGN_KEYS_QUERY, &[Value::Text(schema.into())], "foreign keys query")?;
    let mut fks = Vec::new();
    for row in &rows.rows {
        let fk = (|| {
            Ok::<_, Error>(ForeignKey {
                name: row.text(0)?,
                from_schema: row.text(1)?,
                from_table: row.text(2)?,
                from_columns: row.strings(3)?,
                to_schema: row.text(4)?,
                to_table: row.text(5)?,
                to_columns: row.strings(6)?,
                on_delete: fk_action(&row.text(7)?),
                on_update: fk_action(&row.text(8)?),
            })
        })()
        .map_err(|e| err("scan foreign key", e))?;
        fks.push(fk);
    }
    rows.finish()?;
    Ok(RelationsReport { engine: Engine::Postgres, foreign_keys: (!fks.is_empty()).then_some(fks) })
}

/// Go's `fkAction`: `pg_constraint` action codes spelled out.
pub(crate) fn fk_action(code: &str) -> String {
    match code {
        "a" => "no action",
        "r" => "restrict",
        "c" => "cascade",
        "n" => "set null",
        "d" => "set default",
        other => other,
    }
    .to_string()
}

const TABLE_STATS_QUERY: &str = r#"
SELECT s.schemaname, s.relname,
       s.seq_scan, COALESCE(s.idx_scan, 0),
       s.n_live_tup, s.n_dead_tup,
       pg_total_relation_size(s.relid),
       COALESCE(to_char(GREATEST(s.last_vacuum, s.last_autovacuum) AT TIME ZONE 'UTC',
                        'YYYY-MM-DD"T"HH24:MI:SS"Z"'), ''),
       COALESCE(to_char(GREATEST(s.last_analyze, s.last_autoanalyze) AT TIME ZONE 'UTC',
                        'YYYY-MM-DD"T"HH24:MI:SS"Z"'), '')
FROM pg_stat_user_tables s
WHERE ($1 = '' OR s.schemaname = $1)
ORDER BY pg_total_relation_size(s.relid) DESC, s.schemaname, s.relname
LIMIT 500"#;

/// Go's `postgresStats`.
pub(crate) fn stats(conn: &mut dyn Conn, schema: &str) -> Result<StatsReport, Error> {
    let rows = query(conn, TABLE_STATS_QUERY, &[Value::Text(schema.into())], "table stats query")?;
    let mut tables = Vec::new();
    for row in &rows.rows {
        let t = (|| {
            Ok::<_, Error>(TableStats {
                schema: row.text(0)?,
                name: row.text(1)?,
                seq_scans: row.int(2)?,
                idx_scans: row.int(3)?,
                live_rows: row.int(4)?,
                dead_rows: row.int(5)?,
                total_bytes: row.int(6)?,
                last_vacuum: row.text(7)?,
                last_analyze: row.text(8)?,
            })
        })()
        .map_err(|e| err("scan table stats", e))?;
        tables.push(t);
    }
    rows.finish()?;
    Ok(StatsReport { engine: Engine::Postgres, tables: (!tables.is_empty()).then_some(tables) })
}

/// Maps `orders` or `billing.orders` (quoting allowed) to the catalog's own identifiers through
/// `to_regclass`, so the sample only interpolates names postgres resolved.
const RESOLVE_TABLE_QUERY: &str = "
SELECT n.nspname, c.relname
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.oid = to_regclass($1) AND c.relkind IN ('r','p','v','m','f')";

/// Go's `postgresSample`; `limit` is already bounded.
pub(crate) fn sample(conn: &mut dyn Conn, table: &str, limit: i64) -> Result<SampleReport, Error> {
    let mut out = SampleReport { engine: Engine::Postgres, limit, ..SampleReport::default() };
    let (schema, name) = resolve_table(conn, table)?;
    out.schema = schema;
    out.table = name;
    let sql = format!("SELECT * FROM {}.{} LIMIT $1", quote_ident(&out.schema), quote_ident(&out.table));
    let rows = conn.query(&sql, &[Value::Int(out.limit)]).map_err(|e| err(&format!("sample {}.{}", out.schema, out.table), e))?;
    fill_sample(&mut out, rows)?;
    Ok(out)
}

/// Go's `sampleRows` after the query: rows shown through `displayValue`, then the columns.
pub(crate) fn fill_sample(out: &mut SampleReport, rows: super::Rows) -> Result<(), Error> {
    let shown: Vec<Vec<super::Cell>> = rows.rows.iter().map(|r| r.iter().map(display_value).collect()).collect();
    out.rows = (!shown.is_empty()).then_some(shown);
    out.columns = Some(rows.columns.clone());
    rows.finish()
}

fn resolve_table(conn: &mut dyn Conn, table: &str) -> Result<(String, String), Error> {
    let rows =
        conn.query(RESOLVE_TABLE_QUERY, &[Value::Text(table.into())]).map_err(|e| err(&format!("resolve table {}", go_quote(table)), e))?;
    let Some(row) = rows.rows.first() else {
        if let Some(e) = &rows.err {
            return Err(err(&format!("resolve table {}", go_quote(table)), e));
        }
        return Err(Error::Msg(format!("dbinspect: table {} not found", go_quote(table))));
    };
    (|| Ok::<_, Error>((row.text(0)?, row.text(1)?)))().map_err(|e| err("scan resolved table", e))
}
