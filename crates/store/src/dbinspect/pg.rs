//! Go's `conn.go`: one read-only PostgreSQL session (tokio-postgres on a current-thread
//! runtime, no TLS yet). Unset DSN fields fall back to the libpq `PG*` variables, as pgx does.

use std::str::FromStr;
use std::time::Duration;

use spectra_base::env::Env;
use tokio::runtime::Runtime;
use tokio_postgres::types::{FromSql, ToSql, Type};
use tokio_postgres::{Client, Config, NoTls};

use super::{Conn, Error, Rows, Value, quote_ident, redact_dsn};

/// Forced onto every session so inspection cannot write to or stall the server (Go's
/// `readOnlyParams`).
const READ_ONLY_SETTINGS: &str = "SET default_transaction_read_only = on; \
SET application_name = 'spectra-dbinspect'; \
SET statement_timeout = 5000; \
SET lock_timeout = 2000; \
SET idle_in_transaction_session_timeout = 5000";

/// Opens a read-only session for a URL or libpq keyword DSN.
pub(crate) fn connect(dsn: &str, env: &dyn Env, timeout: Duration) -> Result<Box<dyn Conn>, Error> {
    let cfg = config(dsn, env)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Msg(format!("dbinspect: connect {}: {e}", redact_dsn(dsn))))?;
    let connected = rt.block_on(async {
        let (client, connection) = within(timeout, cfg.connect(NoTls)).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        within(timeout, client.batch_execute(READ_ONLY_SETTINGS)).await?;
        Ok::<_, String>(client)
    });
    let client = connected.map_err(|e| Error::Msg(format!("dbinspect: connect {}: {e}", redact_dsn(dsn))))?;
    Ok(Box::new(PgConn { rt, client, timeout }))
}

/// The DSN parsed, with libpq's environment fallbacks for what it leaves unset.
fn config(dsn: &str, env: &dyn Env) -> Result<Config, Error> {
    let mut cfg = if dsn.trim().is_empty() {
        Config::new()
    } else {
        Config::from_str(dsn).map_err(|e| Error::Msg(format!("dbinspect: parse dsn: {e}")))?
    };
    let var = |k: &str| env.var(k).filter(|v| !v.is_empty());
    if cfg.get_hosts().is_empty() {
        cfg.host(var("PGHOST").unwrap_or_else(|| "localhost".into()));
    }
    if cfg.get_ports().is_empty()
        && let Some(port) = var("PGPORT").and_then(|p| p.parse().ok())
    {
        cfg.port(port);
    }
    if cfg.get_user().is_none()
        && let Some(user) = var("PGUSER").or_else(|| var("USER"))
    {
        cfg.user(&user);
    }
    if cfg.get_dbname().is_none()
        && let Some(db) = var("PGDATABASE")
    {
        cfg.dbname(&db);
    }
    if cfg.get_password().is_none()
        && let Some(pw) = var("PGPASSWORD")
    {
        cfg.password(pw);
    }
    Ok(cfg)
}

struct PgConn {
    rt: Runtime,
    client: Client,
    timeout: Duration,
}

impl Conn for PgConn {
    fn query(&mut self, sql: &str, args: &[Value]) -> Result<Rows, String> {
        let params: Vec<Box<dyn ToSql + Sync + Send>> = args.iter().map(to_sql).collect();
        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|p| p.as_ref() as &(dyn ToSql + Sync)).collect();
        let (client, timeout) = (&self.client, self.timeout);
        self.rt.block_on(async {
            let mut stmt = within(timeout, client.prepare(sql)).await?;
            // numeric is shown as the JSON number pgx's Numeric marshals to.
            let numeric: Vec<bool> = stmt.columns().iter().map(|c| *c.type_() == Type::NUMERIC).collect();
            // Types without a native reading are read as their text form.
            if stmt.columns().iter().any(|c| !supported(c.type_())) {
                let list: Vec<String> = stmt
                    .columns()
                    .iter()
                    .map(|c| {
                        let q = quote_ident(c.name());
                        if supported(c.type_()) { q } else { format!("{q}::text AS {q}") }
                    })
                    .collect();
                let wrapped = format!("SELECT {} FROM ({sql}) AS spectra_rows", list.join(", "));
                stmt = within(timeout, client.prepare(&wrapped)).await?;
            }
            let columns = stmt.columns().iter().map(|c| c.name().to_string()).collect();
            let rows = within(timeout, client.query(&stmt, &refs)).await?;
            let mut out = Rows { columns, ..Rows::default() };
            for row in rows {
                let mut vals = Vec::with_capacity(row.len());
                for i in 0..row.len() {
                    let v = row.try_get::<_, PgValue>(i).map_err(|e| e.to_string())?.0;
                    vals.push(match v {
                        Value::Text(t) if numeric.get(i).copied().unwrap_or(false) => numeric_json(t),
                        v => v,
                    });
                }
                out.rows.push(vals);
            }
            Ok(out)
        })
    }
}

async fn within<T>(timeout: Duration, f: impl Future<Output = Result<T, tokio_postgres::Error>>) -> Result<T, String> {
    match tokio::time::timeout(timeout, f).await {
        Ok(r) => r.map_err(|e| pg_error(&e)),
        Err(_) => Err("timeout: context deadline exceeded".into()),
    }
}

/// A server error as pgx's `PgError` prints it (`SEVERITY: message (SQLSTATE code)`); anything
/// else as tokio-postgres says it.
fn pg_error(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(db) => format!("{}: {} (SQLSTATE {})", db.severity(), db.message(), db.code().code()),
        None => match std::error::Error::source(e) {
            Some(cause) if !e.to_string().contains(&cause.to_string()) => format!("{e}: {cause}"),
            _ => e.to_string(),
        },
    }
}

/// pgx's `Numeric.MarshalJSON`: the number, or `"NaN"`/`"Infinity"` quoted.
fn numeric_json(text: String) -> Value {
    if text.parse::<f64>().is_ok_and(f64::is_finite) { Value::Json(text) } else { Value::Json(format!("\"{text}\"")) }
}

fn to_sql(v: &Value) -> Box<dyn ToSql + Sync + Send> {
    match v {
        Value::Null => Box::new(Option::<String>::None),
        Value::Bool(b) => Box::new(*b),
        Value::Int(i) => Box::new(*i),
        Value::Float(f) => Box::new(*f),
        Value::Text(s) | Value::Json(s) => Box::new(s.clone()),
        Value::Bytes(b) => Box::new(b.clone()),
        Value::Time(t) => Box::new(t.to_string()),
        Value::Strings(list) => Box::new(list.clone()),
    }
}

fn supported(t: &Type) -> bool {
    matches!(
        *t,
        Type::BOOL
            | Type::INT2
            | Type::INT4
            | Type::INT8
            | Type::OID
            | Type::FLOAT4
            | Type::FLOAT8
            | Type::TEXT
            | Type::VARCHAR
            | Type::BPCHAR
            | Type::NAME
            | Type::CHAR
            | Type::UNKNOWN
            | Type::BYTEA
            | Type::JSON
            | Type::JSONB
            | Type::TIMESTAMP
            | Type::TIMESTAMPTZ
            | Type::DATE
            | Type::TEXT_ARRAY
            | Type::NAME_ARRAY
            | Type::VARCHAR_ARRAY
    )
}

/// Microseconds from the Unix epoch to PostgreSQL's (2000-01-01).
const PG_EPOCH_MICROS: i64 = 946_684_800_000_000;

struct PgValue(Value);

type BoxError = Box<dyn std::error::Error + Sync + Send>;

impl<'a> FromSql<'a> for PgValue {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, BoxError> {
        let v = match *ty {
            Type::BOOL => Value::Bool(bool::from_sql(ty, raw)?),
            Type::INT2 => Value::Int(i64::from(i16::from_sql(ty, raw)?)),
            Type::INT4 => Value::Int(i64::from(i32::from_sql(ty, raw)?)),
            Type::INT8 => Value::Int(i64::from_sql(ty, raw)?),
            Type::OID => Value::Int(i64::from(u32::from_sql(ty, raw)?)),
            Type::FLOAT4 => Value::Float(f64::from(f32::from_sql(ty, raw)?)),
            Type::FLOAT8 => Value::Float(f64::from_sql(ty, raw)?),
            Type::CHAR => Value::Text(String::from_utf8_lossy(raw).into_owned()),
            Type::BYTEA => Value::Bytes(raw.to_vec()),
            Type::JSON => Value::Json(String::from_utf8_lossy(raw).into_owned()),
            // jsonb's binary form is a version byte, then the text.
            Type::JSONB => Value::Json(String::from_utf8_lossy(raw.get(1..).unwrap_or_default()).into_owned()),
            Type::TIMESTAMP | Type::TIMESTAMPTZ => {
                let micros = i64::from_sql(&Type::INT8, raw)?;
                let ts = jiff::Timestamp::from_microsecond(micros.saturating_add(PG_EPOCH_MICROS))?;
                Value::Time(ts)
            }
            Type::DATE => {
                let days = i32::from_sql(&Type::INT4, raw)?;
                let ts = jiff::Timestamp::from_second(i64::from(days) * 86_400 + PG_EPOCH_MICROS / 1_000_000)?;
                Value::Time(ts)
            }
            Type::TEXT_ARRAY | Type::NAME_ARRAY | Type::VARCHAR_ARRAY => {
                let list: Vec<Option<String>> = Vec::from_sql(ty, raw)?;
                Value::Strings(list.into_iter().map(Option::unwrap_or_default).collect())
            }
            _ => Value::Text(String::from_utf8_lossy(raw).into_owned()),
        };
        Ok(PgValue(v))
    }

    fn from_sql_null(_: &Type) -> Result<Self, BoxError> {
        Ok(PgValue(Value::Null))
    }

    fn accepts(_: &Type) -> bool {
        true
    }
}
