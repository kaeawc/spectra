//! Go's `conn.go`: one read-only PostgreSQL session (tokio-postgres on a current-thread
//! runtime, TLS per `sslmode` through [`super::pg_tls`]). Unset DSN fields fall back to the
//! libpq `PG*` variables, as pgx does. One deadline bounds the connect and every query after it,
//! as the one context does in Go.

use std::str::FromStr;
use std::time::Duration;

use spectra_base::env::Env;
use tokio::runtime::Runtime;
use tokio::time::Instant;
use tokio_postgres::config::SslMode;
use tokio_postgres::types::{FromSql, ToSql, Type};
use tokio_postgres::{Client, Config};

use super::pg_tls::{self, PgTls};
use super::pg_types::{self, numeric_json};
use super::{Conn, Error, Rows, Value, quote_ident, redact_dsn};

/// Forced onto every session in the startup packet, as Go's `readOnlyParams` are pgx
/// `RuntimeParams`: scoped to this one connection and never sent as SQL, so a pooler that
/// rejects them fails closed instead of leaving a pooled server connection read-only.
const READ_ONLY_OPTIONS: &str = "-c default_transaction_read_only=on -c statement_timeout=5000 -c lock_timeout=2000 \
-c idle_in_transaction_session_timeout=5000";
const APPLICATION_NAME: &str = "spectra-dbinspect";

/// What a connect error names: the redacted DSN, or that none was configured, so an empty one
/// (which falls back to the `PG*` variables and local defaults) does not read as `connect :`.
fn connect_target(dsn: &str) -> String {
    if dsn.trim().is_empty() {
        return "(no DSN configured: pass --dsn or set SPECTRA_DB_DSN, DATABASE_URL or the PG* variables)".to_string();
    }
    redact_dsn(dsn)
}

/// Opens a read-only session for a URL or libpq keyword DSN. `timeout` is the whole operation's
/// budget: the connect takes its share and the queries on the session get what is left.
pub(crate) fn connect(dsn: &str, env: &dyn Env, timeout: Duration) -> Result<Box<dyn Conn>, Error> {
    let deadline = Instant::now() + timeout;
    let (cfg, tls, mode) = config(dsn, env)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Msg(format!("dbinspect: connect {}: {e}", connect_target(dsn))))?;
    let attempt = |cfg: &Config| {
        rt.block_on(async {
            let (client, connection) = within(deadline, cfg.connect(tls.clone())).await?;
            let task = tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok::<_, String>((client, task))
        })
    };
    let with_mode = |m: SslMode| {
        let mut c = cfg.clone();
        c.ssl_mode(m);
        c
    };
    // pgx's fallback configs: `allow` tries plain first and TLS next; `prefer` tries TLS first
    // and goes on without it when the handshake fails.
    let mut connected = if mode == pg_tls::SslMode::Allow { attempt(&with_mode(SslMode::Disable)) } else { attempt(&cfg) };
    if let Err(e) = &connected {
        let retry = match mode {
            pg_tls::SslMode::Prefer if e.contains(TLS_HANDSHAKE_FAILED) => Some(SslMode::Disable),
            pg_tls::SslMode::Allow if !e.contains(INVALID_PASSWORD) => Some(SslMode::Require),
            _ => None,
        };
        if let Some(m) = retry {
            connected = attempt(&with_mode(m));
        }
    }
    match connected {
        Ok((client, task)) => Ok(Box::new(PgConn { rt: Some(rt), client: Some(client), task: Some(task), deadline })),
        Err(e) => {
            // A name lookup still running on a blocking thread must not outlast the deadline.
            rt.shutdown_background();
            Err(Error::Msg(format!("dbinspect: connect {}: {e}", connect_target(dsn))))
        }
    }
}

/// How tokio-postgres starts the error of a failed TLS handshake.
const TLS_HANDSHAKE_FAILED: &str = "error performing TLS handshake";
/// The SQLSTATE of a wrong password, which no other TLS setting would fix.
const INVALID_PASSWORD: &str = "SQLSTATE 28P01";

/// The DSN parsed, with libpq's environment fallbacks for what it leaves unset, and the TLS
/// connector its `ssl*` settings call for.
pub(crate) fn config(dsn: &str, env: &dyn Env) -> Result<(Config, PgTls, pg_tls::SslMode), Error> {
    // Go prints no pgx text: its parse error quotes the DSN and masks only some keyword forms of the
    // password, so every parse failure reads the same.
    let parse_error = |_: String| Error::Msg(format!("dbinspect: parse dsn {}: invalid DSN", redact_dsn(dsn)));
    let (rest, ssl) = pg_tls::split_ssl(dsn, env).map_err(parse_error)?;
    let tls = pg_tls::connector(&ssl).map_err(parse_error)?;
    let mut cfg = if rest.trim().is_empty() { Config::new() } else { Config::from_str(&rest).map_err(|e| parse_error(e.to_string()))? };
    cfg.ssl_mode(ssl.transport_mode());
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
    // Ours go last, so a DSN's own `options` cannot turn them off.
    let options = match cfg.get_options().filter(|o| !o.trim().is_empty()) {
        Some(own) => format!("{own} {READ_ONLY_OPTIONS}"),
        None => READ_ONLY_OPTIONS.to_string(),
    };
    cfg.options(options);
    cfg.application_name(APPLICATION_NAME);
    Ok((cfg, tls, ssl.mode))
}

struct PgConn {
    rt: Option<Runtime>,
    client: Option<Client>,
    /// The connection task; it sends Terminate once the client is gone.
    task: Option<tokio::task::JoinHandle<()>>,
    /// When the whole operation ends (Go's context deadline).
    deadline: Instant,
}

impl Drop for PgConn {
    /// Go's `conn.Close`: the client goes first, then the connection task runs until it has
    /// sent Terminate and closed the socket, before the runtime is dropped.
    fn drop(&mut self) {
        drop(self.client.take());
        let Some(rt) = self.rt.take() else { return };
        if let Some(task) = self.task.take() {
            let deadline = self.deadline;
            rt.block_on(async {
                let _ = tokio::time::timeout_at(deadline, task).await;
            });
        }
        rt.shutdown_background();
    }
}

impl Conn for PgConn {
    fn query(&mut self, sql: &str, args: &[Value]) -> Result<Rows, String> {
        let params: Vec<Box<dyn ToSql + Sync + Send>> = args.iter().map(to_sql).collect();
        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|p| p.as_ref() as &(dyn ToSql + Sync)).collect();
        let Some(client) = &self.client else { return Err("conn closed".into()) };
        let deadline = self.deadline;
        let Some(rt) = &self.rt else { return Err("conn closed".into()) };
        rt.block_on(async {
            let mut stmt = within(deadline, client.prepare(sql)).await?;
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
                stmt = within(deadline, client.prepare(&wrapped)).await?;
            }
            let columns = stmt.columns().iter().map(|c| c.name().to_string()).collect();
            let rows = within(deadline, client.query(&stmt, &refs)).await?;
            let mut out = Rows { columns, ..Rows::default() };
            for row in rows {
                let mut vals = Vec::with_capacity(row.len());
                for i in 0..row.len() {
                    let v = row.try_get::<_, PgValue>(i).map_err(|e| e.to_string())?.0;
                    vals.push(match v {
                        Value::Text(t) if numeric.get(i).copied().unwrap_or(false) => Value::Json(numeric_json(&t)),
                        v => v,
                    });
                }
                out.rows.push(vals);
            }
            Ok(out)
        })
    }
}

async fn within<T>(deadline: Instant, f: impl Future<Output = Result<T, tokio_postgres::Error>>) -> Result<T, String> {
    match tokio::time::timeout_at(deadline, f).await {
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
    ) || pg_types::supported(t)
}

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
            Type::TIMESTAMP | Type::TIMESTAMPTZ => pg_types::timestamp(i64::from_sql(&Type::INT8, raw)?)?,
            Type::DATE => pg_types::date(i32::from_sql(&Type::INT4, raw)?)?,
            Type::TEXT_ARRAY | Type::NAME_ARRAY | Type::VARCHAR_ARRAY => {
                let list: Vec<Option<String>> = Vec::from_sql(ty, raw)?;
                Value::Strings(list.into_iter().map(Option::unwrap_or_default).collect())
            }
            _ if pg_types::supported(ty) => pg_types::decode(ty, raw)?,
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

#[cfg(test)]
mod tests {
    use spectra_base::env::MapEnv;

    use super::*;

    fn env(vars: &[(&str, &str)]) -> MapEnv {
        MapEnv(vars.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect())
    }

    #[test]
    fn read_only_settings_go_in_the_startup_packet() {
        let cfg = config("postgres://u@h/db", &env(&[])).expect("config").0;
        assert_eq!(cfg.get_options(), Some(READ_ONLY_OPTIONS));
        assert_eq!(cfg.get_application_name(), Some(APPLICATION_NAME));
        // A DSN's own options are kept, with ours after them so they win.
        let cfg = config("host=h user=u options='-c search_path=app -c default_transaction_read_only=off'", &env(&[])).expect("config").0;
        assert_eq!(
            cfg.get_options(),
            Some(format!("-c search_path=app -c default_transaction_read_only=off {READ_ONLY_OPTIONS}").as_str())
        );
    }

    #[test]
    fn unset_fields_fall_back_to_pg_variables() {
        let vars = env(&[("PGHOST", "db.internal"), ("PGPORT", "6432"), ("PGUSER", "app"), ("PGDATABASE", "orders"), ("PGPASSWORD", "pw")]);
        let cfg = config("", &vars).expect("config").0;
        assert_eq!(cfg.get_hosts(), &[tokio_postgres::config::Host::Tcp("db.internal".into())]);
        assert_eq!(cfg.get_ports(), &[6432]);
        assert_eq!((cfg.get_user(), cfg.get_dbname(), cfg.get_password()), (Some("app"), Some("orders"), Some(&b"pw"[..])));
        // The DSN wins over the environment; USER stands in for PGUSER; localhost by default.
        let cfg = config("postgres://me@h2:5433/x", &vars).expect("config").0;
        assert_eq!((cfg.get_user(), cfg.get_dbname(), cfg.get_ports()), (Some("me"), Some("x"), &[5433][..]));
        let cfg = config("", &env(&[("USER", "login")])).expect("config").0;
        assert_eq!(cfg.get_user(), Some("login"));
        assert_eq!(cfg.get_hosts(), &[tokio_postgres::config::Host::Tcp("localhost".into())]);
    }

    #[test]
    fn a_bad_dsn_is_a_parse_error_without_the_password() {
        let e = config("host=h password=s3cret bogus_key=1", &env(&[])).expect_err("parse");
        assert_eq!(e.to_string(), "dbinspect: parse dsn host=h password=[redacted] bogus_key=1: invalid DSN");
        // pgx's own error quotes the DSN and masks only some keyword forms of the password.
        for dsn in ["host=db port=x password = s3cret", "host=db port=x password= s3cret", r"host=db port=x password='a\' s3cret'"] {
            let e = config(dsn, &env(&[])).expect_err("parse").to_string();
            assert_eq!(e, "dbinspect: parse dsn host=db port=x password=[redacted]: invalid DSN", "{dsn}");
        }
        let e = config("postgres://u:s3cret@db:port/app", &env(&[])).expect_err("parse").to_string();
        assert_eq!(e, "dbinspect: parse dsn [redacted]: invalid DSN");
    }

    #[test]
    fn connect_errors_name_the_redacted_dsn() {
        // Port 1 on loopback: nothing listens there, so the connect is refused.
        let dsn = "postgres://app:s3cret@127.0.0.1:1/orders";
        let Err(e) = connect(dsn, &env(&[]), Duration::from_secs(5)) else { panic!("connected to port 1") };
        let e = e.to_string();
        assert!(e.starts_with("dbinspect: connect postgres://app:[redacted]@127.0.0.1:1/orders: error connecting to server"), "{e}");
        assert!(!e.contains("s3cret"), "{e}");
        // pg_error appends the cause tokio-postgres's own text leaves out.
        assert!(e.contains("Connection refused"), "{e}");
    }

    #[test]
    fn an_empty_dsn_says_none_was_configured() {
        let Err(e) = connect("", &env(&[("PGHOST", "127.0.0.1"), ("PGPORT", "1")]), Duration::from_secs(5)) else {
            panic!("connected to port 1")
        };
        let e = e.to_string();
        assert!(
            e.starts_with("dbinspect: connect (no DSN configured: pass --dsn or set SPECTRA_DB_DSN, DATABASE_URL or the PG* variables): "),
            "{e}"
        );
    }
}
