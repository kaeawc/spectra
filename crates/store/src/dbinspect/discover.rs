//! Go's `discover.go` and `discover_files.go`: live sockets to well-known database ports,
//! connection environment variables, and SQLite files held open by running processes.

use std::collections::BTreeSet;

use serde::Serialize;
use spectra_base::gojson;
use spectra_base::proc::{Cmd, Runner};
use spectra_host::netstate::Connection;

use super::redact::{REDACTED as REDACTED_VALUE, cut_jdbc_prefix, has_url_scheme, holds_credential, mysql_dsn_needs_redaction};
use super::{Engine, SQLITE_FILE_SUFFIXES, engine_from_scheme, redact_dsn};

/// One live socket that looks like an app talking to a database server (Go's `Candidate`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub engine: Engine,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: String,
    pub remote_addr: String,
    pub port: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub state: String,
}

/// One environment variable carrying connection details, its value redacted (Go's `EnvHint`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct EnvHint {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub engine: Engine,
}

/// One SQLite database file a running process holds open (Go's `FileCandidate`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FileCandidate {
    pub engine: Engine,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: String,
    pub path: String,
}

/// Every clue that the host uses a database (Go's `Discovery`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Discovery {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub connections: Vec<Candidate>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub env: Vec<EnvHint>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sqlite_files: Vec<FileCandidate>,
}

/// Go's `wellKnownPorts`; 6432 is pgbouncer, which fronts postgres.
fn well_known_port(port: i64) -> Option<Engine> {
    match port {
        5432 | 5433 | 6432 => Some(Engine::Postgres),
        3306 | 3307 => Some(Engine::MySql),
        27017..=27019 => Some(Engine::Mongo),
        6379 | 6380 => Some(Engine::Redis),
        _ => None,
    }
}

/// Go's `DiscoverConnections`: the sockets whose remote port is a database server's.
pub fn discover_connections(conns: &[Connection]) -> Vec<Candidate> {
    conns
        .iter()
        .filter_map(|c| {
            let port = remote_port(&c.remote_addr)?;
            let engine = well_known_port(port)?;
            Some(Candidate {
                engine,
                pid: c.pid,
                command: c.command.clone(),
                remote_addr: c.remote_addr.clone(),
                port,
                state: c.state.clone(),
            })
        })
        .collect()
}

/// Go's `remotePort`: the port of `host:port` or `[v6]:port` (Go's `strconv.Atoi`).
fn remote_port(addr: &str) -> Option<i64> {
    let idx = addr.rfind(':')?;
    let port = go_atoi(&addr[idx + 1..])?;
    (port > 0).then_some(port)
}

/// Go's `strconv.Atoi`: an optional sign, then ASCII digits only, within 64 bits.
fn go_atoi(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Go's `connectionEnvVars`: the allowlist read, never the whole environment.
const CONNECTION_ENV_VARS: [(&str, Engine, bool); 15] = [
    ("DATABASE_URL", Engine::None, false),
    ("POSTGRES_URL", Engine::Postgres, false),
    ("POSTGRES_DSN", Engine::Postgres, false),
    ("PGHOST", Engine::Postgres, false),
    ("PGPORT", Engine::Postgres, false),
    ("PGDATABASE", Engine::Postgres, false),
    ("PGUSER", Engine::Postgres, false),
    ("PGPASSWORD", Engine::Postgres, true),
    ("PGSSLMODE", Engine::Postgres, false),
    ("MYSQL_HOST", Engine::MySql, false),
    ("MYSQL_TCP_PORT", Engine::MySql, false),
    ("MYSQL_PWD", Engine::MySql, true),
    ("MONGODB_URI", Engine::Mongo, false),
    ("MONGO_URL", Engine::Mongo, false),
    ("REDIS_URL", Engine::Redis, false),
];

/// Go's `DiscoverEnv`: the allowlisted variables that are set, secrets masked and URLs
/// redacted (their engine taken from the scheme).
pub fn discover_env(getenv: impl Fn(&str) -> String) -> Vec<EnvHint> {
    let mut out = Vec::new();
    for (name, engine, secret) in CONNECTION_ENV_VARS {
        let value = getenv(name);
        if value.is_empty() {
            continue;
        }
        let mut hint = EnvHint { name: name.into(), engine, value: String::new() };
        if secret {
            hint.value = REDACTED_VALUE.into();
        } else if has_url_scheme(&value) {
            hint.value = redact_dsn(&value);
            hint.engine = engine_from_scheme(&value);
        } else if value.contains('=') || mysql_dsn_needs_redaction(&value) || cut_jdbc_prefix(&value).is_some() {
            // libpq keyword form ("host=x password=y"), go-sql-driver's native DSN or a JDBC URL.
            hint.value = redact_dsn(&value);
        } else if holds_credential(&value) {
            // Anything else (`scott/s3cret@h:1521/svc`, an Oracle user/password with no key) goes
            // through the same net `redact_dsn` ends with.
            hint.value = REDACTED_VALUE.into();
        } else {
            hint.value = value;
        }
        out.push(hint);
    }
    out
}

/// Go's `DiscoverSQLiteFiles`: one host-wide `lsof -nP`; a failing run finds nothing.
pub fn discover_sqlite_files(runner: &dyn Runner) -> Vec<FileCandidate> {
    match runner.run(&Cmd::new("lsof", ["-nP"]).bounded()) {
        Ok(out) if out.exit_code == 0 => parse_lsof_sqlite_files(&String::from_utf8_lossy(&out.stdout)),
        _ => Vec::new(),
    }
}

/// Go's `parseLSOFSQLiteFiles`: regular files whose name (the trailing fields joined) is an
/// SQLite database or its `-wal`/`-shm`/`-journal` sidecar, one per pid and path.
pub fn parse_lsof_sqlite_files(out: &str) -> Vec<FileCandidate> {
    let mut candidates = Vec::new();
    let mut seen = BTreeSet::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 9 || fields[4] != "REG" {
            continue;
        }
        let Some(pid) = go_atoi(fields[1]) else { continue };
        let path = sqlite_database_path(&fields[8..].join(" "));
        if path.is_empty() {
            continue;
        }
        if !seen.insert((fields[1].to_string(), path.clone())) {
            continue;
        }
        candidates.push(FileCandidate { engine: Engine::Sqlite, pid, command: fields[0].into(), path });
    }
    candidates
}

/// Go's `sqliteDatabasePath`: the database an open file points at, or empty.
fn sqlite_database_path(name: &str) -> String {
    let mut name = name;
    for sidecar in ["-wal", "-shm", "-journal"] {
        name = name.strip_suffix(sidecar).unwrap_or(name);
    }
    if SQLITE_FILE_SUFFIXES.iter().any(|s| name.ends_with(s)) { name.to_string() } else { String::new() }
}
