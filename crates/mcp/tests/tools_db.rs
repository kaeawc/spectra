//! Replays the `tool-db-*` cases of `contract/cases/mcp/` (`internal/mcp/contract_db_cases_test.go`):
//! the `db` tool's discovery on recorded `lsof` and `netstat` answers and connection variables,
//! and its inspections on the canned postgres catalog of `conn.json` (the file the CLI's db cases
//! replay too) and on the SQLite fixture tree the CLI's cases share
//! (`db-sqlite-fixture/root`, which the recorder makes its working directory for the cases that
//! set `root`, so DSN paths are relative). The engines without a Rust client answer that they
//! are not yet ported.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{Input, assert_case, fixture_ctx, tool_cases};
use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::hostos::Kind;
use spectra_cli::api::Ctx;
use spectra_contract::Case;
use spectra_mcp::CallCtx;
use spectra_store::dbinspect::{self, Conn, Connector, Engine, Error, Rows, SqlitePaths, Value};

#[derive(Default, Deserialize)]
struct Host {
    #[serde(default)]
    env: BTreeMap<String, String>,
}

#[derive(Clone, Deserialize)]
struct ConnJson {
    #[serde(default)]
    connect_error: String,
    #[serde(default)]
    queries: Option<Vec<Answer>>,
}

#[derive(Clone, Deserialize)]
struct Answer {
    #[serde(rename = "match")]
    pattern: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    columns: Vec<String>,
    #[serde(default)]
    rows: Vec<Vec<BTreeMap<String, Box<RawValue>>>>,
    #[serde(default)]
    rows_error: String,
}

/// The cases' connector: `conn.json`'s canned server when there is one, else SQLite files under
/// the fixture root.
struct FixtureConnector {
    conn: Option<ConnJson>,
    root: PathBuf,
}

impl SqlitePaths for FixtureConnector {
    fn host_path(&self, path: &str) -> PathBuf {
        self.root.join(path)
    }
}

impl Connector for FixtureConnector {
    fn connect(&self, engine: Engine, dsn: &str, _timeout: Duration) -> Result<Box<dyn Conn>, Error> {
        match (&self.conn, engine) {
            (Some(c), _) if !c.connect_error.is_empty() => Err(Error::Msg(c.connect_error.clone())),
            (Some(c), _) => Ok(Box::new(FakeConn(c.queries.clone().unwrap_or_default()))),
            (None, Engine::Sqlite) => dbinspect::connect_sqlite(dsn, self),
            (None, e) => Err(Error::Msg(format!("no fixture server for {e}"))),
        }
    }
}

struct FakeConn(Vec<Answer>);

impl Conn for FakeConn {
    fn query(&mut self, sql: &str, _args: &[Value]) -> Result<Rows, String> {
        let Some(a) = self.0.iter().find(|a| sql.contains(&a.pattern)) else {
            return Err("fake: no canned result for the query".into());
        };
        if !a.error.is_empty() {
            return Err(a.error.clone());
        }
        let rows = a.rows.iter().map(|r| r.iter().map(cell).collect()).collect();
        let err = (!a.rows_error.is_empty()).then(|| a.rows_error.clone());
        Ok(Rows { columns: a.columns.clone(), rows, err })
    }
}

fn cell(c: &BTreeMap<String, Box<RawValue>>) -> Value {
    let (kind, raw) = c.iter().next().expect("a typed cell");
    let raw = raw.get();
    let text = || serde_json::from_str::<String>(raw).expect("string cell");
    match kind.as_str() {
        "null" => Value::Null,
        "text" => Value::Text(text()),
        "int" => Value::Int(raw.parse().expect("int cell")),
        "float" => Value::Float(raw.parse().expect("float cell")),
        "bool" => Value::Bool(raw == "true"),
        "bytes" => {
            let hex = text();
            Value::Bytes((0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect())
        }
        "time" => Value::Time(text().parse().expect("time cell")),
        "strings" => Value::Strings(serde_json::from_str(raw).expect("strings cell")),
        "json" => Value::Json(raw.to_string()),
        other => panic!("conn.json: unknown cell kind {other}"),
    }
}

fn fixture_root() -> PathBuf {
    spectra_contract::cases_dir().join("db-sqlite-fixture/root")
}

fn db_ctx(case: &Case) -> Ctx {
    let input: Input = case.input();
    let host: Host = input.host.map(|h| serde_json::from_value(h).expect("host")).unwrap_or_default();
    let conn: Option<ConnJson> = OsFs
        .read(&case.dir.join("conn.json"))
        .ok()
        .map(|raw| serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}/conn.json: {e}", case.dir.display())));
    Ctx { env: Arc::new(MapEnv(host.env)), db: Arc::new(FixtureConnector { conn, root: fixture_root() }), ..fixture_ctx(case, Kind::Linux) }
}

#[test]
fn db_tools_match_go() {
    let cases = tool_cases("db");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "tool-db-discover",
            "tool-db-discover-empty",
            "tool-db-discover-env-only",
            "tool-db-discover-netstat",
            "tool-db-pg",
            "tool-db-pg-connect-error",
            "tool-db-pg-empty",
            "tool-db-pg-overview-bare",
            "tool-db-pg-query-errors",
            "tool-db-pg-sample-errors",
            "tool-db-pg-sample-rows-error",
            "tool-db-sqlite"
        ]
    );
    for case in &cases {
        assert_case(case, spectra_mcp::tools::registry(db_ctx(case)));
    }
}

/// What a call to `db` answers with, as the tool error text (`None` for a result).
fn db_error(ctx: Ctx, args: &str) -> Option<String> {
    let reg = spectra_mcp::tools::registry(ctx);
    let raw = RawValue::from_string(args.to_string()).expect("arguments");
    let res = (reg.handler("db"))(&CallCtx::default(), Some(&raw));
    res.is_error.then(|| res.text())
}

/// The MySQL, MongoDB and Redis clients are not in the Rust build: every inspection that reaches
/// one says so (naming the operation and the engine) instead of dialing, and discovery, which
/// needs no client, still works.
#[test]
fn engines_without_a_rust_client_say_so() {
    let ctx = || Ctx::system("dev");
    for (dsn, engine) in [("mysql://u@h/db", "mysql"), ("redis://h", "redis"), ("mongodb://h", "mongodb"), ("u@tcp(h)/db", "mysql")] {
        for op in ["overview", "schema", "relations", "stats"] {
            let got = db_error(ctx(), &format!(r#"{{"operation":"{op}","dsn":"{dsn}"}}"#));
            assert_eq!(
                got.as_deref(),
                Some(
                    format!(
                        "spectra-mcp db {op} ({engine}): not yet ported to the Rust build; use the Go build of spectra-mcp for this tool"
                    )
                    .as_str()
                ),
                "{op} {dsn}"
            );
        }
        let got = db_error(ctx(), &format!(r#"{{"operation":"sample","dsn":"{dsn}","table":"t","confirm_sensitive":true}}"#));
        assert_eq!(
            got.as_deref(),
            Some(
                format!(
                    "spectra-mcp db sample ({engine}): not yet ported to the Rust build; use the Go build of spectra-mcp for this tool"
                )
                .as_str()
            ),
            "sample {dsn}"
        );
    }
}
