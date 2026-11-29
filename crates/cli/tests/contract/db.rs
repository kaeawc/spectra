//! `db/` and `storage-db-check/`: `spectra db` discovery on recorded `lsof`/`netstat` answers
//! and connection env vars, every inspection subcommand on a canned postgres catalog
//! (`conn.json`, which Go's fake connector replays too) and on the shared SQLite fixture tree
//! (`db-sqlite-fixture/root`, the working directory of the cases that set `root`), and
//! `spectra storage db-check` on the same fixtures.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use spectra_base::fs::{Fs, OsFs, RootedFs};
use spectra_base::hostos::Kind;
use spectra_cli::Ctx;
use spectra_contract::Case;
use spectra_store::dbinspect::{self, Conn, Connector, Engine, Error, Rows, SqlitePaths, Value};

use super::{assert_case, ctx, run};

#[derive(Deserialize)]
struct DbInput {
    args: Vec<String>,
    #[serde(default)]
    root: bool,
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
    rows: Vec<Vec<BTreeMap<String, Box<serde_json::value::RawValue>>>>,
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

fn cell(c: &BTreeMap<String, Box<serde_json::value::RawValue>>) -> Value {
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

fn db_ctx(case: &Case, input: &DbInput) -> Ctx {
    let conn: Option<ConnJson> = OsFs
        .read(&case.dir.join("conn.json"))
        .ok()
        .map(|raw| serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}/conn.json: {e}", case.dir.display())));
    let root = fixture_root();
    let mut c = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
        db: Arc::new(FixtureConnector { conn, root: root.clone() }),
        ..ctx(case, Kind::Darwin, "test")
    };
    if input.root {
        c.fs = Arc::new(RootedFs::new(root));
    }
    c
}

fn replay(kind: &str, want: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), want, "{kind}: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: DbInput = case.input();
            let (code, out, err) = run(&db_ctx(case, &input), &input.args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

#[test]
fn db_matches_go_through_dispatch() {
    replay("db", 72);
}

#[test]
fn storage_db_check_matches_go_through_dispatch() {
    replay("storage-db-check", 11);
}
