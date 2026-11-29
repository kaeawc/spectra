//! Replays the `tool-db-*` cases of `contract/cases/mcp/` (`internal/mcp/contract_db_cases_test.go`):
//! the `db` tool's discovery on recorded `lsof` and `netstat` answers and connection variables,
//! and its inspections on the canned servers the CLI's db cases replay too: the postgres and
//! MySQL catalogs of `conn.json`, the Redis keyspace of `redis.json`, the MongoDB deployment of
//! `mongo.json`, and the SQLite fixture tree (`db-sqlite-fixture/root`, which the recorder makes
//! its working directory for the cases that set `root`, so DSN paths are relative). Nothing here
//! opens a socket.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::dbfake::{FixtureConnector, fixture, fixture_root};
use common::{Input, assert_case, fixture_ctx, tool_cases};
use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_cli::api::Ctx;
use spectra_contract::Case;
use spectra_mcp::CallCtx;
use spectra_store::dbinspect::{Conn, Connector, Engine, Error, SqlitePaths};

#[derive(Default, Deserialize)]
struct Host {
    #[serde(default)]
    env: BTreeMap<String, String>,
}

fn db_ctx(case: &Case) -> Ctx {
    let input: Input = case.input();
    let host: Host = input.host.map(|h| serde_json::from_value(h).expect("host")).unwrap_or_default();
    let connector = FixtureConnector {
        conn: fixture(case, "conn.json"),
        redis: fixture(case, "redis.json"),
        mongo: fixture(case, "mongo.json"),
        root: fixture_root(),
    };
    Ctx { env: Arc::new(MapEnv(host.env)), db: Arc::new(connector), ..fixture_ctx(case, Kind::Linux) }
}

#[test]
fn db_tools_match_go() {
    let cases = tool_cases("db");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, NAMES);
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

/// A connector with no client for any engine: what a build without one answers, and the proof
/// that the tool asks the connector instead of dialing by itself.
struct NoClients;

impl SqlitePaths for NoClients {
    fn host_path(&self, path: &str) -> std::path::PathBuf {
        path.into()
    }
}

impl Connector for NoClients {
    fn connect(&self, engine: Engine, _: &str, _: Duration) -> Result<Box<dyn Conn>, Error> {
        Err(Error::NotPorted(engine))
    }
}

/// An engine its connector has no client for answers that it is not yet ported, naming the
/// operation and the engine.
#[test]
fn an_engine_without_a_client_says_so() {
    let ctx = || Ctx { db: Arc::new(NoClients), ..Ctx::system("dev") };
    for (dsn, engine) in [("mysql://u@h/db", "mysql"), ("redis://h", "redis"), ("mongodb://h", "mongodb")] {
        for op in ["overview", "schema", "relations", "stats"] {
            let want =
                format!("spectra-mcp db {op} ({engine}): not yet ported to the Rust build; use the Go build of spectra-mcp for this tool");
            assert_eq!(db_error(ctx(), &format!(r#"{{"operation":"{op}","dsn":"{dsn}"}}"#)).as_deref(), Some(want.as_str()), "{op} {dsn}");
        }
        let want =
            format!("spectra-mcp db sample ({engine}): not yet ported to the Rust build; use the Go build of spectra-mcp for this tool");
        let args = format!(r#"{{"operation":"sample","dsn":"{dsn}","table":"t","confirm_sensitive":true}}"#);
        assert_eq!(db_error(ctx(), &args).as_deref(), Some(want.as_str()), "sample {dsn}");
    }
}

const NAMES: [&str; 29] = [
    "tool-db-discover",
    "tool-db-discover-empty",
    "tool-db-discover-env-only",
    "tool-db-discover-netstat",
    "tool-db-mongo",
    "tool-db-mongo-all-dbs",
    "tool-db-mongo-connect-error",
    "tool-db-mongo-errors",
    "tool-db-mongo-list-dbs-error",
    "tool-db-mongo-no-server-facts",
    "tool-db-mysql",
    "tool-db-mysql-connect-error",
    "tool-db-mysql-empty",
    "tool-db-mysql-query-errors",
    "tool-db-mysql-sample-schema",
    "tool-db-pg",
    "tool-db-pg-connect-error",
    "tool-db-pg-empty",
    "tool-db-pg-overview-bare",
    "tool-db-pg-query-errors",
    "tool-db-pg-sample-errors",
    "tool-db-pg-sample-rows-error",
    "tool-db-redis",
    "tool-db-redis-connect-error",
    "tool-db-redis-empty",
    "tool-db-redis-info-error",
    "tool-db-redis-key-errors",
    "tool-db-redis-valkey",
    "tool-db-sqlite",
];
