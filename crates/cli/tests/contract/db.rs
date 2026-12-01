//! `db/` and `storage-db-check/`: `spectra db` discovery on recorded `lsof`/`netstat` answers
//! and connection env vars, every inspection subcommand on a canned postgres or MySQL catalog
//! (`conn.json`, which Go's fake connector replays too), a canned Redis keyspace (`redis.json`)
//! and MongoDB deployment (`mongo.json`) that Go's fake runners replay, and on the shared SQLite
//! fixture tree
//! (`db-sqlite-fixture/root`, the working directory of the cases that set `root`), and
//! `spectra storage db-check` on the same fixtures.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs, RootedFs};
use spectra_base::hostos::Kind;
use spectra_cli::Ctx;
use spectra_contract::Case;
use spectra_store::dbinspect::{
    self, Bson, Conn, Connector, Doc, Engine, Error, MongoRunner, RedisRunner, RedisValue, Rows, SqlitePaths, Value, redact_dsn,
};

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
    redis: Option<RedisJson>,
    mongo: Option<MongoJson>,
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
            // The real connector parses the DSN before it dials, so a DSN the driver rejects
            // reports the same error; one it accepts has no server to reach.
            (None, Engine::MySql) => {
                let parsed = spectra_store::dbwire::mysql::driver_dsn(dsn).and_then(|d| {
                    spectra_store::dbwire::mysql::parse_dsn(&d)
                        .map_err(|_| format!("dbinspect: parse dsn {}: invalid DSN", redact_dsn(dsn)))
                });
                Err(Error::Msg(parsed.err().unwrap_or_else(|| "no fixture server for mysql".into())))
            }
            // The same for postgres: pgx parses the DSN before it dials.
            (None, Engine::Postgres | Engine::None) => {
                dbinspect::check_postgres_dsn(dsn, &MapEnv::default())?;
                Err(Error::Msg("no fixture server for postgres".into()))
            }
            (None, e) => Err(Error::Msg(format!("no fixture server for {e}"))),
        }
    }

    fn connect_redis(&self, dsn: &str, _timeout: Duration) -> Result<Box<dyn RedisRunner>, Error> {
        match &self.redis {
            Some(r) if !r.connect_error.is_empty() => Err(Error::Msg(r.connect_error.clone())),
            Some(r) => Ok(Box::new(FakeRedis(r.clone()))),
            // The real connector parses the URL before it dials.
            None => match spectra_store::dbwire::redis::parse_url(dsn) {
                Err(_) => Err(Error::Msg(format!("dbinspect: parse dsn {}: redis: invalid URL", redact_dsn(dsn)))),
                Ok(_) => Err(Error::Msg("no fixture server for redis".into())),
            },
        }
    }

    fn connect_mongo(&self, dsn: &str, _timeout: Duration) -> Result<Box<dyn MongoRunner>, Error> {
        match &self.mongo {
            Some(m) if !m.connect_error.is_empty() => Err(Error::Msg(m.connect_error.clone())),
            Some(m) => Ok(Box::new(FakeMongo(m.clone()))),
            // The real connector parses the URI before it dials.
            None => match spectra_store::dbwire::mongo::parse_uri(dsn) {
                Err(e) => Err(Error::Msg(format!("dbinspect: connect {}: error parsing uri: {e}", redact_dsn(dsn)))),
                Ok(_) => Err(Error::Msg("no fixture server for mongodb".into())),
            },
        }
    }
}

/// `redis.json` (Go's `ctDbRedis`).
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct RedisJson {
    connect_error: String,
    info: BTreeMap<String, String>,
    info_error: String,
    config: Option<BTreeMap<String, String>>,
    scans: Vec<RedisScan>,
    types: BTreeMap<String, String>,
    type_errors: BTreeMap<String, String>,
    ttls: BTreeMap<String, i64>,
    values: BTreeMap<String, RedisV>,
    value_errors: BTreeMap<String, String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct RedisScan {
    #[serde(rename = "match")]
    pattern: String,
    cursor: u64,
    keys: Vec<String>,
    next: u64,
    error: String,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct RedisV {
    text: Option<String>,
    list: Option<Vec<String>>,
    zset: Option<Vec<RedisZ>>,
    hash: Option<Vec<(String, String)>>,
    stream: Option<Vec<RedisMsg>>,
}

#[derive(Clone, Deserialize)]
struct RedisZ {
    score: f64,
    member: String,
}

#[derive(Clone, Deserialize)]
struct RedisMsg {
    id: String,
    values: Vec<(String, String)>,
}

struct FakeRedis(RedisJson);

impl RedisRunner for FakeRedis {
    fn info(&mut self, sections: &[&str]) -> Result<String, String> {
        if !self.0.info_error.is_empty() {
            return Err(self.0.info_error.clone());
        }
        self.0.info.get(&sections.join(" ")).cloned().ok_or_else(|| "fake: no canned INFO".into())
    }

    fn config_get(&mut self, param: &str) -> Result<BTreeMap<String, String>, String> {
        match &self.0.config {
            Some(c) if c.contains_key(param) => Ok(c.clone()),
            _ => Err("ERR unknown command 'CONFIG'".into()),
        }
    }

    fn scan(&mut self, cursor: u64, pattern: &str, _count: i64) -> Result<(Vec<String>, u64), String> {
        match self.0.scans.iter().find(|s| s.pattern == pattern && s.cursor == cursor) {
            Some(s) if !s.error.is_empty() => Err(s.error.clone()),
            Some(s) => Ok((s.keys.clone(), s.next)),
            None => Ok((Vec::new(), 0)),
        }
    }

    fn key_type(&mut self, key: &str) -> Result<String, String> {
        if let Some(e) = self.0.type_errors.get(key) {
            return Err(e.clone());
        }
        Ok(self.0.types.get(key).cloned().unwrap_or_else(|| "none".into()))
    }

    fn ttl_seconds(&mut self, key: &str) -> Result<i64, String> {
        Ok(self.0.ttls.get(key).copied().unwrap_or(-1))
    }

    fn read_value(&mut self, key: &str, key_type: &str, _limit: usize) -> Result<RedisValue, String> {
        if let Some(e) = self.0.value_errors.get(key) {
            return Err(e.clone());
        }
        let Some(v) = self.0.values.get(key) else { return Ok(RedisValue::Text(format!("({key_type} value not sampled)"))) };
        Ok(if let Some(t) = &v.text {
            RedisValue::Text(t.clone())
        } else if let Some(z) = &v.zset {
            RedisValue::ZSet(z.iter().map(|z| (z.score, z.member.clone())).collect())
        } else if let Some(h) = &v.hash {
            RedisValue::Hash(h.clone())
        } else if let Some(s) = &v.stream {
            RedisValue::Stream(s.iter().map(|m| (m.id.clone(), m.values.clone())).collect())
        } else {
            RedisValue::List(v.list.clone().unwrap_or_default())
        })
    }
}

/// `mongo.json` (Go's `ctDbMongo`).
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct MongoJson {
    connect_error: String,
    commands: Vec<MongoCmd>,
    databases: Option<Vec<String>>,
    databases_error: String,
    collections: BTreeMap<String, Vec<serde_json::Value>>,
    collection_errors: BTreeMap<String, String>,
    indexes: BTreeMap<String, Vec<serde_json::Value>>,
    index_errors: BTreeMap<String, String>,
    find: BTreeMap<String, Vec<serde_json::Value>>,
    find_errors: BTreeMap<String, String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct MongoCmd {
    db: String,
    name: String,
    arg: String,
    reply: Option<serde_json::Value>,
    error: String,
}

/// A canned document: JSON plus Go's tagged forms (`$oid`, `$date`, `$int32`, `$binary`,
/// `$decimal`); other integers are int64, numbers with a fraction or exponent float64.
fn bson(v: &serde_json::Value) -> Bson {
    use serde_json::Value as J;
    match v {
        J::Null => Bson::Null,
        J::Bool(b) => Bson::Bool(*b),
        J::Number(n) if n.is_i64() && !n.to_string().contains(['.', 'e', 'E']) => Bson::Int64(n.as_i64().unwrap_or_default()),
        J::Number(n) => Bson::Double(n.as_f64().unwrap_or_default()),
        J::String(s) => Bson::String(s.clone()),
        J::Array(a) => Bson::Array(a.iter().map(bson).collect()),
        J::Object(m) if m.len() == 1 => {
            let (k, v) = m.iter().next().expect("one field");
            let s = v.as_str().unwrap_or_default();
            match k.as_str() {
                "$oid" => {
                    let mut id = [0u8; 12];
                    for (i, b) in id.iter_mut().enumerate() {
                        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex oid");
                    }
                    Bson::ObjectId(id)
                }
                "$date" => Bson::DateTime(s.parse::<jiff::Timestamp>().expect("date").as_millisecond()),
                "$int32" => Bson::Int32(i32::try_from(v.as_i64().expect("int32")).expect("int32 range")),
                "$binary" => Bson::Binary {
                    subtype: 0,
                    data: (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect(),
                },
                "$decimal" => Bson::Decimal128(s.to_string()),
                _ => Bson::Doc(doc(v_object(m))),
            }
        }
        J::Object(m) => Bson::Doc(doc(v_object(m))),
    }
}

fn v_object(m: &serde_json::Map<String, serde_json::Value>) -> Vec<(&String, &serde_json::Value)> {
    m.iter().collect()
}

fn doc(fields: Vec<(&String, &serde_json::Value)>) -> Doc {
    Doc(fields.into_iter().map(|(k, v)| (k.clone(), bson(v))).collect())
}

fn docs(list: Option<&Vec<serde_json::Value>>) -> Vec<Doc> {
    list.map(|l| {
        l.iter()
            .map(|v| match bson(v) {
                Bson::Doc(d) => d,
                _ => panic!("mongo.json: {v} is not a document"),
            })
            .collect()
    })
    .unwrap_or_default()
}

struct FakeMongo(MongoJson);

impl MongoRunner for FakeMongo {
    fn run_command(&mut self, db: &str, cmd: &Doc) -> Result<Doc, String> {
        let (name, value) = cmd.0.first().ok_or("fake: bad command")?;
        let arg = if let Bson::String(s) = value { s.as_str() } else { "" };
        let Some(c) = self.0.commands.iter().find(|c| c.db == db && &c.name == name && c.arg == arg) else {
            return Err(format!("(CommandNotFound) no such command: '{name}'"));
        };
        if !c.error.is_empty() {
            return Err(c.error.clone());
        }
        Ok(docs(Some(&vec![c.reply.clone().unwrap_or_default()])).remove(0))
    }

    fn list_database_names(&mut self) -> Result<Vec<String>, String> {
        if !self.0.databases_error.is_empty() {
            return Err(self.0.databases_error.clone());
        }
        Ok(self.0.databases.clone().unwrap_or_default())
    }

    fn list_collections(&mut self, db: &str) -> Result<Vec<Doc>, String> {
        if let Some(e) = self.0.collection_errors.get(db) {
            return Err(e.clone());
        }
        Ok(docs(self.0.collections.get(db)))
    }

    fn list_indexes(&mut self, db: &str, coll: &str) -> Result<Vec<Doc>, String> {
        let key = format!("{db}.{coll}");
        if let Some(e) = self.0.index_errors.get(&key) {
            return Err(e.clone());
        }
        Ok(docs(self.0.indexes.get(&key)))
    }

    fn find(&mut self, db: &str, coll: &str, limit: i64) -> Result<Vec<Doc>, String> {
        let key = format!("{db}.{coll}");
        if let Some(e) = self.0.find_errors.get(&key) {
            return Err(e.clone());
        }
        let mut d = docs(self.0.find.get(&key));
        d.truncate(usize::try_from(limit).unwrap_or(0));
        Ok(d)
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
    let conn: Option<ConnJson> = fixture(case, "conn.json");
    let root = fixture_root();
    let mut c = Ctx {
        env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
        db: Arc::new(FixtureConnector { conn, redis: fixture(case, "redis.json"), mongo: fixture(case, "mongo.json"), root: root.clone() }),
        ..ctx(case, Kind::Darwin, "test")
    };
    if input.root {
        c.fs = Arc::new(RootedFs::new(root));
    }
    c
}

/// One of the case's canned servers, when it has that file.
fn fixture<T: serde::de::DeserializeOwned>(case: &Case, name: &str) -> Option<T> {
    OsFs.read(&case.dir.join(name))
        .ok()
        .map(|raw| serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}/{name}: {e}", case.dir.display())))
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
    replay("db", 197);
}

#[test]
fn storage_db_check_matches_go_through_dispatch() {
    replay("storage-db-check", 11);
}
