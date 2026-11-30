//! Ported from Go's `internal/dbinspect/redis_test.go`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::redis::{db_from_dsn, generalize_key_pattern, parse_info, parse_keyspace};
use super::*;

/// Go's `fakeRedis`: canned answers, with the TYPE calls counted and the disconnect seen.
#[derive(Clone, Default)]
struct FakeRedis {
    info: String,
    config: BTreeMap<String, String>,
    keys: Vec<String>,
    types: BTreeMap<String, String>,
    ttls: BTreeMap<String, i64>,
    values: BTreeMap<String, RedisValue>,
    type_calls: Arc<AtomicUsize>,
    disconnected: Arc<AtomicBool>,
}

/// One connected session of the fake; dropping it is Go's `Disconnect`.
struct Session(FakeRedis);

impl Drop for Session {
    fn drop(&mut self) {
        self.0.disconnected.store(true, Ordering::SeqCst);
    }
}

impl std::ops::Deref for Session {
    type Target = FakeRedis;
    fn deref(&self) -> &FakeRedis {
        &self.0
    }
}

impl std::ops::DerefMut for Session {
    fn deref_mut(&mut self) -> &mut FakeRedis {
        &mut self.0
    }
}

impl RedisRunner for Session {
    fn info(&mut self, _sections: &[&str]) -> Result<String, String> {
        Ok(self.info.clone())
    }

    fn config_get(&mut self, _param: &str) -> Result<BTreeMap<String, String>, String> {
        Ok(self.config.clone())
    }

    fn scan(&mut self, cursor: u64, pattern: &str, count: i64) -> Result<(Vec<String>, u64), String> {
        let prefix = pattern.strip_suffix('*').unwrap_or(pattern);
        let matched: Vec<String> = self.keys.iter().filter(|k| pattern == "*" || k.starts_with(prefix)).cloned().collect();
        let start = usize::try_from(cursor).unwrap_or(usize::MAX);
        if start >= matched.len() {
            return Ok((Vec::new(), 0));
        }
        let end = start + usize::try_from(count).unwrap_or(0);
        if end >= matched.len() {
            return Ok((matched[start..].to_vec(), 0));
        }
        Ok((matched[start..end].to_vec(), end as u64))
    }

    fn key_type(&mut self, key: &str) -> Result<String, String> {
        self.type_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.types.get(key).cloned().unwrap_or_else(|| "none".into()))
    }

    fn ttl_seconds(&mut self, key: &str) -> Result<i64, String> {
        Ok(self.ttls.get(key).copied().unwrap_or(-1))
    }

    fn read_value(&mut self, key: &str, _key_type: &str, _limit: usize) -> Result<RedisValue, String> {
        self.values.get(key).cloned().ok_or_else(|| format!("fakeRedis: no value for {key}"))
    }
}

/// Go's `redisOptions`: a connector whose redis seam hands out the fake.
struct RedisConnector(FakeRedis);

impl SqlitePaths for RedisConnector {
    fn host_path(&self, path: &str) -> PathBuf {
        PathBuf::from(path)
    }
}

impl Connector for RedisConnector {
    fn connect(&self, engine: Engine, _: &str, _: std::time::Duration) -> Result<Box<dyn Conn>, Error> {
        Err(Error::Msg(format!("no SQL connection for {engine}")))
    }

    fn connect_redis(&self, _: &str, _: std::time::Duration) -> Result<Box<dyn RedisRunner>, Error> {
        Ok(Box::new(Session(self.0.clone())))
    }
}

const INFO_FIXTURE: &str = "# Server
redis_version:7.4.1
role:master
# Clients
connected_clients:9
# Memory
used_memory:52428800
# Keyspace
db0:keys=120,expires=30,avg_ttl=60000
db2:keys=5,expires=0,avg_ttl=0";

fn strs(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn map<V: Clone>(pairs: &[(&str, V)]) -> BTreeMap<String, V> {
    pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()
}

#[test]
fn resolve_engine_redis() {
    for dsn in ["redis://:pw@cache.internal:6379/0", "rediss://cache.internal:6380"] {
        assert_eq!(resolve_engine(dsn, &Options::default()), Engine::Redis, "{dsn}");
    }
}

#[test]
fn redis_overview() {
    let f = FakeRedis { info: INFO_FIXTURE.into(), config: map(&[("maxclients", "10000".to_string())]), ..FakeRedis::default() };
    let disconnected = Arc::clone(&f.disconnected);
    let c = RedisConnector(f);
    let got = collect_overview(&c, "redis://cache:6379/2", &Options::default()).expect("overview");
    assert_eq!((got.engine, got.server_version.as_str(), got.database.as_str()), (Engine::Redis, "7.4.1", "db2"));
    assert!(!got.read_only_session, "master role misreported as a read-only replica");
    assert_eq!((got.size_bytes, got.connections, got.max_connections), (52_428_800, 9, 10000));
    assert_eq!(got.schemas.len(), 2);
    assert_eq!((got.schemas[0].name.as_str(), got.schemas[0].table_count), ("db0", 120));
    assert!(disconnected.load(Ordering::SeqCst), "client not disconnected");
}

#[test]
fn redis_overview_replica_and_valkey() {
    let info = "valkey_version:8.0.1\nredis_version:7.2.4\nrole:slave\nconnected_clients:99999999999\n";
    let c = RedisConnector(FakeRedis { info: info.into(), ..FakeRedis::default() });
    let got = collect_overview(&c, "redis://cache", &Options::default()).expect("overview");
    assert_eq!(got.server_version, "8.0.1 (valkey)");
    assert!(got.read_only_session, "replicas are read-only");
    assert_eq!(got.connections, i64::from(i32::MAX), "clamped to MaxInt32");
    assert_eq!(got.max_connections, 0);
    assert_eq!(got.database, "db0");
}

#[test]
fn generalizes_key_patterns() {
    for (input, want) in [
        ("session:1f9acd42e77b4a10", "session:*"),
        ("user:42:cart", "user:*:cart"),
        ("user:42:items:9", "user:*:items:*"),
        ("config", "config"),
        ("queue:emails", "queue:emails"),
        ("job:550e8400-e29b-41d4-a716-446655440000", "job:*"),
        // Beyond Go's table: a sign parses as an integer, short hex does not.
        ("n:-7", "n:*"),
        ("h:abc", "h:abc"),
        ("::", "::"),
    ] {
        assert_eq!(generalize_key_pattern(input), want, "{input}");
    }
}

#[test]
fn parses_info_and_keyspace() {
    let info = parse_info(INFO_FIXTURE);
    assert_eq!(info.get("redis_version").map(String::as_str), Some("7.4.1"));
    assert!(!info.keys().any(|k| k.starts_with('#')));
    let ks = parse_keyspace(&map(&[
        ("db10", "keys=3,expires=0".to_string()),
        ("db2", "keys=5".to_string()),
        ("dbx", "keys=1".to_string()),
        ("db1", "expires=0".to_string()),
    ]));
    let got: Vec<(&str, i64)> = ks.iter().map(|s| (s.name.as_str(), s.table_count)).collect();
    // Sorted by name as strings (db10 before db2), as Go's sort.Slice on Name.
    assert_eq!(got, [("db1", 0), ("db10", 3), ("db2", 5)]);
}

#[test]
fn db_from_dsn_reads_the_path() {
    for (dsn, want) in [
        ("redis://cache:6379/2", "db2"),
        ("redis://cache:6379", "db0"),
        ("redis://cache/x", "db0"),
        ("redis://cache:port/3", "db0"),
        ("rediss://:pw@cache/15", "db15"),
    ] {
        assert_eq!(db_from_dsn(dsn), want, "{dsn}");
    }
}

#[test]
fn redis_schema() {
    let f = FakeRedis {
        keys: strs(&["session:aa11bb22", "session:cc33dd44", "user:1:cart", "user:2:cart", "session:ee55ff66", "config"]),
        types: map(&[("session:aa11bb22", "hash".to_string()), ("user:1:cart", "list".to_string()), ("config", "string".to_string())]),
        ..FakeRedis::default()
    };
    let got = collect_schema(&RedisConnector(f), "redis://cache:6379", "", &Options::default()).expect("schema");
    let tables = got.tables.expect("tables");
    assert_eq!(tables.len(), 3, "{tables:?}");
    let top = &tables[0];
    assert_eq!((top.name.as_str(), top.estimated_rows, top.kind.as_str(), top.schema.as_str()), ("session:*", 3, "hash", "db0"));
    assert_eq!((tables[1].name.as_str(), tables[1].kind.as_str()), ("user:*:cart", "list"));
    assert_eq!((tables[2].name.as_str(), tables[2].kind.as_str()), ("config", "string"));
}

#[test]
fn redis_schema_of_an_empty_keyspace_is_an_empty_list() {
    let got = collect_schema(&RedisConnector(FakeRedis::default()), "redis://cache", "", &Options::default()).expect("schema");
    assert_eq!(got.tables, Some(Vec::new()), "Go's make([]Table, 0) encodes as []");
}

#[test]
fn redis_schema_bounds_type_probes() {
    let keys: Vec<String> = (0..60).map(|i| format!("k{i:02}")).collect();
    let f = FakeRedis { keys, ..FakeRedis::default() };
    let calls = Arc::clone(&f.type_calls);
    let got = collect_schema(&RedisConnector(f), "redis://cache", "", &Options::default()).expect("schema");
    assert_eq!(got.tables.expect("tables").len(), 60);
    assert_eq!(calls.load(Ordering::SeqCst), 50, "redisTypeProbeLimit");
}

#[test]
fn redis_stats() {
    let f = FakeRedis { info: INFO_FIXTURE.into(), ..FakeRedis::default() };
    let got = collect_stats(&RedisConnector(f), "redis://cache:6379", "", &Options::default()).expect("stats");
    let tables = got.tables.expect("tables");
    assert_eq!(tables.len(), 2);
    assert_eq!((tables[0].schema.as_str(), tables[0].name.as_str(), tables[0].live_rows), ("keyspace", "db0", 120));
}

#[test]
fn redis_relations_empty() {
    let got = collect_relations(&RedisConnector(FakeRedis::default()), "redis://cache:6379", "", &Options::default()).expect("relations");
    assert_eq!(got, RelationsReport { engine: Engine::Redis, foreign_keys: None });
}

#[test]
fn redis_sample_pattern() {
    let f = FakeRedis {
        keys: strs(&["session:a", "session:b"]),
        types: map(&[("session:a", "hash".to_string()), ("session:b", "hash".to_string())]),
        ttls: map(&[("session:a", 3600), ("session:b", -1)]),
        values: map(&[
            ("session:a", RedisValue::Hash(vec![("user".into(), "ada".into())])),
            ("session:b", RedisValue::Hash(vec![("user".into(), "lin".into())])),
        ]),
        ..FakeRedis::default()
    };
    let got = sample_table(&RedisConnector(f), "redis://cache:6379", "session:*", 0, &Options::default()).expect("sample");
    assert_eq!(got.columns.as_deref().map(|c| c.join(",")).as_deref(), Some("key,type,ttl_seconds,value"));
    assert_eq!(got.limit, 10);
    let r = got.rows.expect("rows");
    assert_eq!(r.len(), 2);
    assert_eq!(&r[0][..3], &[Cell::Text("session:a".into()), Cell::Text("hash".into()), Cell::Int(3600)]);
    assert_eq!(r[0][3], Cell::Raw(r#"[{"Key":"user","Value":"ada"}]"#.into()));
    assert_eq!(r[1][2], Cell::Null, "no-expiry TTL is null");
}

#[test]
fn redis_sample_value_errors_stay_in_the_row() {
    let f = FakeRedis { types: map(&[("k", "string".to_string())]), ..FakeRedis::default() };
    let got = sample_table(&RedisConnector(f), "redis://cache", "k", 5, &Options::default()).expect("sample");
    assert_eq!(got.rows.expect("rows")[0][3], Cell::Text("(error: fakeRedis: no value for k)".into()));
}

#[test]
fn redis_sample_missing_key() {
    let c = RedisConnector(FakeRedis::default());
    let e = sample_table(&c, "redis://cache:6379", "nope", 5, &Options::default()).expect_err("missing");
    assert_eq!(e.to_string(), "dbinspect: key \"nope\" not found");
    let e = sample_table(&c, "redis://cache:6379", "nope:*", 5, &Options::default()).expect_err("no match");
    assert_eq!(e.to_string(), "dbinspect: no keys match \"nope:*\"");
}

#[test]
fn redis_values_display_as_go_redis_json() {
    assert_eq!(RedisValue::Text("<x>".into()).display(), Cell::Text("<x>".into()));
    assert_eq!(RedisValue::List(vec!["a".into(), "<b>".into()]).display(), Cell::Raw(r#"["a","\u003cb\u003e"]"#.into()));
    assert_eq!(RedisValue::List(Vec::new()).display(), Cell::Raw("[]".into()));
    assert_eq!(
        RedisValue::ZSet(vec![(1.5, "a".into()), (1e21, "b".into())]).display(),
        Cell::Raw(r#"[{"Score":1.5,"Member":"a"},{"Score":1e+21,"Member":"b"}]"#.into())
    );
    assert_eq!(
        RedisValue::Stream(vec![("1-0".into(), vec![("z".into(), "1".into()), ("a".into(), "2".into())])]).display(),
        Cell::Raw(r#"[{"ID":"1-0","Values":{"a":"2","z":"1"},"MillisElapsedFromDelivery":0,"DeliveredCount":0}]"#.into())
    );
}
