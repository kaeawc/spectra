//! Go's `redis.go`: a keyspace mapped onto the relational reports. Logical databases
//! (`db0`..`db15`) play schemas and generalized key patterns (`session:*`) play tables.
//! Everything issued is a read: INFO, CONFIG GET, SCAN (never KEYS), TYPE, TTL and bounded
//! per-type value reads.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    Cell, Engine, Error, Options, Overview, RelationsReport, SampleReport, SchemaReport, SchemaSummary, StatsReport, Table, TableStats,
    go_quote,
};

/// How many keys a schema scan samples.
const SCAN_KEY_LIMIT: usize = 1000;
/// The SCAN COUNT hint per round trip.
const SCAN_BATCH: i64 = 200;
/// TYPE calls while classifying patterns.
const TYPE_PROBE_LIMIT: usize = 50;
/// Elements read per sampled key.
pub(crate) const SAMPLE_ELEMENTS: usize = 10;

/// The subset of a Redis client the inspector needs (Go's `RedisRunner`). Disconnecting is
/// dropping.
pub trait RedisRunner {
    /// INFO, with the sections named (none is the default set).
    fn info(&mut self, sections: &[&str]) -> Result<String, String>;
    /// CONFIG GET as name/value pairs.
    fn config_get(&mut self, param: &str) -> Result<BTreeMap<String, String>, String>;
    /// One SCAN round trip: the keys and the next cursor.
    fn scan(&mut self, cursor: u64, pattern: &str, count: i64) -> Result<(Vec<String>, u64), String>;
    /// TYPE.
    fn key_type(&mut self, key: &str) -> Result<String, String>;
    /// TTL in seconds: -1 no expiry, -2 missing.
    fn ttl_seconds(&mut self, key: &str) -> Result<i64, String>;
    /// One key's value bounded by `limit` elements (or bytes for strings), read with the command
    /// for `key_type`.
    fn read_value(&mut self, key: &str, key_type: &str, limit: usize) -> Result<RedisValue, String>;
}

/// A value [`RedisRunner::read_value`] returns, shaped as go-redis hands it over.
#[derive(Clone, Debug, PartialEq)]
pub enum RedisValue {
    /// A string (GETRANGE) or the not-sampled note.
    Text(String),
    /// LRANGE or SRANDMEMBER.
    List(Vec<String>),
    /// ZRANGE WITHSCORES: (score, member).
    ZSet(Vec<(f64, String)>),
    /// HRANDFIELD WITHVALUES: (field, value).
    Hash(Vec<(String, String)>),
    /// XRANGE: (id, field/value pairs).
    Stream(Vec<(String, Vec<(String, String)>)>),
}

#[derive(Serialize)]
struct Z<'a> {
    #[serde(rename = "Score")]
    score: f64,
    #[serde(rename = "Member")]
    member: &'a str,
}

#[derive(Serialize)]
struct KeyValue<'a> {
    #[serde(rename = "Key")]
    key: &'a str,
    #[serde(rename = "Value")]
    value: &'a str,
}

#[derive(Serialize)]
struct XMessage<'a> {
    #[serde(rename = "ID")]
    id: &'a str,
    #[serde(rename = "Values")]
    values: BTreeMap<&'a str, &'a str>,
    /// Set only by XREADGROUP CLAIM, never by XRANGE, but always in go-redis's JSON.
    #[serde(rename = "MillisElapsedFromDelivery")]
    millis_elapsed_from_delivery: i64,
    #[serde(rename = "DeliveredCount")]
    delivered_count: i64,
}

impl RedisValue {
    /// Go's `displayValue` of the go-redis value: strings as they are, slices as their JSON.
    pub fn display(&self) -> Cell {
        let json = |v: &dyn erased::Ser| Cell::Raw(v.go_json());
        match self {
            RedisValue::Text(s) => Cell::Text(s.clone()),
            RedisValue::List(l) => json(l),
            RedisValue::ZSet(z) => json(&z.iter().map(|(score, member)| Z { score: *score, member }).collect::<Vec<_>>()),
            RedisValue::Hash(h) => json(&h.iter().map(|(key, value)| KeyValue { key, value }).collect::<Vec<_>>()),
            RedisValue::Stream(s) => json(
                &s.iter()
                    .map(|(id, values)| XMessage {
                        id,
                        values: values.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect(),
                        millis_elapsed_from_delivery: 0,
                        delivered_count: 0,
                    })
                    .collect::<Vec<_>>(),
            ),
        }
    }
}

mod erased {
    /// Go's `json.Marshal` of a value, as a string.
    pub trait Ser {
        fn go_json(&self) -> String;
    }

    impl<T: serde::Serialize> Ser for T {
        fn go_json(&self) -> String {
            String::from_utf8(spectra_base::gojson::to_vec(self).unwrap_or_default()).unwrap_or_default()
        }
    }
}

/// Go's `strconv.ParseInt(s, 10, 64)`: out-of-range values clamp, as Go returns them alongside
/// the range error; `Err` is a syntax error.
pub(crate) fn go_parse_int(s: &str) -> Result<i64, Option<i64>> {
    if let Ok(n) = s.parse::<i64>() {
        return Ok(n);
    }
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Some(if s.starts_with('-') { i64::MIN } else { i64::MAX }));
    }
    Err(None)
}

/// Go's `n, _ := strconv.ParseInt(...)`: the clamped value on overflow, zero on a syntax error.
fn parse_int_lenient(s: &str) -> i64 {
    match go_parse_int(s) {
        Ok(n) | Err(Some(n)) => n,
        Err(None) => 0,
    }
}

/// Go's `redisDBFromDSN`: the logical database a `redis://` URL selects.
pub(crate) fn db_from_dsn(dsn: &str) -> String {
    let Some(u) = super::url::parse(dsn) else { return "db0".into() };
    let n = u.path.strip_prefix('/').unwrap_or(&u.path);
    if !n.is_empty() && go_parse_int(n).is_ok() {
        return format!("db{n}");
    }
    "db0".into()
}

/// Go's `parseRedisInfo`: INFO flattened into key/value pairs without the `# Section` headers.
pub(crate) fn parse_info(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            out.insert(k.to_string(), v.to_string());
        }
    }
    out
}

/// Go's `parseRedisKeyspace`: `dbN:keys=K,...` entries, sorted by name.
pub(crate) fn parse_keyspace(info: &BTreeMap<String, String>) -> Vec<SchemaSummary> {
    info.iter()
        .filter(|(k, _)| k.strip_prefix("db").is_some_and(|n| go_parse_int(n).is_ok()))
        .map(|(k, v)| SchemaSummary { name: k.clone(), table_count: keyspace_keys(v) })
        .collect()
}

fn keyspace_keys(value: &str) -> i64 {
    for field in value.split(',') {
        if let Some(rest) = field.strip_prefix("keys=") {
            // Go's Atoi: int is 64-bit on the platforms spectra ships.
            return parse_int_lenient(rest);
        }
    }
    0
}

fn info_int64(info: &BTreeMap<String, String>, key: &str) -> i64 {
    info.get(key).map_or(0, |v| parse_int_lenient(v))
}

/// Go's `redisInfoInt`: clamped to [0, MaxInt32].
fn info_int(info: &BTreeMap<String, String>, key: &str) -> i64 {
    info_int64(info, key).clamp(0, i64::from(i32::MAX))
}

fn err(context: &str, e: impl std::fmt::Display) -> Error {
    Error::Msg(format!("dbinspect: {context}: {e}"))
}

/// Go's `redisOverview`.
pub(crate) fn overview(client: &mut dyn RedisRunner, dsn: &str) -> Result<Overview, Error> {
    let mut out = Overview { engine: Engine::Redis, database: db_from_dsn(dsn), ..Overview::default() };
    let text = client.info(&[]).map_err(|e| err("redis info", e))?;
    let info = parse_info(&text);
    out.server_version = info.get("redis_version").cloned().unwrap_or_default();
    if let Some(v) = info.get("valkey_version").filter(|v| !v.is_empty()) {
        out.server_version = format!("{v} (valkey)");
    }
    // Replicas are the one server-enforced read-only mode redis has.
    out.read_only_session = info.get("role").is_some_and(|r| r == "slave");
    out.size_bytes = info_int64(&info, "used_memory");
    out.connections = info_int(&info, "connected_clients");
    if let Ok(cfg) = client.config_get("maxclients") {
        out.max_connections = info_int(&cfg, "maxclients");
    }
    out.schemas = parse_keyspace(&info);
    Ok(out)
}

/// Go's `generalizeKeyPattern`: variable-looking `:` segments (numbers, long hex, UUIDs)
/// become `*`.
pub(crate) fn generalize_key_pattern(key: &str) -> String {
    key.split(':').map(|seg| if is_variable_segment(seg) { "*" } else { seg }).collect::<Vec<_>>().join(":")
}

fn is_variable_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if go_parse_int(seg).is_ok() {
        return true;
    }
    seg.chars().count() >= 8 && seg.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// Go's `redisSchema`.
pub(crate) fn schema(client: &mut dyn RedisRunner, dsn: &str) -> Result<SchemaReport, Error> {
    let db = db_from_dsn(dsn);
    let keys = scan_keys(client, "*", SCAN_KEY_LIMIT)?;
    Ok(SchemaReport { engine: Engine::Redis, tables: Some(pattern_tables(client, &db, &keys)) })
}

fn scan_keys(client: &mut dyn RedisRunner, pattern: &str, limit: usize) -> Result<Vec<String>, Error> {
    let mut keys = Vec::new();
    let mut cursor = 0;
    loop {
        let (batch, next) = client.scan(cursor, pattern, SCAN_BATCH).map_err(|e| err("redis scan", e))?;
        keys.extend(batch);
        cursor = next;
        if cursor == 0 || keys.len() >= limit {
            break;
        }
    }
    keys.truncate(limit);
    Ok(keys)
}

/// Go's `redisPatternTables`: keys bucketed into patterns, most keys first, each classified by
/// the TYPE of its first key (bounded probes).
fn pattern_tables(client: &mut dyn RedisRunner, db: &str, keys: &[String]) -> Vec<Table> {
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut exemplar: BTreeMap<String, &str> = BTreeMap::new();
    for key in keys {
        let p = generalize_key_pattern(key);
        *counts.entry(p.clone()).or_default() += 1;
        exemplar.entry(p).or_insert(key);
    }
    let mut patterns: Vec<(&String, i64)> = counts.iter().map(|(p, n)| (p, *n)).collect();
    patterns.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let mut tables = Vec::with_capacity(patterns.len());
    for (probes, (p, n)) in patterns.into_iter().enumerate() {
        let mut t = Table { schema: db.to_string(), name: p.clone(), estimated_rows: n, ..Table::default() };
        if probes < TYPE_PROBE_LIMIT
            && let Ok(kind) = client.key_type(exemplar[p])
        {
            t.kind = kind;
        }
        tables.push(t);
    }
    tables
}

/// Go's `redisRelations`: a keyspace has no foreign keys.
pub(crate) fn relations() -> RelationsReport {
    RelationsReport { engine: Engine::Redis, foreign_keys: None }
}

/// Go's `redisStats`: the per-database keyspace counters from INFO.
pub(crate) fn stats(client: &mut dyn RedisRunner) -> Result<StatsReport, Error> {
    let text = client.info(&["keyspace"]).map_err(|e| err("redis info keyspace", e))?;
    let tables: Vec<TableStats> = parse_keyspace(&parse_info(&text))
        .into_iter()
        .map(|s| TableStats { schema: "keyspace".into(), name: s.name, live_rows: s.table_count, ..TableStats::default() })
        .collect();
    Ok(StatsReport { engine: Engine::Redis, tables: (!tables.is_empty()).then_some(tables) })
}

/// Go's `redisSample`: up to `limit` keys matching a key or MATCH pattern, each value read
/// bounded per type.
pub(crate) fn sample(client: &mut dyn RedisRunner, dsn: &str, table: &str, limit: i64) -> Result<SampleReport, Error> {
    let mut out = SampleReport {
        engine: Engine::Redis,
        schema: db_from_dsn(dsn),
        table: table.to_string(),
        limit,
        columns: Some(["key", "type", "ttl_seconds", "value"].map(String::from).to_vec()),
        rows: None,
    };
    let keys = resolve_keys(client, table, usize::try_from(limit).unwrap_or(0))?;
    let rows: Vec<Vec<Cell>> = keys.iter().map(|k| sample_row(client, k)).collect();
    out.rows = (!rows.is_empty()).then_some(rows);
    Ok(out)
}

fn resolve_keys(client: &mut dyn RedisRunner, table: &str, limit: usize) -> Result<Vec<String>, Error> {
    if table.contains(['*', '?', '[']) {
        let keys = scan_keys(client, table, limit)?;
        if keys.is_empty() {
            return Err(Error::Msg(format!("dbinspect: no keys match {}", go_quote(table))));
        }
        return Ok(keys);
    }
    let kind = client.key_type(table).map_err(|e| err(&format!("resolve key {}", go_quote(table)), e))?;
    if kind == "none" {
        return Err(Error::Msg(format!("dbinspect: key {} not found", go_quote(table))));
    }
    Ok(vec![table.to_string()])
}

fn sample_row(client: &mut dyn RedisRunner, key: &str) -> Vec<Cell> {
    let kind = match client.key_type(key) {
        Ok(k) => k,
        Err(e) => return vec![Cell::Text(key.into()), Cell::Text(String::new()), Cell::Null, Cell::Text(format!("(error: {e})"))],
    };
    let ttl = match client.ttl_seconds(key) {
        Ok(t) if t >= 0 => Cell::Int(t),
        _ => Cell::Null,
    };
    match client.read_value(key, &kind, SAMPLE_ELEMENTS) {
        Ok(v) => vec![Cell::Text(key.into()), Cell::Text(kind), ttl, v.display()],
        Err(e) => vec![Cell::Text(key.into()), Cell::Text(kind), ttl, Cell::Text(format!("(error: {e})"))],
    }
}

/// Go's `withRedis` and the per-engine dispatch, for [`super::collect_overview`] and friends.
pub(crate) fn with_redis<T>(
    c: &dyn super::Connector,
    dsn: &str,
    o: &Options,
    f: impl FnOnce(&mut dyn RedisRunner) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut client = c.connect_redis(dsn, super::timeout(o))?;
    f(client.as_mut())
}
