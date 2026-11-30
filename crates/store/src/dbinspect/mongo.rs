//! Go's `mongo.go`: document-database concepts mapped onto the relational reports. Databases
//! play schemas, collections play tables and index key specifications play index
//! definitions. Every command issued is a read: buildInfo, listDatabases, dbStats,
//! serverStatus, listCollections, listIndexes, collStats and a bounded find.

use std::collections::BTreeMap;

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

use super::value::rfc3339_nano_utc;
use super::{
    Cell, Engine, Error, Index, Options, Overview, RelationsReport, SampleReport, SchemaReport, SchemaSummary, StatsReport, Table,
    TableStats, go_quote,
};

/// Bounds the per-database fan-out when the DSN names no database.
const MAX_DATABASES: usize = 25;

/// One BSON value, as the Go driver decodes it into `bson.M`.
#[derive(Clone, Debug, PartialEq)]
pub enum Bson {
    Null,
    Bool(bool),
    Int32(i32),
    Int64(i64),
    Double(f64),
    String(String),
    ObjectId([u8; 12]),
    /// Milliseconds since the Unix epoch.
    DateTime(i64),
    Binary {
        subtype: u8,
        data: Vec<u8>,
    },
    Timestamp {
        t: u32,
        i: u32,
    },
    Regex {
        pattern: String,
        options: String,
    },
    /// The decimal's canonical string.
    Decimal128(String),
    JavaScript(String),
    Symbol(String),
    CodeWithScope {
        code: String,
        scope: Doc,
    },
    DbPointer {
        db: String,
        id: [u8; 12],
    },
    /// Undefined, MinKey and MaxKey: empty structs in Go.
    Empty,
    Doc(Doc),
    Array(Vec<Bson>),
}

/// A BSON document: its fields in wire order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Doc(pub Vec<(String, Bson)>);

impl Doc {
    /// The field Go's `bson.M` keeps: the last one of the name.
    pub fn get(&self, key: &str) -> Option<&Bson> {
        self.0.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// A one-field command document (`{buildInfo: 1}`).
    pub fn command(name: &str, value: Bson) -> Doc {
        Doc(vec![(name.to_string(), value)])
    }

    fn str(&self, key: &str) -> String {
        match self.get(key) {
            Some(Bson::String(s)) => s.clone(),
            _ => String::new(),
        }
    }

    /// Go's map view: the fields by name, the last of a name winning.
    fn as_map(&self) -> BTreeMap<&str, &Bson> {
        self.0.iter().map(|(k, v)| (k.as_str(), v)).collect()
    }
}

impl Serialize for Doc {
    /// Go's `json.Marshal` of the normalized `map[string]any`: keys sorted.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let m = self.as_map();
        let mut map = s.serialize_map(Some(m.len()))?;
        for (k, v) in m {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Go's `base64.StdEncoding`, as `json.Marshal` writes a `[]byte`.
pub(crate) fn base64_std(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// A BSON datetime as Go's `time.Time` in UTC.
fn datetime(ms: i64) -> Option<jiff::Timestamp> {
    jiff::Timestamp::from_millisecond(ms).ok()
}

macro_rules! go_struct {
    ($s:expr, $($k:literal => $v:expr),+) => {{
        let mut map = $s.serialize_map(None)?;
        $(map.serialize_entry($k, $v)?;)+
        map.end()
    }};
}

impl Serialize for Bson {
    /// Go's `json.Marshal` of the decoded driver value.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Bson::Null => s.serialize_unit(),
            Bson::Bool(b) => s.serialize_bool(*b),
            Bson::Int32(n) => s.serialize_i32(*n),
            Bson::Int64(n) => s.serialize_i64(*n),
            Bson::Double(f) => s.serialize_f64(*f),
            Bson::String(v) | Bson::Decimal128(v) | Bson::JavaScript(v) | Bson::Symbol(v) => s.serialize_str(v),
            Bson::ObjectId(id) => s.serialize_str(&hex(id)),
            Bson::DateTime(ms) => match datetime(*ms) {
                Some(t) => s.serialize_str(&rfc3339_nano_utc(t)),
                None => Err(serde::ser::Error::custom("Time.MarshalJSON: year outside of range [0,9999]")),
            },
            Bson::Binary { subtype, data } => go_struct!(s, "Subtype" => subtype, "Data" => &base64_std(data)),
            Bson::Timestamp { t, i } => go_struct!(s, "T" => t, "I" => i),
            Bson::Regex { pattern, options } => go_struct!(s, "Pattern" => pattern, "Options" => options),
            Bson::CodeWithScope { code, scope } => go_struct!(s, "Code" => code, "Scope" => scope),
            Bson::DbPointer { db, id } => go_struct!(s, "DB" => db, "Pointer" => &hex(id)),
            Bson::Empty => s.serialize_map(Some(0))?.end(),
            Bson::Doc(d) => d.serialize(s),
            Bson::Array(list) => {
                let mut seq = s.serialize_seq(Some(list.len()))?;
                for v in list {
                    seq.serialize_element(v)?;
                }
                seq.end()
            }
        }
    }
}

/// Go's `displayValue` of a decoded field: strings, bools, int32/int64 and float64 as they are,
/// everything else as its JSON.
pub fn display_bson(v: &Bson) -> Cell {
    match v {
        Bson::Null => Cell::Null,
        Bson::Bool(b) => Cell::Bool(*b),
        Bson::Int32(n) => Cell::Int(i64::from(*n)),
        Bson::Int64(n) => Cell::Int(*n),
        Bson::Double(f) => Cell::Float(*f),
        Bson::String(s) => Cell::Text(s.clone()),
        other => match spectra_base::gojson::to_vec(other) {
            Ok(raw) => Cell::Raw(String::from_utf8(raw).unwrap_or_default()),
            Err(_) => Cell::Text(go_v(other)),
        },
    }
}

/// Go's `%v` fallback when `json.Marshal` fails (a NaN or an out-of-range date inside a value).
fn go_v(v: &Bson) -> String {
    match v {
        Bson::Null => "<nil>".into(),
        Bson::Bool(b) => b.to_string(),
        Bson::Int32(n) => n.to_string(),
        Bson::Int64(n) => n.to_string(),
        Bson::Double(f) => super::value::format_g(*f),
        Bson::String(s) | Bson::Decimal128(s) | Bson::JavaScript(s) | Bson::Symbol(s) => s.clone(),
        Bson::DateTime(ms) => ms.to_string(),
        Bson::Doc(d) => {
            let parts: Vec<String> = d.as_map().into_iter().map(|(k, v)| format!("{k}:{}", go_v(v))).collect();
            format!("map[{}]", parts.join(" "))
        }
        Bson::Array(list) => format!("[{}]", list.iter().map(go_v).collect::<Vec<_>>().join(" ")),
        other => format!("{other:?}"),
    }
}

/// Go's `mongoInt64`: the numeric BSON types folded into int64.
pub(crate) fn mongo_int64(v: Option<&Bson>) -> i64 {
    match v {
        Some(Bson::Int32(n)) => i64::from(*n),
        Some(Bson::Int64(n)) => *n,
        // Go's int64(float64) truncates toward zero; out of range it is implementation-defined.
        #[allow(clippy::cast_possible_truncation)]
        Some(Bson::Double(f)) => *f as i64,
        _ => 0,
    }
}

/// The subset of a MongoDB client the inspector needs (Go's `MongoRunner`). Disconnecting is
/// dropping.
pub trait MongoRunner {
    /// Runs one database command and returns its reply document.
    fn run_command(&mut self, db: &str, cmd: &Doc) -> Result<Doc, String>;
    fn list_database_names(&mut self) -> Result<Vec<String>, String>;
    fn list_collections(&mut self, db: &str) -> Result<Vec<Doc>, String>;
    fn list_indexes(&mut self, db: &str, coll: &str) -> Result<Vec<Doc>, String>;
    fn find(&mut self, db: &str, coll: &str, limit: i64) -> Result<Vec<Doc>, String>;
}

/// Go's `mongoDatabaseFromDSN`: the database in the URI path, or empty.
pub(crate) fn database_from_dsn(dsn: &str) -> String {
    match super::url::parse(dsn) {
        Some(u) => u.path.strip_prefix('/').unwrap_or(&u.path).to_string(),
        None => String::new(),
    }
}

fn err(context: &str, e: impl std::fmt::Display) -> Error {
    Error::Msg(format!("dbinspect: {context}: {e}"))
}

/// Go's `mongoDatabases`: the schema filter, else the DSN's database, else every listable
/// database (capped).
fn databases(client: &mut dyn MongoRunner, dsn: &str, schema: &str) -> Result<Vec<String>, Error> {
    if !schema.is_empty() {
        return Ok(vec![schema.to_string()]);
    }
    let db = database_from_dsn(dsn);
    if !db.is_empty() {
        return Ok(vec![db]);
    }
    let mut names = client.list_database_names().map_err(|e| err("mongo list databases", e))?;
    names.truncate(MAX_DATABASES);
    Ok(names)
}

/// Go's `mongoOverview`.
pub(crate) fn overview(client: &mut dyn MongoRunner, dsn: &str) -> Result<Overview, Error> {
    let mut out = Overview { engine: Engine::Mongo, database: database_from_dsn(dsn), ..Overview::default() };
    if let Ok(info) = client.run_command("admin", &Doc::command("buildInfo", Bson::Int32(1))) {
        out.server_version = info.str("version");
    }
    if let Ok(status) = client.run_command("admin", &Doc::command("serverStatus", Bson::Int32(1)))
        && let Some(Bson::Doc(conns)) = status.get("connections")
    {
        out.connections = mongo_int64(conns.get("current"));
        out.max_connections = out.connections + mongo_int64(conns.get("available"));
    }
    for db in databases(client, dsn, "")? {
        let stats =
            client.run_command(&db, &Doc::command("dbStats", Bson::Int32(1))).map_err(|e| err(&format!("mongo dbStats {db}"), e))?;
        out.size_bytes += mongo_int64(stats.get("dataSize")) + mongo_int64(stats.get("indexSize"));
        out.schemas.push(SchemaSummary { name: db, table_count: mongo_int64(stats.get("collections")) });
    }
    Ok(out)
}

/// Go's `mongoSchema`.
pub(crate) fn schema(client: &mut dyn MongoRunner, dsn: &str, schema: &str) -> Result<SchemaReport, Error> {
    let mut tables = Vec::new();
    for db in databases(client, dsn, schema)? {
        tables.extend(collections(client, &db)?);
    }
    Ok(SchemaReport { engine: Engine::Mongo, tables: (!tables.is_empty()).then_some(tables) })
}

fn user_collection(spec: &Doc) -> Option<String> {
    let name = spec.str("name");
    (!name.is_empty() && !name.starts_with("system.")).then_some(name)
}

fn collections(client: &mut dyn MongoRunner, db: &str) -> Result<Vec<Table>, Error> {
    let specs = client.list_collections(db).map_err(|e| err(&format!("mongo list collections {db}"), e))?;
    let mut out = Vec::new();
    for spec in &specs {
        let Some(name) = user_collection(spec) else { continue };
        let mut kind = spec.str("type");
        if kind.is_empty() {
            kind = "collection".into();
        }
        let mut t = Table { schema: db.to_string(), name, kind, ..Table::default() };
        if t.kind == "collection" {
            let indexes = client.list_indexes(db, &t.name).map_err(|e| err(&format!("mongo list indexes {db}.{}", t.name), e))?;
            t.indexes = mongo_indexes(&indexes);
        }
        out.push(t);
    }
    out.sort_by(|a, b| a.schema.cmp(&b.schema).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

/// Go's `mongoIndexes`: the key specification's JSON is the definition.
pub(crate) fn mongo_indexes(specs: &[Doc]) -> Vec<Index> {
    specs
        .iter()
        .map(|spec| {
            let name = spec.str("name");
            let definition = match spec.get("key") {
                None => "null".into(),
                Some(k) => spectra_base::gojson::to_vec(k).map(|b| String::from_utf8(b).unwrap_or_default()).unwrap_or_default(),
            };
            Index { primary: name == "_id_", unique: matches!(spec.get("unique"), Some(Bson::Bool(true))), name, definition }
        })
        .collect()
}

/// Go's `mongoRelations`: MongoDB has no foreign keys.
pub(crate) fn relations() -> RelationsReport {
    RelationsReport { engine: Engine::Mongo, foreign_keys: None }
}

/// Go's `mongoStats`: per-collection metadata estimates, largest first (stable).
pub(crate) fn stats(client: &mut dyn MongoRunner, dsn: &str, schema: &str) -> Result<StatsReport, Error> {
    let mut tables = Vec::new();
    for db in databases(client, dsn, schema)? {
        let specs = client.list_collections(&db).map_err(|e| err(&format!("mongo list collections {db}"), e))?;
        for spec in &specs {
            let Some(name) = user_collection(spec) else { continue };
            if spec.str("type") == "view" {
                continue;
            }
            let mut row = TableStats { schema: db.clone(), name: name.clone(), ..TableStats::default() };
            if let Ok(stats) = client.run_command(&db, &Doc::command("collStats", Bson::String(name))) {
                row.live_rows = mongo_int64(stats.get("count"));
                row.total_bytes = mongo_int64(stats.get("storageSize")) + mongo_int64(stats.get("totalIndexSize"));
            }
            tables.push(row);
        }
    }
    // Stable, as Go's sort.SliceStable.
    tables.sort_by_key(|t| std::cmp::Reverse(t.total_bytes));
    Ok(StatsReport { engine: Engine::Mongo, tables: (!tables.is_empty()).then_some(tables) })
}

/// Go's `mongoSample`; `limit` is already bounded.
pub(crate) fn sample(client: &mut dyn MongoRunner, dsn: &str, table: &str, limit: i64) -> Result<SampleReport, Error> {
    let mut out = SampleReport { engine: Engine::Mongo, limit, ..SampleReport::default() };
    let (db, coll) = resolve_collection(client, dsn, table)?;
    let docs = client.find(&db, &coll, limit).map_err(|e| err(&format!("sample {db}.{coll}"), e))?;
    out.schema = db;
    out.table = coll;
    let (columns, rows) = docs_to_rows(&docs);
    out.columns = Some(columns);
    out.rows = Some(rows);
    Ok(out)
}

/// Go's `resolveMongoCollection`: `db.collection` or `collection` (the DSN's database), checked
/// against the catalog.
fn resolve_collection(client: &mut dyn MongoRunner, dsn: &str, table: &str) -> Result<(String, String), Error> {
    let (db, name) = match table.split_once('.') {
        Some((d, c)) => (d.to_string(), c.to_string()),
        None => (database_from_dsn(dsn), table.to_string()),
    };
    if db.is_empty() {
        return Err(Error::Msg(format!(
            "dbinspect: collection {} needs a database: use db.collection or a DSN with a database",
            go_quote(table)
        )));
    }
    let specs = client.list_collections(&db).map_err(|e| err(&format!("resolve collection {}", go_quote(table)), e))?;
    if specs.iter().any(|s| s.str("name") == name) {
        return Ok((db, name));
    }
    Err(Error::Msg(format!("dbinspect: collection {} not found", go_quote(table))))
}

/// Go's `mongoDocsToRows`: columns are the sorted union of top-level fields (`_id` first) and
/// fields a document lacks stay null.
pub(crate) fn docs_to_rows(docs: &[Doc]) -> (Vec<String>, Vec<Vec<Cell>>) {
    let maps: Vec<BTreeMap<&str, &Bson>> = docs.iter().map(Doc::as_map).collect();
    let mut fields: Vec<&str> = maps.iter().flat_map(|m| m.keys().copied()).collect();
    fields.sort_unstable();
    fields.dedup();
    let has_id = fields.contains(&"_id");
    let mut columns: Vec<String> = Vec::with_capacity(fields.len());
    if has_id {
        columns.push("_id".into());
    }
    columns.extend(fields.into_iter().filter(|f| *f != "_id").map(String::from));
    let rows = maps.iter().map(|m| columns.iter().map(|c| m.get(c.as_str()).map_or(Cell::Null, |v| display_bson(v))).collect()).collect();
    (columns, rows)
}

/// Go's `withMongo`.
pub(crate) fn with_mongo<T>(
    c: &dyn super::Connector,
    dsn: &str,
    o: &Options,
    f: impl FnOnce(&mut dyn MongoRunner) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut client = c.connect_mongo(dsn, super::timeout(o))?;
    f(client.as_mut())
}
