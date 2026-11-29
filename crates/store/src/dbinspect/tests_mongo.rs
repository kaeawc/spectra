//! Ported from Go's `internal/dbinspect/mongo_test.go`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use super::mongo::{database_from_dsn, docs_to_rows, mongo_indexes};
use super::*;

/// Go's `fakeMongo`: canned replies keyed `<db>/<command>`, catalogs by database and
/// `db.coll`, with the find limit and the disconnect seen.
#[derive(Clone, Default)]
struct FakeMongo {
    commands: BTreeMap<String, Doc>,
    db_names: Vec<String>,
    collections: BTreeMap<String, Vec<Doc>>,
    indexes: BTreeMap<String, Vec<Doc>>,
    docs: BTreeMap<String, Vec<Doc>>,
    find_limit: Arc<AtomicI64>,
    disconnected: Arc<AtomicBool>,
}

/// One connected session; dropping it is Go's `Disconnect`.
struct Session(FakeMongo);

impl Drop for Session {
    fn drop(&mut self) {
        self.0.disconnected.store(true, Ordering::SeqCst);
    }
}

impl MongoRunner for Session {
    fn run_command(&mut self, db: &str, cmd: &Doc) -> Result<Doc, String> {
        let name = cmd.0.first().map(|(k, _)| k.as_str()).ok_or("fakeMongo: empty command")?;
        self.0.commands.get(&format!("{db}/{name}")).cloned().ok_or_else(|| format!("fakeMongo: no canned reply for {db}/{name}"))
    }

    fn list_database_names(&mut self) -> Result<Vec<String>, String> {
        Ok(self.0.db_names.clone())
    }

    fn list_collections(&mut self, db: &str) -> Result<Vec<Doc>, String> {
        Ok(self.0.collections.get(db).cloned().unwrap_or_default())
    }

    fn list_indexes(&mut self, db: &str, coll: &str) -> Result<Vec<Doc>, String> {
        Ok(self.0.indexes.get(&format!("{db}.{coll}")).cloned().unwrap_or_default())
    }

    fn find(&mut self, db: &str, coll: &str, limit: i64) -> Result<Vec<Doc>, String> {
        self.0.find_limit.store(limit, Ordering::SeqCst);
        Ok(self.0.docs.get(&format!("{db}.{coll}")).cloned().unwrap_or_default())
    }
}

/// Go's `mongoOptions`.
struct MongoConnector(FakeMongo);

impl SqlitePaths for MongoConnector {
    fn host_path(&self, path: &str) -> PathBuf {
        PathBuf::from(path)
    }
}

impl Connector for MongoConnector {
    fn connect(&self, engine: Engine, _: &str, _: std::time::Duration) -> Result<Box<dyn Conn>, Error> {
        Err(Error::Msg(format!("no SQL connection for {engine}")))
    }

    fn connect_mongo(&self, _: &str, _: std::time::Duration) -> Result<Box<dyn MongoRunner>, Error> {
        Ok(Box::new(Session(self.0.clone())))
    }
}

fn doc(fields: &[(&str, Bson)]) -> Doc {
    Doc(fields.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect())
}

fn s(v: &str) -> Bson {
    Bson::String(v.into())
}

fn spec(name: &str, kind: &str) -> Doc {
    doc(&[("name", s(name)), ("type", s(kind))])
}

fn map<V: Clone>(pairs: &[(&str, V)]) -> BTreeMap<String, V> {
    pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()
}

#[test]
fn resolve_engine_mongo() {
    for dsn in ["mongodb://app:pw@db.internal:27017/orders", "mongodb+srv://cluster0.example.mongodb.net/orders"] {
        assert_eq!(resolve_engine(dsn, &Options::default()), Engine::Mongo, "{dsn}");
    }
}

#[test]
fn mongo_database_from_dsn() {
    for (dsn, want) in [
        ("mongodb://app@db:27017/orders?readPreference=secondary", "orders"),
        ("mongodb+srv://cluster.example.net/analytics", "analytics"),
        ("mongodb://db:27017", ""),
    ] {
        assert_eq!(database_from_dsn(dsn), want, "{dsn}");
    }
}

#[test]
fn mongo_overview() {
    let f = FakeMongo {
        commands: map(&[
            ("admin/buildInfo", doc(&[("version", s("8.0.4"))])),
            (
                "admin/serverStatus",
                doc(&[("connections", Bson::Doc(doc(&[("current", Bson::Int32(12)), ("available", Bson::Int32(88))])))]),
            ),
            (
                "orders/dbStats",
                doc(&[("dataSize", Bson::Int64(4_096_000)), ("indexSize", Bson::Int64(1_024_000)), ("collections", Bson::Int32(6))]),
            ),
        ]),
        ..FakeMongo::default()
    };
    let disconnected = Arc::clone(&f.disconnected);
    let got = collect_overview(&MongoConnector(f), "mongodb://x/orders", &Options::default()).expect("overview");
    assert_eq!((got.engine, got.server_version.as_str(), got.database.as_str()), (Engine::Mongo, "8.0.4", "orders"));
    assert_eq!((got.connections, got.max_connections), (12, 100));
    assert_eq!(got.size_bytes, 5_120_000, "dataSize + indexSize");
    assert_eq!(got.schemas, vec![SchemaSummary { name: "orders".into(), table_count: 6 }]);
    assert!(disconnected.load(Ordering::SeqCst), "client not disconnected");
}

#[test]
fn mongo_overview_lists_databases_and_tolerates_missing_admin_replies() {
    let f = FakeMongo {
        db_names: (0..30).map(|i| format!("db{i:02}")).collect(),
        commands: (0..30).map(|i| (format!("db{i:02}/dbStats"), doc(&[("dataSize", Bson::Double(10.9))]))).collect(),
        ..FakeMongo::default()
    };
    let got = collect_overview(&MongoConnector(f), "mongodb://x", &Options::default()).expect("overview");
    assert_eq!(got.server_version, "");
    assert_eq!(got.schemas.len(), 25, "maxMongoDatabases");
    assert_eq!(got.size_bytes, 250, "float64 sizes truncate");
}

#[test]
fn mongo_overview_db_stats_error() {
    let e = collect_overview(&MongoConnector(FakeMongo::default()), "mongodb://x/orders", &Options::default()).expect_err("dbStats");
    assert_eq!(e.to_string(), "dbinspect: mongo dbStats orders: fakeMongo: no canned reply for orders/dbStats");
}

#[test]
fn mongo_schema() {
    let f = FakeMongo {
        collections: map(&[(
            "orders",
            vec![spec("invoices", "collection"), spec("billing_view", "view"), spec("system.views", "collection")],
        )]),
        indexes: map(&[(
            "orders.invoices",
            vec![
                doc(&[("name", s("_id_")), ("key", Bson::Doc(doc(&[("_id", Bson::Int32(1))])))]),
                doc(&[("name", s("customer_1")), ("key", Bson::Doc(doc(&[("customer", Bson::Int32(1))]))), ("unique", Bson::Bool(true))]),
            ],
        )]),
        ..FakeMongo::default()
    };
    let got = collect_schema(&MongoConnector(f), "mongodb://x/orders", "", &Options::default()).expect("schema");
    let tables = got.tables.expect("tables");
    assert_eq!(tables.len(), 2, "system.* skipped: {tables:?}");
    let view = &tables[0];
    assert_eq!((view.name.as_str(), view.kind.as_str(), view.indexes.len()), ("billing_view", "view", 0));
    let coll = &tables[1];
    assert_eq!((coll.kind.as_str(), coll.indexes.len()), ("collection", 2));
    assert!(coll.indexes[0].primary && coll.indexes[0].name == "_id_", "{:?}", coll.indexes[0]);
    assert!(coll.indexes[1].unique && coll.indexes[1].definition.contains(r#""customer":1"#), "{:?}", coll.indexes[1]);
}

#[test]
fn mongo_index_definitions_are_go_map_json() {
    let got = mongo_indexes(&[
        doc(&[("name", s("ab")), ("key", Bson::Doc(doc(&[("b", Bson::Int32(-1)), ("a", s("text"))])))]),
        doc(&[("name", s("nokey"))]),
    ]);
    // Go decodes the key into a map, so json.Marshal sorts it; a missing key marshals as null.
    assert_eq!(got[0].definition, r#"{"a":"text","b":-1}"#);
    assert_eq!(got[1].definition, "null");
    assert!(!got[0].unique && !got[0].primary);
}

#[test]
fn mongo_relations_empty() {
    let got = collect_relations(&MongoConnector(FakeMongo::default()), "mongodb://x/orders", "", &Options::default()).expect("relations");
    assert_eq!(got, RelationsReport { engine: Engine::Mongo, foreign_keys: None });
}

#[test]
fn mongo_stats() {
    let f = FakeMongo {
        collections: map(&[("orders", vec![spec("invoices", "collection"), spec("events", "collection"), spec("billing_view", "view")])]),
        commands: map(&[(
            "orders/collStats",
            doc(&[("count", Bson::Int64(1500)), ("storageSize", Bson::Int64(2_048_000)), ("totalIndexSize", Bson::Int64(512_000))]),
        )]),
        ..FakeMongo::default()
    };
    let got = collect_stats(&MongoConnector(f), "mongodb://x/orders", "", &Options::default()).expect("stats");
    let tables = got.tables.expect("tables");
    assert_eq!(tables.len(), 2, "views skipped");
    assert_eq!((tables[0].live_rows, tables[0].total_bytes), (1500, 2_560_000));
}

#[test]
fn mongo_sample() {
    let f = FakeMongo {
        collections: map(&[("orders", vec![spec("invoices", "collection")])]),
        docs: map(&[(
            "orders.invoices",
            vec![
                doc(&[("_id", s("a1")), ("total", Bson::Int64(42)), ("customer", s("ada"))]),
                doc(&[("_id", s("a2")), ("customer", s("lin")), ("flagged", Bson::Bool(true))]),
            ],
        )]),
        ..FakeMongo::default()
    };
    let find_limit = Arc::clone(&f.find_limit);
    let got = sample_table(&MongoConnector(f), "mongodb://x", "orders.invoices", 0, &Options::default()).expect("sample");
    assert_eq!((got.schema.as_str(), got.table.as_str(), got.limit), ("orders", "invoices", 10));
    assert_eq!(find_limit.load(Ordering::SeqCst), 10);
    assert_eq!(got.columns, Some(vec!["_id".into(), "customer".into(), "flagged".into(), "total".into()]), "_id first, rest sorted");
    let r = got.rows.expect("rows");
    assert_eq!((&r[0][3], &r[0][2]), (&Cell::Int(42), &Cell::Null), "row 0 misaligned");
    assert_eq!((&r[1][1], &r[1][3]), (&Cell::Text("lin".into()), &Cell::Null), "row 1 misaligned");
}

#[test]
fn mongo_sample_of_no_documents_is_empty_lists() {
    let f = FakeMongo { collections: map(&[("orders", vec![spec("invoices", "collection")])]), ..FakeMongo::default() };
    let got = sample_table(&MongoConnector(f), "mongodb://x/orders", "invoices", 3, &Options::default()).expect("sample");
    assert_eq!((got.columns, got.rows), (Some(Vec::new()), Some(Vec::new())), "Go's make() slices encode as []");
}

#[test]
fn mongo_sample_errors() {
    let c = MongoConnector(FakeMongo { collections: map(&[("orders", Vec::new())]), ..FakeMongo::default() });
    let e = sample_table(&c, "mongodb://x", "invoices", 5, &Options::default()).expect_err("no database");
    assert_eq!(e.to_string(), "dbinspect: collection \"invoices\" needs a database: use db.collection or a DSN with a database");
    let e = sample_table(&c, "mongodb://x/orders", "invoices", 5, &Options::default()).expect_err("not found");
    assert_eq!(e.to_string(), "dbinspect: collection \"invoices\" not found");
}

/// Go's `TestNormalizeMongoValue`, as what it protects: nested documents and arrays reach
/// reports as plain maps and lists (sorted-key JSON), never as driver types.
#[test]
fn nested_values_display_as_plain_json() {
    let nested = Bson::Doc(doc(&[("z", Bson::Int32(2)), ("a", Bson::Array(vec![Bson::Doc(doc(&[("b", Bson::Int32(1))]))]))]));
    assert_eq!(display_bson(&nested), Cell::Raw(r#"{"a":[{"b":1}],"z":2}"#.into()));
    let (cols, rows) = docs_to_rows(&[doc(&[("nested", nested)])]);
    assert_eq!(cols, ["nested"]);
    assert_eq!(rows[0][0], Cell::Raw(r#"{"a":[{"b":1}],"z":2}"#.into()));
}

#[test]
fn driver_types_display_as_their_go_json() {
    let raw = |v: Bson| display_bson(&v);
    assert_eq!(raw(Bson::ObjectId([0x65, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01])), Cell::Raw(r#""650f00000000000000000001""#.into()));
    assert_eq!(raw(Bson::DateTime(1_704_067_200_123)), Cell::Raw(r#""2024-01-01T00:00:00.123Z""#.into()));
    assert_eq!(raw(Bson::Binary { subtype: 0, data: vec![1, 2, 3] }), Cell::Raw(r#"{"Subtype":0,"Data":"AQID"}"#.into()));
    assert_eq!(raw(Bson::Timestamp { t: 5, i: 6 }), Cell::Raw(r#"{"T":5,"I":6}"#.into()));
    assert_eq!(raw(Bson::Regex { pattern: "^a".into(), options: "i".into() }), Cell::Raw(r#"{"Pattern":"^a","Options":"i"}"#.into()));
    assert_eq!(raw(Bson::Decimal128("12.50".into())), Cell::Raw(r#""12.50""#.into()));
    assert_eq!(raw(Bson::JavaScript("f()".into())), Cell::Raw(r#""f()""#.into()));
    assert_eq!(raw(Bson::Empty), Cell::Raw("{}".into()));
    assert_eq!(raw(Bson::Array(vec![Bson::Null, Bson::Double(1e21)])), Cell::Raw("[null,1e+21]".into()));
    assert_eq!(raw(Bson::Int32(7)), Cell::Int(7));
    assert_eq!(raw(Bson::Double(0.5)), Cell::Float(0.5));
    assert_eq!(raw(Bson::Null), Cell::Null);
    assert_eq!(raw(Bson::Bool(true)), Cell::Bool(true));
    assert_eq!(raw(s("<x>")), Cell::Text("<x>".into()));
}

#[test]
fn bson_map_keeps_the_last_duplicate_field() {
    let d = doc(&[("a", Bson::Int32(1)), ("a", Bson::Int32(2))]);
    assert_eq!(d.get("a"), Some(&Bson::Int32(2)));
    assert_eq!(display_bson(&Bson::Doc(d)), Cell::Raw(r#"{"a":2}"#.into()));
}
