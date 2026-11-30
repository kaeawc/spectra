//! Ported from Go's `internal/dbinspect/mysql_test.go`.

use super::tests::{FakeConnector, rows, t};
use super::*;

fn i(n: i64) -> Value {
    Value::Int(n)
}

#[test]
fn resolve_engine_mysql() {
    let o = Options::default();
    for (dsn, opts, want) in [
        ("mysql://app:pw@db:3306/orders", o, Engine::MySql),
        ("app:pw@tcp(db:3306)/orders", o, Engine::MySql),
        ("postgres://app@db/orders", o, Engine::Postgres),
        ("host=db user=app dbname=orders", o, Engine::Postgres),
        ("", o, Engine::Postgres),
        ("postgres://app@db/orders", Options { engine: Engine::MySql, ..o }, Engine::MySql),
    ] {
        assert_eq!(resolve_engine(dsn, &opts), want, "{dsn}");
    }
}

#[test]
fn collect_overview_mysql() {
    let c = FakeConnector::new(vec![
        ("PROCESSLIST", rows(vec![vec![t("8.4.0"), t("orders"), t("app@%"), i(52_428_800), i(4), i(200)]])),
        ("@@session.transaction_read_only", rows(vec![vec![i(1)]])),
        ("GROUP BY table_schema", rows(vec![vec![t("orders"), i(9)]])),
    ]);
    let got = collect_overview(&c, "mysql://x/orders", &Options::default()).expect("overview");
    assert_eq!((got.engine, got.server_version.as_str(), got.database.as_str()), (Engine::MySql, "8.4.0", "orders"));
    assert!(got.read_only_session, "read-only flag from @@transaction_read_only");
    assert_eq!((got.connections, got.max_connections, got.size_bytes), (4, 200, 52_428_800));
    assert_eq!(got.schemas, vec![SchemaSummary { name: "orders".into(), table_count: 9 }]);
}

#[test]
fn collect_overview_mysql_falls_back_to_tx_read_only() {
    let c = FakeConnector::new(vec![
        ("PROCESSLIST", rows(vec![vec![t("10.11.6-MariaDB"), t(""), t("app@%"), i(0), i(1), i(151)]])),
        ("@@session.tx_read_only", rows(vec![vec![i(1)]])),
        ("GROUP BY table_schema", Rows::default()),
    ]);
    let got = collect_overview(&c, "mysql://x", &Options::default()).expect("overview");
    assert!(got.read_only_session);
    assert!(got.schemas.is_empty());
}

#[test]
fn collect_overview_mysql_no_rows() {
    let c = FakeConnector::new(vec![("PROCESSLIST", Rows::default())]);
    let e = collect_overview(&c, "mysql://x", &Options::default()).expect_err("no rows");
    assert_eq!(e.to_string(), "dbinspect: mysql overview query returned no rows: %!w(<nil>)");
}

#[test]
fn collect_schema_mysql() {
    let c = FakeConnector::new(vec![
        ("CASE table_type", rows(vec![vec![t("orders"), t("invoices"), t("table"), i(1200), i(4_096_000)]])),
        (
            "information_schema.COLUMNS",
            rows(vec![
                vec![t("orders"), t("invoices"), t("id"), t("bigint unsigned"), t("NO"), t(""), t("PRI")],
                vec![t("orders"), t("invoices"), t("customer_email"), t("varchar(255)"), t("YES"), t(""), t("")],
            ]),
        ),
        (
            "information_schema.STATISTICS",
            rows(vec![
                vec![t("orders"), t("invoices"), t("PRIMARY"), t("id"), i(0)],
                vec![t("orders"), t("invoices"), t("idx_email"), t("customer_email"), i(1)],
            ]),
        ),
    ]);
    let got = collect_schema(&c, "mysql://x/orders", "orders", &Options::default()).expect("schema");
    let tables = got.tables.expect("tables");
    assert_eq!(tables.len(), 1);
    let tbl = &tables[0];
    assert!(tbl.columns[0].primary_key && !tbl.columns[0].nullable, "{:?}", tbl.columns[0]);
    assert!(tbl.columns[1].nullable && !tbl.columns[1].primary_key, "{:?}", tbl.columns[1]);
    assert!(tbl.indexes[0].primary && tbl.indexes[0].definition == "PRIMARY KEY (id)", "{:?}", tbl.indexes[0]);
    assert!(!tbl.indexes[1].unique && tbl.indexes[1].definition == "INDEX idx_email (customer_email)", "{:?}", tbl.indexes[1]);
    for (_, args) in c.log.lock().expect("log").iter() {
        assert_eq!(args, &vec![t("orders"), t("orders")], "schema filter bound twice");
    }
}

#[test]
fn mysql_index_definitions() {
    let idx = |name: &str, unique, primary| Index { name: name.into(), definition: String::new(), unique, primary };
    assert_eq!(mysql::index_definition(&idx("PRIMARY", true, true), "a, b"), "PRIMARY KEY (a, b)");
    assert_eq!(mysql::index_definition(&idx("u", true, false), "a"), "UNIQUE INDEX u (a)");
    assert_eq!(mysql::index_definition(&idx("i", false, false), "a"), "INDEX i (a)");
}

#[test]
fn collect_relations_mysql() {
    let c = FakeConnector::new(vec![(
        "REFERENTIAL_CONSTRAINTS",
        rows(vec![vec![
            t("fk_invoice_customer"),
            t("orders"),
            t("invoices"),
            t("customer_id,region_id"),
            t("orders"),
            t("customers"),
            t("id,region_id"),
            t("CASCADE"),
            t("NO ACTION"),
        ]]),
    )]);
    let got = collect_relations(&c, "mysql://x/orders", "", &Options::default()).expect("relations");
    let fks = got.foreign_keys.expect("fks");
    assert_eq!(fks.len(), 1);
    let fk = &fks[0];
    assert_eq!(fk.from_columns.as_deref(), Some(&["customer_id".to_string(), "region_id".to_string()][..]), "composite key split");
    assert_eq!((fk.on_delete.as_str(), fk.on_update.as_str()), ("cascade", "no action"), "actions lowercased");
}

#[test]
fn collect_stats_mysql() {
    let c = FakeConnector::new(vec![(
        "ORDER BY (data_length + index_length) DESC",
        rows(vec![vec![t("orders"), t("invoices"), i(1200), i(4_096_000)]]),
    )]);
    let got = collect_stats(&c, "mysql://x/orders", "", &Options::default()).expect("stats");
    let tables = got.tables.expect("tables");
    assert_eq!((tables.len(), tables[0].live_rows, tables[0].total_bytes), (1, 1200, 4_096_000));
}

#[test]
fn sample_table_mysql() {
    let c = FakeConnector::new(vec![
        ("FROM information_schema.TABLES", rows(vec![vec![t("orders"), t("weird`name")]])),
        ("SELECT * FROM `", Rows { columns: vec!["id".into(), "note".into()], rows: vec![vec![i(7), t("hello")]], err: None }),
    ]);
    let got = sample_table(&c, "mysql://x/orders", "orders.weird`name", 0, &Options::default()).expect("sample");
    assert_eq!((got.engine, got.limit), (Engine::MySql, 10));
    assert_eq!((got.schema.as_str(), got.table.as_str()), ("orders", "weird`name"));
    let r = got.rows.expect("rows");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0][1], Cell::Text("hello".into()));
    let log = c.log.lock().expect("log");
    assert_eq!(log[0].1, vec![t("orders"), t("weird`name")], "qualified name split into bind args");
    let sample_sql = &log.last().expect("sample query").0;
    assert!(sample_sql.contains("`orders`.`weird``name`"), "{sample_sql}");
    assert!(sample_sql.contains("LIMIT ?"), "{sample_sql}");
}

#[test]
fn sample_table_mysql_unqualified_uses_current_database() {
    let c = FakeConnector::new(vec![("FROM information_schema.TABLES", Rows::default())]);
    let e = sample_table(&c, "mysql://x/orders", "nope", 5, &Options::default()).expect_err("not found");
    assert_eq!(e.to_string(), "dbinspect: table \"nope\" not found");
    let log = c.log.lock().expect("log");
    assert!(log[0].0.contains("table_schema = DATABASE()"), "{}", log[0].0);
    assert_eq!(log[0].1, vec![t("nope")]);
}

#[test]
fn quote_mysql_ident() {
    assert_eq!(mysql::quote_ident("weird`name"), "`weird``name`");
}
