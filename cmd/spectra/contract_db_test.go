package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/dbinspect"
	"github.com/kaeawc/spectra/internal/fsutil"
	"github.com/kaeawc/spectra/internal/proc"
)

// ctDbConn is conn.json: a canned server that a fake connector replays, the
// same file the Rust replay's connector reads. Each query answers from the
// first entry whose match is a substring of the SQL.
type ctDbConn struct {
	ConnectError string       `json:"connect_error,omitempty"`
	Queries      []ctDbAnswer `json:"queries"`
}

type ctDbAnswer struct {
	Match     string                         `json:"match"`
	Error     string                         `json:"error,omitempty"`
	Columns   []string                       `json:"columns,omitempty"`
	Rows      [][]map[string]json.RawMessage `json:"rows,omitempty"`
	RowsError string                         `json:"rows_error,omitempty"`
}

// ctDbValue decodes one typed cell ({"text": "x"}, {"int": 1}, {"null": true},
// {"bytes": "<hex>"}, {"time": "<RFC 3339>"}, {"strings": [...]},
// {"json": <raw>}, {"float": 1.5}, {"bool": true}) into what pgx hands over.
func ctDbValue(cell map[string]json.RawMessage) (any, error) {
	for kind, raw := range cell {
		switch kind {
		case "null":
			return nil, nil
		case "text":
			var s string
			return s, json.Unmarshal(raw, &s)
		case "int":
			var n int64
			return n, json.Unmarshal(raw, &n)
		case "float":
			var f float64
			return f, json.Unmarshal(raw, &f)
		case "bool":
			var b bool
			return b, json.Unmarshal(raw, &b)
		case "bytes":
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, err
			}
			return hex.DecodeString(s)
		case "time":
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, err
			}
			return time.Parse(time.RFC3339Nano, s)
		case "strings":
			var list []string
			return list, json.Unmarshal(raw, &list)
		case "json":
			return json.RawMessage(raw), nil
		}
	}
	return nil, fmt.Errorf("conn.json: bad cell %v", cell)
}

type ctDbRows struct {
	cols   []string
	rows   [][]any
	err    error
	cursor int
}

func (r *ctDbRows) Next() bool {
	if r.cursor >= len(r.rows) {
		return false
	}
	r.cursor++
	return true
}

func (r *ctDbRows) Scan(dest ...any) error {
	row := r.rows[r.cursor-1]
	if len(dest) != len(row) {
		return fmt.Errorf("fake: %d destinations for %d values", len(dest), len(row))
	}
	for i, d := range dest {
		if err := ctDbAssign(d, row[i]); err != nil {
			return fmt.Errorf("fake: column %d: %w", i, err)
		}
	}
	return nil
}

func ctDbAssign(dest, v any) error {
	switch d := dest.(type) {
	case *string:
		if s, ok := v.(string); ok {
			*d = s
			return nil
		}
	case *bool:
		if b, ok := v.(bool); ok {
			*d = b
			return nil
		}
	case *int:
		if n, ok := v.(int64); ok {
			*d = int(n)
			return nil
		}
	case *int64:
		if n, ok := v.(int64); ok {
			*d = n
			return nil
		}
	case *[]string:
		if v == nil {
			*d = nil
			return nil
		}
		if list, ok := v.([]string); ok {
			*d = list
			return nil
		}
	}
	return errors.New("fake: value does not fit the destination")
}

func (r *ctDbRows) Values() ([]any, error) { return r.rows[r.cursor-1], nil }
func (r *ctDbRows) Columns() []string      { return r.cols }
func (r *ctDbRows) Err() error             { return r.err }
func (r *ctDbRows) Close()                 {}

type ctDbFakeConn struct{ answers []ctDbAnswer }

func (c ctDbFakeConn) Query(_ context.Context, sql string, _ ...any) (dbinspect.Rows, error) {
	for _, a := range c.answers {
		if !strings.Contains(sql, a.Match) {
			continue
		}
		if a.Error != "" {
			return nil, errors.New(a.Error)
		}
		rows := &ctDbRows{cols: a.Columns}
		for _, cells := range a.Rows {
			row := make([]any, len(cells))
			for i, cell := range cells {
				v, err := ctDbValue(cell)
				if err != nil {
					return nil, err
				}
				row[i] = v
			}
			rows.rows = append(rows.rows, row)
		}
		if a.RowsError != "" {
			rows.err = errors.New(a.RowsError)
		}
		return rows, nil
	}
	return nil, errors.New("fake: no canned result for the query")
}

func (ctDbFakeConn) Close(context.Context) error { return nil }

// ctDbCase is one `spectra db` or `storage db-check` run.
type ctDbCase struct {
	args []string
	env  map[string]string
	conn *ctDbConn
	// redis and mongo are redis.json and mongo.json: canned servers behind
	// Options.ConnectRedis and Options.ConnectMongo
	// (contract_db_engines_test.go).
	redis *ctDbRedis
	mongo *ctDbMongo
	cmds  map[string]contractOut
	// root runs the command in the shared SQLite fixture tree
	// (contract/cases/db-sqlite-fixture/root), so paths are relative and
	// record the same bytes on any host.
	root bool
}

// ctDbEnvVars are every variable the db commands read; a case sets the ones
// it names and clears the rest.
var ctDbEnvVars = []string{
	"SPECTRA_DB_DSN", "DATABASE_URL", "POSTGRES_URL", "POSTGRES_DSN", "PGHOST", "PGPORT", "PGDATABASE",
	"PGUSER", "PGPASSWORD", "PGSSLMODE", "MYSQL_HOST", "MYSQL_TCP_PORT", "MYSQL_PWD", "MONGODB_URI",
	"MONGO_URL", "REDIS_URL", "HOME",
}

func ctDbRun(t *testing.T, kind, name string, tc ctDbCase) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	t.Setenv("SPECTRA_DEBUG", "")
	for _, k := range ctDbEnvVars {
		t.Setenv(k, tc.env[k])
	}
	input := map[string]any{"args": tc.args, "root": tc.root}
	if tc.env != nil {
		input["env"] = tc.env
	}
	c.Input(t, input)
	if tc.root {
		t.Chdir(ctDbFixtureRoot(t))
	}
	origOpts, origNet, origFile := dbInspectOptions, dbNetRunner, dbFileRunner
	defer func() { dbInspectOptions, dbNetRunner, dbFileRunner = origOpts, origNet, origFile }()
	origArtifacts := artifactRecorder
	defer func() { artifactRecorder = origArtifacts }()
	artifactRecorder = nil
	var opts dbinspect.Options
	if tc.conn != nil {
		ctDbWriteFixture(t, c, "conn.json", tc.conn)
		conn := *tc.conn
		opts.Connect = func(context.Context, string) (dbinspect.Conn, error) {
			if conn.ConnectError != "" {
				return nil, errors.New(conn.ConnectError)
			}
			return ctDbFakeConn{answers: conn.Queries}, nil
		}
	}
	if tc.redis != nil {
		ctDbWriteFixture(t, c, "redis.json", tc.redis)
		opts.ConnectRedis = ctDbRedisConnector(tc.redis)
	}
	if tc.mongo != nil {
		ctDbWriteFixture(t, c, "mongo.json", tc.mongo)
		opts.ConnectMongo = ctDbMongoConnector(tc.mongo)
	}
	if tc.conn != nil || tc.redis != nil || tc.mongo != nil {
		dbInspectOptions = func() dbinspect.Options { return opts }
	}
	fake := proc.NewFake()
	contractInstall(fake, tc.cmds)
	rec := &contracttest.Recorder{Inner: fake}
	dbNetRunner = contractCmdRunner(rec)
	dbFileRunner = contractCmdRunner(rec)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(tc.args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	rec.Save(t, c)
}

// ctDbWriteFixture writes (or checks) one of the case's canned servers.
func ctDbWriteFixture(t *testing.T, c contracttest.Case, name string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join(c.Dir, name)
	if *contracttest.Update {
		if err := fsutil.WriteFileAtomic(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path) // #nosec G304 -- fixture under contract/cases
	if err != nil || !bytes.Equal(got, b) {
		t.Fatalf("%s no longer matches; rewrite it with -contract-update", path)
	}
}

var ctDbFixturesWritten bool

// ctDbFixtureRoot is the shared SQLite fixture tree, written once per run
// under -contract-update and replayed as checked in otherwise.
func ctDbFixtureRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(contracttest.CasesDir(t), "db-sqlite-fixture", "root")
	if *contracttest.Update && !ctDbFixturesWritten {
		ctDbFixtures(t, root)
		ctDbFixturesWritten = true
	}
	return root
}

// ctDbFixtures writes the SQLite fixtures (only under -contract-update; the
// checked-in files are replayed otherwise): an app database with tables, a
// view, an index, a foreign key, rows and ANALYZE output, a fragmented one,
// a nested one, a text file and an empty directory.
func ctDbFixtures(t *testing.T, root string) {
	t.Helper()
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"data/sub", "data/empty"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "data/empty/.keep"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "data/notes.txt"), []byte("this is not a database, just some text bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctDbExec(t, filepath.Join(root, "app.db"),
		`CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE)`,
		`CREATE TABLE orders (
			id INTEGER PRIMARY KEY,
			customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
			note TEXT DEFAULT 'pending',
			payload BLOB,
			amount REAL
		)`,
		`CREATE TABLE line_items (
			order_id INTEGER, line INTEGER, sku TEXT,
			PRIMARY KEY (order_id, line),
			FOREIGN KEY (order_id) REFERENCES orders(id) ON UPDATE SET NULL
		)`,
		`CREATE INDEX idx_orders_customer ON orders(customer_id)`,
		`CREATE VIEW order_emails AS SELECT o.id, c.email FROM orders o JOIN customers c ON c.id = o.customer_id`,
		`INSERT INTO customers (id, email) VALUES (1, 'a@example.com'), (2, 'b@example.com')`,
		`INSERT INTO orders (id, customer_id, note, payload, amount) VALUES
			(1, 1, 'first', X'DEAD', 12.5), (2, 2, NULL, NULL, 1e21), (3, 1, '<b>&"quoted"</b> and a long note that runs past sixty characters for sure', X'', -0.25)`,
		`INSERT INTO line_items VALUES (1, 1, 'sku-1'), (1, 2, 'sku-2')`,
		`ANALYZE`,
	)
	if err := os.Rename(filepath.Join(root, "app.db"), filepath.Join(root, "data/app.db")); err != nil {
		t.Fatal(err)
	}
	stmts := []string{`CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)`}
	for i := 0; i < 400; i++ {
		stmts = append(stmts, `INSERT INTO t(v) VALUES (zeroblob(256))`)
	}
	stmts = append(stmts, `DELETE FROM t WHERE id > 40`)
	ctDbExec(t, filepath.Join(root, "data/frag.db"), stmts...)
	ctDbExec(t, filepath.Join(root, "data/sub/inner.sqlite"), `CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)`)
}

func ctDbExec(t *testing.T, path string, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func ctDbText(s string) map[string]json.RawMessage { return ctDbCell("text", s) }
func ctDbInt(n int64) map[string]json.RawMessage   { return ctDbCell("int", n) }
func ctDbBool(b bool) map[string]json.RawMessage   { return ctDbCell("bool", b) }

func ctDbCell(kind string, v any) map[string]json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return map[string]json.RawMessage{kind: b}
}

// ctDbCatalog is a postgres server with two schemas: tables, a view, a
// partitioned table, columns with defaults, indexes, composite and dangling
// foreign keys, stats with and without vacuum times, and a sample of every
// value type.
func ctDbCatalog() *ctDbConn {
	t, i, b := ctDbText, ctDbInt, ctDbBool
	return &ctDbConn{Queries: []ctDbAnswer{
		{Match: "pg_database_size", Rows: [][]map[string]json.RawMessage{
			{t("16.3 (Debian 16.3-1.pgdg120+1)"), t("orders"), t("app_ro"), b(true), i(52428800), i(7), i(100)},
		}},
		{Match: "GROUP BY n.nspname", Rows: [][]map[string]json.RawMessage{
			{t("billing"), i(4)}, {t("public"), i(12)}, {t("a_schema_name_that_is_longer_than_thirty"), i(0)},
		}},
		{Match: "CASE c.relkind", Rows: [][]map[string]json.RawMessage{
			{t("billing"), t("invoices"), t("partitioned table"), i(0), i(0)},
			{t("public"), t("order_emails"), t("view"), i(0), i(0)},
			{t("public"), t("orders"), t("table"), i(1500), i(8192000)},
			{t("public"), t("very_long_table_name_for_the_stats_column_width"), t("table"), i(3), i(1610612736)},
		}},
		{Match: "NOT a.attisdropped", Rows: [][]map[string]json.RawMessage{
			{t("billing"), t("invoices"), t("id"), t("uuid"), b(false), t("gen_random_uuid()"), b(true)},
			{t("public"), t("orders"), t("id"), t("bigint"), b(false), t("nextval('orders_id_seq'::regclass)"), b(true)},
			{t("public"), t("orders"), t("customer_email"), t("text"), b(true), t(""), b(false)},
			{t("public"), t("orders"), t("status"), t("character varying(32)"), b(false), t("'pending'::character varying -- a default longer than forty characters"), b(false)},
			{t("public"), t("missing"), t("ghost"), t("int"), b(true), t(""), b(false)},
			{t("public"), t("order_emails"), t("email"), t("text"), b(true), t(""), b(false)},
		}},
		{Match: "pg_get_indexdef", Rows: [][]map[string]json.RawMessage{
			{t("public"), t("orders"), t("orders_customer_email_key"), t("CREATE UNIQUE INDEX orders_customer_email_key ON public.orders USING btree (customer_email)"), b(true), b(false)},
			{t("public"), t("orders"), t("orders_pkey"), t("CREATE UNIQUE INDEX orders_pkey ON public.orders USING btree (id)"), b(true), b(true)},
			{t("public"), t("orders"), t("orders_status_idx"), t("CREATE INDEX orders_status_idx ON public.orders USING btree (status)"), b(false), b(false)},
		}},
		{Match: "pg_constraint", Rows: [][]map[string]json.RawMessage{
			{t("invoices_order_fk"), t("billing"), t("invoices"), ctDbCell("strings", []string{"order_id", "order_line"}),
				t("public"), t("orders"), ctDbCell("strings", []string{"id", "line"}), t("r"), t("c")},
			{t("orders_customer_fk"), t("public"), t("orders"), ctDbCell("strings", []string{"customer_id"}),
				t("public"), t("customers"), ctDbCell("strings", []string{"id"}), t("a"), t("a")},
			{t("orders_dangling_fk"), t("public"), t("orders"), ctDbCell("null", true),
				t("public"), t("gone"), ctDbCell("null", true), t("n"), t("x")},
			{t("orders_default_fk"), t("public"), t("orders"), ctDbCell("strings", []string{"region"}),
				t("public"), t("regions"), ctDbCell("strings", []string{"code"}), t("d"), t("r")},
		}},
		{Match: "pg_stat_user_tables", Rows: [][]map[string]json.RawMessage{
			{t("public"), t("very_long_table_name_for_the_stats_column_width"), i(1), i(0), i(3), i(0), i(1610612736), t(""), t("")},
			{t("public"), t("orders"), i(12000), i(340), i(1500), i(90), i(8192000), t("2026-08-29T02:11:00Z"), t("2026-08-30T01:00:00Z")},
			{t("billing"), t("invoices"), i(0), i(0), i(0), i(0), i(0), t(""), t("2026-08-01T00:00:00Z")},
		}},
		{Match: "to_regclass", Rows: [][]map[string]json.RawMessage{{t("public"), t(`weird"name`)}}},
		{Match: "SELECT * FROM", Columns: []string{"id", "payload", "created_at", "price", "tags", "ok", "note", "ratio", "big", "small"},
			Rows: [][]map[string]json.RawMessage{
				{i(1), ctDbCell("bytes", "dead"), ctDbCell("time", "2026-08-30T12:00:00.120Z"), ctDbCell("json", json.RawMessage(`12.50`)),
					ctDbCell("strings", []string{"a", "<b>"}), b(true), t("<tag> & \"quotes\" — and a note longer than sixty runes, cut"), ctDbCell("float", 0.5), ctDbCell("float", 1e21), ctDbCell("float", 1e-7)},
				{i(2), ctDbCell("null", true), ctDbCell("time", "2026-01-02T03:04:05+05:30"), ctDbCell("json", json.RawMessage(`{"a": [1, 2]}`)),
					ctDbCell("strings", []string{}), b(false), t(""), ctDbCell("float", 100000), ctDbCell("float", 1234567), ctDbCell("float", -0.0001)},
			}},
	}}
}

// ctDbWith is the catalog with one answer replaced (or added in front).
func ctDbWith(a ctDbAnswer) *ctDbConn {
	c := ctDbCatalog()
	c.Queries = append([]ctDbAnswer{a}, c.Queries...)
	return c
}

// TestContractDbCases records `spectra db`: discovery on recorded lsof and
// netstat answers with connection env vars, every inspection subcommand on
// a canned postgres catalog (conn/conn.json) and on SQLite fixture files,
// their errors and flag handling. Replayed by crates/cli/tests/contract.rs.
func TestContractDbCases(t *testing.T) {
	lsofI := "COMMAND     PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n" +
		"orders-api  101 user   12u  IPv4 0x01      0t0  TCP 127.0.0.1:52344->10.0.0.5:5432 (ESTABLISHED)\n" +
		"reports     102 user   13u  IPv6 0x02      0t0  TCP [::1]:52345->[::1]:3306 (ESTABLISHED)\n" +
		"browser     103 user   14u  IPv4 0x03      0t0  TCP 127.0.0.1:52346->142.250.1.1:443 (ESTABLISHED)\n" +
		"worker-with-a-long-name 104 user 15u IPv4 0x04 0t0 TCP 127.0.0.1:52347->cache.internal.example.com:6379 (CLOSE_WAIT)\n" +
		"mongo-shell 105 user   16u  IPv4 0x05      0t0  TCP 127.0.0.1:52348->10.0.0.9:27018 (ESTABLISHED)\n" +
		"pgbouncer   106 user   17u  IPv4 0x06      0t0  TCP *:6432 (LISTEN)\n"
	lsofFiles := "COMMAND   PID  USER   FD   TYPE  DEVICE  SIZE/OFF  NODE NAME\n" +
		"notes     314  user   12u  REG   1,4     32768     99   /Users/user/Library/Group Containers/notes.sqlite\n" +
		"notes     314  user   13u  REG   1,4     8192      100  /Users/user/Library/Group Containers/notes.sqlite-wal\n" +
		"chrome    512  user   40u  REG   1,4     4096      101  /Users/user/Library/Caches/History.db\n" +
		"chrome    512  user   41u  IPv4  0xdead  0t0       TCP  1.2.3.4:443 (ESTABLISHED)\n" +
		"daemon    600  root   5u   REG   1,4     1024      102  /var/log/system.log\n" +
		"app       700  user   6u   REG   1,4     1024      103  /srv/data/app.db3-journal\n"
	netstat := "Active Internet connections (including servers)\n" +
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n" +
		"tcp4       0      0  10.0.0.2.52344         10.0.0.5.5432          ESTABLISHED\n" +
		"tcp4       0      0  10.0.0.2.52345         10.0.0.6.3307          ESTABLISHED\n"
	env := map[string]string{
		"DATABASE_URL": "postgres://app:s3cret@db.internal:5432/orders?sslmode=require",
		"PGPASSWORD":   "s3cret",
		"PGHOST":       "db.internal",
		"MYSQL_PWD":    "hunter2",
		"MONGODB_URI":  "mongodb+srv://ops:pw@cluster0.example.net/admin",
		"REDIS_URL":    "redis://:p%40ss@cache:6379/0",
		"POSTGRES_DSN": "host=db user=app password='p w' dbname=orders",
		"POSTGRES_URL": "host=/var/run/postgresql password=x application_name=svc://x",
		"MYSQL_HOST":   "mysql.internal",
	}
	failing := map[string]contractOut{"lsof -i -P -n": {exit: 1}, "netstat -an": {exit: 1}, "lsof -nP": {exit: 1}}
	host := map[string]contractOut{"lsof -i -P -n": {out: lsofI}, "lsof -nP": {out: lsofFiles}}
	fallback := map[string]contractOut{"lsof -i -P -n": {exit: 1}, "netstat -an": {out: netstat}, "lsof -nP": {exit: 1}}
	for _, mode := range []string{"json", "text"} {
		with := func(args ...string) []string {
			if mode == "json" {
				return append(args, "--json")
			}
			return args
		}
		ctDbRun(t, "db", mode+"-discover", ctDbCase{args: with("db", "discover"), env: env, cmds: host})
		ctDbRun(t, "db", mode+"-discover-empty", ctDbCase{args: with("db", "discover"), cmds: failing})
		ctDbRun(t, "db", mode+"-discover-netstat", ctDbCase{args: with("db", "discover"), cmds: fallback})
		ctDbRun(t, "db", mode+"-discover-env-query-secrets", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "postgres://user@db.internal/app?password=s3cret&sslmode=require",
			"POSTGRES_URL": "postgresql://app:pw@db.internal/orders?sslpassword=k3y&PASSWORD=other&application_name=svc",
			"MONGODB_URI":  "mongodb://ops@mongo.internal/admin?tls=true&tlsCertificateKeyFilePassword=k3y",
			"REDIS_URL":    "redis://cache:6379/0?password=s3cret&dial_timeout=3",
			"MONGO_URL":    "mongodb://ops@mongo.internal/admin?tls=true&tlsCertificateKeyFilePassword=ab#cd",
			"POSTGRES_DSN": "mongodb://ops@mongo.internal/admin?tls=true#&tlsCertificateKeyFilePassword=k3y&tlsCertificate%E2%84%AAeyFilePassword=k4y",
		}, cmds: failing})
		ctDbRun(t, "db", mode+"-discover-env-mysql-dsn", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "app:s3cret@tcp(db)/o?parseTime=maybe",
			"POSTGRES_URL": "app:s3cret@unix(/var/run/mysqld.sock)/o",
			"POSTGRES_DSN": "app:s3cret@/o",
			"MONGO_URL":    "app:p@ss:w0rd@tcp(db:3306)/o?tls=true",
			"REDIS_URL":    "app@tcp(db)/o",
		}, cmds: failing})
		ctDbRun(t, "db", mode+"-discover-env-mysql-dsn-edges", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "app:s3cret@tcp(db)",
			"POSTGRES_URL": "app://s3cret@tcp(db)/o",
			"POSTGRES_DSN": "a=b:pw@tcp(db)/o",
			"MONGODB_URI":  "app:s3cret@tcp(db)?parseTime=true",
			"MONGO_URL":    "app:s3cret@db",
			"REDIS_URL":    "host=x password=a@tcp(b/c",
		}, cmds: failing})
		ctDbRun(t, "db", mode+"-discover-env-dsn-combined", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "postgres://u@h/db?password=s3cret&application_name=a@tcp(b)",
			"POSTGRES_URL": "app.tenant=7 password=s3cret host=db:5432 user=ops@corp",
			"POSTGRES_DSN": "app:s3/cret@tcp(db)?parseTime=true",
			"MONGODB_URI":  "mongodb://u@h/db?tlsCertificateKeyFilePassword=k3y&appname=a@unix(b)",
			"MONGO_URL":    "app://s3cret@tcp(db)?parseTime=true",
			"REDIS_URL":    "app://s/cret@tcp(db)/o",
		}, cmds: failing})
		// #990: JDBC URLs, "#" and "?" in a URL password, a scheme-named MySQL user, and
		// mixed forms.
		ctDbRun(t, "db", mode+"-discover-env-jdbc-and-userinfo", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "jdbc:postgresql://db:5432/app?user=u&password=s3cret",
			"POSTGRES_URL": "jdbc:postgresql://u:s3cret@db/app",
			"POSTGRES_DSN": "postgres://u:2024#s3cret@db/app",
			"MONGODB_URI":  "postgres://u:?s3cret@db/app",
			"MONGO_URL":    "mysql://a?x=b@tcp(db)/o",
			"REDIS_URL":    "jdbc:sqlserver://h;user=a;password=s3cret",
		}, cmds: failing})
		ctDbRun(t, "db", mode+"-discover-env-mixed-forms", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "app:s3cret@/db password=x",
			"POSTGRES_URL": "a=b:s3cret@/db",
			"POSTGRES_DSN": "postgresql+psycopg://u@h/db?application_name=a@tcp(b)/&password=s3cret",
			"MONGODB_URI":  "jdbc:oracle:thin:u/s3cret@host:1521:sid",
			"MONGO_URL":    "foo://u@h/db?application_name=a@tcp(b)/&password=s3cret",
			"REDIS_URL":    "jdbc:mysql://db/app?password=s3cret;sslpassword=k3y",
		}, cmds: failing})
		// Review of #991: query-borne "@", Oracle and Connector/J forms, ";" and "/" inside
		// secrets, and the safety net.
		ctDbRun(t, "db", mode+"-discover-env-safety-net", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "postgres://h:5432?application_name=a@b&password=s3cret",
			"POSTGRES_URL": "jdbc:oracle:thin:scott/s3cret@mydb_high?TNS_ADMIN=C:/wallet",
			"POSTGRES_DSN": "jdbc:mysql://(host=h,port=3306,user=u,password=s3cret)/db",
			"MONGODB_URI":  "jdbc:sqlserver://h;password={s3;cret}",
			"MONGO_URL":    "mongodb://u:/s3cret@h/db",
			"REDIS_URL":    "a=b:s3 c=d@/db",
		}, cmds: failing})
		// Re-review of #991: inputs the conditional net missed, now caught by the
		// unconditional one (or by redactQuery for ";" inside a secret).
		ctDbRun(t, "db", mode+"-discover-env-unconditional-net", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "scott/s3cret@mydb_high?TNS_ADMIN=/w",
			"POSTGRES_URL": "postgres://h/db?password=s3;cret=x",
			"POSTGRES_DSN": "jdbc:db2://h:50000/db:password=s3cret;",
			"MONGODB_URI":  "mongodb://h/?authMechanism=MONGODB-AWS&authMechanismProperties=AWS_SESSION_TOKEN:s3cret",
			"MONGO_URL":    "mongodb://h/db?tlsCert\u0130ficateKeyFilePassword=s3cret",
			"REDIS_URL":    "jdbc:sqlserver://h;password={s3;cret=x}",
		}, cmds: failing})
		// #990: in JDBC ";" properties an "&" is part of the value, not a separator.
		ctDbRun(t, "db", mode+"-discover-env-jdbc-props-ampersand", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "jdbc:sqlserver://h;password=s3&cret;databaseName=d",
			"POSTGRES_URL": "jdbc:db2://h:50000/db:user=u;password=s3&cret;",
			"POSTGRES_DSN": "jdbc:sqlserver://h;applicationName=a&b;password=s3cret;databaseName=d",
		}, cmds: failing})
		ctDbRun(t, "db", mode+"-discover-env-raw-credential", ctDbCase{args: with("db", "discover"), env: map[string]string{
			"DATABASE_URL": "scott/s3cret@h:1521/svc",
			"POSTGRES_URL": "scott/s3cret\uff20h:1521/svc",
			"MONGO_URL":    "token-db.internal",
			"REDIS_URL":    "cache.internal",
		}, cmds: failing})
		ctDbRun(t, "db", mode+"-discover-env-only", ctDbCase{args: with("db", "discover"), env: map[string]string{"PGHOST": "localhost", "PGPORT": "5433"}, cmds: failing})
		for _, sub := range []string{"overview", "schema", "relations", "stats"} {
			ctDbRun(t, "db", mode+"-pg-"+sub, ctDbCase{args: with("db", sub, "--dsn", "postgres://app:pw@db/orders"), conn: ctDbCatalog()})
		}
		ctDbRun(t, "db", mode+"-pg-sample", ctDbCase{args: append(with("db", "sample", "--dsn", "postgres://x"), `public.weird"name`), conn: ctDbCatalog()})
		ctDbRun(t, "db", mode+"-pg-empty", ctDbCase{args: with("db", "schema"), env: map[string]string{"SPECTRA_DB_DSN": "host=db"}, conn: &ctDbConn{Queries: []ctDbAnswer{{Match: "SELECT"}}}})
		ctDbRun(t, "db", mode+"-pg-empty-relations", ctDbCase{args: with("db", "relations"), conn: &ctDbConn{Queries: []ctDbAnswer{{Match: "SELECT"}}}})
		ctDbRun(t, "db", mode+"-pg-empty-stats", ctDbCase{args: with("db", "stats"), conn: &ctDbConn{Queries: []ctDbAnswer{{Match: "SELECT"}}}})
		ctDbRun(t, "db", mode+"-pg-empty-sample", ctDbCase{args: with("db", "sample", "--limit", "9999", "orders"), conn: ctDbWith(ctDbAnswer{Match: "SELECT * FROM", Columns: []string{"id"}})})
		ctDbRun(t, "db", mode+"-pg-overview-bare", ctDbCase{args: with("db", "overview"), conn: ctDbWith(ctDbAnswer{Match: "pg_database_size", Rows: [][]map[string]json.RawMessage{{ctDbText(""), ctDbText(""), ctDbText(""), ctDbBool(false), ctDbInt(0), ctDbInt(0), ctDbInt(0)}}})})
		for _, sub := range []string{"schema", "relations", "stats", "sample"} {
			args := with("db", sub, "--dsn", "data/app.db")
			if sub == "sample" {
				// Flags stop at the table name, so --json goes before it.
				args = append(args, "main.orders")
			}
			ctDbRun(t, "db", mode+"-sqlite-"+sub, ctDbCase{args: args, root: true})
		}
		ctDbRun(t, "db", mode+"-sqlite-other-schema", ctDbCase{args: with("db", "schema", "--schema", "other", "--dsn", "sqlite://data/app.db"), root: true})
		ctDbRun(t, "db", mode+"-sqlite-view-sample", ctDbCase{args: append(with("db", "sample", "--limit", "1", "--dsn", "file:data/app.db"), "order_emails"), root: true})
		ctDbRun(t, "db", mode+"-sqlite-env-dsn", ctDbCase{args: with("db", "relations"), env: map[string]string{"DATABASE_URL": "data/app.db"}, root: true})
	}
	errs := map[string]ctDbCase{
		"pg-connect-error":                  {args: []string{"db", "overview"}, conn: &ctDbConn{ConnectError: "dbinspect: connect postgres://app:[redacted]@db/orders: dial tcp 10.0.0.5:5432: connect: connection refused"}},
		"pg-overview-error":                 {args: []string{"db", "overview"}, conn: ctDbWith(ctDbAnswer{Match: "pg_database_size", Error: "ERROR: permission denied for function pg_database_size (SQLSTATE 42501)"})},
		"pg-overview-no-rows":               {args: []string{"db", "overview"}, conn: ctDbWith(ctDbAnswer{Match: "pg_database_size"})},
		"pg-overview-rows-error":            {args: []string{"db", "overview"}, conn: ctDbWith(ctDbAnswer{Match: "pg_database_size", RowsError: "ERROR: canceling statement due to statement timeout (SQLSTATE 57014)"})},
		"pg-summary-error":                  {args: []string{"db", "overview", "--json"}, conn: ctDbWith(ctDbAnswer{Match: "GROUP BY n.nspname", Error: "conn closed"})},
		"pg-tables-error":                   {args: []string{"db", "schema"}, conn: ctDbWith(ctDbAnswer{Match: "CASE c.relkind", Error: "conn busy"})},
		"pg-columns-error":                  {args: []string{"db", "schema"}, conn: ctDbWith(ctDbAnswer{Match: "NOT a.attisdropped", RowsError: "unexpected EOF"})},
		"pg-indexes-error":                  {args: []string{"db", "schema"}, conn: ctDbWith(ctDbAnswer{Match: "pg_get_indexdef", Error: "timeout: context deadline exceeded"})},
		"pg-relations-error":                {args: []string{"db", "relations"}, conn: ctDbWith(ctDbAnswer{Match: "pg_constraint", Error: "boom"})},
		"pg-stats-error":                    {args: []string{"db", "stats"}, conn: ctDbWith(ctDbAnswer{Match: "pg_stat_user_tables", RowsError: "ERROR: out of memory"})},
		"pg-sample-not-found":               {args: []string{"db", "sample", "nope"}, conn: ctDbWith(ctDbAnswer{Match: "to_regclass"})},
		"pg-sample-resolve-err":             {args: []string{"db", "sample", "a\"b\tc"}, conn: ctDbWith(ctDbAnswer{Match: "to_regclass", Error: "ERROR: invalid name syntax"})},
		"pg-sample-resolve-rows":            {args: []string{"db", "sample", "orders"}, conn: ctDbWith(ctDbAnswer{Match: "to_regclass", RowsError: "conn reset"})},
		"pg-sample-query-error":             {args: []string{"db", "sample", "orders"}, conn: ctDbWith(ctDbAnswer{Match: "SELECT * FROM", Error: "ERROR: permission denied for table orders"})},
		"pg-sample-rows-error":              {args: []string{"db", "sample", "--limit", "-3", "orders"}, conn: ctDbWith(ctDbAnswer{Match: "SELECT * FROM", Columns: []string{"id"}, RowsError: "conn reset"})},
		"mysql-dsn-parse-error":             {args: []string{"db", "overview", "--dsn", "app:s3cret@tcp(db)/o?parseTime=maybe"}},
		"mysql-dsn-no-slash-error":          {args: []string{"db", "overview", "--dsn", "app:s3cret@tcp(db)?parseTime=true"}},
		"mysql-dsn-slash-in-password-error": {args: []string{"db", "overview", "--dsn", "app:s3/cret@tcp(db)?parseTime=true"}},
		"mysql-url-parse-error":             {args: []string{"db", "overview", "--dsn", "mysql://app:s3cret@db:bad/o"}},
		"pg-dsn-parse-error":                {args: []string{"db", "overview", "--dsn", "host=db port=x password = s3cret"}},
		"pg-dsn-parse-error-quoted":         {args: []string{"db", "overview", "--dsn", `host=db port=x password='a\' s3cret'`}},
		"pg-url-parse-error":                {args: []string{"db", "overview", "--dsn", "postgres://u:s3cret@db:port/app"}},
		"redis-url-parse-error":             {args: []string{"db", "overview", "--dsn", "redis://:s3cret@cache:port/0"}},
		"redis-url-slash-password-error":    {args: []string{"db", "overview", "--dsn", "redis://:12/s3cret@h"}},
		"redis-url-database-error":          {args: []string{"db", "overview", "--dsn", "redis://:s3cret@cache:6379/x"}},
		"mongo-uri-option-error":            {args: []string{"db", "overview", "--dsn", "mongodb://h/db?tlsCertificateKeyFilePassword=s3;cret"}},
		"sqlite-url-parse-error":            {args: []string{"db", "overview", "--dsn", "sqlite://:s3cret@h/x%zz.db"}},
		"sqlite-sample-missing":             {args: []string{"db", "sample", "--dsn", "data/app.db", "nope"}, root: true},
		"sqlite-dsn-no-path":                {args: []string{"db", "schema", "--dsn", "sqlite://"}, root: true},
		"sqlite-open-missing":               {args: []string{"db", "schema", "--dsn", "data/missing.db"}, root: true},
		"usage":                             {args: []string{"db"}},
		"usage-flag":                        {args: []string{"db", "--json"}},
		"usage-unknown":                     {args: []string{"db", "bogus"}},
		"discover-flag-unknown":             {args: []string{"db", "discover", "--dsn", "x"}},
		"discover-help":                     {args: []string{"db", "discover", "-h"}},
		"overview-help":                     {args: []string{"db", "overview", "-h"}},
		"schema-flag-unknown":               {args: []string{"db", "schema", "--limit", "3"}},
		"stats-help":                        {args: []string{"db", "stats", "--help"}},
		"relations-flag-bad":                {args: []string{"db", "relations", "--json=maybe"}},
		"sample-no-table":                   {args: []string{"db", "sample", "--dsn", "x"}},
		"sample-two-tables":                 {args: []string{"db", "sample", "a", "b"}},
		"sample-limit-bad":                  {args: []string{"db", "sample", "--limit", "ten", "a"}},
		"sample-help":                       {args: []string{"db", "sample", "-h"}},
	}
	for name, tc := range errs {
		ctDbRun(t, "db", name, tc)
	}
}

// TestContractStorageDbCheckCases records `spectra storage db-check` on the
// SQLite fixtures (run from their root, so paths are relative): a directory
// scan, explicit files, a directory without databases, and its usage and
// flag errors. Replayed by crates/cli/tests/contract.rs.
func TestContractStorageDbCheckCases(t *testing.T) {
	for _, mode := range []string{"json", "text"} {
		with := func(args ...string) []string {
			pre := []string{"storage", "db-check"}
			if mode == "json" {
				pre = append(pre, "--json")
			}
			return append(pre, args...)
		}
		ctDbRun(t, "storage-db-check", mode+"-dir", ctDbCase{args: with("data"), root: true})
		ctDbRun(t, "storage-db-check", mode+"-files", ctDbCase{args: with("data/frag.db", "data/sub/inner.sqlite", "data/app.db"), root: true})
		ctDbRun(t, "storage-db-check", mode+"-dir-and-file", ctDbCase{args: with("data/sub/", "data/app.db"), root: true})
	}
	ctDbRun(t, "storage-db-check", "no-databases", ctDbCase{args: []string{"storage", "db-check", "data/empty"}, root: true})
	ctDbRun(t, "storage-db-check", "usage", ctDbCase{args: []string{"storage", "db-check"}})
	ctDbRun(t, "storage-db-check", "usage-json", ctDbCase{args: []string{"storage", "db-check", "--json"}})
	ctDbRun(t, "storage-db-check", "flag-unknown", ctDbCase{args: []string{"storage", "db-check", "--deep", "x"}})
	ctDbRun(t, "storage-db-check", "flag-help", ctDbCase{args: []string{"storage", "db-check", "-h"}})
}
