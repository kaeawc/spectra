package mcp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/dbinspect"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/proc"
)

// The db cases (contract/cases/mcp/tool-db-*) are the `db` tool: discovery on recorded lsof and
// netstat answers and connection environment variables, and every inspection on a canned
// postgres catalog (conn.json, the file the CLI's db cases replay too) or on the SQLite fixture
// files under contract/cases/db-sqlite-fixture/root (the working directory of the cases that
// set Root, so paths are relative and record the same bytes anywhere), on a canned MySQL
// catalog (conn.json), Redis keyspace (redis.json) and MongoDB deployment (mongo.json). No case
// dials a server.

// ctMCPDbConn is conn.json: a canned server. Each query answers from the first entry whose
// match is a substring of the SQL.
type ctMCPDbConn struct {
	ConnectError string          `json:"connect_error,omitempty"`
	Queries      []ctMCPDbAnswer `json:"queries"`
}

type ctMCPDbAnswer struct {
	Match     string                         `json:"match"`
	Error     string                         `json:"error,omitempty"`
	Columns   []string                       `json:"columns,omitempty"`
	Rows      [][]map[string]json.RawMessage `json:"rows,omitempty"`
	RowsError string                         `json:"rows_error,omitempty"`
}

// ctMCPDbValue decodes one typed cell ({"text": "x"}, {"int": 1}, {"null": true},
// {"bytes": "<hex>"}, {"time": "<RFC 3339>"}, {"strings": [...]}, {"json": <raw>},
// {"float": 1.5}, {"bool": true}) into what pgx hands over.
func ctMCPDbValue(cell map[string]json.RawMessage) (any, error) {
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

type ctMCPDbRows struct {
	cols   []string
	rows   [][]any
	err    error
	cursor int
}

func (r *ctMCPDbRows) Next() bool {
	if r.cursor >= len(r.rows) {
		return false
	}
	r.cursor++
	return true
}

func (r *ctMCPDbRows) Scan(dest ...any) error {
	row := r.rows[r.cursor-1]
	if len(dest) != len(row) {
		return fmt.Errorf("fake: %d destinations for %d values", len(dest), len(row))
	}
	for i, d := range dest {
		if err := ctMCPDbAssign(d, row[i]); err != nil {
			return fmt.Errorf("fake: column %d: %w", i, err)
		}
	}
	return nil
}

func ctMCPDbAssign(dest, v any) error {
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

func (r *ctMCPDbRows) Values() ([]any, error) { return r.rows[r.cursor-1], nil }
func (r *ctMCPDbRows) Columns() []string      { return r.cols }
func (r *ctMCPDbRows) Err() error             { return r.err }
func (r *ctMCPDbRows) Close()                 {}

type ctMCPDbFakeConn struct{ answers []ctMCPDbAnswer }

func (c ctMCPDbFakeConn) Query(_ context.Context, sql string, _ ...any) (dbinspect.Rows, error) {
	for _, a := range c.answers {
		if !strings.Contains(sql, a.Match) {
			continue
		}
		if a.Error != "" {
			return nil, errors.New(a.Error)
		}
		rows := &ctMCPDbRows{cols: a.Columns}
		for _, cells := range a.Rows {
			row := make([]any, len(cells))
			for i, cell := range cells {
				v, err := ctMCPDbValue(cell)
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

func (ctMCPDbFakeConn) Close(context.Context) error { return nil }

// ctMCPDbInspector is the collectors' DB seam on a recorded host: environment variables from a
// map, lsof through the recorder, and the canned server for the SQL engines.
type ctMCPDbInspector struct {
	env  map[string]string
	rec  *contracttest.Recorder
	opts dbinspect.Options
}

func (d ctMCPDbInspector) DiscoverDBEnv() []dbinspect.EnvHint {
	return dbinspect.DiscoverEnv(func(k string) string { return d.env[k] })
}

func (d ctMCPDbInspector) DiscoverSQLiteFiles(context.Context) []dbinspect.FileCandidate {
	return dbinspect.DiscoverSQLiteFiles(dbinspect.CmdRunner(ctStateCmdRunner(d.rec)))
}

func (d ctMCPDbInspector) Overview(ctx context.Context, dsn string) (*dbinspect.Overview, error) {
	return dbinspect.CollectOverview(ctx, dsn, d.opts)
}

func (d ctMCPDbInspector) Schema(ctx context.Context, dsn, schema string) (*dbinspect.SchemaReport, error) {
	return dbinspect.CollectSchema(ctx, dsn, schema, d.opts)
}

func (d ctMCPDbInspector) Relations(ctx context.Context, dsn, schema string) (*dbinspect.RelationsReport, error) {
	return dbinspect.CollectRelations(ctx, dsn, schema, d.opts)
}

func (d ctMCPDbInspector) Stats(ctx context.Context, dsn, schema string) (*dbinspect.StatsReport, error) {
	return dbinspect.CollectStats(ctx, dsn, schema, d.opts)
}

func (d ctMCPDbInspector) Sample(ctx context.Context, dsn, table string, limit int) (*dbinspect.SampleReport, error) {
	return dbinspect.SampleTable(ctx, dsn, table, limit, d.opts)
}

// ctMCPDbHost is what the Rust replay needs beside the transcript: the environment variables
// the tool reads, whether the working directory is the SQLite fixture root, and (in conn.json
// beside the case) the canned server.
type ctMCPDbHost struct {
	Env  map[string]string `json:"env,omitempty"`
	Root bool              `json:"root,omitempty"`
}

type ctMCPDbCase struct {
	env  map[string]string
	conn *ctMCPDbConn
	// redis and mongo are redis.json and mongo.json: canned servers behind Options.ConnectRedis
	// and Options.ConnectMongo (contract_db_engines_test.go).
	redis *ctMCPDbRedis
	mongo *ctMCPDbMongo
	cmds  map[string]proc.Response
	root  bool
}

func ctMCPDbSpec(requests []string, dc ctMCPDbCase) ctMCPSpec {
	return ctMCPSpec{
		Requests: requests,
		Host:     &ctMCPDbHost{Env: dc.env, Root: dc.root},
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
			fake := ctStateCmds(proc.NewFake(), dc.cmds)
			rec := &contracttest.Recorder{Inner: fake}
			t.Cleanup(func() { rec.Save(t, c) })
			var opts dbinspect.Options
			fixture := func(name string, v any) {
				b, err := json.MarshalIndent(v, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				ctAppsCaseFile(t, c, name, append(b, '\n'))
			}
			if dc.redis != nil {
				fixture("redis.json", dc.redis)
				opts.ConnectRedis = ctMCPDbRedisConnector(dc.redis)
			}
			if dc.mongo != nil {
				fixture("mongo.json", dc.mongo)
				opts.ConnectMongo = ctMCPDbMongoConnector(dc.mongo)
			}
			if dc.conn != nil {
				fixture("conn.json", dc.conn)
				conn := *dc.conn
				opts.Connect = func(context.Context, string) (dbinspect.Conn, error) {
					if conn.ConnectError != "" {
						return nil, errors.New(conn.ConnectError)
					}
					return ctMCPDbFakeConn{answers: conn.Queries}, nil
				}
			}
			if dc.root {
				t.Chdir(filepath.Join(contracttest.CasesDir(t), "db-sqlite-fixture", "root"))
			}
			cols.Network = ctStateNetwork{rec: rec, host: netstate.Host{Root: ctStateNoRoot, Getenv: func(string) string { return "" }}}
			cols.DB = ctMCPDbInspector{env: dc.env, rec: rec, opts: opts}
		},
	}
}

func ctMCPDbText(s string) map[string]json.RawMessage { return ctMCPDbCell("text", s) }
func ctMCPDbInt(n int64) map[string]json.RawMessage   { return ctMCPDbCell("int", n) }
func ctMCPDbBool(b bool) map[string]json.RawMessage   { return ctMCPDbCell("bool", b) }

func ctMCPDbCell(kind string, v any) map[string]json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return map[string]json.RawMessage{kind: b}
}

// ctMCPDbCatalog is a postgres server with two schemas: tables, a view, a partitioned table,
// columns with defaults, indexes, composite and dangling foreign keys, stats with and without
// vacuum times, and a sample of every value type.
func ctMCPDbCatalog() *ctMCPDbConn {
	t, i, b := ctMCPDbText, ctMCPDbInt, ctMCPDbBool
	return &ctMCPDbConn{Queries: []ctMCPDbAnswer{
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
			{t("invoices_order_fk"), t("billing"), t("invoices"), ctMCPDbCell("strings", []string{"order_id", "order_line"}),
				t("public"), t("orders"), ctMCPDbCell("strings", []string{"id", "line"}), t("r"), t("c")},
			{t("orders_customer_fk"), t("public"), t("orders"), ctMCPDbCell("strings", []string{"customer_id"}),
				t("public"), t("customers"), ctMCPDbCell("strings", []string{"id"}), t("a"), t("a")},
			{t("orders_dangling_fk"), t("public"), t("orders"), ctMCPDbCell("null", true),
				t("public"), t("gone"), ctMCPDbCell("null", true), t("n"), t("x")},
			{t("orders_default_fk"), t("public"), t("orders"), ctMCPDbCell("strings", []string{"region"}),
				t("public"), t("regions"), ctMCPDbCell("strings", []string{"code"}), t("d"), t("r")},
		}},
		{Match: "pg_stat_user_tables", Rows: [][]map[string]json.RawMessage{
			{t("public"), t("very_long_table_name_for_the_stats_column_width"), i(1), i(0), i(3), i(0), i(1610612736), t(""), t("")},
			{t("public"), t("orders"), i(12000), i(340), i(1500), i(90), i(8192000), t("2026-08-29T02:11:00Z"), t("2026-08-30T01:00:00Z")},
			{t("billing"), t("invoices"), i(0), i(0), i(0), i(0), i(0), t(""), t("2026-08-01T00:00:00Z")},
		}},
		{Match: "to_regclass", Rows: [][]map[string]json.RawMessage{{t("public"), t(`weird"name`)}}},
		{Match: "SELECT * FROM", Columns: []string{"id", "payload", "created_at", "price", "tags", "ok", "note", "ratio", "big", "small"},
			Rows: [][]map[string]json.RawMessage{
				{i(1), ctMCPDbCell("bytes", "dead"), ctMCPDbCell("time", "2026-08-30T12:00:00.120Z"), ctMCPDbCell("json", json.RawMessage(`12.50`)),
					ctMCPDbCell("strings", []string{"a", "<b>"}), b(true), t("<tag> & \"quotes\" — and a note longer than sixty runes, cut"), ctMCPDbCell("float", 0.5), ctMCPDbCell("float", 1e21), ctMCPDbCell("float", 1e-7)},
				{i(2), ctMCPDbCell("null", true), ctMCPDbCell("time", "2026-01-02T03:04:05+05:30"), ctMCPDbCell("json", json.RawMessage(`{"a": [1, 2]}`)),
					ctMCPDbCell("strings", []string{}), b(false), t(""), ctMCPDbCell("float", 100000), ctMCPDbCell("float", 1234567), ctMCPDbCell("float", -0.0001)},
			}},
	}}
}

// ctMCPDbWith is the catalog with answers replaced (or added in front).
func ctMCPDbWith(answers ...ctMCPDbAnswer) *ctMCPDbConn {
	c := ctMCPDbCatalog()
	c.Queries = append(append([]ctMCPDbAnswer{}, answers...), c.Queries...)
	return c
}

func ctMCPDbCall(id int, args string) string { return ctMCPCall(id, "db", args) }

func init() {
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
	netstatOut := "Active Internet connections (including servers)\n" +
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
		"POSTGRES_URL": "host=db user=app password=x dbname=orders",
		"MYSQL_HOST":   "mysql.internal",
	}
	fail := proc.Response{Result: proc.Result{ExitCode: 1}}
	failing := map[string]proc.Response{"lsof -i -P -n": fail, "netstat -an": fail, "lsof -nP": fail}
	host := map[string]proc.Response{"lsof -i -P -n": ctStateOK(lsofI), "lsof -nP": ctStateOK(lsofFiles)}
	fallback := map[string]proc.Response{"lsof -i -P -n": fail, "netstat -an": ctStateOK(netstatOut), "lsof -nP": fail}

	discover := ctMCPSession(
		ctMCPDbCall(1, `{}`),
		ctMCPDbCall(2, `{"operation":"discover"}`),
		ctMCPDbCall(3, `{"operation":"discover","dsn":"ignored","table":"ignored"}`),
	)
	ctMCPAddTool("tool-db-discover", ctMCPDbSpec(discover, ctMCPDbCase{env: env, cmds: host}))
	ctMCPAddTool("tool-db-discover-empty", ctMCPDbSpec(discover, ctMCPDbCase{cmds: failing}))
	ctMCPAddTool("tool-db-discover-netstat", ctMCPDbSpec(discover, ctMCPDbCase{cmds: fallback}))
	ctMCPAddTool("tool-db-discover-env-only", ctMCPDbSpec(discover, ctMCPDbCase{env: map[string]string{"PGHOST": "localhost", "PGPORT": "5433"}, cmds: failing}))

	const dsn = `"dsn":"postgres://app:pw@db/orders"`
	pg := ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview",`+dsn+`}`),
		ctMCPDbCall(2, `{"operation":"schema",`+dsn+`}`),
		ctMCPDbCall(3, `{"operation":"schema",`+dsn+`,"schema":"billing"}`),
		ctMCPDbCall(4, `{"operation":"relations",`+dsn+`}`),
		ctMCPDbCall(5, `{"operation":"stats",`+dsn+`}`),
		ctMCPDbCall(6, `{"operation":"sample",`+dsn+`,"table":"public.weird\"name","confirm_sensitive":true}`),
		ctMCPDbCall(7, `{"operation":"sample",`+dsn+`,"table":"orders","confirm_sensitive":true,"limit":500}`),
		ctMCPDbCall(8, `{"operation":"sample",`+dsn+`,"table":"orders"}`),
		ctMCPDbCall(9, `{"operation":"sample",`+dsn+`,"confirm_sensitive":true}`),
		ctMCPDbCall(10, `{"operation":"sample"}`),
		ctMCPDbCall(11, `{"operation":"bogus"}`),
		ctMCPDbCall(12, `{"operation":"<a&b>"}`),
		ctMCPDbCall(13, `{"operation":"overview"}`),
		ctMCPDbCall(14, `{"operation":5}`),
		ctMCPDbCall(15, `{"limit":"x"}`),
		ctMCPDbCall(16, `[1]`),
		ctMCPDbCall(17, `null`),
	)
	ctMCPAddTool("tool-db-pg", ctMCPDbSpec(pg, ctMCPDbCase{conn: ctMCPDbCatalog(), cmds: host, env: env}))

	// Every inspection against a server that answers nothing, then against one that fails.
	empty := ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview"}`),
		ctMCPDbCall(2, `{"operation":"schema"}`),
		ctMCPDbCall(3, `{"operation":"relations"}`),
		ctMCPDbCall(4, `{"operation":"stats"}`),
		ctMCPDbCall(5, `{"operation":"sample","table":"orders","confirm_sensitive":true}`),
	)
	ctMCPAddTool("tool-db-pg-empty", ctMCPDbSpec(empty, ctMCPDbCase{conn: &ctMCPDbConn{Queries: []ctMCPDbAnswer{{Match: "SELECT"}}}}))
	ctMCPAddTool("tool-db-pg-connect-error", ctMCPDbSpec(empty, ctMCPDbCase{conn: &ctMCPDbConn{
		ConnectError: "dbinspect: connect postgres://app:[redacted]@db/orders: dial tcp 10.0.0.5:5432: connect: connection refused",
	}}))
	failing5 := ctMCPDbWith(
		ctMCPDbAnswer{Match: "pg_database_size", Error: "ERROR: permission denied for function pg_database_size (SQLSTATE 42501)"},
		ctMCPDbAnswer{Match: "CASE c.relkind", Error: "conn busy"},
		ctMCPDbAnswer{Match: "pg_constraint", Error: "boom"},
		ctMCPDbAnswer{Match: "pg_stat_user_tables", RowsError: "ERROR: out of memory"},
		ctMCPDbAnswer{Match: "to_regclass", RowsError: "conn reset"},
	)
	ctMCPAddTool("tool-db-pg-query-errors", ctMCPDbSpec(empty, ctMCPDbCase{conn: failing5}))
	ctMCPAddTool("tool-db-pg-sample-errors", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"sample","table":"nope","confirm_sensitive":true}`),
		ctMCPDbCall(2, `{"operation":"sample","table":"a\"b\tc","confirm_sensitive":true}`),
		ctMCPDbCall(3, `{"operation":"sample","table":"orders","confirm_sensitive":true,"limit":-3}`),
	), ctMCPDbCase{conn: ctMCPDbWith(ctMCPDbAnswer{Match: "to_regclass", Error: "ERROR: invalid name syntax"})}))
	ctMCPAddTool("tool-db-pg-sample-rows-error", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"sample","table":"orders","confirm_sensitive":true,"limit":-3}`),
		ctMCPDbCall(2, `{"operation":"sample","table":"orders","confirm_sensitive":true,"limit":9999}`),
	), ctMCPDbCase{conn: ctMCPDbWith(ctMCPDbAnswer{Match: "SELECT * FROM", Columns: []string{"id"}, RowsError: "conn reset"})}))
	ctMCPAddTool("tool-db-pg-overview-bare", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview"}`),
		ctMCPDbCall(2, `{"operation":"sample","table":"orders","confirm_sensitive":true}`),
	), ctMCPDbCase{conn: ctMCPDbWith(
		ctMCPDbAnswer{Match: "pg_database_size", Rows: [][]map[string]json.RawMessage{{ctMCPDbText(""), ctMCPDbText(""), ctMCPDbText(""), ctMCPDbBool(false), ctMCPDbInt(0), ctMCPDbInt(0), ctMCPDbInt(0)}}},
		ctMCPDbAnswer{Match: "SELECT * FROM", Columns: []string{"id"}},
	)}))

	const (
		my = `"dsn":"mysql://app:pw@db/orders"`
		rd = `"dsn":"redis://:pw@cache:6379/0"`
		mg = `"dsn":"mongodb://ops:pw@mongo1:27017,mongo2:27017/app?replicaSet=rs0"`
	)
	inspect := func(dsn string, sample string) []string {
		return ctMCPSession(
			ctMCPDbCall(1, `{"operation":"overview",`+dsn+`}`),
			ctMCPDbCall(2, `{"operation":"schema",`+dsn+`}`),
			ctMCPDbCall(3, `{"operation":"schema",`+dsn+`,"schema":"nothing"}`),
			ctMCPDbCall(4, `{"operation":"relations",`+dsn+`}`),
			ctMCPDbCall(5, `{"operation":"stats",`+dsn+`}`),
			ctMCPDbCall(6, `{"operation":"stats",`+dsn+`,"schema":"analytics"}`),
			ctMCPDbCall(7, `{"operation":"sample",`+dsn+`,"table":"`+sample+`","confirm_sensitive":true}`),
			ctMCPDbCall(8, `{"operation":"sample",`+dsn+`,"table":"`+sample+`","confirm_sensitive":true,"limit":1}`),
			ctMCPDbCall(9, `{"operation":"sample",`+dsn+`,"table":"nope","confirm_sensitive":true}`),
			ctMCPDbCall(10, `{"operation":"sample",`+dsn+`,"table":"`+sample+`"}`),
		)
	}
	ctMCPAddTool("tool-db-mysql", ctMCPDbSpec(inspect(my, "invoices"), ctMCPDbCase{conn: ctMCPDbMySQLCatalog()}))
	ctMCPAddTool("tool-db-mysql-sample-schema", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"sample",`+my+`,"table":"billing.we`+"`"+`ird","confirm_sensitive":true,"limit":2}`),
		ctMCPDbCall(2, `{"operation":"overview","dsn":"app@tcp(db)/orders"}`),
	), ctMCPDbCase{conn: ctMCPDbMySQLCatalog()}))
	ctMCPAddTool("tool-db-mysql-empty", ctMCPDbSpec(inspect(my, "invoices"), ctMCPDbCase{conn: &ctMCPDbConn{Queries: []ctMCPDbAnswer{{Match: "SELECT"}}}}))
	ctMCPAddTool("tool-db-mysql-connect-error", ctMCPDbSpec(inspect(my, "invoices"), ctMCPDbCase{conn: &ctMCPDbConn{
		ConnectError: "dbinspect: force read-only session: Error 1045 (28000): Access denied for user 'app'@'10.0.0.2' (using password: YES)",
	}}))
	ctMCPAddTool("tool-db-mysql-query-errors", ctMCPDbSpec(inspect(my, "invoices"), ctMCPDbCase{conn: ctMCPDbMySQLWith(
		ctMCPDbAnswer{Match: "PROCESSLIST", Error: "Error 1227 (42000): Access denied; you need (at least one of) the PROCESS privilege(s)"},
		ctMCPDbAnswer{Match: "CASE table_type", Error: "Error 1146 (42S02): Table 'information_schema.TABLES' doesn't exist"},
		ctMCPDbAnswer{Match: "REFERENTIAL_CONSTRAINTS", Error: "boom"},
		ctMCPDbAnswer{Match: "ORDER BY (data_length", RowsError: "Error 3024 (HY000): Query execution was interrupted"},
		ctMCPDbAnswer{Match: "table_schema = DATABASE()", RowsError: "conn reset"},
	)}))

	ctMCPAddTool("tool-db-redis", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview",`+rd+`}`),
		ctMCPDbCall(2, `{"operation":"schema",`+rd+`}`),
		ctMCPDbCall(3, `{"operation":"relations",`+rd+`}`),
		ctMCPDbCall(4, `{"operation":"stats",`+rd+`}`),
		ctMCPDbCall(5, `{"operation":"sample",`+rd+`,"table":"session:*","confirm_sensitive":true}`),
		ctMCPDbCall(6, `{"operation":"sample",`+rd+`,"table":"session:*","confirm_sensitive":true,"limit":1}`),
		ctMCPDbCall(7, `{"operation":"sample","dsn":"redis://cache/3","table":"board","confirm_sensitive":true}`),
		ctMCPDbCall(8, `{"operation":"sample","dsn":"redis://cache/3","table":"events","confirm_sensitive":true}`),
		ctMCPDbCall(9, `{"operation":"sample","dsn":"redis://cache/3","table":"user:42:name","confirm_sensitive":true}`),
		ctMCPDbCall(10, `{"operation":"sample","dsn":"redis://cache/3","table":"tags","confirm_sensitive":true}`),
		ctMCPDbCall(11, `{"operation":"sample","dsn":"redis://cache/3","table":"queue:jobs","confirm_sensitive":true}`),
		ctMCPDbCall(12, `{"operation":"sample","dsn":"redis://cache/3","table":"doc:9b2e4c71-5d1a-4e8f-9c3b-2a1d0e9f8c7b","confirm_sensitive":true}`),
		ctMCPDbCall(13, `{"operation":"sample",`+rd+`,"table":"nothing:[0-9]?","confirm_sensitive":true}`),
		ctMCPDbCall(14, `{"operation":"sample",`+rd+`,"table":"gone","confirm_sensitive":true}`),
		ctMCPDbCall(15, `{"operation":"sample",`+rd+`,"table":"board"}`),
	), ctMCPDbCase{redis: ctMCPDbRedisServer()}))
	ctMCPAddTool("tool-db-redis-valkey", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview","dsn":"rediss://replica:6380/10"}`),
	), ctMCPDbCase{redis: ctMCPDbRedisWith(func(s *ctMCPDbRedis) {
		s.Info[""] = "valkey_version:8.0.1\r\nredis_version:7.2.4\r\nrole:slave\r\nused_memory:99999999999999999999\r\nconnected_clients:-4\r\n"
		s.Config = nil
	})}))
	redisAll := ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview",`+rd+`}`),
		ctMCPDbCall(2, `{"operation":"schema",`+rd+`}`),
		ctMCPDbCall(3, `{"operation":"relations",`+rd+`}`),
		ctMCPDbCall(4, `{"operation":"stats",`+rd+`}`),
		ctMCPDbCall(5, `{"operation":"sample",`+rd+`,"table":"user:42:name","confirm_sensitive":true}`),
	)
	ctMCPAddTool("tool-db-redis-empty", ctMCPDbSpec(redisAll, ctMCPDbCase{redis: &ctMCPDbRedis{}}))
	ctMCPAddTool("tool-db-redis-connect-error", ctMCPDbSpec(redisAll, ctMCPDbCase{redis: &ctMCPDbRedis{
		ConnectError: "dbinspect: ping redis://:[redacted]@cache:6379/0: WRONGPASS invalid username-password pair or user is disabled.",
	}}))
	ctMCPAddTool("tool-db-redis-info-error", ctMCPDbSpec(redisAll, ctMCPDbCase{redis: &ctMCPDbRedis{
		InfoError: "NOPERM this user has no permissions to run the 'info' command",
	}}))
	ctMCPAddTool("tool-db-redis-key-errors", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"schema",`+rd+`}`),
		ctMCPDbCall(2, `{"operation":"sample",`+rd+`,"table":"user:42:name","confirm_sensitive":true}`),
		ctMCPDbCall(3, `{"operation":"sample",`+rd+`,"table":"session:*","confirm_sensitive":true}`),
	), ctMCPDbCase{redis: ctMCPDbRedisWith(func(s *ctMCPDbRedis) {
		s.Scans[1].Error = "LOADING Redis is loading the dataset in memory"
		s.TypeErrors = map[string]string{"user:42:name": "NOPERM no TYPE"}
	})}))

	ctMCPAddTool("tool-db-mongo", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview",`+mg+`}`),
		ctMCPDbCall(2, `{"operation":"schema",`+mg+`}`),
		ctMCPDbCall(3, `{"operation":"schema",`+mg+`,"schema":"analytics"}`),
		ctMCPDbCall(4, `{"operation":"relations",`+mg+`}`),
		ctMCPDbCall(5, `{"operation":"stats",`+mg+`}`),
		ctMCPDbCall(6, `{"operation":"stats",`+mg+`,"schema":"analytics"}`),
		ctMCPDbCall(7, `{"operation":"sample",`+mg+`,"table":"users","confirm_sensitive":true}`),
		ctMCPDbCall(8, `{"operation":"sample","dsn":"mongodb://mongo1","table":"app.users","confirm_sensitive":true,"limit":1}`),
		ctMCPDbCall(9, `{"operation":"sample","dsn":"mongodb://mongo1","table":"users","confirm_sensitive":true}`),
		ctMCPDbCall(10, `{"operation":"sample",`+mg+`,"table":"nope","confirm_sensitive":true}`),
		ctMCPDbCall(11, `{"operation":"sample",`+mg+`,"table":"orders","confirm_sensitive":true}`),
		ctMCPDbCall(12, `{"operation":"sample",`+mg+`,"table":"users"}`),
	), ctMCPDbCase{mongo: ctMCPDbMongoServer()}))
	ctMCPAddTool("tool-db-mongo-all-dbs", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview","dsn":"mongodb://mongo1"}`),
	), ctMCPDbCase{mongo: ctMCPDbMongoWith(func(s *ctMCPDbMongo) {
		s.Commands = append(s.Commands, ctMCPDbMongoCmd{DB: "admin", Name: "dbStats", Reply: ctMCPDbRaw(`{"collections":1,"dataSize":0,"indexSize":0}`)})
	})}))
	mongoAll := ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview",`+mg+`}`),
		ctMCPDbCall(2, `{"operation":"schema",`+mg+`}`),
		ctMCPDbCall(3, `{"operation":"relations",`+mg+`}`),
		ctMCPDbCall(4, `{"operation":"stats",`+mg+`}`),
		ctMCPDbCall(5, `{"operation":"sample",`+mg+`,"table":"users","confirm_sensitive":true}`),
	)
	ctMCPAddTool("tool-db-mongo-connect-error", ctMCPDbSpec(mongoAll, ctMCPDbCase{mongo: &ctMCPDbMongo{
		ConnectError: "dbinspect: ping mongodb://ops:[redacted]@mongo1:27017,mongo2:27017/app?replicaSet=rs0: server selection error: context deadline exceeded",
	}}))
	ctMCPAddTool("tool-db-mongo-errors", ctMCPDbSpec(mongoAll, ctMCPDbCase{mongo: ctMCPDbMongoWith(func(s *ctMCPDbMongo) {
		s.Commands = s.Commands[:2]
		s.CollectionErrors = map[string]string{"app": "(Unauthorized) not authorized"}
		s.FindErrors = map[string]string{"app.users": "(QueryExceededMemoryLimitNoDiskUseAllowed) too big"}
	})}))
	ctMCPAddTool("tool-db-mongo-list-dbs-error", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"schema","dsn":"mongodb://mongo1/"}`),
		ctMCPDbCall(2, `{"operation":"overview",`+mg+`}`),
	), ctMCPDbCase{mongo: ctMCPDbMongoWith(func(s *ctMCPDbMongo) {
		s.DatabasesError = "(Unauthorized) command listDatabases requires authentication"
		s.Commands = s.Commands[2:3]
	})}))
	ctMCPAddTool("tool-db-mongo-no-server-facts", ctMCPDbSpec(ctMCPSession(
		ctMCPDbCall(1, `{"operation":"overview",`+mg+`}`),
	), ctMCPDbCase{mongo: ctMCPDbMongoWith(func(s *ctMCPDbMongo) { s.Commands = s.Commands[2:3] })}))

	sqlite := ctMCPSession(
		// Not recorded: an overview of a database file (it names the file by its path on the
		// recording host) and a file that does not exist (modernc and the Rust build's SQLite
		// binding word the open error differently).
		ctMCPDbCall(1, `{"operation":"schema","dsn":"data/app.db"}`),
		ctMCPDbCall(2, `{"operation":"schema","dsn":"sqlite://data/app.db","schema":"other"}`),
		ctMCPDbCall(3, `{"operation":"relations","dsn":"data/app.db"}`),
		ctMCPDbCall(4, `{"operation":"stats","dsn":"file:data/app.db"}`),
		ctMCPDbCall(5, `{"operation":"sample","dsn":"data/app.db","table":"main.orders","confirm_sensitive":true}`),
		ctMCPDbCall(6, `{"operation":"sample","dsn":"file:data/app.db","table":"order_emails","confirm_sensitive":true,"limit":1}`),
		ctMCPDbCall(7, `{"operation":"sample","dsn":"data/app.db","table":"nope","confirm_sensitive":true}`),
		ctMCPDbCall(8, `{"operation":"schema","dsn":"sqlite://"}`),
		ctMCPDbCall(9, `{"operation":"sample","dsn":"data/app.db","table":"orders"}`),
	)
	ctMCPAddTool("tool-db-sqlite", ctMCPDbSpec(sqlite, ctMCPDbCase{root: true}))
}
