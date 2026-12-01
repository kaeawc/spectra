package dbinspect

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/netstate"
)

func TestRedactDSN(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"url with password", "postgres://app:s3cret@db.internal:5432/orders?sslmode=require",
			"postgres://app:[redacted]@db.internal:5432/orders?sslmode=require"},
		{"url without password", "postgres://app@db.internal/orders",
			"postgres://app@db.internal/orders"},
		{"keyword form", "host=db.internal user=app password=s3cret dbname=orders",
			"host=db.internal user=app password=[redacted] dbname=orders"},
		{"keyword form quoted", "host=db user=app password='s3 cret' dbname=orders",
			"host=db user=app password=[redacted] dbname=orders"},
		{"keyword form quoted escape", `password='it\'s a secret' host=db`,
			"password=[redacted] host=db"},
		{"keyword form spaced equals", "host=db password = s3cret dbname=orders",
			"host=db password=[redacted] dbname=orders"},
		{"keyword form unterminated quote", "host=db password='s3 cret",
			"host=db password=[redacted]"},
		{"keyword form quoted other value kept whole", "host=db application_name='a b' password=x",
			"host=db application_name='a b' password=[redacted]"},
		{"keyword form ssl key passphrase", "host=db sslpassword=k3y", "host=db sslpassword=[redacted]"},
		{"keyword form no password", "host=db dbname=orders", "host=db dbname=orders"},
		{"keyword form with a url-looking value", "host=/var/run/postgresql password=s3cret application_name=svc://x",
			"host=/var/run/postgresql password=[redacted] application_name=svc://x"},
		{"keyword form quoted url-looking value", "application_name='a://b c' password='s 3'",
			"application_name='a://b c' password=[redacted]"},
		{"url password in query", "postgres://user@db/app?password=s3cret&sslmode=require",
			"postgres://user@db/app?password=[redacted]&sslmode=require"},
		{"url sslpassword in query", "postgres://user@db/app?sslmode=require&sslpassword=k3y&connect_timeout=5",
			"postgres://user@db/app?sslmode=require&sslpassword=[redacted]&connect_timeout=5"},
		{"url both secrets in query keep order", "postgres://user@db/app?sslpassword=k3y&application_name=x&password=s3cret",
			"postgres://user@db/app?sslpassword=[redacted]&application_name=x&password=[redacted]"},
		{"url query keys match case-insensitively", "postgres://user@db/app?PassWord=s3cret&SSLPASSWORD=k3y",
			"postgres://user@db/app?PassWord=[redacted]&SSLPASSWORD=[redacted]"},
		{"url query key percent-encoded", "postgres://user@db/app?pass%77ord=s3cret",
			"postgres://user@db/app?pass%77ord=[redacted]"},
		{"url query password and userinfo password", "postgres://app:s3cret@db/orders?password=other",
			"postgres://app:[redacted]@db/orders?password=[redacted]"},
		{"url query empty password value", "postgres://user@db/app?password=&sslmode=disable",
			"postgres://user@db/app?password=[redacted]&sslmode=disable"},
		{"url query password without value kept", "postgres://user@db/app?password&sslmode=disable",
			"postgres://user@db/app?password&sslmode=disable"},
		{"url query only", "postgres://?host=/tmp&password=s3cret",
			"postgres:?host=/tmp&password=[redacted]"},
		{"url query secret value runs through hash", "mongodb://db/app?tls=true&tlsCertificateKeyFilePassword=ab#cd",
			"mongodb://db/app?tls=true&tlsCertificateKeyFilePassword=[redacted]"},
		{"url query secret key after hash", "mongodb://db/app?tls=true#&tlsCertificateKeyFilePassword=k3y",
			"mongodb://db/app?tls=true#&tlsCertificateKeyFilePassword=[redacted]"},
		{"url query hash before the query", "postgres://user@db/app#frag?password=s3cret",
			"postgres://user@db/app#frag?password=[redacted]"},
		{"url query key folds like the driver", "mongodb://db/app?tlsCertificate%E2%84%AAeyFilePassword=k3y&tls=true",
			"mongodb://db/app?tlsCertificate%E2%84%AAeyFilePassword=[redacted]&tls=true"},
		{"url query control character", "postgres://user@db/app?password=a\nb", "[redacted]"},
		{"keyword form key folds long s", "host=db pa\u017f\u017fword=x", "host=db pa\u017f\u017fword=[redacted]"},
		{"url query semicolon separator", "mongodb://db/app?authSource=admin;tlsCertificateKeyFilePassword=k3y",
			"mongodb://db/app?authSource=admin;tlsCertificateKeyFilePassword=[redacted]"},
		{"mongo client key passphrase", "mongodb://u:p@h1,h2/app?tls=true&tlsCertificateKeyFilePassword=k3y&sslClientCertificateKeyPassword=k4y",
			"mongodb://u:[redacted]@h1,h2/app?tls=true&tlsCertificateKeyFilePassword=[redacted]&sslClientCertificateKeyPassword=[redacted]"},
		{"mysql url password in query", "mysql://app@db:3306/orders?password=s3cret&tls=true",
			"mysql://app@db:3306/orders?password=[redacted]&tls=true"},
		{"redis url password in query", "redis://cache:6379/0?password=s3cret&dial_timeout=3",
			"redis://cache:6379/0?password=[redacted]&dial_timeout=3"},
		{"url query other keys with password in the name kept", "postgres://user@db/app?passfile=/x/.pgpass&sslmode=require",
			"postgres://user@db/app?passfile=/x/.pgpass&sslmode=require"},
		// The safety net: a key with "password" in its name and a value nobody masked redacts the whole DSN.
		{"url query key containing password with a value", "postgres://user@db/app?password_encryption=scram", "[redacted]"},
		{"url query key bad percent-encoding", "postgres://user@db/app?pass%zzword=s3cret", "[redacted]"},
		{"url query value bad percent-encoding still masked", "postgres://user@db/app?password=%zz", "postgres://user@db/app?password=[redacted]"},
		{"mysql native tcp", "app:s3cret@tcp(db:3306)/orders?parseTime=true&loc=UTC",
			"app:[redacted]@tcp(db:3306)/orders?parseTime=true&loc=UTC"},
		{"mysql native tcp with an invalid param", "app:s3cret@tcp(db)/o?parseTime=maybe",
			"app:[redacted]@tcp(db)/o?parseTime=maybe"},
		{"mysql native unix", "app:s3cret@unix(/var/run/mysqld.sock)/o", "app:[redacted]@unix(/var/run/mysqld.sock)/o"},
		{"mysql native no address", "app:s3cret@/o", "app:[redacted]@/o"},
		{"mysql native password with at and colon", "app:p@ss:w0rd@tcp(db)/o?tls=true", "app:[redacted]@tcp(db)/o?tls=true"},
		{"mysql native password with slash", "app:pa/ss@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		{"mysql native password with equals", "app:a=b@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		{"mysql native empty password", "app:@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		{"mysql native slash in params", "app:s3cret@tcp(db)/o?loc=Europe/Berlin", "app:[redacted]@tcp(db)/o?loc=Europe/Berlin"},
		{"mysql native at in params", "app:s3cret@tcp(db)/o?connectionAttributes=a@b:c", "[redacted]"},
		{"mysql native without password", "app@tcp(db)/o?parseTime=true", "app@tcp(db)/o?parseTime=true"},
		{"mysql native password query key", "app@tcp(db)/o?password=x", "[redacted]"},
		{"mysql native no slash", "app:s3cret@tcp(db)?parseTime=true", "app:[redacted]@tcp(db)?parseTime=true"},
		{"mysql native no slash no params", "app:s3cret@tcp(db)", "app:[redacted]@tcp(db)"},
		{"mysql native no slash host only", "app:s3cret@db", "app:[redacted]@db"},
		{"mysql native no slash password with at", "app:p@ss@tcp(db:3306)", "app:[redacted]@tcp(db:3306)"},
		{"mysql native no slash no password", "app@tcp(db)?parseTime=true", "app@tcp(db)?parseTime=true"},
		{"mysql native that parses as a url", "app://s3cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		{"mysql native that parses as a url with a user", "app://u:s3cret@unix(/var/run/mysqld.sock)/o", "app:[redacted]@unix(/var/run/mysqld.sock)/o"},
		{"mysql native user with equals", "a=b:pw@tcp(db)/o", "a=b:[redacted]@tcp(db)/o"},
		{"keyword form password holding a net marker", "host=db:5432 password=a@tcp(b/c", "host=db:5432 password=[redacted]"},
		{"keyword form with at and slash is not mysql", "host=db:5432 user=a@b.c password=s3cret dbname=x/y", "[redacted]"},
		{"keyword form with an at and no colon", "host=db user=a@b.c password=s3cret dbname=x/y",
			"host=db user=a@b.c password=[redacted] dbname=x/y"},
		{"keyword form password with at colon slash", "password=a:b@c/d host=db", "password=[redacted] host=db"},
		// Every redactor whose pattern appears runs: a driver network in a URL's query value
		// does not turn off the URL's own secret query keys.
		{"url query password beside a net marker in a value", "postgres://u@h/db?password=s3cret&application_name=a@tcp(b)",
			"postgres://u@h/db?password=[redacted]&application_name=a@tcp(b)"},
		{"mongo key password beside a net marker in a value", "mongodb://u@h/db?tlsCertificateKeyFilePassword=k3y&appname=a@unix(b)",
			"mongodb://u@h/db?tlsCertificateKeyFilePassword=[redacted]&appname=a@unix(b)"},
		{"url password holding a net marker", "postgres://u:p@tcp(x@h/db", "postgres://u:[redacted]@h/db"},
		{"url query secret after whitespace", "postgres://u:pw@h/db?x=1 password=s", "postgres://u:[redacted]@h/db?x=1 password=[redacted]"},
		// Keyword secrets are found whatever the first key is.
		{"keyword form behind a dotted key", "app.tenant=7 password=s3cret host=db:5432 user=ops@corp", "[redacted]"},
		{"keyword form behind a dotted key without an at", "app.tenant=7 password=s3cret host=db:5432",
			"app.tenant=7 password=[redacted] host=db:5432"},
		{"keyword form behind a dotted key quoted", "app.tenant=7  password='s 3' sslpassword=k host=db:5432 user=ops",
			"app.tenant=7 password=[redacted] sslpassword=[redacted] host=db:5432 user=ops"},
		// A native DSN behind a scheme or with a "/" in the password.
		{"native url with a slash in the password", "app://s/cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		{"native url with a question mark in the password", "app://s?cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		{"native with a slash in the password", "app:s3/cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		// A password the driver would cut inside cannot be bounded: the whole DSN goes.
		{"native no slash after a slash in the password", "app:s3/cret@tcp(db)?parseTime=true", "[redacted]"},
		{"native url no slash", "app://s3cret@tcp(db)?parseTime=true", "[redacted]"},
		{"native with a net marker in the params", "app:pw@tcp(db)/o?x=a@tcp(b)", "[redacted]"},
		{"native marker in a url path", "postgres://h/db/x@tcp(y)/o", "[redacted]"},
		{"native marker with no credentials", "/x@tcp(y)", "[redacted]"},
		{"native marker in an unknown url", "foo://h/x?a=b@tcp(c)", "[redacted]"},
		// A redacted DSN redacts to itself.
		{"url with a redacted password", "postgres://u:[redacted]@h/db", "postgres://u:[redacted]@h/db"},
		{"whole redacted", "[redacted]", "[redacted]"},
		{"bare string", "s3cret", "[redacted]"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		if got := RedactDSN(tt.in); got != tt.want {
			t.Errorf("%s: RedactDSN(%q) = %q, want %q", tt.name, tt.in, got, tt.want)
		}
		if got := RedactDSN(tt.want); strings.Contains(tt.want, "[redacted]") && got != tt.want {
			t.Errorf("%s: RedactDSN is not idempotent: RedactDSN(%q) = %q", tt.name, tt.want, got)
		}
	}
}

// TestRedactDSNNeverEchoesASecret pins the fail-closed rule: whichever way a
// DSN is read, none of these passwords reaches the output.
func TestRedactDSNNeverEchoesASecret(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, secret string }{
		{"app:s3cret@tcp(db)?parseTime=true", "s3cret"},
		{"app:s3cret@tcp(db)", "s3cret"},
		{"app://s3cret@tcp(db)/o", "s3cret"},
		{"app://s3cret@tcp(db)?parseTime=true", "s3cret"},
		{"app:s3/cret@tcp(db)?parseTime=true", "cret"},
		{"app://s/cret@tcp(db)/o", "cret"},
		{"a=b:s3cret@tcp(db)/o", "s3cret"},
		{"postgres://u@h/db?password=s3cret&application_name=a@tcp(b)", "s3cret"},
		{"mongodb://u@h/db?tlsCertificateKeyFilePassword=s3cret&a=b@unix(c)", "s3cret"},
		{"app.tenant=7 password=s3cret host=db:5432 user=ops@corp", "s3cret"},
		{"x.y=1 sslpassword='s3 cret' a=b@tcp(c)/d", "cret"},
		{"host=db password=s3cret@tcp(b/c", "s3cret"},
	}
	for _, tt := range tests {
		if got := RedactDSN(tt.in); strings.Contains(got, tt.secret) {
			t.Errorf("RedactDSN(%q) = %q leaks %q", tt.in, got, tt.secret)
		}
	}
}

func TestDiscoverConnections(t *testing.T) {
	t.Parallel()
	conns := []netstate.Connection{
		{PID: 101, Command: "orders-api", Proto: "tcp", LocalAddr: "127.0.0.1:52344", RemoteAddr: "10.0.0.5:5432", State: "established"},
		{PID: 102, Command: "reports", Proto: "tcp", LocalAddr: "[::1]:52345", RemoteAddr: "[::1]:3306", State: "established"},
		{PID: 103, Command: "browser", Proto: "tcp", LocalAddr: "127.0.0.1:52346", RemoteAddr: "142.250.1.1:443", State: "established"},
		{PID: 104, Command: "dns", Proto: "udp", LocalAddr: "127.0.0.1:5353", RemoteAddr: ""},
	}
	got := DiscoverConnections(conns)
	if len(got) != 2 {
		t.Fatalf("expected 2 candidates, got %d: %+v", len(got), got)
	}
	if got[0].Engine != EnginePostgres || got[0].PID != 101 || got[0].Port != 5432 {
		t.Errorf("unexpected postgres candidate: %+v", got[0])
	}
	if got[1].Engine != EngineMySQL || got[1].Port != 3306 {
		t.Errorf("unexpected mysql candidate: %+v", got[1])
	}
}

func TestDiscoverEnv(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"DATABASE_URL": "postgres://app:s3cret@db.internal/orders",
		"PGPASSWORD":   "s3cret",
		"PGHOST":       "db.internal",
	}
	got := DiscoverEnv(func(k string) string { return env[k] })
	if len(got) != 3 {
		t.Fatalf("expected 3 hints, got %d: %+v", len(got), got)
	}
	byName := map[string]EnvHint{}
	for _, h := range got {
		byName[h.Name] = h
	}
	if h := byName["DATABASE_URL"]; h.Engine != EnginePostgres || strings.Contains(h.Value, "s3cret") {
		t.Errorf("DATABASE_URL hint not redacted or engine wrong: %+v", h)
	}
	if h := byName["PGPASSWORD"]; h.Value != "[redacted]" {
		t.Errorf("PGPASSWORD value leaked: %+v", h)
	}
	if h := byName["PGHOST"]; h.Value != "db.internal" {
		t.Errorf("PGHOST should keep its value: %+v", h)
	}
}

func TestDiscoverEnvRedactsKeywordDSN(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"POSTGRES_DSN": "host=db user=app password='s3 cret' dbname=orders",
		"POSTGRES_URL": "host=db password=s3cret",
		"DATABASE_URL": "host=/var/run/postgresql password=s3cret application_name=svc://x",
	}
	got := DiscoverEnv(func(k string) string { return env[k] })
	want := []EnvHint{
		{Name: "DATABASE_URL", Value: "host=/var/run/postgresql password=[redacted] application_name=svc://x"},
		{Name: "POSTGRES_URL", Engine: EnginePostgres, Value: "host=db password=[redacted]"},
		{Name: "POSTGRES_DSN", Engine: EnginePostgres, Value: "host=db user=app password=[redacted] dbname=orders"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DiscoverEnv = %+v, want %+v", got, want)
	}
}

func TestDiscoverEnvRedactsMySQLDSN(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"DATABASE_URL": "app:s3cret@tcp(db)/o?parseTime=maybe",
		"POSTGRES_URL": "app:s3cret@unix(/var/run/mysqld.sock)/o",
		"POSTGRES_DSN": "app:p@ss:w0rd@/o",
		"MONGO_URL":    "app@tcp(db)/o",
		"REDIS_URL":    "app:s3cret@tcp(db)",
	}
	got := DiscoverEnv(func(k string) string { return env[k] })
	want := []EnvHint{
		{Name: "DATABASE_URL", Value: "app:[redacted]@tcp(db)/o?parseTime=maybe"},
		{Name: "POSTGRES_URL", Engine: EnginePostgres, Value: "app:[redacted]@unix(/var/run/mysqld.sock)/o"},
		{Name: "POSTGRES_DSN", Engine: EnginePostgres, Value: "app:[redacted]@/o"},
		{Name: "MONGO_URL", Engine: EngineMongo, Value: "app@tcp(db)/o"},
		{Name: "REDIS_URL", Engine: EngineRedis, Value: "app:[redacted]@tcp(db)"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DiscoverEnv = %+v, want %+v", got, want)
	}
}

func TestDiscoverEnvRedactsMySQLDSNEdges(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"DATABASE_URL": "app:s3cret@tcp(db)",
		"POSTGRES_URL": "app:s3/cret@tcp(db)?parseTime=true",
		"POSTGRES_DSN": "app://s3cret@tcp(db)/o",
		"MONGO_URL":    "app.tenant=7 password=s3cret host=db user=ops@corp",
		"MONGODB_URI":  "app:s3cret@db",
	}
	got := DiscoverEnv(func(k string) string { return env[k] })
	want := []EnvHint{
		{Name: "DATABASE_URL", Value: "app:[redacted]@tcp(db)"},
		{Name: "POSTGRES_URL", Engine: EnginePostgres, Value: "[redacted]"},
		{Name: "POSTGRES_DSN", Value: "app:[redacted]@tcp(db)/o"},
		{Name: "MONGODB_URI", Engine: EngineMongo, Value: "app:[redacted]@db"},
		{Name: "MONGO_URL", Engine: EngineMongo, Value: "app.tenant=7 password=[redacted] host=db user=ops@corp"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DiscoverEnv = %+v, want %+v", got, want)
	}
}

// fakeRows replays canned rows and assigns values by pointer type.
type fakeRows struct {
	cols   []string
	rows   [][]any
	cursor int
}

func (r *fakeRows) Next() bool {
	if r.cursor >= len(r.rows) {
		return false
	}
	r.cursor++
	return true
}

func (r *fakeRows) Scan(dest ...any) error {
	row := r.rows[r.cursor-1]
	if len(dest) != len(row) {
		return fmt.Errorf("scan: %d dests for %d values", len(dest), len(row))
	}
	for i, d := range dest {
		if err := assign(d, row[i]); err != nil {
			return fmt.Errorf("scan col %d: %w", i, err)
		}
	}
	return nil
}

func (r *fakeRows) Values() ([]any, error) { return r.rows[r.cursor-1], nil }
func (r *fakeRows) Columns() []string      { return r.cols }
func (r *fakeRows) Err() error             { return nil }
func (r *fakeRows) Close()                 {}

func assign(dest, v any) error {
	switch d := dest.(type) {
	case *string:
		*d = v.(string)
	case *bool:
		*d = v.(bool)
	case *int:
		*d = v.(int)
	case *int64:
		*d = v.(int64)
	case *[]string:
		*d = v.([]string)
	default:
		return fmt.Errorf("unsupported dest %T", dest)
	}
	return nil
}

// fakeConn returns canned rows for queries matched by substring.
type fakeConn struct {
	results map[string]*fakeRows
	queries []string
	args    [][]any
	closed  bool
}

func (c *fakeConn) Query(_ context.Context, sql string, args ...any) (Rows, error) {
	c.queries = append(c.queries, sql)
	c.args = append(c.args, args)
	for key, rows := range c.results {
		if strings.Contains(sql, key) {
			copied := *rows
			copied.cursor = 0
			return &copied, nil
		}
	}
	return nil, fmt.Errorf("fakeConn: no canned result for query: %s", sql)
}

func (c *fakeConn) Close(context.Context) error {
	c.closed = true
	return nil
}

func fakeOptions(c *fakeConn) Options {
	return Options{Connect: func(context.Context, string) (Conn, error) { return c, nil }}
}

func TestCollectOverview(t *testing.T) {
	t.Parallel()
	conn := &fakeConn{results: map[string]*fakeRows{
		"pg_database_size": {rows: [][]any{
			{"16.3", "orders", "app", true, int64(52428800), int64(7), 100},
		}},
		"GROUP BY n.nspname": {rows: [][]any{
			{"billing", 4},
			{"public", 12},
		}},
	}}
	got, err := CollectOverview(context.Background(), "postgres://x", fakeOptions(conn))
	if err != nil {
		t.Fatalf("CollectOverview: %v", err)
	}
	if got.ServerVersion != "16.3" || got.Database != "orders" || !got.ReadOnlySession {
		t.Errorf("unexpected overview: %+v", got)
	}
	if got.Connections != 7 || got.MaxConnections != 100 || got.SizeBytes != 52428800 {
		t.Errorf("unexpected capacity fields: %+v", got)
	}
	if len(got.Schemas) != 2 || got.Schemas[1].TableCount != 12 {
		t.Errorf("unexpected schemas: %+v", got.Schemas)
	}
	if !conn.closed {
		t.Error("connection not closed")
	}
}

func TestCollectSchema(t *testing.T) {
	t.Parallel()
	conn := &fakeConn{results: map[string]*fakeRows{
		"CASE c.relkind": {rows: [][]any{
			{"public", "orders", "table", int64(1500), int64(8192000)},
		}},
		"pg_attribute a": {rows: [][]any{
			{"public", "orders", "id", "bigint", false, "nextval('orders_id_seq')", true},
			{"public", "orders", "customer_email", "text", true, "", false},
		}},
		"pg_get_indexdef": {rows: [][]any{
			{"public", "orders", "orders_pkey", "CREATE UNIQUE INDEX orders_pkey ON public.orders USING btree (id)", true, true},
		}},
	}}
	got, err := CollectSchema(context.Background(), "postgres://x", "public", fakeOptions(conn))
	if err != nil {
		t.Fatalf("CollectSchema: %v", err)
	}
	if len(got.Tables) != 1 {
		t.Fatalf("expected 1 table, got %d", len(got.Tables))
	}
	tbl := got.Tables[0]
	if tbl.EstimatedRows != 1500 || len(tbl.Columns) != 2 || len(tbl.Indexes) != 1 {
		t.Errorf("unexpected table: %+v", tbl)
	}
	if !tbl.Columns[0].PrimaryKey || tbl.Columns[1].Name != "customer_email" {
		t.Errorf("unexpected columns: %+v", tbl.Columns)
	}
	for _, args := range conn.args {
		if len(args) != 1 || args[0] != "public" {
			t.Errorf("schema filter not bound: %v", args)
		}
	}
}

func TestCollectRelations(t *testing.T) {
	t.Parallel()
	conn := &fakeConn{results: map[string]*fakeRows{
		"pg_constraint": {rows: [][]any{
			{"orders_customer_fk", "public", "orders", []string{"customer_id"},
				"public", "customers", []string{"id"}, "c", "a"},
		}},
	}}
	got, err := CollectRelations(context.Background(), "postgres://x", "", fakeOptions(conn))
	if err != nil {
		t.Fatalf("CollectRelations: %v", err)
	}
	if len(got.ForeignKeys) != 1 {
		t.Fatalf("expected 1 foreign key, got %d", len(got.ForeignKeys))
	}
	fk := got.ForeignKeys[0]
	if fk.OnDelete != "cascade" || fk.OnUpdate != "no action" {
		t.Errorf("action codes not expanded: %+v", fk)
	}
	if fk.FromColumns[0] != "customer_id" || fk.ToTable != "customers" {
		t.Errorf("unexpected foreign key: %+v", fk)
	}
}

func TestCollectStats(t *testing.T) {
	t.Parallel()
	conn := &fakeConn{results: map[string]*fakeRows{
		"pg_stat_user_tables": {rows: [][]any{
			{"public", "orders", int64(12000), int64(340), int64(1500), int64(90),
				int64(8192000), "2026-08-29T02:11:00Z", ""},
		}},
	}}
	got, err := CollectStats(context.Background(), "postgres://x", "", fakeOptions(conn))
	if err != nil {
		t.Fatalf("CollectStats: %v", err)
	}
	if len(got.Tables) != 1 {
		t.Fatalf("expected 1 table, got %d", len(got.Tables))
	}
	if got.Tables[0].SeqScans != 12000 || got.Tables[0].LastVacuum != "2026-08-29T02:11:00Z" {
		t.Errorf("unexpected stats: %+v", got.Tables[0])
	}
}

func TestSampleTable(t *testing.T) {
	t.Parallel()
	when := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	conn := &fakeConn{results: map[string]*fakeRows{
		"to_regclass": {rows: [][]any{{"public", `weird"name`}}},
		"SELECT * FROM": {
			cols: []string{"id", "payload", "created_at"},
			rows: [][]any{{int64(1), []byte{0xde, 0xad}, when}},
		},
	}}
	got, err := SampleTable(context.Background(), "postgres://x", `public.weird"name`, 0, fakeOptions(conn))
	if err != nil {
		t.Fatalf("SampleTable: %v", err)
	}
	if got.Limit != 10 {
		t.Errorf("default limit = %d, want 10", got.Limit)
	}
	if got.Schema != "public" || got.Table != `weird"name` {
		t.Errorf("unexpected resolved table: %+v", got)
	}
	if len(got.Rows) != 1 || got.Rows[0][1] != `\xdead` || got.Rows[0][2] != "2026-08-30T12:00:00Z" {
		t.Errorf("unexpected rows: %+v", got.Rows)
	}
	sampleSQL := conn.queries[len(conn.queries)-1]
	if !strings.Contains(sampleSQL, `"public"."weird""name"`) {
		t.Errorf("identifier not quote-escaped: %s", sampleSQL)
	}
	if !strings.Contains(sampleSQL, "LIMIT $1") {
		t.Errorf("limit not bound: %s", sampleSQL)
	}
}

func TestSampleTableCapsLimit(t *testing.T) {
	t.Parallel()
	conn := &fakeConn{results: map[string]*fakeRows{
		"to_regclass":   {rows: [][]any{{"public", "orders"}}},
		"SELECT * FROM": {cols: []string{"id"}},
	}}
	got, err := SampleTable(context.Background(), "postgres://x", "orders", 99999, fakeOptions(conn))
	if err != nil {
		t.Fatalf("SampleTable: %v", err)
	}
	if got.Limit != maxSampleLimit {
		t.Errorf("limit = %d, want cap %d", got.Limit, maxSampleLimit)
	}
}

func TestSampleTableNotFound(t *testing.T) {
	t.Parallel()
	conn := &fakeConn{results: map[string]*fakeRows{
		"to_regclass": {},
	}}
	_, err := SampleTable(context.Background(), "postgres://x", "nope", 5, fakeOptions(conn))
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not-found error, got %v", err)
	}
}
