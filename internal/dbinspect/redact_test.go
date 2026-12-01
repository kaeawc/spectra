package dbinspect

import (
	"context"
	"strings"
	"testing"
)

// The inputs of #990 and of the three reviews of the MySQL DSN redaction: each
// is masked or redacted whole, and a redacted DSN redacts to itself.
func TestRedactDSNLeakRegressions(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, in, want string }{
		// JDBC URLs: the prefix is peeled and the rest redacted as its own DSN.
		{"jdbc query password", "jdbc:postgresql://db:5432/app?user=u&password=s3cret",
			"jdbc:postgresql://db:5432/app?user=u&password=[redacted]"},
		{"jdbc mysql query password", "jdbc:mysql://db/app?password=s3cret", "jdbc:mysql://db/app?password=[redacted]"},
		{"jdbc ssl password", "jdbc:mysql://db/app?user=u&sslpassword=s3cret", "jdbc:mysql://db/app?user=u&sslpassword=[redacted]"},
		{"jdbc userinfo password", "jdbc:postgresql://u:s3cret@db/app", "jdbc:postgresql://u:[redacted]@db/app"},
		{"jdbc prefix case", "JDBC:postgresql://u:s3cret@db/app", "JDBC:postgresql://u:[redacted]@db/app"},
		{"jdbc without a secret", "jdbc:postgresql://db/app", "jdbc:postgresql://db/app"},
		{"jdbc properties", "jdbc:sqlserver://h;user=a;password=s3cret", "jdbc:sqlserver://h;user=a;password=[redacted]"},
		{"jdbc properties without a secret", "jdbc:sqlserver://h;databaseName=x", "jdbc:sqlserver://h;databaseName=x"},
		{"jdbc properties behind a port", "jdbc:sqlserver://h:1433;databaseName=x;password=s3cret",
			"jdbc:sqlserver://h:1433;databaseName=x;password=[redacted]"},
		{"jdbc query then properties", "jdbc:mysql://db/app?password=s3cret;sslpassword=k3y", "jdbc:mysql://db/app?password=[redacted];sslpassword=[redacted]"},
		{"jdbc properties holding an at", "jdbc:sqlserver://h;user=a@b;password=s3cret", "jdbc:[redacted]"},
		{"jdbc userinfo password holding a semicolon", "jdbc:postgresql://u:pa;ss@db/app", "jdbc:[redacted]"},
		{"jdbc properties bad key", "jdbc:sqlserver://h;pass%zzword=s", "jdbc:[redacted]"},
		{"jdbc query bad key", "jdbc:mysql://db/app?pass%zzword=s3cret", "jdbc:[redacted]"},
		{"jdbc oracle with slashes", "jdbc:oracle:thin:u/s3cret@//host:1521/svc", "jdbc:oracle:[redacted]@//host:1521/svc"},
		{"jdbc oracle thin sid", "jdbc:oracle:thin:u/s3cret@host:1521:sid", "jdbc:[redacted]"},
		{"jdbc twice", "jdbc:jdbc:postgresql://db/app?password=s3cret", "jdbc:jdbc:postgresql://db/app?password=[redacted]"},
		{"jdbc only", "jdbc:", "jdbc:"},
		// A URL password holding "#" or "?" before the "@": libpq reads the userinfo to the "@".
		{"url password after hash", "postgres://u:2024#s3cret@db/app", "postgres://u:[redacted]@db/app"},
		{"url password after question mark", "postgres://u:?s3cret@db/app", "postgres://u:[redacted]@db/app"},
		{"url password with hash and query password", "postgres://u:pa#ss@db/app?password=x",
			"postgres://u:[redacted]@db/app?password=[redacted]"},
		{"url password with question mark and a fragment", "postgres://u:p?x@db/app#frag@x", "[redacted]"},
		{"url empty user and hash password", "postgres://:#s3cret@h/db", "postgres://:[redacted]@h/db"},
		{"redis url hash password", "redis://:2024#s3cret@cache/0", "redis://:[redacted]@cache/0"},
		{"url no path hash before the last at", "postgres://u:pw@h#a@b", "postgres://u:[redacted]@b"},
		{"url no path query value with at", "postgres://u:p@db?application_name=a@b", "postgres://u:[redacted]@b"},
		{"url user holding hash no password", "postgres://u#x@db/app", "[redacted]"},
		{"url hash in the query is not userinfo", "postgres://u:p@h/db?x=a#b@c", "[redacted]"},
		// A scheme-named user whose password starts with "//" and holds "?k=v".
		{"mysql scheme user with a query-looking password", "mysql://a?x=b@tcp(db)/o", "[redacted]"},
		// Mixed forms: every redactor runs and an unbounded credential fails closed.
		{"native credentials beside a keyword password", "app:s3cret@/db password=x", "app:[redacted]@/db password=[redacted]"},
		{"native credentials beside both keyword secrets", "app:s3cret@/db password=x sslpassword=y",
			"app:[redacted]@/db password=[redacted] sslpassword=[redacted]"},
		{"native credentials with a space beside a keyword password", "app:s3 cret@/db password=x",
			"app:[redacted]@/db password=[redacted]"},
		{"native user with equals", "a=b:s3cret@/db", "a=b:[redacted]@/db"},
		{"native user with equals and a keyword password", "a=b:s3cret@/db password=x", "a=b:[redacted]@/db password=[redacted]"},
		{"native user with equals and a spaced password", "a=b:s3 cret@/db", "a=b:[redacted]@/db"},
		{"driver suffix scheme keeps its query", "postgresql+psycopg://u@h/db?application_name=a@tcp(b)/&password=s3cret",
			"postgresql+psycopg://u@h/db?application_name=a@tcp(b)/&password=[redacted]"},
		{"driver suffix scheme userinfo", "mysql+pymysql://u:p@h/db?password=x", "mysql+pymysql://u:[redacted]@h/db?password=[redacted]"},
		{"unknown scheme masks its query too", "foo://u@h/db?application_name=a@tcp(b)/&password=s3cret",
			"foo:[redacted]@tcp(b)/&password=[redacted]"},
		{"unknown scheme query with a bad key", "foo://u@h/db?pass%zzword=s3cret&a=b@tcp(c)/", "[redacted]"},
		{"libpq values with a colon and an at stay apart", "host=db:5432 user=a@b.c dbname=a/b", "[redacted]"},
		{"libpq value with a colon and an at together", "host=db user=a:b@c.com", "host=db user=a:[redacted]@c.com"},
		{"libpq value with an at", "host=db user=a@b.c dbname=a/b", "host=db user=a@b.c dbname=a/b"},
		// Review of #991: a path-less URL with an "@" in a query value keeps its query masking.
		{"path-less url query at then password", "postgres://h:5432?application_name=a@b&password=s3cret", "[redacted]"},
		{"path-less url with userinfo query at then password", "postgres://u:p@h?application_name=a@b&password=s3cret", "[redacted]"},
		{"path-less url query slash then password", "postgres://h:5432?application_name=a@b&sslrootcert=/x&password=s3cret", "[redacted]"},
		{"path-less mongo query at then key password", "mongodb://h:27017?a=b@c&tlsCertificateKeyFilePassword=s3cret", "[redacted]"},
		{"path-less url query without a secret", "postgres://u:p@h?application_name=app", "postgres://u:[redacted]@h?application_name=app"},
		// Oracle "user/password@" with no "/" after the "@", and Connector/J host properties.
		{"oracle descriptor", "jdbc:oracle:thin:scott/s3cret@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=h)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=s)))", "[redacted]"},
		{"oracle alias with a wallet", `jdbc:oracle:thin:scott/s3cret@mydb_high?TNS_ADMIN=C:\wallet`, "[redacted]"},
		{"oracle alias with a property", "jdbc:oracle:thin:scott/s3cret@mydb_high?oracle.net.ssl_server_dn_match=true", "[redacted]"},
		{"connector/j host group", "jdbc:mysql://(host=h,port=3306,user=u,password=s3cret)/db", "[redacted]"},
		{"connector/j address group", "jdbc:mysql://address=(host=h)(port=3306)(user=u)(password=s3cret)/db", "[redacted]"},
		{"connector/j host group without a secret", "jdbc:mysql://(host=h,port=3306)/db", "jdbc:mysql://(host=h,port=3306)/db"},
		// A ";" inside a secret value.
		{"sqlserver braced value", "jdbc:sqlserver://h;password={s3;cret}", "jdbc:[redacted]"},
		{"jdbc query value with a semicolon", "jdbc:postgresql://h/db?password=a;b", "jdbc:[redacted]"},
		{"url query value with a semicolon", "postgres://h/db?password=a;b", "[redacted]"},
		{"url query secret then a keyed semicolon parameter", "mongodb://h/db?tlsCertificateKeyFilePassword=k;authSource=admin",
			"mongodb://h/db?tlsCertificateKeyFilePassword=[redacted];authSource=admin"},
		// An unencoded "/" in a URL password.
		{"mongo password with a slash", "mongodb://u:/s3cret@h/db", "[redacted]"},
		{"redis password with a slash behind digits", "redis://:12/s3cret@h", "[redacted]"},
		// The safety net: an "@" after a ":" that no redactor masked, or a secret-looking key with an unmasked value.
		{"native password with spaces and equals", "a=b:s3 c=d@/db", "[redacted]"},
		{"token key", "https://x.example/api?token=abc", "[redacted]"},
		{"secret key in keyword form", "host=db secret=abc", "[redacted]"},
		{"pwd key in keyword form", "host=db pwd=abc", "[redacted]"},
		{"password key with a colon", "host=db password:abc", "[redacted]"},
		{"user and host only", "postgres://app@db.internal/orders", "postgres://app@db.internal/orders"},
		{"secret in a host name is not a key", "postgres://u@secret-db.internal:5432/x", "postgres://u@secret-db.internal:5432/x"},
		// Earlier reviews of the native DSN redaction.
		{"native at in the password and a second network", "u:p@tcp(x)@tcp(h)/db", "u:[redacted]@tcp(h)/db"},
		{"keyword password beside a net marker in a later value", "host=db password=s3 application_name=x@tcp(y)",
			"host=db password=[redacted] application_name=x@tcp(y)"},
		{"keyword password with an escaped quote", `host=db password='s3\'cr et'`, "host=db password=[redacted]"},
		{"url percent-encoded at", "postgres://u%40x:p%40ss@h/db", "postgres://u%40x:[redacted]@h/db"},
		{"url ipv6 host", "postgres://u:p@[::1]:5432/db", "postgres://u:[redacted]@[::1]:5432/db"},
		{"native ipv6 host", "app:p@[::1]:3306", "app:[redacted]@[::1]:3306"},
		{"url query key upper case", "postgres://u@h/db?PASSWORD=s3cret", "postgres://u@h/db?PASSWORD=[redacted]"},
		{"keyword upper case", "HOST=db PASSWORD=s3cret", "HOST=db PASSWORD=[redacted]"},
		{"url newline", "postgres://u:p@h/db\n", "[redacted]"},
		{"native newline in the password", "app:s3\ncret@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		{"native empty user", ":pw@tcp(db)/o", ":[redacted]@tcp(db)/o"},
		{"native empty password", "app:@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		{"native host only", "app:s3cret@db", "app:[redacted]@db"},
		{"native url with a query password", "app://s3cret@tcp(db)/o?password=k", "app:[redacted]@tcp(db)/o?password=[redacted]"},
		{"url path bad escape", "postgres://u:s3cret@h/x%zz", "[redacted]"},
		{"url fragment bad escape", "postgres://u:s3cret@h/x#%zz", "[redacted]"},
		{"password that is the mask text", "postgres://u:[redacted]@h/db", "postgres://u:[redacted]@h/db"},
	}
	for _, tt := range tests {
		got := RedactDSN(tt.in)
		if got != tt.want {
			t.Errorf("%s: RedactDSN(%q) = %q, want %q", tt.name, tt.in, got, tt.want)
		}
		if again := RedactDSN(tt.want); strings.Contains(tt.want, "[redacted]") && again != tt.want {
			t.Errorf("%s: RedactDSN is not idempotent: RedactDSN(%q) = %q", tt.name, tt.want, again)
		}
	}
}

// Whichever way these DSNs are read, none of the secrets reaches the output.
func TestRedactDSNLeakRegressionsNeverEchoASecret(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, secret string }{
		{"jdbc:postgresql://db:5432/app?user=u&password=s3cret", "s3cret"},
		{"jdbc:sqlserver://h;password=s3cret", "s3cret"},
		{"jdbc:sqlserver://h:1433;password=s3cret", "s3cret"},
		{"jdbc:oracle:thin:u/s3cret@host:1521:sid", "s3cret"},
		{"postgres://u:2024#s3cret@db/app", "s3cret"},
		{"postgres://u:?s3cret@db/app", "s3cret"},
		{"postgres://u:2024#s3cret@db/app", "2024"},
		{"postgres://h:5432?application_name=a@b&password=s3cret", "s3cret"},
		{"jdbc:oracle:thin:scott/s3cret@mydb_high?TNS_ADMIN=C:/wallet", "s3cret"},
		{"jdbc:mysql://(host=h,password=s3cret)/db", "s3cret"},
		{"jdbc:sqlserver://h;password={s3;cret}", "cret"},
		{"jdbc:postgresql://h/db?password=a1;b2", "b2"},
		{"mongodb://u:/s3cret@h/db", "s3cret"},
		{"redis://:12/s3cret@h", "s3cret"},
		{"a=b:s3 c=d@/db", "c=d"},
		{"mysql://a?x=b@tcp(db)/o", "x=b"},
		{"app:s3cret@/db password=x", "s3cret"},
		{"app:s3cret@/db password=x", "password=x"},
		{"a=b:s3cret@/db", "s3cret"},
		{"postgresql+psycopg://u@h/db?application_name=a@tcp(b)/&password=s3cret", "s3cret"},
		{"foo://u@h/db?application_name=a@tcp(b)/&password=s3cret", "s3cret"},
	}
	for _, tt := range tests {
		if got := RedactDSN(tt.in); strings.Contains(got, tt.secret) {
			t.Errorf("RedactDSN(%q) = %q leaks %q", tt.in, got, tt.secret)
		}
	}
}

func TestDiscoverEnvRedactsJDBCAndHashPasswords(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"DATABASE_URL": "jdbc:postgresql://db:5432/app?user=u&password=s3cret",
		"POSTGRES_URL": "jdbc:postgresql://u:s3cret@db/app",
		"POSTGRES_DSN": "postgres://u:2024#s3cret@db/app",
		"MONGO_URL":    "app:s3cret@/db password=x",
		"MONGODB_URI":  "a=b:s3cret@/db",
		"REDIS_URL":    "jdbc:sqlserver://h;password=s3cret",
	}
	got := DiscoverEnv(func(k string) string { return env[k] })
	want := map[string]EnvHint{
		"DATABASE_URL": {Name: "DATABASE_URL", Value: "jdbc:postgresql://db:5432/app?user=u&password=[redacted]"},
		"POSTGRES_URL": {Name: "POSTGRES_URL", Engine: EnginePostgres, Value: "jdbc:postgresql://u:[redacted]@db/app"},
		"POSTGRES_DSN": {Name: "POSTGRES_DSN", Engine: EnginePostgres, Value: "postgres://u:[redacted]@db/app"},
		"MONGO_URL":    {Name: "MONGO_URL", Engine: EngineMongo, Value: "app:[redacted]@/db password=[redacted]"},
		"MONGODB_URI":  {Name: "MONGODB_URI", Engine: EngineMongo, Value: "a=b:[redacted]@/db"},
		"REDIS_URL":    {Name: "REDIS_URL", Engine: EngineRedis, Value: "jdbc:sqlserver://h;password=[redacted]"},
	}
	if len(got) != len(want) {
		t.Fatalf("DiscoverEnv = %+v, want %d hints", got, len(want))
	}
	for _, h := range got {
		if h != want[h.Name] {
			t.Errorf("DiscoverEnv %s = %+v, want %+v", h.Name, h, want[h.Name])
		}
	}
}

// A parser error that quotes the DSN is never printed: the redacted DSN and a
// fixed reason are.
func TestConnectParseErrorsNameNoSecret(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		connect func(string) error
		dsn     string
		secret  string
		want    string
	}{
		{"postgres spaced equals", connectPostgresErr, "host=db port=x password = s3cret", "s3cret",
			"dbinspect: parse dsn host=db port=x password=[redacted]: invalid DSN"},
		{"postgres space after equals", connectPostgresErr, "host=db port=x password= s3cret", "s3cret",
			"dbinspect: parse dsn host=db port=x password=[redacted]: invalid DSN"},
		{"postgres quoted escape", connectPostgresErr, `host=db port=x password='a\' s3cret'`, "s3cret",
			"dbinspect: parse dsn host=db port=x password=[redacted]: invalid DSN"},
		{"postgres url", connectPostgresErr, "postgres://u:s3cret@db:port/app", "s3cret",
			"dbinspect: parse dsn [redacted]: invalid DSN"},
		{"redis bad port", connectRedisErr, "redis://:s3cret@cache:port/0", "s3cret",
			"dbinspect: parse dsn [redacted]: redis: invalid URL"},
		{"redis bad database", connectRedisErr, "redis://:s3cret@cache:6379/x", "s3cret",
			"dbinspect: parse dsn redis://:[redacted]@cache:6379/x: redis: invalid URL"},
		{"redis password with a slash", connectRedisErr, "redis://:12/s3cret@h", "s3cret",
			"dbinspect: parse dsn [redacted]: redis: invalid URL"},
		{"sqlite bad escape", connectSQLiteErr, "sqlite://:s3cret@h/x%zz.db", "s3cret",
			"dbinspect: parse dsn [redacted]: invalid URL"},
		{"sqlite bad port", connectSQLiteErr, "sqlite://:s3cret@h:port/x.db", "s3cret",
			"dbinspect: parse dsn [redacted]: invalid URL"},
	}
	for _, tt := range tests {
		err := tt.connect(tt.dsn)
		if err == nil {
			t.Errorf("%s: %q connected", tt.name, tt.dsn)
			continue
		}
		if err.Error() != tt.want || strings.Contains(err.Error(), tt.secret) {
			t.Errorf("%s: error = %q, want %q", tt.name, err, tt.want)
		}
	}
}

func connectPostgresErr(dsn string) error {
	_, err := ConnectPostgres(context.Background(), dsn)
	return err
}

func connectRedisErr(dsn string) error {
	_, err := ConnectRedis(context.Background(), dsn)
	return err
}

func connectSQLiteErr(dsn string) error {
	_, err := ConnectSQLite(context.Background(), dsn)
	return err
}
