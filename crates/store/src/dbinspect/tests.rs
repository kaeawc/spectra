//! The ported `internal/dbinspect` tests for the engines this build has: `dbinspect_test.go`
//! (redaction, discovery, the postgres collectors on a fake connection) and `sqlite_test.go`
//! (the SQLite collectors end to end on a real file).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use spectra_base::proc::{FakeRunner, Output, match_exact};
use spectra_host::netstate::Connection;

use super::*;

/// A fresh directory removed on drop (Go's `t.TempDir`).
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new() -> TempDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("spectra-db-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        TempDir(dir)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn redact_dsn_masks_passwords() {
    let cases = [
        (
            "postgres://app:s3cret@db.internal:5432/orders?sslmode=require",
            "postgres://app:[redacted]@db.internal:5432/orders?sslmode=require",
        ),
        ("postgres://app@db.internal/orders", "[redacted]"),
        ("host=db.internal user=app password=s3cret dbname=orders", "host=db.internal user=app password=[redacted] dbname=orders"),
        ("s3cret", "[redacted]"),
        ("", ""),
        // Query-string secrets: values masked, other parameters and their order kept; keys match
        // case-insensitively after percent-decoding; `&` and `;` both separate parameters.
        ("postgres://user@db/app?password=s3cret&sslmode=require", "[redacted]"),
        ("postgres://user@db/app?sslmode=require&sslpassword=k3y&connect_timeout=5", "[redacted]"),
        ("postgres://user@db/app?sslpassword=k3y&application_name=x&password=s3cret", "[redacted]"),
        ("postgres://user@db/app?PassWord=s3cret&SSLPASSWORD=k3y", "[redacted]"),
        ("postgres://user@db/app?pass%77ord=s3cret", "[redacted]"),
        ("postgres://app:s3cret@db/orders?password=other", "postgres://app:[redacted]@db/orders?password=[redacted]"),
        ("postgres://user@db/app?password=&sslmode=disable", "[redacted]"),
        ("postgres://user@db/app?password&sslmode=disable", "[redacted]"),
        ("postgres://?host=/tmp&password=s3cret", "postgres:?host=/tmp&password=[redacted]"),
        (
            "mongodb://db/app?tls=true&tlsCertificateKeyFilePassword=ab#cd",
            "mongodb://db/app?tls=true&tlsCertificateKeyFilePassword=[redacted]",
        ),
        (
            "mongodb://db/app?tls=true#&tlsCertificateKeyFilePassword=k3y",
            "mongodb://db/app?tls=true#&tlsCertificateKeyFilePassword=[redacted]",
        ),
        ("postgres://user@db/app#frag?password=s3cret", "[redacted]"),
        (
            "mongodb://db/app?tlsCertificate%E2%84%AAeyFilePassword=k3y&tls=true",
            "mongodb://db/app?tlsCertificate%E2%84%AAeyFilePassword=[redacted]&tls=true",
        ),
        ("postgres://user@db/app?password=a\nb", "[redacted]"),
        ("host=db pa\u{17f}\u{17f}word=x", "host=db pa\u{17f}\u{17f}word=[redacted]"),
        (
            "mongodb://db/app?authSource=admin;tlsCertificateKeyFilePassword=k3y",
            "mongodb://db/app?authSource=admin;tlsCertificateKeyFilePassword=[redacted]",
        ),
        (
            "mongodb://u:p@h1,h2/app?tls=true&tlsCertificateKeyFilePassword=k3y&sslClientCertificateKeyPassword=k4y",
            "mongodb://u:[redacted]@h1,h2/app?tls=true&tlsCertificateKeyFilePassword=[redacted]&sslClientCertificateKeyPassword=[redacted]",
        ),
        ("mysql://app@db:3306/orders?password=s3cret&tls=true", "[redacted]"),
        ("redis://cache:6379/0?password=s3cret&dial_timeout=3", "redis://cache:6379/0?password=[redacted]&dial_timeout=3"),
        ("postgres://user@db/app?passfile=/x/.pgpass&sslmode=require", "[redacted]"),
        // The safety net: a key with "password" in its name and a value nobody masked redacts the whole DSN.
        ("postgres://user@db/app?password_encryption=scram", "[redacted]"),
        ("postgres://user@db/app?pass%zzword=s3cret", "[redacted]"),
        ("postgres://user@db/app?pass%+1word=s3cret", "[redacted]"),
        ("postgres://user@db/app?password=%zz", "[redacted]"),
        // Beyond Go's table: what url.Parse and url.String do at the edges.
        ("POSTGRES://u:p@h/x", "postgres://u:[redacted]@h/x"),
        ("redis://:p%40ss@cache:6379/0", "redis://:[redacted]@cache:6379/0"),
        ("mysql://a%2Fb:pw@h/db", "mysql://a%2Fb:[redacted]@h/db"),
        ("postgres://u:p@h:port/x", "[redacted]"),
        ("postgres://u:p%zz@h/x", "[redacted]"),
        ("sqlite://", "sqlite:"),
        ("sqlite:///abs/app.db", "sqlite:///abs/app.db"),
        ("host=a  PASSWORD=x", "host=a PASSWORD=[redacted]"),
        // Keyword values follow libpq: quoted values keep their spaces, a backslash escapes, and
        // whitespace may surround `=`.
        ("host=db user=app password='s3 cret' dbname=orders", "host=db user=app password=[redacted] dbname=orders"),
        (r"password='it\'s a secret' host=db", "password=[redacted] host=db"),
        ("host=db password = s3cret dbname=orders", "host=db password=[redacted] dbname=orders"),
        ("host=db password='s3 cret", "host=db password=[redacted]"),
        ("host=db application_name='a b' password=x", "host=db application_name='a b' password=[redacted]"),
        ("host=db sslpassword=k3y", "host=db sslpassword=[redacted]"),
        ("host=db dbname=orders", "host=db dbname=orders"),
        // go-sql-driver's native DSN has no scheme: the password is what ParseDSN reads, from
        // the first `:` of the credentials to the last `@` before the last `/`.
        ("app:s3cret@tcp(db:3306)/orders?parseTime=true&loc=UTC", "app:[redacted]@tcp(db:3306)/orders?parseTime=true&loc=UTC"),
        ("app:s3cret@tcp(db)/o?parseTime=maybe", "app:[redacted]@tcp(db)/o?parseTime=maybe"),
        ("app:s3cret@unix(/var/run/mysqld.sock)/o", "app:[redacted]@unix(/var/run/mysqld.sock)/o"),
        ("app:s3cret@/o", "app:[redacted]@/o"),
        ("app:p@ss:w0rd@tcp(db)/o?tls=true", "app:[redacted]@tcp(db)/o?tls=true"),
        ("app:pa/ss@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        ("app:a=b@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        ("app:@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        ("app:s3cret@tcp(db)/o?loc=Europe/Berlin", "app:[redacted]@tcp(db)/o?loc=Europe/Berlin"),
        ("app:s3cret@tcp(db)/o?connectionAttributes=a@b:c", "[redacted]"),
        ("app@tcp(db)/o?parseTime=true", "[redacted]"),
        // The driver has no password parameter: an unknown one is a session variable.
        ("app@tcp(db)/o?password=x", "[redacted]"),
        // Without a `/` the driver errors with "missing the slash", still naming the DSN.
        ("app:s3cret@tcp(db)?parseTime=true", "app:[redacted]@tcp(db)?parseTime=true"),
        ("app:s3cret@tcp(db)", "app:[redacted]@tcp(db)"),
        ("app:s3cret@db", "app:[redacted]@db"),
        ("app:p@ss@tcp(db:3306)", "app:[redacted]@tcp(db:3306)"),
        ("app@tcp(db)?parseTime=true", "[redacted]"),
        // A driver network makes it native even when it also looks like a URL or a keyword DSN.
        ("app://s3cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        ("app://u:s3cret@unix(/var/run/mysqld.sock)/o", "app:[redacted]@unix(/var/run/mysqld.sock)/o"),
        ("a=b:pw@tcp(db)/o", "a=b:[redacted]@tcp(db)/o"),
        ("host=db:5432 password=a@tcp(b/c", "host=db:5432 password=[redacted]"),
        // The same punctuation in a keyword DSN stays keyword form.
        ("host=db:5432 user=a@b.c password=s3cret dbname=x/y", "[redacted]"),
        ("host=db user=a@b.c password=s3cret dbname=x/y", "[redacted]"),
        ("password=a:b@c/d host=db", "password=[redacted] host=db"),
        // `://` inside a value does not make the DSN a URL.
        (
            "host=/var/run/postgresql password=s3cret application_name=svc://x",
            "host=/var/run/postgresql password=[redacted] application_name=svc://x",
        ),
        ("application_name='a://b c' password='s 3'", "application_name='a://b c' password=[redacted]"),
        // Every redactor whose pattern appears runs: a driver network in a URL's query value
        // does not turn off the URL's own secret query keys.
        ("postgres://u@h/db?password=s3cret&application_name=a@tcp(b)", "[redacted]"),
        ("mongodb://u@h/db?tlsCertificateKeyFilePassword=k3y&appname=a@unix(b)", "[redacted]"),
        ("postgres://u:p@tcp(x@h/db", "postgres://u:[redacted]@h/db"),
        ("postgres://u:pw@h/db?x=1 password=s", "postgres://u:[redacted]@h/db?x=1 password=[redacted]"),
        // Keyword secrets are found whatever the first key is.
        ("app.tenant=7 password=s3cret host=db:5432 user=ops@corp", "[redacted]"),
        ("app.tenant=7 password=s3cret host=db:5432", "app.tenant=7 password=[redacted] host=db:5432"),
        (
            "app.tenant=7  password='s 3' sslpassword=k host=db:5432 user=ops",
            "app.tenant=7 password=[redacted] sslpassword=[redacted] host=db:5432 user=ops",
        ),
        // A native DSN behind a scheme or with a "/" in the password.
        ("app://s/cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        ("app://s?cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        ("app:s3/cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        // A password the driver would cut inside cannot be bounded: the whole DSN goes.
        ("app:s3/cret@tcp(db)?parseTime=true", "[redacted]"),
        ("app://s3cret@tcp(db)?parseTime=true", "[redacted]"),
        ("app:pw@tcp(db)/o?x=a@tcp(b)", "[redacted]"),
        ("postgres://h/db/x@tcp(y)/o", "[redacted]"),
        ("/x@tcp(y)", "[redacted]"),
        ("foo://h/x?a=b@tcp(c)", "[redacted]"),
        // A redacted DSN redacts to itself.
        ("postgres://u:[redacted]@h/db", "postgres://u:[redacted]@h/db"),
        ("[redacted]", "[redacted]"),
    ];
    for (input, want) in cases {
        assert_eq!(redact_dsn(input), want, "{input}");
        if want.contains("[redacted]") {
            assert_eq!(redact_dsn(want), want, "not idempotent: {want}");
        }
    }
}

/// The fail-closed rule: whichever way a DSN is read, none of these passwords reaches the output.
#[test]
fn redact_dsn_never_echoes_a_secret() {
    let cases = [
        ("app:s3cret@tcp(db)?parseTime=true", "s3cret"),
        ("app:s3cret@tcp(db)", "s3cret"),
        ("app://s3cret@tcp(db)/o", "s3cret"),
        ("app://s3cret@tcp(db)?parseTime=true", "s3cret"),
        ("app:s3/cret@tcp(db)?parseTime=true", "cret"),
        ("app://s/cret@tcp(db)/o", "cret"),
        ("a=b:s3cret@tcp(db)/o", "s3cret"),
        ("postgres://u@h/db?password=s3cret&application_name=a@tcp(b)", "s3cret"),
        ("mongodb://u@h/db?tlsCertificateKeyFilePassword=s3cret&a=b@unix(c)", "s3cret"),
        ("app.tenant=7 password=s3cret host=db:5432 user=ops@corp", "s3cret"),
        ("x.y=1 sslpassword='s3 cret' a=b@tcp(c)/d", "cret"),
        ("host=db password=s3cret@tcp(b/c", "s3cret"),
    ];
    for (input, secret) in cases {
        let got = redact_dsn(input);
        assert!(!got.contains(secret), "{input} -> {got}");
    }
}

/// The inputs of #990 and of the three reviews of the MySQL DSN redaction (Go's
/// `TestRedactDSNLeakRegressions`): each is masked or redacted whole, and a redacted DSN redacts to
/// itself.
#[test]
fn redact_dsn_leak_regressions() {
    let cases = [
        // JDBC URLs: the prefix is peeled and the rest redacted as its own DSN.
        ("jdbc:postgresql://db:5432/app?user=u&password=s3cret", "jdbc:postgresql://db:5432/app?user=u&password=[redacted]"),
        ("jdbc:mysql://db/app?password=s3cret", "jdbc:mysql://db/app?password=[redacted]"),
        ("jdbc:mysql://db/app?user=u&sslpassword=s3cret", "jdbc:mysql://db/app?user=u&sslpassword=[redacted]"),
        ("jdbc:postgresql://u:s3cret@db/app", "jdbc:postgresql://u:[redacted]@db/app"),
        ("JDBC:postgresql://u:s3cret@db/app", "JDBC:postgresql://u:[redacted]@db/app"),
        ("jdbc:postgresql://db/app", "jdbc:postgresql://db/app"),
        ("jdbc:sqlserver://h;user=a;password=s3cret", "jdbc:sqlserver://h;user=a;password=[redacted]"),
        ("jdbc:sqlserver://h;databaseName=x", "jdbc:sqlserver://h;databaseName=x"),
        ("jdbc:sqlserver://h:1433;databaseName=x;password=s3cret", "jdbc:sqlserver://h:1433;databaseName=x;password=[redacted]"),
        ("jdbc:mysql://db/app?password=s3cret;sslpassword=k3y", "jdbc:[redacted]"),
        ("jdbc:sqlserver://h;user=a@b;password=s3cret", "jdbc:[redacted]"),
        ("jdbc:postgresql://u:pa;ss@db/app", "jdbc:[redacted]"),
        ("jdbc:sqlserver://h;pass%zzword=s", "jdbc:[redacted]"),
        ("jdbc:mysql://db/app?pass%zzword=s3cret", "jdbc:[redacted]"),
        ("jdbc:oracle:thin:u/s3cret@//host:1521/svc", "jdbc:oracle:[redacted]@//host:1521/svc"),
        ("jdbc:oracle:thin:u/s3cret@host:1521:sid", "jdbc:[redacted]"),
        ("jdbc:jdbc:postgresql://db/app?password=s3cret", "jdbc:jdbc:postgresql://db/app?password=[redacted]"),
        ("jdbc:", "jdbc:"),
        // A URL password holding "#" or "?" before the "@": libpq reads the userinfo to the "@".
        ("postgres://u:2024#s3cret@db/app", "postgres://u:[redacted]@db/app"),
        ("postgres://u:?s3cret@db/app", "postgres://u:[redacted]@db/app"),
        ("postgres://u:pa#ss@db/app?password=x", "postgres://u:[redacted]@db/app?password=[redacted]"),
        ("postgres://u:p?x@db/app#frag@x", "[redacted]"),
        ("postgres://:#s3cret@h/db", "postgres://:[redacted]@h/db"),
        ("redis://:2024#s3cret@cache/0", "redis://:[redacted]@cache/0"),
        ("postgres://u:pw@h#a@b", "postgres://u:[redacted]@b"),
        ("postgres://u:p@db?application_name=a@b", "postgres://u:[redacted]@b"),
        ("postgres://u#x@db/app", "[redacted]"),
        ("postgres://u:p@h/db?x=a#b@c", "[redacted]"),
        // A scheme-named user whose password starts with "//" and holds "?k=v".
        ("mysql://a?x=b@tcp(db)/o", "[redacted]"),
        // Mixed forms: every redactor runs and an unbounded credential fails closed.
        ("app:s3cret@/db password=x", "app:[redacted]@/db password=[redacted]"),
        ("app:s3cret@/db password=x sslpassword=y", "app:[redacted]@/db password=[redacted] sslpassword=[redacted]"),
        ("app:s3 cret@/db password=x", "app:[redacted]@/db password=[redacted]"),
        ("a=b:s3cret@/db", "a=b:[redacted]@/db"),
        ("a=b:s3cret@/db password=x", "a=b:[redacted]@/db password=[redacted]"),
        ("a=b:s3 cret@/db", "a=b:[redacted]@/db"),
        ("postgresql+psycopg://u@h/db?application_name=a@tcp(b)/&password=s3cret", "[redacted]"),
        ("mysql+pymysql://u:p@h/db?password=x", "mysql+pymysql://u:[redacted]@h/db?password=[redacted]"),
        ("foo://u@h/db?application_name=a@tcp(b)/&password=s3cret", "foo:[redacted]@tcp(b)/&password=[redacted]"),
        ("foo://u@h/db?pass%zzword=s3cret&a=b@tcp(c)/", "[redacted]"),
        ("host=db:5432 user=a@b.c dbname=a/b", "[redacted]"),
        ("host=db user=a:b@c.com", "host=db user=a:[redacted]@c.com"),
        ("host=db user=a@b.c dbname=a/b", "[redacted]"),
        // Review of #991: a path-less URL with an "@" in a query value keeps its query masking.
        ("postgres://h:5432?application_name=a@b&password=s3cret", "[redacted]"),
        ("postgres://u:p@h?application_name=a@b&password=s3cret", "[redacted]"),
        ("postgres://h:5432?application_name=a@b&sslrootcert=/x&password=s3cret", "[redacted]"),
        ("mongodb://h:27017?a=b@c&tlsCertificateKeyFilePassword=s3cret", "[redacted]"),
        ("postgres://u:p@h?application_name=app", "postgres://u:[redacted]@h?application_name=app"),
        // Oracle "user/password@" with no "/" after the "@", and Connector/J host properties.
        (
            "jdbc:oracle:thin:scott/s3cret@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=h)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=s)))",
            "[redacted]",
        ),
        ("jdbc:oracle:thin:scott/s3cret@mydb_high?TNS_ADMIN=C:\\wallet", "[redacted]"),
        ("jdbc:oracle:thin:scott/s3cret@mydb_high?oracle.net.ssl_server_dn_match=true", "[redacted]"),
        ("jdbc:mysql://(host=h,port=3306,user=u,password=s3cret)/db", "[redacted]"),
        ("jdbc:mysql://address=(host=h)(port=3306)(user=u)(password=s3cret)/db", "[redacted]"),
        ("jdbc:mysql://(host=h,port=3306)/db", "jdbc:mysql://(host=h,port=3306)/db"),
        // A ";" inside a secret value.
        ("jdbc:sqlserver://h;password={s3;cret}", "jdbc:[redacted]"),
        ("jdbc:postgresql://h/db?password=a;b", "jdbc:[redacted]"),
        ("postgres://h/db?password=a;b", "[redacted]"),
        ("mongodb://h/db?tlsCertificateKeyFilePassword=k;authSource=admin", "[redacted]"),
        // An unencoded "/" in a URL password.
        ("mongodb://u:/s3cret@h/db", "[redacted]"),
        ("redis://:12/s3cret@h", "[redacted]"),
        // The safety net: an "@" after a ":" that no redactor masked, or a secret-looking key with an unmasked value.
        ("a=b:s3 c=d@/db", "[redacted]"),
        ("https://x.example/api?token=abc", "[redacted]"),
        ("host=db secret=abc", "[redacted]"),
        ("host=db pwd=abc", "[redacted]"),
        ("host=db password:abc", "[redacted]"),
        ("postgres://app@db.internal/orders", "[redacted]"),
        ("postgres://u@secret-db.internal:5432/x", "[redacted]"),
        // Earlier reviews of the native DSN redaction.
        ("u:p@tcp(x)@tcp(h)/db", "u:[redacted]@tcp(h)/db"),
        ("host=db password=s3 application_name=x@tcp(y)", "[redacted]"),
        (r"host=db password='s3\'cr et'", "host=db password=[redacted]"),
        ("postgres://u%40x:p%40ss@h/db", "[redacted]"),
        ("postgres://u:p@[::1]:5432/db", "postgres://u:[redacted]@[::1]:5432/db"),
        ("app:p@[::1]:3306", "app:[redacted]@[::1]:3306"),
        ("postgres://u@h/db?PASSWORD=s3cret", "[redacted]"),
        ("HOST=db PASSWORD=s3cret", "HOST=db PASSWORD=[redacted]"),
        ("postgres://u:p@h/db\n", "[redacted]"),
        ("app:s3\ncret@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        (":pw@tcp(db)/o", ":[redacted]@tcp(db)/o"),
        ("app:@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        ("app:s3cret@db", "app:[redacted]@db"),
        ("app://s3cret@tcp(db)/o?password=k", "app:[redacted]@tcp(db)/o?password=[redacted]"),
        ("postgres://u:s3cret@h/x%zz", "[redacted]"),
        ("postgres://u:s3cret@h/x#%zz", "[redacted]"),
        ("postgres://u:[redacted]@h/db", "postgres://u:[redacted]@h/db"),
    ];
    for (input, want) in cases {
        assert_eq!(redact_dsn(input), want, "{input}");
        if want.contains("[redacted]") {
            assert_eq!(redact_dsn(want), want, "not idempotent: {want}");
        }
    }
}

#[test]
fn redact_dsn_leak_regressions_never_echo_a_secret() {
    let cases = [
        ("jdbc:postgresql://db:5432/app?user=u&password=s3cret", "s3cret"),
        ("jdbc:sqlserver://h;password=s3cret", "s3cret"),
        ("jdbc:sqlserver://h:1433;password=s3cret", "s3cret"),
        ("jdbc:oracle:thin:u/s3cret@host:1521:sid", "s3cret"),
        ("postgres://u:2024#s3cret@db/app", "s3cret"),
        ("postgres://u:?s3cret@db/app", "s3cret"),
        ("postgres://u:2024#s3cret@db/app", "2024"),
        ("postgres://h:5432?application_name=a@b&password=s3cret", "s3cret"),
        ("jdbc:oracle:thin:scott/s3cret@mydb_high?TNS_ADMIN=C:/wallet", "s3cret"),
        ("jdbc:mysql://(host=h,password=s3cret)/db", "s3cret"),
        ("jdbc:sqlserver://h;password={s3;cret}", "cret"),
        ("jdbc:postgresql://h/db?password=a1;b2", "b2"),
        ("mongodb://u:/s3cret@h/db", "s3cret"),
        ("redis://:12/s3cret@h", "s3cret"),
        ("a=b:s3 c=d@/db", "c=d"),
        ("mysql://a?x=b@tcp(db)/o", "x=b"),
        ("app:s3cret@/db password=x", "s3cret"),
        ("app:s3cret@/db password=x", "password=x"),
        ("a=b:s3cret@/db", "s3cret"),
        ("postgresql+psycopg://u@h/db?application_name=a@tcp(b)/&password=s3cret", "s3cret"),
        ("foo://u@h/db?application_name=a@tcp(b)/&password=s3cret", "s3cret"),
    ];
    for (input, secret) in cases {
        let got = redact_dsn(input);
        assert!(!got.contains(secret), "{input} -> {got}");
    }
}

#[test]
fn discover_env_redacts_jdbc_and_hash_passwords() {
    let env: BTreeMapEnv = [
        ("DATABASE_URL", "jdbc:postgresql://db:5432/app?user=u&password=s3cret"),
        ("POSTGRES_URL", "jdbc:postgresql://u:s3cret@db/app"),
        ("POSTGRES_DSN", "postgres://u:2024#s3cret@db/app"),
        ("MONGO_URL", "app:s3cret@/db password=x"),
        ("MONGODB_URI", "a=b:s3cret@/db"),
        ("REDIS_URL", "jdbc:sqlserver://h;password=s3cret"),
    ]
    .into_iter()
    .collect();
    let got = discover_env(|k| env.get(k).map(|v| (*v).to_string()).unwrap_or_default());
    let by = |n: &str| got.iter().find(|h| h.name == n).expect(n).clone();
    assert_eq!(got.len(), 6, "{got:?}");
    assert_eq!(
        (by("DATABASE_URL").value.as_str(), by("DATABASE_URL").engine),
        ("jdbc:postgresql://db:5432/app?user=u&password=[redacted]", Engine::None)
    );
    assert_eq!((by("POSTGRES_URL").value.as_str(), by("POSTGRES_URL").engine), ("jdbc:postgresql://u:[redacted]@db/app", Engine::Postgres));
    assert_eq!((by("POSTGRES_DSN").value.as_str(), by("POSTGRES_DSN").engine), ("postgres://u:[redacted]@db/app", Engine::Postgres));
    assert_eq!((by("MONGO_URL").value.as_str(), by("MONGO_URL").engine), ("app:[redacted]@/db password=[redacted]", Engine::Mongo));
    assert_eq!((by("MONGODB_URI").value.as_str(), by("MONGODB_URI").engine), ("a=b:[redacted]@/db", Engine::Mongo));
    assert_eq!((by("REDIS_URL").value.as_str(), by("REDIS_URL").engine), ("jdbc:sqlserver://h;password=[redacted]", Engine::Redis));
}

#[test]
fn discover_connections_keeps_database_ports() {
    let conn = |pid, command: &str, remote: &str| Connection {
        pid,
        command: command.into(),
        proto: "tcp".into(),
        local_addr: "127.0.0.1:52344".into(),
        remote_addr: remote.into(),
        state: "established".into(),
    };
    let got = discover_connections(&[
        conn(101, "orders-api", "10.0.0.5:5432"),
        conn(102, "reports", "[::1]:3306"),
        conn(103, "browser", "142.250.1.1:443"),
        conn(104, "dns", ""),
        conn(105, "odd", "host:+6379"),
    ]);
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!((got[0].engine, got[0].pid, got[0].port), (Engine::Postgres, 101, 5432));
    assert_eq!((got[1].engine, got[1].port), (Engine::MySql, 3306));
    // strconv.Atoi takes a sign.
    assert_eq!((got[2].engine, got[2].port), (Engine::Redis, 6379));
}

#[test]
fn discover_env_redacts() {
    let env: BTreeMapEnv = [
        ("DATABASE_URL", "postgres://app:s3cret@db.internal/orders"),
        ("PGPASSWORD", "s3cret"),
        ("PGHOST", "db.internal"),
        ("UNRELATED", "x"),
    ]
    .into_iter()
    .collect();
    let got = discover_env(|k| env.get(k).map(|v| (*v).to_string()).unwrap_or_default());
    assert_eq!(got.len(), 3, "{got:?}");
    let by = |n: &str| got.iter().find(|h| h.name == n).expect(n).clone();
    let url = by("DATABASE_URL");
    assert_eq!(url.engine, Engine::Postgres);
    assert!(!url.value.contains("s3cret"), "{url:?}");
    assert_eq!(by("PGPASSWORD").value, "[redacted]");
    assert_eq!(by("PGHOST").value, "db.internal");
}

#[test]
fn discover_env_redacts_mysql_dsn_edges() {
    let env: BTreeMapEnv = [
        ("DATABASE_URL", "app:s3cret@tcp(db)"),
        ("POSTGRES_URL", "app:s3/cret@tcp(db)?parseTime=true"),
        ("POSTGRES_DSN", "app://s3cret@tcp(db)/o"),
        ("MONGO_URL", "app.tenant=7 password=s3cret host=db user=ops@corp"),
        ("MONGODB_URI", "app:s3cret@db"),
    ]
    .into_iter()
    .collect();
    let got = discover_env(|k| env.get(k).map(|v| (*v).to_string()).unwrap_or_default());
    let by = |n: &str| got.iter().find(|h| h.name == n).expect(n).clone();
    assert_eq!(by("DATABASE_URL").value, "app:[redacted]@tcp(db)");
    assert_eq!(by("POSTGRES_URL").value, "[redacted]");
    assert_eq!(by("POSTGRES_DSN").value, "app:[redacted]@tcp(db)/o");
    assert_eq!(by("MONGO_URL").value, "[redacted]");
    assert_eq!(by("MONGODB_URI").value, "app:[redacted]@db");
}

#[test]
fn discover_env_redacts_keyword_dsns() {
    let env: BTreeMapEnv = [
        ("POSTGRES_DSN", "host=db user=app password='s3 cret' dbname=orders"),
        ("DATABASE_URL", "host=/var/run/postgresql password=s3cret application_name=svc://x"),
    ]
    .into_iter()
    .collect();
    let got = discover_env(|k| env.get(k).map(|v| (*v).to_string()).unwrap_or_default());
    let pairs: Vec<(&str, &str, Engine)> = got.iter().map(|h| (h.name.as_str(), h.value.as_str(), h.engine)).collect();
    assert_eq!(
        pairs,
        [
            ("DATABASE_URL", "host=/var/run/postgresql password=[redacted] application_name=svc://x", Engine::None),
            ("POSTGRES_DSN", "host=db user=app password=[redacted] dbname=orders", Engine::Postgres),
        ]
    );
}

#[test]
fn discover_env_redacts_mysql_dsns() {
    let env: BTreeMapEnv = [
        ("DATABASE_URL", "app:s3cret@tcp(db)/o?parseTime=maybe"),
        ("POSTGRES_URL", "app:s3cret@unix(/var/run/mysqld.sock)/o"),
        ("POSTGRES_DSN", "app:p@ss:w0rd@/o"),
        ("MONGO_URL", "app@tcp(db)/o"),
        ("REDIS_URL", "app:s3cret@tcp(db)"),
    ]
    .into_iter()
    .collect();
    let got = discover_env(|k| env.get(k).map(|v| (*v).to_string()).unwrap_or_default());
    let pairs: Vec<(&str, &str, Engine)> = got.iter().map(|h| (h.name.as_str(), h.value.as_str(), h.engine)).collect();
    assert_eq!(
        pairs,
        [
            ("DATABASE_URL", "app:[redacted]@tcp(db)/o?parseTime=maybe", Engine::None),
            ("POSTGRES_URL", "app:[redacted]@unix(/var/run/mysqld.sock)/o", Engine::Postgres),
            ("POSTGRES_DSN", "app:[redacted]@/o", Engine::Postgres),
            ("MONGO_URL", "[redacted]", Engine::Mongo),
            ("REDIS_URL", "app:[redacted]@tcp(db)", Engine::Redis),
        ]
    );
}

type BTreeMapEnv = std::collections::BTreeMap<&'static str, &'static str>;

/// Every query a fake connection ran, with its arguments.
pub(crate) type QueryLog = Arc<Mutex<Vec<(String, Vec<Value>)>>>;

/// Canned rows for queries matched by substring, with every query and its arguments kept.
#[derive(Default)]
pub(crate) struct FakeConn {
    results: Vec<(&'static str, Rows)>,
    log: QueryLog,
}

impl Conn for FakeConn {
    fn query(&mut self, sql: &str, args: &[Value]) -> Result<Rows, String> {
        self.log.lock().expect("log").push((sql.into(), args.to_vec()));
        self.results
            .iter()
            .find(|(k, _)| sql.contains(k))
            .map(|(_, r)| r.clone())
            .ok_or_else(|| format!("fakeConn: no canned result for query: {sql}"))
    }
}

pub(crate) struct FakeConnector {
    pub(crate) results: Vec<(&'static str, Rows)>,
    pub(crate) log: QueryLog,
}

impl FakeConnector {
    pub(crate) fn new(results: Vec<(&'static str, Rows)>) -> Self {
        FakeConnector { results, log: Arc::default() }
    }
}

impl SqlitePaths for FakeConnector {
    fn host_path(&self, path: &str) -> PathBuf {
        PathBuf::from(path)
    }
}

impl Connector for FakeConnector {
    fn connect(&self, _: Engine, _: &str, _: Duration) -> Result<Box<dyn Conn>, Error> {
        Ok(Box::new(FakeConn { results: self.results.clone(), log: Arc::clone(&self.log) }))
    }
}

pub(crate) fn t(s: &str) -> Value {
    Value::Text(s.into())
}

pub(crate) fn rows(rows: Vec<Vec<Value>>) -> Rows {
    Rows { rows, ..Rows::default() }
}

#[test]
fn collect_overview_reads_server_facts() {
    let c = FakeConnector::new(vec![
        (
            "pg_database_size",
            rows(vec![vec![t("16.3"), t("orders"), t("app"), Value::Bool(true), Value::Int(52_428_800), Value::Int(7), Value::Int(100)]]),
        ),
        ("GROUP BY n.nspname", rows(vec![vec![t("billing"), Value::Int(4)], vec![t("public"), Value::Int(12)]])),
    ]);
    let got = collect_overview(&c, "postgres://x", &Options::default()).expect("overview");
    assert_eq!((got.server_version.as_str(), got.database.as_str(), got.read_only_session), ("16.3", "orders", true));
    assert_eq!((got.connections, got.max_connections, got.size_bytes), (7, 100, 52_428_800));
    assert_eq!(got.schemas.len(), 2);
    assert_eq!(got.schemas[1].table_count, 12);
}

#[test]
fn collect_schema_attaches_columns_and_indexes() {
    let c = FakeConnector::new(vec![
        ("CASE c.relkind", rows(vec![vec![t("public"), t("orders"), t("table"), Value::Int(1500), Value::Int(8_192_000)]])),
        (
            "NOT a.attisdropped",
            rows(vec![
                vec![t("public"), t("orders"), t("id"), t("bigint"), Value::Bool(false), t("nextval('orders_id_seq')"), Value::Bool(true)],
                vec![t("public"), t("orders"), t("customer_email"), t("text"), Value::Bool(true), t(""), Value::Bool(false)],
            ]),
        ),
        (
            "pg_get_indexdef",
            rows(vec![vec![
                t("public"),
                t("orders"),
                t("orders_pkey"),
                t("CREATE UNIQUE INDEX orders_pkey ON public.orders USING btree (id)"),
                Value::Bool(true),
                Value::Bool(true),
            ]]),
        ),
    ]);
    let got = collect_schema(&c, "postgres://x", "public", &Options::default()).expect("schema");
    let tables = got.tables.expect("tables");
    assert_eq!(tables.len(), 1);
    let tbl = &tables[0];
    assert_eq!((tbl.estimated_rows, tbl.columns.len(), tbl.indexes.len()), (1500, 2, 1));
    assert!(tbl.columns[0].primary_key);
    assert_eq!(tbl.columns[1].name, "customer_email");
    for (_, args) in c.log.lock().expect("log").iter() {
        assert_eq!(args, &vec![t("public")], "schema filter not bound");
    }
}

#[test]
fn collect_relations_expands_action_codes() {
    let c = FakeConnector::new(vec![(
        "pg_constraint",
        rows(vec![vec![
            t("orders_customer_fk"),
            t("public"),
            t("orders"),
            Value::Strings(vec!["customer_id".into()]),
            t("public"),
            t("customers"),
            Value::Strings(vec!["id".into()]),
            t("c"),
            t("a"),
        ]]),
    )]);
    let got = collect_relations(&c, "postgres://x", "", &Options::default()).expect("relations");
    let fks = got.foreign_keys.expect("fks");
    assert_eq!(fks.len(), 1);
    assert_eq!((fks[0].on_delete.as_str(), fks[0].on_update.as_str()), ("cascade", "no action"));
    assert_eq!(fks[0].from_columns.as_deref(), Some(&["customer_id".to_string()][..]));
    assert_eq!(fks[0].to_table, "customers");
    assert_eq!(postgres::fk_action("x"), "x");
}

#[test]
fn collect_stats_reads_estimates() {
    let c = FakeConnector::new(vec![(
        "pg_stat_user_tables",
        rows(vec![vec![
            t("public"),
            t("orders"),
            Value::Int(12000),
            Value::Int(340),
            Value::Int(1500),
            Value::Int(90),
            Value::Int(8_192_000),
            t("2026-08-29T02:11:00Z"),
            t(""),
        ]]),
    )]);
    let got = collect_stats(&c, "postgres://x", "", &Options::default()).expect("stats");
    let tables = got.tables.expect("tables");
    assert_eq!((tables[0].seq_scans, tables[0].last_vacuum.as_str()), (12000, "2026-08-29T02:11:00Z"));
}

#[test]
fn sample_table_resolves_quotes_and_shows_values() {
    let when: jiff::Timestamp = "2026-08-30T12:00:00Z".parse().expect("ts");
    let c = FakeConnector::new(vec![
        ("to_regclass", rows(vec![vec![t("public"), t("weird\"name")]])),
        (
            "SELECT * FROM",
            Rows {
                columns: vec!["id".into(), "payload".into(), "created_at".into()],
                rows: vec![vec![Value::Int(1), Value::Bytes(vec![0xde, 0xad]), Value::Time(when)]],
                err: None,
            },
        ),
    ]);
    let got = sample_table(&c, "postgres://x", "public.weird\"name", 0, &Options::default()).expect("sample");
    assert_eq!(got.limit, 10);
    assert_eq!((got.schema.as_str(), got.table.as_str()), ("public", "weird\"name"));
    let r = got.rows.expect("rows");
    assert_eq!(r[0][1], Cell::Text("\\xdead".into()));
    assert_eq!(r[0][2], Cell::Text("2026-08-30T12:00:00Z".into()));
    let log = c.log.lock().expect("log");
    let (sql, args) = log.last().expect("sample query");
    assert!(sql.contains("\"public\".\"weird\"\"name\""), "{sql}");
    assert!(sql.contains("LIMIT $1"), "{sql}");
    assert_eq!(args, &vec![Value::Int(10)]);
}

#[test]
fn sample_table_caps_the_limit() {
    let c = FakeConnector::new(vec![
        ("to_regclass", rows(vec![vec![t("public"), t("orders")]])),
        ("SELECT * FROM", Rows { columns: vec!["id".into()], ..Rows::default() }),
    ]);
    let got = sample_table(&c, "postgres://x", "orders", 99_999, &Options::default()).expect("sample");
    assert_eq!(got.limit, MAX_SAMPLE_LIMIT);
    assert_eq!(got.rows, None, "no rows is Go's nil slice");
}

#[test]
fn sample_table_not_found() {
    let c = FakeConnector::new(vec![("to_regclass", Rows::default())]);
    let e = sample_table(&c, "postgres://x", "nope", 5, &Options::default()).expect_err("not found");
    assert_eq!(e.to_string(), "dbinspect: table \"nope\" not found");
}

#[test]
fn engines_resolve_from_the_dsn() {
    let o = Options::default();
    assert_eq!(resolve_engine("postgresql://h/db", &o), Engine::Postgres);
    assert_eq!(resolve_engine("user:pw@tcp(h:3306)/db", &o), Engine::MySql);
    assert_eq!(resolve_engine("/var/db/app.sqlite3", &o), Engine::Sqlite);
    assert_eq!(resolve_engine("REDIS://h", &o), Engine::Redis);
    assert_eq!(resolve_engine("mongodb+srv://h", &o), Engine::Mongo);
    assert_eq!(resolve_engine("host=db", &o), Engine::Postgres);
    assert_eq!(resolve_engine("", &o), Engine::Postgres);
    assert_eq!(resolve_engine("x", &Options { engine: Engine::Sqlite, ..o }), Engine::Sqlite);
    let c = FakeConnector::new(Vec::new());
    // A connector without the document-store seams reports them not built in.
    assert_eq!(collect_overview(&c, "redis://h", &o), Err(Error::NotPorted(Engine::Redis)));
    assert_eq!(collect_overview(&c, "mongodb://h", &o), Err(Error::NotPorted(Engine::Mongo)));
}

#[test]
fn display_values_match_go() {
    assert_eq!(display_value(&Value::Strings(vec!["a".into(), "<b>".into()])), Cell::Raw("[\"a\",\"\\u003cb\\u003e\"]".into()));
    assert_eq!(display_value(&Value::Json("{\"a\": [1, 2]}".into())), Cell::Raw("{\"a\":[1,2]}".into()));
    assert_eq!(Cell::Raw("12".into()).go_v(), "[49 50]");
    for (f, want) in
        [(1e21, "1e+21"), (1e-7, "1e-07"), (100000.0, "100000"), (1234567.0, "1.234567e+06"), (-0.0001, "-0.0001"), (0.5, "0.5")]
    {
        assert_eq!(Cell::Float(f).go_v(), want, "{f}");
    }
    let t: jiff::Timestamp = "2026-01-02T03:04:05.120+05:30".parse().expect("ts");
    assert_eq!(display_value(&Value::Time(t)), Cell::Text("2026-01-01T21:34:05.12Z".into()));
}

#[test]
fn parse_lsof_sqlite_files_folds_sidecars() {
    let out = "COMMAND   PID  USER   FD   TYPE  DEVICE  SIZE/OFF  NODE NAME
notes     314  alice  12u  REG   1,4     32768     99   /Users/alice/Library/Group Containers/notes.sqlite
notes     314  alice  13u  REG   1,4     8192      100  /Users/alice/Library/Group Containers/notes.sqlite-wal
chrome    512  alice  40u  REG   1,4     4096      101  /Users/alice/Library/Caches/History.db
chrome    512  alice  41u  IPv4  0xdead  0t0       TCP  1.2.3.4:443 (ESTABLISHED)
daemon    600  root   5u   REG   1,4     1024      102  /var/log/system.log";
    let got = parse_lsof_sqlite_files(out);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!((got[0].path.as_str(), got[0].pid), ("/Users/alice/Library/Group Containers/notes.sqlite", 314));
    assert_eq!((got[1].command.as_str(), got[1].path.as_str()), ("chrome", "/Users/alice/Library/Caches/History.db"));
}

#[test]
fn discover_sqlite_files_runs_lsof_once() {
    let fake = FakeRunner::new();
    let out = "c 1 u 1u REG 1,4 1 1 /x/app.db\n";
    fake.on(match_exact("lsof", &["-nP"]), Output { stdout: out.into(), ..Output::default() });
    assert_eq!(discover_sqlite_files(&fake).len(), 1);
    let failing = FakeRunner::new();
    failing.on(match_exact("lsof", &["-nP"]), Output { stdout: out.into(), exit_code: 1, ..Output::default() });
    assert!(discover_sqlite_files(&failing).is_empty(), "a failing lsof finds nothing");
}

#[test]
fn sqlite_paths_from_dsns() {
    let cases = [
        ("sqlite:///var/db/app.db", Ok("/var/db/app.db")),
        ("sqlite://app.db", Ok("app.db")),
        ("sqlite://data/app%20x.db?mode=rw", Ok("data/app x.db")),
        ("file:/var/db/app.db?mode=rw", Ok("/var/db/app.db")),
        ("/var/db/app.sqlite3", Ok("/var/db/app.sqlite3")),
        ("", Err("dbinspect: sqlite dsn  has no file path")),
        ("sqlite://", Err("dbinspect: sqlite dsn sqlite: has no file path")),
        // url.Parse's error quotes the whole URL in Go, so the reason is fixed.
        ("sqlite://:s3cret@h/x%zz.db", Err("dbinspect: parse dsn [redacted]: invalid URL")),
    ];
    for (dsn, want) in cases {
        assert_eq!(sqlite_path(dsn).map_err(|e| e.to_string()), want.map(String::from).map_err(String::from), "{dsn}");
    }
}

/// Go's `createSQLiteFixture`: two tables, PK/nullable/default columns, an index, a view, a
/// foreign key, rows and ANALYZE output.
fn sqlite_fixture(dir: &TempDir) -> String {
    let path = dir.path().join("app.db");
    let db = rusqlite::Connection::open(&path).expect("open fixture");
    db.execute_batch(
        "CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
         CREATE TABLE orders (
             id INTEGER PRIMARY KEY,
             customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
             note TEXT DEFAULT 'pending',
             payload BLOB
         );
         CREATE INDEX idx_orders_customer ON orders(customer_id);
         CREATE VIEW order_emails AS SELECT o.id, c.email FROM orders o JOIN customers c ON c.id = o.customer_id;
         INSERT INTO customers (id, email) VALUES (1, 'a@example.com'), (2, 'b@example.com');
         INSERT INTO orders (id, customer_id, note, payload) VALUES (1, 1, 'first', X'DEAD'), (2, 2, NULL, NULL);
         ANALYZE;",
    )
    .expect("fixture");
    path.to_string_lossy().into_owned()
}

fn host() -> HostConnector {
    HostConnector { env: Arc::new(spectra_base::env::MapEnv::default()) }
}

#[test]
fn sqlite_overview_end_to_end() {
    let dir = TempDir::new();
    let path = sqlite_fixture(&dir);
    let got = collect_overview(&host(), &path, &Options::default()).expect("overview");
    assert_eq!(got.engine, Engine::Sqlite);
    assert!(!got.server_version.is_empty());
    assert!(got.read_only_session, "query_only not reported");
    assert!(got.size_bytes > 0);
    assert_eq!(got.schemas, vec![SchemaSummary { name: "main".into(), table_count: 2 }]);
}

#[test]
fn sqlite_schema_end_to_end() {
    let dir = TempDir::new();
    let path = sqlite_fixture(&dir);
    let got = collect_schema(&host(), &format!("sqlite://{path}"), "", &Options::default()).expect("schema");
    let tables = got.tables.expect("tables");
    assert_eq!(tables.len(), 3);
    let orders = tables.iter().find(|t| t.name == "orders").expect("orders");
    assert_eq!((orders.kind.as_str(), orders.columns.len()), ("table", 4));
    assert!(orders.columns[0].primary_key);
    assert!(!orders.columns[1].nullable && !orders.columns[1].primary_key);
    assert_eq!((orders.columns[2].default.as_str(), orders.columns[2].nullable), ("'pending'", true));
    let idx = orders.indexes.iter().find(|i| i.name == "idx_orders_customer").expect("index");
    assert!(!idx.unique && idx.definition.contains("CREATE INDEX"));
    assert_eq!(tables.iter().find(|t| t.name == "order_emails").expect("view").kind, "view");
    let other = collect_schema(&host(), &path, "other", &Options::default()).expect("other");
    assert_eq!(other.tables, None);
}

#[test]
fn sqlite_relations_end_to_end() {
    let dir = TempDir::new();
    let path = sqlite_fixture(&dir);
    let fks = collect_relations(&host(), &path, "", &Options::default()).expect("relations").foreign_keys.expect("fks");
    assert_eq!(fks.len(), 1);
    assert_eq!((fks[0].from_table.as_str(), fks[0].to_table.as_str(), fks[0].on_delete.as_str()), ("orders", "customers", "cascade"));
    assert_eq!(fks[0].from_columns.as_deref(), Some(&["customer_id".to_string()][..]));
    assert_eq!(fks[0].name, "orders_fk_0");
}

#[test]
fn sqlite_stats_end_to_end() {
    let dir = TempDir::new();
    let path = sqlite_fixture(&dir);
    let tables = collect_stats(&host(), &path, "", &Options::default()).expect("stats").tables.expect("tables");
    assert_eq!(tables.len(), 2);
    assert_eq!(tables.iter().find(|t| t.name == "orders").expect("orders").live_rows, 2);
}

#[test]
fn sqlite_sample_end_to_end() {
    let dir = TempDir::new();
    let path = sqlite_fixture(&dir);
    let got = sample_table(&host(), &path, "main.orders", 0, &Options::default()).expect("sample");
    assert_eq!((got.schema.as_str(), got.table.as_str(), got.limit), ("main", "orders", 10));
    let cols = got.columns.expect("columns");
    assert_eq!((cols.len(), cols[3].as_str()), (4, "payload"));
    let r = got.rows.expect("rows");
    assert_eq!(r.len(), 2);
    assert_eq!(r[0][3], Cell::Text("\\xdead".into()));
    assert_eq!(r[1][2], Cell::Null);
    let e = sample_table(&host(), &path, "nope", 5, &Options::default()).expect_err("missing");
    assert!(e.to_string().contains("not found"), "{e}");
}

#[test]
fn sqlite_session_refuses_writes() {
    let dir = TempDir::new();
    let path = sqlite_fixture(&dir);
    let mut conn = connect_sqlite(&path, &host()).expect("connect");
    let e = conn.query("DELETE FROM orders", &[]).expect_err("write refused");
    let e = e.to_lowercase();
    assert!(e.contains("readonly") || e.contains("read-only") || e.contains("read only"), "{e}");
}

#[test]
fn sqlite_connect_missing_file() {
    let dir = TempDir::new();
    let missing = dir.path().join("missing.db");
    assert!(connect_sqlite(&missing.to_string_lossy(), &host()).is_err());
}

/// The open failures read as modernc words them, naming the redacted DSN and never the file.
#[test]
fn sqlite_open_failures_use_the_driver_wording_without_the_path() {
    let dir = TempDir::new();
    let host_dir = dir.path().to_string_lossy().into_owned();
    let missing = dir.path().join("missing.db").to_string_lossy().into_owned();
    let e = connect_sqlite(&missing, &host()).err().expect("missing").to_string();
    assert_eq!(e, "dbinspect: open sqlite database [redacted]: unable to open database file (14)");
    let e = connect_sqlite(&format!("file:{missing}"), &host()).err().expect("missing").to_string();
    assert_eq!(e, "dbinspect: open sqlite database [redacted]: unable to open database file (14)");
    let e = connect_sqlite(&format!("sqlite://{missing}"), &host()).err().expect("missing").to_string();
    assert_eq!(e, format!("dbinspect: open sqlite database sqlite://{missing}: unable to open database file (14)"));
    // A file that is not a database fails at open too.
    let text = dir.path().join("notes.txt");
    #[allow(clippy::disallowed_methods)]
    std::fs::write(&text, "this is not a database, just some text bytes padded out to be long enough to look like a header.....................................").expect("write");
    let e = connect_sqlite(&text.to_string_lossy(), &host()).err().expect("not a database").to_string();
    assert_eq!(e, "dbinspect: open sqlite database [redacted]: file is not a database (26)");
    assert!(!e.contains(&host_dir));
}

/// Go's `TestSQLiteSampleTimeColumns`: TEXT in a DATE, DATETIME or TIMESTAMP column that parses
/// as a date-time shows as RFC 3339 UTC; anything else stays as stored.
#[test]
fn sqlite_sample_time_columns() {
    let dir = TempDir::new();
    let path = dir.path().join("times.db");
    let db = rusqlite::Connection::open(&path).expect("open");
    db.execute_batch("CREATE TABLE events (d DATE, dt DATETIME, ts TIMESTAMP, plain TEXT, sized DATETIME(6), n DATETIME)").expect("create");
    let rows: [[Option<&str>; 6]; 7] = [
        [
            Some("2024-03-09"),
            Some("2024-03-09 10:11:12"),
            Some("2024-03-09T10:11:12Z"),
            Some("2024-03-09"),
            Some("2024-03-09 10:11:12"),
            None,
        ],
        [Some("2024-03-09 10:11"), Some("2024-03-09T10:11"), Some("2024-03-09 10:11:12.5"), Some("x"), Some("x"), None],
        [
            Some("2024-03-09 10:11:12+02:00"),
            Some("2024-03-09T10:11:12.5-05:30"),
            Some("2024-03-09 10:11:12.123456789123"),
            Some("x"),
            Some("x"),
            Some("2024-03-09"),
        ],
        [
            Some("2024-03-09 10:11:12.250Z"),
            Some("2024-03-09 10:11:12.5 +0200 CEST"),
            Some("2024-03-09 10:11:12 +0000 UTC m=+0.001"),
            Some("x"),
            Some("x"),
            Some("x"),
        ],
        [Some("yesterday"), Some("2024-02-30"), Some("2024-03-09 24:00:00"), Some("x"), Some("x"), Some("x")],
        [Some("2024-03-09 10:11+02:00"), Some("2024-03-09 10:11:12 trailing"), Some("10:11:12"), Some("x"), Some("x"), Some("x")],
        [Some(""), Some("2024-13-01"), Some("2024-3-9"), Some("x"), Some("x"), Some("x")],
    ];
    for r in rows {
        db.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)", rusqlite::params_from_iter(r)).expect("insert");
    }
    // An integer stays an integer, whatever the column says.
    db.execute("UPDATE events SET n = 1700000000 WHERE rowid = 1", []).expect("update");
    drop(db);
    let got = sample_table(&host(), &path.to_string_lossy(), "main.events", 100, &Options::default()).expect("sample");
    let t = |s: &str| Cell::Text(s.into());
    let want: Vec<Vec<Cell>> = vec![
        vec![
            t("2024-03-09T00:00:00Z"),
            t("2024-03-09T10:11:12Z"),
            t("2024-03-09T10:11:12Z"),
            t("2024-03-09"),
            t("2024-03-09 10:11:12"),
            Cell::Int(1_700_000_000),
        ],
        vec![t("2024-03-09T10:11:00Z"), t("2024-03-09T10:11:00Z"), t("2024-03-09T10:11:12.5Z"), t("x"), t("x"), Cell::Null],
        vec![
            t("2024-03-09T08:11:12Z"),
            t("2024-03-09T15:41:12.5Z"),
            t("2024-03-09T10:11:12.123456789Z"),
            t("x"),
            t("x"),
            t("2024-03-09T00:00:00Z"),
        ],
        vec![t("2024-03-09T10:11:12.25Z"), t("2024-03-09T08:11:12.5Z"), t("2024-03-09T10:11:12Z"), t("x"), t("x"), t("x")],
        vec![t("yesterday"), t("2024-02-30"), t("2024-03-09 24:00:00"), t("x"), t("x"), t("x")],
        vec![t("2024-03-09 10:11+02:00"), t("2024-03-09 10:11:12 trailing"), t("10:11:12"), t("x"), t("x"), t("x")],
        vec![t(""), t("2024-13-01"), t("2024-3-9"), t("x"), t("x"), t("x")],
    ];
    assert_eq!(got.rows.expect("rows"), want);
}

#[test]
fn json_reports_match_go_shapes() {
    let r = SchemaReport { engine: Engine::Postgres, tables: None };
    assert_eq!(String::from_utf8(spectra_base::gojson::to_vec(&r).expect("json")).expect("utf8"), r#"{"engine":"postgres","tables":null}"#);
    let d = Discovery::default();
    assert_eq!(String::from_utf8(spectra_base::gojson::to_vec(&d).expect("json")).expect("utf8"), "{}");
}

/// Go's `TestRedactDSNUnconditionalNet`: each input leaked through an earlier, conditional net.
#[test]
fn redact_dsn_unconditional_net() {
    let cases = [
        ("secret word right after =", "mongodb://h/?authMechanism=MONGODB-AWS&authMechanismProperties=AWS_SESSION_TOKEN:s3cret"),
        ("db2 property right after :", "jdbc:db2://h:50000/db:password=s3cret;"),
        ("dotted capital I in a key", "mongodb://h/db?tlsCert\u{130}ficateKeyFilePassword=s3cret"),
        ("dotted capital I percent-encoded", "mongodb://h/db?tlsCert%C4%B0ficateKeyFilePassword=s3cret"),
        ("oracle user/password@ without jdbc", "scott/s3cret@mydb_high?TNS_ADMIN=/w"),
        ("oracle user/password@host", "scott/s3cret@h:1521/svc?x=y"),
        ("semicolon and = inside a password value", "postgres://h/db?password=s3;cret=x"),
        ("semicolon and = inside a braced value", "jdbc:sqlserver://h;password={s3;cret=x}"),
        ("kelvin sign in a key", "postgres://h/db?api_to\u{212a}en=s3cret"),
        ("percent-encoded at", "scott:s3cret%40h/db"),
        ("fullwidth at", "scott/s3cret\u{ff20}h:1521/svc"),
    ];
    for (name, input) in cases {
        let got = redact_dsn(input);
        assert_eq!(got.strip_prefix("jdbc:").unwrap_or(&got), "[redacted]", "{name}: {input}");
    }
}

/// Go's `TestRedactDSNJDBCPropsAmpersand`: in JDBC `;` properties (SQL Server, DB2) an `&` is part
/// of the value: a secret is masked to its `;` and a non-secret value keeps its `&` as written.
#[test]
fn redact_dsn_jdbc_props_ampersand() {
    let cases = [
        ("jdbc:sqlserver://h;password=s3&cret;databaseName=d", "jdbc:sqlserver://h;password=[redacted];databaseName=d"),
        ("jdbc:db2://h:50000/db:user=u;password=s3&cret;", "jdbc:db2://h:50000/db:user=u;password=[redacted];"),
        (
            "jdbc:sqlserver://h;applicationName=a&b;password=s3cret;databaseName=d",
            "jdbc:sqlserver://h;applicationName=a&b;password=[redacted];databaseName=d",
        ),
    ];
    for (input, want) in cases {
        let got = redact_dsn(input);
        assert_eq!(got, want, "{input}");
        for s in ["s3", "cret"] {
            assert!(!got.contains(s), "{input} -> {got} shows {s}");
        }
    }
}

/// Go's `TestRedactDSNEarlierReviewInputs`: every input from the earlier reviews of #971 and #991.
#[test]
fn redact_dsn_earlier_review_inputs() {
    let cases = [
        ("postgres://h:5432?application_name=a@b&password=s3cret", "[redacted]"),
        ("postgres://u:s3cret@h:5432?application_name=a@b", "postgres://u:[redacted]@b"),
        ("postgres://h:5432?sslrootcert=/x@b&password=s3cret", "[redacted]"),
        ("postgres://h:5432?application_name=a@b/x&password=s3cret", "[redacted]"),
        ("jdbc:oracle:thin:scott/s3cret@(DESCRIPTION=(ADDRESS=(HOST=h)))", "[redacted]"),
        (r"jdbc:oracle:thin:scott/s3cret@mydb_high?TNS_ADMIN=C:\wallet", "[redacted]"),
        (
            "jdbc:oracle:thin:scott/s3cret@mydb_high?oracle.net.wallet_location=/w",
            "jdbc:oracle:[redacted]@mydb_high?oracle.net.wallet_location=/w",
        ),
        ("jdbc:oracle:thin:scott/s3cret@mydb_high?TNS_ADMIN=C:/wallet", "jdbc:oracle:[redacted]@mydb_high?TNS_ADMIN=C:/wallet"),
        ("jdbc:mysql://(host=h,port=3306,password=s3cret)/db", "[redacted]"),
        ("jdbc:mysql://address=(host=h)(password=s3cret)/db", "[redacted]"),
        ("jdbc:sqlserver://h;password={s3;cret}", "jdbc:[redacted]"),
        ("jdbc:postgresql://h/db?password=a;b", "jdbc:[redacted]"),
        ("postgres://h/db?password=a;b", "[redacted]"),
        ("mongodb://u:/s3cret@h/db", "[redacted]"),
        ("redis://:12/s3cret@h", "[redacted]"),
        ("a=b:s3 c=d@/db", "[redacted]"),
        ("mongodb://h/?authMechanismProperties=SERVICE_NAME:x,AWS_SESSION_TOKEN:s3cret", "[redacted]"),
        ("host=db:5432 user=a@b.c password=s3cret", "[redacted]"),
        ("app.tenant=7 password=s3cret host=db:5432 user=ops@corp", "[redacted]"),
        ("postgres://u:s3cret@h/db", "postgres://u:[redacted]@h/db"),
        ("host=h password=s3cret dbname=d", "host=h password=[redacted] dbname=d"),
        ("app:s3cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"),
        ("jdbc:sqlserver://h;password=s3cret", "jdbc:sqlserver://h;password=[redacted]"),
        ("postgres://u:s3cret@h/db?sslpassword=k3y", "postgres://u:[redacted]@h/db?sslpassword=[redacted]"),
        ("postgres://h/db?pa\u{17f}\u{17f}word=s3cret", "postgres://h/db?pa\u{17f}\u{17f}word=[redacted]"),
        ("postgres://h/db?x=1&pass%77ord=s3cret", "postgres://h/db?x=1&pass%77ord=[redacted]"),
        ("host=h password = s3cret", "host=h password=[redacted]"),
        ("jdbc:sqlserver://h;password={s3;cret}};x=y}", "jdbc:[redacted]"),
        ("jdbc:sqlserver://h;password={s3cret};databaseName=d", "jdbc:sqlserver://h;password=[redacted];databaseName=d"),
        ("jdbc:sqlserver://h;password=s3cret;databaseName=d", "jdbc:sqlserver://h;password=[redacted];databaseName=d"),
    ];
    for (input, want) in cases {
        let got = redact_dsn(input);
        assert_eq!(got, want, "{input}");
        for secret in ["s3cret", "s3 c", "k3y", "a;b"] {
            assert!(!got.contains(secret), "{input} shows {secret}: {got}");
        }
    }
}
