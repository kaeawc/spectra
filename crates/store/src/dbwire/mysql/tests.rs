use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use super::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0)).collect()
}

#[test]
fn converts_urls_to_native_dsns() {
    assert_eq!(driver_dsn("mysql://app:p%40ss@db/orders?tls=preferred").expect("a value"), "app:p@ss@tcp(db:3306)/orders?tls=preferred");
    assert_eq!(driver_dsn("mysql://db:3307/").expect("a value"), "tcp(db:3307)/");
    assert_eq!(driver_dsn("app@tcp(db)/x").expect("a value"), "app@tcp(db)/x");
    let e = driver_dsn("postgres://u:secret@db/x").expect_err("an error");
    assert_eq!(e, "dbinspect: unsupported scheme \"postgres\" for mysql connector");
    let e = driver_dsn("mysql://u:secret@db:port/x").expect_err("an error");
    assert!(!e.contains("secret"), "{e}");
}

#[test]
fn parses_native_dsns() {
    let c = parse_dsn("app:p@ss@tcp(db)/orders?tls=skip-verify&parseTime=true").expect("a value");
    assert_eq!(
        c,
        Config {
            user: "app".into(),
            password: "p@ss".into(),
            net: "tcp".into(),
            addr: "db:3306".into(),
            db: "orders".into(),
            tls: Tls::SkipVerify,
            allow_cleartext: false,
            allow_native: true,
            session: vec![],
            ignored: vec![],
        }
    );
    let c = parse_dsn("/").expect("a value");
    assert_eq!((c.net.as_str(), c.addr.as_str(), c.user.as_str()), ("tcp", "127.0.0.1:3306", ""));
    let c = parse_dsn("root@unix(/var/run/mysqld/mysqld.sock)/").expect("a value");
    assert_eq!((c.net.as_str(), c.addr.as_str()), ("unix", "/var/run/mysqld/mysqld.sock"));
    assert_eq!(parse_dsn("app:pw@tcp(db)").expect_err("an error"), "invalid DSN: missing the slash separating the database name");
    assert!(parse_dsn("a@tcp(db/x").is_err());
    assert_eq!(parse_dsn("/x?tls=custom").expect_err("an error"), "invalid value / unknown config name: custom");
    assert_eq!(parse_dsn("/x?parseTime=maybe").expect_err("an error"), "invalid bool value: maybe");
    assert!(parse_dsn("/x?parseTime=true&compress=0&rejectReadOnly=False").is_ok());
}

#[test]
fn dsn_params_are_allowlisted_refused_or_ignored() {
    let c = parse_dsn("/x?charset=utf8mb4&collation=utf8mb4_bin&time_zone=%27%2B01%3A00%27&sql_mode=ANSI&foo=1&parseTime=true")
        .expect("a value");
    assert_eq!(
        c.session,
        [("charset", "utf8mb4"), ("collation", "utf8mb4_bin"), ("time_zone", "+01:00"), ("sql_mode", "ANSI")]
            .map(|(k, v)| (k.to_string(), v.to_string()))
    );
    assert_eq!(c.ignored, ["foo"]);
    for k in ["transaction_read_only", "tx_read_only", "TRANSACTION_READ_ONLY", "super_read_only", "transaction_isolation", "autocommit"] {
        let e = parse_dsn(&format!("/x?{k}=0")).expect_err("an error");
        assert!(e.starts_with(REFUSED) && e.contains(k), "{e}");
    }
    assert!(parse_dsn("/x?charset=utf8%27%3B%20DROP").is_err(), "charset values must be identifiers");
    let tz = |q: &str| parse_dsn(&format!("/x?time_zone={q}")).map(|c| c.session[0].1.clone());
    assert_eq!(tz("%27Europe%2FParis%27").expect("quoted"), "Europe/Paris");
    assert_eq!(tz("Europe%2FParis").expect("bare"), "Europe/Paris");
    assert_eq!(tz("SYSTEM").expect("bare"), "SYSTEM");
    for bad in ["%27x%27%3BDROP", "a%27b", "%27%27", "a%5Cb", "%27a%27%27", "x%20y"] {
        assert!(tz(bad).is_err(), "{bad}");
    }
    assert_eq!(parse_dsn("/x?sql_mode=ANSI,STRICT_TRANS_TABLES").expect("modes").session[0].1, "ANSI,STRICT_TRANS_TABLES");
    for bad in ["%27ANSI%27", "A%27B", "A%3BB", "A%20B", "A1"] {
        assert!(parse_dsn(&format!("/x?sql_mode={bad}")).is_err(), "{bad}");
    }
    let e = connect("mysql://u:hunter2@127.0.0.1:1/x?tx_read_only=0", Duration::from_secs(1)).err().expect("a value").to_string();
    assert!(e.contains("refused DSN parameter \"tx_read_only\"") && !e.contains("hunter2"), "{e}");
}

#[test]
fn session_sets_quote_validated_values() {
    assert_eq!(session_set("time_zone", "+01:00"), "SET SESSION time_zone = '+01:00'");
    assert_eq!(session_set("charset", "utf8mb4"), "SET NAMES 'utf8mb4'");
    assert_eq!(session_set("collation", "utf8mb4_bin"), "SET SESSION collation_connection = 'utf8mb4_bin'");
}

#[test]
fn allowlisted_params_are_sent_after_the_read_only_session() {
    let (tx, rx) = std::sync::mpsc::channel();
    let (port, h) = serve(move |f| {
        f.write(&greeting("mysql_native_password", SERVER_CAPS));
        f.read();
        f.ok();
        f.serve_queries(&tx);
    });
    let conn =
        connect(&format!("app:pw@tcp(127.0.0.1:{port})/?time_zone=UTC&sql_mode=ANSI&unknown=1"), Duration::from_secs(5)).expect("a value");
    drop(conn);
    h.join().expect("a value");
    let sent: Vec<String> = rx.iter().collect();
    assert_eq!(sent[0], "SET SESSION TRANSACTION READ ONLY");
    assert_eq!(&sent[sent.len() - 2..], ["SET SESSION time_zone = 'UTC'", "SET SESSION sql_mode = 'ANSI'"]);
    assert!(!sent.iter().any(|q| q.contains("unknown")));
}

#[test]
fn scrambles_match_reference_values() {
    let seed: Vec<u8> = (1..=20).collect();
    assert_eq!(scramble_native("secret", &seed), hex("b32bb3a583e1340c0a1108d58b1be49781ad8c2f"));
    assert_eq!(scramble_sha256("secret", &seed), hex("746ebe205d56a0707acb3e796e834e0dd7b1d61743b26bd5202c7a623230c7c9"));
    assert!(scramble_native("", &seed).is_empty());
    assert!(scramble_sha256("", &seed).is_empty());
}

#[test]
fn interpolates_and_escapes_parameters() {
    let args = [Value::Text("it's \\ \"x\"\n".into()), Value::Int(-3), Value::Null];
    assert_eq!(interpolate("SELECT ?, ?, ?", &args, false).expect("a value"), r#"SELECT 'it\'s \\ \"x\"\n', -3, NULL"#);
    assert_eq!(interpolate("SELECT ?", &[Value::Text("it's \\".into())], true).expect("a value"), r"SELECT 'it''s \'");
    assert!(interpolate("SELECT ?, ?", &[Value::Int(1)], false).is_err());
    assert!(interpolate("SELECT 1", &[Value::Int(1)], false).is_err());
}

#[test]
fn types_text_values_as_go_sees_them() {
    let col = |kind: u8, charset: u16, flags: u16| Column { name: "c".into(), charset, kind, flags };
    assert_eq!(typed(&col(8, 63, 0), b"42"), Value::Int(42));
    assert_eq!(typed(&col(8, 63, 0x20), b"18446744073709551615"), Value::Text("18446744073709551615".into()));
    assert_eq!(typed(&col(4, 63, 0), b"1.1"), Value::Float(1.1));
    assert_eq!(typed(&col(5, 63, 0), b"1e21"), Value::Float(1e21));
    assert_eq!(typed(&col(246, 63, 0), b"12.50"), Value::Text("12.50".into()));
    assert_eq!(typed(&col(252, 63, 0x80), b"\xde\xad"), Value::Bytes(vec![0xde, 0xad]));
    assert_eq!(typed(&col(252, 45, 0), b"text"), Value::Text("text".into()));
    assert_eq!(typed(&col(253, 63, 0x80), b"\x01"), Value::Bytes(vec![1]));
    assert_eq!(typed(&col(254, 63, 0x100), b"small"), Value::Text("small".into()));
    assert_eq!(typed(&col(16, 63, 0), b"\x05"), Value::Bytes(vec![5]));
    assert_eq!(typed(&col(245, 63, 0), br#"{"a": 1}"#), Value::Text(r#"{"a": 1}"#.into()));
}

#[test]
fn types_dates_with_parse_time() {
    let col = |kind: u8| Column { name: "c".into(), charset: 63, kind, flags: 0 };
    let t = |s: &str| Value::Time(s.parse().expect("a value"));
    assert_eq!(typed(&col(12), b"2026-08-30 12:00:00.120000"), t("2026-08-30T12:00:00.12Z"));
    assert_eq!(typed(&col(10), b"2026-01-02"), t("2026-01-02T00:00:00Z"));
    assert_eq!(typed(&col(12), b"0000-00-00 00:00:00"), t("0001-01-01T00:00:00Z"));
    assert_eq!(typed(&col(11), b"12:34:56"), Value::Text("12:34:56".into()));
}

#[test]
fn formats_server_errors_like_go_sql_driver() {
    assert_eq!(error_text(b"\xff\x15\x04#28000Access denied for user 'app'@'%'"), "Error 1045 (28000): Access denied for user 'app'@'%'");
    assert_eq!(error_text(b"\xff\x15\x04no state"), "Error 1045: no state");
}

/// A greeting from a MySQL 8 server with `plugin` and a fixed scramble.
fn greeting(plugin: &str, caps: u32) -> Vec<u8> {
    let mut p = vec![10];
    p.extend_from_slice(b"8.0.36\0");
    p.extend_from_slice(&7u32.to_le_bytes());
    p.extend_from_slice(b"abcdefgh");
    p.push(0);
    p.extend_from_slice(&(caps as u16).to_le_bytes());
    p.push(45);
    p.extend_from_slice(&2u16.to_le_bytes());
    p.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
    p.push(21);
    p.extend_from_slice(&[0; 10]);
    p.extend_from_slice(b"ijklmnopqrst\0");
    p.extend_from_slice(plugin.as_bytes());
    p.push(0);
    p
}

const SEED: &[u8] = b"abcdefghijklmnopqrst";
const SERVER_CAPS: u32 = 0x00ff_f7ff; // everything but CLIENT_SSL

struct Fake {
    s: TcpStream,
    seq: u8,
}

impl Fake {
    fn read(&mut self) -> Vec<u8> {
        let mut h = [0u8; 4];
        self.s.read_exact(&mut h).expect("a value");
        let len = usize::from(h[0]) | usize::from(h[1]) << 8 | usize::from(h[2]) << 16;
        self.seq = h[3].wrapping_add(1);
        let mut b = vec![0; len];
        self.s.read_exact(&mut b).expect("a value");
        b
    }

    fn write(&mut self, p: &[u8]) {
        let len = p.len();
        let mut out = vec![len as u8, (len >> 8) as u8, (len >> 16) as u8, self.seq];
        out.extend_from_slice(p);
        self.seq = self.seq.wrapping_add(1);
        self.s.write_all(&out).expect("a value");
    }

    fn ok(&mut self) {
        self.write(&[0, 0, 0, 2, 0, 0, 0]);
    }

    fn column(&mut self, name: &str, kind: u8, charset: u16, flags: u16) {
        let mut p = Vec::new();
        for s in ["def", "orders", "t", "t", name, name] {
            p.push(s.len() as u8);
            p.extend_from_slice(s.as_bytes());
        }
        p.push(0x0c);
        p.extend_from_slice(&charset.to_le_bytes());
        p.extend_from_slice(&255u32.to_le_bytes());
        p.push(kind);
        p.extend_from_slice(&flags.to_le_bytes());
        p.extend_from_slice(&[0, 0, 0]);
        self.write(&p);
    }

    fn eof(&mut self) {
        self.write(&[0xfe, 0, 0, 2, 0]);
    }

    fn row(&mut self, cells: &[Option<&[u8]>]) {
        let mut p = Vec::new();
        for c in cells {
            match c {
                None => p.push(0xfb),
                Some(v) => {
                    p.push(v.len() as u8);
                    p.extend_from_slice(v);
                }
            }
        }
        self.write(&p);
    }

    /// Answers COM_QUERYs until COM_QUIT: SETs get OK, SELECTs a two-column result.
    fn serve_queries(&mut self, log: &std::sync::mpsc::Sender<String>) {
        loop {
            let q = self.read();
            if q.first() == Some(&0x01) {
                return;
            }
            let sql = String::from_utf8_lossy(&q[1..]).into_owned();
            log.send(sql.clone()).expect("a value");
            if sql.starts_with("SET SESSION max_execution_time") {
                self.write(b"\xff\xa9\x04#HY000Unknown system variable 'max_execution_time'");
            } else if sql.starts_with("SET") {
                self.ok();
            } else if sql.contains("boom") {
                self.write(b"\xff\x7a\x04#42S02Table 'orders.boom' doesn't exist");
            } else {
                self.write(&[3]);
                self.column("id", 8, 63, 0);
                self.column("payload", 252, 63, 0x80);
                self.column("note", 253, 45, 0);
                self.eof();
                self.row(&[Some(b"1"), Some(b"\xde\xad"), Some(b"first")]);
                self.row(&[Some(b"2"), None, Some(b"")]);
                self.eof();
            }
        }
    }
}

/// Starts a one-connection fake server running `script`.
fn serve(script: impl FnOnce(&mut Fake) + Send + 'static) -> (u16, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("a value");
    let port = l.local_addr().expect("a value").port();
    let h = thread::spawn(move || {
        let (s, _) = l.accept().expect("a value");
        let mut f = Fake { s, seq: 0 };
        script(&mut f);
    });
    (port, h)
}

#[test]
fn native_password_session_is_forced_read_only_and_queries_type_values() {
    let (tx, rx) = std::sync::mpsc::channel();
    let (port, h) = serve(move |f| {
        f.write(&greeting("mysql_native_password", SERVER_CAPS));
        let resp = f.read();
        let caps = u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]);
        assert_eq!(caps & 0x80, 0, "never CLIENT_LOCAL_FILES");
        assert_eq!(caps & 0x1_0000, 0, "never CLIENT_MULTI_STATEMENTS");
        let user_end = 32 + resp[32..].iter().position(|b| *b == 0).expect("a value");
        assert_eq!(&resp[32..user_end], b"app");
        let auth_len = usize::from(resp[user_end + 1]);
        assert_eq!(&resp[user_end + 2..user_end + 2 + auth_len], scramble_native("pw", SEED).as_slice());
        f.ok();
        f.serve_queries(&tx);
    });
    let mut conn = connect(&format!("mysql://app:pw@127.0.0.1:{port}/orders"), Duration::from_secs(5)).expect("a value");
    let rows = conn.query("SELECT * FROM `orders`.`t` LIMIT ?", &[Value::Int(10)]).expect("a value");
    assert_eq!(rows.columns, ["id", "payload", "note"]);
    assert_eq!(
        rows.rows,
        vec![
            vec![Value::Int(1), Value::Bytes(vec![0xde, 0xad]), Value::Text("first".into())],
            vec![Value::Int(2), Value::Null, Value::Text(String::new())],
        ]
    );
    let e = conn.query("SELECT * FROM boom", &[]).expect_err("an error");
    assert_eq!(e, "Error 1146 (42S02): Table 'orders.boom' doesn't exist");
    assert!(conn.query("DELETE FROM t", &[]).expect_err("an error").contains("only SELECT"));
    drop(conn);
    h.join().expect("a value");
    let sent: Vec<String> = rx.iter().collect();
    assert_eq!(
        sent,
        [
            "SET SESSION TRANSACTION READ ONLY",
            "SET SESSION max_execution_time = 5000",
            "SET SESSION max_statement_time = 5",
            "SET SESSION innodb_lock_wait_timeout = 2",
            "SELECT * FROM `orders`.`t` LIMIT 10",
            "SELECT * FROM boom",
        ]
    );
}

#[test]
fn caching_sha2_full_auth_encrypts_with_the_servers_key() {
    let (port, h) = serve(|f| {
        f.write(&greeting("caching_sha2_password", SERVER_CAPS));
        let resp = f.read();
        let user_end = 32 + resp[32..].iter().position(|b| *b == 0).expect("a value");
        let auth_len = usize::from(resp[user_end + 1]);
        assert_eq!(&resp[user_end + 2..user_end + 2 + auth_len], scramble_sha256("pw", SEED).as_slice());
        f.write(&[1, 4]); // perform full authentication
        assert_eq!(f.read(), vec![2], "asks for the public key");
        let n = hex(rsa::TEST_N);
        let spki = spki_pem(&n);
        let mut key = vec![1];
        key.extend_from_slice(spki.as_bytes());
        f.write(&key);
        let enc = f.read();
        let plain = rsa::oaep_decrypt_for_test(&n, &hex(rsa::TEST_D), &enc);
        let pw: Vec<u8> = plain.iter().enumerate().map(|(i, b)| b ^ SEED[i % SEED.len()]).collect();
        assert_eq!(pw, b"pw\0");
        f.ok();
        let (tx, _rx) = std::sync::mpsc::channel();
        f.serve_queries(&tx);
    });
    let conn = connect(&format!("app:pw@tcp(127.0.0.1:{port})/"), Duration::from_secs(5));
    assert!(conn.is_ok(), "{:?}", conn.err());
    drop(conn);
    h.join().expect("a value");
}

/// A SubjectPublicKeyInfo PEM for modulus `n` and e = 65537.
fn spki_pem(n: &[u8]) -> String {
    use base64::Engine as _;
    let der_len = |len: usize| if len < 128 { vec![len as u8] } else { vec![0x81, len as u8] };
    let mut int_n = vec![0x02];
    let mut nv = vec![0];
    nv.extend_from_slice(n);
    int_n.extend(der_len(nv.len()));
    int_n.extend(nv);
    let int_e = [0x02, 0x03, 0x01, 0x00, 0x01];
    let mut seq = vec![0x30];
    seq.extend(der_len(int_n.len() + int_e.len()));
    seq.extend(&int_n);
    seq.extend(int_e);
    let mut bits = vec![0x03];
    bits.extend(der_len(seq.len() + 1));
    bits.push(0);
    bits.extend(seq);
    let alg = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
    let mut spki = vec![0x30];
    spki.extend(der_len(alg.len() + bits.len()));
    spki.extend(alg);
    spki.extend(bits);
    format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", base64::engine::general_purpose::STANDARD.encode(spki))
}

#[test]
fn auth_failures_and_refused_read_only_never_show_the_password() {
    let (port, h) = serve(|f| {
        f.write(&greeting("mysql_native_password", SERVER_CAPS));
        let _ = f.read();
        f.write(b"\xff\x15\x04#28000Access denied for user 'app'@'localhost' (using password: YES)");
    });
    let e = connect(&format!("mysql://app:hunter2@127.0.0.1:{port}/x"), Duration::from_secs(5)).err().expect("a value").to_string();
    assert_eq!(e, "dbinspect: force read-only session: Error 1045 (28000): Access denied for user 'app'@'localhost' (using password: YES)");
    h.join().expect("a value");

    let (port, h) = serve(|f| {
        f.write(&greeting("mysql_native_password", SERVER_CAPS));
        let _ = f.read();
        f.ok();
        let _ = f.read();
        f.write(b"\xff\x26\x05#HY000read only refused");
        let _ = f.read(); // COM_QUIT
    });
    let e = connect(&format!("app:hunter2@tcp(127.0.0.1:{port})/x"), Duration::from_secs(5)).err().expect("a value").to_string();
    assert_eq!(e, "dbinspect: force read-only session: Error 1318 (HY000): read only refused");
    h.join().expect("a value");

    let e = connect("mysql://app:hunter2@127.0.0.1:1/x?tls=bogus", Duration::from_secs(1)).err().expect("a value").to_string();
    assert_eq!(e, "dbinspect: parse dsn mysql://app:[redacted]@127.0.0.1:1/x?tls=bogus: invalid DSN");
}

#[test]
fn required_tls_fails_closed_when_the_server_has_none() {
    let (port, h) = serve(|f| f.write(&greeting("mysql_native_password", SERVER_CAPS)));
    let e = connect(&format!("app:pw@tcp(127.0.0.1:{port})/x?tls=true"), Duration::from_secs(5)).err().expect("a value").to_string();
    assert_eq!(e, "dbinspect: force read-only session: TLS requested but server does not support TLS");
    h.join().expect("a value");
}

#[test]
fn parses_a_greeting() {
    let hs = parse_handshake(&greeting("caching_sha2_password", SERVER_CAPS)).expect("a value");
    assert_eq!(hs.seed, SEED);
    assert_eq!(hs.plugin, "caching_sha2_password");
    assert_eq!(hs.status, 2);
    assert!(parse_handshake(&[9]).is_err());
    assert!(parse_handshake(&[10, b'x', 0, 1]).is_err());
}

#[test]
fn hostile_values_and_dsns_are_errors_not_panics() {
    assert_eq!(parse_datetime("2020-01-01 00:00:00.ééééé"), None);
    assert_eq!(parse_datetime("2020-01-01 00:00:00.1234567890"), None);
    let col = Column { name: "c".into(), charset: 63, kind: 12, flags: 0 };
    assert_eq!(typed(&col, "2020-01-01 00:00:00.ééééé".as_bytes()), Value::Text("2020-01-01 00:00:00.ééééé".into()));
    assert_eq!(driver_dsn("Postgres://u:pw@db/x").expect_err("scheme"), "dbinspect: unsupported scheme \"postgres\" for mysql connector");
}

#[test]
fn placeholders_inside_quotes_and_backticks_stay() {
    let sql = "SELECT * FROM `a?b`.`c``?` WHERE x = '?' AND y = \"\\\"?\" LIMIT ?";
    assert_eq!(
        interpolate(sql, &[Value::Int(5)], false).expect("one placeholder"),
        "SELECT * FROM `a?b`.`c``?` WHERE x = '?' AND y = \"\\\"?\" LIMIT 5"
    );
    assert_eq!(interpolate("SELECT 'it''s ?', ?", &[Value::Int(1)], true).expect("doubled quote"), "SELECT 'it''s ?', 1");
}

/// A DSN the driver rejects is named redacted, and the parse error is not printed: it can echo a
/// piece of the DSN, such as the "network" it read.
#[test]
fn parse_errors_name_no_secret() {
    let cases = [
        ("app:s3cret@tcp(db)?parseTime=true", "s3cret", "dbinspect: parse dsn app:[redacted]@tcp(db)?parseTime=true: invalid DSN"),
        ("app:s3/cret@tcp(db)?parseTime=true", "cret", "dbinspect: parse dsn [redacted]: invalid DSN"),
        ("app:s3cret@tcp(db)/o?parseTime=maybe", "s3cret", "dbinspect: parse dsn app:[redacted]@tcp(db)/o?parseTime=maybe: invalid DSN"),
        ("mysql://app:s3cret@db:bad/o", "s3cret", "dbinspect: parse dsn [redacted]: invalid URL"),
    ];
    for (dsn, secret, want) in cases {
        let e = connect(dsn, Duration::from_secs(1)).err().expect("a value").to_string();
        assert_eq!(e, want, "{dsn}");
        assert!(!e.contains(secret), "{dsn}: {e}");
    }
}
