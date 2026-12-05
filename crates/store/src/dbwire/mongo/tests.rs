use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

use super::*;
use crate::dbinspect::{self, Cell, HostConnector, Options};

#[test]
fn parses_connection_strings() {
    let c = parse_uri("mongodb://ops:p%40ss@m1,m2:27018/app?replicaSet=rs0&authSource=admin&tls=true&tlsInsecure=true").expect("a value");
    assert_eq!(
        c,
        Config {
            hosts: vec!["m1:27017".into(), "m2:27018".into()],
            user: Some("ops".into()),
            password: "p@ss".into(),
            auth_source: "admin".into(),
            mechanism: None,
            tls: Some(Verify::Skip),
            direct: false,
        }
    );
    let c = parse_uri("mongodb://h/app?authMechanism=SCRAM-SHA-1&directConnection=true").expect("a value");
    assert_eq!((c.auth_source.as_str(), c.mechanism, c.direct, c.user), ("app", Some(Auth::Scram(Mechanism::Sha1)), true, None));
    assert_eq!(parse_uri("mongodb://h").expect("a value").auth_source, "admin");
    assert_eq!(parse_uri("mongodb://%2Ftmp%2Fmongodb-27017.sock").expect("a value").hosts, ["/tmp/mongodb-27017.sock"]);
    assert_eq!(parse_uri("mongodb://h/?tlsInsecure=true").expect("a value").tls, None, "tlsInsecure alone doesn't turn TLS on");
    assert!(parse_uri("mongodb+srv://u:pw@cluster0.example.net/").expect_err("an error").contains("not supported"));
    for m in ["MONGODB-X509", "GSSAPI", "MONGODB-AWS"] {
        let e = parse_uri(&format!("mongodb://u:pw@h/?authMechanism={m}")).expect_err("unsupported");
        assert_eq!(e, format!("authentication mechanism \"{m}\" is not supported by this build"));
    }
    assert!(parse_uri("mongodb:///app").is_err());
    for opt in [
        "tlsCAFile=/ca.pem",
        "tlsCertificateKeyFile=/c.pem",
        "tlsCertificateFile=/c",
        "tlsPrivateKeyFile=/k",
        "sslCertificateAuthorityFile=/ca",
    ] {
        let e = parse_uri(&format!("mongodb://u:pw@h/?{opt}")).expect_err("fails closed instead of plaintext");
        assert!(e.ends_with("is not supported by this build yet"), "{e}");
    }
    let e = connect("mongodb://u:hunter2@h/?tls=maybe", Duration::from_secs(1)).err().expect("a value").to_string();
    assert_eq!(e, "dbinspect: connect mongodb://u:[redacted]@h/?tls=maybe: error parsing uri: invalid value for boolean option: maybe");
}

/// Go's `TestConnectMongoParseErrorHidesQuery`: the query segment that cannot be split is never
/// echoed, whatever part of a secret it holds.
#[test]
fn parse_error_hides_the_query_segment() {
    let e = connect("mongodb://h/db?tlsCertificateKeyFilePassword=s3;cret", Duration::from_secs(1)).err().expect("a value").to_string();
    assert_eq!(e, "dbinspect: connect [redacted]: error parsing uri: invalid option");
}

#[test]
fn formats_command_errors_like_the_driver() {
    let d = Doc(vec![
        ("ok".into(), Bson::Double(0.0)),
        ("errmsg".into(), Bson::String("no".into())),
        ("codeName".into(), Bson::String("Unauthorized".into())),
    ]);
    assert_eq!(command_error(&d), "(Unauthorized) no");
    assert_eq!(command_error(&Doc(vec![("errmsg".into(), Bson::String("bare".into()))])), "bare");
}

/// A fake mongod: reads OP_MSG requests and answers with `reply(cmd)`.
struct Fake {
    s: TcpStream,
}

impl Fake {
    fn read(&mut self) -> Option<(i32, Doc)> {
        let mut head = [0u8; 16];
        self.s.read_exact(&mut head).ok()?;
        let len = i32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let id = i32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        assert_eq!(i32::from_le_bytes([head[12], head[13], head[14], head[15]]), OP_MSG);
        let mut body = vec![0; len - 16];
        self.s.read_exact(&mut body).ok()?;
        assert_eq!(body[4], 0);
        Some((id, bson::decode(&body[5..]).expect("a value")))
    }

    fn write(&mut self, to: i32, doc: &Doc) {
        let body = bson::encode(doc);
        let len = 16 + 5 + body.len();
        let mut m = Vec::new();
        m.extend_from_slice(&(len as i32).to_le_bytes());
        m.extend_from_slice(&99i32.to_le_bytes());
        m.extend_from_slice(&to.to_le_bytes());
        m.extend_from_slice(&OP_MSG.to_le_bytes());
        m.extend_from_slice(&[0, 0, 0, 0, 0]);
        m.extend_from_slice(&body);
        self.s.write_all(&m).expect("a value");
    }
}

fn ok(mut fields: Vec<(&str, Bson)>) -> Doc {
    fields.push(("ok", Bson::Double(1.0)));
    Doc(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn s(v: &str) -> Bson {
    Bson::String(v.into())
}

fn doc(fields: Vec<(&str, Bson)>) -> Bson {
    Bson::Doc(Doc(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect()))
}

fn payload(d: &Doc) -> Vec<u8> {
    match d.get("payload") {
        Some(Bson::Binary { data, .. }) => data.clone(),
        _ => panic!("no payload in {d:?}"),
    }
}

/// Server-side SCRAM-SHA-256 for user "ops", password "pw".
struct ScramServer {
    expect: Option<scram::Client>,
    nonce: String,
}

impl ScramServer {
    fn start(&mut self, client_first: &[u8]) -> Vec<u8> {
        let text = String::from_utf8_lossy(client_first);
        let cnonce = text.split(",r=").nth(1).expect("a value").to_string();
        self.nonce = format!("{cnonce}SERVERNONCE");
        let server_first = format!("r={},s={},i=4096", self.nonce, base64::engine::general_purpose::STANDARD.encode(b"salt-salt"));
        let expect = scram::Client::new(Mechanism::Sha256, "ops", "pw".into(), cnonce);
        let _ = expect.first();
        self.expect = Some(expect);
        server_first.into_bytes()
    }

    /// The server-final for a client-final that proves the password, else `None`.
    fn finish(&mut self, server_first: &[u8], client_final: &[u8]) -> Option<Vec<u8>> {
        let expect = self.expect.as_mut()?;
        let want = expect.final_message(server_first).ok()?;
        (want == client_final)
            .then(|| format!("v={}", base64::engine::general_purpose::STANDARD.encode(expect.server_signature())).into_bytes())
    }
}

/// A primary with SCRAM-SHA-256, two databases and paged cursors. Sends every command it sees to
/// `log`.
fn serve(role: &'static str, log: mpsc::Sender<Doc>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("a value");
    let port = l.local_addr().expect("a value").port();
    thread::spawn(move || {
        let Ok((sock, _)) = l.accept() else { return };
        let mut f = Fake { s: sock };
        let mut scram = ScramServer { expect: None, nonce: String::new() };
        let mut server_first = Vec::new();
        while let Some((id, cmd)) = f.read() {
            let name = cmd.0[0].0.clone();
            let _ = log.send(cmd.clone());
            let reply = match name.as_str() {
                "hello" => ok(vec![
                    ("isWritablePrimary", Bson::Bool(role == "primary")),
                    ("secondary", Bson::Bool(role == "secondary")),
                    ("setName", s("rs0")),
                    ("hosts", Bson::Array(vec![])),
                    ("saslSupportedMechs", Bson::Array(vec![s("SCRAM-SHA-1"), s("SCRAM-SHA-256")])),
                ]),
                "saslStart" => {
                    server_first = scram.start(&payload(&cmd));
                    ok(vec![
                        ("conversationId", Bson::Int32(1)),
                        ("done", Bson::Bool(false)),
                        ("payload", Bson::Binary { subtype: 0, data: server_first.clone() }),
                    ])
                }
                "saslContinue" => match scram.finish(&server_first, &payload(&cmd)) {
                    Some(v) => ok(vec![
                        ("conversationId", Bson::Int32(1)),
                        ("done", Bson::Bool(true)),
                        ("payload", Bson::Binary { subtype: 0, data: v }),
                    ]),
                    None => Doc(vec![
                        ("ok".into(), Bson::Double(0.0)),
                        ("errmsg".into(), s("Authentication failed.")),
                        ("code".into(), Bson::Int32(18)),
                        ("codeName".into(), s("AuthenticationFailed")),
                    ]),
                },
                "buildInfo" => ok(vec![("version", s("7.0.12"))]),
                "serverStatus" => ok(vec![("connections", doc(vec![("current", Bson::Int32(5)), ("available", Bson::Int32(95))]))]),
                "dbStats" => ok(vec![("collections", Bson::Int32(2)), ("dataSize", Bson::Double(100.0)), ("indexSize", Bson::Int64(28))]),
                "listCollections" => ok(vec![(
                    "cursor",
                    doc(vec![
                        ("id", Bson::Int64(77)),
                        ("ns", s("app.$cmd.listCollections")),
                        ("firstBatch", Bson::Array(vec![doc(vec![("name", s("users")), ("type", s("collection"))])])),
                    ]),
                )]),
                "getMore" if cmd.get("collection") == Some(&s("$cmd.listCollections")) => ok(vec![(
                    "cursor",
                    doc(vec![
                        ("id", Bson::Int64(0)),
                        ("nextBatch", Bson::Array(vec![doc(vec![("name", s("orders")), ("type", s("collection"))])])),
                    ]),
                )]),
                "listIndexes" => ok(vec![(
                    "cursor",
                    doc(vec![
                        ("id", Bson::Int64(0)),
                        (
                            "firstBatch",
                            Bson::Array(vec![doc(vec![
                                ("v", Bson::Int32(2)),
                                ("key", doc(vec![("_id", Bson::Int32(1))])),
                                ("name", s("_id_")),
                            ])]),
                        ),
                    ]),
                )]),
                "find" => ok(vec![(
                    "cursor",
                    doc(vec![
                        ("id", Bson::Int64(88)),
                        ("firstBatch", Bson::Array(vec![doc(vec![("_id", Bson::ObjectId([1; 12])), ("n", Bson::Int32(1))])])),
                    ]),
                )]),
                "getMore" => ok(vec![(
                    "cursor",
                    doc(vec![
                        ("id", Bson::Int64(88)),
                        (
                            "nextBatch",
                            Bson::Array(vec![doc(vec![
                                ("_id", Bson::ObjectId([2; 12])),
                                ("n", Bson::Int32(2)),
                                ("extra", Bson::Bool(true)),
                            ])]),
                        ),
                    ]),
                )]),
                "killCursors" => ok(vec![("cursorsKilled", Bson::Array(vec![Bson::Int64(88)]))]),
                other => Doc(vec![
                    ("ok".into(), Bson::Double(0.0)),
                    ("errmsg".into(), s(&format!("no such command: '{other}'"))),
                    ("codeName".into(), s("CommandNotFound")),
                ]),
            };
            f.write(id, &reply);
        }
    });
    port
}

fn host() -> HostConnector {
    HostConnector { env: std::sync::Arc::new(spectra_base::env::MapEnv(Default::default())) }
}

#[test]
fn authenticates_with_scram_and_runs_the_collectors() {
    let (tx, rx) = mpsc::channel();
    let port = serve("primary", tx);
    let dsn = format!("mongodb://ops:pw@127.0.0.1:{port}/app");
    let o = dbinspect::collect_overview(&host(), &dsn, &Options::default()).expect("a value");
    assert_eq!((o.server_version.as_str(), o.connections, o.max_connections, o.size_bytes), ("7.0.12", 5, 100, 128));
    assert_eq!(o.schemas[0].name, "app");
    let sent: Vec<Doc> = rx.iter().collect();
    let names: Vec<&str> = sent.iter().map(|d| d.0[0].0.as_str()).collect();
    assert_eq!(names, ["hello", "saslStart", "saslContinue", "buildInfo", "serverStatus", "dbStats"]);
    assert_eq!(sent[0].get("saslSupportedMechs"), Some(&s("app.ops")));
    assert_eq!(sent[1].get("mechanism"), Some(&s("SCRAM-SHA-256")));
    // A replica-set member gets secondaryPreferred reads, not the handshake.
    assert_eq!(sent[3].get("$readPreference"), Some(&doc(vec![("mode", s("secondaryPreferred"))])));
    assert_eq!(sent[1].get("$readPreference"), None);
    assert_eq!(sent[3].get("$db"), Some(&s("admin")));

    let (tx, _rx) = mpsc::channel();
    let port = serve("secondary", tx);
    let dsn = format!("mongodb://ops:pw@127.0.0.1:{port}/app");
    let schema = dbinspect::collect_schema(&host(), &dsn, "", &Options::default()).expect("a value");
    let names: Vec<String> =
        schema.tables.expect("a value").into_iter().map(|t| format!("{} {}", t.name, t.indexes[0].definition)).collect();
    assert_eq!(names, ["orders {\"_id\":1}", "users {\"_id\":1}"], "both cursor pages, sorted");

    let (tx, rx) = mpsc::channel();
    let port = serve("primary", tx);
    let dsn = format!("mongodb://ops:pw@127.0.0.1:{port}/app");
    let sample = dbinspect::sample_table(&host(), &dsn, "users", 2, &Options::default()).expect("a value");
    assert_eq!(sample.columns.expect("a value"), ["_id", "extra", "n"]);
    assert_eq!(sample.rows.expect("a value")[1], vec![Cell::Raw("\"020202020202020202020202\"".into()), Cell::Bool(true), Cell::Int(2)]);
    let sent: Vec<Doc> = rx.iter().collect();
    let find = sent.iter().find(|d| d.0[0].0 == "find").expect("a value");
    assert_eq!(find.get("limit"), Some(&Bson::Int64(2)));
    let more = sent.iter().rfind(|d| d.0[0].0 == "getMore").expect("a value");
    assert_eq!(more.get("batchSize"), Some(&Bson::Int64(1)));
    assert!(sent.iter().any(|d| d.0[0].0 == "killCursors"), "a cursor left open past the limit is killed");
}

#[test]
fn plain_auth_source_defaults_like_go() {
    let src = |u: &str| parse_uri(u).expect("a value").auth_source;
    assert_eq!(src("mongodb://u:p@h/?authMechanism=plain"), "$external");
    assert_eq!(src("mongodb://u:p@h/app?authMechanism=PLAIN"), "app");
    assert_eq!(src("mongodb://u:p@h/app?authMechanism=PLAIN&authSource=ldap"), "ldap");
    assert_eq!(src("mongodb://u:p@h/?authSource=ldap&authMechanism=PLAIN"), "ldap");
    assert_eq!(parse_uri("mongodb://u:p@h/?authMechanism=PLAIN").expect("a value").mechanism, Some(Auth::Plain));
    assert_eq!(src("mongodb://u:p@h/?authMechanism=SCRAM-SHA-256"), "admin");
    // Go rejects PLAIN without a username at validation, before dialing.
    assert_eq!(parse_uri("mongodb://h/?authMechanism=PLAIN").err().as_deref(), Some("error validating uri: username required for PLAIN"));
    let e = connect("mongodb://h/?authMechanism=PLAIN", Duration::from_secs(1)).err().expect("rejected");
    assert_eq!(e.to_string(), "dbinspect: connect mongodb://h/?authMechanism=PLAIN: error validating uri: username required for PLAIN");
    // Without a user, the other mechanisms still skip authentication.
    assert!(parse_uri("mongodb://h/?authMechanism=SCRAM-SHA-256").is_ok());
}

/// A server that answers `saslStart` for PLAIN with `reply`.
fn serve_plain(reply: Doc, log: mpsc::Sender<Doc>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    thread::spawn(move || {
        let Ok((sock, _)) = l.accept() else { return };
        let mut f = Fake { s: sock };
        while let Some((id, cmd)) = f.read() {
            let _ = log.send(cmd.clone());
            let r = match cmd.0[0].0.as_str() {
                "hello" => ok(vec![("isWritablePrimary", Bson::Bool(true))]),
                "saslStart" => reply.clone(),
                "buildInfo" => ok(vec![("version", s("7.0.12"))]),
                "saslContinue" => ok(vec![("conversationId", Bson::Int32(7)), ("done", Bson::Bool(true))]),
                _ => ok(vec![]),
            };
            f.write(id, &r);
        }
    });
    port
}

#[test]
fn authenticates_with_plain() {
    let (tx, rx) = mpsc::channel();
    let port = serve_plain(
        ok(vec![("conversationId", Bson::Int32(1)), ("done", Bson::Bool(true)), ("payload", Bson::Binary { subtype: 0, data: vec![] })]),
        tx,
    );
    connect(&format!("mongodb://ops:p%40ss@127.0.0.1:{port}/?authMechanism=PLAIN"), Duration::from_secs(5)).expect("authenticated");
    let sent: Vec<Doc> = rx.try_iter().collect();
    let start = sent.iter().find(|d| d.0[0].0 == "saslStart").expect("saslStart");
    assert_eq!(start.get("mechanism"), Some(&s("PLAIN")));
    assert_eq!(start.get("payload"), Some(&Bson::Binary { subtype: 0, data: b"\0ops\0p@ss".to_vec() }));
    assert_eq!(start.get("autoAuthorize"), Some(&Bson::Int32(1)));
    assert_eq!(start.get("$db"), Some(&s("$external")));
    assert!(!sent.iter().any(|d| d.0[0].0 == "saslContinue"), "done on the first reply needs no continue");
}

#[test]
fn plain_continues_with_an_empty_payload_until_done() {
    let (tx, rx) = mpsc::channel();
    let port = serve_plain(ok(vec![("conversationId", Bson::Int32(7)), ("done", Bson::Bool(false))]), tx);
    connect(&format!("mongodb://ops:pw@127.0.0.1:{port}/app?authMechanism=PLAIN"), Duration::from_secs(5)).expect("authenticated");
    let sent: Vec<Doc> = rx.try_iter().collect();
    let start = sent.iter().find(|d| d.0[0].0 == "saslStart").expect("saslStart");
    assert_eq!(start.get("$db"), Some(&s("app")));
    let cont = sent.iter().find(|d| d.0[0].0 == "saslContinue").expect("saslContinue");
    assert_eq!(cont.get("conversationId"), Some(&Bson::Int32(7)));
    assert_eq!(cont.get("payload"), Some(&Bson::Binary { subtype: 0, data: vec![] }));
}

#[test]
fn a_plain_failure_hides_the_password() {
    let (tx, _rx) = mpsc::channel();
    let fail = Doc(vec![
        ("ok".into(), Bson::Double(0.0)),
        ("errmsg".into(), s("Authentication failed.")),
        ("code".into(), Bson::Int32(18)),
        ("codeName".into(), s("AuthenticationFailed")),
    ]);
    let port = serve_plain(fail, tx);
    let e = connect(&format!("mongodb://ops:hunter2@127.0.0.1:{port}/?authMechanism=PLAIN"), Duration::from_secs(5))
        .err()
        .expect("a value")
        .to_string();
    assert_eq!(
        e,
        format!(
            "dbinspect: ping mongodb://ops:[redacted]@127.0.0.1:{port}/?authMechanism=PLAIN: auth error: unable to authenticate using mechanism \"PLAIN\": (AuthenticationFailed) Authentication failed."
        )
    );
}

#[test]
fn a_wrong_password_fails_without_showing_it() {
    let (tx, _rx) = mpsc::channel();
    let port = serve("primary", tx);
    let e = connect(&format!("mongodb://ops:hunter2@127.0.0.1:{port}/app"), Duration::from_secs(5)).err().expect("a value").to_string();
    assert_eq!(
        e,
        format!(
            "dbinspect: ping mongodb://ops:[redacted]@127.0.0.1:{port}/app: auth error: unable to authenticate using mechanism \"SCRAM-SHA-256\": (AuthenticationFailed) Authentication failed."
        )
    );
}

#[test]
fn refuses_commands_outside_the_read_allowlist() {
    let (tx, rx) = mpsc::channel();
    let port = serve("primary", tx);
    let mut c =
        Client::connect(&parse_uri(&format!("mongodb://127.0.0.1:{port}")).expect("a value"), Duration::from_secs(5)).expect("a value");
    for cmd in ["dropDatabase", "insert", "update", "delete", "createIndexes", "eval", "shutdown"] {
        let e = c.run_command("app", &Doc::command(cmd, Bson::Int32(1))).expect_err("an error");
        assert_eq!(e, format!("dbwire: {cmd} is not a read command this client sends"));
    }
    drop(c);
    let names: Vec<String> = rx.iter().map(|d| d.0[0].0.clone()).collect();
    assert_eq!(names, ["hello"], "nothing refused reached the server");
}

#[test]
fn server_selection_reports_unreachable_seeds() {
    let e = connect("mongodb://127.0.0.1:1,127.0.0.1:2/app", Duration::from_secs(2)).err().expect("a value").to_string();
    assert_eq!(
        e,
        "dbinspect: ping mongodb://127.0.0.1:1,127.0.0.1:2/app: server selection error: dial tcp 127.0.0.1:2: connect: connection refused"
    );
}

/// A server whose replies are hostile bytes after a normal request.
fn hostile(reply: Vec<u8>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    thread::spawn(move || {
        let Ok((sock, _)) = l.accept() else { return };
        let mut f = Fake { s: sock };
        if let Some((id, _)) = f.read() {
            let mut m = reply;
            m[8..12].copy_from_slice(&id.to_le_bytes());
            let _ = f.s.write_all(&m);
        }
    });
    port
}

#[test]
fn a_negative_or_oversized_body_length_is_an_error_not_a_panic() {
    for doc_len in [-1i32, i32::MAX, 1000] {
        let mut m = Vec::new();
        m.extend_from_slice(&(16 + 5 + 8i32).to_le_bytes());
        m.extend_from_slice(&1i32.to_le_bytes());
        m.extend_from_slice(&0i32.to_le_bytes());
        m.extend_from_slice(&OP_MSG.to_le_bytes());
        m.extend_from_slice(&[0, 0, 0, 0, 0]);
        m.extend_from_slice(&doc_len.to_le_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        let port = hostile(m);
        let cfg = parse_uri(&format!("mongodb://127.0.0.1:{port}")).expect("uri");
        let mut c = Client::dial(&format!("127.0.0.1:{port}"), &cfg, Duration::from_secs(5)).expect("dial");
        assert_eq!(c.command("admin", Doc::command("ping", Bson::Int32(1))).expect_err("malformed"), "malformed reply body", "{doc_len}");
    }
}

#[test]
fn defaults_to_scram_sha_1_without_supported_mechs() {
    let (tx, rx) = mpsc::channel();
    let port = serve_without_mechs(tx);
    let _ = connect(&format!("mongodb://ops:pw@127.0.0.1:{port}/app"), Duration::from_secs(5));
    let start = rx.iter().find(|d| d.0[0].0 == "saslStart").expect("saslStart");
    assert_eq!(start.get("mechanism"), Some(&s("SCRAM-SHA-1")));
}

/// A standalone whose hello lists no mechanisms; it refuses the SASL start.
fn serve_without_mechs(log: mpsc::Sender<Doc>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    thread::spawn(move || {
        let Ok((sock, _)) = l.accept() else { return };
        let mut f = Fake { s: sock };
        while let Some((id, cmd)) = f.read() {
            let _ = log.send(cmd.clone());
            let reply = if cmd.0[0].0 == "hello" {
                ok(vec![("isWritablePrimary", Bson::Bool(true))])
            } else {
                Doc(vec![("ok".into(), Bson::Double(0.0)), ("errmsg".into(), s("no"))])
            };
            f.write(id, &reply);
        }
    });
    port
}

// RFC 4013 section 3's examples.
#[test]
fn sasl_prep_maps_normalizes_and_rejects_like_rfc_4013() {
    use super::sasl_prep;
    assert_eq!(sasl_prep("I\u{00AD}X").as_deref(), Ok("IX")); // soft hyphen maps to nothing
    assert_eq!(sasl_prep("user").as_deref(), Ok("user"));
    assert_eq!(sasl_prep("").as_deref(), Ok(""));
    assert_eq!(sasl_prep("\u{00AA}").as_deref(), Ok("a")); // NFKC
    assert_eq!(sasl_prep("\u{2168}").as_deref(), Ok("IX"));
    assert_eq!(sasl_prep("a\u{00A0}b").as_deref(), Ok("a b")); // non-ASCII space maps to space
    for bad in ["\u{0007}", "\u{0627}1"] {
        let e = sasl_prep(bad).expect_err("prohibited");
        assert!(e.starts_with("error SASLprepping password '[redacted]': prohibited "), "{e}");
        assert!(!e.contains(bad), "nothing of the input may leak: {e}");
    }
}
