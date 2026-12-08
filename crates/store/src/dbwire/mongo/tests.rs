use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

use std::path::Path;

use spectra_base::fs::Fs;

use super::super::dns::Resolver;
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
            ca_file: None,
            client_cert: None,
            has_key_passphrase: false,
            direct: false,
        }
    );
    let c = parse_uri("mongodb://h/app?authMechanism=SCRAM-SHA-1&directConnection=true").expect("a value");
    assert_eq!((c.auth_source.as_str(), c.mechanism, c.direct, c.user), ("app", Some(Auth::Scram(Mechanism::Sha1)), true, None));
    assert_eq!(parse_uri("mongodb://h").expect("a value").auth_source, "admin");
    assert_eq!(parse_uri("mongodb://%2Ftmp%2Fmongodb-27017.sock").expect("a value").hosts, ["/tmp/mongodb-27017.sock"]);
    assert_eq!(parse_uri("mongodb://h/?tlsInsecure=true").expect("a value").tls, None, "tlsInsecure alone doesn't turn TLS on");
    for m in ["GSSAPI", "MONGODB-AWS"] {
        let e = parse_uri(&format!("mongodb://u:pw@h/?authMechanism={m}")).expect_err("unsupported");
        assert_eq!(e, format!("authentication mechanism \"{m}\" is not supported by this build"));
    }
    assert!(parse_uri("mongodb:///app").is_err());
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
struct Fake<S: Read + Write = TcpStream> {
    s: S,
}

impl<S: Read + Write> Fake<S> {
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
        let mut c = Client::dial(&format!("127.0.0.1:{port}"), None, Duration::from_secs(5)).expect("dial");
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

#[test]
fn tls_file_options_turn_tls_on_like_go() {
    let c = parse_uri("mongodb://h/?tlsCAFile=%2Fca.pem&tlsCertificateKeyFile=/c.pem").expect("a value");
    assert_eq!(
        (c.tls, c.ca_file.as_deref(), c.client_cert),
        (Some(Verify::Full), Some("/ca.pem"), Some(ClientCert::Combined("/c.pem".into())))
    );
    let c = parse_uri("mongodb://h/?sslCertificateAuthorityFile=/ca&sslClientCertificateKeyFile=/c&tlsInsecure=true").expect("a value");
    assert_eq!((c.tls, c.ca_file.as_deref(), c.client_cert), (Some(Verify::Skip), Some("/ca"), Some(ClientCert::Combined("/c".into()))));
    let c = parse_uri("mongodb://h/?tlsCertificateFile=/c&tlsPrivateKeyFile=/k&tlsCertificateKeyFilePassword=x").expect("a value");
    assert_eq!(c.client_cert, Some(ClientCert::Separate { cert: "/c".into(), key: "/k".into() }));
    assert!(c.has_key_passphrase);
    // A later tls=false wins, as in Go, and drops the files with it.
    let c = parse_uri("mongodb://h/?tlsCAFile=/ca&tls=false").expect("a value");
    assert_eq!((c.tls, c.ca_file), (None, None));
    for (q, want) in [
        ("tlsCertificateKeyFile=/c&tlsCertificateFile=/c", "cannot be provided along with tlsCertificateFile or tlsPrivateKeyFile"),
        ("tlsCertificateFile=/c", "the tlsPrivateKeyFile URI option must be provided if the tlsCertificateFile option is specified"),
        ("tlsPrivateKeyFile=/k", "the tlsCertificateFile URI option must be provided if the tlsPrivateKeyFile option is specified"),
    ] {
        let e = parse_uri(&format!("mongodb://h/?{q}")).expect_err("invalid");
        assert!(e.starts_with("error validating uri: the ") && e.ends_with(want), "{e}");
    }
}

#[test]
fn x509_auth_source_and_password_rules_match_go() {
    let c = parse_uri("mongodb://h/app?authMechanism=MONGODB-X509&tlsCertificateKeyFile=/c.pem").expect("a value");
    assert_eq!((c.mechanism, c.auth_source.as_str(), c.user, c.tls), (Some(Auth::X509), "$external", None, Some(Verify::Full)));
    let c = parse_uri("mongodb://CN%3Dops@h/?authMechanism=mongodb-x509&authSource=$external").expect("a value");
    assert_eq!((c.user.as_deref(), c.auth_source.as_str()), (Some("CN=ops"), "$external"));
    assert_eq!(
        parse_uri("mongodb://h/?authMechanism=MONGODB-X509&authSource=admin").err().as_deref(),
        Some("auth source must be $external")
    );
    let e = connect("mongodb://u:hunter2@h/?authMechanism=MONGODB-X509", Duration::from_secs(1)).err().expect("rejected").to_string();
    assert_eq!(
        e,
        "dbinspect: connect mongodb://u:[redacted]@h/?authMechanism=MONGODB-X509: error validating uri: password cannot be specified for MONGO-X509"
    );
    let e =
        connect("mongodb://h/?authMechanism=MONGODB-X509&authSource=admin", Duration::from_secs(1)).err().expect("rejected").to_string();
    assert_eq!(
        e,
        "dbinspect: connect mongodb://h/?authMechanism=MONGODB-X509&authSource=admin: error parsing uri: auth source must be $external"
    );
    assert_eq!(x509_command(), Doc(vec![("authenticate".into(), Bson::Int32(1)), ("mechanism".into(), s("MONGODB-X509"))]));
}

const TLS_CA: &str = include_str!("../testdata/mongotls/ca.pem");
const TLS_SERVER: (&str, &str) = (include_str!("../testdata/mongotls/server.pem"), include_str!("../testdata/mongotls/server.key.pem"));
const TLS_CLIENT: &str = include_str!("../testdata/mongotls/client.pem");

/// Files by path, for the TLS loader.
struct MapFs(Vec<(&'static str, Vec<u8>)>);

impl Fs for MapFs {
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        let p = path.to_str().unwrap_or_default();
        self.0.iter().find(|(k, _)| *k == p).map(|(_, v)| v.clone()).ok_or_else(|| std::io::ErrorKind::NotFound.into())
    }
    fn read_dir(&self, _: &Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn metadata(&self, _: &Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn symlink_metadata(&self, _: &Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn read_link(&self, _: &Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

fn tls_files() -> MapFs {
    let key_only = TLS_CLIENT[TLS_CLIENT.find("-----BEGIN PRIVATE KEY").expect("key")..].to_string();
    let cert_only = TLS_CLIENT[..TLS_CLIENT.find("-----BEGIN PRIVATE KEY").expect("key")].to_string();
    let mismatched = format!("{}{}", TLS_SERVER.0, key_only);
    MapFs(vec![
        ("/ca.pem", TLS_CA.into()),
        ("/client.pem", TLS_CLIENT.into()),
        ("/cert.pem", cert_only.into()),
        ("/key.pem", key_only.into()),
        ("/mismatched.pem", mismatched.into()),
        ("/encrypted.pem", b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n".to_vec()),
        ("/empty.pem", b"not a certificate".to_vec()),
        // The pg fixtures' CA, which did not sign the mongo test server.
        ("/other-ca.pem", include_str!("../../dbinspect/testdata/pgtls/ca.pem").into()),
    ])
}

fn tls_load(q: &str) -> Result<bool, String> {
    let cfg = parse_uri(&format!("mongodb://h/?{q}")).expect("uri");
    tls_client_config(&cfg, &tls_files()).map(|c| c.is_some_and(|c| c.client_auth_cert_resolver.has_certs()))
}

#[test]
fn loads_ca_files_with_gos_errors() {
    assert_eq!(tls_load("tls=true"), Ok(false));
    assert_eq!(tls_load("tlsCAFile=/ca.pem"), Ok(false));
    assert_eq!(tls_load("tlsCAFile=/ca.pem&tlsCertificateKeyFile=/client.pem"), Ok(true));
    assert_eq!(tls_load("tlsCertificateFile=/cert.pem&tlsPrivateKeyFile=/key.pem"), Ok(true));
    assert_eq!(tls_load("tlsCAFile=/missing.pem").err().as_deref(), Some("failed to read the TLS CA file"));
    assert_eq!(tls_load("tlsCAFile=/empty.pem").err().as_deref(), Some("the specified CA file does not contain any valid certificates"));
    // Go reads the CA file even when tlsInsecure then ignores it.
    assert!(tls_load("tlsCAFile=/missing.pem&tls=true&tlsInsecure=true").is_err());
}

#[test]
fn loads_client_certificate_files_with_gos_errors() {
    assert_eq!(tls_load("tlsCertificateKeyFile=/missing.pem").err().as_deref(), Some("failed to read the TLS client certificate key file"));
    assert_eq!(tls_load("tlsCertificateKeyFile=/cert.pem").err().as_deref(), Some("failed to find PRIVATE KEY"));
    assert_eq!(tls_load("tlsCertificateKeyFile=/key.pem").err().as_deref(), Some("failed to find CERTIFICATE"));
    assert_eq!(tls_load("tlsCertificateKeyFile=/encrypted.pem").err().as_deref(), Some("no password provided to decrypt private key"));
    assert_eq!(
        tls_load("tlsCertificateKeyFile=/encrypted.pem&tlsCertificateKeyFilePassword=pw").err().as_deref(),
        Some("encrypted private keys are not supported by this build yet")
    );
    assert_eq!(tls_load("tlsCertificateKeyFile=/mismatched.pem").err().as_deref(), Some("tls: private key does not match public key"));
    // Go's addClientCertFromSeparateFiles swaps its two file arguments, and so its texts.
    assert_eq!(
        tls_load("tlsCertificateFile=/missing.pem&tlsPrivateKeyFile=/key.pem").err().as_deref(),
        Some("failed to read the TLS client certificate key file")
    );
    assert_eq!(
        tls_load("tlsCertificateFile=/cert.pem&tlsPrivateKeyFile=/missing.pem").err().as_deref(),
        Some("failed to read the TLS client certificate file")
    );
}

#[test]
fn a_missing_ca_file_is_a_connect_error() {
    let e = connect_fs("mongodb://u:hunter2@h/?tlsCAFile=/missing.pem", Duration::from_secs(1), &tls_files())
        .err()
        .expect("rejected")
        .to_string();
    assert_eq!(e, "dbinspect: connect mongodb://u:[redacted]@h/?tlsCAFile=/missing.pem: failed to read the TLS CA file");
}

/// A TLS mongod on loopback that requires a client certificate from the test CA and answers
/// `authenticate` with `auth`.
fn serve_tls(auth: Doc, log: mpsc::Sender<Doc>) -> u16 {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    #[allow(deprecated)] // ring: see provider() in the crate
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(TLS_CA.as_bytes()).expect("ca")).expect("root");
    let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(std::sync::Arc::new(roots), provider.clone())
        .build()
        .expect("verifier");
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(TLS_SERVER.0.as_bytes()).expect("cert")],
            PrivateKeyDer::from_pem_slice(TLS_SERVER.1.as_bytes()).expect("key"),
        )
        .expect("server config");
    let config = std::sync::Arc::new(config);
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    thread::spawn(move || {
        let Ok((sock, _)) = l.accept() else { return };
        let conn = rustls::ServerConnection::new(config).expect("conn");
        let mut f = Fake { s: rustls::StreamOwned::new(conn, sock) };
        while let Some((id, cmd)) = f.read() {
            let _ = log.send(cmd.clone());
            let r = match cmd.0[0].0.as_str() {
                "hello" => ok(vec![("isWritablePrimary", Bson::Bool(true))]),
                "authenticate" => auth.clone(),
                _ => ok(vec![]),
            };
            f.write(id, &r);
        }
    });
    port
}

#[test]
fn authenticates_with_x509_over_mutual_tls() {
    let (tx, rx) = mpsc::channel();
    let port = serve_tls(ok(vec![("user", s("CN=spectra,OU=ops,O=spectra test"))]), tx);
    let dsn = format!("mongodb://127.0.0.1:{port}/?authMechanism=MONGODB-X509&tlsCAFile=/ca.pem&tlsCertificateKeyFile=/client.pem");
    connect_fs(&dsn, Duration::from_secs(5), &tls_files()).expect("authenticated");
    let sent: Vec<Doc> = rx.try_iter().collect();
    let names: Vec<&str> = sent.iter().map(|d| d.0[0].0.as_str()).collect();
    assert_eq!(names, ["hello", "authenticate"]);
    assert_eq!(sent[0].get("saslSupportedMechs"), None, "an explicit mechanism needs no negotiation");
    assert_eq!(
        sent[1],
        Doc(vec![("authenticate".into(), Bson::Int32(1)), ("mechanism".into(), s("MONGODB-X509")), ("$db".into(), s("$external"))])
    );
}

#[test]
fn an_x509_rejection_reads_like_go() {
    let (tx, _rx) = mpsc::channel();
    let fail = Doc(vec![
        ("ok".into(), Bson::Double(0.0)),
        ("errmsg".into(), s("No verified subject name available from client")),
        ("codeName".into(), s("AuthenticationFailed")),
    ]);
    let port = serve_tls(fail, tx);
    let dsn = format!("mongodb://127.0.0.1:{port}/?authMechanism=MONGODB-X509&tlsCAFile=/ca.pem&tlsCertificateKeyFile=/client.pem");
    let e = connect_fs(&dsn, Duration::from_secs(5), &tls_files()).err().expect("rejected").to_string();
    assert!(e.ends_with(": auth error: round trip error: (AuthenticationFailed) No verified subject name available from client"), "{e}");
}

#[test]
fn a_ca_file_that_does_not_sign_the_server_fails_the_handshake() {
    let (tx, _rx) = mpsc::channel();
    let port = serve_tls(ok(vec![]), tx);
    let dsn = format!("mongodb://127.0.0.1:{port}/?tlsCAFile=/other-ca.pem&tlsCertificateKeyFile=/client.pem");
    let e = connect_fs(&dsn, Duration::from_secs(5), &tls_files()).err().expect("untrusted").to_string();
    assert!(e.contains("tls: invalid peer certificate"), "{e}");
}

#[test]
fn tls_allow_invalid_certificates_is_unknown_like_go() {
    // mongo-go-driver does not recognise it, so verification stays on.
    for opt in ["tlsAllowInvalidCertificates=true", "sslAllowInvalidCertificates=true"] {
        let c = parse_uri(&format!("mongodb://h/?tls=true&{opt}")).expect("a value");
        assert_eq!(c.tls, Some(Verify::Full), "{opt}");
    }
    let c = parse_uri("mongodb://h/?tls=true&sslInsecure=true").expect("a value");
    assert_eq!(c.tls, Some(Verify::Skip));
}

#[test]
fn mismatched_tls_and_ssl_fail_like_go() {
    let e = parse_uri("mongodb://h/?tls=true&ssl=false").expect_err("an error");
    assert_eq!(e, "tls and ssl options, when both specified, must be equivalent");
    assert!(parse_uri("mongodb://h/?ssl=false&tls=true").is_err());
    assert_eq!(parse_uri("mongodb://h/?tls=true&ssl=true").expect("a value").tls, Some(Verify::Full));
}

/// A resolver that answers from fixed records and logs the names it was asked for.
struct FakeResolver {
    srv: Result<Vec<(&'static str, u16)>, &'static str>,
    txt: Vec<&'static str>,
    asked: std::cell::RefCell<Vec<String>>,
}

impl FakeResolver {
    fn new(srv: &[(&'static str, u16)], txt: &[&'static str]) -> FakeResolver {
        FakeResolver { srv: Ok(srv.to_vec()), txt: txt.to_vec(), asked: Default::default() }
    }
}

impl Resolver for FakeResolver {
    fn srv(&self, name: &str) -> Result<Vec<super::super::dns::Srv>, String> {
        self.asked.borrow_mut().push(format!("SRV {name}"));
        let recs = self.srv.clone().map_err(str::to_string)?;
        Ok(recs.into_iter().map(|(t, port)| super::super::dns::Srv { target: t.to_string(), port }).collect())
    }

    fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.asked.borrow_mut().push(format!("TXT {name}"));
        Ok(self.txt.iter().map(|t| t.to_string()).collect())
    }
}

fn srv_uri(r: &FakeResolver, uri: &str) -> Result<Config, String> {
    parse_uri_with(uri, Some(r))
}

#[test]
fn srv_uris_take_seeds_from_dns_and_default_to_tls() {
    let r = FakeResolver::new(&[("s0.c.example.net.", 27017), ("S1.C.example.net", 27018)], &["replicaSet=rs0&authSource=ldap"]);
    let c = srv_uri(&r, "mongodb+srv://u:pw@c.example.net/app").expect("a value");
    assert_eq!(c.hosts, ["s0.c.example.net:27017", "S1.C.example.net:27018"]);
    assert_eq!((c.auth_source.as_str(), c.tls), ("ldap", Some(Verify::Full)));
    assert_eq!(*r.asked.borrow(), ["SRV _mongodb._tcp.c.example.net", "TXT c.example.net"]);
    // URI options beat TXT, and an explicit tls=false stays off.
    let c = srv_uri(&r, "mongodb+srv://u:pw@c.example.net/app?authSource=admin&tls=false").expect("a value");
    assert_eq!((c.auth_source.as_str(), c.tls), ("admin", None));
    // No TXT record is fine; the database is the default auth source.
    let r = FakeResolver::new(&[("s0.c.example.net", 27017)], &[]);
    assert_eq!(srv_uri(&r, "mongodb+srv://u:pw@c.example.net/app").expect("a value").auth_source, "app");
}

#[test]
fn srv_uris_are_validated_like_the_spec() {
    let r = FakeResolver::new(&[("s0.c.example.net", 27017)], &[]);
    let bad = |uri: &str, r: &FakeResolver| srv_uri(r, uri).expect_err("an error");
    assert!(bad("mongodb+srv://a.example.net,b.example.net/", &r).contains("one and only one hostname"));
    assert!(bad("mongodb+srv://c.example.net:27017/", &r).contains("must not include a port"));
    assert!(bad("mongodb+srv://localhost/", &r).contains("at least 3 parts"));
    assert!(bad("mongodb+srv://example.net/", &r).contains("at least 3 parts"));
    // A target outside the host's parent domain is refused (SRV-poisoning guard).
    let evil = FakeResolver::new(&[("s0.evil.org", 27017)], &[]);
    assert!(bad("mongodb+srv://c.example.net/", &evil).contains("does not share domain"));
    assert!(bad("mongodb+srv://c.example.net/", &FakeResolver::new(&[], &[])).contains("no SRV records"));
    let gone = FakeResolver { srv: Err("lookup x: no such host"), txt: vec![], asked: Default::default() };
    assert_eq!(bad("mongodb+srv://c.example.net/", &gone), "error getting SRV record: lookup x: no such host");
    // A `;` separates options in the URI parser, so it must in the TXT check too.
    let semi = FakeResolver::new(&[("s0.c.example.net", 27017)], &["authSource=$external;authMechanism=PLAIN;tlsInsecure=true"]);
    assert!(bad("mongodb+srv://c.example.net/", &semi).contains("not allowed"));
    let ok = FakeResolver::new(&[("s0.c.example.net", 27017)], &["authSource=admin;replicaSet=rs0"]);
    let c = srv_uri(&ok, "mongodb+srv://u:pw@c.example.net/app").expect("a value");
    assert_eq!(c.auth_source, "admin");
    // TXT: one record, authSource and replicaSet only.
    let two = FakeResolver::new(&[("s0.c.example.net", 27017)], &["a=b", "c=d"]);
    assert!(bad("mongodb+srv://c.example.net/", &two).contains("exactly one TXT"));
    let other = FakeResolver::new(&[("s0.c.example.net", 27017)], &["tls=false"]);
    assert!(bad("mongodb+srv://c.example.net/", &other).contains("not allowed"));
    // Without a resolver the scheme is refused rather than guessed at.
    assert!(parse_uri("mongodb+srv://c.example.net/").expect_err("an error").contains("not supported"));
}
