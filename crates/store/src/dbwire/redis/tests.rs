use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

use super::*;
use crate::dbinspect::{self, Cell, Connector, HostConnector, Options};

#[test]
fn parses_urls_like_go_redis() {
    let c = parse_url("redis://:p%40ss@cache/2").expect("a value");
    assert_eq!(
        c,
        Config { network: "tcp".into(), addr: "cache:6379".into(), user: String::new(), password: "p@ss".into(), db: 2, tls: None }
    );
    let c = parse_url("rediss://ops:pw@[::1]:6380/0?skip_verify=true").expect("a value");
    assert_eq!((c.addr.as_str(), c.user.as_str(), c.tls), ("[::1]:6380", "ops", Some(Verify::Skip)));
    assert_eq!(parse_url("rediss://h").expect("a value").tls, Some(Verify::Full));
    assert_eq!(parse_url("redis://").expect("a value").addr, "localhost:6379");
    assert_eq!(
        parse_url("unix:///tmp/redis.sock?db=3").expect("a value"),
        Config { network: "unix".into(), addr: "/tmp/redis.sock".into(), db: 3, ..Config::default() }
    );
    assert_eq!(parse_url("redis://h/x").expect_err("an error"), "redis: invalid database number: \"x\"");
    assert_eq!(parse_url("http://h").expect_err("an error"), "redis: invalid URL scheme: http");
}

#[test]
fn reads_resp2_and_resp3_replies() {
    let read = |b: &[u8]| read_reply(&mut BufReader::new(b), 0).expect("a value");
    assert_eq!(read(b"+OK\r\n"), Reply::Simple("OK".into()));
    assert_eq!(read(b"-ERR nope\r\n"), Reply::Error("ERR nope".into()));
    assert_eq!(read(b":-2\r\n"), Reply::Int(-2));
    assert_eq!(read(b"$-1\r\n"), Reply::Nil);
    assert_eq!(read(b"_\r\n"), Reply::Nil);
    assert_eq!(read(b"$3\r\na\r\n\r\n"), Reply::Bulk(b"a\r\n".to_vec()));
    assert_eq!(read(b"=8\r\ntxt:info\r\n"), Reply::Bulk(b"info".to_vec()));
    assert_eq!(read(b",1.5\r\n"), Reply::Double(1.5));
    assert_eq!(read(b"#t\r\n"), Reply::Bool(true));
    assert_eq!(read(b"*2\r\n$1\r\na\r\n:1\r\n"), Reply::Array(vec![Reply::Bulk(b"a".to_vec()), Reply::Int(1)]));
    assert_eq!(read(b"%1\r\n+k\r\n+v\r\n"), Reply::Map(vec![(Reply::Simple("k".into()), Reply::Simple("v".into()))]));
    assert_eq!(read(b">2\r\n+pubsub\r\n+x\r\n+after\r\n"), Reply::Simple("after".into()), "pushes are skipped");
    assert!(read_reply(&mut BufReader::new(&b"?\r\n"[..]), 0).is_err());
    assert!(read_reply(&mut BufReader::new(&b"+no crlf"[..]), 0).is_err());
}

/// Reads one RESP command array as strings.
fn read_command(r: &mut impl BufRead) -> Option<Vec<String>> {
    let mut line = String::new();
    if r.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let n: usize = line.trim_end().strip_prefix('*')?.parse().ok()?;
    let mut out = Vec::new();
    for _ in 0..n {
        line.clear();
        r.read_line(&mut line).ok()?;
        let len: usize = line.trim_end().strip_prefix('$')?.parse().ok()?;
        let mut b = vec![0; len + 2];
        r.read_exact(&mut b).ok()?;
        out.push(String::from_utf8_lossy(&b[..len]).into_owned());
    }
    Some(out)
}

fn bulk(s: &str) -> String {
    format!("${}\r\n{s}\r\n", s.len())
}

/// A fake Redis 7 speaking RESP3 after HELLO, with a small keyspace.
fn fake(hello: bool, log: mpsc::Sender<Vec<String>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("a value");
    let port = l.local_addr().expect("a value").port();
    thread::spawn(move || {
        let Ok((s, _)) = l.accept() else { return };
        let mut w = s.try_clone().expect("a value");
        let mut r = BufReader::new(s);
        while let Some(cmd) = read_command(&mut r) {
            let _ = log.send(cmd.clone());
            let args: Vec<&str> = cmd.iter().map(String::as_str).collect();
            let reply = match args.as_slice() {
                ["HELLO", ..] if !hello => "-ERR unknown command 'HELLO', with args beginning with: '3'\r\n".to_string(),
                ["HELLO", "3", "AUTH", "default", "pw", ..] => "%1\r\n+server\r\n+redis\r\n".into(),
                ["HELLO", "3", "AUTH", ..] => "-WRONGPASS invalid username-password pair or user is disabled.\r\n".into(),
                ["HELLO", ..] => "%1\r\n+server\r\n+redis\r\n".into(),
                ["AUTH", "pw"] | ["SELECT", _] | ["CLIENT", "SETNAME", _] => "+OK\r\n".into(),
                ["PING"] => "+PONG\r\n".into(),
                ["INFO"] => {
                    let text = "# Server\r\nredis_version:7.2.4\r\nrole:master\r\n# Memory\r\nused_memory:1048576\r\n# Clients\r\nconnected_clients:3\r\n# Keyspace\r\ndb0:keys=4,expires=1,avg_ttl=0\r\ndb2:keys=7,expires=0,avg_ttl=0\r\n";
                    format!("={}\r\ntxt:{text}\r\n", text.len() + 4)
                }
                ["INFO", "keyspace"] => bulk("# Keyspace\r\ndb0:keys=4,expires=1,avg_ttl=0\r\n"),
                ["CONFIG", "GET", "maxclients"] => "%1\r\n$10\r\nmaxclients\r\n$5\r\n10000\r\n".into(),
                ["SCAN", "0", "MATCH", "*", "COUNT", "200"] => {
                    format!("*2\r\n{}*2\r\n{}{}", bulk("17"), bulk("session:1f9acd42"), bulk("queue:jobs"))
                }
                ["SCAN", "17", "MATCH", "*", "COUNT", "200"] => {
                    format!("*2\r\n{}*2\r\n{}{}", bulk("0"), bulk("session:2b8f0c11"), bulk("user:42:name"))
                }
                ["SCAN", "0", "MATCH", "session:*", "COUNT", "200"] => format!("*2\r\n{}*1\r\n{}", bulk("0"), bulk("session:1f9acd42")),
                ["TYPE", "session:1f9acd42" | "session:2b8f0c11"] => "+hash\r\n".into(),
                ["TYPE", "queue:jobs"] => "+list\r\n".into(),
                ["TYPE", "user:42:name"] => "+string\r\n".into(),
                ["TYPE", "board"] => "+zset\r\n".into(),
                ["TYPE", "events"] => "+stream\r\n".into(),
                ["TYPE", _] => "+none\r\n".into(),
                ["TTL", "session:1f9acd42"] => ":120\r\n".into(),
                ["TTL", _] => ":-1\r\n".into(),
                ["HRANDFIELD", "session:1f9acd42", "10", "WITHVALUES"] => format!("*1\r\n*2\r\n{}{}", bulk("uid"), bulk("42")),
                ["ZRANGE", "board", "0", "9", "WITHSCORES"] => format!("*2\r\n*2\r\n{},1.5\r\n*2\r\n{},2\r\n", bulk("a"), bulk("b")),
                ["XRANGE", "events", "-", "+", "COUNT", "10"] => format!("*1\r\n*2\r\n{}*2\r\n{}{}", bulk("1-0"), bulk("f"), bulk("v")),
                ["QUIT"] => {
                    let _ = w.write_all(b"+OK\r\n");
                    return;
                }
                _ => format!("-ERR fake: unexpected {args:?}\r\n"),
            };
            if w.write_all(reply.as_bytes()).is_err() {
                return;
            }
        }
    });
    port
}

fn host() -> HostConnector {
    HostConnector { env: std::sync::Arc::new(spectra_base::env::MapEnv(Default::default())) }
}

#[test]
fn overview_schema_stats_and_sample_against_a_fake_server() {
    let (tx, rx) = mpsc::channel();
    let port = fake(true, tx);
    let dsn = format!("redis://:pw@127.0.0.1:{port}/2");
    let o = dbinspect::collect_overview(&host(), &dsn, &Options::default()).expect("a value");
    assert_eq!(
        (o.server_version.as_str(), o.database.as_str(), o.size_bytes, o.connections, o.max_connections),
        ("7.2.4", "db2", 1_048_576, 3, 10000)
    );
    assert_eq!(o.schemas.iter().map(|s| (s.name.as_str(), s.table_count)).collect::<Vec<_>>(), [("db0", 4), ("db2", 7)]);
    let sent: Vec<Vec<String>> = rx.iter().collect();
    assert_eq!(sent[0], ["HELLO", "3", "AUTH", "default", "pw", "SETNAME", "spectra-dbinspect"]);
    assert_eq!(sent[1], ["SELECT", "2"]);
    assert_eq!(sent[2], ["PING"]);
    assert_eq!(sent[3], ["INFO"]);
    assert_eq!(sent[4], ["CONFIG", "GET", "maxclients"]);

    let (tx, _rx) = mpsc::channel();
    let port = fake(true, tx);
    let mut client = host().connect_redis(&format!("redis://:pw@127.0.0.1:{port}"), Duration::from_secs(5)).expect("a value");
    let v = client.read_value("board", "zset", 10).expect("a value");
    assert_eq!(v.display(), Cell::Raw(r#"[{"Score":1.5,"Member":"a"},{"Score":2,"Member":"b"}]"#.into()));
    let v = client.read_value("events", "stream", 10).expect("a value");
    assert_eq!(v.display(), Cell::Raw(r#"[{"ID":"1-0","Values":{"f":"v"},"MillisElapsedFromDelivery":0,"DeliveredCount":0}]"#.into()));
    assert_eq!(client.read_value("m", "ReJSON-RL", 10).expect("a value").display(), Cell::Text("(ReJSON-RL value not sampled)".into()));
    drop(client);

    let (tx, _rx) = mpsc::channel();
    let port = fake(true, tx);
    let dsn = format!("redis://:pw@127.0.0.1:{port}");
    let s = dbinspect::collect_schema(&host(), &dsn, "", &Options::default()).expect("a value");
    let tables: Vec<(String, String, i64)> = s.tables.expect("a value").into_iter().map(|t| (t.name, t.kind, t.estimated_rows)).collect();
    assert_eq!(
        tables,
        [("session:*".into(), "hash".into(), 2), ("queue:jobs".into(), "list".into(), 1), ("user:*:name".into(), "string".into(), 1)]
    );

    let (tx, _rx) = mpsc::channel();
    let port = fake(true, tx);
    let dsn = format!("redis://:pw@127.0.0.1:{port}");
    let st = dbinspect::collect_stats(&host(), &dsn, "", &Options::default()).expect("a value");
    assert_eq!(st.tables.expect("a value")[0].live_rows, 4);

    let (tx, _rx) = mpsc::channel();
    let port = fake(true, tx);
    let dsn = format!("redis://:pw@127.0.0.1:{port}");
    let sample = dbinspect::sample_table(&host(), &dsn, "session:*", 5, &Options::default()).expect("a value");
    assert_eq!(
        sample.rows.expect("a value"),
        vec![vec![
            Cell::Text("session:1f9acd42".into()),
            Cell::Text("hash".into()),
            Cell::Int(120),
            Cell::Raw(r#"[{"Key":"uid","Value":"42"}]"#.into())
        ]]
    );
}

#[test]
fn falls_back_to_auth_without_hello_and_refuses_writes() {
    let (tx, rx) = mpsc::channel();
    let port = fake(false, tx);
    let mut c =
        Client::connect(&parse_url(&format!("redis://:pw@127.0.0.1:{port}")).expect("a value"), Duration::from_secs(5)).expect("a value");
    assert_eq!(c.call(&["FLUSHALL"]).expect_err("an error"), "dbwire: FLUSHALL is not a read command this client sends");
    assert_eq!(
        c.call(&["CONFIG", "SET", "maxclients", "1"]).expect_err("an error"),
        "dbwire: CONFIG is not a read command this client sends"
    );
    assert!(c.call(&["SET", "k", "v"]).is_err());
    drop(c);
    let sent: Vec<String> = rx.iter().map(|c| c.join(" ")).collect();
    assert_eq!(sent, ["HELLO 3 AUTH default pw SETNAME spectra-dbinspect", "AUTH pw", "CLIENT SETNAME spectra-dbinspect", "PING", "QUIT"]);
}

#[test]
fn connect_errors_are_redacted() {
    let (tx, _rx) = mpsc::channel();
    let port = fake(true, tx);
    let e = connect(&format!("redis://:hunter2@127.0.0.1:{port}"), Duration::from_secs(5)).err().expect("a value").to_string();
    assert_eq!(
        e,
        format!("dbinspect: ping redis://:[redacted]@127.0.0.1:{port}: WRONGPASS invalid username-password pair or user is disabled.")
    );
    let e = connect("redis://:hunter2@h/x", Duration::from_secs(1)).err().expect("a value").to_string();
    assert_eq!(e, "dbinspect: parse dsn redis://:[redacted]@h/x: redis: invalid URL");
    // url.Parse's error quotes the whole URL in Go, so the reason is fixed.
    let e = connect("redis://:s3cret@cache:port/0", Duration::from_secs(1)).err().expect("a value").to_string();
    assert_eq!(e, "dbinspect: parse dsn [redacted]: redis: invalid URL");
    // An unencoded "/" puts the rest of the password in the path, which go-redis would echo.
    let e = connect("redis://:12/s3cret@h", Duration::from_secs(1)).err().expect("a value").to_string();
    assert_eq!(e, "dbinspect: parse dsn [redacted]: redis: invalid URL");
}

#[test]
fn hostile_replies_are_errors_not_panics() {
    let read = |b: &[u8]| read_reply(&mut BufReader::new(b), 0);
    assert!(read(b"\r\n").is_err(), "a bare CRLF line");
    // A server streaming empty pushes: bounded, iterative, no stack growth.
    let pushes = b">0\r\n".repeat(100_000);
    assert_eq!(read(&pushes).expect_err("too many pushes").to_string(), "redis: too many push or attribute frames");
    let attrs = b"|0\r\n".repeat(100_000);
    assert!(read(&attrs).is_err());
    // A few out-of-band frames before the reply are still skipped.
    assert_eq!(read(b">0\r\n|0\r\n+OK\r\n").expect("reply"), Reply::Simple("OK".into()));
    let deep = b"*1\r\n".repeat(64);
    assert_eq!(read(&deep).expect_err("deep").to_string(), "redis: reply nested too deeply");
}
