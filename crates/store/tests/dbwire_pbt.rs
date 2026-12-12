//! dbwire pure encoders and parsers: BSON, RESP and DSN parsing. No sockets.
#![cfg(feature = "db")]

use std::io::{BufRead, Cursor};

use spectra_store::dbinspect::{Bson, Doc};
use spectra_store::dbwire::{bson, mysql, redis};
use tear_pbt::prelude::*;

fn key() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', 'b', '$', '.', '\u{e9}', ' ']), 0..=4)
}

fn text() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', 'z', '\u{0}', '\u{e9}', '\u{1f600}', '"', '\n']), 0..=6)
}

fn scalar(old_binary: bool) -> Gen<Bson> {
    let subtype = if old_binary { gens::u8_range(0..=255) } else { gens::constant_from([0u8, 1, 3, 4, 5, 0x80, 0xff]) };
    gens::one_of(vec![
        gens::constant(Bson::Null),
        gens::bool().map(Bson::Bool),
        gens::i64_range(i64::from(i32::MIN)..=i64::from(i32::MAX)).map(|n| Bson::Int32(n as i32)),
        gens::i64_range(i64::MIN..=i64::MAX).map(Bson::Int64),
        gens::i64_range(i64::MIN..=i64::MAX).map(Bson::DateTime),
        gens::f64().allow_nan(false).map(Bson::Double),
        text().map(Bson::String),
        gens::vec(gens::u8_range(0..=255), 12..=12).map(|v| Bson::ObjectId(v.try_into().expect("12 bytes"))),
        gens::tuple((subtype, gens::vec(gens::u8_range(0..=255), 0..=6))).map(|(subtype, data)| Bson::Binary { subtype, data }),
    ])
}

fn value(depth: u32, old_binary: bool) -> Gen<Bson> {
    if depth == 0 {
        return scalar(old_binary);
    }
    gens::frequency([
        (4, scalar(old_binary)),
        (1, gens::vec(value(depth - 1, old_binary), 0..=3).map(Bson::Array)),
        (1, doc(depth - 1, old_binary).map(Bson::Doc)),
    ])
}

fn doc(depth: u32, old_binary: bool) -> Gen<Doc> {
    gens::vec(gens::tuple((key(), value(depth, old_binary))), 0..=4).map(Doc)
}

#[tear_pbt::test]
fn bson_round_trips() {
    property(doc(2, false), |cx, d| {
        let bytes = bson::encode(&d);
        cx.collect(if d.0.is_empty() { "empty" } else { "fields" });
        let len = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        prop_assert_eq!(len as usize, bytes.len());
        prop_assert_eq!(bytes.last(), Some(&0));
        prop_assert_eq!(bson::decode(&bytes), Ok(d.clone()));
        prop_assert_eq!(bson::encode(&bson::decode(&bytes).expect("decodes")), bytes);
    })
    .check();
}

// BUG #1297: bson::encode writes Binary subtype 0x02 without the inner length the old-binary
// format requires, so decode strips the first four data bytes and the value does not round-trip.
#[tear_pbt::test]
#[should_panic(expected = "Minimal counterexample")]
fn bson_binary_subtype_two_round_trips() {
    let bin = gens::vec(gens::u8_range(0..=255), 0..=8).map(|data| Doc(vec![("b".to_string(), Bson::Binary { subtype: 2, data })]));
    property(bin, |_cx, d| {
        prop_assert_eq!(bson::decode(&bson::encode(&d)), Ok(d));
    })
    .failure_dir("none")
    .check();
}

#[tear_pbt::test]
fn bson_decode_never_panics_and_prefixes_never_decode() {
    let mutate = gens::tuple((doc(2, true), gens::usize_range(0..=400), gens::u8_range(0..=255), gens::usize_range(0..=400)));
    property(mutate, |cx, (d, at, x, cut)| {
        let bytes = bson::encode(&d);
        let mut hit = bytes.clone();
        let at = at % hit.len();
        hit[at] = x;
        cx.collect(if bson::decode(&hit).is_ok() { "still decodes" } else { "rejected" });
        let cut = cut % bytes.len();
        prop_assert!(bson::decode(&bytes[..cut]).is_err(), "prefix of {cut}/{} bytes decoded", bytes.len());
        let mut longer = bytes.clone();
        longer.push(0);
        prop_assert!(bson::decode(&longer).is_err(), "trailing byte accepted");
    })
    .check();
    property(gens::bytes().max_len(40), |_cx, b| {
        let _ = bson::decode(&b);
    })
    .check();
}

// ---------- RESP ----------

fn line_text() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', 'Z', '1', ' ', '-', '\u{e9}']), 0..=5)
}

fn reply(depth: u32) -> Gen<redis::Reply> {
    use redis::Reply as R;
    let leaf = gens::one_of(vec![
        gens::constant(R::Nil),
        line_text().map(R::Simple),
        line_text().map(R::Error),
        gens::i64_range(i64::MIN..=i64::MAX).map(R::Int),
        gens::vec(gens::u8_range(0..=255), 0..=8).map(R::Bulk),
        gens::f64().allow_nan(false).map(R::Double),
        gens::bool().map(R::Bool),
    ]);
    if depth == 0 {
        return leaf;
    }
    gens::frequency([
        (4, leaf),
        (1, gens::vec(reply(depth - 1), 0..=3).map(R::Array)),
        (1, gens::vec(gens::tuple((reply(depth - 1), reply(depth - 1))), 0..=2).map(R::Map)),
    ])
}

fn resp(r: &redis::Reply, out: &mut Vec<u8>) {
    use redis::Reply as R;
    match r {
        R::Nil => out.extend_from_slice(b"_\r\n"),
        R::Simple(s) => out.extend_from_slice(format!("+{s}\r\n").as_bytes()),
        R::Error(s) => out.extend_from_slice(format!("-{s}\r\n").as_bytes()),
        R::Int(n) => out.extend_from_slice(format!(":{n}\r\n").as_bytes()),
        R::Bulk(b) => {
            out.extend_from_slice(format!("${}\r\n", b.len()).as_bytes());
            out.extend_from_slice(b);
            out.extend_from_slice(b"\r\n");
        }
        R::Double(f) => out.extend_from_slice(format!(",{f:?}\r\n").as_bytes()),
        R::Bool(b) => out.extend_from_slice(if *b { b"#t\r\n" } else { b"#f\r\n" }),
        R::Array(v) => {
            out.extend_from_slice(format!("*{}\r\n", v.len()).as_bytes());
            v.iter().for_each(|x| resp(x, out));
        }
        R::Map(m) => {
            out.extend_from_slice(format!("%{}\r\n", m.len()).as_bytes());
            m.iter().for_each(|(k, v)| {
                resp(k, out);
                resp(v, out);
            });
        }
    }
}

#[tear_pbt::test]
fn resp_replies_round_trip_and_leave_the_rest_unread() {
    property(gens::tuple((reply(2), gens::bytes().max_len(6))), |cx, (r, tail)| {
        let mut wire = Vec::new();
        resp(&r, &mut wire);
        let frame = wire.len();
        wire.extend_from_slice(&tail);
        let mut cur = Cursor::new(wire);
        let got = redis::read_reply(&mut cur, 0).unwrap_or_else(|e| panic!("{r:?}: {e}"));
        cx.collect(format!("{:?}", std::mem::discriminant(&r)));
        prop_assert_eq!(got, r);
        prop_assert_eq!(cur.position() as usize, frame, "consumed more or less than the frame");
        let mut rest = Vec::new();
        cur.read_until(0, &mut rest).expect("read rest");
    })
    .check();
}

#[tear_pbt::test]
fn resp_reader_never_panics_and_rejects_every_proper_prefix() {
    let wire = gens::tuple((reply(2), gens::usize_range(0..=200), gens::u8_range(0..=255)));
    property(wire, |_cx, (r, cut, x)| {
        let mut bytes = Vec::new();
        resp(&r, &mut bytes);
        let cut = cut % bytes.len();
        prop_assert!(redis::read_reply(&mut Cursor::new(&bytes[..cut]), 0).is_err(), "prefix {cut}/{}", bytes.len());
        let mut hit = bytes.clone();
        let at = cut % hit.len();
        hit[at] = x;
        // Corrupted lengths can ask for megabytes of zeroes; cap them so the case stays cheap.
        if !hit.iter().any(|b| b"$=!".contains(b)) {
            let _ = redis::read_reply(&mut Cursor::new(&hit), 0);
        }
    })
    .check();
    let soup = gens::vec(
        gens::constant_from([
            "+", "-", ":", "$", "*", "%", "~", ">", "|", "_", "#", ",", "=", "!", "(", "1", "-1", "2", "ok", "\r\n", "\n", "t", "inf",
        ]),
        0..=10,
    )
    .map(|v| v.concat().into_bytes());
    property(soup, |_cx, b| {
        if !b.windows(1).any(|w| w == b"$" || w == b"=" || w == b"!") {
            let _ = redis::read_reply(&mut Cursor::new(b), 0);
        }
    })
    .check();
}

#[tear_pbt::test]
fn redis_urls_parse_to_their_parts() {
    let host = gens::constant_from(["", "cache", "10.0.0.1", "[::1]", "h.example"]);
    let port = gens::option(gens::u64_range(1..=65535));
    let pass = gens::constant_from(["", "pw", "p%40ss"]);
    property(
        gens::tuple((gens::constant_from(["redis", "rediss"]), host, port, gens::option(gens::i64_range(0..=15)), pass)),
        |_cx, (scheme, host, port, db, pass)| {
            let auth = if pass.is_empty() { String::new() } else { format!(":{pass}@") };
            let p = port.map_or(String::new(), |p| format!(":{p}"));
            let d = db.map_or(String::new(), |d| format!("/{d}"));
            let url = format!("{scheme}://{auth}{host}{p}{d}");
            let cfg = redis::parse_url(&url).unwrap_or_else(|e| panic!("{url}: {e}"));
            let h = if host.is_empty() { "localhost" } else { host };
            let want_addr = format!("{h}:{}", port.unwrap_or(6379));
            prop_assert_eq!(&cfg.addr, &want_addr, "{url}");
            prop_assert_eq!(cfg.db, db.unwrap_or(0));
            prop_assert_eq!(cfg.tls.is_some(), scheme == "rediss");
            prop_assert_eq!(cfg.password.as_str(), if pass == "p%40ss" { "p@ss" } else { pass });
        },
    )
    .check();
}

#[tear_pbt::test]
fn dsn_errors_never_echo_the_password() {
    let tok = gens::constant_from([
        "redis", "rediss", "unix", "mysql", "://", ":", "@", "/", "?", "&", "=", "db", "x", "%zz", "%40", "[", "]", "h", "1", "tls",
        "true", "(", ")", "tcp",
    ]);
    property(gens::vec(tok, 0..=10), |cx, toks| {
        let tail = toks.concat();
        let url = format!("redis://u:SECRETPW@{tail}");
        let dsn = format!("u:SECRETPW@tcp({tail})/{tail}");
        for r in [redis::parse_url(&url).map(|_| ()), mysql::parse_dsn(&dsn).map(|_| ()), mysql::driver_dsn(&url).map(|_| ())] {
            if let Err(e) = r {
                cx.collect("err");
                prop_assert!(!e.contains("SECRETPW"), "{e}");
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn mysql_urls_become_a_dsn_that_parses_back() {
    let name = gens::constant_from(["root", "app", "u-1"]);
    let host = gens::constant_from(["db", "10.0.0.5", "h.example"]);
    property(
        gens::tuple((
            name,
            gens::constant_from(["", "pw", "p%40ss"]),
            host,
            gens::option(gens::u64_range(1..=65535)),
            gens::constant_from(["", "app", "a_b"]),
        )),
        |_cx, (user, pass, host, port, db)| {
            let auth = if pass.is_empty() { user.to_string() } else { format!("{user}:{pass}") };
            let hp = port.map_or(host.to_string(), |p| format!("{host}:{p}"));
            let url = format!("mysql://{auth}@{hp}/{db}");
            let dsn = mysql::driver_dsn(&url).unwrap_or_else(|e| panic!("{url}: {e}"));
            let cfg = mysql::parse_dsn(&dsn).unwrap_or_else(|e| panic!("{dsn}: {e}"));
            prop_assert_eq!(cfg.user.as_str(), user);
            prop_assert_eq!(cfg.db.as_str(), db);
            prop_assert_eq!(&cfg.addr, &format!("{host}:{}", port.unwrap_or(3306)));
            prop_assert_eq!(cfg.net.as_str(), "tcp");
        },
    )
    .check();
}
