//! A minimal read-only Redis client: RESP2 and RESP3, `HELLO 3` with `AUTH` and `SETNAME`
//! (falling back to `AUTH`/`SELECT` on servers without HELLO), optional TLS, and only the read
//! commands Go's `RedisRunner` issues. Every command passes an allowlist before it is sent, so
//! nothing that writes can reach the server through this client (Go's `ConnectRedis`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::time::Duration;

use super::{Stream, Verify, dial_tcp, dial_unix, io_text, start_tls};
use crate::dbinspect::{Error, RedisRunner, RedisValue, redact_dsn};

/// go-redis's per-call timeouts in `ConnectRedis`.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_NAME: &str = "spectra-dbinspect";
/// go-redis's `maxStringSampleBytes`.
const MAX_STRING_SAMPLE_BYTES: usize = 4096;

/// The commands this client may send, by name (and subcommand for CLIENT and CONFIG).
const ALLOWED: &[&str] = &[
    "HELLO",
    "AUTH",
    "SELECT",
    "CLIENT SETNAME",
    "PING",
    "QUIT",
    "INFO",
    "CONFIG GET",
    "SCAN",
    "TYPE",
    "TTL",
    "GETRANGE",
    "LRANGE",
    "SRANDMEMBER",
    "ZRANGE",
    "HRANDFIELD",
    "XRANGE",
];

/// A parsed DSN: go-redis's `ParseURL`, the fields this client uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// `tcp` or `unix`.
    pub network: String,
    pub addr: String,
    pub user: String,
    pub password: String,
    pub db: i64,
    pub tls: Option<Verify>,
}

/// go-redis's `ParseURL` for `redis://`, `rediss://` and `unix://`.
pub fn parse_url(dsn: &str) -> Result<Config, String> {
    let u = crate::dbinspect::url::parse(dsn).ok_or_else(|| "redis: invalid URL".to_string())?;
    let mut cfg = Config::default();
    if let Some((user, pass)) = &u.user {
        cfg.user = user.clone();
        cfg.password = pass.clone().unwrap_or_default();
    }
    match u.scheme.as_str() {
        "redis" | "rediss" => {
            let (host, port) = crate::dbinspect::url::Url::host_port(&u.host);
            let host = if host.is_empty() { "localhost".to_string() } else { host };
            let port = port.unwrap_or_else(|| "6379".into());
            cfg.network = "tcp".into();
            cfg.addr = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
            let db = u.path.trim_start_matches('/');
            if !db.is_empty() {
                cfg.db = db.parse().map_err(|_| format!("redis: invalid database number: {}", crate::dbinspect::go_quote(db)))?;
            }
            if u.scheme == "rediss" {
                let skip = u.query("skip_verify").is_some_and(|v| v == "true" || v == "1");
                cfg.tls = Some(if skip { Verify::Skip } else { Verify::Full });
            }
        }
        "unix" => {
            cfg.network = "unix".into();
            cfg.addr = u.path.clone();
            if let Some(db) = u.query("db") {
                cfg.db = db.parse().map_err(|_| format!("redis: invalid database number: {}", crate::dbinspect::go_quote(&db)))?;
            }
        }
        other => return Err(format!("redis: invalid URL scheme: {other}")),
    }
    Ok(cfg)
}

/// The reason Go's `ConnectRedis` prints for any parse error: `url.Parse`'s error quotes the whole
/// URL, and go-redis's own errors echo the path or a query value, where an unencoded password can
/// end up.
const PARSE_REASON: &str = "redis: invalid URL";

/// Go's `ConnectRedis`: parse, dial, HELLO (or AUTH/SELECT), then PING.
pub fn connect(dsn: &str, timeout: Duration) -> Result<Box<dyn RedisRunner>, Error> {
    let cfg = parse_url(dsn).map_err(|_| format!("dbinspect: parse dsn {}: {PARSE_REASON}", redact_dsn(dsn)))?;
    let client = Client::connect(&cfg, timeout.min(IO_TIMEOUT)).map_err(|e| format!("dbinspect: ping {}: {e}", redact_dsn(dsn)))?;
    Ok(Box::new(client))
}

/// One RESP reply.
#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Nil,
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Vec<u8>),
    Double(f64),
    Bool(bool),
    Array(Vec<Reply>),
    /// A RESP3 map, flattened to its pairs.
    Map(Vec<(Reply, Reply)>),
}

impl Reply {
    fn text(&self) -> Result<String, String> {
        match self {
            Reply::Simple(s) => Ok(s.clone()),
            Reply::Bulk(b) => Ok(String::from_utf8_lossy(b).into_owned()),
            Reply::Int(n) => Ok(n.to_string()),
            Reply::Double(f) => Ok(crate::dbinspect::format_float(*f)),
            Reply::Error(e) => Err(e.clone()),
            Reply::Nil => Err("redis: nil".into()),
            other => Err(format!("redis: unexpected reply {other:?}")),
        }
    }

    fn into_list(self) -> Result<Vec<Reply>, String> {
        match self {
            Reply::Array(v) => Ok(v),
            Reply::Map(m) => Ok(m.into_iter().flat_map(|(k, v)| [k, v]).collect()),
            Reply::Nil => Ok(Vec::new()),
            Reply::Error(e) => Err(e),
            other => Err(format!("redis: unexpected reply {other:?}")),
        }
    }

    fn strings(self) -> Result<Vec<String>, String> {
        self.into_list()?.iter().map(Reply::text).collect()
    }

    /// Pairs from a RESP2 flat array or a RESP3 array of two-element arrays (or a map).
    fn pairs(self) -> Result<Vec<(Reply, Reply)>, String> {
        if let Reply::Map(m) = self {
            return Ok(m);
        }
        let list = self.into_list()?;
        if list.iter().all(|r| matches!(r, Reply::Array(a) if a.len() == 2)) && !list.is_empty() {
            return Ok(list
                .into_iter()
                .filter_map(|r| match r {
                    Reply::Array(mut a) => {
                        let v = a.pop()?;
                        Some((a.pop()?, v))
                    }
                    _ => None,
                })
                .collect());
        }
        let mut out = Vec::with_capacity(list.len() / 2);
        let mut it = list.into_iter();
        while let (Some(k), Some(v)) = (it.next(), it.next()) {
            out.push((k, v));
        }
        Ok(out)
    }
}

/// One connection.
pub struct Client {
    r: BufReader<Stream>,
    addr: String,
}

impl Client {
    /// Dials and initializes the connection the way go-redis does.
    pub fn connect(cfg: &Config, timeout: Duration) -> Result<Client, String> {
        let stream = if cfg.network == "unix" {
            dial_unix(&cfg.addr, timeout).map_err(|e| format!("dial unix {}: {e}", cfg.addr))?
        } else {
            let (host, port) = crate::dbinspect::url::Url::host_port(&cfg.addr);
            let port: u16 = port.as_deref().unwrap_or("6379").parse().map_err(|_| format!("dial tcp {}: invalid port", cfg.addr))?;
            let s = dial_tcp(&host, port, timeout).map_err(|e| io_text("dial", &cfg.addr, &e))?;
            match cfg.tls {
                Some(v) => start_tls(s, &host, v)?,
                None => s,
            }
        };
        let mut c = Client { r: BufReader::new(stream), addr: cfg.addr.clone() };
        c.init(cfg)?;
        match c.call(&["PING"])? {
            Reply::Error(e) => Err(e),
            _ => Ok(c),
        }
    }

    fn init(&mut self, cfg: &Config) -> Result<(), String> {
        let user = if cfg.user.is_empty() { "default" } else { cfg.user.as_str() };
        let mut hello = vec!["HELLO", "3"];
        if !cfg.password.is_empty() {
            hello.extend(["AUTH", user, cfg.password.as_str()]);
        }
        hello.extend(["SETNAME", CLIENT_NAME]);
        match self.call(&hello)? {
            Reply::Error(e) if !(e.starts_with("ERR unknown command") || e.starts_with("NOPROTO") || e.starts_with("ERR Unknown")) => {
                return Err(e);
            }
            Reply::Error(_) => {
                // A server without HELLO (Redis < 6): RESP2 AUTH, then the name.
                if !cfg.password.is_empty() {
                    let auth = if cfg.user.is_empty() {
                        self.call(&["AUTH", &cfg.password])?
                    } else {
                        self.call(&["AUTH", &cfg.user, &cfg.password])?
                    };
                    if let Reply::Error(e) = auth {
                        return Err(e);
                    }
                }
                let _ = self.call(&["CLIENT", "SETNAME", CLIENT_NAME])?;
            }
            _ => {}
        }
        if cfg.db != 0
            && let Reply::Error(e) = self.call(&["SELECT", &cfg.db.to_string()])?
        {
            return Err(e);
        }
        Ok(())
    }

    /// Sends one allowlisted command and reads its reply. A server error is `Ok(Reply::Error)`;
    /// `Err` is a refused command or a broken connection.
    pub fn call(&mut self, args: &[&str]) -> Result<Reply, String> {
        let name = args.first().map(|a| a.to_ascii_uppercase()).unwrap_or_default();
        let with_sub = args.get(1).map(|s| format!("{name} {}", s.to_ascii_uppercase())).unwrap_or_default();
        if !ALLOWED.contains(&name.as_str()) && !ALLOWED.contains(&with_sub.as_str()) {
            return Err(format!("dbwire: {name} is not a read command this client sends"));
        }
        let mut buf = format!("*{}\r\n", args.len()).into_bytes();
        for a in args {
            buf.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
            buf.extend_from_slice(a.as_bytes());
            buf.extend_from_slice(b"\r\n");
        }
        let addr = self.addr.clone();
        let s = self.r.get_mut();
        s.write_all(&buf).and_then(|()| s.flush()).map_err(|e| io_text("write", &addr, &e))?;
        read_reply(&mut self.r, 0).map_err(|e| io_text("read", &addr, &e))
    }

    fn ok(&mut self, args: &[&str]) -> Result<Reply, String> {
        match self.call(args)? {
            Reply::Error(e) => Err(e),
            r => Ok(r),
        }
    }
}

fn bad(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("redis: {msg}"))
}

/// Out-of-band frames (pushes, attributes) skipped before one reply, at most.
const MAX_SKIPPED_FRAMES: usize = 64;

/// Reads one RESP2/RESP3 reply. Pushes (`>`) and attributes (`|`) are skipped, iteratively and
/// a bounded number of times, so a server streaming them can't grow the stack or spin.
pub fn read_reply(r: &mut impl BufRead, depth: usize) -> std::io::Result<Reply> {
    if depth > 16 {
        return Err(bad("reply nested too deeply"));
    }
    for _ in 0..=MAX_SKIPPED_FRAMES {
        if let Some(reply) = read_frame(r, depth)? {
            return Ok(reply);
        }
    }
    Err(bad("too many push or attribute frames"))
}

/// One frame: `None` for a push or attribute, which [`read_reply`] skips.
fn read_frame(r: &mut impl BufRead, depth: usize) -> std::io::Result<Option<Reply>> {
    let mut line = Vec::new();
    r.read_until(b'\n', &mut line)?;
    if line.is_empty() {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    if !line.ends_with(b"\r\n") {
        return Err(bad("invalid reply line"));
    }
    line.truncate(line.len() - 2);
    if line.is_empty() {
        return Err(bad("empty reply line"));
    }
    let (kind, rest) = (line[0], String::from_utf8_lossy(&line[1..]).into_owned());
    let int = |s: &str| s.parse::<i64>().map_err(|_| bad(&format!("invalid length {s:?}")));
    let count = |s: &str| -> std::io::Result<Option<usize>> {
        let n = int(s)?;
        if n < 0 { Ok(None) } else { usize::try_from(n).map(Some).map_err(|_| bad("length")) }
    };
    Ok(Some(match kind {
        b'+' => Reply::Simple(rest),
        b'-' => Reply::Error(rest),
        b':' => Reply::Int(int(&rest)?),
        b'_' => Reply::Nil,
        b'#' => Reply::Bool(rest == "t"),
        b',' => Reply::Double(match rest.as_str() {
            "inf" => f64::INFINITY,
            "-inf" => f64::NEG_INFINITY,
            s => s.parse().map_err(|_| bad("invalid double"))?,
        }),
        b'(' => Reply::Simple(rest),
        b'$' | b'=' | b'!' => match count(&rest)? {
            None => Reply::Nil,
            Some(n) => {
                if n > 512 << 20 {
                    return Err(bad("bulk string too large"));
                }
                let mut b = vec![0; n + 2];
                r.read_exact(&mut b)?;
                b.truncate(n);
                if kind == b'=' && b.len() >= 4 {
                    b.drain(..4); // "txt:"
                }
                if kind == b'!' { Reply::Error(String::from_utf8_lossy(&b).into_owned()) } else { Reply::Bulk(b) }
            }
        },
        b'*' | b'~' | b'>' => match count(&rest)? {
            None => Reply::Nil,
            Some(n) => {
                let mut v = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    v.push(read_reply(r, depth + 1)?);
                }
                if kind == b'>' {
                    return Ok(None);
                }
                Reply::Array(v)
            }
        },
        b'%' | b'|' => {
            let n = count(&rest)?.unwrap_or(0);
            let mut m = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                let k = read_reply(r, depth + 1)?;
                let v = read_reply(r, depth + 1)?;
                m.push((k, v));
            }
            if kind == b'|' {
                return Ok(None);
            }
            Reply::Map(m)
        }
        _ => return Err(bad(&format!("invalid reply: {:?}", String::from_utf8_lossy(&line)))),
    }))
}

impl RedisRunner for Client {
    fn info(&mut self, sections: &[&str]) -> Result<String, String> {
        let mut args = vec!["INFO"];
        args.extend_from_slice(sections);
        self.ok(&args)?.text()
    }

    fn config_get(&mut self, param: &str) -> Result<BTreeMap<String, String>, String> {
        self.ok(&["CONFIG", "GET", param])?.pairs()?.into_iter().map(|(k, v)| Ok((k.text()?, v.text()?))).collect()
    }

    fn scan(&mut self, cursor: u64, pattern: &str, count: i64) -> Result<(Vec<String>, u64), String> {
        let (c, n) = (cursor.to_string(), count.to_string());
        let mut args = vec!["SCAN", c.as_str()];
        if !pattern.is_empty() {
            args.extend(["MATCH", pattern]);
        }
        if count > 0 {
            args.extend(["COUNT", n.as_str()]);
        }
        let mut parts = self.ok(&args)?.into_list()?.into_iter();
        let (Some(next), Some(keys)) = (parts.next(), parts.next()) else { return Err("redis: unexpected SCAN reply".into()) };
        let next = next.text()?.parse().map_err(|_| "redis: invalid SCAN cursor".to_string())?;
        Ok((keys.strings()?, next))
    }

    fn key_type(&mut self, key: &str) -> Result<String, String> {
        self.ok(&["TYPE", key])?.text()
    }

    fn ttl_seconds(&mut self, key: &str) -> Result<i64, String> {
        match self.ok(&["TTL", key])? {
            Reply::Int(n) => Ok(n),
            other => other.text()?.parse().map_err(|_| "redis: invalid TTL reply".to_string()),
        }
    }

    fn read_value(&mut self, key: &str, key_type: &str, limit: usize) -> Result<RedisValue, String> {
        let n = limit.to_string();
        let last = (limit as i64 - 1).to_string();
        match key_type {
            "string" => match self.ok(&["GETRANGE", key, "0", &(MAX_STRING_SAMPLE_BYTES - 1).to_string()])? {
                Reply::Nil => Ok(RedisValue::Text(String::new())),
                r => Ok(RedisValue::Text(r.text()?)),
            },
            "list" => Ok(RedisValue::List(self.ok(&["LRANGE", key, "0", &last])?.strings()?)),
            "set" => Ok(RedisValue::List(self.ok(&["SRANDMEMBER", key, &n])?.strings()?)),
            "zset" => {
                let pairs = self.ok(&["ZRANGE", key, "0", &last, "WITHSCORES"])?.pairs()?;
                let z = pairs
                    .into_iter()
                    .map(|(m, s)| {
                        let score = match s {
                            Reply::Double(f) => f,
                            other => other.text()?.parse().map_err(|_| "redis: invalid score".to_string())?,
                        };
                        Ok((score, m.text()?))
                    })
                    .collect::<Result<_, String>>()?;
                Ok(RedisValue::ZSet(z))
            }
            "hash" => {
                let pairs = self.ok(&["HRANDFIELD", key, &n, "WITHVALUES"])?.pairs()?;
                Ok(RedisValue::Hash(pairs.into_iter().map(|(k, v)| Ok((k.text()?, v.text()?))).collect::<Result<_, String>>()?))
            }
            "stream" => {
                let entries = self.ok(&["XRANGE", key, "-", "+", "COUNT", &n])?.into_list()?;
                let mut out = Vec::with_capacity(entries.len());
                for e in entries {
                    let mut parts = e.into_list()?.into_iter();
                    let (Some(id), fields) = (parts.next(), parts.next()) else { return Err("redis: unexpected XRANGE reply".into()) };
                    let fields = match fields {
                        Some(f) => f.pairs()?.into_iter().map(|(k, v)| Ok((k.text()?, v.text()?))).collect::<Result<_, String>>()?,
                        None => Vec::new(),
                    };
                    out.push((id.text()?, fields));
                }
                Ok(RedisValue::Stream(out))
            }
            other => Ok(RedisValue::Text(format!("({other} value not sampled)"))),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let s = self.r.get_mut();
        let _ = s.write_all(b"*1\r\n$4\r\nQUIT\r\n").and_then(|()| s.flush());
    }
}

#[cfg(test)]
mod tests;
