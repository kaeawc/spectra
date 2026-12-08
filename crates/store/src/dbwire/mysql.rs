//! A minimal read-only MySQL/MariaDB client: handshake v10, `mysql_native_password`,
//! `caching_sha2_password` and `sha256_password` (cleartext only over TLS or a Unix socket,
//! RSA-OAEP otherwise), optional TLS, and text-protocol `SELECT`s with parameters interpolated
//! client side. It never asks for `LOCAL INFILE` or multi-statements, refuses anything but a
//! `SELECT`, and forces the session read-only before the first query (Go's `ConnectMySQL` and
//! `setupMySQLSession`).

use std::io::{Read, Write};
use std::time::Duration;

use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::{Stream, Verify, dial_tcp, dial_unix, io_text, rsa, start_tls};
use crate::dbinspect::{Conn, Error, Rows, Value, redact_dsn};

const CLIENT_LONG_PASSWORD: u32 = 0x1;
const CLIENT_LONG_FLAG: u32 = 0x4;
const CLIENT_CONNECT_WITH_DB: u32 = 0x8;
const CLIENT_PROTOCOL_41: u32 = 0x200;
const CLIENT_SSL: u32 = 0x800;
const CLIENT_TRANSACTIONS: u32 = 0x2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x8_0000;
const CLIENT_PLUGIN_AUTH_LENENC: u32 = 0x20_0000;

const SERVER_STATUS_NO_BACKSLASH_ESCAPES: u16 = 0x200;
/// utf8mb4_general_ci: understood by MySQL 5.5+ and every MariaDB.
const COLLATION_UTF8MB4: u8 = 45;
const BINARY_CHARSET: u16 = 63;
const MAX_PACKET: u32 = 1 << 24;

/// A parsed DSN: go-sql-driver's `Config`, the fields this client uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub user: String,
    pub password: String,
    /// `tcp` or `unix`.
    pub net: String,
    pub addr: String,
    pub db: String,
    pub tls: Tls,
    pub allow_cleartext: bool,
    pub allow_native: bool,
    /// Allowlisted parameters (lowercase name, raw value), sent as session `SET`s after the
    /// read-only session is forced.
    pub session: Vec<(String, String)>,
    /// Parameter names this client does not know; ignored.
    pub ignored: Vec<String>,
}

/// Prefix of the error for a parameter that could weaken the read-only session; `connect`
/// passes these through (the DSN's other parse errors are reduced to "invalid DSN").
const REFUSED: &str = "refused DSN parameter";

/// go-sql-driver's `tls` parameter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tls {
    #[default]
    Off,
    /// `tls=true`: required and verified.
    Verify,
    /// `tls=skip-verify`: required, unverified.
    SkipVerify,
    /// `tls=preferred`: when the server offers it, unverified.
    Preferred,
}

/// Go's `mysqlDriverDSN`: a `mysql://` URL as go-sql-driver's native DSN; anything else passes
/// through for [`parse_dsn`].
pub fn driver_dsn(dsn: &str) -> Result<String, String> {
    if !dsn.contains("://") {
        return Ok(dsn.to_string());
    }
    let Some(u) = crate::dbinspect::url::parse(dsn) else {
        return Err(format!("dbinspect: parse dsn {}: invalid URL", redact_dsn(dsn)));
    };
    if u.scheme != "mysql" {
        return Err(format!("dbinspect: unsupported scheme {} for mysql connector", crate::dbinspect::go_quote(&u.scheme)));
    }
    let mut b = String::new();
    if let Some((user, pass)) = &u.user {
        b.push_str(user);
        if let Some(p) = pass {
            b.push(':');
            b.push_str(p);
        }
        b.push('@');
    }
    let mut host = u.host.clone();
    if crate::dbinspect::url::Url::host_port(&u.host).1.is_none() {
        host.push_str(":3306");
    }
    b.push_str(&format!("tcp({host})/{}", u.path.strip_prefix('/').unwrap_or(&u.path)));
    if !u.raw_query.is_empty() {
        b.push('?');
        b.push_str(&u.raw_query);
    }
    Ok(b)
}

/// go-sql-driver's `ParseDSN`: `[user[:password]@][net[(addr)]]/dbname[?params]`. The error is
/// the driver's text, which never contains the password.
pub fn parse_dsn(dsn: &str) -> Result<Config, String> {
    let mut cfg = Config { allow_native: true, ..Config::default() };
    let Some(slash) = dsn.rfind('/') else {
        if dsn.is_empty() {
            cfg.net = "tcp".into();
            cfg.addr = "127.0.0.1:3306".into();
            return Ok(cfg);
        }
        return Err("invalid DSN: missing the slash separating the database name".into());
    };
    let (head, tail) = (&dsn[..slash], &dsn[slash + 1..]);
    let addr_part = match head.rfind('@') {
        Some(at) => {
            let info = &head[..at];
            match info.split_once(':') {
                Some((u, p)) => {
                    cfg.user = u.to_string();
                    cfg.password = p.to_string();
                }
                None => cfg.user = info.to_string(),
            }
            &head[at + 1..]
        }
        None => head,
    };
    if let Some(open) = addr_part.find('(') {
        if !addr_part.ends_with(')') {
            return Err("invalid DSN: network address not terminated (missing closing brace)".into());
        }
        cfg.net = addr_part[..open].to_string();
        cfg.addr = addr_part[open + 1..addr_part.len() - 1].to_string();
    } else {
        cfg.net = addr_part.to_string();
    }
    let (db, params) = tail.split_once('?').unwrap_or((tail, ""));
    cfg.db = crate::dbinspect::redact::unescape(db).ok_or_else(|| "invalid DSN: did you forget to escape a param value?".to_string())?;
    for kv in params.split('&').filter(|kv| !kv.is_empty()) {
        let Some((k, v)) = kv.split_once('=') else {
            return Err("invalid DSN: did you forget to escape a param value?".into());
        };
        apply_param(&mut cfg, k, &crate::dbinspect::redact::unescape(v).unwrap_or_else(|| v.to_string()))?;
    }
    if cfg.net.is_empty() {
        cfg.net = "tcp".into();
    }
    match cfg.net.as_str() {
        "tcp" | "tcp4" | "tcp6" => {
            if cfg.addr.is_empty() {
                cfg.addr = "127.0.0.1:3306".into();
            } else if crate::dbinspect::url::Url::host_port(&cfg.addr).1.is_none() {
                cfg.addr.push_str(":3306");
            }
        }
        "unix" => {
            if cfg.addr.is_empty() {
                cfg.addr = "/tmp/mysql.sock".into();
            }
        }
        other => return Err(format!("unknown network {other}")),
    }
    Ok(cfg)
}

fn read_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "true" | "TRUE" | "True" => Some(true),
        "0" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Whether a parameter name could change the session's read-only or transaction mode.
fn weakens_read_only(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    k.contains("read_only") || k.contains("readonly") || k.starts_with("tx_") || k.starts_with("transaction_") || k == "autocommit"
}

/// Whether `v` is safe to send as a charset or collation name.
fn is_identifier(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn bad_param(k: &str) -> String {
    format!("invalid value for DSN parameter {k:?}")
}

/// The `time_zone` value without the one pair of single quotes go-sql-driver's documented form
/// carries (`time_zone=%27Europe%2FParis%27`), or `None` when it has characters outside a zone
/// name or offset.
fn time_zone_value(v: &str) -> Option<&str> {
    let bare = v.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')).unwrap_or(v);
    let ok = !bare.is_empty() && bare.bytes().all(|b| b.is_ascii_alphanumeric() || b"_/+:-".contains(&b));
    ok.then_some(bare)
}

/// Whether `v` is a comma-separated list of SQL mode names.
fn is_sql_mode(v: &str) -> bool {
    v.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b',')
}

/// The connection parameters this client honors. go-sql-driver turns unknown parameters into
/// session `SET`s; this client sends only `charset`, `collation`, `time_zone` and `sql_mode`
/// (values are quoted), refuses anything that could weaken the read-only session (a stray
/// `transaction_read_only=0`), and ignores the rest with a warning.
fn apply_param(cfg: &mut Config, k: &str, v: &str) -> Result<(), String> {
    let invalid = || format!("invalid bool value: {v}");
    match k {
        "tls" => {
            cfg.tls = match v.to_ascii_lowercase().as_str() {
                "true" | "1" => Tls::Verify,
                "false" | "0" => Tls::Off,
                "skip-verify" => Tls::SkipVerify,
                "preferred" => Tls::Preferred,
                _ => return Err(format!("invalid value / unknown config name: {v}")),
            }
        }
        "allowCleartextPasswords" => cfg.allow_cleartext = read_bool(v).ok_or_else(invalid)?,
        "allowNativePasswords" => cfg.allow_native = read_bool(v).ok_or_else(invalid)?,
        // Switches this client has no use for, still checked as the driver checks them.
        "allowAllFiles"
        | "allowFallbackToPlaintext"
        | "allowOldPasswords"
        | "checkConnLiveness"
        | "clientFoundRows"
        | "columnsWithAlias"
        | "compress"
        | "interpolateParams"
        | "multiStatements"
        | "parseTime"
        | "rejectReadOnly" => {
            read_bool(v).ok_or_else(invalid)?;
        }
        _ if weakens_read_only(k) => return Err(format!("{REFUSED} {k:?}: it could weaken the read-only session")),
        "charset" | "collation" if !is_identifier(v) => return Err(bad_param(k)),
        "time_zone" => cfg.session.push((k.to_string(), time_zone_value(v).ok_or_else(|| bad_param(k))?.to_string())),
        "sql_mode" if is_sql_mode(v) => cfg.session.push((k.to_string(), v.to_string())),
        "sql_mode" => return Err(bad_param(k)),
        "charset" | "collation" => cfg.session.push((k.to_string(), v.to_string())),
        _ => cfg.ignored.push(k.to_string()),
    }
    Ok(())
}

/// Go's `ConnectMySQL`: one connection, forced read-only (connecting fails if the server
/// refuses), statement and lock waits bounded best-effort.
pub fn connect(dsn: &str, timeout: Duration) -> Result<Box<dyn Conn>, Error> {
    let driver = driver_dsn(dsn)?;
    // The parse error can echo a fragment of the DSN, so only the redacted DSN is printed.
    let cfg = parse_dsn(&driver).map_err(|e| {
        if e.starts_with(REFUSED) {
            format!("dbinspect: parse dsn {}: {e}", redact_dsn(dsn))
        } else {
            format!("dbinspect: parse dsn {}: invalid DSN", redact_dsn(dsn))
        }
    })?;
    // database/sql connects lazily, so Go reports connect and auth failures from the first SET.
    let mut conn = Client::connect(&cfg, timeout).map_err(|e| format!("dbinspect: force read-only session: {e}"))?;
    setup_session(&mut conn, &cfg.session)?;
    Ok(Box::new(conn))
}

/// Go's `setupMySQLSession`.
fn setup_session(c: &mut Client, params: &[(String, String)]) -> Result<(), Error> {
    c.exec("SET SESSION TRANSACTION READ ONLY").map_err(|e| format!("dbinspect: force read-only session: {e}"))?;
    if c.exec("SET SESSION max_execution_time = 5000").is_err() {
        let _ = c.exec("SET SESSION max_statement_time = 5");
    }
    let _ = c.exec("SET SESSION innodb_lock_wait_timeout = 2");
    for (k, v) in params {
        let sql = session_set(k, v);
        c.exec(&sql).map_err(|e| format!("dbinspect: set session {k}: {e}"))?;
    }
    Ok(())
}

/// The `SET` for one allowlisted DSN parameter. Parsing limits values to characters that need no
/// escaping, so the quotes are plain.
fn session_set(k: &str, v: &str) -> String {
    let q = format!("'{v}'");
    match k {
        "charset" => format!("SET NAMES {q}"),
        "collation" => format!("SET SESSION collation_connection = {q}"),
        _ => format!("SET SESSION {k} = {q}"),
    }
}

/// The server's greeting.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Handshake {
    pub capabilities: u32,
    pub status: u16,
    pub seed: Vec<u8>,
    pub plugin: String,
}

/// One connection after authentication.
pub struct Client {
    /// Empty only while it moves into TLS.
    stream: Option<Stream>,
    seq: u8,
    status: u16,
    addr: String,
}

/// A packet reader/writer over the stream with the 3-byte length and sequence header.
impl Client {
    fn new(stream: Stream, addr: &str) -> Client {
        Client { stream: Some(stream), seq: 0, status: 0, addr: addr.to_string() }
    }

    fn io_err(&self, op: &str, e: &std::io::Error) -> String {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return "invalid connection".into();
        }
        io_text(op, &self.addr, e)
    }

    fn read_packet(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            let mut head = [0u8; 4];
            let r = self.stream()?.read_exact(&mut head);
            r.map_err(|e| self.io_err("read", &e))?;
            let len = usize::from(head[0]) | usize::from(head[1]) << 8 | usize::from(head[2]) << 16;
            if head[3] != self.seq {
                return Err("commands out of sync. Did you run multiple statements at once?".into());
            }
            self.seq = self.seq.wrapping_add(1);
            let start = out.len();
            out.resize(start + len, 0);
            let r = self.stream()?.read_exact(&mut out[start..]);
            r.map_err(|e| self.io_err("read", &e))?;
            if len < 0xff_ffff {
                return Ok(out);
            }
        }
    }

    fn write_packet(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut chunks = payload.chunks(0xff_ffff).peekable();
        let mut buf = Vec::with_capacity(payload.len() + 8);
        if payload.is_empty() {
            buf.extend_from_slice(&[0, 0, 0, self.seq]);
            self.seq = self.seq.wrapping_add(1);
        }
        while let Some(c) = chunks.next() {
            let len = c.len();
            buf.extend_from_slice(&[len as u8, (len >> 8) as u8, (len >> 16) as u8, self.seq]);
            buf.extend_from_slice(c);
            self.seq = self.seq.wrapping_add(1);
            if chunks.peek().is_none() && len == 0xff_ffff {
                buf.extend_from_slice(&[0, 0, 0, self.seq]);
                self.seq = self.seq.wrapping_add(1);
            }
        }
        let s = self.stream()?;
        let r = s.write_all(&buf).and_then(|()| s.flush());
        r.map_err(|e| self.io_err("write", &e))
    }

    fn stream(&mut self) -> Result<&mut Stream, String> {
        self.stream.as_mut().ok_or_else(|| "invalid connection".to_string())
    }

    /// Dials, greets, optionally upgrades to TLS and authenticates.
    pub fn connect(cfg: &Config, timeout: Duration) -> Result<Client, String> {
        let stream = if cfg.net == "unix" {
            dial_unix(&cfg.addr, timeout).map_err(|e| format!("dial unix {}: {e}", cfg.addr))?
        } else {
            let (host, port) = crate::dbinspect::url::Url::host_port(&cfg.addr);
            let port: u16 = port.as_deref().unwrap_or("3306").parse().map_err(|_| format!("dial tcp {}: invalid port", cfg.addr))?;
            dial_tcp(&host, port, timeout).map_err(|e| io_text("dial", &cfg.addr, &e))?
        };
        let mut c = Client::new(stream, &cfg.addr);
        c.handshake(cfg)?;
        Ok(c)
    }

    fn handshake(&mut self, cfg: &Config) -> Result<(), String> {
        let greeting = self.read_packet()?;
        if greeting.first() == Some(&0xff) {
            return Err(error_text(&greeting));
        }
        let hs = parse_handshake(&greeting)?;
        self.status = hs.status;
        let mut caps = CLIENT_LONG_PASSWORD
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC;
        if !cfg.db.is_empty() {
            caps |= CLIENT_CONNECT_WITH_DB;
        }
        let server_tls = hs.capabilities & CLIENT_SSL != 0;
        let use_tls = match cfg.tls {
            Tls::Off => false,
            Tls::Preferred => server_tls,
            Tls::Verify | Tls::SkipVerify if !server_tls => return Err("TLS requested but server does not support TLS".into()),
            Tls::Verify | Tls::SkipVerify => true,
        };
        let mut secure = cfg.net == "unix";
        if use_tls {
            caps |= CLIENT_SSL;
            let mut req = Vec::with_capacity(32);
            req.extend_from_slice(&caps.to_le_bytes());
            req.extend_from_slice(&MAX_PACKET.to_le_bytes());
            req.push(COLLATION_UTF8MB4);
            req.extend_from_slice(&[0; 23]);
            self.write_packet(&req)?;
            let host = crate::dbinspect::url::Url::host_port(&self.addr).0;
            let verify = if cfg.tls == Tls::Verify { Verify::Full } else { Verify::Skip };
            let plain = self.stream.take().ok_or("invalid connection")?;
            self.stream = Some(start_tls(plain, &host, verify)?);
            secure = true;
        }
        let plugin = if hs.plugin.is_empty() { "mysql_native_password".to_string() } else { hs.plugin.clone() };
        let auth = auth_response(cfg, &plugin, &hs.seed, secure)?;
        let mut resp = Vec::new();
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&MAX_PACKET.to_le_bytes());
        resp.push(COLLATION_UTF8MB4);
        resp.extend_from_slice(&[0; 23]);
        resp.extend_from_slice(cfg.user.as_bytes());
        resp.push(0);
        put_lenenc_int(&mut resp, auth.len() as u64);
        resp.extend_from_slice(&auth);
        if !cfg.db.is_empty() {
            resp.extend_from_slice(cfg.db.as_bytes());
            resp.push(0);
        }
        resp.extend_from_slice(plugin.as_bytes());
        resp.push(0);
        self.write_packet(&resp)?;
        self.auth_loop(cfg, plugin, hs.seed, secure)
    }

    /// Reads the server's answers to the auth response: OK, an error, an auth switch, or the
    /// caching_sha2/sha256 continuation.
    fn auth_loop(&mut self, cfg: &Config, mut plugin: String, mut seed: Vec<u8>, secure: bool) -> Result<(), String> {
        for _ in 0..8 {
            let p = self.read_packet()?;
            match p.first() {
                Some(0x00) => {
                    self.read_ok_status(&p);
                    return Ok(());
                }
                Some(0xff) => return Err(error_text(&p)),
                Some(0xfe) => {
                    let (name, data) = split_nul(&p[1..]);
                    plugin = String::from_utf8_lossy(name).into_owned();
                    seed = trim_seed(data);
                    let auth = auth_response(cfg, &plugin, &seed, secure)?;
                    self.write_packet(&auth)?;
                }
                Some(0x01) => self.auth_more_data(cfg, &plugin, &seed, secure, &p[1..])?,
                _ => return Err("malformed packet".into()),
            }
        }
        Err("malformed packet".into())
    }

    fn auth_more_data(&mut self, cfg: &Config, plugin: &str, seed: &[u8], secure: bool, data: &[u8]) -> Result<(), String> {
        match (plugin, data.first()) {
            // Fast auth succeeded: an OK follows.
            ("caching_sha2_password", Some(3)) => Ok(()),
            // Full authentication.
            ("caching_sha2_password", Some(4)) => {
                if secure {
                    return self.write_packet(&cleartext(&cfg.password));
                }
                self.write_packet(&[2])?;
                let key = self.read_packet()?;
                let pem = match key.first() {
                    Some(1) => &key[1..],
                    Some(0xff) => return Err(error_text(&key)),
                    _ => return Err("malformed packet".into()),
                };
                self.send_encrypted(&cfg.password, seed, pem)
            }
            // sha256_password sent its key after our request for it.
            ("sha256_password", _) => self.send_encrypted(&cfg.password, seed, data),
            _ => Err("malformed packet".into()),
        }
    }

    fn send_encrypted(&mut self, password: &str, seed: &[u8], pem: &[u8]) -> Result<(), String> {
        let key = rsa::parse_pem(pem)?;
        let random = super::random_bytes::<20>()?;
        let enc = rsa::encrypt_password(password, seed, &key, &random)?;
        self.write_packet(&enc)
    }

    fn read_ok_status(&mut self, ok: &[u8]) {
        let mut r = Reader(&ok[1..]);
        let _ = r.lenenc_int();
        let _ = r.lenenc_int();
        if let Some(s) = r.u16() {
            self.status = s;
        }
    }

    /// Sends one COM_QUERY.
    fn send_query(&mut self, sql: &str) -> Result<(), String> {
        self.seq = 0;
        let mut p = Vec::with_capacity(sql.len() + 1);
        p.push(0x03);
        p.extend_from_slice(sql.as_bytes());
        self.write_packet(&p)
    }

    /// Runs a statement without a result set (the session `SET`s).
    fn exec(&mut self, sql: &str) -> Result<(), String> {
        self.send_query(sql)?;
        let p = self.read_packet()?;
        match p.first() {
            Some(0x00) => {
                self.read_ok_status(&p);
                Ok(())
            }
            Some(0xff) => Err(error_text(&p)),
            _ => {
                self.drain_result(&p)?;
                Ok(())
            }
        }
    }

    fn drain_result(&mut self, first: &[u8]) -> Result<Rows, String> {
        let mut r = Reader(first);
        let n = r.lenenc_int().ok_or("malformed packet")?;
        let mut cols = Vec::new();
        for _ in 0..n {
            cols.push(parse_column(&self.read_packet()?)?);
        }
        let eof = self.read_packet()?;
        if eof.first() != Some(&0xfe) {
            return Err("malformed packet".into());
        }
        let mut out = Rows { columns: cols.iter().map(|c| c.name.clone()).collect(), ..Rows::default() };
        loop {
            let p = self.read_packet()?;
            match p.first() {
                Some(0xfe) if p.len() < 9 => {
                    if p.len() >= 5 {
                        self.status = u16::from_le_bytes([p[3], p[4]]);
                    }
                    break;
                }
                Some(0xff) => {
                    out.err = Some(error_text(&p));
                    break;
                }
                _ => out.rows.push(parse_row(&p, &cols)?),
            }
        }
        Ok(out)
    }

    /// Runs one `SELECT` with `?` placeholders filled from `args`.
    pub fn select(&mut self, sql: &str, args: &[Value]) -> Result<Rows, String> {
        if !is_select(sql) {
            return Err("dbwire: only SELECT statements are allowed on a read-only inspection session".into());
        }
        let sql = interpolate(sql, args, self.status & SERVER_STATUS_NO_BACKSLASH_ESCAPES != 0)?;
        self.send_query(&sql)?;
        let p = self.read_packet()?;
        match p.first() {
            Some(0xff) => Err(error_text(&p)),
            Some(0x00) => Ok(Rows::default()),
            Some(0xfb) => Err("dbwire: the server asked for LOCAL INFILE, which this client never sends".into()),
            _ => self.drain_result(&p),
        }
    }
}

impl Conn for Client {
    fn query(&mut self, sql: &str, args: &[Value]) -> Result<Rows, String> {
        self.select(sql, args)
    }
}

impl Drop for Client {
    /// COM_QUIT, so the server logs a clean disconnect (database/sql's `Close`).
    fn drop(&mut self) {
        self.seq = 0;
        let _ = self.write_packet(&[0x01]);
    }
}

fn is_select(sql: &str) -> bool {
    let t = sql.trim_start();
    t.len() >= 6 && t[..6].eq_ignore_ascii_case("SELECT")
}

/// go-sql-driver's `interpolateParams`: each `?` outside quotes and backticks replaced by a
/// quoted literal (a `?` in a quoted identifier such as a sampled table name stays as it is).
pub(crate) fn interpolate(sql: &str, args: &[Value], no_backslash: bool) -> Result<String, String> {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut it = args.iter();
    let mut quote_char: Option<char> = None;
    let mut chars = sql.chars();
    while let Some(c) = chars.next() {
        match (quote_char, c) {
            (None, '`' | '\'' | '"') => quote_char = Some(c),
            (Some(q), _) if c == q => quote_char = None,
            (Some('\'' | '"'), '\\') if !no_backslash => {
                out.push(c);
                if let Some(next) = chars.next() {
                    out.push(next);
                }
                continue;
            }
            (None, '?') => {
                match it.next().ok_or("sql: expected more arguments")? {
                    Value::Null => out.push_str("NULL"),
                    Value::Int(n) => out.push_str(&n.to_string()),
                    Value::Bool(b) => out.push(if *b { '1' } else { '0' }),
                    Value::Text(s) => quote(&mut out, s, no_backslash),
                    other => return Err(format!("dbwire: unsupported argument {other:?}")),
                }
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    if it.next().is_some() {
        return Err("sql: too many arguments".into());
    }
    Ok(out)
}

fn quote(out: &mut String, s: &str, no_backslash: bool) {
    out.push('\'');
    for c in s.chars() {
        match c {
            '\'' if no_backslash => out.push_str("''"),
            _ if no_backslash => out.push(c),
            '\0' => out.push_str("\\0"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '\x1a' => out.push_str("\\Z"),
            c => out.push(c),
        }
    }
    out.push('\'');
}

fn cleartext(password: &str) -> Vec<u8> {
    password.bytes().chain(std::iter::once(0)).collect()
}

/// The first auth response for `plugin`.
fn auth_response(cfg: &Config, plugin: &str, seed: &[u8], secure: bool) -> Result<Vec<u8>, String> {
    match plugin {
        "mysql_native_password" => {
            if !cfg.allow_native {
                return Err("this user requires mysql native password authentication".into());
            }
            Ok(scramble_native(&cfg.password, seed))
        }
        "caching_sha2_password" => Ok(scramble_sha256(&cfg.password, seed)),
        "sha256_password" if cfg.password.is_empty() => Ok(vec![0]),
        "sha256_password" if secure => Ok(cleartext(&cfg.password)),
        // Ask for the server's public key.
        "sha256_password" => Ok(vec![1]),
        "mysql_clear_password" if cfg.allow_cleartext => Ok(cleartext(&cfg.password)),
        "mysql_clear_password" => Err(
            "this user requires clear text authentication. If you still want to use it, please add 'allowCleartextPasswords=1' to your DSN"
                .into(),
        ),
        other => Err(format!("this authentication plugin is not supported: {other}")),
    }
}

/// `SHA1(password) XOR SHA1(seed + SHA1(SHA1(password)))`.
pub(crate) fn scramble_native(password: &str, seed: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = Sha1::digest(password.as_bytes());
    let stage2 = Sha1::digest(stage1);
    let mut h = Sha1::new();
    h.update(&seed[..seed.len().min(20)]);
    h.update(stage2);
    h.finalize().iter().zip(stage1.iter()).map(|(a, b)| a ^ b).collect()
}

/// `SHA256(password) XOR SHA256(SHA256(SHA256(password)) + seed)`.
pub(crate) fn scramble_sha256(password: &str, seed: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let m1 = Sha256::digest(password.as_bytes());
    let m2 = Sha256::digest(m1);
    let mut h = Sha256::new();
    h.update(m2);
    h.update(seed);
    m1.iter().zip(h.finalize().iter()).map(|(a, b)| a ^ b).collect()
}

fn split_nul(b: &[u8]) -> (&[u8], &[u8]) {
    match b.iter().position(|x| *x == 0) {
        Some(i) => (&b[..i], &b[i + 1..]),
        None => (b, &[]),
    }
}

fn trim_seed(data: &[u8]) -> Vec<u8> {
    let mut s = data.to_vec();
    if s.last() == Some(&0) {
        s.pop();
    }
    s
}

/// Parses the v10 greeting.
pub(crate) fn parse_handshake(p: &[u8]) -> Result<Handshake, String> {
    let bad = || "malformed packet".to_string();
    if p.first() != Some(&10) {
        return Err(format!("unsupported protocol version {}", p.first().copied().unwrap_or(0)));
    }
    let (_version, rest) = split_nul(&p[1..]);
    let mut r = Reader(rest);
    let _conn_id = r.u32().ok_or_else(bad)?;
    let mut seed = r.take(8).ok_or_else(bad)?.to_vec();
    r.take(1).ok_or_else(bad)?;
    let lower = r.u16().ok_or_else(bad)?;
    let mut hs = Handshake { capabilities: u32::from(lower), ..Handshake::default() };
    if r.0.is_empty() {
        hs.seed = seed;
        return Ok(hs);
    }
    let _charset = r.u8().ok_or_else(bad)?;
    hs.status = r.u16().ok_or_else(bad)?;
    let upper = r.u16().ok_or_else(bad)?;
    hs.capabilities |= u32::from(upper) << 16;
    let auth_len = usize::from(r.u8().ok_or_else(bad)?);
    r.take(10).ok_or_else(bad)?;
    if hs.capabilities & CLIENT_SECURE_CONNECTION != 0 {
        let n = auth_len.saturating_sub(8).max(13).min(r.0.len());
        seed.extend_from_slice(r.take(n).ok_or_else(bad)?);
        if seed.last() == Some(&0) {
            seed.pop();
        }
    }
    hs.seed = seed;
    if hs.capabilities & CLIENT_PLUGIN_AUTH != 0 {
        hs.plugin = String::from_utf8_lossy(split_nul(r.0).0).into_owned();
    }
    Ok(hs)
}

/// go-sql-driver's `MySQLError.Error()` for an ERR packet.
pub(crate) fn error_text(p: &[u8]) -> String {
    let code = if p.len() >= 3 { u16::from_le_bytes([p[1], p[2]]) } else { 0 };
    let rest = p.get(3..).unwrap_or_default();
    if let Some(after) = rest.strip_prefix(b"#")
        && after.len() >= 5
    {
        let state = String::from_utf8_lossy(&after[..5]);
        return format!("Error {code} ({state}): {}", String::from_utf8_lossy(&after[5..]));
    }
    format!("Error {code}: {}", String::from_utf8_lossy(rest))
}

/// One column definition: what typing a value needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Column {
    pub name: String,
    pub charset: u16,
    pub kind: u8,
    pub flags: u16,
}

fn parse_column(p: &[u8]) -> Result<Column, String> {
    if p.first() == Some(&0xff) {
        return Err(error_text(p));
    }
    let bad = || "malformed packet".to_string();
    let mut r = Reader(p);
    for _ in 0..4 {
        r.lenenc_bytes().ok_or_else(bad)?; // catalog, schema, table, org_table
    }
    let name = String::from_utf8_lossy(r.lenenc_bytes().ok_or_else(bad)?).into_owned();
    r.lenenc_bytes().ok_or_else(bad)?; // org_name
    r.lenenc_int().ok_or_else(bad)?; // fixed-length fields (0x0c)
    let charset = r.u16().ok_or_else(bad)?;
    r.u32().ok_or_else(bad)?;
    let kind = r.u8().ok_or_else(bad)?;
    let flags = r.u16().ok_or_else(bad)?;
    Ok(Column { name, charset, kind, flags })
}

fn parse_row(p: &[u8], cols: &[Column]) -> Result<Vec<Value>, String> {
    let mut r = Reader(p);
    let mut out = Vec::with_capacity(cols.len());
    for c in cols {
        if r.0.first() == Some(&0xfb) {
            r.0 = &r.0[1..];
            out.push(Value::Null);
            continue;
        }
        let raw = r.lenenc_bytes().ok_or("malformed packet")?;
        out.push(typed(c, raw));
    }
    Ok(out)
}

const ENUM_FLAG: u16 = 0x100;
const SET_FLAG: u16 = 0x800;

/// A text-protocol value typed the way go-sql-driver's binary protocol hands it to Go
/// (`int64`, `float32`/`float64`, `time.Time` with parseTime, raw bytes for binary columns,
/// strings otherwise).
pub(crate) fn typed(c: &Column, raw: &[u8]) -> Value {
    let text = || String::from_utf8_lossy(raw).into_owned();
    match c.kind {
        // TINY, SHORT, LONG, LONGLONG, INT24, YEAR
        1 | 2 | 3 | 8 | 9 | 13 => match text().parse::<i64>() {
            Ok(n) => Value::Int(n),
            // An unsigned BIGINT past int64 comes over as its decimal string.
            Err(_) => Value::Text(text()),
        },
        // FLOAT: float32's shortest digits.
        4 => text().parse::<f32>().ok().and_then(|f| f.to_string().parse::<f64>().ok()).map_or_else(|| Value::Text(text()), Value::Float),
        5 => text().parse::<f64>().map_or_else(|_| Value::Text(text()), Value::Float),
        // TIMESTAMP, DATE, DATETIME, NEWDATE
        7 | 10 | 12 | 14 => parse_datetime(&text()).map_or_else(|| Value::Text(text()), Value::Time),
        // BIT, and BLOB/BINARY/VARBINARY (blob and string types in the binary charset, not ENUM
        // or SET): the columns Go keeps as raw bytes.
        16 => Value::Bytes(raw.to_vec()),
        249..=254 if c.charset == BINARY_CHARSET && c.flags & (ENUM_FLAG | SET_FLAG) == 0 => Value::Bytes(raw.to_vec()),
        _ => Value::Text(text()),
    }
}

/// go-sql-driver's `parseDateTime` (UTC): `YYYY-MM-DD[ HH:MM:SS[.frac]]`; the zero date is Go's
/// zero time.
pub(crate) fn parse_datetime(s: &str) -> Option<jiff::Timestamp> {
    let (date, time) = s.split_once(' ').unwrap_or((s, "00:00:00"));
    let mut d = date.split('-').map(|x| x.parse::<i32>());
    let (y, mo, da) = (d.next()?.ok()?, d.next()?.ok()?, d.next()?.ok()?);
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut t = hms.split(':').map(|x| x.parse::<i32>());
    let (h, mi, se) = (t.next()?.ok()?, t.next()?.ok()?, t.next()?.ok()?);
    if y == 0 && mo == 0 && da == 0 {
        return jiff::Timestamp::from_second(-62_135_596_800).ok();
    }
    if frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos: i32 = if frac.is_empty() { 0 } else { format!("{frac:0<9}").parse().ok()? };
    let dt = jiff::civil::DateTime::new(
        i16::try_from(y).ok()?,
        i8::try_from(mo).ok()?,
        i8::try_from(da).ok()?,
        i8::try_from(h).ok()?,
        i8::try_from(mi).ok()?,
        i8::try_from(se).ok()?,
        nanos,
    )
    .ok()?;
    jiff::tz::Offset::UTC.to_timestamp(dt).ok()
}

fn put_lenenc_int(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=250 => out.push(n as u8),
        251..=0xffff => {
            out.push(0xfc);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xff_ffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u32).to_le_bytes()[..3]);
        }
        _ => {
            out.push(0xfe);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// A cursor over a packet.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn lenenc_int(&mut self) -> Option<u64> {
        match self.u8()? {
            n @ 0..=250 => Some(u64::from(n)),
            0xfc => self.take(2).map(|b| u64::from(u16::from_le_bytes([b[0], b[1]]))),
            0xfd => self.take(3).map(|b| u64::from(b[0]) | u64::from(b[1]) << 8 | u64::from(b[2]) << 16),
            0xfe => self.take(8).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])),
            _ => None,
        }
    }

    fn lenenc_bytes(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.lenenc_int()?).ok()?;
        self.take(n)
    }
}

#[cfg(test)]
mod tests;
