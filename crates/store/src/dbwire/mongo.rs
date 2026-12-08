//! A minimal read-only MongoDB client: OP_MSG, `hello` (falling back to `isMaster`),
//! SCRAM-SHA-256/SHA-1, PLAIN and MONGODB-X509 authentication, optional TLS (with Go's
//! `tlsCAFile` roots and client certificates), and only the commands Go's `MongoRunner`
//! issues (buildInfo, serverStatus, dbStats, collStats, listDatabases, listCollections,
//! listIndexes, find and the cursor commands that page them). Like Go's driver setup it prefers
//! a secondary (`secondaryPreferred`), names itself `spectra-dbinspect`, and bounds every call
//! (Go's `ConnectMongo`). Document databases have no read-only session mode, so the guarantee is
//! the command allowlist every request passes before it is sent.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use rustls::ClientConfig;
use spectra_base::fs::{Fs, OsFs};

use super::dns::{Resolver, SystemResolver};
use super::scram::{self, Mechanism};
use super::{Stream, Verify, bson, client_identity, dial_tcp, dial_unix, io_text, server_verifier, start_tls_with, tls_config_with};
use crate::dbinspect::{Bson, Doc, Error, MongoRunner, redact_dsn};

/// Go's driver timeouts in `ConnectMongo`.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const APP_NAME: &str = "spectra-dbinspect";
const OP_MSG: i32 = 2013;
const MAX_MESSAGE: usize = 48 << 20;
/// Seeds plus discovered members tried while looking for a secondary.
const MAX_SERVERS: usize = 8;

/// The commands this client may send (the first key of the command document).
const ALLOWED: &[&str] = &[
    "hello",
    "isMaster",
    "saslStart",
    "saslContinue",
    "authenticate",
    "ping",
    "buildInfo",
    "serverStatus",
    "dbStats",
    "collStats",
    "listDatabases",
    "listCollections",
    "listIndexes",
    "find",
    "getMore",
    "killCursors",
];

/// An explicit `authMechanism`. Kept apart from `scram::Mechanism` so the SCRAM code stays SCRAM-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    Scram(Mechanism),
    /// PLAIN (LDAP): the credentials go in one `saslStart`, with no SASLprep, as Go's `plain.go` does.
    Plain,
    /// MONGODB-X509: the TLS client certificate is the credential; one `authenticate` on `$external`.
    X509,
}

impl Auth {
    fn name(self) -> &'static str {
        match self {
            Auth::Scram(m) => m.name(),
            Auth::Plain => "PLAIN",
            Auth::X509 => "MONGODB-X509",
        }
    }
}

/// A parsed connection string: the fields this client uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// `host:port` or a Unix socket path, in seed order.
    pub hosts: Vec<String>,
    pub user: Option<String>,
    pub password: String,
    pub auth_source: String,
    pub mechanism: Option<Auth>,
    pub tls: Option<Verify>,
    /// `tlsCAFile`: PEM roots trusted instead of the OS store.
    pub ca_file: Option<String>,
    /// The client certificate and key: `tlsCertificateKeyFile`, or `tlsCertificateFile` plus
    /// `tlsPrivateKeyFile`.
    pub client_cert: Option<ClientCert>,
    /// Whether `tlsCertificateKeyFilePassword` was given (its value is never kept).
    pub has_key_passphrase: bool,
    pub direct: bool,
}

/// Where the client certificate and its key are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientCert {
    /// One PEM file with both (`tlsCertificateKeyFile`).
    Combined(String),
    /// `tlsCertificateFile` and `tlsPrivateKeyFile`.
    Separate { cert: String, key: String },
}

fn opt_bool(v: &str) -> Result<bool, String> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("invalid value for boolean option: {v}")),
    }
}

/// The driver's connection-string parser, for `mongodb://`. A `mongodb+srv://` URI needs DNS
/// lookups, so here it is refused; [`parse_uri_with`] makes them.
pub fn parse_uri(dsn: &str) -> Result<Config, String> {
    parse_uri_with(dsn, None)
}

/// The TXT options a `mongodb+srv` host may carry (the MongoDB initial DNS seedlist spec).
const SRV_TXT_OPTIONS: [&str; 2] = ["authsource", "replicaset"];

/// [`parse_uri`] with `resolver` for `mongodb+srv://`: the seeds come from the SRV records of
/// `_mongodb._tcp.<host>`, `authSource` and `replicaSet` from its one TXT record (URI options win),
/// and TLS defaults to on.
pub fn parse_uri_with(dsn: &str, resolver: Option<&dyn Resolver>) -> Result<Config, String> {
    let (scheme, rest) = dsn.split_once("://").ok_or("scheme must be \"mongodb\" or \"mongodb+srv\"")?;
    let srv = match scheme {
        "mongodb" => false,
        "mongodb+srv" if resolver.is_some() => true,
        "mongodb+srv" => return Err("mongodb+srv URIs (DNS seed lists) are not supported by this build yet".into()),
        _ => return Err("scheme must be \"mongodb\" or \"mongodb+srv\"".into()),
    };
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut query = query.to_string();
    let (authority, db) = rest.split_once('/').unwrap_or((rest, ""));
    let unescape = |s: &str| crate::dbinspect::redact::unescape(s).ok_or_else(|| "invalid percent-encoding".to_string());
    let mut cfg = Config::default();
    let hosts = match authority.rfind('@') {
        Some(i) => {
            let info = &authority[..i];
            let (u, p) = info.split_once(':').unwrap_or((info, ""));
            cfg.user = Some(unescape(u)?);
            cfg.password = unescape(p)?;
            &authority[i + 1..]
        }
        None => authority,
    };
    if hosts.is_empty() {
        return Err("must have at least 1 host".into());
    }
    if let (true, Some(r)) = (srv, resolver) {
        let (seeds, txt) = srv_seeds(&unescape(hosts)?, r)?;
        cfg.hosts = seeds;
        query = srv_query(&txt, &query);
    }
    for h in hosts.split(',').filter(|_| !srv) {
        let h = unescape(h)?;
        let socket = h.starts_with('/') || h.ends_with(".sock");
        if socket || crate::dbinspect::url::Url::host_port(&h).1.is_some() {
            cfg.hosts.push(h);
        } else {
            cfg.hosts.push(format!("{h}:27017"));
        }
    }
    let db = unescape(db)?;
    let mut explicit_source = false;
    // Go's SSL and SSLInsecure flags, combined into `cfg.tls` at the end.
    let (mut ssl, mut insecure) = (false, false);
    // Go's tlsssl: the first `tls`/`ssl` value, which a later one must equal.
    let mut tls_ssl: Option<bool> = None;
    let (mut combined, mut cert_file, mut key_file) = (None, None, None);
    for kv in query.split(['&', ';']).filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=').ok_or_else(|| "invalid option".to_string())?;
        let v = unescape(v)?;
        match k.to_ascii_lowercase().as_str() {
            "authsource" => {
                cfg.auth_source = v;
                explicit_source = true;
            }
            "authmechanism" => {
                cfg.mechanism = Some(match v.to_ascii_uppercase().as_str() {
                    "SCRAM-SHA-1" => Auth::Scram(Mechanism::Sha1),
                    "SCRAM-SHA-256" => Auth::Scram(Mechanism::Sha256),
                    "PLAIN" => Auth::Plain,
                    "MONGODB-X509" => Auth::X509,
                    other => return Err(format!("authentication mechanism {other:?} is not supported by this build")),
                })
            }
            "tls" | "ssl" => {
                ssl = opt_bool(&v)?;
                if *tls_ssl.get_or_insert(ssl) != ssl {
                    return Err("tls and ssl options, when both specified, must be equivalent".into());
                }
            }
            // Go's connstring does not know tlsAllowInvalidCertificates (or the ssl spelling): it
            // is kept as an unknown option and verification stays on.
            "tlsinsecure" | "sslinsecure" => insecure = opt_bool(&v)?,
            "directconnection" => cfg.direct = opt_bool(&v)?,
            // Go turns TLS on for each of these.
            "tlscafile" | "sslcertificateauthorityfile" => {
                ssl = true;
                cfg.ca_file = Some(v);
            }
            "tlscertificatekeyfile" | "sslclientcertificatekeyfile" => {
                ssl = true;
                combined = Some(v);
            }
            "tlscertificatefile" => {
                ssl = true;
                cert_file = Some(v);
            }
            "tlsprivatekeyfile" => {
                ssl = true;
                key_file = Some(v);
            }
            "tlscertificatekeyfilepassword" | "sslclientcertificatekeypassword" => cfg.has_key_passphrase = true,
            _ => {}
        }
    }
    if cfg.mechanism == Some(Auth::X509) {
        // Go's setDefaultAuthParams: X.509 authenticates on $external and nowhere else.
        if !explicit_source {
            cfg.auth_source = "$external".into();
        } else if cfg.auth_source != "$external" {
            return Err("auth source must be $external".into());
        }
    } else if !explicit_source {
        // Go: PLAIN defaults to the URI database, else "$external"; SCRAM to the database, else "admin".
        cfg.auth_source = match (db.is_empty(), cfg.mechanism) {
            (false, _) => db,
            (true, Some(Auth::Plain)) => "$external".into(),
            (true, _) => "admin".into(),
        };
    }
    // Go's validateAuth, then validateSSL.
    if cfg.mechanism == Some(Auth::Plain) && cfg.user.is_none() {
        return Err(VALIDATION_PLAIN_USER.to_string());
    }
    if cfg.mechanism == Some(Auth::X509) && !cfg.password.is_empty() {
        return Err(VALIDATION_X509_PASSWORD.to_string());
    }
    if ssl {
        cfg.client_cert = client_cert(combined, cert_file, key_file)?;
        // tlsInsecure alone does not turn TLS on.
        cfg.tls = Some(if insecure { Verify::Skip } else { Verify::Full });
    } else {
        cfg.ca_file = None;
    }
    Ok(cfg)
}

/// The seeds of a `mongodb+srv` host and its TXT options.
fn srv_seeds(host: &str, r: &dyn Resolver) -> Result<(Vec<String>, String), String> {
    if host.contains(',') {
        return Err("URI with SRV must include one and only one hostname".into());
    }
    if host.contains(':') || host.starts_with('/') {
        return Err("URI with SRV must not include a port number".into());
    }
    let host = host.trim_end_matches('.');
    let Some((_, parent)) = host.split_once('.').filter(|(_, p)| p.contains('.')) else {
        return Err("URI with SRV must include a hostname with at least 3 parts".into());
    };
    let records = r.srv(&format!("_mongodb._tcp.{host}")).map_err(|e| format!("error getting SRV record: {e}"))?;
    let suffix = format!(".{}", parent.to_ascii_lowercase());
    let mut seeds = Vec::new();
    for rec in records {
        let target = rec.target.trim_end_matches('.');
        if !target.to_ascii_lowercase().ends_with(&suffix) {
            return Err(format!("server record {target:?} does not share domain with host {host:?}"));
        }
        seeds.push(format!("{target}:{}", rec.port));
    }
    if seeds.is_empty() {
        return Err(format!("no SRV records for _mongodb._tcp.{host}"));
    }
    let mut txts = r.txt(host).map_err(|e| format!("error getting TXT record: {e}"))?;
    if txts.len() > 1 {
        return Err("exactly one TXT record is allowed".into());
    }
    let txt = txts.pop().unwrap_or_default();
    // Split like `parse_uri_with` does, so a `;` cannot hide an option from the check.
    let kvs: Vec<&str> = txt.split(['&', ';']).filter(|kv| !kv.is_empty()).collect();
    for kv in &kvs {
        let key = kv.split_once('=').map_or(*kv, |(k, _)| k).to_ascii_lowercase();
        if !SRV_TXT_OPTIONS.contains(&key.as_str()) {
            return Err(format!("TXT record option {key:?} is not allowed: only authSource and replicaSet may be set"));
        }
    }
    Ok((seeds, kvs.join("&")))
}

/// The option string of a `mongodb+srv` URI: the TXT options, then the URI's (which win, as the
/// parser keeps the last value), with `tls=true` unless the URI sets `tls` or `ssl`.
fn srv_query(txt: &str, uri: &str) -> String {
    let sets_tls = uri.split(['&', ';']).any(|kv| {
        let k = kv.split_once('=').map_or(kv, |(k, _)| k).to_ascii_lowercase();
        k == "tls" || k == "ssl"
    });
    let mut parts: Vec<&str> = vec![txt, uri];
    if !sets_tls {
        parts.push("tls=true");
    }
    parts.retain(|p| !p.is_empty());
    parts.join("&")
}

/// Go's validateSSL for the client-certificate options.
fn client_cert(combined: Option<String>, cert: Option<String>, key: Option<String>) -> Result<Option<ClientCert>, String> {
    Ok(match (combined, cert, key) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err("error validating uri: the sslClientCertificateKeyFile/tlsCertificateKeyFile URI option cannot be provided \
                        along with tlsCertificateFile or tlsPrivateKeyFile"
                .into());
        }
        (Some(file), None, None) => Some(ClientCert::Combined(file)),
        (None, Some(_), None) => {
            return Err(
                "error validating uri: the tlsPrivateKeyFile URI option must be provided if the tlsCertificateFile option is specified"
                    .into(),
            );
        }
        (None, None, Some(_)) => {
            return Err(
                "error validating uri: the tlsCertificateFile URI option must be provided if the tlsPrivateKeyFile option is specified"
                    .into(),
            );
        }
        (None, Some(cert), Some(key)) => Some(ClientCert::Separate { cert, key }),
        (None, None, None) => None,
    })
}

/// Go's `ApplyURI` TLS setup: the `tlsCAFile` roots (else the OS store, or no checks under
/// `tlsInsecure`) and the client certificate, read through `fs`. `None` without TLS.
pub fn tls_client_config(cfg: &Config, fs: &dyn Fs) -> Result<Option<Arc<ClientConfig>>, String> {
    let Some(verify) = cfg.tls else { return Ok(None) };
    let read = |path: &str, what: &str| fs.read(Path::new(path)).map_err(|_| format!("failed to read the TLS {what}"));
    let mut verifier = None;
    if let Some(path) = &cfg.ca_file {
        // Go reads and checks the file even when tlsInsecure then ignores it.
        let pem = read(path, "CA file")?;
        let roots = crate::dbinspect::pem_roots_verifier(&pem)?
            .ok_or_else(|| "the specified CA file does not contain any valid certificates".to_string())?;
        if verify == Verify::Full {
            verifier = Some(roots);
        }
    }
    let verifier = match verifier {
        Some(v) => v,
        None => server_verifier(verify)?,
    };
    let identity = match &cfg.client_cert {
        None => None,
        Some(ClientCert::Combined(file)) => Some(client_identity(&read(file, "client certificate key file")?, cfg.has_key_passphrase)?),
        // Go passes these two to addClientCertFromSeparateFiles in swapped order, so the texts are
        // swapped too; the PEM is the two files joined either way.
        Some(ClientCert::Separate { cert, key }) => {
            let mut pem = read(cert, "client certificate key file")?;
            let key = read(key, "client certificate file")?;
            pem.push(b'\n');
            pem.extend_from_slice(&key);
            Some(client_identity(&pem, cfg.has_key_passphrase)?)
        }
    };
    tls_config_with(verifier, identity).map(Some)
}

/// Go's URI validation error for PLAIN without a username (reported as `error validating uri`,
/// not `error parsing uri`).
const VALIDATION_PLAIN_USER: &str = "error validating uri: username required for PLAIN";
/// Go's validateAuth text, which names the mechanism "MONGO-X509".
const VALIDATION_X509_PASSWORD: &str = "error validating uri: password cannot be specified for MONGO-X509";

/// Go's `ConnectMongo`: parse (`connect` errors), then select a server, prefer a secondary,
/// and authenticate (`ping` errors).
pub fn connect(dsn: &str, timeout: Duration) -> Result<Box<dyn MongoRunner>, Error> {
    connect_fs(dsn, timeout, &OsFs)
}

/// [`connect`] with the TLS files read through `fs`.
pub fn connect_fs(dsn: &str, timeout: Duration, fs: &dyn Fs) -> Result<Box<dyn MongoRunner>, Error> {
    let resolver = SystemResolver::new(fs, timeout.min(IO_TIMEOUT));
    let cfg = parse_uri_with(dsn, Some(&resolver)).map_err(|e| {
        let what = if e.starts_with("error validating uri: ") { "" } else { "error parsing uri: " };
        format!("dbinspect: connect {}: {what}{e}", redact_dsn(dsn))
    })?;
    // Go builds the TLS config in ApplyURI, so a bad file is a connect error, not a parse error.
    let tls = tls_client_config(&cfg, fs).map_err(|e| format!("dbinspect: connect {}: {e}", redact_dsn(dsn)))?;
    let client = Client::connect_with(&cfg, tls.as_ref(), timeout.min(IO_TIMEOUT))
        .map_err(|e| format!("dbinspect: ping {}: {e}", redact_dsn(dsn)))?;
    Ok(Box::new(client))
}

/// One server connection.
pub struct Client {
    stream: Stream,
    addr: String,
    request_id: i32,
    /// Sends `$readPreference: secondaryPreferred` (not to a standalone, which rejects none but
    /// needs none).
    read_pref: bool,
}

/// What a server's `hello` says about it.
#[derive(Debug, Default)]
struct Role {
    secondary: bool,
    set_name: bool,
    mongos: bool,
    hosts: Vec<String>,
    mechs: Vec<String>,
}

fn role(reply: &Doc) -> Role {
    let strs = |k: &str| match reply.get(k) {
        Some(Bson::Array(a)) => a.iter().filter_map(|v| if let Bson::String(s) = v { Some(s.clone()) } else { None }).collect(),
        _ => Vec::new(),
    };
    Role {
        secondary: matches!(reply.get("secondary"), Some(Bson::Bool(true))),
        set_name: matches!(reply.get("setName"), Some(Bson::String(_))),
        mongos: matches!(reply.get("msg"), Some(Bson::String(m)) if m == "isdbgrid"),
        hosts: strs("hosts"),
        mechs: strs("saslSupportedMechs"),
    }
}

impl Client {
    fn dial(addr: &str, tls: Option<&Arc<ClientConfig>>, timeout: Duration) -> Result<Client, String> {
        let stream = if addr.starts_with('/') {
            dial_unix(addr, timeout).map_err(|e| format!("dial unix {addr}: {e}"))?
        } else {
            let (host, port) = crate::dbinspect::url::Url::host_port(addr);
            let port: u16 = port.as_deref().unwrap_or("27017").parse().map_err(|_| format!("dial tcp {addr}: invalid port"))?;
            let s = dial_tcp(&host, port, timeout).map_err(|e| io_text("dial", addr, &e))?;
            match tls {
                Some(config) => start_tls_with(s, &host, config.clone())?,
                None => s,
            }
        };
        Ok(Client { stream, addr: addr.to_string(), request_id: 0, read_pref: false })
    }

    /// [`Client::connect_with`] on the TLS settings of `cfg`, its files read from the real filesystem.
    pub fn connect(cfg: &Config, timeout: Duration) -> Result<Client, String> {
        Client::connect_with(cfg, tls_client_config(cfg, &OsFs)?.as_ref(), timeout)
    }

    /// Server selection: the seeds in order, then the members a replica set reports, keeping
    /// the first secondary or else the first server that answered. `tls` wraps every TCP dial.
    pub fn connect_with(cfg: &Config, tls: Option<&Arc<ClientConfig>>, timeout: Duration) -> Result<Client, String> {
        let mut queue: Vec<String> = cfg.hosts.clone();
        let mut fallback: Option<(Client, Role)> = None;
        let mut last_err = String::from("server selection error: no servers");
        let mut tried = 0;
        while tried < queue.len() && tried < MAX_SERVERS {
            let addr = queue[tried].clone();
            tried += 1;
            let attempt = Client::dial(&addr, tls, timeout).and_then(|mut c| c.hello(cfg).map(|r| (c, role(&r))));
            match attempt {
                Ok((c, r)) if r.secondary || cfg.direct || (!r.set_name && fallback.is_none() && cfg.hosts.len() == 1) => {
                    return c.finish(r, cfg);
                }
                Ok((c, r)) => {
                    if r.set_name {
                        queue.extend(r.hosts.iter().filter(|h| !queue.contains(h)).cloned().collect::<Vec<_>>());
                    }
                    if fallback.is_none() {
                        fallback = Some((c, r));
                    }
                }
                Err(e) => last_err = format!("server selection error: {e}"),
            }
        }
        match fallback {
            Some((c, r)) => c.finish(r, cfg),
            None => Err(last_err),
        }
    }

    fn finish(mut self, r: Role, cfg: &Config) -> Result<Client, String> {
        self.read_pref = r.set_name || r.mongos;
        if cfg.mechanism == Some(Auth::X509) {
            self.authenticate_x509().map_err(|e| format!("auth error: {e}"))?;
        } else if let Some(user) = &cfg.user {
            // Go's DefaultAuthenticator: SCRAM-SHA-256 only when the server lists it.
            let auth = cfg.mechanism.unwrap_or(Auth::Scram(if r.mechs.iter().any(|m| m == "SCRAM-SHA-256") {
                Mechanism::Sha256
            } else {
                Mechanism::Sha1
            }));
            let done = match auth {
                Auth::Scram(mech) => self.authenticate(mech, user, &cfg.password, &cfg.auth_source),
                Auth::Plain => self.authenticate_plain(user, &cfg.password, &cfg.auth_source),
                Auth::X509 => unreachable!("X.509 is handled above"),
            };
            done.map_err(|e| format!("auth error: {e}"))?;
        }
        Ok(self)
    }

    fn hello(&mut self, cfg: &Config) -> Result<Doc, String> {
        let mut fields = vec![
            ("hello".to_string(), Bson::Int32(1)),
            ("helloOk".to_string(), Bson::Bool(true)),
            (
                "client".to_string(),
                Bson::Doc(Doc(vec![
                    ("application".into(), Bson::Doc(Doc::command("name", Bson::String(APP_NAME.into())))),
                    (
                        "driver".into(),
                        Bson::Doc(Doc(vec![
                            ("name".into(), Bson::String("spectra-dbwire".into())),
                            ("version".into(), Bson::String(env!("CARGO_PKG_VERSION").into())),
                        ])),
                    ),
                    ("os".into(), Bson::Doc(Doc::command("type", Bson::String(std::env::consts::OS.into())))),
                ])),
            ),
        ];
        // Go asks for the user's SASL mechanisms only to pick a default one.
        if let (Some(user), None) = (&cfg.user, cfg.mechanism) {
            fields.push(("saslSupportedMechs".into(), Bson::String(format!("{}.{user}", cfg.auth_source))));
        }
        match self.command("admin", Doc(fields.clone())) {
            Err(e) if e.contains("no such") || e.contains("CommandNotFound") => {
                fields[0] = ("isMaster".into(), Bson::Int32(1));
                self.command("admin", Doc(fields))
            }
            r => r,
        }
    }

    /// Whether credentials sent on this connection stay private: TLS, a Unix socket, or loopback TCP.
    fn private_channel(&self) -> bool {
        match &self.stream {
            Stream::Tcp(s) => s.peer_addr().is_ok_and(|a| a.ip().is_loopback()),
            _ => true,
        }
    }

    /// Go's `MongoDBX509Authenticator`: one `authenticate` on `$external`. Go's v2 driver sends no
    /// `user`, leaving the server to take it from the client certificate.
    fn authenticate_x509(&mut self) -> Result<(), String> {
        self.command("$external", x509_command()).map(drop).map_err(|e| format!("round trip error: {e}"))
    }

    /// Go's `PlainAuthenticator`: one `saslStart` carrying `\0user\0password`, then empty
    /// `saslContinue`s until the server says it is done.
    fn authenticate_plain(&mut self, user: &str, password: &str, source: &str) -> Result<(), String> {
        let name = Auth::Plain.name();
        if !self.private_channel() {
            // Go's driver would send it anyway; a PLAIN password on the wire in clear text is
            // readable by anyone on the path, so this client fails closed.
            return Err(sasl_named(name, "refusing to send the password in clear text: use tls=true or a Unix socket"));
        }
        let mut data = Vec::with_capacity(2 + user.len() + password.len());
        data.push(0);
        data.extend_from_slice(user.as_bytes());
        data.push(0);
        data.extend_from_slice(password.as_bytes());
        let start = Doc(vec![
            ("saslStart".into(), Bson::Int32(1)),
            ("mechanism".into(), Bson::String(name.into())),
            ("payload".into(), Bson::Binary { subtype: 0, data }),
            ("autoAuthorize".into(), Bson::Int32(1)),
        ]);
        let mut reply = self.command(source, start).map_err(|e| sasl_named(name, &e))?;
        let conv = reply.get("conversationId").cloned().unwrap_or(Bson::Int32(1));
        let mut rounds = 0;
        while !matches!(reply.get("done"), Some(Bson::Bool(true))) {
            rounds += 1;
            if rounds > 2 {
                return Err(sasl_named(name, "conversation did not finish"));
            }
            reply = self.command(source, sasl_continue(&conv, Vec::new())).map_err(|e| sasl_named(name, &e))?;
        }
        Ok(())
    }

    fn authenticate(&mut self, mech: Mechanism, user: &str, password: &str, source: &str) -> Result<(), String> {
        let nonce = base64::engine::general_purpose::STANDARD.encode(super::random_bytes::<24>()?);
        let password = if mech == Mechanism::Sha256 { sasl_prep(password)? } else { password.to_string() };
        let mut sc = scram::Client::new(mech, user, scram::mongo_password(mech, user, &password), nonce);
        let start = Doc(vec![
            ("saslStart".into(), Bson::Int32(1)),
            ("mechanism".into(), Bson::String(mech.name().into())),
            ("payload".into(), Bson::Binary { subtype: 0, data: sc.first() }),
            ("autoAuthorize".into(), Bson::Int32(1)),
            ("options".into(), Bson::Doc(Doc::command("skipEmptyExchange", Bson::Bool(true)))),
        ]);
        let reply = self.command(source, start).map_err(|e| sasl(mech, &e))?;
        let conv = reply.get("conversationId").cloned().unwrap_or(Bson::Int32(1));
        let fin = sc.final_message(&payload(&reply))?;
        let reply = self.command(source, sasl_continue(&conv, fin)).map_err(|e| sasl(mech, &e))?;
        sc.verify(&payload(&reply))?;
        if !matches!(reply.get("done"), Some(Bson::Bool(true))) {
            let reply = self.command(source, sasl_continue(&conv, Vec::new())).map_err(|e| sasl(mech, &e))?;
            if !matches!(reply.get("done"), Some(Bson::Bool(true))) {
                return Err(sasl(mech, "conversation did not finish"));
            }
        }
        Ok(())
    }

    fn send(&mut self, doc: &Doc) -> Result<i32, String> {
        self.request_id = self.request_id.wrapping_add(1);
        let body = bson::encode(doc);
        let len = 16 + 4 + 1 + body.len();
        let mut msg = Vec::with_capacity(len);
        msg.extend_from_slice(&(len as i32).to_le_bytes());
        msg.extend_from_slice(&self.request_id.to_le_bytes());
        msg.extend_from_slice(&0i32.to_le_bytes());
        msg.extend_from_slice(&OP_MSG.to_le_bytes());
        msg.extend_from_slice(&0u32.to_le_bytes());
        msg.push(0);
        msg.extend_from_slice(&body);
        let addr = self.addr.clone();
        self.stream.write_all(&msg).and_then(|()| self.stream.flush()).map_err(|e| io_text("write", &addr, &e))?;
        Ok(self.request_id)
    }

    fn receive(&mut self, request: i32) -> Result<Doc, String> {
        let addr = self.addr.clone();
        let mut head = [0u8; 16];
        self.stream.read_exact(&mut head).map_err(|e| io_text("read", &addr, &e))?;
        let word = |i: usize| i32::from_le_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
        let len = usize::try_from(word(0)).map_err(|_| "malformed reply length".to_string())?;
        if !(21..=MAX_MESSAGE).contains(&len) {
            return Err(format!("malformed reply length {len}"));
        }
        let mut body = vec![0u8; len - 16];
        self.stream.read_exact(&mut body).map_err(|e| io_text("read", &addr, &e))?;
        if word(8) != request || word(12) != OP_MSG {
            return Err("reply does not answer the request".into());
        }
        // flagBits, then the kind-0 body section.
        let flags = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let mut end = body.len();
        if flags & 1 != 0 {
            end = end.saturating_sub(4); // checksum
        }
        if body.get(4) != Some(&0) {
            return Err("reply has no body section".into());
        }
        // The length comes from the server: negative or past the message is malformed.
        let doc_len = body.get(5..9).and_then(|b| usize::try_from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok());
        match doc_len.and_then(|n| n.checked_add(5)).filter(|stop| *stop <= end) {
            Some(stop) => bson::decode(&body[5..stop]),
            None => Err("malformed reply body".into()),
        }
    }

    /// Runs one allowlisted command on `db` and returns the reply, or the server's error.
    pub fn command(&mut self, db: &str, mut cmd: Doc) -> Result<Doc, String> {
        let name = cmd.0.first().map(|(k, _)| k.clone()).unwrap_or_default();
        if !ALLOWED.contains(&name.as_str()) {
            return Err(format!("dbwire: {name} is not a read command this client sends"));
        }
        cmd.0.push(("$db".into(), Bson::String(db.into())));
        if self.read_pref && !matches!(name.as_str(), "hello" | "isMaster" | "saslStart" | "saslContinue" | "authenticate") {
            cmd.0.push(("$readPreference".into(), Bson::Doc(Doc::command("mode", Bson::String("secondaryPreferred".into())))));
        }
        let id = self.send(&cmd)?;
        let reply = self.receive(id)?;
        let ok = match reply.get("ok") {
            Some(Bson::Double(f)) => *f == 1.0,
            Some(Bson::Int32(n)) => *n == 1,
            Some(Bson::Int64(n)) => *n == 1,
            Some(Bson::Bool(b)) => *b,
            _ => false,
        };
        if ok {
            return Ok(reply);
        }
        Err(command_error(&reply))
    }

    /// Runs a cursor command and pages it to the end (or `limit` documents), killing a cursor
    /// it leaves open.
    fn cursor(&mut self, db: &str, cmd: Doc, coll: &str, limit: Option<usize>) -> Result<Vec<Doc>, String> {
        let reply = self.command(db, cmd)?;
        let (mut id, mut docs) = cursor_batch(&reply, "firstBatch")?;
        while id != 0 && limit.is_none_or(|l| docs.len() < l) {
            let mut more = vec![("getMore".to_string(), Bson::Int64(id)), ("collection".to_string(), Bson::String(coll.into()))];
            if let Some(l) = limit {
                more.push(("batchSize".into(), Bson::Int64((l - docs.len()) as i64)));
            }
            let reply = self.command(db, Doc(more))?;
            let (next, batch) = cursor_batch(&reply, "nextBatch")?;
            id = next;
            docs.extend(batch);
        }
        if let Some(l) = limit {
            docs.truncate(l);
        }
        if id != 0 {
            let kill = Doc(vec![("killCursors".into(), Bson::String(coll.into())), ("cursors".into(), Bson::Array(vec![Bson::Int64(id)]))]);
            let _ = self.command(db, kill);
        }
        Ok(docs)
    }
}

/// Go's `createFirstX509Message`.
fn x509_command() -> Doc {
    Doc(vec![("authenticate".into(), Bson::Int32(1)), ("mechanism".into(), Bson::String(Auth::X509.name().into()))])
}

fn sasl(mech: Mechanism, e: &str) -> String {
    sasl_named(mech.name(), e)
}

fn sasl_named(name: &str, e: &str) -> String {
    format!("unable to authenticate using mechanism \"{name}\": {e}")
}

fn sasl_continue(conv: &Bson, payload: Vec<u8>) -> Doc {
    Doc(vec![
        ("saslContinue".into(), Bson::Int32(1)),
        ("conversationId".into(), conv.clone()),
        ("payload".into(), Bson::Binary { subtype: 0, data: payload }),
    ])
}

fn payload(reply: &Doc) -> Vec<u8> {
    match reply.get("payload") {
        Some(Bson::Binary { data, .. }) => data.clone(),
        Some(Bson::String(s)) => s.clone().into_bytes(),
        _ => Vec::new(),
    }
}

/// The driver's `CommandError` text: `(CodeName) errmsg`.
pub(crate) fn command_error(reply: &Doc) -> String {
    let msg = match reply.get("errmsg") {
        Some(Bson::String(s)) => s.clone(),
        _ => "command failed".into(),
    };
    match reply.get("codeName") {
        Some(Bson::String(name)) if !name.is_empty() => format!("({name}) {msg}"),
        _ => msg,
    }
}

fn cursor_batch(reply: &Doc, key: &str) -> Result<(i64, Vec<Doc>), String> {
    let Some(Bson::Doc(cursor)) = reply.get("cursor") else { return Err("cursor reply has no cursor".into()) };
    let id = match cursor.get("id") {
        Some(Bson::Int64(n)) => *n,
        Some(Bson::Int32(n)) => i64::from(*n),
        _ => 0,
    };
    let docs = match cursor.get(key) {
        Some(Bson::Array(list)) => list.iter().filter_map(|v| if let Bson::Doc(d) = v { Some(d.clone()) } else { None }).collect(),
        _ => Vec::new(),
    };
    Ok((id, docs))
}

fn empty() -> Bson {
    Bson::Doc(Doc::default())
}

impl MongoRunner for Client {
    fn run_command(&mut self, db: &str, cmd: &Doc) -> Result<Doc, String> {
        self.command(db, cmd.clone())
    }

    fn list_database_names(&mut self) -> Result<Vec<String>, String> {
        let cmd = Doc(vec![("listDatabases".into(), Bson::Int32(1)), ("filter".into(), empty()), ("nameOnly".into(), Bson::Bool(true))]);
        let reply = self.command("admin", cmd)?;
        let Some(Bson::Array(dbs)) = reply.get("databases") else { return Ok(Vec::new()) };
        Ok(dbs
            .iter()
            .filter_map(|d| match d {
                Bson::Doc(d) => match d.get("name") {
                    Some(Bson::String(n)) => Some(n.clone()),
                    _ => None,
                },
                _ => None,
            })
            .collect())
    }

    fn list_collections(&mut self, db: &str) -> Result<Vec<Doc>, String> {
        let cmd = Doc(vec![("listCollections".into(), Bson::Int32(1)), ("filter".into(), empty()), ("cursor".into(), empty())]);
        self.cursor(db, cmd, "$cmd.listCollections", None)
    }

    fn list_indexes(&mut self, db: &str, coll: &str) -> Result<Vec<Doc>, String> {
        let cmd = Doc(vec![("listIndexes".into(), Bson::String(coll.into())), ("cursor".into(), empty())]);
        self.cursor(db, cmd, coll, None)
    }

    fn find(&mut self, db: &str, coll: &str, limit: i64) -> Result<Vec<Doc>, String> {
        let cmd = Doc(vec![("find".into(), Bson::String(coll.into())), ("filter".into(), empty()), ("limit".into(), Bson::Int64(limit))]);
        self.cursor(db, cmd, coll, Some(usize::try_from(limit).unwrap_or(0)))
    }
}

#[cfg(test)]
mod tests;

/// SASLprep (RFC 4013) of a SCRAM-SHA-256 password, as Go's driver runs it; SCRAM-SHA-1 digests the
/// password as given. Go's error quotes the password; this one names neither it nor the character.
pub(crate) fn sasl_prep(s: &str) -> Result<String, String> {
    stringprep::saslprep(s).map(std::borrow::Cow::into_owned).map_err(|e| {
        let e = e.to_string();
        let why = if e.starts_with("prohibited character") { "prohibited character" } else { e.as_str() };
        format!("error SASLprepping password '[redacted]': {why}")
    })
}
