//! A minimal DNS client for `mongodb+srv://`: SRV and TXT queries over UDP (RFC 1035), retried
//! over TCP when the answer is truncated, against the nameservers in `resolv.conf`. Only what the
//! MongoDB seed-list spec needs; no caching, no search domains, no DNSSEC.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::time::Duration;

use spectra_base::fs::Fs;

const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
const RCODE_NXDOMAIN: u8 = 3;
const MAX_UDP: usize = 4096;
/// Labels plus pointers followed while reading one name; pointers only go backwards, so this is a belt.
const MAX_NAME_STEPS: usize = 512;

/// One SRV answer: where a seed lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Srv {
    /// The target host, without the trailing dot.
    pub target: String,
    pub port: u16,
}

/// The lookups a `mongodb+srv://` URI needs; a seam so tests are hermetic.
pub trait Resolver {
    /// SRV records of `name`; an error when the name does not exist.
    fn srv(&self, name: &str) -> Result<Vec<Srv>, String>;
    /// TXT records of `name`, each with its character strings joined; none when the name has none.
    fn txt(&self, name: &str) -> Result<Vec<String>, String>;
}

/// The answer to one query, reduced to what the callers read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub truncated: bool,
    pub rcode: u8,
    pub srv: Vec<Srv>,
    pub txt: Vec<String>,
}

/// A [`Resolver`] that queries the system's nameservers directly.
pub struct SystemResolver {
    servers: Vec<SocketAddr>,
    timeout: Duration,
}

impl SystemResolver {
    /// The nameservers of `/etc/resolv.conf` (read through `fs`), or the loopback resolver.
    pub fn new(fs: &dyn Fs, timeout: Duration) -> SystemResolver {
        let text = fs.read_to_string(Path::new("/etc/resolv.conf")).unwrap_or_default();
        SystemResolver { servers: nameservers(&text), timeout }
    }

    fn query(&self, name: &str, qtype: u16) -> Result<Answer, String> {
        let id = u16::from_be_bytes(super::random_bytes::<2>()?);
        let q = encode_query(id, name, qtype)?;
        let mut last = format!("lookup {name}: no nameserver answered");
        for server in &self.servers {
            match exchange(*server, &q, self.timeout).and_then(|buf| parse_response(&buf, id, qtype)) {
                Ok(a) if a.truncated => match exchange_tcp(*server, &q, self.timeout).and_then(|buf| parse_response(&buf, id, qtype)) {
                    Ok(a) => return Ok(a),
                    Err(e) => last = format!("lookup {name}: {e}"),
                },
                Ok(a) => return Ok(a),
                Err(e) => last = format!("lookup {name}: {e}"),
            }
        }
        Err(last)
    }
}

impl Resolver for SystemResolver {
    fn srv(&self, name: &str) -> Result<Vec<Srv>, String> {
        let a = self.query(name, TYPE_SRV)?;
        match a.rcode {
            0 => Ok(a.srv),
            RCODE_NXDOMAIN => Err(format!("lookup {name}: no such host")),
            n => Err(format!("lookup {name}: server misbehaving (rcode {n})")),
        }
    }

    fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        let a = self.query(name, TYPE_TXT)?;
        match a.rcode {
            0 | RCODE_NXDOMAIN => Ok(a.txt),
            n => Err(format!("lookup {name}: server misbehaving (rcode {n})")),
        }
    }
}

/// The `nameserver` lines of a `resolv.conf`; the loopback resolver when there are none.
pub(crate) fn nameservers(text: &str) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = text
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            (f.next() == Some("nameserver")).then(|| f.next())?
        })
        // A link-local server's `%scope` names an interface this resolver cannot bind to, so
        // such servers are skipped rather than queried at an address that would not route.
        .filter_map(|a| a.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    if out.is_empty() {
        out.push(SocketAddr::from(([127, 0, 0, 1], 53)));
    }
    out
}

pub(crate) fn encode_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut b = Vec::with_capacity(18 + name.len());
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion desired, one question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(format!("invalid DNS name {name:?}"));
        }
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    if b.len() > 512 {
        return Err(format!("invalid DNS name {name:?}"));
    }
    Ok(b)
}

fn exchange(server: SocketAddr, q: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let bind: SocketAddr = if server.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
    let s = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    s.connect(server).map_err(|e| e.to_string())?;
    s.send(q).map_err(|e| format!("write udp {server}: {e}"))?;
    let mut buf = vec![0u8; MAX_UDP];
    let n = s.recv(&mut buf).map_err(|e| format!("read udp {server}: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

fn exchange_tcp(server: SocketAddr, q: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let mut s = TcpStream::connect_timeout(&server, timeout).map_err(|e| format!("dial tcp {server}: {e}"))?;
    s.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(q);
    s.write_all(&framed).map_err(|e| format!("write tcp {server}: {e}"))?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).map_err(|e| format!("read tcp {server}: {e}"))?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut buf).map_err(|e| format!("read tcp {server}: {e}"))?;
    Ok(buf)
}

/// A bounds-checked cursor over a DNS message.
struct Msg<'a> {
    b: &'a [u8],
    at: usize,
}

impl Msg<'_> {
    fn u8(&mut self) -> Result<u8, String> {
        let v = *self.b.get(self.at).ok_or("truncated message")?;
        self.at += 1;
        Ok(v)
    }

    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }

    /// A possibly compressed name starting at the cursor, which moves past the name's first
    /// (uncompressed or pointer) form only.
    fn name(&mut self) -> Result<String, String> {
        let mut out = String::new();
        let mut pos = self.at;
        let mut end: Option<usize> = None;
        for _ in 0..MAX_NAME_STEPS {
            let len = usize::from(*self.b.get(pos).ok_or("truncated name")?);
            match len {
                0 => {
                    self.at = end.unwrap_or(pos + 1);
                    return Ok(out);
                }
                l if l & 0xC0 == 0xC0 => {
                    let lo = usize::from(*self.b.get(pos + 1).ok_or("truncated name")?);
                    end.get_or_insert(pos + 2);
                    let target = ((l & 0x3F) << 8) | lo;
                    if target >= pos {
                        return Err("bad name compression".into());
                    }
                    pos = target;
                }
                l if l > 63 => return Err("bad label length".into()),
                l => {
                    let label = self.b.get(pos + 1..pos + 1 + l).ok_or("truncated name")?;
                    if !out.is_empty() {
                        out.push('.');
                    }
                    out.push_str(&String::from_utf8_lossy(label));
                    pos += 1 + l;
                }
            }
        }
        Err("name too long".into())
    }
}

pub(crate) fn parse_response(buf: &[u8], id: u16, qtype: u16) -> Result<Answer, String> {
    let mut m = Msg { b: buf, at: 0 };
    if m.u16()? != id {
        return Err("response id mismatch".into());
    }
    let flags = m.u16()?;
    if flags & 0x8000 == 0 {
        return Err("not a response".into());
    }
    let (qd, an) = (m.u16()?, m.u16()?);
    m.at += 4; // authority and additional counts
    for _ in 0..qd {
        m.name()?;
        m.at += 4;
    }
    let mut a = Answer { truncated: flags & 0x0200 != 0, rcode: (flags & 0xF) as u8, srv: vec![], txt: vec![] };
    if a.truncated {
        // The records may be cut mid-way; the caller retries over TCP.
        return Ok(a);
    }
    for _ in 0..an {
        m.name()?;
        let (ty, class) = (m.u16()?, m.u16()?);
        m.at += 4; // ttl
        let len = usize::from(m.u16()?);
        let end = m.at + len;
        if end > buf.len() {
            return Err("truncated record".into());
        }
        if class == CLASS_IN && ty == qtype {
            match ty {
                TYPE_SRV => {
                    m.at += 4; // priority and weight
                    let port = m.u16()?;
                    a.srv.push(Srv { target: m.name()?, port });
                }
                _ => {
                    let mut txt = Vec::new();
                    while m.at < end {
                        let n = usize::from(m.u8()?);
                        txt.extend_from_slice(buf.get(m.at..m.at + n).filter(|_| m.at + n <= end).ok_or("truncated TXT")?);
                        m.at += n;
                    }
                    a.txt.push(String::from_utf8_lossy(&txt).into_owned());
                }
            }
        }
        m.at = end;
    }
    Ok(a)
}

#[cfg(test)]
mod tests;
