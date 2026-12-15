//! The narrow syscall seam for the Linux collectors that would otherwise fork `ss` and `df`:
//! socket tables from netlink `sock_diag` and filesystem sizes from `statvfs`. Collectors take a
//! `&dyn Kernel`; [`HostKernel`] makes the calls, [`NoKernel`] reports every source unavailable
//! (so a collector falls back to its subprocess), and [`FixedKernel`] replays fixtures in tests.
//!
//! The wire format is built and parsed in safe code ([`sock_diag_request`],
//! [`parse_sock_diag`]) so it is testable on any host; only the socket calls are `unsafe`.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The transport a socket dump asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn ipproto(self) -> u8 {
        match self {
            Proto::Tcp => 6,
            Proto::Udp => 17,
        }
    }
}

/// The kernel's TCP states (`include/net/tcp_states.h`); a UDP socket is `ESTABLISHED` when
/// connected and `CLOSE` when only bound.
pub const TCP_ESTABLISHED: u8 = 1;
pub const TCP_CLOSE: u8 = 7;
pub const TCP_LISTEN: u8 = 10;

/// One IPv4 or IPv6 socket from an `inet_diag` dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InetSocket {
    pub proto: Proto,
    /// A `TCP_*` state.
    pub state: u8,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    /// The interface the socket is bound to, 0 for none.
    pub ifindex: u32,
    /// An IPv6 socket that refuses IPv4 (`IPV6_V6ONLY`); always false for IPv4.
    pub v6only: bool,
    pub uid: u32,
    /// The socket inode, as `/proc/<pid>/fd/*` links name it (`socket:[<inode>]`).
    pub inode: u64,
}

/// The `statvfs` fields a volume listing needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsStat {
    /// Total blocks, in `frsize` units.
    pub blocks: u64,
    pub bfree: u64,
    /// Blocks available to unprivileged users.
    pub bavail: u64,
    /// The fragment size: the unit of the block counts.
    pub frsize: u64,
}

/// The seam. Every method returns [`io::ErrorKind::Unsupported`] when the source does not exist
/// on this host (not Linux, or netlink refused by a sandbox), which callers treat as "use the
/// subprocess instead".
pub trait Kernel: Send + Sync {
    /// Every IPv4 then IPv6 socket of `proto` whose state bit (`1 << state`) is set in `states`.
    fn inet_sockets(&self, proto: Proto, states: u32) -> io::Result<Vec<InetSocket>>;
    /// `statvfs(path)`.
    fn statvfs(&self, path: &str) -> io::Result<FsStat>;
}

fn unsupported(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("{what}: unavailable"))
}

/// Every source unavailable: collectors use their subprocess path.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKernel;

impl Kernel for NoKernel {
    fn inet_sockets(&self, _: Proto, _: u32) -> io::Result<Vec<InetSocket>> {
        Err(unsupported("sock_diag"))
    }

    fn statvfs(&self, _: &str) -> io::Result<FsStat> {
        Err(unsupported("statvfs"))
    }
}

/// Recorded answers. `None` makes that source unavailable; a path missing from `statvfs` fails
/// with `NotFound`.
#[derive(Clone, Debug, Default)]
pub struct FixedKernel {
    pub sockets: Option<Vec<InetSocket>>,
    pub statvfs: Option<BTreeMap<String, FsStat>>,
}

impl Kernel for FixedKernel {
    fn inet_sockets(&self, proto: Proto, states: u32) -> io::Result<Vec<InetSocket>> {
        let all = self.sockets.as_ref().ok_or_else(|| unsupported("sock_diag"))?;
        Ok(all.iter().filter(|s| s.proto == proto && states & (1 << s.state) != 0).cloned().collect())
    }

    fn statvfs(&self, path: &str) -> io::Result<FsStat> {
        let all = self.statvfs.as_ref().ok_or_else(|| unsupported("statvfs"))?;
        all.get(path).copied().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("statvfs {path}: no such file")))
    }
}

/// `statvfs(path)` on any Unix host (Linux and macOS); unavailable elsewhere.
#[cfg(unix)]
pub fn statvfs(path: &str) -> io::Result<FsStat> {
    let cpath = std::ffi::CString::new(path).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: an all-zero statvfs is a valid value to overwrite.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is a valid NUL-terminated string and `st` a valid, writable statvfs.
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOSYS) {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("statvfs: {e}")));
        }
        return Err(e);
    }
    #[allow(clippy::unnecessary_cast)] // fsblkcnt_t and c_ulong are 32-bit on some targets
    Ok(FsStat { blocks: st.f_blocks as u64, bfree: st.f_bfree as u64, bavail: st.f_bavail as u64, frsize: st.f_frsize as u64 })
}

/// [`statvfs`] off Unix hosts: unavailable.
#[cfg(not(unix))]
pub fn statvfs(_path: &str) -> io::Result<FsStat> {
    Err(unsupported("statvfs"))
}

/// The real calls on Unix; [`NoKernel`] elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostKernel;

impl Kernel for HostKernel {
    fn inet_sockets(&self, proto: Proto, states: u32) -> io::Result<Vec<InetSocket>> {
        #[cfg(target_os = "linux")]
        {
            let mut out = linux::dump(libc::AF_INET as u8, proto, states)?;
            out.extend(linux::dump(libc::AF_INET6 as u8, proto, states)?);
            Ok(out)
        }
        #[cfg(not(target_os = "linux"))]
        {
            NoKernel.inet_sockets(proto, states)
        }
    }

    fn statvfs(&self, path: &str) -> io::Result<FsStat> {
        #[cfg(unix)]
        {
            statvfs(path)
        }
        #[cfg(not(unix))]
        {
            NoKernel.statvfs(path)
        }
    }
}

const NLMSG_HDRLEN: usize = 16;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const INET_DIAG_MSG_LEN: usize = 72;
const INET_DIAG_SKV6ONLY: u16 = 11;

/// A `SOCK_DIAG_BY_FAMILY` dump request (`nlmsghdr` + `inet_diag_req_v2`, all sockets of
/// `family`/`proto` in `states`).
pub fn sock_diag_request(family: u8, proto: Proto, states: u32, seq: u32) -> Vec<u8> {
    let len = NLMSG_HDRLEN + 56;
    let mut b = Vec::with_capacity(len);
    b.extend_from_slice(&(len as u32).to_ne_bytes());
    b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    b.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(&[family, proto.ipproto(), 0, 0]);
    b.extend_from_slice(&states.to_ne_bytes());
    b.resize(len, 0); // an all-zero inet_diag_sockid matches every socket
    b
}

/// What one received datagram held.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DiagBatch {
    pub sockets: Vec<InetSocket>,
    /// `NLMSG_DONE` arrived: the dump is complete.
    pub done: bool,
}

/// Parses the netlink messages of one `recv` from a sock_diag dump of `proto`. A kernel error
/// message is returned as its errno.
pub fn parse_sock_diag(buf: &[u8], proto: Proto) -> io::Result<DiagBatch> {
    let mut batch = DiagBatch::default();
    let mut off = 0;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32_at(buf, off) as usize;
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "sock_diag: truncated netlink message"));
        }
        let kind = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        let body = &buf[off + NLMSG_HDRLEN..off + len];
        match kind {
            NLMSG_DONE => {
                batch.done = true;
                return Ok(batch);
            }
            NLMSG_ERROR => {
                let errno = body.get(..4).map_or(0, |b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
                return Err(io::Error::from_raw_os_error(-errno));
            }
            SOCK_DIAG_BY_FAMILY => batch.sockets.extend(parse_diag_msg(body, proto)),
            _ => {}
        }
        off += align4(len);
    }
    Ok(batch)
}

fn parse_diag_msg(b: &[u8], proto: Proto) -> Option<InetSocket> {
    if b.len() < INET_DIAG_MSG_LEN {
        return None;
    }
    let (family, state) = (b[0], b[1]);
    let addr = |at: usize| -> Option<IpAddr> {
        match family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]))),
            AF_INET6 => {
                let raw: [u8; 16] = b[at..at + 16].try_into().ok()?;
                Some(IpAddr::V6(Ipv6Addr::from(raw)))
            }
            _ => None,
        }
    };
    let mut s = InetSocket {
        proto,
        state,
        local_port: u16::from_be_bytes([b[4], b[5]]),
        remote_port: u16::from_be_bytes([b[6], b[7]]),
        local: addr(8)?,
        remote: addr(24)?,
        ifindex: u32_at(b, 40),
        v6only: false,
        uid: u32_at(b, 64),
        inode: u64::from(u32_at(b, 68)),
    };
    let mut off = INET_DIAG_MSG_LEN;
    while off + 4 <= b.len() {
        let alen = usize::from(u16::from_ne_bytes([b[off], b[off + 1]]));
        let akind = u16::from_ne_bytes([b[off + 2], b[off + 3]]);
        if alen < 4 || off + alen > b.len() {
            break;
        }
        if akind == INET_DIAG_SKV6ONLY && alen > 4 {
            s.v6only = b[off + 4] != 0;
        }
        off += align4(alen);
    }
    Some(s)
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{InetSocket, Proto, parse_sock_diag, sock_diag_request};

    /// One family's dump over a fresh `NETLINK_SOCK_DIAG` socket.
    pub(super) fn dump(family: u8, proto: Proto, states: u32) -> io::Result<Vec<InetSocket>> {
        // SAFETY: socket has no memory preconditions; the result is checked before use.
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
        if raw < 0 {
            return Err(sandboxed(io::Error::last_os_error()));
        }
        // SAFETY: `raw` is a socket this function just opened and nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let req = sock_diag_request(family, proto, states, 1);
        // SAFETY: an all-zero sockaddr_nl addresses the kernel (pid 0, no groups).
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `req` and `kernel` are valid for the lengths passed.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                std::ptr::from_ref(&kernel).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(sandboxed(io::Error::last_os_error()));
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: `buf` is writable for its full length.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            let Ok(n) = usize::try_from(n) else {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            };
            if n == 0 {
                return Ok(out);
            }
            let batch = parse_sock_diag(&buf[..n], proto).map_err(sandboxed)?;
            out.extend(batch.sockets);
            if batch.done {
                return Ok(out);
            }
        }
    }

    /// A sandbox (seccomp) or a kernel without the diag modules refusing netlink is the
    /// "source unavailable" signal, not a collection failure.
    fn sandboxed(e: io::Error) -> io::Error {
        match e.raw_os_error() {
            // ENOENT/EOPNOTSUPP: the kernel answered the dump without an inet_diag handler.
            Some(
                libc::EPERM | libc::EACCES | libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENOSYS | libc::ENOENT | libc::EOPNOTSUPP,
            ) => io::Error::new(io::ErrorKind::Unsupported, format!("sock_diag: {e}")),
            _ => e,
        }
    }
}

#[cfg(test)]
mod tests;
