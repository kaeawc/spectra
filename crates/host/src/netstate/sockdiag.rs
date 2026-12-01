//! Listening ports and the established-connection count from netlink `sock_diag` (through the
//! [`Kernel`] seam) instead of `ss`, with owners from `/proc/<pid>/fd` as `ss -p` finds them.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::path::Path;

use spectra_base::fs::Fs;
use spectra_sys::kernel::{InetSocket, Kernel, Proto, TCP_CLOSE, TCP_ESTABLISHED, TCP_LISTEN};

use super::ListeningPort;

/// What `ss -tlnp` then `ss -ulnp` list: TCP listeners and bound, unconnected UDP sockets, IPv4
/// before IPv6, each attributed to the lowest pid holding it. Port 0 is skipped as the `ss`
/// parser skips it.
pub(super) fn listeners(kernel: &dyn Kernel, fs: &dyn Fs, proc_root: &str) -> io::Result<Vec<ListeningPort>> {
    let mut socks = kernel.inet_sockets(Proto::Tcp, 1 << TCP_LISTEN)?;
    socks.extend(kernel.inet_sockets(Proto::Udp, 1 << TCP_CLOSE)?);
    socks.retain(|s| s.local_port > 0);
    let owners = socket_owners(fs, proc_root, &socks.iter().map(|s| s.inode).filter(|&i| i != 0).collect());
    Ok(socks
        .iter()
        .map(|s| {
            let (pid, command) = owners.get(&s.inode).cloned().unwrap_or_default();
            ListeningPort {
                port: i64::from(s.local_port),
                proto: match s.proto {
                    Proto::Tcp => "tcp",
                    Proto::Udp => "udp",
                }
                .to_string(),
                local_addr: local_addr(s),
                pid,
                command,
                ..ListeningPort::default()
            }
        })
        .collect())
}

/// What `ss -tan` counts as `ESTAB`: established TCP sockets of both families.
pub(super) fn established_count(kernel: &dyn Kernel) -> io::Result<i64> {
    Ok(kernel.inet_sockets(Proto::Tcp, 1 << TCP_ESTABLISHED)?.len() as i64)
}

/// The address as the `ss` parser leaves it: no brackets or scope id, and `*` for an IPv6
/// wildcard that also accepts IPv4 (ss prints `*:port` for it, `[::]:port` when v6-only).
fn local_addr(s: &InetSocket) -> String {
    match s.local {
        IpAddr::V6(a) if a.is_unspecified() && !s.v6only => "*".to_string(),
        a => a.to_string(),
    }
}

/// Socket inode to the lowest pid holding it and that pid's `comm`, for the `wanted` inodes,
/// from the `socket:[<inode>]` links under `<proc_root>/<pid>/fd`. Without privilege only this
/// user's processes are readable, as for `ss -p`.
fn socket_owners(fs: &dyn Fs, proc_root: &str, wanted: &HashSet<u64>) -> HashMap<u64, (i64, String)> {
    let mut owners: HashMap<u64, (i64, String)> = HashMap::new();
    if wanted.is_empty() {
        return owners;
    }
    let Ok(entries) = fs.read_dir(Path::new(proc_root)) else { return owners };
    for e in entries {
        let Ok(pid) = e.name.parse::<i64>() else { continue };
        if pid <= 0 {
            continue;
        }
        let dir = Path::new(proc_root).join(&e.name);
        let Ok(fds) = fs.read_dir(&dir.join("fd")) else { continue };
        let mut comm: Option<String> = None;
        for fd in fds {
            let Ok(target) = fs.read_link(&dir.join("fd").join(&fd.name)) else { continue };
            let Some(inode) = socket_inode(&target.to_string_lossy()).filter(|i| wanted.contains(i)) else { continue };
            if owners.get(&inode).is_some_and(|(p, _)| *p <= pid) {
                continue;
            }
            let name = comm.get_or_insert_with(|| {
                fs.read(&dir.join("comm")).map(|b| String::from_utf8_lossy(&b).trim_end_matches('\n').to_string()).unwrap_or_default()
            });
            owners.insert(inode, (pid, name.clone()));
        }
    }
    owners
}

/// The inode of a `socket:[<inode>]` fd link.
fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

#[cfg(test)]
mod tests;
