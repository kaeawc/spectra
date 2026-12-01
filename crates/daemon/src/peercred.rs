//! Kernel-authenticated peer uids (Go's `internal/peercred`), over the FFI in `spectra_sys`.

use std::io;
use std::os::fd::AsRawFd;

/// The uid of the process at the other end of a connected Unix socket, as the kernel recorded
/// it (`getpeereid` on macOS, `SO_PEERCRED` on Linux).
pub fn peer_uid(conn: &impl AsRawFd) -> io::Result<u32> {
    spectra_sys::peercred::peer_uid(conn.as_raw_fd())
}

/// The pid of the process at the other end of a connected Unix socket, in this process's pid
/// namespace (`SO_PEERCRED`, Linux only; elsewhere an `Unsupported` error).
pub fn peer_pid(conn: &impl AsRawFd) -> io::Result<u32> {
    spectra_sys::peercred::peer_pid(conn.as_raw_fd())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixListener, UnixStream};

    // Go: TestPeerUID, over a listener in a short /tmp directory (macOS's 104-byte sun_path).
    #[test]
    fn peer_uid_of_an_accepted_connection_is_ours() {
        let dir = crate::testutil::ShortDir::new();
        let path = dir.join("peer.sock");
        let ln = UnixListener::bind(&path).expect("listen");
        let _client = UnixStream::connect(&path).expect("dial");
        let (server, _) = ln.accept().expect("accept");
        let want = u32::try_from(spectra_sys::uid()).expect("uid");
        assert_eq!(super::peer_uid(&server).expect("peer uid"), want);
    }
}
