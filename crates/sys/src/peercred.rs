//! The daemon's process-level calls: kernel-authenticated Unix-socket peers (Go's
//! `internal/peercred`), the session a detached daemon starts in (Go's
//! `SysProcAttr{Setsid: true}`), and the signal `spectra daemon stop` sends (Go's
//! `os.Process.Signal`).

use std::io;
use std::os::fd::RawFd;

/// The uid of the process at the other end of the connected Unix socket `fd`, as the kernel
/// recorded it at `connect` (`getpeereid` on macOS, `SO_PEERCRED` on Linux). The peer cannot
/// forge it.
#[cfg(target_os = "macos")]
pub fn peer_uid(fd: RawFd) -> io::Result<u32> {
    let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
    // SAFETY: getpeereid only writes the two ids through the valid, writable pointers; a bad fd
    // is reported as an error, not undefined behaviour.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

/// See the macOS variant.
#[cfg(target_os = "linux")]
pub fn peer_uid(fd: RawFd) -> io::Result<u32> {
    // SAFETY: an all-zero ucred is a valid out-parameter.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>()).unwrap_or(0);
    // SAFETY: `cred` is a writable ucred and `len` holds its size, as SO_PEERCRED requires; a bad
    // fd is reported as an error.
    let rc = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

/// See the macOS variant; other Unixes are not supported (Go's `peercred.ErrUnsupported`).
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn peer_uid(_fd: RawFd) -> io::Result<u32> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "peercred: unsupported platform"))
}

/// The pid of the process at the other end of the connected Unix socket `fd`, as the kernel
/// recorded it at `connect` (`SO_PEERCRED`) and translated into this process's pid namespace.
/// Zero means the peer lives in a namespace this process cannot see.
#[cfg(target_os = "linux")]
pub fn peer_pid(fd: RawFd) -> io::Result<u32> {
    // SAFETY: an all-zero ucred is a valid out-parameter.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>()).unwrap_or(0);
    // SAFETY: `cred` is a writable ucred and `len` holds its size, as SO_PEERCRED requires; a bad
    // fd is reported as an error.
    let rc = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u32::try_from(cred.pid).unwrap_or(0))
}

/// Linux only: elsewhere there are no pid namespaces to translate across, so the daemon's own
/// `getpid` is already the pid its clients see.
#[cfg(not(target_os = "linux"))]
pub fn peer_pid(_fd: RawFd) -> io::Result<u32> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "peercred: peer pid unsupported"))
}

/// Whether the peer of the connected stream socket `fd` has hung up, checked without waiting
/// and without consuming anything: a pending request stays queued for the next read. A reset
/// connection counts as hung up.
pub fn peer_closed(fd: RawFd) -> io::Result<bool> {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: one initialised pollfd and a count of 1; a zero timeout never blocks.
    let n = unsafe { libc::poll(&mut pfd, 1, 0) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted { Ok(false) } else { Err(e) };
    }
    if n == 0 {
        return Ok(false);
    }
    if pfd.revents & libc::POLLNVAL != 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    let mut b = 0u8;
    // SAFETY: a one-byte buffer this frame owns; MSG_PEEK leaves the data in the socket.
    let r = unsafe { libc::recv(fd, (&raw mut b).cast::<libc::c_void>(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
    if r >= 0 {
        return Ok(r == 0);
    }
    let e = io::Error::last_os_error();
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(false),
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected => Ok(true),
        _ => Err(e),
    }
}

/// Makes the child `cmd` spawns start a new session (`setsid`) before it execs, so it has no
/// controlling terminal and outlives the shell that started it (Go's `Setsid: true`).
pub fn new_session_on_spawn(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the hook runs in the forked child before exec and only calls setsid, which is
    // async-signal-safe and touches no memory of the parent.
    unsafe {
        cmd.pre_exec(|| if libc::setsid() < 0 { Err(io::Error::last_os_error()) } else { Ok(()) });
    }
}

/// `SIGTERM`, what `spectra daemon stop` sends a daemon that does not answer on its socket.
pub const SIGTERM: i32 = libc::SIGTERM;

/// Sends `sig` to `pid` (`kill(2)`); signal 0 only checks that the process exists and may be
/// signalled. A pid that does not fit the platform's `pid_t`, or is not positive, is refused
/// rather than reinterpreted (0 and negative pids address process groups).
pub fn kill(pid: i64, sig: i32) -> io::Result<()> {
    let pid = libc::pid_t::try_from(pid).ok().filter(|p| *p > 0).ok_or_else(|| io::Error::from_raw_os_error(libc::ESRCH))?;
    // SAFETY: kill has no memory preconditions; the pid is positive, so it names one process.
    if unsafe { libc::kill(pid, sig) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn peer_closed_sees_a_hang_up_but_not_pending_data() {
        use std::io::{Read, Write};
        let (mut a, b) = UnixStream::pair().expect("pair");
        assert!(!super::peer_closed(a.as_raw_fd()).expect("open"), "an idle peer is connected");
        (&b).write_all(b"x").expect("write");
        assert!(!super::peer_closed(a.as_raw_fd()).expect("data"), "pending data is not a hang-up");
        let mut one = [0u8; 1];
        a.read_exact(&mut one).expect("the peeked byte is still there");
        drop(b);
        assert!(super::peer_closed(a.as_raw_fd()).expect("closed"), "a closed peer is hung up");
    }

    // Go: TestPeerUID, over a socket pair instead of a listener in /tmp.
    #[test]
    fn peer_uid_is_this_process_uid() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        let want = u32::try_from(super::super::uid()).expect("uid fits u32");
        assert_eq!(super::peer_uid(a.as_raw_fd()).expect("peer uid"), want);
        assert_eq!(super::peer_uid(b.as_raw_fd()).expect("peer uid"), want);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_pid_is_this_process_pid() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        assert_eq!(super::peer_pid(a.as_raw_fd()).expect("peer pid"), std::process::id());
        assert_eq!(super::peer_pid(b.as_raw_fd()).expect("peer pid"), std::process::id());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn peer_pid_is_unsupported_off_linux() {
        let (a, _b) = UnixStream::pair().expect("socketpair");
        assert_eq!(super::peer_pid(a.as_raw_fd()).expect_err("unsupported").kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn kill_checks_a_process_without_signalling_it() {
        super::kill(i64::from(std::process::id()), 0).expect("this process exists");
        assert!(super::kill(0, 0).is_err(), "pid 0 addresses a process group");
        assert!(super::kill(-1, 0).is_err(), "pid -1 addresses every process");
        assert!(super::kill(i64::MAX, 0).is_err());
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // reason: test needs a real non-socket fd
    fn peer_uid_of_a_non_socket_fails() {
        let f = std::fs::File::open("/dev/null").expect("open /dev/null");
        assert!(super::peer_uid(f.as_raw_fd()).is_err());
    }
}
