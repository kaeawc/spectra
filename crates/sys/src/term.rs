//! Waiting for SIGINT or SIGTERM on a thread of its own, for the privileged helper's serve loop
//! (Go's `signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)`).

use std::io;

/// SIGINT and SIGTERM, blocked so they stay pending until [`TerminationSignals::wait`] takes one.
#[derive(Clone, Copy)]
pub struct TerminationSignals {
    set: libc::sigset_t,
}

impl TerminationSignals {
    /// Blocks SIGINT and SIGTERM in the calling thread. Threads it starts afterwards inherit the
    /// mask, so call this before starting any: then neither signal ends the process, and
    /// [`TerminationSignals::wait`] on any thread receives it.
    pub fn block() -> io::Result<TerminationSignals> {
        // SAFETY: an all-zero sigset_t is valid storage for sigemptyset to initialize.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: `set` is valid and writable; the signal numbers are valid.
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGINT);
            libc::sigaddset(&mut set, libc::SIGTERM);
        }
        // SAFETY: `set` is initialized; a null old-set pointer is allowed.
        let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(TerminationSignals { set })
    }

    /// Waits until SIGINT or SIGTERM is pending, takes it and returns its number.
    pub fn wait(&self) -> io::Result<i32> {
        let mut sig: libc::c_int = 0;
        // SAFETY: `self.set` is an initialized set and `sig` is writable.
        let rc = unsafe { libc::sigwait(&self.set, &mut sig) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(sig)
    }
}

/// `O_NOFOLLOW`: an open that fails on a final symlink.
pub const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
/// `O_NONBLOCK`: opening a FIFO returns at once instead of waiting for a writer.
pub const O_NONBLOCK: i32 = libc::O_NONBLOCK;
/// `O_DIRECTORY`: an open that fails unless the path is a directory.
pub const O_DIRECTORY: i32 = libc::O_DIRECTORY;
