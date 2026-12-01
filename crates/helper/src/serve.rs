//! `spectra-helper`'s process (Go's `cmd/spectra-helper`): argument handling that never touches
//! the socket for `--help` or a typo, the stale-socket check, the root:`_spectra` 0660 socket,
//! and serving until SIGINT or SIGTERM.

use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use spectra_base::hostos::Kind;
use spectra_host::goerr;

use crate::dispatcher::Dispatcher;
use crate::launchd::fs::{MODE_SOCKET, go_mode};

/// The canonical socket path.
pub const SOCK_PATH: &str = "/var/run/spectra-helper.sock";

/// The helper's usage text.
pub const USAGE: &str = "usage: spectra-helper [--version | --help]

Runs the Spectra privileged helper. It must run as root and is normally
started by launchd or systemd with no arguments.

  --version, version   print the helper version and exit
  -h, --help, help     print this help and exit
";

/// The group that owns the socket: macOS uses the underscore-prefixed service-account
/// convention; Linux does not.
pub fn helper_group(os: Kind) -> &'static str {
    if os.resolve() == Kind::Linux { "spectra" } else { "_spectra" }
}

/// Go's `dispatchArgs`: arguments are checked before `serve` is reached, so `--help`, a typo or
/// any unexpected argument never touches the live socket.
pub fn dispatch_args(args: &[String], version: &str, stdout: &mut dyn Write, stderr: &mut dyn Write, serve: impl FnOnce() -> i32) -> i32 {
    let one = |words: &[&str]| args.len() == 1 && words.contains(&args[0].as_str());
    if args.is_empty() {
        return serve();
    }
    if one(&["--version", "version"]) {
        let _ = writeln!(stdout, "{version}");
        return 0;
    }
    if one(&["-h", "--help", "help"]) {
        let _ = write!(stdout, "{USAGE}");
        return 0;
    }
    let quoted: Vec<String> = args.iter().map(|a| goerr::quote(a)).collect();
    let _ = writeln!(stderr, "spectra-helper: unexpected arguments [{}]", quoted.join(" "));
    let _ = write!(stderr, "{USAGE}");
    2
}

/// Go's `FileMode.String()`.
pub fn mode_string(mode: u32) -> String {
    let mut s = String::new();
    for (i, c) in "dalTLDpSugct?".chars().enumerate() {
        if mode & (1 << (31 - i)) != 0 {
            s.push(c);
        }
    }
    if s.is_empty() {
        s.push('-');
    }
    for (i, c) in "rwxrwxrwx".chars().enumerate() {
        s.push(if mode & (1 << (8 - i)) != 0 { c } else { '-' });
    }
    s
}

/// Go's `clearStaleSocket`: removes `path` only when it is a Unix socket nothing accepts
/// connections on (left by a crashed helper). It refuses to start over a live helper and never
/// removes anything that is not a socket.
#[allow(clippy::disallowed_methods)] // the helper's own socket path
pub fn clear_stale_socket(path: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let m = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("stat {path}: {}", goerr::path_error("lstat", path, &e))),
        Ok(m) => m,
    };
    let mode = go_mode(m.mode());
    if mode & MODE_SOCKET == 0 {
        return Err(format!("refusing to replace {path}: exists and is not a socket (mode {})", mode_string(mode)));
    }
    match UnixStream::connect(path) {
        Ok(_) => return Err(format!("another spectra-helper is already listening on {path}")),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
        Err(e) => return Err(format!("probe existing socket {path}: dial unix {path}: connect: {}", goerr::errno_text(&e))),
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("remove stale socket {path}: {}", goerr::path_error("remove", path, &e)))
        }
        _ => Ok(()),
    }
}

/// The real group database.
pub fn lookup_group(name: &str) -> Result<String, String> {
    match spectra_sys::passwd::lookup_group_gid(name) {
        Ok(Some(gid)) => Ok(gid.to_string()),
        Ok(None) => Err(format!("group: unknown group {name}")),
        Err(e) => Err(goerr::errno_text(&e)),
    }
}

/// Go's `groupID`.
/// `lookup` returns a group's gid as text (Go's `user.LookupGroup(name).Gid`).
pub fn group_id(name: &str, lookup: &dyn Fn(&str) -> Result<String, String>) -> Result<u32, String> {
    let gid = lookup(name).map_err(|e| format!("lookup group {name}: {e}"))?;
    match goerr::parse_int(&gid) {
        Ok(n) => u32::try_from(n).map_err(|_| {
            format!("parse group {name} gid {}: strconv.Atoi: parsing {}: value out of range", goerr::quote(&gid), goerr::quote(&gid))
        }),
        Err(e) => {
            Err(format!("parse group {name} gid {}: {}", goerr::quote(&gid), e.to_string().replace("strconv.ParseInt", "strconv.Atoi")))
        }
    }
}

/// Go's `secureSocket`: root:`group`, mode 0660.
pub fn secure_socket(
    path: &str,
    group: &str,
    lookup: &dyn Fn(&str) -> Result<String, String>,
    chown: &dyn Fn(&str, u32, u32) -> Result<(), String>,
    chmod: &dyn Fn(&str, u32) -> Result<(), String>,
) -> Result<(), String> {
    let gid = group_id(group, lookup)?;
    chown(path, 0, gid).map_err(|e| format!("chown root:{group}: {e}"))?;
    // 0660: root and the group's members only.
    chmod(path, 0o660).map_err(|e| format!("chmod 0660: {e}"))
}

fn os_chown(path: &str, uid: u32, gid: u32) -> Result<(), String> {
    std::os::unix::fs::chown(path, Some(uid), Some(gid)).map_err(|e| goerr::path_error("chown", path, &e))
}

fn os_chmod(path: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| goerr::path_error("chmod", path, &e))
}

/// Go's `run`: listens on `sock_path` and serves until SIGINT or SIGTERM. The signals are
/// blocked here, before any thread starts, and taken by a waiter thread that stops the accept
/// loop.
pub fn run(version: &str, sock_path: &str, stderr: &mut dyn Write) -> i32 {
    let signals = match spectra_sys::term::TerminationSignals::block() {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(stderr, "spectra-helper: signals: {}", goerr::errno_text(&e));
            return 1;
        }
    };
    let dir = spectra_macos::detect::gopath::dir(sock_path);
    // /var/run must stay traversable so the socket's group permission is what matters.
    if let Err(e) = std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o755).create(&dir) {
        let _ = writeln!(stderr, "spectra-helper: mkdir: {}", goerr::path_error("mkdir", &dir, &e));
        return 1;
    }
    if let Err(e) = clear_stale_socket(sock_path) {
        let _ = writeln!(stderr, "spectra-helper: {e}");
        return 1;
    }
    let ln = match UnixListener::bind(sock_path) {
        Ok(ln) => ln,
        Err(e) => {
            let _ = writeln!(stderr, "spectra-helper: listen: listen unix {sock_path}: bind: {}", goerr::errno_text(&e));
            return 1;
        }
    };
    let group = helper_group(Kind::current());
    if let Err(e) = secure_socket(sock_path, group, &lookup_group, &os_chown, &os_chmod) {
        drop(ln);
        let _ = std::fs::remove_file(sock_path);
        let _ = writeln!(stderr, "spectra-helper: secure socket: {e}");
        return 1;
    }
    let d = Arc::new(Dispatcher::new());
    d.set_audit_writer(Box::new(std::io::stderr()));
    d.set_rate_limit(120, Duration::from_secs(60));
    crate::methods::register_all(&d);
    let _ = writeln!(stderr, "spectra-helper {version}: listening on {sock_path}");

    let stop = Arc::new(AtomicBool::new(false));
    let (waker, path) = (Arc::clone(&stop), sock_path.to_string());
    std::thread::spawn(move || {
        let _ = signals.wait();
        waker.store(true, Ordering::SeqCst);
        // Wake the blocked accept.
        let _ = UnixStream::connect(&path);
    });
    let res = d.serve_listener(&ln, &stop);
    // Stop long-running methods, and the eslogger children they own, before the helper exits.
    d.cancel_running(Duration::from_secs(3));
    drop(ln);
    let _ = std::fs::remove_file(sock_path);
    match res {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(stderr, "spectra-helper: accept unix {sock_path}: {}", goerr::errno_text(&e));
            1
        }
    }
}

#[cfg(test)]
mod tests;
