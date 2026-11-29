//! Where the daemon keeps its socket, lock, pid file and log (Go's `internal/daemon/paths.go`).

use spectra_base::env::Env;
use spectra_base::hostos::Kind;
use spectra_host::pressure::gopath;

/// The longest socket path a `sockaddr_un` holds on macOS, less its NUL (104 bytes in all).
pub const MAX_SOCKET_PATH: usize = 103;

/// The daemon's files. `log` is empty when only the runtime files matter (tests).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Paths {
    pub dir: String,
    pub socket: String,
    pub lock: String,
    pub pid: String,
    pub log: String,
}

impl Paths {
    /// The runtime files of a daemon kept in `dir`, with no log (Go's test `Paths{Dir, Socket,
    /// Lock, PID}`).
    pub fn in_dir(dir: &str) -> Paths {
        Paths {
            dir: dir.to_string(),
            socket: gopath::join(&[dir, "daemon.sock"]),
            lock: gopath::join(&[dir, "daemon.lock"]),
            pid: gopath::join(&[dir, "daemon.pid"]),
            log: String::new(),
        }
    }
}

/// Go's `DefaultPaths`: `$SPECTRA_DAEMON_DIR`, else `~/.spectra` (on Linux
/// `$XDG_RUNTIME_DIR/spectra` when that is set); the log under `~/Library/Logs/Spectra` on macOS
/// and `$XDG_STATE_HOME/spectra` (default `~/.local/state/spectra`) on Linux, unless
/// `$SPECTRA_DAEMON_LOG` names it. `home` is only asked when a path needs it. `Err` is Go's text.
pub fn default_paths(env: &dyn Env, home: &dyn Fn() -> Result<String, String>, os: Kind) -> Result<Paths, String> {
    let var = |k: &str| env.var(k).unwrap_or_default();
    let linux = os == Kind::Linux;
    let mut dir = var("SPECTRA_DAEMON_DIR");
    let mut h = String::new();
    if dir.is_empty() || !linux || var("XDG_STATE_HOME").is_empty() {
        h = home().map_err(|e| format!("daemon paths: home: {e}"))?;
    }
    if dir.is_empty() {
        dir = gopath::join(&[&h, ".spectra"]);
        if linux && !var("XDG_RUNTIME_DIR").is_empty() {
            dir = gopath::join(&[&var("XDG_RUNTIME_DIR"), "spectra"]);
        }
    }
    let mut p = Paths::in_dir(&dir);
    if p.socket.len() > MAX_SOCKET_PATH {
        return Err(format!("daemon socket path exceeds 103 bytes: {}", p.socket));
    }
    p.log = if linux {
        let mut state = var("XDG_STATE_HOME");
        if state.is_empty() {
            state = gopath::join(&[&h, ".local", "state"]);
        }
        gopath::join(&[&state, "spectra", "daemon.jsonl"])
    } else {
        gopath::join(&[&h, "Library", "Logs", "Spectra", "daemon.jsonl"])
    };
    let log = var("SPECTRA_DAEMON_LOG");
    if !log.is_empty() {
        p.log = log;
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_base::env::MapEnv;

    // Go: TestDefaultPaths.
    #[test]
    fn default_paths_follow_go() {
        let home = || Ok("/home/user".to_string());
        type Case<'a> = (Kind, &'a [(&'a str, &'a str)], &'a str, &'a str);
        let cases: &[Case] = &[
            (Kind::Darwin, &[], "/home/user/.spectra", "/home/user/Library/Logs/Spectra/daemon.jsonl"),
            (Kind::Linux, &[], "/home/user/.spectra", "/home/user/.local/state/spectra/daemon.jsonl"),
            (
                Kind::Linux,
                &[("XDG_RUNTIME_DIR", "/run/user/42"), ("XDG_STATE_HOME", "/state")],
                "/run/user/42/spectra",
                "/state/spectra/daemon.jsonl",
            ),
            (Kind::Linux, &[("SPECTRA_DAEMON_DIR", "/tmp/spd")], "/tmp/spd", "/home/user/.local/state/spectra/daemon.jsonl"),
            (Kind::Darwin, &[("SPECTRA_DAEMON_LOG", "/tmp/daemon.jsonl")], "/home/user/.spectra", "/tmp/daemon.jsonl"),
        ];
        for &(os, env, dir, log) in cases {
            let p = default_paths(&MapEnv::new(env.iter().copied()), &home, os).expect("paths");
            assert_eq!((p.dir.as_str(), p.log.as_str()), (dir, log), "{os:?} {env:?}");
            assert_eq!(p.socket, format!("{dir}/daemon.sock"));
        }
        let long = format!("/tmp/{}", "x".repeat(100));
        let err = default_paths(&MapEnv::new([("SPECTRA_DAEMON_DIR", long.as_str())]), &home, Kind::Darwin).expect_err("long");
        assert!(err.starts_with("daemon socket path exceeds 103 bytes: /tmp/x"), "{err}");
    }

    #[test]
    fn home_is_needed_only_when_a_path_uses_it() {
        let no_home = || Err("$HOME is not defined".to_string());
        let env = MapEnv::new([("SPECTRA_DAEMON_DIR", "/d"), ("XDG_STATE_HOME", "/s")]);
        assert_eq!(default_paths(&env, &no_home, Kind::Linux).expect("linux").log, "/s/spectra/daemon.jsonl");
        assert_eq!(default_paths(&env, &no_home, Kind::Darwin).expect_err("darwin"), "daemon paths: home: $HOME is not defined");
    }
}
