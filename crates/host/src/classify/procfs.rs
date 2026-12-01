//! Linux facts the classifier reads from procfs and `/etc` through the [`Fs`] seam: a process's
//! NUL-separated argv, its parent and controlling terminal, and the first login UID.

use std::path::Path;

use spectra_base::fs::Fs;

use super::gopath::join;
use crate::process::{argv_matches, split_cmdline};

/// `UID_MIN` when `/etc/login.defs` does not set it (shadow-utils' default).
pub const DEFAULT_UID_MIN: i64 = 1000;

const LOGIN_DEFS: &str = "/etc/login.defs";

/// The first UID `useradd` gives a login user; anything below it (and above root) is a system
/// account.
pub fn uid_min(fs: &dyn Fs) -> i64 {
    let Ok(data) = fs.read(Path::new(LOGIN_DEFS)) else { return DEFAULT_UID_MIN };
    parse_uid_min(&String::from_utf8_lossy(&data)).unwrap_or(DEFAULT_UID_MIN)
}

/// The last `UID_MIN <n>` line wins, as in shadow-utils' `getdef`.
pub fn parse_uid_min(text: &str) -> Option<i64> {
    let mut out = None;
    for line in text.lines() {
        let mut f = line.split_whitespace();
        if f.next() == Some("UID_MIN")
            && let Some(n) = f.next().and_then(|v| v.parse::<i64>().ok())
            && n > 0
        {
            out = Some(n);
        }
    }
    out
}

/// `<procfs>/<pid>/cmdline` split on NUL, when it still describes the process the listing saw
/// (`full` is argv joined by spaces); empty otherwise.
pub fn argv(fs: &dyn Fs, procfs: &str, pid: i64, full: &str) -> Vec<String> {
    if pid <= 0 {
        return Vec::new();
    }
    let Ok(data) = fs.read(Path::new(&join(&[procfs, &pid.to_string(), "cmdline"]))) else { return Vec::new() };
    if data.len() > crate::process::MAX_ARGV_BYTES {
        return Vec::new();
    }
    let argv = split_cmdline(&data);
    if argv_matches(&argv, full) { argv } else { Vec::new() }
}

/// The fields of `/proc/<pid>/stat` the daemon rule reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub comm: String,
    pub ppid: i64,
    pub tty_nr: i64,
}

/// Parses `pid (comm) state ppid pgrp session tty_nr ...`; comm may hold spaces and parens, so
/// it runs to the last `)`.
pub fn parse_stat(data: &[u8]) -> Option<Stat> {
    let s = String::from_utf8_lossy(data);
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    if close < open {
        return None;
    }
    let rest: Vec<&str> = s[close + 1..].split_whitespace().collect();
    Some(Stat { comm: s[open + 1..close].to_string(), ppid: rest.get(1)?.parse().ok()?, tty_nr: rest.get(4)?.parse().ok()? })
}

fn read_stat(fs: &dyn Fs, procfs: &str, pid: i64) -> Option<Stat> {
    parse_stat(&fs.read(Path::new(&join(&[procfs, &pid.to_string(), "stat"]))).ok()?)
}

/// A non-root system account (`0 < uid < uid_min`) running with no controlling terminal under
/// the system service manager (pid 1, or a `systemd`/`init` parent): `systemd-resolve`,
/// `dbus-daemon`, `polkitd`. An unreadable stat, or one whose parent is not the listing's (a
/// recycled pid), decides nothing.
pub fn system_daemon(fs: &dyn Fs, procfs: &str, pid: i64, ppid: i64, uid: i64, uid_min: i64) -> bool {
    if pid <= 1 || uid <= 0 || uid >= uid_min {
        return false;
    }
    let Some(st) = read_stat(fs, procfs, pid) else { return false };
    if st.tty_nr != 0 || st.ppid != ppid {
        return false;
    }
    ppid == 1 || read_stat(fs, procfs, ppid).is_some_and(|p| p.comm == "systemd" || p.comm == "init")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_fields_past_a_spaced_comm() {
        let st = parse_stat(b"812 (dbus (x) d) S 1 812 812 0 -1 4194560 ...").expect("stat");
        assert_eq!(st, Stat { comm: "dbus (x) d".into(), ppid: 1, tty_nr: 0 });
        assert_eq!(parse_stat(b"9 (bash) S 8 9 9 34816 9").map(|s| s.tty_nr), Some(34816));
        assert!(parse_stat(b"garbage").is_none());
    }

    #[test]
    fn uid_min_from_login_defs() {
        assert_eq!(parse_uid_min("# UID_MIN 5\nUID_MIN\t\t 500\nUID_MAX 60000\n"), Some(500));
        assert_eq!(parse_uid_min("UID_MIN x\n"), None);
        assert_eq!(parse_uid_min(""), None);
    }
}
