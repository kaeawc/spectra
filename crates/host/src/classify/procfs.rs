//! Linux facts the classifier reads from procfs and `/etc` through the [`Fs`] seam: a process's
//! NUL-separated argv, its parent and controlling terminal, and the first login UID.

use std::path::Path;

use spectra_base::fs::Fs;
use spectra_base::gojson::GoTime;

use super::gopath::join;
use crate::process::{LINUX_CLK_TCK, argv_matches, parse_btime, split_cmdline};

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
    /// Field 22, clock ticks after boot; `None` on a short line.
    pub start_ticks: Option<i64>,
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
    Some(Stat {
        comm: s[open + 1..close].to_string(),
        ppid: rest.get(1)?.parse().ok()?,
        tty_nr: rest.get(4)?.parse().ok()?,
        start_ticks: rest.get(19).and_then(|v| v.parse().ok()),
    })
}

fn read_stat(fs: &dyn Fs, procfs: &str, pid: i64) -> Option<Stat> {
    parse_stat(&fs.read(Path::new(&join(&[procfs, &pid.to_string(), "stat"]))).ok()?)
}

/// The listed process [`system_daemon`] checks: its stat must still describe it.
#[derive(Clone, Copy, Debug)]
pub struct Listed<'a> {
    pub pid: i64,
    pub uid: i64,
    /// comm, as the listing saw it.
    pub command: &'a str,
    /// The listing's start time; zero when unknown, which skips the start-time check.
    pub start_time: &'a GoTime,
}

/// A non-root system account (`0 < uid < uid_min`) running with no controlling terminal under
/// the system service manager (pid 1, or a `systemd`/`init` parent): `systemd-resolve`,
/// `dbus-daemon`, `polkitd`. The parent comes from the stat read here, and a stat that no
/// longer describes the listed process (pid reuse: another comm or start time) or cannot be
/// read decides nothing.
pub fn system_daemon(fs: &dyn Fs, procfs: &str, p: Listed<'_>, uid_min: i64) -> bool {
    if p.pid <= 1 || p.uid <= 0 || p.uid >= uid_min {
        return false;
    }
    let Some(st) = read_stat(fs, procfs, p.pid) else { return false };
    if st.tty_nr != 0 || !same_process(fs, procfs, &st, p) {
        return false;
    }
    st.ppid == 1 || read_stat(fs, procfs, st.ppid).is_some_and(|q| q.comm == "systemd" || q.comm == "init")
}

/// The kernel keeps 15 bytes of comm (`TASK_COMM_LEN` - 1).
const COMM_LEN: usize = 15;

fn same_process(fs: &dyn Fs, procfs: &str, st: &Stat, p: Listed<'_>) -> bool {
    let mut cut = p.command.len().min(COMM_LEN);
    while !p.command.is_char_boundary(cut) {
        cut -= 1;
    }
    if st.comm != p.command && st.comm != p.command[..cut] {
        return false;
    }
    if p.start_time.is_zero() {
        return true;
    }
    let Some(ticks) = st.start_ticks.filter(|t| *t > 0) else { return false };
    let Ok(data) = fs.read(Path::new(&join(&[procfs, "stat"]))) else { return false };
    let Some(btime) = parse_btime(&data) else { return false };
    let start_ns = i128::from(btime) * 1_000_000_000 + i128::from(ticks) * 1_000_000_000 / i128::from(LINUX_CLK_TCK);
    // Listed start times derive from the same btime but may be a second off after a clock step.
    (start_ns - p.start_time.instant.as_nanosecond()).abs() <= 1_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_fields_past_a_spaced_comm() {
        let st = parse_stat(b"812 (dbus (x) d) S 1 812 812 0 -1 4194560 ...").expect("stat");
        assert_eq!(st, Stat { comm: "dbus (x) d".into(), ppid: 1, tty_nr: 0, start_ticks: None });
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
