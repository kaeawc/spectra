use std::io::Write;

use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};
use spectra_base::hostos::Kind;

use super::*;
use crate::testfs::MemFs;
use crate::updates::{LogError, Query, query_install_log};

fn central() -> TimeZone {
    TimeZone::fixed(Offset::from_seconds(-6 * 3600).expect("offset"))
}

fn at(s: &str) -> Timestamp {
    s.parse().expect("time")
}

fn gz(text: &str) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(text.as_bytes()).expect("write");
    e.finish().expect("finish")
}

#[test]
fn dpkg_actions_are_read_in_the_hosts_zone() {
    let e = parse_line("2026-11-20 08:14:03 upgrade libc6:amd64 2.35-0ubuntu3.10 2.35-0ubuntu3.11", &central()).expect("entry");
    assert_eq!(e.timestamp.instant, at("2026-11-20T14:14:03Z"));
    assert_eq!(e.timestamp.offset, Offset::from_seconds(-6 * 3600).expect("offset"));
    assert_eq!((e.process.as_str(), e.message.as_str()), ("dpkg", "upgrade libc6:amd64 2.35-0ubuntu3.10 2.35-0ubuntu3.11"));
    for action in ["install htop:amd64 <none> 3.0.5", "remove nano:amd64 6.2-1 <none>", "purge nano:amd64 6.2-1 <none>"] {
        assert!(parse_line(&format!("2026-11-20 08:14:03 {action}"), &central()).is_some(), "{action}");
    }
}

#[test]
fn dpkg_status_and_configure_steps_are_skipped() {
    for line in [
        "2026-11-20 08:14:02 startup archives unpack",
        "2026-11-20 08:14:03 status half-configured libc6:amd64 2.35-0ubuntu3.10",
        "2026-11-20 08:14:05 configure libc6:amd64 2.35-0ubuntu3.11 <none>",
        "2026-11-20 08:14:05 trigproc man-db:amd64 2.10.2-1 <none>",
        "2026-11-20 08:14 upgrade libc6:amd64 1 2",
        "",
    ] {
        assert_eq!(parse_line(line, &central()), None, "{line:?}");
    }
}

#[test]
fn dnf_subdebug_lines_keep_their_offset() {
    let e = parse_line("2026-11-20T10:00:00+0100 SUBDEBUG Upgrade: kernel-6.11.4-301.fc41.x86_64", &central()).expect("entry");
    assert_eq!(e.timestamp.instant, at("2026-11-20T09:00:00Z"));
    assert_eq!(e.timestamp.offset, Offset::from_seconds(3600).expect("offset"));
    assert_eq!((e.process.as_str(), e.message.as_str()), ("dnf", "Upgrade: kernel-6.11.4-301.fc41.x86_64"));
    let z = parse_line("2026-11-20T10:00:00Z SUBDEBUG Erase: nano-8.1-1.fc41.x86_64", &central()).expect("Z");
    assert_eq!(z.timestamp.instant, at("2026-11-20T10:00:00Z"));
    assert_eq!(parse_line("2026-11-20T10:00:00+0000 INFO --- logging initialized ---", &central()), None);
}

#[test]
fn pacman_alpm_package_lines() {
    let e = parse_line("[2026-11-20T10:00:00-0500] [ALPM] upgraded linux (6.11.3.arch1-1 -> 6.11.4.arch1-1)", &central()).expect("entry");
    assert_eq!(e.timestamp.instant, at("2026-11-20T15:00:00Z"));
    assert_eq!((e.process.as_str(), e.message.as_str()), ("pacman", "upgraded linux (6.11.3.arch1-1 -> 6.11.4.arch1-1)"));
    for line in [
        "[2026-11-20T10:00:00-0500] [ALPM] transaction started",
        "[2026-11-20T10:00:00-0500] [PACMAN] Running 'pacman -Syu'",
        "[2026-11-20 10:00] [ALPM] upgraded linux (1 -> 2)",
    ] {
        assert_eq!(parse_line(line, &central()), None, "{line}");
    }
}

#[test]
fn offsets_out_of_range_are_rejected() {
    assert_eq!(parse_offset("+2400"), None);
    assert_eq!(parse_offset("+0160"), None);
    assert_eq!(parse_offset("+05:30"), Offset::from_seconds(5 * 3600 + 30 * 60).ok());
    assert_eq!(parse_offset("-"), None);
}

#[test]
fn default_paths_list_each_managers_log_then_its_rotations() {
    let fs = MemFs::new();
    fs.dir("/var/log");
    fs.file("/var/log/dpkg.log.2.gz", "").file("/var/log/dpkg.log.1", "").file("/var/log/pacman.log", "").file("/var/log/dpkg.logx", "");
    assert_eq!(
        default_paths(&fs),
        ["/var/log/dpkg.log", "/var/log/dpkg.log.1", "/var/log/dpkg.log.2.gz", "/var/log/dnf.rpm.log", "/var/log/pacman.log"]
    );
}

#[test]
fn query_reads_linux_logs_sorted_and_windowed() {
    let fs = MemFs::new();
    fs.dir("/var/log");
    fs.file(
        "/var/log/dpkg.log",
        "2026-11-21 17:40:11 install htop:amd64 <none> 3.0.5\n2026-11-21 17:40:12 status installed htop:amd64 3.0.5\n",
    );
    fs.file("/var/log/dpkg.log.1", "2026-11-02 12:00:00 upgrade openssl:amd64 1 2\n");
    fs.file("/var/log/dpkg.log.2.gz", gz("2026-09-01 07:30:00 install curl:amd64 <none> 7.81\n"));
    let q = Query { os: Kind::Linux, since: Some(at("2026-10-24T00:00:00Z")), tz: Some(central()), ..Query::default() };
    let r = query_install_log(&fs, &q).expect("query");
    let msgs: Vec<&str> = r.entries.iter().flatten().map(|e| e.message.as_str()).collect();
    assert_eq!(msgs, ["upgrade openssl:amd64 1 2", "install htop:amd64 <none> 3.0.5"]);
    assert_eq!(r.files_read.expect("files"), ["/var/log/dpkg.log", "/var/log/dpkg.log.1", "/var/log/dpkg.log.2.gz"]);
    let q = Query { process: "pacman".into(), ..q };
    assert_eq!(query_install_log(&fs, &q).expect("query").entries, None);
}

/// Every read is refused (`EACCES`), as a log only root may read.
struct DeniedFs;

impl Fs for DeniedFs {
    fn read(&self, _: &Path) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::from_raw_os_error(13))
    }
    fn read_dir(&self, _: &Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        Ok(Vec::new())
    }
    fn metadata(&self, _: &Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        Err(std::io::Error::from_raw_os_error(13))
    }
    fn symlink_metadata(&self, p: &Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.metadata(p)
    }
    fn read_link(&self, _: &Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::Error::from_raw_os_error(13))
    }
}

#[test]
fn a_denied_linux_log_names_the_file() {
    let q = Query { os: Kind::Linux, ..Query::default() };
    assert_eq!(query_install_log(&DeniedFs, &q), Err(LogError::Denied("/var/log/dpkg.log".into())));
    let q = Query { os: Kind::Darwin, ..q };
    assert_eq!(query_install_log(&DeniedFs, &q), Err(LogError::NeedsFullDiskAccess), "macOS keeps its Full Disk Access answer");
}

#[test]
fn without_a_zone_dpkg_times_are_utc() {
    let fs = MemFs::new();
    fs.file("/var/log/dpkg.log", "2026-11-21 17:40:11 install htop:amd64 <none> 3.0.5\n");
    let r = query_install_log(&fs, &Query { os: Kind::Linux, ..Query::default() }).expect("query");
    assert_eq!(r.entries.expect("entries")[0].timestamp.instant, at("2026-11-21T17:40:11Z"));
}
