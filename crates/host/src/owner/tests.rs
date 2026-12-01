//! Ports of Go's `owner_test.go`, `procfs_test.go` and `under_test.go`, over an in-memory
//! filesystem.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, match_exact, match_prefix};

use super::net::{lsof_name_spellings, lsof_path_holders, lsof_port_holders, parse_lsof_f, parse_ss};
use super::procfs::{parse_unix_line, proc_path_holders, unix_socket_links};
use super::*;

const SOCKET: u32 = 0o140000;

/// Go's `fakeFS`: what exists, which paths share an inode, directory listings, links, files and
/// denials.
#[derive(Clone, Default)]
struct FakeFs {
    exist: BTreeSet<String>,
    /// Inode identity for `metadata`, overriding `exist`.
    ids: BTreeMap<String, String>,
    eval: BTreeMap<String, String>,
    dirs: BTreeMap<String, Vec<String>>,
    links: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
    deny: BTreeSet<String>,
    /// `metadata` mode for `ids` entries.
    modes: BTreeMap<String, u32>,
    /// Existing paths are directories (Go's `dirFS`).
    all_dirs: bool,
}

fn strs<'a>(it: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    it.into_iter().map(String::from).collect()
}

fn map<'a>(it: impl IntoIterator<Item = (&'a str, &'a str)>) -> BTreeMap<String, String> {
    it.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn dirs<'a>(it: impl IntoIterator<Item = (&'a str, Vec<&'a str>)>) -> BTreeMap<String, Vec<String>> {
    it.into_iter().map(|(k, v)| (k.to_string(), v.into_iter().map(String::from).collect())).collect()
}

fn not_found() -> io::Error {
    io::Error::from(io::ErrorKind::NotFound)
}

fn denied() -> io::Error {
    io::Error::from(io::ErrorKind::PermissionDenied)
}

/// A stable nonzero inode per identity string.
fn ino(id: &str) -> u64 {
    id.bytes().fold(1469598103934665603u64, |h, b| (h ^ u64::from(b)).wrapping_mul(1099511628211)) | 1
}

impl FakeFs {
    fn key(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    fn info(&self, id: &str, mode: u32) -> FileInfo {
        let file_type = if self.all_dirs { FileType::Dir } else { FileType::File };
        FileInfo { file_type, len: 0, mode, modified: None, dev: 1, ino: ino(id), ctime: None, uid: 0, nlink: 1, blocks: 0 }
    }
}

impl Fs for FakeFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.files.get(&Self::key(path)).map(|s| s.clone().into_bytes()).ok_or_else(not_found)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let k = Self::key(path);
        if self.deny.contains(&k) {
            return Err(denied());
        }
        let names = self.dirs.get(&k).ok_or_else(not_found)?;
        Ok(names.iter().map(|n| DirEntry { name: n.clone(), file_type: FileType::Dir }).collect())
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        let k = Self::key(path);
        if let Some(id) = self.ids.get(&k) {
            return Ok(self.info(id, self.modes.get(&k).copied().unwrap_or(0)));
        }
        if self.exist.contains(&k) {
            return Ok(self.info(&k, 0));
        }
        Err(not_found())
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        self.metadata(path)
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        let k = Self::key(path);
        if self.deny.contains(&k) {
            return Err(denied());
        }
        self.links.get(&k).map(PathBuf::from).ok_or_else(not_found)
    }
}

fn proc_tree() -> FakeFs {
    FakeFs {
        exist: strs(["/nothing", "/srv/data/db.sqlite", "/var/run/app.sock"]),
        eval: map([("/var/run/app.sock", "/run/app.sock")]),
        // The path was recreated: fd 3 (deleted) is an older inode, and pid 40 holds the live file
        // through another hard link.
        ids: map([
            ("/srv/data/db.sqlite", "ino-live"),
            ("/proc/20/fd/5", "ino-live"),
            ("/proc/30/fd/3", "ino-old"),
            ("/srv/data/hardlink.sqlite", "ino-live"),
            ("/proc/40/fd/7", "ino-live"),
        ]),
        dirs: dirs([
            ("/proc", vec!["1", "20", "30", "40", "self", "cpuinfo"]),
            ("/proc/20/fd", vec!["0", "5"]),
            ("/proc/30/fd", vec!["3", "4"]),
            ("/proc/40/fd", vec!["7"]),
        ]),
        links: map([
            ("/proc/30/fd/4", "socket:[777]"),
            ("/proc/40/fd/7", "/srv/data/hardlink.sqlite"),
            ("/proc/20/cwd", "/srv/data"),
            ("/proc/20/exe", "/usr/bin/app"),
            ("/proc/20/fd/5", "/srv/data/db.sqlite"),
            ("/proc/30/fd/3", "/srv/data/db.sqlite (deleted)"),
            ("/proc/30/exe", "/srv/data/db.sqlite"),
        ]),
        files: map([
            ("/proc/20/fdinfo/5", "pos:\t0\nflags:\t0100002\nmnt_id:\t1\n"),
            ("/proc/30/fdinfo/3", "flags:\t02000000\n"),
            ("/proc/40/fdinfo/7", "flags:\t0100001\n"),
            (
                "/proc/net/unix",
                "Num       RefCount Protocol Flags    Type St Inode Path\n\
                 0000: 00000002 00000000 00010000 0001 01 777 /run/app.sock\n\
                 0001: 00000003 00000000 00000000 0001 03 778 /run/other.sock\n\
                 0003: 00000002 00000000 00010000 0001 01 780 /tmp/my app/service.sock\n\
                 0002: 00000002 00000000 00010000 0001 01 779\n",
            ),
        ]),
        deny: strs(["/proc/1/fd"]),
        ..FakeFs::default()
    }
}

fn paths(p: &[&str]) -> Vec<String> {
    p.iter().map(|s| s.to_string()).collect()
}

fn holder(pid: i64, hold: &str, mode: &str, detail: &str) -> Holder {
    Holder { pid, hold: hold.into(), mode: mode.into(), detail: detail.into(), ..Holder::default() }
}

fn ok(stdout: &str) -> Output {
    Output { stdout: stdout.as_bytes().to_vec(), ..Output::default() }
}

fn fail(code: i32, stderr: &str) -> Output {
    Output { exit_code: code, stderr: stderr.as_bytes().to_vec(), ..Output::default() }
}

fn t0() -> GoTime {
    GoTime::utc("2026-01-02T03:04:05Z".parse::<Timestamp>().expect("ts"))
}

fn info(pid: i64, ppid: i64, command: &str, user: &str, exe: &str, start: GoTime) -> Info {
    Info { pid, ppid, command: command.into(), user: user.into(), executable_path: exe.into(), start_time: start, ..Info::default() }
}

fn fake_procs() -> Vec<Info> {
    vec![
        info(1, 0, "systemd", "root", "", GoTime::zero()),
        info(10, 1, "sshd", "root", "", GoTime::zero()),
        info(20, 10, "app", "jason", "/usr/bin/app", t0()),
        info(30, 20, "worker", "jason", "", GoTime::zero()),
    ]
}

/// Everything a [`Finder`] borrows, owned by the test.
struct Rig {
    os: Kind,
    runner: FakeRunner,
    fs: FakeFs,
    is_root: bool,
    uid: i64,
    self_pid: i64,
    exclude_pid: i64,
    procs: Vec<Info>,
}

impl Rig {
    fn new(os: Kind, fs: FakeFs) -> Rig {
        Rig { os, runner: FakeRunner::new(), fs, is_root: false, uid: 0, self_pid: 0, exclude_pid: 0, procs: fake_procs() }
    }

    fn root(mut self) -> Rig {
        self.is_root = true;
        self
    }

    fn with<R>(&self, f: impl FnOnce(&Finder<'_>) -> R) -> R {
        let procs = || self.procs.clone();
        let eval = |p: &str| Ok(self.fs.eval.get(p).cloned().unwrap_or_else(|| p.to_string()));
        let finder = Finder {
            os: self.os,
            runner: &self.runner,
            fs: &self.fs,
            proc_fs: "",
            is_root: self.is_root,
            uid: self.uid,
            self_pid: self.self_pid,
            exclude_pid: self.exclude_pid,
            eval_symlinks: &eval,
            procs: &procs,
            deadline: None,
        };
        f(&finder)
    }

    fn find(&self, t: &Target) -> std::result::Result<Report, Error> {
        self.with(|f| f.find(t))
    }
}

fn target(kind: TargetKind, raw: &str) -> Target {
    Target { kind, raw: raw.into(), ..Target::default() }
}

fn path_target(p: &str) -> Target {
    Target { path: p.into(), ..target(TargetKind::Path, p) }
}

fn port_target(raw: &str, port: i64) -> Target {
    Target { port, ..target(TargetKind::Port, raw) }
}

fn pid_target(pid: i64) -> Target {
    Target { pid, ..target(TargetKind::Pid, &pid.to_string()) }
}

// Go: TestParseTarget.
#[test]
fn parse_target_table() {
    let cases: Vec<(&str, Option<Target>)> = vec![
        (":8080", Some(port_target(":8080", 8080))),
        ("tcp:8080", Some(Target { proto: "tcp".into(), ..port_target("tcp:8080", 8080) })),
        ("UDP:53", Some(Target { proto: "udp".into(), ..port_target("UDP:53", 53) })),
        ("/var/log/x.log", Some(path_target("/var/log/x.log"))),
        ("./a/../b.txt", Some(Target { path: "/work/b.txt".into(), ..target(TargetKind::Path, "./a/../b.txt") })),
        ("1234", Some(pid_target(1234))),
        ("garbage", None),
        ("", None),
        ("0", None),
        (":0", None),
        (":65536", None),
        ("tcp:abc", None),
    ];
    for (input, want) in cases {
        assert_eq!(parse_target(input, "/work").ok(), want, "{input:?}");
    }
    assert_eq!(parse_target("0", "/").expect_err("pid 0").0, "invalid pid \"0\"");
    assert_eq!(parse_target(":65536", "/").expect_err("port").0, "invalid port in \":65536\" (want 1-65535)");
    assert_eq!(parse_target("x", "/").expect_err("junk").0, "unrecognised target \"x\" (want :PORT, tcp:PORT, udp:PORT, a path, or a pid)");
    assert_eq!(parse_target("  7  ", "/").expect("trimmed").raw, "7");
}

fn listen(pid: i64, user: &str, cmd: &str, hold: &str, detail: &str) -> Holder {
    Holder { pid, user: user.into(), command: cmd.into(), hold: hold.into(), detail: detail.into(), ..Holder::default() }
}

// Go: TestParseLsofPorts.
#[test]
fn parse_lsof_ports() {
    let out = "p100\ncnode\nLjason\nf20\ntIPv4\nPTCP\nn*:8080\nTST=LISTEN\nTQR=0\n\
               p200\ncchrome\nLjason\nf30\ntIPv4\nPTCP\nn127.0.0.1:5555->127.0.0.1:8080\nTST=ESTABLISHED\n\
               f31\ntIPv4\nPTCP\nn127.0.0.1:8080->127.0.0.1:5556\nTST=ESTABLISHED\n";
    let got = lsof_port_holders(&parse_lsof_f(out.as_bytes()), 8080);
    assert_eq!(
        got,
        vec![
            listen(100, "jason", "node", HOLD_LISTEN, "tcp *:8080"),
            listen(200, "jason", "chrome", HOLD_CONNECTED, "tcp 127.0.0.1:8080->127.0.0.1:5556"),
        ]
    );
}

// Go: TestParseLsofUDP.
#[test]
fn parse_lsof_udp() {
    let got = lsof_port_holders(&parse_lsof_f(b"p9\ncmdns\nLroot\nf5\ntIPv6\nPUDP\nn[::1]:53\n"), 53);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].hold, HOLD_LISTEN);
}

// Go: TestParseLsofPath.
#[test]
fn parse_lsof_path() {
    // Mixes target records with other files on the same volume, as lsof does for a mount point.
    let out = "p7\ncvim\nLjason\nfcwd\na \ntDIR\nn/tmp\nftxt\na \ntREG\nn/tmp\nf3w\na\ntREG\nn/tmp/x\n\
               f4u\nau\ntREG\nn/tmp/x\nfrtd\ntDIR\nn/\nf5r\nar\ntREG\nn/tmp/other\n\
               p8\ncsh\nLjason\nfcwd\ntDIR\nn/tmp/elsewhere\nf9r\nar\ntREG\nn/private/tmp/x\n";
    let got = lsof_path_holders(&parse_lsof_f(out.as_bytes()), &paths(&["/tmp", "/tmp/x"]));
    let vim = |hold: &str, mode: &str, detail: &str| Holder {
        pid: 7,
        user: "jason".into(),
        command: "vim".into(),
        hold: hold.into(),
        mode: mode.into(),
        detail: detail.into(),
        ..Holder::default()
    };
    assert_eq!(got, vec![vim(HOLD_CWD, "", ""), vim(HOLD_TXT, "", "txt"), vim(HOLD_FD, "", "fd 3"), vim(HOLD_FD, "rw", "fd 4")]);
}

// Go: TestParseSS.
#[test]
fn parse_ss_table() {
    let out = "tcp LISTEN 0 511 0.0.0.0:8080 0.0.0.0:* users:((\"nginx\",pid=10,fd=6),(\"nginx\",pid=11,fd=6))\n\
               tcp LISTEN 0 511 [::]:8080 [::]:* users:((\"nginx\",pid=10,fd=7))\n\
               tcp ESTAB 0 0 10.0.0.2:8080 10.0.0.9:4444 users:((\"nginx\",pid=11,fd=9))\n\
               tcp LISTEN 0 4096 127.0.0.1:9090 0.0.0.0:*\n\
               tcp LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:*\n\
               udp UNCONN 0 0 *:53 *:*\n";
    let (got, hidden) = parse_ss(out.as_bytes(), "tcp", 8080);
    assert!(hidden, "the line without users is hidden");
    assert_eq!(got.len(), 4, "{got:?}");
    assert_eq!((got[0].pid, got[1].pid, got[0].command.as_str(), got[0].hold.as_str()), (10, 11, "nginx", HOLD_LISTEN));
    assert_eq!(got[2].detail, "tcp [::]:8080 fd 7");
    assert_eq!((got[3].hold.as_str(), got[3].detail.as_str()), (HOLD_CONNECTED, "tcp 10.0.0.2:8080->10.0.0.9:4444 fd 9"));
    assert!(parse_ss(out.as_bytes(), "udp", 53).0.is_empty(), "udp without users yields no holders");
}

// Go: TestProcPathHolders.
#[test]
fn proc_path_holders_scan() {
    let (got, denied, _) = proc_path_holders(&proc_tree(), "/proc", &paths(&["/srv/data/db.sqlite"]));
    assert!(denied, "pid 1 fd dir is permission denied");
    assert_eq!(got, vec![holder(20, HOLD_FD, "rw", "fd 5"), holder(30, HOLD_TXT, "", "exe"), holder(40, HOLD_FD, "w", "fd 7")]);
    let (got, _, _) = proc_path_holders(&proc_tree(), "/proc", &paths(&["/srv/data"]));
    assert_eq!((got.len(), got[0].hold.as_str(), got[0].pid), (1, HOLD_CWD, 20));
}

// Go: TestParentChainAndEnrich.
#[test]
fn parent_chain_and_enrich() {
    let rig = Rig::new(Kind::Linux, proc_tree()).root();
    let res = rig.find(&pid_target(30)).expect("find");
    assert_eq!(res.holders.len(), 1);
    let h = &res.holders[0];
    let chain =
        vec![Link { pid: 20, command: "app".into() }, Link { pid: 10, command: "sshd".into() }, Link { pid: 1, command: "systemd".into() }];
    assert_eq!((h.user.as_str(), h.command.as_str(), &h.chain), ("jason", "worker", &chain));
    assert_eq!(h.executable, "/srv/data/db.sqlite", "exe comes from /proc/30/exe");
    let res = rig.find(&pid_target(20)).expect("find");
    assert_eq!((res.holders[0].executable.as_str(), res.holders[0].started), ("/usr/bin/app", t0()));
    assert!(rig.find(&pid_target(999)).expect("find").holders.is_empty(), "a missing pid has no holders");
}

// Go: TestParentChainCycle.
#[test]
fn parent_chain_cycle() {
    let a = info(1, 2, "a", "", "", GoTime::zero());
    let b = info(2, 1, "b", "", "", GoTime::zero());
    let by_pid: BTreeMap<i64, &Info> = [(1, &a), (2, &b)].into();
    assert_eq!(parent_chain(&by_pid, 1).len(), 2);
}

// Go: TestFindLinuxPortNeedsRoot.
#[test]
fn find_linux_port_needs_root() {
    let ss = "tcp LISTEN 0 511 0.0.0.0:8080 0.0.0.0:* users:((\"app\",pid=20,fd=6))\ntcp LISTEN 0 511 [::]:8080 [::]:*\n";
    let mut rig = Rig::new(Kind::Linux, FakeFs::default());
    rig.runner.on(match_exact("ss", &["-H", "-lntup"]), ok(ss)).on(match_exact("ss", &["-H", "-ntup"]), ok(""));
    let tgt = port_target(":8080", 8080);
    let res = rig.find(&tgt).expect("find");
    assert!(res.incomplete && !res.hint.is_empty() && res.holders.len() == 1 && res.holders[0].user == "jason", "{res:?}");
    rig.is_root = true;
    let res = rig.find(&tgt).expect("find");
    assert!(!res.incomplete && res.hint.is_empty(), "root result is complete: {res:?}");
}

// Go: TestFindDarwinPortAndPath.
#[test]
fn find_darwin_port_and_path() {
    let rig = Rig::new(Kind::Darwin, FakeFs { exist: strs(["/srv/x"]), ..FakeFs::default() });
    rig.runner
        .on(match_prefix("lsof", &["-nP", "-iTCP:8080"]), ok("p20\ncapp\nLjason\nf4\ntIPv4\nPTCP\nn*:8080\nTST=LISTEN\n"))
        .on(match_prefix("lsof", &["-nP", "-iUDP:8080"]), fail(1, ""))
        .on(match_prefix("lsof", &["-nP", "-F", "pcLfatn", "--", "/srv/x"]), ok("p30\ncworker\nLjason\nf9\nar\ntREG\nn/srv/x\n"));
    let res = rig.find(&port_target(":8080", 8080)).expect("port");
    assert!(res.holders.len() == 1 && res.holders[0].hold == HOLD_LISTEN && res.incomplete, "{res:?}");
    assert_eq!(res.holders[0].chain.len(), 2);
    let res = rig.find(&path_target("/srv/x")).expect("path");
    assert!(res.holders.len() == 1 && res.holders[0].mode == "r" && res.holders[0].hold == HOLD_FD, "{res:?}");
}

// Go: TestFindLsofError.
#[test]
fn find_lsof_error() {
    let rig = Rig::new(Kind::Darwin, FakeFs { exist: strs(["/x"]), ..FakeFs::default() });
    rig.runner.on(match_prefix("lsof", &[]), fail(1, "lsof: boom"));
    let err = rig.find(&path_target("/x")).expect_err("lsof fails");
    assert!(err.0.contains("boom"), "{err}");
}

// Go: TestFindMissingPath.
#[test]
fn find_missing_path() {
    for k in [Kind::Darwin, Kind::Linux] {
        // No runner rules: lsof must never be invoked for a missing path.
        let err = Rig::new(k, FakeFs::default()).find(&path_target("/nonexistent")).expect_err("missing");
        assert!(err.0.contains("no such file"), "{k}: {err}");
    }
}

// Go: TestFindLinuxSymlinkedPath.
#[test]
fn find_linux_symlinked_path() {
    let res = Rig::new(Kind::Linux, proc_tree()).root().find(&path_target("/var/run/app.sock")).expect("find");
    assert!(res.holders.len() == 1 && res.holders[0].pid == 30 && res.holders[0].detail == "fd 4", "{res:?}");
}

// Go: TestFindDarwinMountPointFiltered.
#[test]
fn find_darwin_mount_point_filtered() {
    let mut fs = FakeFs { exist: strs(["/tmp"]), ..FakeFs::default() };
    fs.eval = map([("/tmp", "/private/tmp")]);
    let rig = Rig::new(Kind::Darwin, fs);
    rig.runner.on(
        match_prefix("lsof", &[]),
        ok("p20\ncapp\nLjason\nfcwd\ntDIR\nn/private/tmp\nf5r\nar\ntREG\nn/private/tmp/other\np30\ncw\nLjason\nf6r\nar\ntREG\nn/etc/hosts\n"),
    );
    let res = rig.find(&path_target("/tmp")).expect("find");
    assert!(res.holders.len() == 1 && res.holders[0].pid == 20 && res.holders[0].hold == HOLD_CWD, "{res:?}");
}

// Go: TestFindLinuxPathDenied.
#[test]
fn find_linux_path_denied() {
    let res = Rig::new(Kind::Linux, proc_tree()).find(&path_target("/nothing")).expect("find");
    assert!(res.holders.is_empty() && res.incomplete, "{res:?}");
}

// Go: TestUnixSocketPathWithSpaces.
#[test]
fn unix_socket_path_with_spaces() {
    let (m, _) = unix_socket_links(&proc_tree(), "/proc", &paths(&["/tmp/my app/service.sock"]));
    assert_eq!(m, strs(["socket:[780]"]));
    assert_eq!(parse_unix_line("0004: 1 0 0 0001 01 5 @abstract name").map(|(_, p)| p), Some("@abstract name"));
}

// Go: TestProcFDLinkDenied.
#[test]
fn proc_fd_link_denied() {
    let d = dirs([("/proc", vec!["50", "51"]), ("/proc/50/fd", vec!["3"]), ("/proc/51/fd", vec!["4"])]);
    let deny_fs = FakeFs { exist: strs(["/x"]), dirs: d.clone(), deny: strs(["/proc/50/fd/3"]), ..FakeFs::default() };
    assert!(proc_path_holders(&deny_fs, "/proc", &paths(&["/x"])).1, "a permission failure on an fd link marks the scan incomplete");
    // Both fd links are simply gone (ENOENT): normal, not a denial.
    assert!(!proc_path_holders(&FakeFs { dirs: d, ..FakeFs::default() }, "/proc", &paths(&["/x"])).1);
    let res = Rig::new(Kind::Linux, deny_fs).root().find(&path_target("/x")).expect("find");
    assert!(res.incomplete, "root with a denied link stays incomplete: {res:?}");
}

fn rel_sock_fs(cwd: &str, deny: bool) -> FakeFs {
    FakeFs {
        dirs: dirs([
            ("/proc", vec!["60", "61", "62", "63"]),
            ("/proc/60/fd", vec!["3"]),
            ("/proc/61/fd", vec!["3"]),
            ("/proc/62/fd", vec!["3"]),
            ("/proc/63/fd", vec!["3"]),
        ]),
        links: map([
            ("/proc/60/cwd", cwd),
            ("/proc/60/fd/3", "socket:[900]"),
            ("/proc/61/cwd", "/other"),
            ("/proc/61/fd/3", "socket:[901]"),
            ("/proc/62/cwd", "/tmp"),
            ("/proc/62/fd/3", "socket:[902]"),
            ("/proc/63/cwd", "/srv/run"),
            ("/proc/63/fd/3", "socket:[903]"),
        ]),
        files: map([(
            "/proc/net/unix",
            "Num RefCount Protocol Flags Type St Inode Path\n\
             0001: 2 0 10000 0001 01 900 service.sock\n\
             0002: 2 0 10000 0001 01 901 service.sock\n\
             0003: 2 0 10000 0001 01 902 my app/service.sock\n\
             0004: 2 0 10000 0001 01 903 @service.sock\n",
        )]),
        deny: if deny { strs(["/proc/60/cwd"]) } else { BTreeSet::new() },
        ids: map([("/srv/run/service.sock", "run-sock"), ("/tmp/my app/service.sock", "app-sock")]),
        modes: [("/srv/run/service.sock".to_string(), SOCKET), ("/tmp/my app/service.sock".to_string(), SOCKET)].into(),
        ..FakeFs::default()
    }
}

fn pids(hs: &[Holder]) -> Vec<i64> {
    hs.iter().map(|h| h.pid).collect()
}

// Go: TestRelativeSocketMatchesCwd.
#[test]
fn relative_socket_matches_cwd() {
    let (got, denied, _) = proc_path_holders(&rel_sock_fs("/srv/run", false), "/proc", &paths(&["/srv/run/service.sock"]));
    assert!(!denied && got.len() == 1 && got[0].pid == 60 && got[0].hold == HOLD_FD, "{got:?}");
}

// Go: TestRelativeSocketOtherDirNotMatched.
#[test]
fn relative_socket_other_dir_not_matched() {
    let (got, _, _) = proc_path_holders(&rel_sock_fs("/elsewhere", false), "/proc", &paths(&["/srv/run/service.sock"]));
    assert!(got.is_empty(), "same base name in another directory matched: {got:?}");
}

// Go: TestRelativeSocketWithSpaces.
#[test]
fn relative_socket_with_spaces() {
    let (got, _, _) = proc_path_holders(&rel_sock_fs("/elsewhere", false), "/proc", &paths(&["/tmp/my app/service.sock"]));
    assert_eq!(pids(&got), vec![62]);
}

// Go: TestRelativeSocketCwdDenied.
#[test]
fn relative_socket_cwd_denied() {
    let (_, denied, _) = proc_path_holders(&rel_sock_fs("/srv/run", true), "/proc", &paths(&["/srv/run/service.sock"]));
    assert!(denied, "an unreadable cwd link marks the scan incomplete");
}

// Go: TestRelativeSocketAbsoluteAndAbstractUnchanged.
#[test]
fn relative_socket_absolute_and_abstract_unchanged() {
    let mut fs = rel_sock_fs("/elsewhere", false);
    fs.files.get_mut("/proc/net/unix").expect("unix").push_str("0005: 2 0 10000 0001 01 904 /srv/run/service.sock\n");
    fs.links.insert("/proc/63/fd/3".into(), "socket:[904]".into());
    let (got, _, _) = proc_path_holders(&fs, "/proc", &paths(&["/srv/run/service.sock"]));
    assert_eq!(pids(&got), vec![63], "absolute entry");
    // The abstract "@service.sock" (inode 903) is never a relative candidate.
    let (_, rel) = unix_socket_links(&fs, "/proc", &paths(&["/x/service.sock"]));
    assert!(!rel.contains_key("socket:[903]"), "{rel:?}");
}

fn dot_dot_fs(name: &str) -> FakeFs {
    let mut fs = rel_sock_fs("/srv/run", false);
    fs.files
        .insert("/proc/net/unix".into(), format!("Num RefCount Protocol Flags Type St Inode Path\n0001: 2 0 10000 0001 01 900 {name}\n"));
    fs
}

// Go: TestRelativeSocketDotDotAfterSymlink.
#[test]
fn relative_socket_dot_dot_after_symlink() {
    let name = "link/../service.sock";
    let mut fs = dot_dot_fs(name);
    // link -> else/deep, so the kernel binds /srv/run/else/service.sock.
    fs.ids = map([("/srv/run/else/service.sock", "real"), (&format!("/srv/run/{name}"), "real")]);
    fs.modes = [(format!("/srv/run/{name}"), SOCKET), ("/srv/run/else/service.sock".to_string(), SOCKET)].into();
    let (got, _, _) = proc_path_holders(&fs, "/proc", &paths(&["/srv/run/else/service.sock"]));
    assert_eq!(pids(&got), vec![60], "symlink/.. socket found by identity");
    // An unrelated regular file at the lexically cleaned path is not the socket.
    fs.ids = map([("/srv/run/service.sock", "plain"), (&format!("/srv/run/{name}"), "real")]);
    fs.modes = [(format!("/srv/run/{name}"), SOCKET)].into();
    let (got, _, _) = proc_path_holders(&fs, "/proc", &paths(&["/srv/run/service.sock"]));
    assert!(got.is_empty(), "cleaned-path regular file matched: {got:?}");
}

// Go: TestRelativeSocketDotDotNeedsSocketIdentity.
#[test]
fn relative_socket_dot_dot_needs_socket_identity() {
    let name = "link/../service.sock";
    let mut fs = dot_dot_fs(name);
    assert!(proc_path_holders(&fs, "/proc", &paths(&["/srv/run/service.sock"])).0.is_empty(), "no identity available but matched");
    fs.ids = map([("/srv/run/service.sock", "x"), (&format!("/srv/run/{name}"), "x")]);
    fs.modes = [("/srv/run/service.sock".to_string(), SOCKET)].into();
    assert!(proc_path_holders(&fs, "/proc", &paths(&["/srv/run/service.sock"])).0.is_empty(), "non-socket identity match accepted");
}

// Go: TestRelativeSocketRegularFileAtCwdPathNotMatched.
#[test]
fn relative_socket_regular_file_at_cwd_path_not_matched() {
    let mut fs = rel_sock_fs("/srv/run", false);
    fs.modes.clear(); // /srv/run/service.sock is an unrelated regular file
    assert!(proc_path_holders(&fs, "/proc", &paths(&["/srv/run/service.sock"])).0.is_empty(), "regular file matched as socket holder");
    fs.ids.remove("/srv/run/service.sock"); // unstattable target
    assert!(proc_path_holders(&fs, "/proc", &paths(&["/srv/run/service.sock"])).0.is_empty(), "unstattable target matched");
}

// Go: TestRelativeSocketAmbiguousCandidates.
#[test]
fn relative_socket_ambiguous_candidates() {
    let mut fs = rel_sock_fs("/srv/run", false);
    // pid 61 bound in /other, then moved into /srv/run: same cwd-derived path.
    fs.links.insert("/proc/61/cwd".into(), "/srv/run".into());
    let (got, _, ambiguous) = proc_path_holders(&fs, "/proc", &paths(&["/srv/run/service.sock"]));
    assert!(ambiguous && pids(&got) == vec![60, 61], "{got:?} {ambiguous}");
    let res = Rig::new(Kind::Linux, fs).root().find(&path_target("/srv/run/service.sock")).expect("find");
    assert!(res.incomplete && res.hint == AMBIGUOUS_HINT && res.holders.len() == 2, "{res:?}");
}

// Go: TestRelativeSocketOneProcessManyInodesNotAmbiguous.
#[test]
fn relative_socket_one_process_many_inodes_not_ambiguous() {
    // Listener (900) and an accepted connection (904) share the bound name and are both held by
    // pid 60.
    let mut fs = rel_sock_fs("/srv/run", false);
    fs.files.get_mut("/proc/net/unix").expect("unix").push_str("0005: 2 0 10000 0001 01 904 service.sock\n");
    fs.dirs.insert("/proc/60/fd".into(), vec!["3".into(), "4".into()]);
    fs.links.insert("/proc/60/fd/4".into(), "socket:[904]".into());
    let (got, _, ambiguous) = proc_path_holders(&fs, "/proc", &paths(&["/srv/run/service.sock"]));
    assert!(!ambiguous && pids(&got) == vec![60, 60], "{got:?} {ambiguous}");
    let res = Rig::new(Kind::Linux, fs).root().find(&path_target("/srv/run/service.sock")).expect("find");
    assert!(!res.incomplete && res.hint.is_empty(), "{res:?}");
}

// Go: TestRelativeSocketForkedChildSharingInodeIsAmbiguous. Working directories are not
// compared, so a forked child sharing its parent's inode counts as a second candidate.
#[test]
fn relative_socket_forked_child_sharing_inode_is_ambiguous() {
    let mut fs = rel_sock_fs("/srv/run", false);
    fs.links.insert("/proc/61/cwd".into(), "/srv/run".into());
    fs.links.insert("/proc/61/fd/3".into(), "socket:[900]".into());
    let (got, _, ambiguous) = proc_path_holders(&fs, "/proc", &paths(&["/srv/run/service.sock"]));
    assert!(ambiguous && got.len() == 2, "{got:?} {ambiguous}");
}

// Go: TestRelativeSocketSingleCandidateNotAmbiguous.
#[test]
fn relative_socket_single_candidate_not_ambiguous() {
    let (got, _, ambiguous) = proc_path_holders(&rel_sock_fs("/srv/run", false), "/proc", &paths(&["/srv/run/service.sock"]));
    assert!(!ambiguous && got.len() == 1, "{got:?} {ambiguous}");
    let res = Rig::new(Kind::Linux, rel_sock_fs("/srv/run", false)).root().find(&path_target("/srv/run/service.sock")).expect("find");
    assert!(!res.incomplete && res.hint.is_empty(), "{res:?}");
}

// ---- under ----------------------------------------------------------------------------------

fn under_start() -> GoTime {
    GoTime::utc("2026-11-20T09:00:00Z".parse::<Timestamp>().expect("ts"))
}

fn uproc(pid: i64, ppid: i64, uid: i64, command: &str, start: GoTime) -> Info {
    Info { pid, ppid, uid, command: command.into(), start_time: start, ..Info::default() }
}

fn under_procs() -> Vec<Info> {
    vec![
        uproc(1, 0, 0, "init", GoTime::zero()),
        uproc(10, 1, 501, "zsh", GoTime::zero()),
        uproc(20, 10, 501, "gradle", under_start()),
        uproc(30, 10, 501, "vim", GoTime::zero()),
        uproc(40, 1, 0, "cron", GoTime::zero()),
        uproc(99, 10, 501, "spectra", GoTime::zero()),
        uproc(100, 99, 501, "lsof", GoTime::zero()),
    ]
}

fn under_fs() -> FakeFs {
    FakeFs {
        exist: strs(["/work/repo", "/work/idle", "/link/repo"]),
        eval: map([("/link/repo", "/work/repo")]),
        links: map([
            ("/proc/10/cwd", "/home/me"),
            ("/proc/20/cwd", "/work/repo/app/build"),
            ("/proc/30/cwd", "/work/repository"), // a sibling with a shared prefix
            ("/proc/99/cwd", "/work/repo"),
            ("/proc/100/cwd", "/work/repo"),
        ]),
        deny: strs(["/proc/40/cwd"]),
        all_dirs: true,
        ..FakeFs::default()
    }
}

fn under_rig(os: Kind) -> Rig {
    Rig { procs: under_procs(), uid: 501, self_pid: 99, ..Rig::new(os, under_fs()) }
}

fn under(rig: &Rig, dirs: &[&str]) -> std::result::Result<UnderResult, Error> {
    rig.with(|f| f.under(&paths(dirs)))
}

// Go: TestUnderLinux.
#[test]
fn under_linux() {
    struct Case {
        name: &'static str,
        dirs: &'static [&'static str],
        pids: &'static [i64],
        cwd: &'static str,
        err: &'static str,
        incomplete: bool,
    }
    let cases = [
        Case { name: "subdirectory cwd", dirs: &["/work/repo"], pids: &[20], cwd: "/work/repo/app/build", err: "", incomplete: true },
        Case { name: "idle tree", dirs: &["/work/idle"], pids: &[], cwd: "", err: "", incomplete: true },
        Case { name: "symlinked dir", dirs: &["/link/repo"], pids: &[20], cwd: "", err: "", incomplete: true },
        Case { name: "missing dir", dirs: &["/nope"], pids: &[], cwd: "", err: "/nope", incomplete: false },
        Case { name: "relative dir", dirs: &["repo"], pids: &[], cwd: "", err: "not absolute", incomplete: false },
    ];
    for c in cases {
        let rig = under_rig(Kind::Linux);
        let res = under(&rig, c.dirs);
        if !c.err.is_empty() {
            let err = res.expect_err(c.name);
            assert!(err.0.contains(c.err), "{}: {err}", c.name);
            continue;
        }
        let res = res.expect(c.name);
        assert_eq!(pids(&res.holders), c.pids, "{}", c.name);
        assert!(res.incomplete == c.incomplete && (!c.incomplete || !res.hint.is_empty()), "{}: {res:?}", c.name);
        if !c.cwd.is_empty() {
            let h = &res.holders[0];
            assert!(
                h.cwd == c.cwd && h.hold == HOLD_CWD && h.started == under_start() && h.chain.len() == 2 && h.chain[0].pid == 10,
                "{}: {h:?}",
                c.name
            );
        }
    }
}

// Go: TestUnderResolvesProcessCwd.
#[test]
fn under_resolves_process_cwd() {
    let mut rig = under_rig(Kind::Linux);
    rig.fs.links.insert("/proc/30/cwd".into(), "/alias/x".into());
    rig.fs.eval.insert("/alias/x".into(), "/work/repo/x".into());
    assert_eq!(pids(&under(&rig, &["/work/repo"]).expect("under").holders), vec![20, 30]);
}

// Go: TestUnderExcludePID. A daemon's client is left out with its children, as Spectra itself is.
#[test]
fn under_exclude_pid() {
    let mut rig = under_rig(Kind::Linux);
    rig.fs.links.insert("/proc/30/cwd".into(), "/work/repo".into());
    rig.self_pid = 4242;
    rig.exclude_pid = 99;
    assert_eq!(pids(&under(&rig, &["/work/repo"]).expect("under").holders), vec![20, 30], "99 and its child 100 are left out");
}

fn lsof_cwd_rig(os: Kind, out: &str, code: i32) -> Rig {
    let rig = under_rig(os);
    rig.runner.on(
        match_prefix("lsof", &["-w", "-nP", "-a", "-d", "cwd"]),
        Output { stdout: out.as_bytes().to_vec(), stderr: b"lsof: status error".to_vec(), exit_code: code },
    );
    rig
}

// Go: TestUnderDarwin.
#[test]
fn under_darwin() {
    let out = "p10\nfcwd\nn/Users/me\np20\nfcwd\nn/work/repo/app\np30\nfcwd\nn/work/repository\np99\nfcwd\nn/work/repo\np100\nfcwd\nn/work/repo\n";
    let mut rig = lsof_cwd_rig(Kind::Darwin, out, 0);
    let res = under(&rig, &["/work/repo"]).expect("under");
    assert_eq!(pids(&res.holders), vec![20]);
    // init (pid 1) and cron are root-owned and unreadable without root.
    assert!(res.incomplete, "other users' cwds were not listed");
    rig.is_root = true;
    assert!(!under(&rig, &["/work/repo"]).expect("under").incomplete, "root sees everything");
}

// Go: TestUnderDarwinDecodesLsofEscapes. lsof -F escapes the name field; these are the spellings
// it really prints for "grün", a tab, a newline and a backslash.
#[test]
fn under_darwin_decodes_lsof_escapes() {
    for (name, dir, lsof_name) in [
        ("utf8", "/work/grün", r"/work/gr\xc3\xbcn/sub"),
        ("tab and backslash", "/work/t\tb\\s", r"/work/t\tb\\s"),
        ("newline", "/work/a\nb", r"/work/a\nb/x"),
        ("control", "/work/c\u{1}d", "/work/c^Ad"),
        ("literal caret", "/work/x^Ay", "/work/x^Ay"),
    ] {
        let mut rig = lsof_cwd_rig(Kind::Darwin, &format!("p20\nR10\ncgradle\nfcwd\nn{lsof_name}\n"), 0);
        rig.fs = FakeFs { exist: strs([dir]), all_dirs: true, ..FakeFs::default() };
        let res = under(&rig, &[dir]).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(pids(&res.holders), vec![20], "{name}: lsof name {lsof_name:?}, dir {dir:?}");
    }
}

// Go: TestLsofNameSpellings.
#[test]
fn lsof_name_spellings_table() {
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("/plain", vec!["/plain"]),
        (r"/gr\xc3\xbcn", vec!["/grün"]),
        (r"/a\\b\tc\nd\re\bf", vec!["/a\\b\tc\nd\re\u{8}f"]),
        (r"/bad\xZZ\q", vec![r"/bad\xZZ\q"]),
        ("/c^A^?", vec!["/c\u{1}\u{7f}", "/c^A^?"]),
        ("/caret^x", vec!["/caret^x"]),
    ];
    for (input, want) in cases {
        assert_eq!(lsof_name_spellings(input), want, "{input:?}");
    }
}

// Go: TestUnderDarwinCaseInsensitiveIdentity. On a case-insensitive volume lsof reports the
// spelling on disk, which can differ in case from the directory the caller typed.
#[test]
fn under_darwin_case_insensitive_identity() {
    let fs = FakeFs {
        ids: map([
            ("/work/WT", "ino-wt"),
            ("/work/wt", "ino-wt"),
            ("/work/wt/app", "ino-app"),
            ("/work", "ino-work"),
            ("/", "ino-root"),
            ("/work/other", "ino-other"),
        ]),
        all_dirs: true,
        ..FakeFs::default()
    };
    let mut rig = lsof_cwd_rig(Kind::Darwin, "p20\nR10\nfcwd\nn/work/wt/app\np30\nR10\nfcwd\nn/work/other\n", 0);
    rig.fs = fs.clone();
    let res = under(&rig, &["/work/WT"]).expect("under");
    assert_eq!(pids(&res.holders), vec![20]);
    // Linux keeps exact path matching.
    let rig = Rig::new(Kind::Linux, fs);
    rig.with(|f| assert!(!f.new_cwd_matcher().under("/work/wt/app", &paths(&["/work/WT"])), "linux matched by identity"));
}

// Go: TestUnderDarwinLsofFailureIsError.
#[test]
fn under_darwin_lsof_failure_is_error() {
    let rig = lsof_cwd_rig(Kind::Darwin, "p20\nfcwd\nn/work/repo/app\n", 1);
    let err = under(&rig, &["/work/repo"]).expect_err("lsof fails");
    assert!(err.0.contains("exited 1"), "{err}");
}

// Go: TestUnderEmptyProcessListIsError.
#[test]
fn under_empty_process_list_is_error() {
    for k in [Kind::Linux, Kind::Darwin] {
        let mut rig = lsof_cwd_rig(k, "", 0);
        rig.procs.clear();
        let err = under(&rig, &["/work/repo"]).expect_err("empty");
        assert!(err.0.contains("process list is empty"), "{k}: {err}");
    }
}

// Go: TestUnderHoldersFromCwdSource. A pid the cwd source reports but the process table missed is
// still a holder; one whose parent is Spectra is still excluded.
#[test]
fn under_holders_from_cwd_source() {
    let out = "p555\nR10\ncninja\nfcwd\nn/work/repo/out\np556\nR99\nclsof\nfcwd\nn/work/repo\n";
    let res = under(&lsof_cwd_rig(Kind::Darwin, out, 0), &["/work/repo"]).expect("under");
    assert!(
        res.holders.len() == 1
            && res.holders[0].pid == 555
            && res.holders[0].command == "ninja"
            && res.holders[0].chain.len() == 2
            && res.holders[0].chain[0].pid == 10,
        "{:?}",
        res.holders
    );

    let mut rig = under_rig(Kind::Linux);
    rig.fs.dirs = dirs([("/proc", vec!["1", "10", "20", "77", "self"])]);
    rig.fs.links.insert("/proc/77/cwd".into(), "/work/repo/late".into());
    rig.fs.files = map([("/proc/77/stat", "77 (make (x)) S 10 77 77 0")]);
    let res = under(&rig, &["/work/repo"]).expect("under");
    assert!(pids(&res.holders) == vec![20, 77] && res.holders[1].command == "make (x)", "{:?}", res.holders);
}

// Go: TestUnderDeadline.
#[test]
fn under_deadline() {
    use spectra_base::clock::FakeClock;
    let clock = FakeClock::new(Timestamp::UNIX_EPOCH);
    let rig = under_rig(Kind::Linux);
    let procs = || rig.procs.clone();
    let eval = |p: &str| Ok(p.to_string());
    let f = Finder {
        os: Kind::Linux,
        runner: &rig.runner,
        fs: &rig.fs,
        proc_fs: "",
        is_root: false,
        uid: 501,
        self_pid: 99,
        exclude_pid: 0,
        eval_symlinks: &eval,
        procs: &procs,
        deadline: Some(Deadline { clock: &clock, end: Timestamp::UNIX_EPOCH }),
    };
    let err = f.under(&paths(&["/work/repo"])).expect_err("deadline");
    assert!(err.0.contains("deadline"), "{err}");
}

// Go: TestPathUnder.
#[test]
fn path_under_table() {
    for (p, root, want) in
        [("/a/b", "/a/b", true), ("/a/b/c", "/a/b", true), ("/a/bc", "/a/b", false), ("/a", "/a/b", false), ("/x", "/", true)]
    {
        assert_eq!(path_under(p, root), want, "{p} {root}");
    }
}

#[test]
fn abs_dirs_joins_and_cleans() {
    assert_eq!(abs_dirs(&paths(&["repo", "/b/../c", "--json"]), "/work"), paths(&["/work/repo", "/c", "/work/--json"]));
}
