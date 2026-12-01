#![allow(clippy::disallowed_methods)] // real lock files and sockets

use std::os::unix::net::UnixListener;

use super::*;
use crate::testutil::ShortDir;

// Go: TestProbeHeldLockWithoutPID.
#[test]
fn probe_held_lock_without_pid() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let _lock = acquire_lock(&p.lock, &p.pid).expect("lock");
    assert_eq!(probe(&p), Ok((true, 0)));
    std::fs::write(&p.pid, "4242\n").expect("pid");
    assert_eq!(probe(&p), Ok((true, 4242)));
    std::fs::write(&p.pid, "nope\n").expect("pid");
    assert_eq!(probe(&p), Err(Error::Other("daemon: invalid locked pid file".into())));
}

#[test]
fn a_held_lock_refuses_a_second_daemon_and_names_the_holder() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let held = acquire_lock(&p.lock, &p.pid).expect("lock");
    let err = acquire_lock(&p.lock, &p.pid).expect_err("second");
    assert_eq!(err, Error::AlreadyRunning("daemon: already running: resource temporarily unavailable".into()));
    std::fs::write(&p.pid, "77\n").expect("pid");
    let err = acquire_lock(&p.lock, &p.pid).expect_err("second");
    assert_eq!(err.to_string(), "daemon: already running (pid 77): resource temporarily unavailable");
    drop(held);
    acquire_lock(&p.lock, &p.pid).expect("free after drop");
}

// Go: the stale half of TestDaemonStopRPCAndStaleFiles.
#[test]
fn probe_without_a_holder_cleans_stale_files() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    std::fs::write(&p.pid, "1\n").expect("pid");
    drop(UnixListener::bind(&p.socket).expect("listen"));
    // A child another test forks in this process holds a copy of the listener until its exec
    // closes it, and meanwhile it still accepts; wait for the socket to be truly stale.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while answers(&p.socket) {
        assert!(std::time::Instant::now() < deadline, "stale socket still answers");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(probe(&p), Ok((false, 0)));
    assert!(std::fs::symlink_metadata(&p.pid).is_err(), "stale pid remains");
    assert!(std::fs::symlink_metadata(&p.socket).is_err(), "stale socket remains");
}

#[test]
fn probe_refuses_to_clean_a_socket_that_answers() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let _ln = UnixListener::bind(&p.socket).expect("listen");
    assert!(probe(&p).expect_err("live socket").is_already_running());
    assert!(std::fs::symlink_metadata(&p.socket).is_ok());
}

#[test]
fn probe_of_a_missing_directory_is_not_running() {
    let p = Paths::in_dir("/tmp/sd-missing-dir-for-probe/nested");
    assert_eq!(probe(&p), Ok((false, 0)));
}

#[test]
fn ensure_running_validates_before_spawning() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let clock = spectra_base::clock::SystemClock;
    let sleeper = spectra_base::clock::SystemSleeper;
    let err = ensure_running(&p, &SpawnOptions::default(), &clock, &sleeper).err().expect("empty exe");
    assert_eq!(err, "daemon spawn: empty executable");
    let opts = SpawnOptions {
        exe: "/nonexistent/spectra".into(),
        log_path: dir.join("logs/d.log").to_string_lossy().into(),
        ..SpawnOptions::default()
    };
    let err = ensure_running(&p, &opts, &clock, &sleeper).err().expect("missing exe");
    assert_eq!(err, "daemon spawn: fork/exec /nonexistent/spectra: no such file or directory");
    assert!(dir.join("logs/d.log").exists(), "the log is opened before the spawn");
}

#[test]
fn ensure_running_times_out_when_the_child_never_listens() {
    let dir = ShortDir::new();
    let p = Paths::in_dir(&dir.str());
    let opts = SpawnOptions {
        exe: "/usr/bin/true".into(),
        wait: Duration::from_millis(100),
        log_path: dir.join("d.log").to_string_lossy().into(),
        ..SpawnOptions::default()
    };
    let err = ensure_running(&p, &opts, &spectra_base::clock::SystemClock, &spectra_base::clock::SystemSleeper).err().expect("timeout");
    assert_eq!(err, format!("daemon spawn: timed out waiting for {}", p.socket));
}
