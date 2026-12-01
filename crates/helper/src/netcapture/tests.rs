#![allow(clippy::disallowed_methods)] // real capture files in scratch directories

use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;

use super::*;
use crate::random::{CountingRandom, FixedRandom};
use crate::session::{Process, SessionCtx};
use crate::testworld::{FakeStarter, Scratch};

fn own_uid() -> u32 {
    u32::try_from(spectra_sys::uid()).expect("uid")
}

fn own_euid() -> u32 {
    u32::try_from(spectra_sys::euid()).expect("euid")
}

fn chmod(path: &str, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn perm(path: &str) -> u32 {
    std::fs::metadata(path).expect("stat").permissions().mode() & 0o777
}

/// Records what it was asked to start and prints `pcap` into the capture file.
#[derive(Default)]
struct Recording {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl Starter for Recording {
    fn start(
        &self,
        ctx: &SessionCtx,
        stdout: Stdout,
        buf: Arc<LockedBuffer>,
        name: &str,
        args: &[String],
    ) -> Result<Box<dyn Process>, String> {
        self.calls.lock().expect("lock").push((name.into(), args.to_vec()));
        FakeStarter { output: "pcap".into(), error: String::new() }.start(ctx, stdout, buf, name, args)
    }
}

fn manager(starter: Arc<dyn Starter>, base: &str) -> Manager {
    Manager::new(starter, base, own_euid(), Arc::new(CountingRandom::default()))
}

// Go: TestNetCaptureStartBuildsBoundedTCPDump.
#[test]
fn start_builds_a_bounded_tcpdump_into_a_precreated_private_file() {
    let base = Scratch::new("nc");
    chmod(&base.path(), 0o755);
    let rec = Arc::new(Recording::default());
    let m = manager(rec.clone(), &base.path());
    let p = StartParams {
        interface: "en0".into(),
        duration_ms: 5000,
        snap_len: 4096,
        proto: "tcp".into(),
        host: "api.example.com".into(),
        port: 443,
    };
    let res = m.start(own_uid(), &p).expect("start");
    let output = res["output_path"].as_str().expect("path").to_string();
    let calls = rec.calls.lock().expect("lock").clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "tcpdump");
    assert_eq!(
        calls[0].1,
        ["-i", "en0", "-n", "-s", "4096", "-U", "-w", "-", "tcp", "and", "host", "api.example.com", "and", "port", "443"]
    );
    assert_eq!(res["handle"], "netcap-1");
    assert_eq!(output, format!("{}/{}/netcap-1-0102030405060708090a0b0c0d0e0f10.pcap", base.path(), own_uid()));
    assert_eq!(std::fs::read(&output).expect("capture"), b"pcap");
    assert_eq!(perm(&output), 0o600);
    let stop = m.stop(own_uid(), "netcap-1").expect("stop");
    assert_eq!(stop["size_bytes"], 4);
    assert_eq!(stop["wait_error"], "context canceled");
}

// Go: TestNetCapturePrecreatesPrivateFiles.
#[test]
fn every_capture_gets_its_own_private_random_name() {
    let base = Scratch::new("nc");
    chmod(&base.path(), 0o711);
    let m = manager(Arc::new(FakeStarter::default()), &base.path());
    let mut names = Vec::new();
    for _ in 0..2 {
        let res = m.start(own_uid(), &StartParams { interface: "en0".into(), ..StartParams::default() }).expect("start");
        let output = res["output_path"].as_str().expect("path").to_string();
        assert_eq!(perm(&output), 0o600);
        names.push(output.rsplit('-').next().expect("suffix").to_string());
        m.stop(own_uid(), res["handle"].as_str().expect("handle")).expect("stop");
    }
    assert_ne!(names[0], names[1]);
    assert_eq!(perm(&format!("{}/{}", base.path(), own_uid())), 0o711);
}

// Go: TestCaptureDirectoryModeIgnoresUmask (the mode is set on the descriptor after mkdir).
#[test]
fn capture_directories_are_0711() {
    let root = Scratch::new("nc");
    let base = format!("{}/captures", root.path());
    let path = format!("{base}/{}", own_uid());
    ensure_capture_dir(&base, &path, own_euid()).expect("dirs");
    assert_eq!(perm(&base), 0o711);
    assert_eq!(perm(&path), 0o711);
    let err = ensure_capture_dir(&base, &path, own_euid() + 1).expect_err("foreign owner");
    assert_eq!(err, format!("capture directory {base}: unsafe directory ownership or permissions"));
}

// Go: TestPrecreateCaptureFileRejectsExistingPaths.
#[test]
fn precreate_never_reuses_a_file_or_follows_a_symlink() {
    let dir = Scratch::new("nc");
    let regular = format!("{}/regular.pcap", dir.path());
    std::fs::write(&regular, "existing").expect("write");
    assert_eq!(precreate_capture_file(&regular).expect_err("exists"), "open capture: file exists");
    let link = format!("{}/link.pcap", dir.path());
    std::os::unix::fs::symlink(&regular, &link).expect("symlink");
    assert!(precreate_capture_file(&link).is_err(), "a symlink was accepted");
    assert_eq!(std::fs::read(&regular).expect("read"), b"existing");
}

// Go: TestNetCaptureStartFailureRemovesPrecreatedFile.
#[test]
fn a_failed_start_removes_the_precreated_file() {
    let base = Scratch::new("nc");
    chmod(&base.path(), 0o711);
    let m = manager(Arc::new(FakeStarter { error: "starter failed".into(), ..FakeStarter::default() }), &base.path());
    let err = m.start(own_uid(), &StartParams { interface: "en0".into(), ..StartParams::default() }).expect_err("start fails");
    assert_eq!(err, "tcpdump start: starter failed");
    let left = std::fs::read_dir(format!("{}/{}", base.path(), own_uid())).expect("dir").count();
    assert_eq!(left, 0, "precreated files remain");
}

// Go: TestNetCaptureStartRejectsExistingRandomPath.
#[test]
fn an_existing_random_path_is_never_reused() {
    let base = Scratch::new("nc");
    chmod(&base.path(), 0o711);
    let out_dir = format!("{}/{}", base.path(), own_uid());
    ensure_capture_dir(&base.path(), &out_dir, own_euid()).expect("dirs");
    let output = format!("{out_dir}/netcap-1-{}.pcap", "00".repeat(16));
    std::fs::write(&output, "existing").expect("write");
    let rec = Arc::new(Recording::default());
    let m = Manager::new(rec.clone(), &base.path(), own_euid(), Arc::new(FixedRandom(vec![0; 16])));
    let err = m.start(own_uid(), &StartParams { interface: "en0".into(), ..StartParams::default() }).expect_err("exists");
    assert_eq!(err, "create capture file: open capture: file exists");
    assert!(rec.calls.lock().expect("lock").is_empty(), "the starter ran");
    assert_eq!(std::fs::read(&output).expect("read"), b"existing");
}

// Go: TestNetCaptureRejectsUnsafeParams, TestNetCaptureStopUnknownHandle and
// TestNetCaptureStopRejectsOtherUID.
#[test]
fn unsafe_params_and_foreign_stops_are_refused() {
    let base = Scratch::new("nc");
    chmod(&base.path(), 0o755);
    let rec = Arc::new(Recording::default());
    let m = manager(rec.clone(), &base.path());
    let bad = StartParams { interface: "en0;rm".into(), duration_ms: 60_001, ..StartParams::default() };
    assert_eq!(m.start(501, &bad).expect_err("bad"), "helper.net_capture.start: invalid capture interface \"en0;rm\"");
    let negative = StartParams { interface: "en0".into(), duration_ms: -5, ..StartParams::default() };
    assert_eq!(m.start(501, &negative).expect_err("negative"), "helper.net_capture.start: capture duration must be >0 and <= 1m0s");
    assert!(rec.calls.lock().expect("lock").is_empty());
    assert_eq!(m.stop(501, "missing").expect_err("unknown"), "helper.net_capture.stop unknown handle \"missing\"");
    let res = m.start(own_uid(), &StartParams { interface: "en0".into(), ..StartParams::default() }).expect("start");
    let handle = res["handle"].as_str().expect("handle").to_string();
    assert_eq!(handle, "netcap-3", "refused starts still take a handle, as in Go");
    assert_eq!(
        m.stop(own_uid() + 1, &handle).expect_err("foreign"),
        format!("helper.net_capture.stop handle \"{handle}\" belongs to another UID")
    );
    assert!(m.stop(own_uid(), &handle).is_ok());
}

// Go: TestCaptureFinalizationUsesOriginalDescriptor.
#[test]
fn finalization_acts_on_the_descriptor_never_the_path() {
    let dir = Scratch::new("nc");
    let path = format!("{}/capture.pcap", dir.path());
    let target = format!("{}/target", dir.path());
    let mut file = precreate_capture_file(&path).expect("precreate");
    std::io::Write::write_all(&mut file, b"pcap").expect("write");
    std::fs::write(&target, "safe").expect("target");
    chmod(&target, 0o600);
    std::fs::rename(&path, format!("{path}.moved")).expect("rename");
    std::os::unix::fs::symlink(&target, &path).expect("symlink");
    make_capture_readable_by_owner(&file, &path, own_uid(), own_euid()).expect("finalize");
    assert_eq!(std::fs::read(format!("{path}.moved")).expect("moved"), b"pcap");
    assert_eq!(std::fs::read(&target).expect("target"), b"safe");
}

// Go: TestCaptureFinalizationRejectsWidenedMode.
#[test]
fn a_widened_capture_is_not_finalized() {
    let dir = Scratch::new("nc");
    let path = format!("{}/capture.pcap", dir.path());
    std::fs::write(&path, "capture").expect("write");
    chmod(&path, 0o644);
    let file = std::fs::File::open(&path).expect("open");
    assert_eq!(
        make_capture_readable_by_owner(&file, &path, own_uid(), own_euid()).expect_err("widened"),
        "capture permissions were widened before finalization"
    );
    assert_eq!(perm(&path), 0o644);
}

// Go: TestCaptureDirectoryVerification.
#[test]
fn capture_directories_must_be_owner_controlled_and_searchable() {
    let dir = Scratch::new("nc");
    let meta = |p: &str| std::fs::symlink_metadata(p).expect("lstat");
    assert!(verify_capture_dir(&meta(&dir.path()), own_euid() + 1).is_err(), "foreign owner accepted");
    for (mode, ok) in [(0o711, true), (0o755, true), (0o775, false), (0o757, false), (0o733, false), (0o710, false)] {
        chmod(&dir.path(), mode);
        assert_eq!(verify_capture_dir(&meta(&dir.path()), own_euid()).is_ok(), ok, "mode {mode:o}");
    }
    chmod(&dir.path(), 0o755);
    let file = format!("{}/file", dir.path());
    std::fs::write(&file, "").expect("file");
    assert!(verify_capture_dir(&meta(&file), own_euid()).is_err(), "a regular file was accepted");
    let link = format!("{}/link", dir.path());
    std::os::unix::fs::symlink(dir.path(), &link).expect("symlink");
    assert!(verify_capture_dir(&meta(&link), own_euid()).is_err(), "a symlink was accepted");
}
