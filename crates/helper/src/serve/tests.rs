#![allow(clippy::disallowed_methods)] // real sockets and files in scratch directories

use std::os::unix::net::UnixListener;
use std::sync::Mutex;

use super::*;
use crate::testworld::Scratch;

// Go: TestDispatchArgsNeverServesForNonEmptyArgs.
#[test]
fn arguments_never_reach_serve() {
    let cases: [(&[&str], i32, &str, &str); 7] = [
        (&["--help"], 0, "usage: spectra-helper", ""),
        (&["-h"], 0, "usage: spectra-helper", ""),
        (&["help"], 0, "usage: spectra-helper", ""),
        (&["--version"], 0, "v9.9.9", ""),
        (&["--hepl"], 2, "", "spectra-helper: unexpected arguments [\"--hepl\"]\nusage: spectra-helper"),
        (&["--help", "extra"], 2, "", "unexpected arguments [\"--help\" \"extra\"]"),
        (&["serve"], 2, "", "unexpected arguments"),
    ];
    for (args, want_code, want_out, want_err) in cases {
        let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut served = false;
        let code = dispatch_args(&args, "v9.9.9", &mut out, &mut err, || {
            served = true;
            0
        });
        assert!(!served, "{args:?}: serve was called");
        assert_eq!(code, want_code, "{args:?}");
        assert!(String::from_utf8_lossy(&out).contains(want_out), "{args:?}: {}", String::from_utf8_lossy(&out));
        assert!(String::from_utf8_lossy(&err).contains(want_err), "{args:?}: {}", String::from_utf8_lossy(&err));
    }
}

// Go: TestDispatchArgsServesWithNoArgs and TestHelperVersionArg.
#[test]
fn no_arguments_serve() {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(dispatch_args(&[], "dev", &mut out, &mut err, || 7), 7);
    let mut out = Vec::new();
    assert_eq!(dispatch_args(&["version".into()], "dev", &mut out, &mut err, || 9), 0);
    assert_eq!(out, b"dev\n");
    assert_eq!(dispatch_args(&["version".into(), "extra".into()], "dev", &mut Vec::new(), &mut Vec::new(), || 9), 2);
}

// Go: TestClearStaleSocketMissingPath.
#[test]
fn a_missing_socket_is_nothing_to_clear() {
    let dir = Scratch::new("cs");
    assert_eq!(clear_stale_socket(&format!("{}/none.sock", dir.path())), Ok(()));
}

// Go: TestClearStaleSocketRefusesLiveHelper.
#[test]
fn a_live_helper_is_never_replaced() {
    let dir = Scratch::new("cs");
    let path = format!("{}/h.sock", dir.path());
    let _ln = UnixListener::bind(&path).expect("listen");
    let err = clear_stale_socket(&path).expect_err("live");
    assert!(err.contains("already listening"), "{err}");
    assert!(std::fs::symlink_metadata(&path).is_ok(), "the live socket was removed");
}

// Go: TestClearStaleSocketRemovesStaleSocket: a bound socket nothing listens on any more.
#[test]
fn a_stale_socket_is_removed() {
    let dir = Scratch::new("cs");
    let path = format!("{}/h.sock", dir.path());
    drop(UnixListener::bind(&path).expect("listen"));
    assert!(std::fs::symlink_metadata(&path).is_ok(), "the socket file stays after the listener closes");
    assert_eq!(clear_stale_socket(&path), Ok(()));
    assert!(std::fs::symlink_metadata(&path).is_err(), "the stale socket is still there");
}

// Go: TestClearStaleSocketRefusesRegularFile.
#[test]
fn a_regular_file_is_never_removed() {
    let dir = Scratch::new("cs");
    let path = format!("{}/h.sock", dir.path());
    std::fs::write(&path, "not a socket").expect("write");
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).expect("chmod");
    let err = clear_stale_socket(&path).expect_err("not a socket");
    assert_eq!(err, format!("refusing to replace {path}: exists and is not a socket (mode -rw-------)"));
    assert!(std::fs::symlink_metadata(&path).is_ok());
}

// Go: TestGroupIDParsesLookupResult and TestGroupIDRejectsInvalidGID.
#[test]
fn group_ids_come_from_the_lookup() {
    let seen = Mutex::new(String::new());
    let lookup = |name: &str| {
        *seen.lock().expect("lock") = name.to_string();
        Ok("123".to_string())
    };
    assert_eq!(group_id("_spectra", &lookup), Ok(123));
    assert_eq!(*seen.lock().expect("lock"), "_spectra");
    assert_eq!(
        group_id("_spectra", &|_: &str| Ok("not-a-number".to_string())),
        Err("parse group _spectra gid \"not-a-number\": strconv.Atoi: parsing \"not-a-number\": invalid syntax".into())
    );
    assert_eq!(
        group_id("_spectra", &|_: &str| Err("group: unknown group _spectra".to_string())),
        Err("lookup group _spectra: group: unknown group _spectra".into())
    );
    assert_eq!(helper_group(Kind::Linux), "spectra");
    assert_eq!(helper_group(Kind::Darwin), "_spectra");
}

// Go: TestSecureSocketAppliesGroupAndMode and TestSecureSocketReturnsChownError.
#[test]
fn the_socket_is_root_and_group_0660() {
    let got = Mutex::new(Vec::new());
    let ok = secure_socket(
        "sock",
        "_spectra",
        &|_: &str| Ok("456".to_string()),
        &|p: &str, uid, gid| {
            got.lock().expect("lock").push(format!("chown {p} {uid} {gid}"));
            Ok(())
        },
        &|p: &str, mode| {
            got.lock().expect("lock").push(format!("chmod {p} {mode:o}"));
            Ok(())
        },
    );
    assert_eq!(ok, Ok(()));
    assert_eq!(*got.lock().expect("lock"), ["chown sock 0 456", "chmod sock 660"]);
    let err =
        secure_socket("sock", "_spectra", &|_: &str| Ok("456".into()), &|_: &str, _, _| Err("chown failed".into()), &|_: &str, _| Ok(()));
    assert_eq!(err, Err("chown root:_spectra: chown failed".into()));
}

#[test]
fn file_modes_print_as_go_does() {
    use crate::launchd::fs::{MODE_DIR, MODE_SOCKET, MODE_SYMLINK};
    assert_eq!(mode_string(0o644), "-rw-r--r--");
    assert_eq!(mode_string(MODE_DIR | 0o755), "drwxr-xr-x");
    assert_eq!(mode_string(MODE_SYMLINK | 0o777), "Lrwxrwxrwx");
    assert_eq!(mode_string(MODE_SOCKET | 0o660), "Srw-rw----");
}
