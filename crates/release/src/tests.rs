use super::*;

#[test]
fn base_name_is_go_filepath_base() {
    for (path, want) in [
        ("", "."),
        ("/", "/"),
        ("///", "/"),
        ("a/b", "b"),
        ("a/b/", "b"),
        ("b", "b"),
        ("/x/spectra_v1_linux_amd64.tar.gz", "spectra_v1_linux_amd64.tar.gz"),
    ] {
        assert_eq!(base_name(path), want, "{path:?}");
    }
}

#[allow(clippy::disallowed_methods)]
fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spectra-release-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

#[test]
#[allow(clippy::disallowed_methods)]
fn atomic_write_reports_create_stage() {
    let dir = scratch_dir("aw-create");
    let target = dir.join("missing").join("out.sig");
    let err = atomic_write(target.to_str().expect("utf8"), b"x").expect_err("no parent directory");
    assert_eq!(err, "create temporary output: no such file or directory");
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
#[allow(clippy::disallowed_methods)]
fn atomic_write_reports_replace_stage() {
    let dir = scratch_dir("aw-replace");
    let target = dir.join("out.sig");
    std::fs::create_dir_all(target.join("child")).expect("non-empty directory target");
    let path = target.to_str().expect("utf8");
    let err = atomic_write(path, b"x").expect_err("rename onto a directory");
    assert!(err.starts_with(&format!("replace {}: ", quote(path))), "{err}");
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn atomic_write_error_names_the_write_stage() {
    // A write or sync failure cannot be provoked reliably, so check the message builder.
    let dir = scratch_dir("aw-write");
    let target = dir.join("out.sig");
    let path = target.to_str().expect("utf8");
    let failed = fsutil::write_file_atomic_with(&target, 0o600, |_| Err(io::Error::from_raw_os_error(28))).expect_err("write fails");
    assert_eq!(atomic_write_error(path, &failed), "write temporary output: no space left on device");
    #[allow(clippy::disallowed_methods)]
    std::fs::remove_dir_all(dir).expect("cleanup");
}
