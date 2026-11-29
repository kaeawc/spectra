#![allow(clippy::disallowed_methods)] // real-filesystem fixtures in a scratch directory

use std::os::unix::fs::PermissionsExt;

use super::mkdir_all;

fn tmp() -> tempfile_dir::Dir {
    tempfile_dir::Dir::new()
}

/// A scratch directory removed on drop (the crate has no tempfile dependency).
mod tempfile_dir {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    pub struct Dir(PathBuf);

    impl Dir {
        pub fn new() -> Dir {
            static N: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!("spectra-mkdirall-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
            std::fs::create_dir_all(&p).expect("ok");
            Dir(p)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }

        pub fn str(&self, rel: &str) -> String {
            self.0.join(rel).to_string_lossy().into_owned()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[test]
fn creates_every_missing_parent_with_the_mode() {
    let d = tmp();
    let leaf = d.str("a/b/c");
    mkdir_all(&leaf, 0o700).expect("ok");
    assert_eq!(std::fs::metadata(&leaf).expect("ok").permissions().mode() & 0o777, 0o700);
    mkdir_all(&leaf, 0o700).expect("ok");
}

#[test]
fn a_file_at_the_leaf_is_not_a_directory() {
    let d = tmp();
    std::fs::write(d.path().join("f"), b"x").expect("ok");
    let p = d.str("f");
    assert_eq!(mkdir_all(&p, 0o700).expect_err("fails"), format!("mkdir {p}: not a directory"));
}

#[test]
fn a_file_in_the_middle_names_that_file() {
    let d = tmp();
    std::fs::write(d.path().join("f"), b"x").expect("ok");
    let f = d.str("f");
    assert_eq!(mkdir_all(&d.str("f/sub/leaf"), 0o700).expect_err("fails"), format!("mkdir {f}: not a directory"));
}

#[test]
fn a_denied_parent_is_the_path_named() {
    let d = tmp();
    let locked = d.str("locked");
    std::fs::create_dir(&locked).expect("ok");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("ok");
    if std::fs::create_dir(d.str("locked/probe")).is_ok() {
        return; // running as root: nothing is denied
    }
    let err = mkdir_all(&d.str("locked/x/y"), 0o700).expect_err("fails");
    assert_eq!(err, format!("mkdir {}: permission denied", d.str("locked/x")));
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("ok");
}
