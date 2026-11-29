//! Short temporary directories for test sockets: `$TMPDIR` on macOS is too long for a 104-byte
//! `sun_path`, so tests use `/tmp/sd-XXXXXX`, removed on drop.

#![allow(clippy::disallowed_methods)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct ShortDir(PathBuf);

impl ShortDir {
    pub fn new() -> ShortDir {
        static N: AtomicU64 = AtomicU64::new(0);
        loop {
            let n = N.fetch_add(1, Ordering::SeqCst);
            let p = PathBuf::from(format!("/tmp/sd-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                return ShortDir(p);
            }
        }
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn str(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for ShortDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
