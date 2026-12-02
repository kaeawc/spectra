//! Shared by the integration tests: a scratch directory and an in-process `spectra-release`.
#![allow(dead_code, clippy::disallowed_methods)] // tests build their inputs on the real filesystem

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use spectra_base::env::MapEnv;
use spectra_base::fs::OsFs;

static N: AtomicU64 = AtomicU64::new(0);

/// A fresh, empty directory, removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(tag: &str) -> Self {
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("spectra-release-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    pub fn s(&self, rel: &str) -> String {
        self.path(rel).to_string_lossy().into_owned()
    }

    pub fn write(&self, rel: &str, data: &[u8]) {
        let p = self.path(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, data).expect("write");
    }

    pub fn read(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.path(rel)).expect("read")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every file under `dir`, relative to it.
pub fn files(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).expect("read_dir") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p.strip_prefix(dir).expect("prefix").to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}

/// The outcome of one run.
pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `spectra-release args` in process with `env` and a seed source that yields `seed`.
pub fn run(args: &[String], env: &[(&str, &str)], seed: [u8; 32]) -> Run {
    let env = MapEnv::new(env.iter().copied());
    let random = move |buf: &mut [u8]| {
        buf.copy_from_slice(&seed[..buf.len()]);
        Ok(())
    };
    let ctx = spectra_release::Ctx { env: &env, fs: &OsFs, random: &random };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = spectra_release::run(args, &ctx, &mut out, &mut err);
    Run { code, stdout: String::from_utf8(out).expect("stdout"), stderr: String::from_utf8(err).expect("stderr") }
}

pub fn strings(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_string()).collect()
}
