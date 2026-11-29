//! Hands the source checkout's revision to `spectra-helper --version`, as the Go toolchain embeds
//! `vcs.revision` and `vcs.modified` for Go's `buildversion.Resolve`: `SPECTRA_GIT_REVISION` is
//! `git rev-parse HEAD`, `SPECTRA_GIT_DIRTY` is `true` when `git status --porcelain` lists
//! anything. Outside a checkout (a packaged crate) neither is set.

#![allow(clippy::disallowed_methods)] // a build script has no seams to inject

use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).current_dir(env!("CARGO_MANIFEST_DIR")).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

fn main() {
    println!("cargo:rerun-if-env-changed=SPECTRA_VERSION");
    let Some(git_dir) = git(&["rev-parse", "--absolute-git-dir"]) else { return };
    let git_dir = Path::new(&git_dir);
    // A new commit moves HEAD or the branch it names; staging changes the index.
    println!("cargo:rerun-if-changed={}", git_dir.join("HEAD").display());
    println!("cargo:rerun-if-changed={}", git_dir.join("index").display());
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
        println!("cargo:rerun-if-changed={}", git_dir.join(branch).display());
    }
    let Some(rev) = git(&["rev-parse", "HEAD"]) else { return };
    println!("cargo:rustc-env=SPECTRA_GIT_REVISION={rev}");
    let dirty = git(&["status", "--porcelain"]).is_some_and(|s| !s.is_empty());
    println!("cargo:rustc-env=SPECTRA_GIT_DIRTY={dirty}");
}
