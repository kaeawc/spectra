//! Hands the source checkout's revision to `spectra-helper --version`, as the Go toolchain embeds
//! `vcs.revision` and `vcs.modified` for Go's `buildversion.Resolve`: `SPECTRA_GIT_REVISION` is
//! `git rev-parse HEAD`, `SPECTRA_GIT_DIRTY` is `true` when `git status --porcelain` lists
//! anything. Neither is set outside Spectra's own checkout (a packaged or vendored crate).
//!
//! The dirty flag is best effort: the script reruns when HEAD, the index or the branch moves, or
//! a file in this crate changes, not on every unstaged edit elsewhere (#879).

#![allow(clippy::disallowed_methods)] // a build script has no seams to inject

use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).current_dir(env!("CARGO_MANIFEST_DIR")).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

fn main() {
    println!("cargo:rerun-if-env-changed=SPECTRA_VERSION");
    // Only Spectra's own checkout: a crate vendored into another repository is not its revision.
    if git(&["rev-parse", "--show-prefix"]).as_deref() != Some("crates/helper/") {
        return;
    }
    let (Some(git_dir), Some(common_dir)) = (git(&["rev-parse", "--absolute-git-dir"]), git(&["rev-parse", "--git-common-dir"])) else {
        return;
    };
    let git_dir = Path::new(&git_dir);
    // A worktree's HEAD and index are its own; branch refs live in the common dir.
    let common_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(common_dir);
    println!("cargo:rerun-if-changed={}", git_dir.join("HEAD").display());
    println!("cargo:rerun-if-changed={}", git_dir.join("index").display());
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
        let loose = common_dir.join(&branch);
        let refs = if loose.exists() { loose } else { common_dir.join("packed-refs") };
        println!("cargo:rerun-if-changed={}", refs.display());
    }
    println!("cargo:rerun-if-changed=src");
    let Some(rev) = git(&["rev-parse", "HEAD"]) else { return };
    println!("cargo:rustc-env=SPECTRA_GIT_REVISION={rev}");
    let dirty = git(&["status", "--porcelain"]).is_some_and(|s| !s.is_empty());
    println!("cargo:rustc-env=SPECTRA_GIT_DIRTY={dirty}");
}
