//! The real path of a watch root (Go's `diskusage.ResolveRoot`), over the seams.

use spectra_base::fs::Fs;

use crate::hostload::resolve;
use crate::pressure::gopath;

/// Go's `diskusage.ResolveRoot`: the real absolute path of `root`. `filepath.EvalSymlinks`
/// cleans `..` lexically first, which is wrong after a symlink, so `..` is applied to the
/// already-resolved prefix instead. `cwd` is the working directory (`None` when unknown).
pub fn resolve_root(fs: &dyn Fs, cwd: Option<&str>, root: &str) -> Result<String, String> {
    let mut cur = match cwd {
        Some(c) => resolve::eval_symlinks(fs, &gopath::clean(c)).map_err(|e| format!("resolve cwd: {e}"))?,
        None => return Err("resolve cwd: working directory unknown".to_string()),
    };
    if root.starts_with('/') {
        cur = "/".to_string();
    }
    for c in root.split('/') {
        match c {
            "" | "." => {}
            ".." => cur = gopath::dir(&cur),
            _ => cur = resolve::eval_symlinks(fs, &gopath::join(&[&cur, c])).map_err(|e| format!("resolve {root}: {e}"))?,
        }
    }
    Ok(cur)
}
