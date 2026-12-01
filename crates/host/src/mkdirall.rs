//! Go's `os.MkdirAll` on the real filesystem, with its error texts: the error names the path
//! component that failed (a parent, not always the leaf), and a path that exists as a file is
//! `not a directory`, never `file exists`.

use crate::goerr;

/// Go's `os.MkdirAll(path, perm)`. `Err` is Go's `os.PathError` text, `mkdir <path>: <errno>`.
#[allow(clippy::disallowed_methods)] // the real filesystem
pub fn mkdir_all(path: &str, perm: u32) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::metadata(path) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => return Err(format!("mkdir {path}: not a directory")),
        Err(_) => {}
    }
    let trimmed = path.trim_end_matches('/');
    if let Some(j) = trimmed.rfind('/')
        && j >= 1
    {
        mkdir_all(&trimmed[..j], perm)?;
    }
    match std::fs::DirBuilder::new().mode(perm).create(path) {
        Ok(()) => Ok(()),
        Err(_) if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) => Ok(()),
        Err(e) => Err(goerr::path_error("mkdir", path, &e)),
    }
}

#[cfg(test)]
mod tests;
