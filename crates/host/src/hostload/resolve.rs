//! `filepath.Abs` and `filepath.EvalSymlinks` over the seams, so `--root` is made absolute and
//! symlink-resolved the way Go does it (`lsof` reports resolved cwds, such as `/private/tmp` for
//! `/tmp`).

use std::path::Path;

use spectra_base::fs::{FileType, Fs};

use crate::pressure::gopath;

/// Go's `filepath.Abs` on Unix: `path` cleaned when it is absolute, else joined onto `cwd`.
/// `None` when it is relative and the working directory is unknown.
pub fn abs(path: &str, cwd: Option<&str>) -> Option<String> {
    if path.starts_with('/') {
        return Some(gopath::clean(path));
    }
    Some(gopath::join(&[cwd?, path]))
}

/// The index of the last `/` in `dest` at or after `from`.
fn last_sep(dest: &str, from: usize) -> Option<usize> {
    dest.rfind('/').filter(|&r| r >= from)
}

/// Go's `filepath.EvalSymlinks` (`walkSymlinks`) on Unix: every component must exist; `..` after
/// a symlink applies to the resolved prefix; more than 255 links is an error.
pub fn eval_symlinks(fs: &dyn Fs, path: &str) -> Result<String, String> {
    let mut path = path.to_string();
    let vol_len = usize::from(path.starts_with('/'));
    let vol = path[..vol_len].to_string();
    let mut dest = vol.clone();
    let mut links = 0;
    let mut start = vol_len;
    while start < path.len() {
        let bytes = path.as_bytes();
        while start < bytes.len() && bytes[start] == b'/' {
            start += 1;
        }
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'/' {
            end += 1;
        }
        if end == start {
            break;
        }
        let comp = path[start..end].to_string();
        if comp == "." {
            start = end;
            continue;
        }
        if comp == ".." {
            // Back up to the previous component if possible.
            match last_sep(&dest, vol_len) {
                Some(r) if &dest[r + 1..] != ".." => dest.truncate(r),
                _ => {
                    // Either the path has no slashes or it ends in a ".." that had to be kept.
                    if dest.len() > vol_len {
                        dest.push('/');
                    }
                    dest.push_str("..");
                }
            }
            start = end;
            continue;
        }
        // An ordinary component: add it to the result.
        if !dest.is_empty() && !dest.ends_with('/') {
            dest.push('/');
        }
        dest.push_str(&comp);
        let fi = fs.symlink_metadata(Path::new(&dest)).map_err(|e| format!("lstat {dest}: {e}"))?;
        if fi.file_type != FileType::Symlink {
            if fi.file_type != FileType::Dir && end < path.len() {
                return Err(format!("lstat {dest}: not a directory"));
            }
            start = end;
            continue;
        }
        links += 1;
        if links > 255 {
            return Err("EvalSymlinks: too many links".to_string());
        }
        let link = fs.read_link(Path::new(&dest)).map_err(|e| format!("readlink {dest}: {e}"))?;
        let link = link.to_str().ok_or("readlink: not UTF-8")?.to_string();
        path = format!("{link}{}", &path[end..]);
        if link.starts_with('/') {
            // A symlink to an absolute path.
            dest = "/".to_string();
            end = 1;
        } else {
            // A symlink to a relative path: replace the last path component in dest.
            match last_sep(&dest, vol_len) {
                Some(r) => dest.truncate(r),
                None => dest = vol.clone(),
            }
            end = 0;
        }
        start = end;
    }
    Ok(gopath::clean(&dest))
}
