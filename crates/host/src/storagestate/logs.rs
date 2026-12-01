//! Log-shaped files under the well-known log directories (Go's `storagestate/logs.go`).

use std::path::Path;

use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use spectra_base::env::Env;
use spectra_base::fs::{FileInfo, FileType, Fs};
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::Kind;

use super::walk::disk_bytes;
use crate::pressure::gopath;

/// One log-shaped file discovered on disk. `owner` is best-effort attribution to the macOS app
/// directory the file lives under (for example `Slack`); empty when the path has no recognizable
/// owner.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogFile {
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub owner: String,
    pub size_bytes: i64,
    #[serde(rename = "mtime")]
    pub mod_time: GoTime,
}

/// Go's `CollectLogFiles`: walks the well-known log directories and returns each log-shaped
/// regular file, largest first. A file is log-shaped if it sits under a `/Logs/` directory or has
/// a `.log` suffix. Roots: `~/Library/Logs`, `~/Library/Application Support/<app>/Logs` (one level
/// deep), `/Library/Logs` and `/var/log` on macOS; `/var/log` and the XDG state dir on Linux.
/// Symlinks are not followed and unreadable entries are skipped silently. Times are shown in
/// `tz`, as Go's `time.Local`.
pub fn collect_log_files(fs: &dyn Fs, env: &dyn Env, tz: &TimeZone, home: &str, os: Kind) -> Vec<LogFile> {
    let os = os.resolve();
    let mut w = LogWalker { fs, tz, out: Vec::new() };
    for root in log_roots(os, home, env) {
        w.root(&root, "");
    }
    if os != Kind::Linux {
        w.app_support(&gopath::join(&[home, "Library", "Application Support"]));
    }
    let mut out = w.out;
    out.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then_with(|| a.path.cmp(&b.path)));
    out
}

/// The log directories to scan for `os`.
pub fn log_roots(os: Kind, home: &str, env: &dyn Env) -> Vec<String> {
    if os == Kind::Linux {
        let state_dir = env.var("XDG_STATE_HOME").filter(|x| !x.is_empty()).unwrap_or_else(|| gopath::join(&[home, ".local", "state"]));
        return vec!["/var/log".to_string(), state_dir];
    }
    vec![gopath::join(&[home, "Library", "Logs"]), "/Library/Logs".to_string(), "/var/log".to_string()]
}

struct LogWalker<'a> {
    fs: &'a dyn Fs,
    tz: &'a TimeZone,
    out: Vec<LogFile>,
}

impl LogWalker<'_> {
    /// Scans one log root; `owner`, when non-empty, is attached to every result.
    fn root(&mut self, root: &str, owner: &str) {
        let Ok(fi) = self.fs.symlink_metadata(Path::new(root)) else { return };
        if fi.file_type != FileType::Dir {
            if is_log_shaped_file(root) {
                let f = self.log_file(root, owner, &fi);
                self.out.push(f);
            }
            return;
        }
        self.dir(root, owner);
    }

    /// `~/Library/Application Support/<app>/Logs` for each top-level app directory; other
    /// subdirectories are ignored to keep the cost low.
    fn app_support(&mut self, app_support: &str) {
        let Ok(entries) = self.fs.read_dir(Path::new(app_support)) else { return };
        for e in entries.iter().filter(|e| e.file_type == FileType::Dir) {
            self.root(&gopath::join(&[app_support, &e.name, "Logs"]), &e.name);
        }
    }

    /// Records the log-shaped files in `path`, then walks its subdirectories.
    fn dir(&mut self, path: &str, owner: &str) {
        // Entries read before an error are still walked, so an error leaves a short list.
        let entries = self.fs.read_dir(Path::new(path)).unwrap_or_default();
        let mut dirs = Vec::new();
        for e in entries {
            let full = gopath::join(&[path, &e.name]);
            if e.file_type == FileType::Dir {
                dirs.push(full);
                continue;
            }
            if !is_log_shaped_file(&full) {
                continue;
            }
            let Ok(fi) = self.fs.symlink_metadata(Path::new(&full)) else { continue };
            let f = self.log_file(&full, owner, &fi);
            self.out.push(f);
        }
        for d in dirs {
            self.dir(&d, owner);
        }
    }

    fn log_file(&self, path: &str, owner: &str, fi: &FileInfo) -> LogFile {
        let (secs, nanos) = fi.modified.unwrap_or((0, 0));
        let instant = jiff::Timestamp::new(secs, i32::try_from(nanos).unwrap_or(0)).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
        LogFile {
            path: path.to_string(),
            owner: owner.to_string(),
            size_bytes: disk_bytes(fi),
            mod_time: GoTime { instant, offset: self.tz.to_offset(instant) },
        }
    }
}

/// Go's `isLogShapedFile`: under a `/Logs/` directory or a `.log` suffix. Same predicate as the
/// process-deep heuristic so output is consistent across the two paths.
pub fn is_log_shaped_file(path: &str) -> bool {
    !path.is_empty() && (path.ends_with(".log") || path.contains("/Logs/"))
}
