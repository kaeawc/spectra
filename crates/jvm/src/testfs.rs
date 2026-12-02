//! An in-memory [`Fs`] for unit tests: files (any bytes) at absolute paths, directories implied by
//! them, and symlinks.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};

#[derive(Default)]
pub struct MapFs {
    files: BTreeMap<PathBuf, Vec<u8>>,
    links: BTreeMap<PathBuf, PathBuf>,
    owners: BTreeMap<PathBuf, (u32, u32)>,
    executables: BTreeSet<PathBuf>,
}

impl MapFs {
    pub fn new<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> MapFs {
        MapFs {
            files: files.into_iter().map(|(p, c)| (PathBuf::from(p), c.to_vec())).collect(),
            links: BTreeMap::new(),
            owners: BTreeMap::new(),
            executables: BTreeSet::new(),
        }
    }

    /// Gives files mode `0755` instead of `0644` (`with_owners` still overrides it).
    pub fn with_executables<'a>(mut self, paths: impl IntoIterator<Item = &'a str>) -> MapFs {
        self.executables.extend(paths.into_iter().map(PathBuf::from));
        self
    }

    /// Sets the owner uid and permission bits of files or directories; others are root's, files
    /// `0644` and directories `0755`.
    pub fn with_owners<'a>(mut self, owners: impl IntoIterator<Item = (&'a str, u32, u32)>) -> MapFs {
        self.owners.extend(owners.into_iter().map(|(p, uid, mode)| (PathBuf::from(p), (uid, mode))));
        self
    }

    fn owned(&self, path: &Path, mut info: FileInfo) -> FileInfo {
        if let Some(&(uid, mode)) = self.owners.get(path) {
            (info.uid, info.mode) = (uid, mode);
        }
        info
    }

    pub fn with_links<'a>(mut self, links: impl IntoIterator<Item = (&'a str, &'a str)>) -> MapFs {
        self.links.extend(links.into_iter().map(|(l, t)| (PathBuf::from(l), PathBuf::from(t))));
        self
    }

    fn info(file_type: FileType, len: u64) -> FileInfo {
        FileInfo {
            file_type,
            len,
            mode: 0o644,
            modified: Some((1_700_000_000, 0)),
            dev: 0,
            ino: 0,
            ctime: None,
            uid: 0,
            nlink: 1,
            blocks: 0,
        }
    }
}

fn not_found() -> io::Error {
    io::Error::from_raw_os_error(2)
}

impl Fs for MapFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.files.get(path).cloned().ok_or_else(not_found)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let mut names: BTreeMap<String, FileType> = BTreeMap::new();
        for key in self.files.keys() {
            let Ok(rest) = key.strip_prefix(path) else { continue };
            let mut parts = rest.iter();
            let Some(first) = parts.next().and_then(|p| p.to_str()) else { continue };
            let kind = if parts.next().is_some() { FileType::Dir } else { FileType::File };
            names.entry(first.to_string()).or_insert(kind);
        }
        if names.is_empty() {
            return Err(not_found());
        }
        Ok(names.into_iter().map(|(name, file_type)| DirEntry { name, file_type }).collect())
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        if let Some(c) = self.files.get(path) {
            let mode = if self.executables.contains(path) { 0o755 } else { 0o644 };
            return Ok(self.owned(path, FileInfo { mode, ..MapFs::info(FileType::File, c.len() as u64) }));
        }
        if self.files.keys().any(|k| k.starts_with(path) && k != path) {
            return Ok(self.owned(path, FileInfo { mode: 0o755, ..MapFs::info(FileType::Dir, 0) }));
        }
        Err(not_found())
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        if self.links.contains_key(path) {
            return Ok(MapFs::info(FileType::Symlink, 0));
        }
        self.metadata(path)
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        self.links.get(path).cloned().ok_or_else(|| io::Error::other("MapFs: not a symlink"))
    }
}
