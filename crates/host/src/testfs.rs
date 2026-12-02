//! An in-memory [`Fs`] for unit tests: files at absolute paths, directories implied by them.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};

#[derive(Default)]
pub struct MapFs(BTreeMap<PathBuf, Vec<u8>>, BTreeMap<PathBuf, PathBuf>);

impl MapFs {
    pub fn new<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> MapFs {
        MapFs(files.into_iter().map(|(p, c)| (PathBuf::from(p), c.as_bytes().to_vec())).collect(), BTreeMap::new())
    }

    /// Adds symlinks (`link`, `target`): they read back through `read_link` and are found by
    /// `symlink_metadata` as symlinks.
    pub fn with_links<'a>(mut self, links: impl IntoIterator<Item = (&'a str, &'a str)>) -> MapFs {
        self.1.extend(links.into_iter().map(|(l, t)| (PathBuf::from(l), PathBuf::from(t))));
        self
    }

    fn info(file_type: FileType, len: u64) -> FileInfo {
        FileInfo { file_type, len, mode: 0o644, modified: None, dev: 0, ino: 0, ctime: None, uid: 0, nlink: 1, blocks: 0 }
    }
}

fn not_found() -> io::Error {
    io::Error::from_raw_os_error(2)
}

impl Fs for MapFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.0.get(path).cloned().ok_or_else(not_found)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let mut names: BTreeMap<String, FileType> = BTreeMap::new();
        let links = self.1.keys().map(|k| (k, FileType::Symlink));
        for (key, leaf) in self.0.keys().map(|k| (k, FileType::File)).chain(links) {
            let Ok(rest) = key.strip_prefix(path) else { continue };
            let mut parts = rest.iter();
            let Some(first) = parts.next().and_then(|p| p.to_str()) else { continue };
            let kind = if parts.next().is_some() { FileType::Dir } else { leaf };
            names.entry(first.to_string()).or_insert(kind);
        }
        if names.is_empty() {
            return Err(not_found());
        }
        Ok(names.into_iter().map(|(name, file_type)| DirEntry { name, file_type }).collect())
    }

    fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
        if let Some(c) = self.0.get(path) {
            return Ok(MapFs::info(FileType::File, c.len() as u64));
        }
        if self.0.keys().chain(self.1.keys()).any(|k| k.starts_with(path)) {
            return Ok(MapFs::info(FileType::Dir, 0));
        }
        Err(not_found())
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
        if self.1.contains_key(path) {
            return Ok(MapFs::info(FileType::Symlink, 0));
        }
        self.metadata(path)
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        self.1.get(path).cloned().ok_or_else(|| io::Error::other("MapFs: not a symlink"))
    }
}
