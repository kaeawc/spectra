//! Streaming scans of binary content (Go's `markerscan.go` and `scanNetworkEndpoints`): Rust and
//! Go fingerprints, and the hosts of embedded URL literals. Files are read through
//! [`Fs::read_at`] in fixed chunks, so a large binary is never held whole.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Mutex;

use spectra_base::fs::Fs;

const RUST_NEEDLES: [&[u8]; 5] = [b"core::panicking", b"rust_panic", b"rustc/", b"panicked at ", b"RUST_BACKTRACE"];
/// The prefix of the `__go_buildinfo` magic.
const GO_NEEDLE: &[u8] = b"\xff Go buildinf:";
const WAILS_NEEDLE: &[u8] = b"github.com/wailsapp/wails";
/// The longest needle; a chunk boundary carries this minus one byte forward.
const MAX_MARKER_LEN: usize = 25;
const MARKER_CHUNK: usize = 1 << 20;

/// The fingerprints one binary carries (Go's `binaryMarkers`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinaryMarkers {
    /// Combined Rust panic-site marker hits.
    pub rust_hits: i64,
    pub has_go_build_id: bool,
    pub is_wails: bool,
}

/// Non-overlapping occurrences of `needle` in `hay`, as Go's `bytes.Count`.
pub fn count(hay: &[u8], needle: &[u8]) -> i64 {
    if needle.is_empty() || hay.len() < needle.len() {
        return 0;
    }
    let (mut n, mut i) = (0, 0);
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            n += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    n
}

/// Whether `hay` contains `needle`.
pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    find(hay, needle).is_some()
}

/// The first index of `needle` in `hay`.
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Go's `countNew`: occurrences of `needle` in `region` that end past the first `carried` bytes.
fn count_new(region: &[u8], carried: usize, needle: &[u8]) -> i64 {
    let start = (carried + 1).saturating_sub(needle.len());
    if start >= region.len() {
        return 0;
    }
    count(&region[start..], needle)
}

/// Streams the file at `path` once and collects every marker (Go's `scanBinaryMarkers`). A file
/// that cannot be read has none.
pub fn scan_binary_markers(fs: &dyn Fs, path: &str) -> BinaryMarkers {
    let mut m = BinaryMarkers::default();
    let mut buf = vec![0u8; MARKER_CHUNK + MAX_MARKER_LEN];
    let (mut carried, mut offset) = (0usize, 0u64);
    loop {
        let n = match fs.read_at(Path::new(path), offset, &mut buf[carried..carried + MARKER_CHUNK]) {
            Ok(n) => n,
            Err(_) => return m,
        };
        if n == 0 {
            return m;
        }
        offset += n as u64;
        let region = &buf[..carried + n];
        for needle in RUST_NEEDLES {
            m.rust_hits += count_new(region, carried, needle);
        }
        if !m.has_go_build_id && count_new(region, carried, GO_NEEDLE) > 0 {
            m.has_go_build_id = true;
        }
        if !m.is_wails && count_new(region, carried, WAILS_NEEDLE) > 0 {
            m.is_wails = true;
        }
        let keep = (MAX_MARKER_LEN - 1).min(region.len());
        let len = region.len();
        buf.copy_within(len - keep..len, 0);
        carried = keep;
    }
}

/// Memoizes marker scans for one detection, so a binary the classifier and the Rust inspector
/// both need is read once (Go's `markerCache`).
pub struct MarkerCache<'a> {
    fs: &'a dyn Fs,
    done: Mutex<HashMap<String, BinaryMarkers>>,
}

impl<'a> MarkerCache<'a> {
    pub fn new(fs: &'a dyn Fs) -> Self {
        MarkerCache { fs, done: Mutex::new(HashMap::new()) }
    }

    pub fn scan(&self, path: &str) -> BinaryMarkers {
        let mut done = self.done.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *done.entry(path.to_string()).or_insert_with(|| scan_binary_markers(self.fs, path))
    }
}

/// Hosts that are too generic to be useful (schema URIs).
const JUNK_HOSTS: [&str; 6] =
    ["www.w3.org", "www.apple.com", "developer.apple.com", "schemas.microsoft.com", "schemas.openxmlformats.org", "json-schema.org"];

const URL_CHUNK: usize = 1 << 20;
const URL_OVERLAP: usize = 256;

/// Adds the lowercased hosts of every `https?://host` literal in the file at `path`, read in
/// 1 MiB chunks with a 256-byte overlap, exactly as Go scans it.
pub fn add_url_hosts(fs: &dyn Fs, path: &str, hosts: &mut BTreeSet<String>) {
    let mut buf = vec![0u8; URL_CHUNK];
    let mut tail: Vec<u8> = Vec::with_capacity(URL_OVERLAP);
    let mut region: Vec<u8> = Vec::with_capacity(URL_OVERLAP + URL_CHUNK);
    let mut offset = 0u64;
    loop {
        let n = match fs.read_at(Path::new(path), offset, &mut buf) {
            Ok(n) => n,
            Err(_) => return,
        };
        if n == 0 {
            return;
        }
        offset += n as u64;
        region.clear();
        region.extend_from_slice(&tail);
        region.extend_from_slice(&buf[..n]);
        for host in url_hosts(&region) {
            hosts.insert(host.to_ascii_lowercase());
        }
        tail.clear();
        tail.extend_from_slice(&region[region.len().saturating_sub(URL_OVERLAP)..]);
    }
}

/// Removes [`JUNK_HOSTS`], as Go filters them.
pub fn without_junk(hosts: BTreeSet<String>) -> Vec<String> {
    hosts.into_iter().filter(|h| !JUNK_HOSTS.contains(&h.as_str())).collect()
}

fn host_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
}

/// The host captures of `(?i)https?://([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})` over `b`, leftmost first
/// and non-overlapping, as Go's `FindAllSubmatch`.
pub fn url_hosts(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match url_match_at(b, i) {
            Some((host_start, host_end)) => {
                out.push(String::from_utf8_lossy(&b[host_start..host_end]).into_owned());
                i = host_end;
            }
            None => i += 1,
        }
    }
    out
}

/// A match starting at `i`: the host's span.
fn url_match_at(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut j = i;
    for want in *b"http" {
        if !b.get(j)?.eq_ignore_ascii_case(&want) {
            return None;
        }
        j += 1;
    }
    // `s?`, case-insensitive: 's', 'S' or U+017F LATIN SMALL LETTER LONG S, which folds to 's'.
    if b.get(j).is_some_and(|c| c.eq_ignore_ascii_case(&b's')) {
        j += 1;
    } else if b.get(j..j + 2) == Some(b"\xc5\xbf".as_slice()) {
        j += 2;
    }
    if b.get(j..j + 3) != Some(b"://".as_slice()) {
        return None;
    }
    let start = j + 3;
    let run_end = start + b[start..].iter().take_while(|c| host_char(**c)).count();
    // The greedy run backtracks to the last '.' (with at least one host character before it)
    // followed by two or more letters; the letters then run as far as they go.
    let mut k = run_end;
    while k > start + 1 {
        k -= 1;
        if b[k] == b'.' && b.get(k + 1).is_some_and(u8::is_ascii_alphabetic) && b.get(k + 2).is_some_and(u8::is_ascii_alphabetic) {
            let letters = b[k + 1..].iter().take_while(|c| c.is_ascii_alphabetic()).count();
            return Some((start, k + 1 + letters));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_base::fs::{DirEntry, FileInfo};
    use std::io;

    /// One file of fixed content.
    struct OneFile(Vec<u8>);

    impl Fs for OneFile {
        fn read(&self, _: &Path) -> io::Result<Vec<u8>> {
            Ok(self.0.clone())
        }
        fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
            Err(io::ErrorKind::NotFound.into())
        }
        fn metadata(&self, _: &Path) -> io::Result<FileInfo> {
            Err(io::ErrorKind::NotFound.into())
        }
        fn symlink_metadata(&self, _: &Path) -> io::Result<FileInfo> {
            Err(io::ErrorKind::NotFound.into())
        }
        fn read_link(&self, _: &Path) -> io::Result<std::path::PathBuf> {
            Err(io::ErrorKind::NotFound.into())
        }
    }

    fn whole(data: &[u8]) -> BinaryMarkers {
        BinaryMarkers {
            rust_hits: RUST_NEEDLES.iter().map(|n| count(data, n)).sum(),
            has_go_build_id: contains(data, GO_NEEDLE),
            is_wails: contains(data, WAILS_NEEDLE),
        }
    }

    // Go: TestScanMarkersReaderChunkBoundaries and TestScanMarkersReaderExactCounts.
    #[test]
    fn chunked_scan_counts_markers_straddling_boundaries_exactly() {
        for at in [MARKER_CHUNK - 7, MARKER_CHUNK - 1, MARKER_CHUNK, 2 * MARKER_CHUNK - 3] {
            let mut data = vec![b'x'; 2 * MARKER_CHUNK + 100];
            data[at..at + 15].copy_from_slice(b"core::panicking");
            data[10..10 + GO_NEEDLE.len()].copy_from_slice(GO_NEEDLE);
            let w = 2 * MARKER_CHUNK + 50;
            data[w..w + WAILS_NEEDLE.len()].copy_from_slice(WAILS_NEEDLE);
            let got = scan_binary_markers(&OneFile(data.clone()), "/x");
            assert_eq!(got, whole(&data), "needle at {at}");
            assert_eq!(got.rust_hits, 1);
        }
        let repeated = b"rustc/".repeat(300_000);
        assert_eq!(scan_binary_markers(&OneFile(repeated.clone()), "/x"), whole(&repeated));
    }

    // Go: TestScanBinaryMarkersFile.
    #[test]
    fn unreadable_file_has_no_markers() {
        struct NoFile;
        impl Fs for NoFile {
            fn read(&self, _: &Path) -> io::Result<Vec<u8>> {
                Err(io::ErrorKind::NotFound.into())
            }
            fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
                Err(io::ErrorKind::NotFound.into())
            }
            fn metadata(&self, _: &Path) -> io::Result<FileInfo> {
                Err(io::ErrorKind::NotFound.into())
            }
            fn symlink_metadata(&self, _: &Path) -> io::Result<FileInfo> {
                Err(io::ErrorKind::NotFound.into())
            }
            fn read_link(&self, _: &Path) -> io::Result<std::path::PathBuf> {
                Err(io::ErrorKind::NotFound.into())
            }
        }
        assert_eq!(scan_binary_markers(&NoFile, "/missing"), BinaryMarkers::default());
    }

    // Go: TestMarkerCacheScansOnce.
    #[test]
    fn marker_cache_scans_once() {
        let fs = OneFile(b"rust_panic rust_panic".to_vec());
        let cache = MarkerCache::new(&fs);
        assert_eq!(cache.scan("/a").rust_hits, 2);
        assert_eq!(cache.scan("/a").rust_hits, 2);
        assert_eq!(cache.done.lock().expect("lock").len(), 1);
    }

    // Go: TestNetworkEndpointsExtraction and TestNodeAppInspectorNetworkEndpointsWithFakeFS.
    #[test]
    fn url_hosts_follow_the_go_regexp() {
        let got = url_hosts(b"x https://api.example.com/v1 HTTP://Telemetry.Example.COM:443 https://a.b.c1 http://x.y https://localhost https://-a.co_x https://e.com.");
        assert_eq!(got, ["api.example.com", "Telemetry.Example.COM", "-a.co", "e.com"]);
        assert_eq!(url_hosts(b"https://1.2.3.4 ftp://a.com hxxp://b.com https://www.w3.org"), ["www.w3.org"]);
        assert_eq!(url_hosts("httpſ://long.example".as_bytes()), ["long.example"]);
        let mut hosts = BTreeSet::new();
        let data = format!("{}https://Telemetry.Example.com/path https://www.w3.org", "x".repeat(300));
        add_url_hosts(&OneFile(data.into_bytes()), "/x", &mut hosts);
        assert_eq!(without_junk(hosts), ["telemetry.example.com"]);
    }
}
