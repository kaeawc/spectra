use std::sync::atomic::{AtomicUsize, Ordering};

use spectra_base::clock::{Clock, FakeClock};
use spectra_base::fs::{FileInfo, FileType, Fs};

use super::*;

fn entry(pid: i64, name: &str) -> PidEntry {
    PidEntry { pid, name: name.to_string() }
}

#[test]
fn pids_match_by_prefix_or_by_name() {
    let entries = [entry(100, "launchd"), entry(1234, "java"), entry(1299, "zsh"), entry(7, "Gradle Daemon")];
    let got = |prefix: &str| complete_pids(&entries, prefix).0;
    assert_eq!(got(""), ["7", "100", "1234", "1299"]);
    assert_eq!(got("12"), ["1234", "1299"]);
    assert_eq!(got("gradle"), ["7"]);
    assert_eq!(got("JAVA"), ["1234"]);
    // A number is a prefix of the pid, never of the name; so is a signed one.
    assert!(got("+1").is_empty() && got("-1").is_empty());
    assert!(got("zz").is_empty());
}

#[test]
fn completions_are_capped_with_more_flagged() {
    let entries: Vec<PidEntry> = (1..=120).map(|p| entry(p, "p")).collect();
    let (values, more) = complete_pids(&entries, "");
    assert_eq!((values.len(), more), (MAX_COMPLETIONS, true));
    assert_eq!(values[0], "1");
    let (values, more) = complete_pids(&entries[..50], "");
    assert_eq!((values.len(), more), (50, false));
}

#[test]
fn integers_are_gos_atoi() {
    for yes in ["0", "7", "007", "+5", "-5", "9223372036854775807"] {
        assert!(is_int(yes), "{yes}");
    }
    for no in ["", "+", "-", "1a", " 1", "1.5", "9223372036854775808", "٣"] {
        assert!(!is_int(no), "{no}");
    }
}

/// A directory tree for completion: `/` > `work` > {`alpha`, `alps`, `.hid`, `file`, `link` -> a directory}.
struct Tree;

impl Fs for Tree {
    fn read(&self, _: &Path) -> std::io::Result<Vec<u8>> {
        Err(std::io::ErrorKind::NotFound.into())
    }

    fn read_dir(&self, path: &Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        let d = |name: &str, file_type| spectra_base::fs::DirEntry { name: name.to_string(), file_type };
        match path.to_str() {
            Some("/work") => Ok(vec![
                d(".hid", FileType::Dir),
                d("alpha", FileType::Dir),
                d("alps", FileType::Dir),
                d("file", FileType::File),
                d("link", FileType::Symlink),
                d("deadlink", FileType::Symlink),
                d("other", FileType::Dir),
            ]),
            Some("/") => Ok(vec![d("work", FileType::Dir)]),
            Some("/home/u") => Ok(vec![d("src", FileType::Dir), d(".cache", FileType::Dir)]),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        }
    }

    fn metadata(&self, path: &Path) -> std::io::Result<FileInfo> {
        let dir = matches!(path.to_str(), Some("/work/link"));
        if !dir && path.to_str() != Some("/work/file") {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        Ok(FileInfo {
            file_type: if dir { FileType::Dir } else { FileType::File },
            len: 0,
            mode: 0,
            modified: None,
            dev: 0,
            ino: 0,
            ctime: None,
            nlink: 1,
            uid: 0,
            blocks: 0,
        })
    }

    fn symlink_metadata(&self, path: &Path) -> std::io::Result<FileInfo> {
        self.metadata(path)
    }

    fn read_link(&self, _: &Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::ErrorKind::NotFound.into())
    }
}

#[test]
fn directories_complete_from_a_prefix() {
    let home = Some("/home/u".to_string());
    let dirs = |prefix: &str| complete_dirs(&Tree, home.clone(), prefix).0;
    assert_eq!(dirs("/work/al"), ["/work/alpha", "/work/alps"]);
    assert_eq!(dirs("/work/"), ["/work/alpha", "/work/alps", "/work/link", "/work/other"]);
    assert_eq!(dirs("/work/."), ["/work/.hid"]);
    assert_eq!(dirs("//work//al"), ["/work/alpha", "/work/alps"]);
    assert_eq!(dirs("/wor"), ["/work"]);
    assert_eq!(dirs("~/"), ["/home/u/src"]);
    assert_eq!(dirs("~"), Vec::<String>::new());
    assert_eq!(dirs(""), ["/home/u/src"]);
    assert!(dirs("relative").is_empty() && dirs("/nodir/x").is_empty());
    assert!(complete_dirs(&Tree, None, "~/x").0.is_empty() && complete_dirs(&Tree, None, "").0.is_empty());
}

#[test]
fn a_listing_is_reused_for_its_ttl_then_refreshed() {
    let clock = FakeClock::new("2026-11-20T12:00:00Z".parse().expect("t"));
    let loads = Arc::new(AtomicUsize::new(0));
    let load: Load<String> = {
        let loads = Arc::clone(&loads);
        Arc::new(move || vec![format!("load-{}", loads.fetch_add(1, Ordering::SeqCst) + 1)])
    };
    let listing = Arc::new(Listing::<String>::default());
    let cancel = Cancel::new();
    let get = |now| listing.get(now, Duration::from_secs(5), &cancel, &load);
    assert_eq!(*get(clock.now()), ["load-1"]);
    assert_eq!(*get(clock.now()), ["load-1"]);
    clock.advance(Duration::from_secs(1));
    assert_eq!(*get(clock.now()), ["load-1"], "within the TTL");
    clock.advance(Duration::from_secs(2));
    assert_eq!(*get(clock.now()), ["load-2"], "past the TTL");
    assert_eq!(loads.load(Ordering::SeqCst), 2);
}

#[test]
fn a_slow_listing_answers_from_the_last_one() {
    let listing = Arc::new(Listing::<i64>::default());
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let load: Load<i64> = {
        let gate = Arc::clone(&gate);
        Arc::new(move || {
            let (m, cv) = &*gate;
            let mut open = lock(m);
            while !*open {
                open = cv.wait(open).unwrap_or_else(|e| e.into_inner());
            }
            vec![4242]
        })
    };
    let cancel = Cancel::new();
    let now: Timestamp = "2026-11-20T12:00:00Z".parse().expect("t");
    // Nothing yet within the budget.
    assert!(listing.get(now, Duration::from_millis(30), &cancel, &load).is_empty());
    // A cancelled request stops waiting.
    cancel.cancel();
    assert!(listing.get(now, Duration::from_secs(30), &cancel, &load).is_empty());
    let (m, cv) = &*gate;
    *lock(m) = true;
    cv.notify_all();
    let fresh = Cancel::new();
    assert_eq!(*listing.get(now, Duration::from_secs(5), &fresh, &load), [4242]);
}

#[test]
fn warming_starts_one_refresh_unless_the_listing_was_taken() {
    let listing = Arc::new(Listing::<i64>::default());
    let loads = Arc::new(AtomicUsize::new(0));
    let load: Load<i64> = {
        let loads = Arc::clone(&loads);
        Arc::new(move || {
            loads.fetch_add(1, Ordering::SeqCst);
            vec![1]
        })
    };
    let now: Timestamp = "2026-11-20T12:00:00Z".parse().expect("t");
    listing.warm(now, &load);
    let cancel = Cancel::new();
    assert_eq!(*listing.get(now, Duration::from_secs(5), &cancel, &load), [1]);
    listing.warm(now, &load);
    assert_eq!(*listing.get(now, Duration::from_secs(5), &cancel, &load), [1]);
    assert_eq!(loads.load(Ordering::SeqCst), 1);
}
