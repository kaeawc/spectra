//! Go's slash-path helpers: `path.Clean`, `path.Dir`, `path.Base` and `path/filepath` on Unix
//! (`Join`, `Ext`, `IsAbs`, `Rel`), so paths are walked and printed as the Go build walks and
//! prints them.

/// `path.Clean`: the shortest equivalent path, by purely lexical processing.
pub fn clean(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let rooted = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            _ => parts.push(part),
        }
    }
    let body = parts.join("/");
    match (rooted, body.is_empty()) {
        (true, _) => format!("/{body}"),
        (false, true) => ".".to_string(),
        (false, false) => body,
    }
}

/// `path.Dir`: everything before the last slash, cleaned.
pub fn dir(p: &str) -> String {
    let cut = p.rfind('/').map_or(0, |i| i + 1);
    clean(&p[..cut])
}

/// `path.Base`: the last element, after trailing slashes are dropped; `.` for an empty path and
/// `/` for one that is all slashes.
pub fn base(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let p = p.trim_end_matches('/');
    if p.is_empty() {
        return "/".to_string();
    }
    p.rsplit('/').next().unwrap_or(p).to_string()
}

/// `filepath.Join` on Unix: the non-empty elements joined with `/`, then cleaned. An empty
/// result stays empty.
pub fn join(elems: &[&str]) -> String {
    let parts: Vec<&str> = elems.iter().copied().filter(|e| !e.is_empty()).collect();
    if parts.is_empty() {
        return String::new();
    }
    clean(&parts.join("/"))
}

/// `filepath.Ext`: the suffix from the final dot of the last element.
pub fn ext(p: &str) -> &str {
    for (i, c) in p.char_indices().rev() {
        match c {
            '/' => return "",
            '.' => return &p[i..],
            _ => {}
        }
    }
    ""
}

/// `filepath.IsAbs`.
pub fn is_abs(p: &str) -> bool {
    p.starts_with('/')
}

/// `filepath.Rel(base, target)`, or `None` where Go returns an error.
pub fn rel(base_path: &str, target: &str) -> Option<String> {
    let b = clean(base_path);
    let t = clean(target);
    if b == t {
        return Some(".".into());
    }
    let b = if b == "." { String::new() } else { b };
    if is_abs(&b) != is_abs(&t) {
        return None;
    }
    let bs: Vec<&str> = b.split('/').filter(|s| !s.is_empty()).collect();
    let ts: Vec<&str> = t.split('/').filter(|s| !s.is_empty()).collect();
    let common = bs.iter().zip(&ts).take_while(|(a, b)| a == b).count();
    if bs[common..].contains(&"..") {
        return None;
    }
    let mut out: Vec<&str> = vec![".."; bs.len() - common];
    out.extend_from_slice(&ts[common..]);
    if out.is_empty() {
        return Some(".".into());
    }
    Some(out.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cases from Go's path.TestClean, TestDir and filepath.TestJoin.
    #[test]
    fn clean_matches_go() {
        for (input, want) in [
            ("", "."),
            ("abc", "abc"),
            ("abc/def", "abc/def"),
            ("..", ".."),
            ("../..", "../.."),
            ("/", "/"),
            ("abc/", "abc"),
            ("/abc/def/", "/abc/def"),
            ("abc//def//ghi", "abc/def/ghi"),
            ("//abc", "/abc"),
            ("abc/./def", "abc/def"),
            ("/./abc/def", "/abc/def"),
            ("abc/../../././../def", "../../def"),
            ("/abc/def/../../..", "/"),
            ("/../abc", "/abc"),
            ("abc/def/../ghi/../jkl", "abc/jkl"),
        ] {
            assert_eq!(clean(input), want, "clean({input:?})");
        }
    }

    #[test]
    fn dir_matches_go() {
        for (input, want) in [("", "."), (".", "."), ("/.", "/"), ("/", "/"), ("x/", "x"), ("abc", "."), ("/a/b", "/a"), ("/a", "/")] {
            assert_eq!(dir(input), want, "dir({input:?})");
        }
    }

    #[test]
    fn join_matches_go() {
        assert_eq!(join(&["a", "b", "c"]), "a/b/c");
        assert_eq!(join(&["", "b"]), "b");
        assert_eq!(join(&["", ""]), "");
        assert_eq!(join(&["/sys/fs/cgroup", "/"]), "/sys/fs/cgroup");
        assert_eq!(join(&["/sys/fs/cgroup", "/svc.slice/a.service", "memory.max"]), "/sys/fs/cgroup/svc.slice/a.service/memory.max");
        assert_eq!(join(&["/proc", "pressure", "cpu"]), "/proc/pressure/cpu");
    }

    // From the macOS detector's copy.
    #[test]
    fn clean_join_dir_base_match_go() {
        assert_eq!(clean("/a//b/./c/../d/"), "/a/b/d");
        assert_eq!(clean("../x/.."), "..");
        assert_eq!(clean("/../x"), "/x");
        assert_eq!(join(&["/Apps/X.app", "Contents", "", "Info.plist"]), "/Apps/X.app/Contents/Info.plist");
        assert_eq!(join(&["", "a"]), "a");
        assert_eq!(dir("/a/b/c"), "/a/b");
        assert_eq!(dir("c"), ".");
        assert_eq!(dir(""), ".");
        assert_eq!(dir("/"), "/");
        assert_eq!(base("/a/b.app/"), "b.app");
        assert_eq!(base(""), ".");
    }

    #[test]
    fn rel_matches_go() {
        assert_eq!(rel("/A.app", "/A.app/Contents/runtime").as_deref(), Some("Contents/runtime"));
        assert_eq!(rel("/A.app", "/A.app").as_deref(), Some("."));
        assert_eq!(rel("/A.app", "/B/x").as_deref(), Some("../B/x"));
        assert_eq!(rel("/A.app", "rel/x"), None);
        assert_eq!(rel("a/b", "a/c").as_deref(), Some("../c"));
    }

    // From the classifier's copy.
    #[test]
    fn base_and_ext_match_go() {
        for (p, want) in [("", "."), ("/", "/"), ("/a/b/", "b"), ("a", "a"), ("/x/y.app", "y.app")] {
            assert_eq!(base(p), want, "{p:?}");
        }
        for (p, want) in [("/a/b.app", ".app"), ("/a.app/b", ""), ("x", ""), ("/a/.b", ".b")] {
            assert_eq!(ext(p), want, "{p:?}");
        }
    }

    // From the process-family, release and JVM attach copies of `filepath.Base`.
    #[test]
    fn base_matches_go() {
        for (p, want) in [
            ("", "."),
            ("/", "/"),
            ("///", "/"),
            ("a/b", "b"),
            ("a/b/", "b"),
            ("b", "b"),
            ("x", "x"),
            ("/usr/bin/x", "x"),
            ("/x/spectra_v1_linux_amd64.tar.gz", "spectra_v1_linux_amd64.tar.gz"),
        ] {
            assert_eq!(base(p), want, "{p:?}");
        }
    }
}
