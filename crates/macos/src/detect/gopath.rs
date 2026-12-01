//! Go's `path/filepath` on Unix: `Clean`, `Join`, `Dir`, `Base` and `Rel`, so bundle-relative
//! paths read exactly as the Go build prints them.

/// `filepath.Clean`.
pub fn clean(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let rooted = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|l| *l != "..") {
                    out.pop();
                } else if !rooted {
                    out.push("..");
                }
            }
            _ => out.push(part),
        }
    }
    let body = out.join("/");
    match (rooted, body.is_empty()) {
        (true, _) => format!("/{body}"),
        (false, true) => ".".into(),
        (false, false) => body,
    }
}

/// `filepath.Join`: the non-empty elements joined with `/`, cleaned; "" when all are empty.
pub fn join(parts: &[&str]) -> String {
    let kept: Vec<&str> = parts.iter().copied().filter(|p| !p.is_empty()).collect();
    if kept.is_empty() {
        return String::new();
    }
    clean(&kept.join("/"))
}

/// `filepath.Dir`.
pub fn dir(p: &str) -> String {
    let i = p.rfind('/').map_or(0, |i| i + 1);
    clean(&p[..i])
}

/// `filepath.Base`.
pub fn base(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let p = p.trim_end_matches('/');
    if p.is_empty() {
        return "/".into();
    }
    p.rsplit('/').next().unwrap_or(p).to_string()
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
}
