//! Bundle identifiers used at command and SQL boundaries (Go's `internal/bundleid`).

/// Whether `s` only holds characters allowed in reverse-DNS bundle identifiers. Stricter than
/// `CFBundleIdentifier` on purpose: callers use it as an allowlist before a bundle ID reaches a
/// `sqlite3` query, where bind parameters are not available.
pub fn valid(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|r| r.is_ascii_alphanumeric() || matches!(r, '.' | '-' | '_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Go: TestValid.
    #[test]
    fn valid_accepts_reverse_dns_only() {
        for s in ["com.docker.docker", "app.tuple.app", "Test-name_2"] {
            assert!(valid(s), "{s}");
        }
        for s in ["", "evil; DROP TABLE", "with space", "x'; --", "quote'in", "café.app"] {
            assert!(!valid(s), "{s}");
        }
    }
}
