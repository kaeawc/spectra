//! A JVM's launch class path from its argv and working directory (kernel reads; the JVM is not
//! contacted), resolved against a dump's frame classes (Go's `code_source_finder.go`).

use std::collections::BTreeMap;

use super::classpath::parse_launch_args;
use super::codesource::{CodeSource, Resolver, Seams};
use crate::threadinspect::Snapshot;

/// Go's `CodeSourceFinder`: `argv` and `cwd` read another process (Go's `process.Argv` and
/// `process.CwdReader`); `Err` is the reason it could not be read.
pub struct CodeSourceFinder<'a> {
    pub argv: &'a dyn Fn(i64) -> Result<Vec<String>, String>,
    pub cwd: &'a dyn Fn(i64) -> Result<String, String>,
    pub resolver: &'a Resolver,
}

impl CodeSourceFinder<'_> {
    /// Go's `Find`: the dump's frame classes mapped to their jar or class file; `None` when the
    /// launch class path cannot be read. The working directory is read only when a relative
    /// entry needs it.
    pub fn find(&self, s: &Seams<'_>, pid: i64, dump: &Snapshot) -> Option<BTreeMap<String, CodeSource>> {
        let argv = (self.argv)(pid).ok().filter(|a| !a.is_empty())?;
        let cp = parse_launch_args(&argv);
        if cp.unknown {
            return None;
        }
        let cwd = if cp.needs_cwd() { (self.cwd)(pid).unwrap_or_default() } else { String::new() };
        self.resolver.code_sources_for_dump(s, dump, &cp, &cwd)
    }
}
