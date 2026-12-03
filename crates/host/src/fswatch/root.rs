//! The real path of a watch root (Go's `diskusage.ResolveRoot`), over the seams.

use spectra_base::fs::Fs;

use crate::diskusage;
use crate::pressure::gopath;

/// Go's `diskusage.ResolveRoot`: the real absolute path of `root` ([`diskusage::resolve_root_from`]).
/// `cwd` is the working directory (`None` when unknown).
pub fn resolve_root(fs: &dyn Fs, cwd: Option<&str>, root: &str) -> Result<String, String> {
    let Some(cwd) = cwd else { return Err("resolve cwd: working directory unknown".to_string()) };
    diskusage::resolve_root_from(fs, &gopath::clean(cwd), root)
}
