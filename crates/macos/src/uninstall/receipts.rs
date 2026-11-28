//! pkgutil receipts that list the bundle, and the files they installed (Go's `receipts.go`).
//! Every receipt file is report-only; receipts themselves need root to forget.

use spectra_base::proc::{Cmd, Runner, output};
use spectra_host::pressure::gopath;

use super::guard::{id_path, valid_id};
use super::identity::{inside, unique_sorted};
use super::matcher::Matcher;
use super::{kind, reason};
use crate::gostrings::go_equal_fold;

/// Bounds the per-file pkgutil lookups that decide whether a receipt-listed file is shared;
/// files past it are reported as shared rather than guessed at.
const MAX_RECEIPT_FILE_CHECKS: usize = 200;

fn run_output(r: &dyn Runner, args: &[&str]) -> Option<String> {
    output(r, &Cmd::new("pkgutil", args.iter().copied())).ok().map(|o| String::from_utf8_lossy(&o).into_owned())
}

/// The receipts pkgutil says list the bundle.
pub(crate) fn receipt_ids_for(r: &dyn Runner, bundle: &str) -> Vec<String> {
    run_output(r, &["--file-info", bundle]).map_or_else(Vec::new, |out| unique_sorted(pkg_id_lines(&out)))
}

fn pkg_id_lines(out: &str) -> Vec<String> {
    out.split('\n').filter_map(|line| line.trim().strip_prefix("pkgid: ")).filter(|id| valid_id(id)).map(str::to_string).collect()
}

/// `volume/location` from `pkgutil --pkg-info`.
fn receipt_prefix(r: &dyn Runner, id: &str) -> Option<String> {
    let out = run_output(r, &["--pkg-info", id])?;
    let (mut volume, mut location) = (String::new(), String::new());
    for line in out.split('\n') {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("volume: ") {
            volume = v.to_string();
        } else if let Some(v) = line.strip_prefix("location: ") {
            location = v.to_string();
        }
    }
    (!volume.is_empty()).then(|| gopath::join(&[&volume, &location]))
}

impl Matcher<'_, '_> {
    /// Adds each receipt whose file list includes the bundle, and the files that receipt
    /// installed outside the bundle.
    pub(crate) fn match_receipts(&mut self) {
        for id in self.app.receipts.clone() {
            let Some(prefix) = receipt_prefix(self.o.runner, &id) else { continue };
            let Some(files) = self.receipt_files(&id, &prefix) else { continue };
            for ext in [".bom", ".plist"] {
                if let Some(p) = id_path(&self.o.receipts, &format!("{id}{ext}")) {
                    self.add(&p, kind::RECEIPT, reason::RECEIPT, &id);
                }
            }
            self.add_receipt_files(&id, &files);
        }
    }

    /// The absolute paths a receipt lists outside the bundle, or `None` when the list does not
    /// include the bundle itself (then the receipt is not the app's).
    fn receipt_files(&self, id: &str, prefix: &str) -> Option<Vec<String>> {
        let out = run_output(self.o.runner, &["--files", id])?;
        let bundle = gopath::clean(&self.app.path);
        let mut lists_bundle = false;
        let mut outside = Vec::new();
        for line in out.split('\n') {
            let line = line.trim();
            if line.is_empty() || line.contains("..") {
                continue;
            }
            let p = gopath::join(&[prefix, line]);
            if p == bundle {
                lists_bundle = true;
            }
            if !inside(&p, &bundle) {
                outside.push(p);
            }
        }
        lists_bundle.then_some(outside)
    }

    /// Adds listed files (never directories, which installers share) and marks a file shared
    /// when another receipt also lists it.
    fn add_receipt_files(&mut self, id: &str, files: &[String]) {
        let mut checks = 0;
        for p in files {
            match self.o.fs.meta(p) {
                Ok(m) if !m.is_dir() => {}
                _ => continue,
            }
            match self.add(p, kind::RECEIPT_FILE, reason::RECEIPT, id) {
                Some(it) if it.kind == kind::RECEIPT_FILE => {}
                _ => continue,
            }
            checks += 1;
            let note = if checks > MAX_RECEIPT_FILE_CHECKS {
                Some("ownership by other receipts not checked")
            } else {
                let owners = run_output(self.o.runner, &["--file-info", p]).map(|o| pkg_id_lines(&o));
                match owners {
                    Some(o) if o.len() == 1 && go_equal_fold(&o[0], id) => None,
                    _ => Some("listed by more than one receipt, or ownership unknown"),
                }
            };
            if let (Some(note), Some(it)) = (note, self.items.get_mut(&gopath::clean(p))) {
                it.shared = true;
                it.note = note.into();
            }
        }
    }
}
