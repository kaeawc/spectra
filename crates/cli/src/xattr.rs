//! `spectra xattr-inspect` (`cmd/spectra/xattr.go`): quarantine, provenance, where-froms and
//! AppleDouble state of files, through `spectra_macos::xattrinspect`. `xattr` runs through
//! `ctx.runner`; directory arguments are walked through `ctx.fs`.

use std::io::{self, Write};
use std::path::Path;

use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson::Encoder;
use spectra_base::proc::{Cmd, Runner};
use spectra_host::goerr::path_error;
use spectra_macos::detect::gopath;
use spectra_macos::xattrinspect::{self, Deps, Report};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;

/// How many files a directory argument expands to, at most.
pub const WALK_FILE_LIMIT: usize = 20_000;

/// What [`crate::api::xattr_inspect`] reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub paths: Vec<String>,
}

/// Go's `defaultXattrDeps` over the context's runner and filesystem.
pub struct CtxDeps<'a> {
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
}

impl Deps for CtxDeps<'_> {
    /// Go's `exec.Command("xattr", args...).Output()`.
    fn run(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        match self.runner.run(&Cmd::new("xattr", args.iter().copied())) {
            Ok(out) if out.exit_code == 0 => Ok(out.stdout),
            // Go's exec.ExitError text: a signal-ended process has no exit code. The runner
            // can't say which signal, and SIGKILL (the usual one) prints "signal: killed".
            Ok(out) if out.exit_code == -1 => Err("signal: killed".into()),
            Ok(out) => Err(format!("exit status {}", out.exit_code)),
            Err(e) => Err(spectra_macos::xpcattr::go_run_error("xattr", &e)),
        }
    }

    fn files(&self, root: &str) -> Result<Vec<String>, String> {
        files(self.fs, root)
    }

    fn exists(&self, path: &str) -> bool {
        self.fs.symlink_metadata(Path::new(path)).is_ok()
    }
}

/// Go's `xattrFiles`: the root itself when it is not a directory, else its regular files in
/// walk order (bounded by [`WALK_FILE_LIMIT`]).
pub fn files(fs: &dyn Fs, root: &str) -> Result<Vec<String>, String> {
    let fi = fs.metadata(Path::new(root)).map_err(|e| path_error("stat", root, &e))?;
    if fi.file_type != FileType::Dir {
        return Ok(vec![root.to_string()]);
    }
    let mut files = Vec::new();
    let lstat = fs.symlink_metadata(Path::new(root)).map_err(|e| format!("walk {root}: {}", path_error("lstat", root, &e)))?;
    if let Walk::Err(e) = walk(fs, root, lstat.file_type, root, &mut files) {
        return Err(format!("walk {root}: {e}"));
    }
    Ok(files)
}

enum Walk {
    Continue,
    SkipAll,
    Err(String),
}

/// Go's `filepath.WalkDir` with xattr-inspect's visit function: regular files are kept, a
/// directory that cannot be read is fatal only when it is the root.
fn walk(fs: &dyn Fs, path: &str, kind: FileType, root: &str, files: &mut Vec<String>) -> Walk {
    if kind == FileType::File {
        files.push(path.to_string());
        if files.len() >= WALK_FILE_LIMIT {
            return Walk::SkipAll;
        }
        return Walk::Continue;
    }
    if kind != FileType::Dir {
        return Walk::Continue;
    }
    let entries = match fs.read_dir(Path::new(path)) {
        Ok(mut e) => {
            e.sort_by(|a, b| a.name.cmp(&b.name));
            e
        }
        Err(e) if path == root => return Walk::Err(spectra_macos::leveldbcheck::read_dir_error(path, &e)),
        Err(_) => return Walk::Continue,
    };
    for e in entries {
        match walk(fs, &gopath::join(&[path, &e.name]), e.file_type, root, files) {
            Walk::Continue => {}
            other => return other,
        }
    }
    Walk::Continue
}

/// Expands each path and reports its files' extended attributes (Go's `xattrinspect.Inspect`).
pub fn collect(ctx: &Ctx, opts: &Options) -> Report {
    xattrinspect::inspect(&opts.paths, &CtxDeps { runner: ctx.runner.as_ref(), fs: ctx.fs.as_ref() })
}

/// The `xattr-inspect` command.
pub const COMMAND: Command =
    Command::new("xattr-inspect", 580, "Show quarantine, provenance, where-froms, and AppleDouble state of files", run)
        .macos_only("quarantine and provenance attributes (xattr(1))", "on Linux, list extended attributes with getfattr -d <path>");

/// Go's `runXattrInspectWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra xattr-inspect");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() == 0 {
        let _ = writeln!(cli.stderr, "usage: spectra xattr-inspect [--json] <path>...");
        return 2;
    }
    let report = crate::api::xattr_inspect(cli.ctx, Options { paths: fs.args().to_vec() });
    if as_json.get() {
        let _ = Encoder { indent: true, escape_html: true }.encode(&mut *cli.stdout, &report);
    } else {
        let _ = write_report(cli.stdout, &report);
    }
    if report.files().iter().any(|f| !f.error.is_empty()) { 1 } else { 0 }
}

/// Go's `printXattrReport`.
pub fn write_report(w: &mut dyn Write, report: &Report) -> io::Result<()> {
    writeln!(w, "=== xattr-inspect ({} scanned) ===", report.scanned)?;
    writeln!(
        w,
        "quarantined {} | provenance {} | where-froms {} | AppleDouble {}",
        report.quarantined, report.provenanced, report.with_where_froms, report.with_apple_double
    )?;
    for fr in report.files() {
        if !fr.error.is_empty() {
            writeln!(w, "  {}\n    error: {}", fr.path, fr.error)?;
            continue;
        }
        if fr.attrs.is_empty() && !fr.apple_double {
            continue; // nothing notable; keep the output focused
        }
        writeln!(w, "  {}", fr.path)?;
        for a in xattrinspect::sorted_attrs(fr) {
            writeln!(w, "    [{}] {}", a.class, a.name)?;
        }
        if let Some(q) = &fr.quarantine {
            writeln!(w, "    quarantine: agent={} time={} flags={}", or_dash(&q.agent), or_dash(&q.timestamp), or_dash(&q.flags))?;
        }
        for u in &fr.where_froms {
            writeln!(w, "    from: {}", truncate(u, 96))?;
        }
        if fr.apple_double {
            writeln!(w, "    has an AppleDouble ._ sidecar")?;
        }
    }
    Ok(())
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

#[cfg(test)]
mod tests;
