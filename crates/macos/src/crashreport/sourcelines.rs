//! Frames resolved to source file, line and column (Go's `sourcelines.go`): atos runs once per
//! image against the image's binary or a dSYM found beside it, through Spotlight, or under Xcode's
//! archives and DerivedData. Shared-cache and system images are skipped; off macOS every frame is
//! `resolved_by: none` and the report says why.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use spectra_base::fs::{FileType, Fs};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::Runner;
use spectra_host::classify::macho;

use super::images::{load_uuid, macho_slice, normalize_uuid, open};
use super::{Image, Report, hex_addr};
use crate::binaryimages::parse_hex;
use crate::detect::gopath;
use crate::symbolicate::{self, Request};

pub const RESOLVED_BY_BINARY: &str = "binary";
pub const RESOLVED_BY_DSYM: &str = "dsym";
pub const RESOLVED_BY_NONE: &str = "none";

/// Bounds each atos or mdfind call (Go's `DefaultSourceLineTimeout`).
pub const DEFAULT_SOURCE_LINE_TIMEOUT: Duration = Duration::from_secs(10);

/// Caps the directories read while searching Xcode archives and DerivedData for one image.
const XCODE_SCAN_BUDGET: i64 = 256;

/// Paths under `~/Library/Developer/Xcode` whose children are `.dSYM` bundles; `*` is every
/// subdirectory.
const XCODE_DSYM_DIRS: [&[&str]; 2] = [&["Archives", "*", "*", "dSYMs"], &["DerivedData", "*", "Build", "Products", "*"]];

const N_OSO: u8 = 0x66;

/// What [`Report::resolve_source_lines`] runs against (Go's `SourceLineOptions`).
pub struct SourceLineOptions<'a> {
    pub os: Kind,
    pub runner: &'a dyn Runner,
    pub fs: &'a dyn Fs,
    /// The user's home, for Xcode archives and DerivedData.
    pub home: String,
    /// Bounds each atos and mdfind call; zero is [`DEFAULT_SOURCE_LINE_TIMEOUT`].
    pub timeout: Duration,
}

type SourceKey = (String, String);

#[derive(Clone, Debug)]
struct SourceLoc {
    file: String,
    line: i64,
    column: i64,
    by: &'static str,
}

struct ImageJob {
    img: Image,
    offsets: Vec<String>,
}

struct Resolver<'a, 'o> {
    opts: &'o SourceLineOptions<'a>,
    timeout: Duration,
    cache: BTreeMap<SourceKey, SourceLoc>,
}

impl Report {
    /// Go's `ResolveSourceLines`: file, line, column and `resolved_by` on every frame detail.
    pub fn resolve_source_lines(&mut self, opts: &SourceLineOptions<'_>) {
        let timeout = if opts.timeout.is_zero() { DEFAULT_SOURCE_LINE_TIMEOUT } else { opts.timeout };
        let mut s = Resolver { opts, timeout, cache: BTreeMap::new() };
        let k = opts.os.resolve();
        if k == Kind::Darwin {
            for job in self.source_jobs() {
                s.resolve_image(&job);
            }
        } else {
            self.source_lines_unsupported = Some(Unsupported::new("crash source lines (atos, dSYM lookup)", k).report());
        }
        s.apply(self);
    }

    /// Go's `sourceJobs`: the distinct offsets of every symbolicatable frame, by image UUID, in
    /// first-seen order.
    fn source_jobs(&self) -> Vec<ImageJob> {
        let mut images: BTreeMap<String, &Image> = BTreeMap::new();
        for im in self.images.iter().filter(|im| eligible_image(im)) {
            images.insert(normalize_uuid(&im.uuid), im);
        }
        let mut jobs: Vec<ImageJob> = Vec::new();
        let mut index: BTreeMap<String, usize> = BTreeMap::new();
        let mut seen: BTreeSet<SourceKey> = BTreeSet::new();
        for d in self.threads.iter().flat_map(|t| &t.frame_details) {
            let u = normalize_uuid(&d.image_uuid);
            let key = (u.clone(), d.image_offset.clone());
            let Some(im) = images.get(&u) else { continue };
            if d.address.is_empty() || !seen.insert(key) {
                continue;
            }
            let i = *index.entry(u).or_insert_with(|| {
                jobs.push(ImageJob { img: (*im).clone(), offsets: Vec::new() });
                jobs.len() - 1
            });
            jobs[i].offsets.push(d.image_offset.clone());
        }
        jobs
    }
}

fn eligible_image(im: &Image) -> bool {
    if im.in_shared_cache || im.uuid.is_empty() || im.base.is_empty() || !gopath::is_abs(&im.path) {
        return false;
    }
    !im.path.starts_with("/System/") && !im.path.starts_with("/usr/lib/")
}

/// Go's `strings.TrimPrefix(s, "0x")` then `strconv.ParseUint(_, 16, 64)`.
fn parse_hex_offset(s: &str) -> Option<u64> {
    parse_hex(s.strip_prefix("0x").unwrap_or(s))
}

impl Resolver<'_, '_> {
    fn apply(&self, r: &mut Report) {
        for d in r.threads.iter_mut().flat_map(|t| &mut t.frame_details) {
            match self.cache.get(&(normalize_uuid(&d.image_uuid), d.image_offset.clone())) {
                Some(loc) => {
                    d.file.clone_from(&loc.file);
                    d.line = loc.line;
                    d.column = loc.column;
                    d.resolved_by = loc.by.to_string();
                }
                None => d.resolved_by = RESOLVED_BY_NONE.to_string(),
            }
        }
    }

    fn resolve_image(&mut self, job: &ImageJob) {
        let Some((debug_path, by)) = self.find_debug_info(&job.img) else { return };
        let Some(base) = parse_hex_offset(&job.img.base) else { return };
        let mut addrs = Vec::with_capacity(job.offsets.len());
        for off in &job.offsets {
            let Some(o) = parse_hex_offset(off) else { return };
            addrs.push(hex_addr(base.wrapping_add(o)));
        }
        let req = Request {
            binary: debug_path,
            load_address: job.img.base.clone(),
            arch: job.img.arch.clone(),
            addresses: addrs,
            full_path: true,
        };
        let run = |args: &[String]| symbolicate::go_output(self.opts.runner, "atos", args, Some(self.timeout));
        let Ok(res) = symbolicate::symbolicate(&req, &run) else { return };
        let u = normalize_uuid(&job.img.uuid);
        for (i, f) in res.frames.iter().enumerate() {
            let (file, line, column) = parse_location(&f.location);
            if line == 0 {
                continue;
            }
            let loc = SourceLoc { file: self.existing_file(&file), line, column, by };
            self.cache.insert((u.clone(), job.offsets[i].clone()), loc);
        }
    }

    /// Go's `existingFile`: `path` cleaned, when it is absolute and a file exists there now.
    fn existing_file(&self, path: &str) -> String {
        if !gopath::is_abs(path) {
            return String::new();
        }
        match self.opts.fs.metadata(Path::new(path)) {
            Ok(fi) if fi.file_type != FileType::Dir => gopath::clean(path),
            _ => String::new(),
        }
    }

    /// Go's `findDebugInfo`: the file to hand atos and the `resolved_by` it implies, trying the
    /// binary, a sibling `.dSYM`, Spotlight, then Xcode archives and DerivedData.
    fn find_debug_info(&self, im: &Image) -> Option<(String, &'static str)> {
        if let Some((uuid, true)) = self.inspect_macho(&im.path, &im.arch)
            && uuid == normalize_uuid(&im.uuid)
        {
            return Some((im.path.clone(), RESOLVED_BY_BINARY));
        }
        for b in sibling_dsyms(&im.path) {
            if let Some(p) = self.dsym_dwarf(&b, im) {
                return Some((p, RESOLVED_BY_DSYM));
            }
        }
        for b in self.mdfind_dsyms(&im.uuid) {
            if let Some(p) = self.dsym_dwarf(&b, im) {
                return Some((p, RESOLVED_BY_DSYM));
            }
        }
        self.scan_xcode(im).map(|p| (p, RESOLVED_BY_DSYM))
    }

    /// Go's `inspectMachO`: the normalized UUID of `path`'s `arch` slice and whether that slice
    /// carries DWARF or a debug map pointing at object files. `None` is Go's `"", false`.
    fn inspect_macho(&self, path: &str, arch: &str) -> Option<(String, bool)> {
        let f = open(self.opts.fs, path).ok()?;
        let m = macho_slice(&f, arch).ok()?;
        let u = load_uuid(&m).ok()?;
        Some((normalize_uuid(&u), has_debug_info(&m)))
    }

    fn mdfind_dsyms(&self, uuid: &str) -> Vec<String> {
        let query = format!("com_apple_xcode_dsym_uuids == {}", crate::gostrings::go_to_upper(uuid));
        let Ok(out) = symbolicate::go_output(self.opts.runner, "mdfind", &[query], Some(self.timeout)) else { return Vec::new() };
        String::from_utf8_lossy(&out)
            .split('\n')
            .map(str::trim)
            .filter(|l| l.ends_with(".dSYM") && gopath::is_abs(l))
            .map(String::from)
            .collect()
    }

    /// Go's `dsymDWARF`: the DWARF file inside `bundle` whose UUID matches `im`.
    fn dsym_dwarf(&self, bundle: &str, im: &Image) -> Option<String> {
        let dir = gopath::join(&[bundle, "Contents", "Resources", "DWARF"]);
        let entries = self.opts.fs.read_dir(Path::new(&dir)).ok()?;
        let want = normalize_uuid(&im.uuid);
        entries.iter().filter(|e| e.file_type != FileType::Dir).map(|e| gopath::join(&[&dir, &e.name])).find(|p| {
            let u = self.inspect_macho(p, &im.arch).map(|(u, _)| u).unwrap_or_default();
            u == want
        })
    }

    /// Go's `scanXcode`: a dSYM named after `im` under Xcode archives and DerivedData, reading at
    /// most [`XCODE_SCAN_BUDGET`] directories.
    fn scan_xcode(&self, im: &Image) -> Option<String> {
        if self.opts.home.is_empty() {
            return None;
        }
        let root = gopath::join(&[&self.opts.home, "Library", "Developer", "Xcode"]);
        let mut budget = XCODE_SCAN_BUDGET;
        for pattern in XCODE_DSYM_DIRS {
            for dir in self.expand(&root, pattern, &mut budget) {
                if let Some(p) = self.dsym_in_dir(&dir, im, &mut budget) {
                    return Some(p);
                }
            }
        }
        None
    }

    fn expand(&self, root: &str, pattern: &[&str], budget: &mut i64) -> Vec<String> {
        let mut dirs = vec![root.to_string()];
        for part in pattern {
            let mut next = Vec::new();
            for d in &dirs {
                if *part == "*" {
                    next.extend(self.subdirs(d, budget));
                } else {
                    next.push(gopath::join(&[d, part]));
                }
            }
            dirs = next;
        }
        dirs
    }

    /// Go's `subdirs`: `d`'s subdirectories, newest name first, each read costing one of the
    /// budget.
    fn subdirs(&self, d: &str, budget: &mut i64) -> Vec<String> {
        if *budget <= 0 {
            return Vec::new();
        }
        *budget -= 1;
        let Ok(entries) = self.opts.fs.read_dir(Path::new(d)) else { return Vec::new() };
        let mut out: Vec<String> = entries.iter().filter(|e| e.file_type == FileType::Dir).map(|e| gopath::join(&[d, &e.name])).collect();
        out.sort_by(|a, b| b.cmp(a));
        out
    }

    fn dsym_in_dir(&self, dir: &str, im: &Image, budget: &mut i64) -> Option<String> {
        for b in self.subdirs(dir, budget) {
            if !dsym_named_for(&gopath::base(&b), &im.name) {
                continue;
            }
            if let Some(p) = self.dsym_dwarf(&b, im) {
                return Some(p);
            }
        }
        None
    }
}

fn has_debug_info(m: &macho::File) -> bool {
    if m.segment("__DWARF").is_some() {
        return true;
    }
    m.symtab.as_ref().is_some_and(|syms| syms.iter().any(|s| s.typ == N_OSO))
}

/// Go's `filepath.Ext`.
pub(crate) fn go_ext(p: &str) -> &str {
    for (i, c) in p.char_indices().rev() {
        if c == '/' {
            break;
        }
        if c == '.' {
            return &p[i..];
        }
    }
    ""
}

/// Go's `siblingDSYMs`: `<binary>.dSYM` and `<bundle>.dSYM` for every enclosing `.app`,
/// `.framework`, `.appex`, `.bundle` or `.xpc`, innermost first.
fn sibling_dsyms(binary: &str) -> Vec<String> {
    let mut out = vec![format!("{binary}.dSYM")];
    let mut dir = gopath::dir(binary);
    while dir != "/" && dir != "." {
        if matches!(go_ext(&dir), ".app" | ".framework" | ".appex" | ".bundle" | ".xpc") {
            out.push(format!("{dir}.dSYM"));
        }
        dir = gopath::dir(&dir);
    }
    out
}

/// Go's `dsymNamedFor`: `MyApp.app.dSYM`, `MyApp.dSYM` and `libfoo.dylib.dSYM` against image
/// names `MyApp` and `libfoo.dylib`.
pub(crate) fn dsym_named_for(bundle: &str, image: &str) -> bool {
    let Some(name) = bundle.strip_suffix(".dSYM") else { return false };
    if image.is_empty() {
        return false;
    }
    name == image || name.strip_suffix(go_ext(name)).unwrap_or(name) == image
}

/// Go's `parseLocation`: atos's `path:line` or `path:line:column`.
pub fn parse_location(loc: &str) -> (String, i64, i64) {
    let Some((rest, last)) = cut_last_number(loc) else { return (String::new(), 0, 0) };
    if let Some((f, mid)) = cut_last_number(rest) {
        return (f.to_string(), mid, last);
    }
    (rest.to_string(), last, 0)
}

fn cut_last_number(s: &str) -> Option<(&str, i64)> {
    let i = s.rfind(':')?;
    let n = spectra_host::goerr::parse_int(&s[i + 1..]).ok()?;
    (n > 0).then_some((&s[..i], n))
}
