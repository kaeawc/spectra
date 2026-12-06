//! Spectra's tracker and SDK intelligence: a dated copy of the Exodus Privacy tracker list
//! (`data/exodus-trackers.json`, ODbL 1.0 with DbCL 1.0 contents; see `data/LICENSE-ODbL` and
//! `data/PROVENANCE.json`), embedded in the binary, and lookups over it:
//!
//! - [`Dataset::trackers_for_domain`]: which trackers a hostname belongs to (Exodus network
//!   signatures).
//! - [`Dataset::trackers_for_classes`]: which tracker SDKs a set of Java/Kotlin class or package
//!   names contains (Exodus code signatures), for Android APKs.
//! - [`Dataset::summarize`]: the distinct trackers behind a set of hostnames and classes, grouped
//!   by category, so a rule can say "this app talks to 4 ad networks".
//!
//! Nothing here reads a file, the network, the environment or the clock, so the crate builds for
//! Android and iOS. `scripts/intel-refresh.sh` refreshes the data (docs/reference/intel.md).
//!
//! # Matching
//!
//! Exodus signatures are regular expressions, several joined with `|`. Each top-level
//! alternative is compiled on its own; one that does not compile, or that matches every name
//! (the empty string, or a set of probe names: `.`, `.+`, `.*`), is skipped and counted in
//! [`Dataset::skipped_signatures`]. An empty alternative (a stray `|`) is ignored.
//!
//! Network signatures name domains. They are matched against the lowercased hostname (a trailing
//! dot dropped): an alternative must start at the start of the hostname or just after a dot, and
//! end at the end of the hostname. So `example\.com` matches `example.com` and `cdn.example.com`
//! but not `notexample.com`, `example.community` or `example.com.attacker.example`. An alternative
//! that states its own boundary keeps it: one starting with `\.`, `.*` or `^` gets no left anchor
//! (`.*\.x\.com`, `\.x\.com`), and one ending with `.`, `*`, `+` or `$` gets no right anchor
//! (`alimama\.`, `adservice\.google\..*`). A leading bare `.` (`.chartbeat\.com`) means "this
//! domain or a subdomain": it matches `chartbeat.com` and `x.chartbeat.com`, not
//! `notchartbeat.com`. An empty network signature matches no hostname.
//!
//! Code signatures are package prefixes (`com.google.firebase.analytics.`), matched from the
//! start of a dotted class name and ending at a package boundary (the end of the name, `.`, `$`
//! or `;`) unless the signature itself ends open or in `.`: `com.tune` matches `com.tune.Foo`
//! but not `com.tunein.radio`. An alternative starting with `.` (`.tealium.`) is searched
//! anywhere in the name, as Exodus writes those to match a package segment. Class names may be
//! given dotted (`com.example.Foo`), slashed (`com/example/Foo`) or as dex descriptors
//! (`Lcom/example/Foo;`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::{Regex, RegexSet, RegexSetBuilder};
use serde::Deserialize;

const EMBEDDED_TRACKERS: &str = include_str!("../data/exodus-trackers.json");
const EMBEDDED_PROVENANCE: &str = include_str!("../data/PROVENANCE.json");

/// Exodus category names, as the dataset spells them.
pub mod category {
    pub const ADVERTISEMENT: &str = "Advertisement";
    pub const ANALYTICS: &str = "Analytics";
    pub const CRASH_REPORTING: &str = "Crash reporting";
    pub const IDENTIFICATION: &str = "Identification";
    pub const LOCATION: &str = "Location";
    pub const PROFILING: &str = "Profiling";
}

/// One tracker from the Exodus list.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Tracker {
    /// The Exodus tracker id (`https://reports.exodus-privacy.eu.org/trackers/<id>/`).
    pub id: u32,
    pub name: String,
    /// Exodus categories, sorted (`Advertisement`, `Analytics`, ...).
    pub categories: Vec<String>,
    pub website: String,
    /// Regular expressions over dotted class names, `|`-separated; empty when Exodus has none.
    pub code_signature: String,
    /// Regular expressions over hostnames, `|`-separated; empty when Exodus has none.
    pub network_signature: String,
    /// When Exodus added the tracker (`YYYY-MM-DD`).
    pub creation_date: String,
}

impl Tracker {
    pub fn has_category(&self, category: &str) -> bool {
        self.categories.iter().any(|c| c == category)
    }
}

/// Where the dataset came from (`data/PROVENANCE.json`).
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct Provenance {
    /// Date-based (`2026.12.06`): the day the source was fetched.
    pub dataset_version: String,
    pub source: String,
    /// The URL fetched.
    pub url: String,
    /// When it was fetched, UTC RFC 3339.
    pub retrieved_at: String,
    /// SPDX licence ids: `ODbL-1.0` for the database, `DbCL-1.0` for its contents.
    pub licenses: Vec<String>,
    pub license_file: String,
    /// The attribution ODbL requires, to show wherever results from the dataset are shown.
    pub attribution: String,
    /// The dataset file this describes.
    pub file: String,
    pub tracker_count: usize,
    /// SHA-256 of the dataset file, lowercase hex.
    pub sha256: String,
}

/// The distinct trackers behind a set of hostnames and classes, grouped by category.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary<'d> {
    /// Each tracker once, in dataset (id) order.
    pub trackers: Vec<&'d Tracker>,
    /// Category to the trackers in it; a tracker with two categories is in both.
    pub by_category: BTreeMap<&'d str, Vec<&'d Tracker>>,
}

impl<'d> Summary<'d> {
    /// How many distinct trackers are in `category` (`Advertisement`: the ad networks).
    pub fn count(&self, category: &str) -> usize {
        self.by_category.get(category).map_or(0, Vec::len)
    }

    /// Category to distinct-tracker count.
    pub fn category_counts(&self) -> BTreeMap<&'d str, usize> {
        self.by_category.iter().map(|(k, v)| (*k, v.len())).collect()
    }
}

/// Compiled signatures of one kind (network or code) across the dataset: entry `i` of `set`
/// belongs to tracker `owners[i]`.
#[derive(Debug, Default)]
struct Matcher {
    set: Option<RegexSet>,
    /// The same patterns one by one with their owners, used when the combined set would not build.
    each: Vec<(Regex, usize)>,
    owners: Vec<usize>,
}

impl Matcher {
    fn build(patterns: Vec<(usize, String)>) -> Matcher {
        let set = RegexSetBuilder::new(patterns.iter().map(|(_, p)| p)).size_limit(64 << 20).dfa_size_limit(16 << 20).build().ok();
        let each = if set.is_some() {
            Vec::new()
        } else {
            // Every pattern compiled on its own already (`compile_alternatives`); a failure here
            // drops the pattern together with its owner.
            patterns.iter().filter_map(|(owner, p)| Regex::new(p).ok().map(|re| (re, *owner))).collect()
        };
        Matcher { set, each, owners: patterns.into_iter().map(|(i, _)| i).collect() }
    }

    /// Marks in `hit` every tracker with a signature matching `subject`.
    fn mark(&self, subject: &str, hit: &mut [bool]) {
        match &self.set {
            Some(set) => {
                for i in set.matches(subject).iter() {
                    hit[self.owners[i]] = true;
                }
            }
            None => {
                for (re, owner) in &self.each {
                    if !hit[*owner] && re.is_match(subject) {
                        hit[*owner] = true;
                    }
                }
            }
        }
    }
}

/// The tracker list with its signatures compiled.
#[derive(Debug, Default)]
pub struct Dataset {
    trackers: Vec<Tracker>,
    provenance: Provenance,
    network: Matcher,
    code: Matcher,
    skipped_signatures: usize,
    load_error: Option<String>,
}

impl Dataset {
    /// The dataset compiled into this binary, parsed and compiled on first use. If the embedded
    /// files did not parse (a build defect the crate's tests catch), this is an empty dataset
    /// with [`Dataset::load_error`] set, never a panic.
    pub fn embedded() -> &'static Dataset {
        static EMBEDDED: OnceLock<Dataset> = OnceLock::new();
        EMBEDDED.get_or_init(|| {
            Dataset::parse(EMBEDDED_TRACKERS, EMBEDDED_PROVENANCE).unwrap_or_else(|e| Dataset { load_error: Some(e), ..Dataset::default() })
        })
    }

    /// Parses a dataset file (a JSON array of trackers, as `scripts/intel-refresh.sh` writes it)
    /// and its provenance, and compiles the signatures.
    pub fn parse(trackers_json: &str, provenance_json: &str) -> Result<Dataset, String> {
        let trackers: Vec<Tracker> = serde_json::from_str(trackers_json).map_err(|e| format!("intel: trackers: {e}"))?;
        let provenance: Provenance = serde_json::from_str(provenance_json).map_err(|e| format!("intel: provenance: {e}"))?;
        Ok(Dataset::from_parts(trackers, provenance))
    }

    /// Compiles the signatures of `trackers`.
    pub fn from_parts(mut trackers: Vec<Tracker>, provenance: Provenance) -> Dataset {
        // Matcher owners are vector indices, so the order here is the id order lookups return.
        trackers.sort_by_key(|t| t.id);
        let mut skipped = 0;
        let mut network = Vec::new();
        let mut code = Vec::new();
        for (i, t) in trackers.iter().enumerate() {
            if let Some(p) = compile_alternatives(&t.network_signature, anchor_network, &mut skipped) {
                network.push((i, p));
            }
            if let Some(p) = compile_alternatives(&t.code_signature, anchor_code, &mut skipped) {
                code.push((i, p));
            }
        }
        Dataset {
            trackers,
            provenance,
            network: Matcher::build(network),
            code: Matcher::build(code),
            skipped_signatures: skipped,
            load_error: None,
        }
    }

    /// The dataset version (`2026.12.06`), from the provenance.
    pub fn version(&self) -> &str {
        &self.provenance.dataset_version
    }

    pub fn provenance(&self) -> &Provenance {
        &self.provenance
    }

    /// Every tracker, in id order.
    pub fn trackers(&self) -> &[Tracker] {
        &self.trackers
    }

    /// Every category any tracker in the dataset has, sorted.
    pub fn categories(&self) -> Vec<&str> {
        let mut all: Vec<&str> = self.trackers.iter().flat_map(|t| t.categories.iter().map(String::as_str)).collect();
        all.sort_unstable();
        all.dedup();
        all
    }

    /// Signature alternatives in the source that are not valid regular expressions, left out.
    pub fn skipped_signatures(&self) -> usize {
        self.skipped_signatures
    }

    /// Why the embedded dataset is empty, when it failed to load.
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// The trackers whose network signature matches `host`, in id order.
    pub fn trackers_for_domain(&self, host: &str) -> Vec<&Tracker> {
        self.trackers_for_domains([host])
    }

    /// The distinct trackers whose network signature matches any of `hosts`, in id order.
    pub fn trackers_for_domains<'a>(&self, hosts: impl IntoIterator<Item = &'a str>) -> Vec<&Tracker> {
        let mut hit = vec![false; self.trackers.len()];
        for host in hosts {
            if let Some(h) = normalize_host(host) {
                self.network.mark(&h, &mut hit);
            }
        }
        self.collect(&hit)
    }

    /// The distinct trackers whose code signature matches any of `classes` (class or package
    /// names, dotted, slashed or as dex descriptors), in id order.
    pub fn trackers_for_classes<'a>(&self, classes: impl IntoIterator<Item = &'a str>) -> Vec<&Tracker> {
        let mut hit = vec![false; self.trackers.len()];
        for class in classes {
            if let Some(c) = normalize_class(class) {
                self.code.mark(&c, &mut hit);
            }
        }
        self.collect(&hit)
    }

    /// The distinct trackers behind `hosts` and `classes` together, grouped by category: a
    /// tracker found both by hostname and by class counts once.
    pub fn summarize<'a, 'b>(&self, hosts: impl IntoIterator<Item = &'a str>, classes: impl IntoIterator<Item = &'b str>) -> Summary<'_> {
        let mut hit = vec![false; self.trackers.len()];
        for host in hosts {
            if let Some(h) = normalize_host(host) {
                self.network.mark(&h, &mut hit);
            }
        }
        for class in classes {
            if let Some(c) = normalize_class(class) {
                self.code.mark(&c, &mut hit);
            }
        }
        summarize(self.collect(&hit))
    }

    fn collect(&self, hit: &[bool]) -> Vec<&Tracker> {
        self.trackers.iter().zip(hit).filter(|(_, h)| **h).map(|(t, _)| t).collect()
    }
}

/// Groups `trackers` (already distinct) by category.
pub fn summarize<'d>(trackers: Vec<&'d Tracker>) -> Summary<'d> {
    let mut by_category: BTreeMap<&'d str, Vec<&'d Tracker>> = BTreeMap::new();
    for t in &trackers {
        for c in &t.categories {
            let list = by_category.entry(c.as_str()).or_default();
            if !list.iter().any(|x| x.id == t.id) {
                list.push(t);
            }
        }
    }
    Summary { trackers, by_category }
}

/// Lowercased, without a trailing dot; `None` for an empty name.
fn normalize_host(host: &str) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (!h.is_empty()).then_some(h)
}

/// Dotted: `Lcom/example/Foo;` and `com/example/Foo` become `com.example.Foo`; a default-package
/// descriptor `LFoo;` becomes `Foo`. A dotted name is never a descriptor.
fn normalize_class(class: &str) -> Option<String> {
    let c = class.trim();
    let c = match c.strip_prefix('L').and_then(|r| r.strip_suffix(';')) {
        Some(inner) if !inner.is_empty() && !inner.contains('.') => inner,
        _ => c,
    };
    (!c.is_empty()).then(|| c.replace('/', "."))
}

/// Whether `alt` ends open (a trailing `.`, `*`, `+` or `$` keeps what follows unconstrained).
fn ends_open(alt: &str) -> bool {
    alt.ends_with('.') || alt.ends_with('*') || alt.ends_with('+') || alt.ends_with('$')
}

/// Network signatures name whole domains: an alternative starts at the start of the hostname or
/// just after a dot, and ends at the end of the hostname, unless it states its own boundary. A
/// leading bare `.` (`.chartbeat\.com`) is Exodus's "this domain or a subdomain", not a regex
/// any-char; `.*`, `\.` and `^` starts are kept as written.
fn anchor_network(alt: &str) -> String {
    let alt = literal_dots(alt, false);
    let alt = alt.as_str();
    let (left, alt) = match alt.strip_prefix('.') {
        Some(rest) if !rest.starts_with(['*', '+', '?']) => (r"(?:^|\.)", rest),
        _ if alt.starts_with("\\.") || alt.starts_with('.') || alt.starts_with('^') => ("", alt),
        _ => (r"(?:^|\.)", alt),
    };
    let right = if ends_open(alt) { "" } else { "$" };
    format!("(?i){left}(?:{alt}){right}")
}

/// Code alternatives are package prefixes ending at a package boundary (end of name, `.`, `$`
/// or `;`), except those starting with `.` (a package segment anywhere in the name). One that
/// ends open or in `.` is already bounded.
fn anchor_code(alt: &str) -> String {
    let alt = literal_dots(alt, true);
    let alt = alt.as_str();
    let left = if alt.starts_with('.') || alt.starts_with('^') { "" } else { "^" };
    let right = if ends_open(alt) { "" } else { r"(?:$|[.$;])" };
    format!("{left}(?:{alt}){right}")
}

/// Makes an unescaped `.` that Exodus means as a separator a literal dot: one outside a
/// character class that follows a name character and is followed by another (`prebid.org`), or,
/// with `terminal`, ends the alternative (`com.appsflyer.`). `.*`, `.+`, `.?`, a leading `.` and
/// escaped dots are left as written. In the shipped data no code signature uses `.` as a
/// wildcard.
fn literal_dots(alt: &str, terminal: bool) -> String {
    let chars: Vec<char> = alt.chars().collect();
    let name = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    let (mut out, mut class_depth, mut escaped) = (String::with_capacity(alt.len() + 4), 0usize, false);
    for (i, &ch) in chars.iter().enumerate() {
        let literal =
            ch == '.' && !escaped && class_depth == 0 && i > 0 && name(chars[i - 1]) && chars.get(i + 1).map_or(terminal, |n| name(*n));
        if literal {
            out.push('\\');
        }
        out.push(ch);
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '[' {
            class_depth += 1;
        } else if ch == ']' {
            class_depth = class_depth.saturating_sub(1);
        }
    }
    out
}

/// Names a signature must not match all of: a pattern that does is match-everything.
const PROBES: [&str; 3] = ["a", "zz.example", "com.x.y"];

/// The valid, non-empty alternatives of `signature`, each anchored, joined into one pattern;
/// `None` when none is left. Invalid and match-everything alternatives are counted in `skipped`.
fn compile_alternatives(signature: &str, anchor: fn(&str) -> String, skipped: &mut usize) -> Option<String> {
    let mut kept = Vec::new();
    for alt in split_alternatives(signature) {
        if alt.is_empty() {
            continue;
        }
        let pattern = anchor(alt);
        // One that matches the empty string, or every probe name, would match every name: as
        // useless as invalid.
        match Regex::new(&pattern) {
            Ok(re) if !matches_everything(&re) => kept.push(pattern),
            _ => *skipped += 1,
        }
    }
    (!kept.is_empty()).then(|| kept.join("|"))
}

fn matches_everything(re: &Regex) -> bool {
    re.is_match("") || PROBES.iter().all(|p| re.is_match(p))
}

/// Splits on `|` outside groups, character classes (which nest) and escapes.
fn split_alternatives(signature: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut class_depth, mut escaped, mut start) = (0usize, 0usize, false, 0);
    for (i, ch) in signature.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' => class_depth += 1,
            ']' => class_depth = class_depth.saturating_sub(1),
            '(' if class_depth == 0 => depth += 1,
            ')' if class_depth == 0 => depth = depth.saturating_sub(1),
            '|' if class_depth == 0 && depth == 0 => {
                out.push(signature[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(signature[start..].trim());
    out
}

#[cfg(test)]
mod tests;
