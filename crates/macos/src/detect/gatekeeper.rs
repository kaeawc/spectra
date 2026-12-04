//! Code signing and Gatekeeper (Go's `gatekeeper.go` and the signing half of `detect.go`).
//!
//! The signature (`codesign -dv --verbose=4`, ~30 ms) names the authority chain and whether a
//! notarization ticket is stapled: enough to predict the verdict for the common distribution
//! channels once a plain `codesign --verify` confirms the resource seal. `spctl --assess` is the
//! real verdict, but syspolicyd serializes assessments and can take minutes on large bundles,
//! so it runs only when asked, one at a time, under its own short timeout.
//!
//! Seal checks and real verdicts persist in a [`SealCache`] (Go's on-disk `SealCache`, the `seal`
//! blob store) when [`super::Options::seal_cache`] is set, keyed by bundle path and CDHash, so a
//! verdict the daemon's refresher assessed serves a later `inspect` in another process. A seal
//! entry is also keyed by a stat fingerprint of the bundle's files: editing a sealed resource
//! leaves the CDHash alone, and Go's CDHash-only key served the old clean seal for 30 days.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::Unsupported;
use spectra_base::proc::{Cmd, RunError};

use super::{Detector, Result};
use crate::codesignout;

/// [`Result::gatekeeper_method`] values.
pub const GATEKEEPER_METHOD_SPCTL: &str = "spctl";
pub const GATEKEEPER_METHOD_SIGNATURE: &str = "signature";

/// [`Result::gatekeeper_error`] values for a requested assessment with no verdict.
pub const GATEKEEPER_ERROR_TIMEOUT: &str = "timeout";
pub const GATEKEEPER_ERROR_CANCELED: &str = "canceled";

/// [`Result::gatekeeper_likely_reason`] values. A reason starting with
/// [`GATEKEEPER_REASON_SEAL_UNCHECKED`] means unknown, not negative.
pub const GATEKEEPER_REASON_SEAL_INVALID: &str = "resource seal invalid";
pub const GATEKEEPER_REASON_SEAL_UNCHECKED: &str = "seal not checked";

const GATEKEEPER_TIMEOUT: Duration = Duration::from_secs(15);
const SEAL_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a `codesign --verify` outcome is remembered (Go's `sealCacheTTL`): it is keyed by
/// the CDHash and the bundle's file fingerprint, so a re-signed or edited bundle misses anyway.
pub const SEAL_CACHE_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How long a real verdict is remembered (Go's `defaultGatekeeperTTL`).
pub const VERDICT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// The persistent store behind seal checks and spctl verdicts (Go's `SealCache`, which its
/// `*cache.TTLStore` satisfies). A key is the preimage of Go's `cache.Key`
/// ([`seal_cache_key`], [`verdict_cache_key`]); a disk store hashes it with SHA-256 as
/// `cache.Key` does, so the entries are the Go build's.
pub trait SealCache: Send + Sync {
    /// The payload under `key`, when present and unexpired.
    fn get(&self, key: &[u8]) -> Option<Vec<u8>>;
    /// Stores `payload` under `key`, fresh for `ttl`.
    fn put(&self, key: &[u8], payload: &[u8], ttl: Duration) -> std::result::Result<(), String>;
}

/// An in-memory [`SealCache`] that keeps every put with its TTL and never expires anything, for
/// tests.
#[derive(Debug, Default)]
pub struct MemSealCache {
    entries: Mutex<HashMap<Vec<u8>, MemEntry>>,
}

/// A [`MemSealCache`] payload and the TTL it was put with.
type MemEntry = (Vec<u8>, Duration);

impl MemSealCache {
    pub fn new() -> MemSealCache {
        MemSealCache::default()
    }

    /// The payload and TTL last put under `key`.
    pub fn entry(&self, key: &[u8]) -> Option<MemEntry> {
        self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(key).cloned()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SealCache for MemSealCache {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.entry(key).map(|(payload, _)| payload)
    }

    fn put(&self, key: &[u8], payload: &[u8], ttl: Duration) -> std::result::Result<(), String> {
        self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key.to_vec(), (payload.to_vec(), ttl));
        Ok(())
    }
}

/// Go's `cache.Key(schema, path, {0}, cdHash)` preimage.
fn cache_key(schema: &[u8], app_path: &str, cd_hash: &str) -> Vec<u8> {
    [schema, app_path.as_bytes(), &[0], cd_hash.as_bytes()].concat()
}

/// The seal entry's key: Go's `sealCacheKey` preimage with the schema bumped to `seal-v2` and
/// the bundle's [`bundle_fingerprint`] appended. Go's `seal-v1` entries are never read.
pub fn seal_cache_key(app_path: &str, cd_hash: &str, fingerprint: &str) -> Vec<u8> {
    [cache_key(b"seal-v2\0", app_path, cd_hash).as_slice(), &[0], fingerprint.as_bytes()].concat()
}

/// SHA-256 (hex) over every non-directory entry under `app_path`, sorted by path: its relative
/// path, type, size, mtime, ctime and inode. Any write to a file inside the bundle changes its
/// ctime, which no user can set back, so an edited resource misses the seal cache. Empty when
/// the bundle root can't be listed, which leaves the seal unremembered.
pub fn bundle_fingerprint(fs: &dyn Fs, app_path: &str) -> String {
    let root = app_path.trim_end_matches('/');
    if fs.read_dir(Path::new(root)).is_err() {
        return String::new();
    }
    let mut rows: Vec<String> = Vec::new();
    let mut stack = vec![root.to_string()];
    while let Some(dir) = stack.pop() {
        let Ok(children) = fs.read_dir(Path::new(&dir)) else {
            rows.push(format!("{}\0unreadable", &dir[root.len()..]));
            continue;
        };
        for c in children {
            let p = format!("{dir}/{}", c.name);
            if c.file_type == FileType::Dir {
                stack.push(p);
                continue;
            }
            let rel = &p[root.len()..];
            rows.push(match fs.symlink_metadata(Path::new(&p)) {
                Ok(fi) => format!("{rel}\0{:?}\0{}\0{:?}\0{:?}\0{}", fi.file_type, fi.len, fi.modified, fi.ctime, fi.ino),
                Err(_) => format!("{rel}\0unstatable"),
            });
        }
    }
    rows.sort_unstable();
    let mut h = Sha256::new();
    for r in &rows {
        h.update(r.as_bytes());
        h.update(b"\n");
    }
    h.finalize().iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The verdict entry's key (Go's `verdictCacheKey`, schema `spctl-v1`).
pub fn verdict_cache_key(app_path: &str, cd_hash: &str) -> Vec<u8> {
    cache_key(b"spctl-v1\0", app_path, cd_hash)
}

/// One seal check as persisted (Go's `sealOutcome`).
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct PersistedSeal {
    ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    reason: String,
}

/// One real spctl verdict as persisted (Go's `persistedVerdict`). `assessed_at` lets each process
/// apply its own TTL and clock instead of trusting the store's expiry alone.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct PersistedVerdict {
    status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    source: String,
    assessed_at: GoTime,
}

/// Whether a verdict assessed `at` is still fresh `now`.
fn verdict_fresh(at: Timestamp, now: Timestamp) -> bool {
    let age = now.as_nanosecond() - at.as_nanosecond();
    age >= 0 && age < i128::try_from(VERDICT_TTL.as_nanos()).unwrap_or(i128::MAX)
}

/// One `spctl` at a time: syspolicyd serializes assessments anyway, and parallel requests only
/// make each other time out.
static SPCTL: Mutex<()> = Mutex::new(());

/// What `codesign -dv --verbose=4` reports about a bundle (Go's `signingInfo`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigningInfo {
    pub team_id: String,
    pub hardened: bool,
    /// Leaf first, root last.
    pub authorities: Vec<String>,
    pub ticket_stapled: bool,
    pub cd_hash: String,
    pub ad_hoc: bool,
    pub unsigned: bool,
}

pub fn parse_signing_info(out: &str) -> SigningInfo {
    let mut si = SigningInfo::default();
    for line in out.split('\n') {
        let line = line.trim_matches(codesignout::go_space);
        if let Some(v) = line.strip_prefix("TeamIdentifier=") {
            if v != "not set" {
                si.team_id = v.to_string();
            }
        } else if let Some(v) = line.strip_prefix("Authority=") {
            si.authorities.push(v.to_string());
        } else if let Some(v) = line.strip_prefix("CDHash=") {
            si.cd_hash = v.to_string();
        } else if line == "Notarization Ticket=stapled" {
            si.ticket_stapled = true;
        } else if line == "Signature=adhoc" {
            si.ad_hoc = true;
        } else if line.ends_with("code object is not signed at all") {
            si.unsigned = true;
        }
        if has_code_directory_flag(line, "runtime") {
            si.hardened = true;
        }
    }
    si
}

/// The team identifier and hardened-runtime flag from `codesign -dv` output, for callers that
/// run codesign themselves (Go's `ParseSigningOutput`).
pub fn parse_signing_output(out: &str) -> (String, bool) {
    let si = parse_signing_info(out);
    (si.team_id, si.hardened)
}

/// Whether a `flags=0x...(a,b,c)` list on `line` names `flag`. Chrome's flags read
/// `(kill,restrict,library-validation,runtime)`, so matching `(runtime)` alone misses them.
pub fn has_code_directory_flag(line: &str, flag: &str) -> bool {
    let Some((_, rest)) = line.split_once("flags=") else { return false };
    let (Some(open), Some(close)) = (rest.find('('), rest.find(')')) else { return false };
    if close < open {
        return false;
    }
    rest[open + 1..close].split(',').any(|f| f == flag)
}

/// Predicts the spctl verdict from the signature alone. Only ever "accepted", for chains whose
/// acceptance does not hinge on an online lookup; anything else (unsigned, ad-hoc, unknown
/// chains, Developer ID without a stapled ticket) gives "" rather than a guess.
pub fn infer_gatekeeper(si: &SigningInfo) -> (&'static str, &'static str) {
    if si.unsigned || si.ad_hoc || si.authorities.len() < 2 {
        return ("", "");
    }
    if si.authorities.last().map(String::as_str) != Some("Apple Root CA") {
        return ("", "");
    }
    let (leaf, issuer) = (si.authorities[0].as_str(), si.authorities[1].as_str());
    if leaf.starts_with("Developer ID Application:") && issuer == "Developer ID Certification Authority" && si.ticket_stapled {
        return ("accepted", "Notarized Developer ID");
    }
    if leaf == "Apple Mac OS Application Signing" && issuer == "Apple Worldwide Developer Relations Certification Authority" {
        return ("accepted", "Mac App Store");
    }
    if (leaf == "Software Signing" || leaf == "macOS Software Signing") && issuer == "Apple Code Signing Certification Authority" {
        return ("accepted", "Apple System");
    }
    ("", "")
}

/// The signature-based prediction, plus why it is withheld when the chain alone would predict
/// acceptance but the seal check disagreed or could not run (Go's `gatekeeperLikely`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Likely {
    pub likely: String,
    pub source: String,
    pub reason: String,
}

/// One `spctl --assess -v` outcome (Go's `gatekeeperVerdict`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// accepted, rejected, or "" when unassessable.
    pub status: String,
    pub source: String,
    /// Why there is no status, when one was requested.
    pub err: String,
}

/// The verdict and policy source from `spctl --assess -v` output. The verdict is the text after
/// the last `": "`, so a bundle path containing "accepted" cannot pass for one.
pub fn parse_gatekeeper_output(out: &str) -> Verdict {
    let mut v = Verdict::default();
    for line in out.split('\n') {
        let line = line.trim_matches(codesignout::go_space);
        if let Some(src) = line.strip_prefix("source=") {
            v.source = src.to_string();
            continue;
        }
        if let Some(i) = line.rfind(": ") {
            let verdict = &line[i + 2..];
            if verdict == "accepted" || verdict == "rejected" {
                v.status = verdict.to_string();
            }
        }
    }
    if v.status.is_empty() {
        v.source.clear();
    }
    v
}

/// The reason codesign or spctl printed for `app_path`, without the path.
pub fn tool_message(out: &str, app_path: &str) -> String {
    let prefix = format!("{app_path}: ");
    out.split('\n').find_map(|line| line.trim_matches(codesignout::go_space).strip_prefix(&prefix).map(str::to_string)).unwrap_or_default()
}

/// A `codesign --verify` outcome (Go's `sealOutcome`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seal {
    pub ok: bool,
    pub reason: String,
}

fn run_error_reason(e: &RunError, unavailable: &str) -> String {
    match e {
        RunError::TimedOut { .. } => GATEKEEPER_ERROR_TIMEOUT.into(),
        RunError::Cancelled { .. } => GATEKEEPER_ERROR_CANCELED.into(),
        _ => unavailable.into(),
    }
}

impl Detector<'_> {
    /// Go's `readSigning`: `codesign -dv --verbose=4` (it reports on stderr whatever its exit).
    pub(crate) fn read_signing(&self, app_path: &str) -> SigningInfo {
        parse_signing_info(&self.stderr_of("codesign", &["-dv", "--verbose=4", app_path]))
    }

    /// Confirms an "accepted" inference with a resource-seal check; only bundles that would
    /// otherwise be predicted accepted pay for it.
    pub(crate) fn likely_gatekeeper(&self, app_path: &str, si: &SigningInfo) -> Likely {
        let (likely, source) = infer_gatekeeper(si);
        if likely.is_empty() {
            return Likely::default();
        }
        let seal = self.verify_seal(app_path, &si.cd_hash);
        if !seal.ok {
            return Likely { reason: seal.reason, ..Likely::default() };
        }
        Likely { likely: likely.into(), source: source.into(), reason: String::new() }
    }

    /// The remembered seal outcome for `app_path` at `cd_hash` and its current file fingerprint,
    /// else `codesign --verify` (Go's `verifySeal`). Inconclusive runs (timeout, cancellation,
    /// codesign missing) are not remembered, nor is a bundle without a CDHash or fingerprint.
    pub(crate) fn verify_seal(&self, app_path: &str, cd_hash: &str) -> Seal {
        let store = self.seal_cache.as_deref().filter(|_| !cd_hash.is_empty());
        let fingerprint = store.map(|_| bundle_fingerprint(self.fs(), app_path)).unwrap_or_default();
        let store = store.filter(|_| !fingerprint.is_empty());
        let key = seal_cache_key(app_path, cd_hash, &fingerprint);
        if let Some(blob) = store.and_then(|s| s.get(&key))
            && let Ok(p) = serde_json::from_slice::<PersistedSeal>(&blob)
        {
            return Seal { ok: p.ok, reason: p.reason };
        }
        let (seal, conclusive) = self.run_seal_verify(app_path);
        if conclusive
            && let Some(store) = store
            && let Ok(blob) = gojson::to_vec(&PersistedSeal { ok: seal.ok, reason: seal.reason.clone() })
        {
            let _ = store.put(&key, &blob, SEAL_CACHE_TTL);
        }
        seal
    }

    /// `codesign --verify` without `--strict` (Finder metadata does not stop Gatekeeper) and
    /// without `--deep` (nested code is spctl's business). A failure only on Finder metadata
    /// ("detritus") still counts as a valid seal, as in Go. The flag is whether the outcome is
    /// conclusive.
    fn run_seal_verify(&self, app_path: &str) -> (Seal, bool) {
        let cmd = Cmd::new("codesign", ["--verify", app_path]).timeout(SEAL_TIMEOUT);
        let res = match self.d.runner.run(&cmd) {
            Ok(res) => res,
            Err(e) => {
                let why = run_error_reason(&e, "codesign unavailable");
                return (Seal { ok: false, reason: format!("{GATEKEEPER_REASON_SEAL_UNCHECKED}: {why}") }, false);
            }
        };
        if res.exit_code == 0 {
            return (Seal { ok: true, reason: String::new() }, true);
        }
        let out = format!("{}{}", String::from_utf8_lossy(&res.stdout), String::from_utf8_lossy(&res.stderr));
        if codesignout::only_detritus(&out) {
            return (Seal { ok: true, reason: String::new() }, true);
        }
        if out.contains("a sealed resource is missing or invalid") {
            return (Seal { ok: false, reason: GATEKEEPER_REASON_SEAL_INVALID.into() }, true);
        }
        let mut reason = String::from("signature invalid");
        let msg = tool_message(&out, app_path);
        if !msg.is_empty() {
            reason = format!("{reason}: {msg}");
        }
        (Seal { ok: false, reason }, true)
    }

    /// The real `spctl --assess -v --type exec` verdict, serialized and bounded, unless a fresh
    /// one is remembered in the seal cache.
    pub(crate) fn assess_gatekeeper(&self, app_path: &str, cd_hash: &str) -> Verdict {
        self.assess_persist(app_path, cd_hash, None).0
    }

    /// A fresh verdict from `memory` or the seal cache, else spctl's, remembered in both when it
    /// has a status (Go's `assessPersist`). The flag is whether spctl ran.
    fn assess_persist(&self, app_path: &str, cd_hash: &str, memory: Option<&VerdictCache>) -> (Verdict, bool) {
        if let Some(v) = self.remembered_verdict(app_path, cd_hash, memory) {
            return (v, false);
        }
        let _turn = SPCTL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Another caller, or another process sharing the store, may have assessed the same
        // binary while this one queued.
        if let Some(v) = self.remembered_verdict(app_path, cd_hash, memory) {
            return (v, false);
        }
        let v = self.run_spctl(app_path);
        // Only remember the verdict under the identity spctl assessed: a bundle replaced while
        // this call queued for the lock would otherwise be cached under the old CDHash.
        if !v.status.is_empty() && !cd_hash.is_empty() && self.read_signing(app_path).cd_hash == cd_hash {
            self.remember_verdict(app_path, cd_hash, &v, memory);
        }
        (v, true)
    }

    /// Go's `lookup`: a disk hit is promoted into `memory` with its original assessment time, so
    /// it expires on the same schedule.
    fn remembered_verdict(&self, app_path: &str, cd_hash: &str, memory: Option<&VerdictCache>) -> Option<Verdict> {
        if cd_hash.is_empty() {
            return None;
        }
        let now = self.d.now;
        let key = VerdictCache::key(app_path, cd_hash);
        if let Some(v) = memory.and_then(|m| m.fresh(&key, now)) {
            return Some(v);
        }
        let blob = self.seal_cache.as_deref()?.get(&verdict_cache_key(app_path, cd_hash))?;
        let p = serde_json::from_slice::<PersistedVerdict>(&blob).ok()?;
        if p.status.is_empty() || !verdict_fresh(p.assessed_at.instant, now) {
            return None;
        }
        let v = Verdict { status: p.status, source: p.source, err: String::new() };
        if let Some(m) = memory {
            m.store(key, v.clone(), p.assessed_at.instant);
        }
        Some(v)
    }

    /// Go's `store`: timeouts, cancellations and unassessable bundles carry no status and are
    /// never remembered.
    fn remember_verdict(&self, app_path: &str, cd_hash: &str, v: &Verdict, memory: Option<&VerdictCache>) {
        if cd_hash.is_empty() || v.status.is_empty() {
            return;
        }
        let now = self.d.now;
        if let Some(m) = memory {
            m.store(VerdictCache::key(app_path, cd_hash), v.clone(), now);
        }
        let Some(store) = self.seal_cache.as_deref() else { return };
        let p = PersistedVerdict {
            status: v.status.clone(),
            source: v.source.clone(),
            assessed_at: GoTime { instant: now, offset: self.d.tz.to_offset(now) },
        };
        if let Ok(blob) = gojson::to_vec(&p) {
            let _ = store.put(&verdict_cache_key(app_path, cd_hash), &blob, VERDICT_TTL);
        }
    }

    fn run_spctl(&self, app_path: &str) -> Verdict {
        let cmd = Cmd::new("spctl", ["--assess", "-v", "--type", "exec", app_path]).timeout(GATEKEEPER_TIMEOUT);
        let res = match self.d.runner.run(&cmd) {
            Ok(res) => res,
            Err(e) => return Verdict { err: run_error_reason(&e, "spctl unavailable"), ..Verdict::default() },
        };
        let out = format!("{}{}", String::from_utf8_lossy(&res.stdout), String::from_utf8_lossy(&res.stderr));
        let mut v = parse_gatekeeper_output(&out);
        if v.status.is_empty() {
            v.err = "no verdict".into();
            let msg = tool_message(&out, app_path);
            if !msg.is_empty() {
                v.err = format!("{}: {msg}", v.err);
            }
        }
        v
    }

    /// The entitlements `codesign -d --entitlements :-` prints: whether the app is sandboxed,
    /// the notable boolean entitlements set true (without `com.apple.security.`), and its app
    /// groups (Go's `readEntitlementsDetail`).
    pub(crate) fn read_entitlements_detail(&self, app_path: &str) -> (bool, Vec<String>, Vec<String>) {
        let Some(out) = self.output("codesign", &["-d", "--entitlements", ":-", app_path]).filter(|o| !o.is_empty()) else {
            return (false, Vec::new(), Vec::new());
        };
        let xml = String::from_utf8_lossy(&out);
        let groups = super::swift::application_groups(&xml);
        let mut notable: Vec<String> = NOTABLE_ENTITLEMENTS
            .iter()
            .filter(|k| xml.contains(&format!("<key>{k}</key><true/>")))
            .map(|k| k.trim_start_matches("com.apple.security.").to_string())
            .collect();
        notable.sort();
        let sandboxed = xml.contains("<key>com.apple.security.app-sandbox</key><true/>");
        (sandboxed, notable, groups)
    }
}

/// The boolean entitlements worth reporting; the full set is large and noisy.
const NOTABLE_ENTITLEMENTS: [&str; 14] = [
    "com.apple.security.app-sandbox",
    "com.apple.security.network.client",
    "com.apple.security.network.server",
    "com.apple.security.device.camera",
    "com.apple.security.device.audio-input",
    "com.apple.security.device.bluetooth",
    "com.apple.security.device.usb",
    "com.apple.security.personal-information.location",
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.automation.apple-events",
    "com.apple.security.virtualization",
    "com.apple.security.get-task-allow",
];

pub(crate) fn apply_likely(r: &mut Result, l: &Likely) {
    r.gatekeeper_likely = l.likely.clone();
    r.gatekeeper_likely_source = l.source.clone();
    r.gatekeeper_likely_reason = l.reason.clone();
}

pub(crate) fn apply_verdict(r: &mut Result, v: &Verdict) {
    r.gatekeeper_status = v.status.clone();
    r.gatekeeper_source = v.source.clone();
    r.gatekeeper_error = v.err.clone();
    r.gatekeeper_method = if !v.status.is_empty() {
        GATEKEEPER_METHOD_SPCTL.into()
    } else if !r.gatekeeper_likely.is_empty() || !r.gatekeeper_likely_reason.is_empty() {
        GATEKEEPER_METHOD_SIGNATURE.into()
    } else {
        String::new()
    };
}

/// `r` without the spctl verdict, keeping the signature prediction (Go's
/// `WithoutGatekeeperAssessment`), the form a persistent cache stores.
pub fn without_gatekeeper_assessment(mut r: Result) -> Result {
    apply_verdict(&mut r, &Verdict::default());
    r
}

/// Re-derives the signature-dependent fields of `r` for the bundle at `app_path` (path, team,
/// hardened runtime, CDHash and the prediction) and, when asked, the spctl verdict (Go's
/// `RefreshSignature`), so a content-keyed cache never judges a copy by another's signature.
pub fn refresh_signature(r: &mut Result, app_path: &str, opts: &super::Options, deps: &super::Deps<'_>) {
    let det = Detector::with_options(*deps, opts);
    r.path = app_path.to_string();
    let si = det.read_signing(app_path);
    r.team_id = si.team_id.clone();
    r.hardened_runtime = si.hardened;
    r.cd_hash = si.cd_hash.clone();
    apply_likely(r, &det.likely_gatekeeper(app_path, &si));
    let v = if opts.assess_gatekeeper { det.assess_gatekeeper(app_path, &r.cd_hash.clone()) } else { Verdict::default() };
    apply_verdict(r, &v);
}

/// Real spctl verdicts by bundle path and CDHash, in memory for the life of a background
/// refresher, in front of [`super::Options::seal_cache`] (Go's `GatekeeperAssessor` cache). Only
/// verdicts with a status are kept: a timeout, a cancellation or an unassessable bundle is retried
/// on the next pass.
#[derive(Debug, Default)]
pub struct VerdictCache {
    entries: Mutex<HashMap<String, (Verdict, Timestamp)>>,
}

impl VerdictCache {
    pub fn new() -> VerdictCache {
        VerdictCache::default()
    }

    fn key(app_path: &str, cd_hash: &str) -> String {
        format!("{app_path}\0{cd_hash}")
    }

    fn fresh(&self, key: &str, now: Timestamp) -> Option<Verdict> {
        let entries = self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.get(key).filter(|(_, at)| verdict_fresh(*at, now)).map(|(v, _)| v.clone())
    }

    fn store(&self, key: String, v: Verdict, at: Timestamp) {
        self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key, (v, at));
    }
}

/// What [`refresh_gatekeeper`] did for one bundle (Go's `GatekeeperRefresh`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refresh {
    /// spctl ran; false when a fresh verdict was already remembered.
    pub assessed: bool,
    /// accepted, rejected, or empty with `err` set.
    pub status: String,
    pub err: String,
}

/// Makes sure a fresh spctl verdict for the bundle at `app_path` is remembered in `cache` and in
/// `opts.seal_cache`, running spctl (serialized and bounded like any assessment) only when none is
/// fresh. Bundles without a CDHash are skipped: their verdict could not be remembered, so
/// assessing them in the background would only repeat the cost (Go's `RefreshGatekeeper`).
pub fn refresh_gatekeeper(app_path: &str, opts: &super::Options, deps: &super::Deps<'_>, cache: &VerdictCache) -> Refresh {
    let os = opts.os.resolve();
    if os != spectra_base::hostos::Kind::Darwin {
        return Refresh { err: Unsupported::new("Gatekeeper assessment", os).to_string(), ..Refresh::default() };
    }
    let det = Detector::with_options(*deps, opts);
    let cd_hash = det.read_signing(app_path).cd_hash;
    if cd_hash.is_empty() {
        return Refresh { err: "no CDHash".into(), ..Refresh::default() };
    }
    let (v, assessed) = det.assess_persist(app_path, &cd_hash, Some(cache));
    Refresh { assessed, status: v.status, err: v.err }
}
