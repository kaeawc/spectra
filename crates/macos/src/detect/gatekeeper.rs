//! Code signing and Gatekeeper (Go's `gatekeeper.go` and the signing half of `detect.go`).
//!
//! The signature (`codesign -dv --verbose=4`, ~30 ms) names the authority chain and whether a
//! notarization ticket is stapled: enough to predict the verdict for the common distribution
//! channels once a plain `codesign --verify` confirms the resource seal. `spctl --assess` is the
//! real verdict, but syspolicyd serializes assessments and can take minutes on large bundles,
//! so it runs only when asked, one at a time, under its own short timeout.
//!
//! The Go build also persists seal checks and verdicts in its on-disk cache; this build has no
//! such cache yet, so every run verifies again (the same answers, more slowly).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use jiff::Timestamp;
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
        let seal = self.verify_seal(app_path);
        if !seal.ok {
            return Likely { reason: seal.reason, ..Likely::default() };
        }
        Likely { likely: likely.into(), source: source.into(), reason: String::new() }
    }

    /// `codesign --verify` without `--strict` (Finder metadata does not stop Gatekeeper) and
    /// without `--deep` (nested code is spctl's business). A failure only on Finder metadata
    /// ("detritus") still counts as a valid seal, as in Go.
    pub(crate) fn verify_seal(&self, app_path: &str) -> Seal {
        let cmd = Cmd::new("codesign", ["--verify", app_path]).timeout(SEAL_TIMEOUT);
        let res = match self.d.runner.run(&cmd) {
            Ok(res) => res,
            Err(e) => {
                let why = run_error_reason(&e, "codesign unavailable");
                return Seal { ok: false, reason: format!("{GATEKEEPER_REASON_SEAL_UNCHECKED}: {why}") };
            }
        };
        if res.exit_code == 0 {
            return Seal { ok: true, reason: String::new() };
        }
        let out = format!("{}{}", String::from_utf8_lossy(&res.stdout), String::from_utf8_lossy(&res.stderr));
        if codesignout::only_detritus(&out) {
            return Seal { ok: true, reason: String::new() };
        }
        if out.contains("a sealed resource is missing or invalid") {
            return Seal { ok: false, reason: GATEKEEPER_REASON_SEAL_INVALID.into() };
        }
        let mut reason = String::from("signature invalid");
        let msg = tool_message(&out, app_path);
        if !msg.is_empty() {
            reason = format!("{reason}: {msg}");
        }
        Seal { ok: false, reason }
    }

    /// The real `spctl --assess -v --type exec` verdict, serialized and bounded.
    pub(crate) fn assess_gatekeeper(&self, app_path: &str, _cd_hash: &str) -> Verdict {
        let _turn = SPCTL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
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
    let det = Detector::new(*deps);
    r.path = app_path.to_string();
    let si = det.read_signing(app_path);
    r.team_id = si.team_id.clone();
    r.hardened_runtime = si.hardened;
    r.cd_hash = si.cd_hash.clone();
    apply_likely(r, &det.likely_gatekeeper(app_path, &si));
    let v = if opts.assess_gatekeeper { det.assess_gatekeeper(app_path, &r.cd_hash.clone()) } else { Verdict::default() };
    apply_verdict(r, &v);
}

/// How long a real verdict is remembered (Go's `defaultGatekeeperTTL`).
const VERDICT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Real spctl verdicts by bundle path and CDHash, so a background refresher asks again only once a
/// verdict is stale. Only verdicts with a status are kept: a timeout, a cancellation or an
/// unassessable bundle is retried on the next pass. Go also keeps them in its on-disk cache across
/// daemon restarts; this build has none, so a restarted daemon assesses once more.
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

    fn fresh(&self, key: &str, now: Timestamp) -> bool {
        let entries = self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.get(key).is_some_and(|(_, at)| {
            let age = now.as_nanosecond() - at.as_nanosecond();
            age >= 0 && age < i128::try_from(VERDICT_TTL.as_nanos()).unwrap_or(i128::MAX)
        })
    }

    fn store(&self, key: String, v: Verdict, now: Timestamp) {
        self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key, (v, now));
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

/// Makes sure a fresh spctl verdict for the bundle at `app_path` is remembered in `cache`, running
/// spctl (serialized and bounded like any assessment) only when none is fresh. Bundles without a
/// CDHash are skipped: their verdict could not be remembered, so assessing them in the background
/// would only repeat the cost (Go's `RefreshGatekeeper`).
pub fn refresh_gatekeeper(app_path: &str, opts: &super::Options, deps: &super::Deps<'_>, cache: &VerdictCache) -> Refresh {
    let os = opts.os.resolve();
    if os != spectra_base::hostos::Kind::Darwin {
        return Refresh { err: Unsupported::new("Gatekeeper assessment", os).to_string(), ..Refresh::default() };
    }
    let det = Detector::new(*deps);
    let cd_hash = det.read_signing(app_path).cd_hash;
    if cd_hash.is_empty() {
        return Refresh { err: "no CDHash".into(), ..Refresh::default() };
    }
    let key = VerdictCache::key(app_path, &cd_hash);
    if cache.fresh(&key, deps.now) {
        return Refresh::default();
    }
    let v = det.assess_gatekeeper(app_path, &cd_hash);
    let out = Refresh { assessed: true, status: v.status.clone(), err: v.err.clone() };
    if !v.status.is_empty() {
        cache.store(key, v, deps.now);
    }
    out
}
