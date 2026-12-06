//! Whether the host trust store still contains a root from the affected-CA table (Go's
//! `CheckTrustStore`, `trustStoreFindings` and `hostTrustFindings`). Presence is not trust: a
//! store may carry the certificate with trust disabled, which this check does not inspect.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, Runner};
use spectra_netcore::chain::{AffectedCa, sha256_hex};
use spectra_netcore::x509::pem_certificates;

use super::Finding;

/// The concatenated PEM bundles the major distribution families ship.
pub const LINUX_CA_BUNDLES: &[&str] = &["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"];

/// The keychain that holds the roots Apple ships.
pub const DARWIN_SYSTEM_ROOTS: &str = "/System/Library/Keychains/SystemRootCertificates.keychain";

/// `security find-certificate` exits 44 (errSecItemNotFound) for an empty keychain.
const SECURITY_NO_ITEMS_EXIT: i32 = 44;

/// Bounds the check so a hung `security` cannot stall the diagnosis.
const TRUST_STORE_TIMEOUT: Duration = Duration::from_secs(10);

/// Which affected roots a host trust store contains.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustStoreResult {
    /// The bundle files or keychains read.
    pub sources: Vec<String>,
    /// Bundle files or keychains that exist but could not be read.
    pub skipped: Vec<String>,
    pub present: Vec<AffectedCa>,
    /// The resolved OS the check ran on.
    pub os: Kind,
}

/// Why the check could not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustStoreError {
    /// No backend for this OS (Go's `hostos.ErrUnsupported`).
    Unsupported,
    /// Go's error text.
    Failed(String),
}

/// Go's `CheckTrustStore` on `os` (unknown is the host).
pub fn check_trust_store(os: Kind, fs: &dyn Fs, runner: &dyn Runner, table: &[AffectedCa]) -> Result<TrustStoreResult, TrustStoreError> {
    let kind = os.resolve();
    let (fps, sources, skipped) = match kind {
        Kind::Linux => linux_fingerprints(fs)?,
        Kind::Darwin => darwin_fingerprints(runner)?,
        _ => return Err(TrustStoreError::Unsupported),
    };
    let present = table
        .iter()
        .filter(|e| e.role == "root" && !e.cert_sha256.is_empty() && fps.contains(&e.cert_sha256.to_lowercase()))
        .cloned()
        .collect();
    Ok(TrustStoreResult { sources, skipped, present, os: kind })
}

type Fingerprints = (BTreeSet<String>, Vec<String>, Vec<String>);

fn linux_fingerprints(fs: &dyn Fs) -> Result<Fingerprints, TrustStoreError> {
    let mut fps = BTreeSet::new();
    let (mut sources, mut skipped) = (Vec::new(), Vec::new());
    let mut first_err = None;
    for path in LINUX_CA_BUNDLES {
        match fs.read(Path::new(path)) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                skipped.push((*path).to_string());
                first_err
                    .get_or_insert_with(|| format!("read CA bundle {path}: open {path}: {}", super::probe::strip_os_error(&e.to_string())));
            }
            Ok(data) => {
                sources.push((*path).to_string());
                fps.extend(pem_certificates(&data).iter().map(|der| sha256_hex(der)));
            }
        }
    }
    if sources.is_empty() {
        return Err(TrustStoreError::Failed(
            first_err.unwrap_or_else(|| format!("no CA bundle found among {}", LINUX_CA_BUNDLES.join(", "))),
        ));
    }
    Ok((fps, sources, skipped))
}

/// The SHA-256 fingerprints in `security find-certificate -a -Z` output.
fn parse_security_fingerprints(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("SHA-256 hash:")?;
            let hex = rest.trim_matches(|c: char| c.is_whitespace());
            (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| hex.to_lowercase())
        })
        .collect()
}

fn darwin_fingerprints(runner: &dyn Runner) -> Result<Fingerprints, TrustStoreError> {
    let queries: [(&str, Vec<&str>); 2] = [
        (DARWIN_SYSTEM_ROOTS, vec!["find-certificate", "-a", "-Z", DARWIN_SYSTEM_ROOTS]),
        ("default keychain search list", vec!["find-certificate", "-a", "-Z"]),
    ];
    let mut fps = BTreeSet::new();
    let (mut sources, mut skipped) = (Vec::new(), Vec::new());
    for (label, args) in queries {
        let out = runner
            .run(&Cmd::new("security", args.iter().copied()).timeout(TRUST_STORE_TIMEOUT))
            .map_err(|e| TrustStoreError::Failed(format!("security {}: {e}", args.join(" "))))?;
        let found = parse_security_fingerprints(&String::from_utf8_lossy(&out.stdout));
        if out.exit_code != 0 && out.exit_code != SECURITY_NO_ITEMS_EXIT && found.is_empty() {
            skipped.push(label.to_string());
            continue;
        }
        sources.push(label.to_string());
        fps.extend(found);
    }
    if sources.is_empty() {
        return Err(TrustStoreError::Failed("security find-certificate could not read any keychain".into()));
    }
    Ok((fps, sources, skipped))
}

/// Go's `trustStoreFindings`: presence only, never a claim that the host is compromised, with
/// OS-specific remediation.
pub fn trust_store_findings(res: &TrustStoreResult) -> Vec<Finding> {
    let mut out = Vec::new();
    for e in &res.present {
        let mut f = Finding {
            severity: "high".into(),
            title: format!("the host trust store still contains {}", e.name),
            detail: format!(
                "{} (SHA-256 {}) is affected by a CA key compromise (as of {}, source {}). Update the OS/browser trust store. This does not mean the host is compromised.",
                e.name, e.cert_sha256, e.as_of, e.source
            ),
        };
        if res.os == Kind::Darwin {
            f.severity = "medium".into();
            f.detail = format!(
                "{} (SHA-256 {}) is affected by a CA key compromise (source {}). At the time this table was last updated (as of {}), Apple still listed this root as included while Mozilla had removed it and Chrome had blocked it, so macOS may still trust it. Check for a macOS update, or adjust the certificate's trust settings in Keychain Access. This does not mean the host is compromised.",
                e.name, e.cert_sha256, e.source, e.as_of
            );
        }
        out.push(f);
    }
    if !res.skipped.is_empty() {
        out.push(Finding {
            severity: "info".into(),
            title: "host trust store check was partial".into(),
            detail: format!(
                "these sources (CA bundles or keychains) exist but could not be read, so an affected root in them would not be reported: {}",
                res.skipped.join(", ")
            ),
        });
    }
    out
}

/// Go's `hostTrustFindings`: an unsupported OS is skipped silently; any other failure is an
/// info finding so a skipped check is visible.
pub fn host_trust_findings(result: Result<TrustStoreResult, TrustStoreError>) -> Vec<Finding> {
    match result {
        Ok(res) => trust_store_findings(&res),
        Err(TrustStoreError::Unsupported) => Vec::new(),
        Err(TrustStoreError::Failed(detail)) => {
            vec![Finding { severity: "info".into(), title: "host trust store check skipped".into(), detail }]
        }
    }
}
