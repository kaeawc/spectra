//! Check 9 (Go's `launchd_manage.go`): configuration-profile service-management rules and BTM
//! flags, both read as root.

use spectra_base::plist::{self, Value};
use spectra_host::goerr::quote;

use super::checks::{Verified, string_key};
use super::denylist::check_policy_file;
use super::fs::read_no_follow;
use super::{
    Check, MANAGED_PREFS_DIR, MAX_BTM_OUTPUT, MAX_PLIST_BYTES, SERVICE_MANAGEMENT_PLIST, SFLTOOL, Service, eq_fold, has_fold_prefix,
    reason, refuse,
};

/// The flag words pinned from sfltool fixtures; none marks management. Any other word,
/// including "managed", refuses.
const KNOWN_BTM_FLAGS: [&str; 3] = ["legacy", "curated", "sandboxed"];

fn unknown(msg: String) -> super::Fail {
    refuse(reason::MANAGEMENT_UNKNOWN, msg)
}

impl Service {
    pub(super) fn check_managed(&self, v: &Verified) -> Check<()> {
        for f in self.service_management_files()? {
            self.check_sm_file(&f, v)?;
        }
        self.check_btm(v)
    }

    /// The payload files that exist: the machine one and one per user directory of
    /// /Library/Managed Preferences.
    fn service_management_files(&self) -> Check<Vec<String>> {
        let m = match self.fs.lstat(MANAGED_PREFS_DIR) {
            Err(e) if e.not_exist => return Ok(Vec::new()),
            Err(e) => return Err(unknown(format!("lstat {MANAGED_PREFS_DIR}: {e}"))),
            Ok(m) => m,
        };
        if m.is_symlink() || !m.is_dir() {
            return Err(unknown(format!("{MANAGED_PREFS_DIR} is not a directory")));
        }
        let names = self.fs.read_dir(MANAGED_PREFS_DIR).map_err(|e| unknown(format!("read {MANAGED_PREFS_DIR}: {e}")))?;
        let mut candidates = vec![format!("{MANAGED_PREFS_DIR}/{SERVICE_MANAGEMENT_PLIST}")];
        for name in names {
            let p = format!("{MANAGED_PREFS_DIR}/{name}");
            let em = self.fs.lstat(&p).map_err(|e| unknown(format!("lstat {p}: {e}")))?;
            if em.is_symlink() {
                return Err(unknown(format!("{p} is a symbolic link")));
            }
            if em.is_dir() {
                candidates.push(format!("{p}/{SERVICE_MANAGEMENT_PLIST}"));
            }
        }
        Ok(candidates.into_iter().filter(|c| self.fs.lstat(c).map_or_else(|e| !e.not_exist, |_| true)).collect())
    }

    /// One service-management payload: its Rules matched against the target.
    fn check_sm_file(&self, path: &str, v: &Verified) -> Check<()> {
        let unknown = |msg: String| refuse(reason::MANAGEMENT_UNKNOWN, format!("{path}: {msg}"));
        let lst = self.fs.lstat(path).map_err(|e| unknown(format!("lstat: {e}")))?;
        check_policy_file(&lst).map_err(unknown)?;
        let (data, _) = read_no_follow(self.fs.as_ref(), path, &lst, MAX_PLIST_BYTES).map_err(unknown)?;
        let Ok(Value::Dict(root)) = plist::decode(&data) else { return Err(unknown("not a property list dictionary".into())) };
        let Some(rules) = root.get("Rules") else { return Ok(()) };
        let Value::Array(rules) = rules else { return Err(unknown("Rules is not an array".into())) };
        for (i, r) in rules.iter().enumerate() {
            let (typ, val) = (string_key(r, "RuleType"), string_key(r, "RuleValue"));
            if !matches!(r, Value::Dict(_)) || typ.is_empty() {
                return Err(unknown(format!("rule {i} is malformed")));
            }
            let Some(hit) = rule_matches(&typ, &val, v) else {
                return Err(unknown(format!("rule {i} has unknown RuleType {}", quote(&typ))));
            };
            if hit {
                return Err(refuse(
                    reason::MANAGED,
                    format!("{} is managed by a configuration profile: {path} rule {typ}={}", v.label, quote(&val)),
                ));
            }
        }
        Ok(())
    }

    /// `sfltool dumpbtm` as root: a record for the target flagged managed, or with a flag word
    /// not pinned, refuses.
    fn check_btm(&self, v: &Verified) -> Check<()> {
        let res = self.run_cmd(SFLTOOL, &["dumpbtm"]).map_err(|e| unknown(format!("sfltool dumpbtm: {e}")))?;
        if res.exit_code != 0 {
            return Err(unknown(format!("sfltool dumpbtm exited {}", res.exit_code)));
        }
        if res.stdout.len() > MAX_BTM_OUTPUT {
            return Err(unknown(format!("sfltool dumpbtm output is larger than {MAX_BTM_OUTPUT} bytes")));
        }
        if !has_btm_record_header(&res.stdout) {
            return Err(unknown("sfltool dumpbtm output has no BTM records header".into()));
        }
        for rec in spectra_macos::startup::btm::parse_dump_btm(&res.stdout) {
            if !btm_selects(&rec.btm, v) {
                continue;
            }
            let Some(flags) = &rec.flags else {
                return Err(unknown(format!("the BTM record {} has no Flags line", rec.btm.identifier)));
            };
            if let Some(f) = flags.iter().find(|f| !KNOWN_BTM_FLAGS.contains(&f.as_str())) {
                return Err(refuse(
                    reason::MANAGED,
                    format!("the BTM record {} carries flag {}, which marks it managed or is not recognised", rec.btm.identifier, quote(f)),
                ));
            }
        }
        Ok(())
    }
}

/// Whether a rule names the target; `None` for a RuleType the helper does not know.
fn rule_matches(typ: &str, val: &str, v: &Verified) -> Option<bool> {
    let ids: Vec<&str> =
        std::iter::once(v.target.bundle_id.as_str()).chain(v.assoc.iter().map(String::as_str)).filter(|id| !id.is_empty()).collect();
    Some(match typ {
        "Label" => eq_fold(&v.label, val),
        "LabelPrefix" => has_fold_prefix(&v.label, val),
        "BundleIdentifier" => ids.iter().any(|id| eq_fold(id, val)),
        "BundleIdentifierPrefix" => ids.iter().any(|id| has_fold_prefix(id, val)),
        "TeamIdentifier" => eq_fold(&v.target.team_id, val),
        _ => return None,
    })
}

/// Go's `HasBTMRecordHeader` (`Records for UID (-?\d+)` anywhere in the output).
fn has_btm_record_header(out: &[u8]) -> bool {
    const HEAD: &[u8] = b"Records for UID ";
    out.windows(HEAD.len()).enumerate().any(|(i, w)| {
        if w != HEAD {
            return false;
        }
        let rest = &out[i + HEAD.len()..];
        let rest = rest.strip_prefix(b"-").unwrap_or(rest);
        rest.first().is_some_and(u8::is_ascii_digit)
    })
}

fn btm_selects(rec: &spectra_macos::startup::Btm, v: &Verified) -> bool {
    if eq_fold(&rec.identifier, &v.label) || rec.identifier.ends_with(&format!(".{}", v.label)) {
        return true;
    }
    spectra_macos::startup::btm::file_url_path(&rec.url, "") == v.target.plist_path
}
