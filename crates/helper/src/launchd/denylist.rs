//! Check 0 (Go's `launchd_denylist.go`): the root-owned denylist of labels and team ids, or the
//! compiled-in default when the file is absent.

use spectra_base::plist::{self, Value};
use spectra_host::goerr::quote;

use super::codesign::valid_team_id;
use super::fs::{FileMeta, perm_string, read_no_follow, root_dir};
use super::{Check, DENYLIST_DIR, DENYLIST_PATH, Fail, MAX_PLIST_BYTES, Service, eq_fold, has_fold_prefix, reason, refuse, valid_label};

/// Names the compiled-in denylist in refusals.
const DEFAULT_SOURCE: &str = "the built-in default denylist";

/// The parsed denylist.
pub(super) struct Denylist {
    /// Exact, or a prefix when ending in `*`.
    labels: Vec<String>,
    team_ids: Vec<String>,
    source: String,
}

impl Service {
    /// Go's `loadDenylist`. A missing file falls back to [`DEFAULT_DENYLIST_PLIST`] with an audit
    /// warning; a file that exists but fails any integrity check or does not parse refuses
    /// every change.
    pub(super) fn load_denylist(&self) -> Check<Denylist> {
        let invalid = |msg: String| {
            refuse(
                reason::DENYLIST_INVALID,
                format!("{DENYLIST_PATH}: {msg}; every change through the helper is refused until it is fixed"),
            )
        };
        match self.fs.lstat(DENYLIST_DIR) {
            Err(e) if e.not_exist => return self.default_denylist(),
            Err(e) => return Err(invalid(format!("lstat {DENYLIST_DIR}: {e}"))),
            Ok(_) => {}
        }
        root_dir(self.fs.as_ref(), DENYLIST_DIR).map_err(invalid)?;
        if self.fs.eval_symlinks(DENYLIST_DIR).map_or(true, |r| r != DENYLIST_DIR) {
            return Err(invalid(format!("{DENYLIST_DIR} resolves through a symbolic link")));
        }
        let lst = match self.fs.lstat(DENYLIST_PATH) {
            Err(e) if e.not_exist => return self.default_denylist(),
            Err(e) => return Err(invalid(format!("lstat: {e}"))),
            Ok(m) => m,
        };
        check_policy_file(&lst).map_err(invalid)?;
        let (data, meta) = read_no_follow(self.fs.as_ref(), DENYLIST_PATH, &lst, MAX_PLIST_BYTES).map_err(invalid)?;
        check_policy_file(&meta).map_err(invalid)?;
        parse(&data, DENYLIST_PATH).map_err(|e| invalid(format!("parse: {e}")))
    }

    fn default_denylist(&self) -> Check<Denylist> {
        self.warn("launchd.system.denylist", &format!("{DENYLIST_PATH} does not exist; the built-in default denylist applies"));
        parse(DEFAULT_DENYLIST_PLIST.as_bytes(), DEFAULT_SOURCE).map_err(|e| Fail::Fault(format!("built-in default denylist: {e}")))
    }
}

/// Go's `checkPolicyFile`, for the denylist and managed-preferences files: a regular file, not a
/// symlink, owned by root, mode 0644 or stricter.
pub(super) fn check_policy_file(m: &FileMeta) -> Result<(), String> {
    if m.is_symlink() {
        return Err("is a symbolic link".into());
    }
    if !m.is_regular() {
        return Err("is not a regular file".into());
    }
    if m.uid != 0 {
        return Err(format!("is owned by uid {}, not root", m.uid));
    }
    if m.perm() & !0o644 != 0 {
        return Err(format!("mode {} is looser than 0644", perm_string(m.perm())));
    }
    Ok(())
}

pub(super) fn parse(data: &[u8], source: &str) -> Result<Denylist, String> {
    let root = plist::decode(data).map_err(|e| e.to_string())?;
    if !matches!(root, Value::Dict(_)) {
        return Err("top level is not a dictionary".into());
    }
    let labels = strings0(&root, "Labels")?;
    if let Some(l) = labels.iter().find(|l| !valid_deny_label(l)) {
        return Err(format!("invalid Labels entry {}", quote(l)));
    }
    let team_ids = strings0(&root, "TeamIDs")?;
    if let Some(t) = team_ids.iter().find(|t| !valid_team_id(t)) {
        return Err(format!("invalid TeamIDs entry {}", quote(t)));
    }
    Ok(Denylist { labels, team_ids, source: source.into() })
}

/// An optional array of strings; any other shape is invalid.
fn strings0(root: &Value, key: &str) -> Result<Vec<String>, String> {
    let Value::Dict(d) = root else { return Ok(Vec::new()) };
    match d.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|e| if let Value::String(s) = e { Ok(s.clone()) } else { Err(format!("{key} holds a non-string entry")) })
            .collect(),
        Some(_) => Err(format!("{key} is not an array")),
    }
}

fn valid_deny_label(l: &str) -> bool {
    match l.strip_suffix('*') {
        Some(prefix) => spectra_macos::bundleid::valid(prefix),
        None => valid_label(l),
    }
}

impl Denylist {
    pub(super) fn match_label(&self, label: &str) -> Check<()> {
        for e in &self.labels {
            let hit = match e.strip_suffix('*') {
                Some(prefix) => has_fold_prefix(label, prefix),
                None => eq_fold(label, e),
            };
            if hit {
                return Err(refuse(
                    reason::DENYLISTED,
                    format!("{label} matches denylist entry {} (kind label) in {}", quote(e), self.source),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn match_team(&self, team: &str) -> Check<()> {
        if let Some(e) = self.team_ids.iter().find(|e| eq_fold(team, e)) {
            return Err(refuse(
                reason::DENYLISTED,
                format!("team id {team} matches denylist entry {} (kind team_id) in {}", quote(e), self.source),
            ));
        }
        Ok(())
    }
}

/// The file `sudo spectra install-helper` writes when none exists (Go's
/// `DefaultDenylistPlist`). The entries are label prefixes of common endpoint security,
/// device-management and backup agents, proposed for review; a prefix match only ever refuses a
/// change. The helper also applies these entries when the file is absent. TeamIDs ships empty on
/// purpose: no vendor team id here is verified against the vendors' own signed releases.
pub const DEFAULT_DENYLIST_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Labels</key>
  <array>
    <!-- the Spectra helper itself -->
    <string>dev.spectra.helper</string>
    <!-- endpoint detection and response -->
    <string>com.crowdstrike.*</string>
    <string>com.sentinelone.*</string>
    <string>com.microsoft.wdav*</string>
    <string>com.microsoft.fresno*</string>
    <string>com.carbonblack.*</string>
    <string>com.vmware.carbonblack.*</string>
    <string>com.paloaltonetworks.*</string>
    <string>com.sophos.*</string>
    <string>com.jamf.protect*</string>
    <string>com.elastic.*</string>
    <!-- mobile device management and enrollment -->
    <string>com.jamf.*</string>
    <string>com.jamfsoftware.*</string>
    <string>io.kandji.*</string>
    <string>com.kandji.*</string>
    <string>com.microsoft.intune*</string>
    <string>com.mosyle.*</string>
    <string>com.addigy.*</string>
    <string>com.airwatch.*</string>
    <string>com.vmware.hub*</string>
    <string>com.github.macadmins.*</string>
    <!-- backup agents -->
    <string>com.backblaze.*</string>
    <string>com.code42.*</string>
    <string>com.carbonite.*</string>
    <string>com.crashplan.*</string>
  </array>
  <key>TeamIDs</key>
  <array>
  </array>
</dict>
</plist>
"#;
