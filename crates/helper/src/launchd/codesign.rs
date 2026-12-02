//! Check 7 (Go's `launchd_codesign.go`): the bundle verifies, carries a real team id, the bundle
//! and program both satisfy that team's requirement, and neither is Apple-signed.

use super::checks::Verified;
use super::{CODESIGN, Check, Fail, Service, join_output, reason, refuse};

impl Service {
    pub(super) fn check_signing(&self, v: &mut Verified) -> Check<()> {
        #[cfg(spectra_vm_test)]
        if let Some(sha1) = &self.test_signer_sha1 {
            return self.check_test_signing(v, sha1);
        }
        let (bundle, program) = (v.target.bundle_path.clone(), v.target.program.clone());
        if !self.verify_code(&bundle, None)? {
            return Err(refuse(reason::UNSIGNED, format!("{bundle} does not pass codesign --verify --strict")));
        }
        let team = self.read_team(&bundle)?;
        let req = format!("-R=anchor apple generic and certificate leaf[subject.OU] = \"{team}\"");
        for p in [&bundle, &program] {
            if !self.verify_code(p, Some(&req))? {
                return Err(refuse(reason::TEAM_MISMATCH, format!("{p} is not signed by team {team}, the team of {bundle}")));
            }
        }
        for p in [&bundle, &program] {
            self.refuse_apple(p)?;
        }
        v.target.team_id = team;
        v.cdhash = self.read_cdhash(&program);
        Ok(())
    }

    /// The program's code directory hash from `codesign -dv --verbose=4`, for the token binding
    /// only. Best effort: the signature already verified, so an unreadable hash binds as "" and
    /// the program's device, inode, size and mtime still pin the file.
    pub(super) fn read_cdhash(&self, program: &str) -> String {
        match self.run_cmd(CODESIGN, &["-dv", "--verbose=4", program]) {
            Ok(res) if res.exit_code == 0 => parse_cdhash(&join_output(&res)),
            _ => String::new(),
        }
    }

    /// `codesign --verify --strict [extra] path`. A `--strict` rejection whose only complaint is
    /// Finder metadata (detritus) is retried without `--strict`, which still checks code and
    /// resources.
    pub(super) fn verify_code(&self, path: &str, extra: Option<&str>) -> Check<bool> {
        let fault = |e: spectra_base::proc::RunError| Fail::Fault(format!("codesign --verify {path}: {e}"));
        let mut args = vec!["--verify", "--strict"];
        args.extend(extra);
        args.push(path);
        let res = self.run_cmd(CODESIGN, &args).map_err(fault)?;
        if res.exit_code == 0 {
            return Ok(true);
        }
        if !spectra_macos::codesignout::only_detritus(&join_output(&res)) {
            return Ok(false);
        }
        let mut args = vec!["--verify"];
        args.extend(extra);
        args.push(path);
        let res = self.run_cmd(CODESIGN, &args).map_err(fault)?;
        Ok(res.exit_code == 0)
    }

    /// The team id from `codesign -dv`, read only after the signature verified. Ad hoc or missing
    /// ids refuse.
    fn read_team(&self, bundle: &str) -> Check<String> {
        let res = self.run_cmd(CODESIGN, &["-dv", bundle]).map_err(|e| Fail::Fault(format!("codesign -dv {bundle}: {e}")))?;
        let out = join_output(&res);
        let (team, _) = spectra_macos::detect::parse_signing_output(&out);
        if res.exit_code != 0 {
            return Err(refuse(reason::UNSIGNED, format!("codesign -dv {bundle} exited {}", res.exit_code)));
        }
        if out.contains("Signature=adhoc") {
            return Err(refuse(reason::UNSIGNED, format!("{bundle} is ad hoc signed and has no team id")));
        }
        if !valid_team_id(&team) {
            return Err(refuse(reason::UNSIGNED, format!("{bundle} has no verified team id")));
        }
        Ok(team)
    }

    /// `codesign --verify -R=anchor apple` must fail with exit 3 (requirement not met). Exit 0
    /// is Apple-signed; anything else is no verdict, and the helper does not guess.
    pub(super) fn refuse_apple(&self, path: &str) -> Check<()> {
        let res = self
            .run_cmd(CODESIGN, &["--verify", "-R=anchor apple", path])
            .map_err(|e| Fail::Fault(format!("codesign --verify -R=anchor apple {path}: {e}")))?;
        match res.exit_code {
            0 => Err(refuse(reason::APPLE_SIGNED, format!("{path} is signed by Apple; Apple code is never changed through the helper"))),
            3 => Ok(()),
            code => Err(refuse(reason::UNSIGNED, format!("codesign could not tell whether {path} is Apple-signed (exit {code})"))),
        }
    }
}

fn parse_cdhash(out: &str) -> String {
    out.split('\n').find_map(|line| line.trim().strip_prefix("CDHash=").map(|h| h.trim().to_string())).unwrap_or_default()
}

/// Ten upper-case letters and digits.
pub(super) fn valid_team_id(s: &str) -> bool {
    s.len() == 10 && s.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}
