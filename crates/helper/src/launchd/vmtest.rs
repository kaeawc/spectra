//! The VM suite's signer allowance, compiled only under `--cfg spectra_vm_test` (set by
//! scripts/helper-vm-test.sh for the throwaway Tart VM; build.rs refuses it in release builds).
//!
//! A Developer ID is Apple-issued, and the VM has none: the suite signs its fixture with a
//! self-signed identity made inside the VM. This accepts exactly that one leaf certificate, by
//! SHA-1, in place of "a team id under Apple's anchor". Everything else in check 7 still runs:
//! `codesign --verify --strict` on the bundle, the requirement on the bundle and the program,
//! and the refusal of Apple-signed code.

use super::checks::Verified;
use super::{Check, Service, reason, refuse};

/// The team id reported for the test identity; a self-signed certificate has none.
pub(super) const TEST_TEAM_ID: &str = "VMTESTSIGN";

impl Service {
    pub(super) fn check_test_signing(&self, v: &mut Verified, sha1: &str) -> Check<()> {
        let (bundle, program) = (v.target.bundle_path.clone(), v.target.program.clone());
        if !valid_sha1(sha1) {
            return Err(refuse(reason::UNSIGNED, "the test signer is not a 40-digit SHA-1"));
        }
        if !self.verify_code(&bundle, None)? {
            return Err(refuse(reason::UNSIGNED, format!("{bundle} does not pass codesign --verify --strict")));
        }
        let req = format!("-R=certificate leaf = H\"{sha1}\"");
        for p in [&bundle, &program] {
            if !self.verify_code(p, Some(&req))? {
                return Err(refuse(reason::TEAM_MISMATCH, format!("{p} is not signed by the VM test identity")));
            }
            self.refuse_apple(p)?;
        }
        v.target.team_id = TEST_TEAM_ID.to_string();
        v.cdhash = self.read_cdhash(&program);
        Ok(())
    }
}

fn valid_sha1(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|c| c.is_ascii_hexdigit())
}
