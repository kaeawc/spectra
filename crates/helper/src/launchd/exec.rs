//! Running a verified plan (Go's `launchd_exec.go`). Nothing outside `planned` ever runs; a
//! planned bootstrap may be left out when the job is already loaded from the bound plist.

use spectra_base::proc::RunError;
use spectra_host::helperclient::{Command, LaunchdChangeResult, LaunchdState};

use super::checks::Verified;
use super::launchctl::LaunchdJob;
use super::{Service, outcome, reason};

fn err_text(err: Option<&RunError>) -> String {
    err.map(|e| format!(" ({e})")).unwrap_or_default()
}

fn fail(res: &mut LaunchdChangeResult, msg: String, suggested: &[&str]) {
    res.outcome = outcome::ERROR.into();
    res.message = msg;
    res.suggested = suggested.iter().map(|s| (*s).to_string()).collect();
}

impl Service {
    pub(super) fn run(&self, res: &mut LaunchdChangeResult, v: &Verified) {
        if v.action == "disable" {
            self.run_disable(res, v);
        } else {
            self.run_enable(res, v);
        }
        if res.outcome.is_empty() {
            self.reread(res, v);
        }
    }

    /// Runs one planned argv and records it.
    fn exec(&self, res: &mut LaunchdChangeResult, argv: &[String]) -> (Command, Option<RunError>) {
        let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        let (exit_code, stderr, err) = match self.run_cmd(&argv[0], &args) {
            Ok(out) => (i64::from(out.exit_code), String::from_utf8_lossy(&out.stderr).trim().to_string(), None),
            Err(e) => (0, String::new(), Some(e)),
        };
        let cmd = Command { argv: argv.to_vec(), exit_code, stderr };
        res.commands.get_or_insert_with(Vec::new).push(cmd.clone());
        (cmd, err)
    }

    fn run_disable(&self, res: &mut LaunchdChangeResult, v: &Verified) {
        let (cmd, err) = self.exec(res, &v.planned[0]);
        if err.is_some() || cmd.exit_code != 0 {
            fail(res, format!("launchctl disable failed (exit {}): {}{}", cmd.exit_code, cmd.stderr, err_text(err.as_ref())), &[]);
            self.reread(res, v);
            res.outcome = outcome::ERROR.into();
            return;
        }
        if v.planned.len() < 2 {
            return;
        }
        let (cmd, err) = self.exec(res, &v.planned[1]);
        let bootout = format!("sudo launchctl bootout system/{}", v.label);
        if let Some(e) = err {
            fail(
                res,
                format!("disabled but still running: launchctl bootout could not run{}", err_text(Some(&e))),
                &[&bootout, "or reboot"],
            );
        } else if cmd.exit_code == 0 {
        } else if cmd.exit_code == 3
            || cmd.exit_code == 113
            || cmd.stderr.contains("No such process")
            || cmd.stderr.contains("Could not find specified service")
        {
            res.message = "the job was no longer loaded when bootout ran".into();
        } else if cmd.exit_code == 36 || cmd.stderr.contains("Operation now in progress") {
            res.pending = true;
            res.message = "bootout is in progress: launchd is still stopping the job, so it may still show as loaded".into();
        } else {
            fail(
                res,
                format!("disabled but still running: launchctl bootout exited {}: {}", cmd.exit_code, cmd.stderr),
                &[&bootout, "or reboot"],
            );
        }
        if res.outcome == outcome::ERROR {
            self.reread(res, v);
            res.outcome = outcome::ERROR.into();
        }
    }

    fn run_enable(&self, res: &mut LaunchdChangeResult, v: &Verified) {
        let (cmd, err) = self.exec(res, &v.planned[0]);
        if err.is_some() || cmd.exit_code != 0 {
            fail(res, format!("launchctl enable failed (exit {}): {}{}", cmd.exit_code, cmd.stderr, err_text(err.as_ref())), &[]);
            return;
        }
        if v.planned.len() < 2 {
            return;
        }
        let bootstrap = format!("sudo launchctl bootstrap system {}", v.target.plist_path);
        // Something may have loaded the job between the checks and now.
        let job = match self.read_job(&v.label) {
            Ok(job) => job,
            Err(e) => {
                fail(res, format!("enabled but not loaded: could not re-read launchd before bootstrap: {e}"), &[&bootstrap, "or reboot"]);
                return;
            }
        };
        if job.loaded {
            if let Err(e) = v.same_job(&job) {
                res.outcome = outcome::MISMATCH.into();
                res.reason = reason::LAUNCHD_MISMATCH.into();
                res.mismatch = e.message();
                return;
            }
            res.skipped.push(v.planned[1].clone());
            res.message = "the job was already loaded from the verified plist; bootstrap skipped".into();
            return;
        }
        let (cmd, err) = self.exec(res, &v.planned[1]);
        if err.is_some() || cmd.exit_code != 0 {
            fail(
                res,
                format!("enabled but not loaded: launchctl bootstrap exited {}: {}{}", cmd.exit_code, cmd.stderr, err_text(err.as_ref())),
                &[&bootstrap, "or reboot"],
            );
            self.reread(res, v);
            res.outcome = outcome::ERROR.into();
        }
    }

    /// Fills `after` and `mismatch` from launchd's state after the change.
    fn reread(&self, res: &mut LaunchdChangeResult, v: &Verified) {
        let (st, job) = match self.read_state(&v.label) {
            Ok(s) => s,
            Err(e) => {
                if res.outcome.is_empty() {
                    res.outcome = outcome::ERROR.into();
                }
                res.mismatch = format!("could not re-read launchd after the change: {e}");
                return;
            }
        };
        res.mismatch = after_mismatch(v, res, &st, &job);
        res.after = Some(st);
        if res.outcome.is_empty() {
            res.outcome = if res.mismatch.is_empty() { outcome::OK.into() } else { outcome::MISMATCH.into() };
        }
    }
}

fn after_mismatch(v: &Verified, res: &LaunchdChangeResult, st: &LaunchdState, job: &LaunchdJob) -> String {
    if v.action == "disable" {
        if !st.disabled {
            return "launchctl still reports the daemon enabled".into();
        }
        if st.loaded && v.planned.len() < 2 {
            return format!(
                "disabled but running: the daemon was loaded after the change was prepared; it stops at the next reboot or with sudo launchctl bootout system/{}",
                v.label
            );
        }
        if st.loaded && !res.pending {
            return "the daemon is still loaded".into();
        }
        return String::new();
    }
    if st.disabled {
        return "launchctl still reports the daemon disabled".into();
    }
    if !st.loaded {
        return "the daemon is not loaded".into();
    }
    v.same_job(job).err().map(|e| e.message()).unwrap_or_default()
}
