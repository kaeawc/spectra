//! Check 8 (Go's `launchd_launchctl.go`): launchd's view of the job, which must be the one on
//! disk when it is loaded.

use spectra_host::helperclient::LaunchdState;

use super::checks::Verified;
use super::{Check, Fail, LAUNCHCTL, Service, join_output, reason, refuse};

/// The part of `launchctl print system/<label>` the helper compares with disk.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchdJob {
    pub loaded: bool,
    pub path: String,
    pub program: String,
    pub first_arg: String,
    pub pid: i64,
    pub state: String,
}

impl LaunchdJob {
    /// The program launchd runs: `program`, else the first argument.
    pub fn prog(&self) -> &str {
        if self.program.is_empty() { &self.first_arg } else { &self.program }
    }

    fn set(&mut self, key: &str, val: &str) {
        match key {
            "path" => self.path = val.into(),
            "program" => self.program = val.into(),
            "pid" => self.pid = spectra_host::goerr::parse_int(val).unwrap_or_else(|e| e.value),
            "state" => self.state = val.into(),
            _ => {}
        }
    }
}

/// Go's `parseLaunchctlPrint`: the top-level keys of `launchctl print system/<label>`. Keys in
/// nested blocks (sockets, environment) are ignored, so a socket's path cannot pose as the
/// plist path.
pub fn parse_launchctl_print(out: &[u8]) -> LaunchdJob {
    let mut j = LaunchdJob { loaded: true, ..LaunchdJob::default() };
    let (mut depth, mut in_args) = (0i64, false);
    for raw in String::from_utf8_lossy(out).split('\n') {
        let line = raw.trim();
        if line == "}" {
            depth -= 1;
            in_args = false;
            continue;
        }
        if let Some(head) = line.strip_suffix('{') {
            if depth == 1 && head.trim() == "arguments =" {
                in_args = true;
            }
            depth += 1;
            continue;
        }
        if depth == 2 && in_args && j.first_arg.is_empty() && !line.is_empty() {
            j.first_arg = line.into();
            continue;
        }
        if depth != 1 {
            continue;
        }
        if let Some((key, val)) = line.split_once(" = ") {
            j.set(key, val);
        }
    }
    j
}

impl Service {
    /// `launchctl print system/<label>`: a job launchd does not know is not loaded; any other
    /// failure is a fault.
    pub(super) fn read_job(&self, label: &str) -> Result<LaunchdJob, String> {
        let target = format!("system/{label}");
        let res = self.run_cmd(LAUNCHCTL, &["print", &target]).map_err(|e| format!("launchctl print {target}: {e}"))?;
        if res.exit_code == 0 {
            return Ok(parse_launchctl_print(&res.stdout));
        }
        let out = join_output(&res);
        if res.exit_code == 113 || out.contains("Could not find service") {
            return Ok(LaunchdJob::default());
        }
        Err(format!("launchctl print {target} exited {}: {out}", res.exit_code))
    }

    /// launchd's full view: loaded state and the disabled override.
    pub(super) fn read_state(&self, label: &str) -> Result<(LaunchdState, LaunchdJob), String> {
        let job = self.read_job(label)?;
        let res = self.run_cmd(LAUNCHCTL, &["print-disabled", "system"]).map_err(|e| format!("launchctl print-disabled system: {e}"))?;
        if res.exit_code != 0 {
            return Err(format!("launchctl print-disabled system exited {}: {}", res.exit_code, join_output(&res)));
        }
        let mut st = LaunchdState {
            disabled: spectra_macos::startup::launchctl::parse_print_disabled(&res.stdout).get(label).copied().unwrap_or(false),
            ..LaunchdState::default()
        };
        if job.loaded {
            st.loaded = true;
            st.pid = job.pid;
            st.path.clone_from(&job.path);
            st.program = job.prog().into();
            st.running = job.pid > 0 || job.state == "running";
        }
        Ok((st, job))
    }

    /// Check 8: a loaded job must be the one on disk.
    pub(super) fn check_launchd(&self, v: &mut Verified) -> Check<()> {
        let (st, job) = self.read_state(&v.label).map_err(Fail::Fault)?;
        v.same_job(&job)?;
        v.state = st;
        Ok(())
    }
}

impl Verified {
    /// Refuses when launchd runs a different job by this label.
    pub(super) fn same_job(&self, job: &LaunchdJob) -> Check<()> {
        if !job.loaded {
            return Ok(());
        }
        if job.path != self.target.plist_path || job.prog() != self.target.program {
            return Err(refuse(
                reason::LAUNCHD_MISMATCH,
                format!(
                    "launchd has {} loaded from {} running {}, not {} running {}",
                    self.label,
                    job.path,
                    job.prog(),
                    self.target.plist_path,
                    self.target.program
                ),
            ));
        }
        Ok(())
    }
}
