//! The ordered record of what a mutating command did (or tried): filesystem changes and the
//! subprocesses that change the host. `uninstall apply` and `schedule` write it through their
//! fixture seams ([`crate::uninstall::memfs::MemFs`], [`LoggingRunner`],
//! [`crate::schedule::FixedSchedule`]), so a recorded case checks the exact mutations, in order,
//! against the Go build's (`mutations.json`, written by `cmd/spectra/contract_uninstall_test.go`).

use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use spectra_base::proc::{Cmd, Output, RunError, Runner};

/// One mutation (Go's `ctMutation`). `op` is `rename`, `mkdir`, `mkdir_all`, `write`, `remove`
/// or `run`; the other fields are set as the op needs them, and `error` is the Go text of a
/// failed attempt.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mutation {
    pub op: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub to: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub data: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// A shared, ordered mutation log.
#[derive(Clone, Debug, Default)]
pub struct Log(Arc<Mutex<Vec<Mutation>>>);

impl Log {
    pub fn new() -> Log {
        Log::default()
    }

    pub fn push(&self, m: Mutation) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push(m);
    }

    /// Everything logged so far, in order.
    pub fn entries(&self) -> Vec<Mutation> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// Go's `%#o` of a permission mode, as the log writes it (`0700`).
pub fn mode_text(mode: u32) -> String {
    format!("0{mode:o}")
}

/// The programs whose calls change the host: `kill` signals a process, `launchctl` boots jobs in
/// and out (its `print` is logged too, so a schedule case shows every launchctl call in order),
/// and `systemctl` enables and stops the Linux schedule's timer (its `show` is logged likewise).
pub const MUTATING_PROGRAMS: &[&str] = &["kill", "launchctl", "systemctl"];

/// A [`Runner`] that logs every call to a [`MUTATING_PROGRAMS`] program, then runs it through
/// `inner`.
pub struct LoggingRunner<R> {
    pub inner: R,
    pub log: Log,
}

impl<R: Runner> Runner for LoggingRunner<R> {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        if MUTATING_PROGRAMS.contains(&cmd.name.as_str()) {
            self.log.push(Mutation { op: "run".into(), name: cmd.name.clone(), args: cmd.args.clone(), ..Mutation::default() });
        }
        self.inner.run(cmd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_base::proc::FakeRunner;

    #[test]
    fn logs_only_mutating_programs_in_order() {
        let fake = FakeRunner::new();
        fake.on(Box::new(|_| true), Output::default());
        let log = Log::new();
        let r = LoggingRunner { inner: fake, log: log.clone() };
        for (name, args) in [("codesign", vec!["-dv"]), ("kill", vec!["-TERM", "5"]), ("launchctl", vec!["bootout", "gui/1/x"])] {
            r.run(&Cmd::new(name, args)).expect("run");
        }
        let ops: Vec<String> = log.entries().iter().map(|m| format!("{} {}", m.name, m.args.join(" "))).collect();
        assert_eq!(ops, vec!["kill -TERM 5", "launchctl bootout gui/1/x"]);
        assert_eq!(mode_text(0o700), "0700");
        assert_eq!(mode_text(0o644), "0644");
    }
}
