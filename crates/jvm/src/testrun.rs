//! A [`Runner`] for unit tests answering from a function of the command, logging every call.

use std::sync::Mutex;

use spectra_base::proc::{Cmd, Output, RunError, Runner};

/// One answer: an exit status with stdout, or a start failure.
pub enum Answer {
    Exit(i32, String),
    Fail(String),
}

/// Exit 0 with `stdout`.
pub fn ok(stdout: impl Into<String>) -> Answer {
    Answer::Exit(0, stdout.into())
}

/// Exit `code` with `stdout`.
pub fn exit(code: i32, stdout: impl Into<String>) -> Answer {
    Answer::Exit(code, stdout.into())
}

/// A start failure with `e` as its text.
pub fn fail(e: impl Into<String>) -> Answer {
    Answer::Fail(e.into())
}

pub struct FnRunner<F> {
    answer: F,
    calls: Mutex<Vec<Vec<String>>>,
}

impl<F: Fn(&str, &[String]) -> Answer + Send + Sync> FnRunner<F> {
    pub fn new(answer: F) -> Self {
        FnRunner { answer, calls: Mutex::new(Vec::new()) }
    }

    /// Every command run so far, name first.
    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().expect("calls").clone()
    }
}

impl<F: Fn(&str, &[String]) -> Answer + Send + Sync> Runner for FnRunner<F> {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        self.calls.lock().expect("calls").push(std::iter::once(cmd.name.clone()).chain(cmd.args.iter().cloned()).collect());
        match (self.answer)(&cmd.name, &cmd.args) {
            Answer::Exit(code, stdout) => Ok(Output { stdout: stdout.into_bytes(), exit_code: code, ..Output::default() }),
            Answer::Fail(e) => Err(RunError::Spawn { cmd: cmd.display(), source: std::io::Error::other(e) }),
        }
    }
}
