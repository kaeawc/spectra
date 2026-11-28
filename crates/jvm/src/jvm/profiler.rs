//! An async-profiler flamegraph capture (Go's `profiler.go`). async-profiler loads its own native
//! agent into the JVM, so this is an explicit operator action, never passive inspection.

use spectra_base::gojson::GoDuration;
use spectra_base::proc::Runner;

use crate::profile::{self, ARCH_JVM, SessionSpec, Target, WORKFLOW_SAMPLING};

/// Go's `FlamegraphOptions`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlamegraphOptions {
    /// The async-profiler CLI; empty means `asprof` from `PATH`.
    pub asprof_path: String,
    /// `cpu`, `wall`, `alloc`, `lock`...
    pub event: String,
    /// The capture length passed to `asprof -d`.
    pub duration_seconds: i64,
    /// Where the flamegraph goes (`.html` or `.svg`).
    pub output_path: String,
}

/// Go's `CaptureFlamegraph`: `asprof -d <s> -e <event> -f <out> <pid>`. `Err` is Go's text.
pub fn capture_flamegraph(pid: i64, opts: &FlamegraphOptions, runner: &dyn Runner) -> Result<(), String> {
    if opts.output_path.is_empty() {
        return Err("flamegraph output path is required".into());
    }
    let session = profile::normalize_session(SessionSpec {
        target: Target { pid, architecture: ARCH_JVM.into(), ..Target::default() },
        collector: "async-profiler".into(),
        event: opts.event.clone(),
        workflow: WORKFLOW_SAMPLING.into(),
        duration: GoDuration(opts.duration_seconds.wrapping_mul(1_000_000_000)),
        ..SessionSpec::default()
    })?;
    let asprof = if opts.asprof_path.is_empty() { "asprof" } else { opts.asprof_path.as_str() };
    let duration = (session.duration.0 / 1_000_000_000).to_string();
    super::output(runner, asprof, &["-d", &duration, "-e", &session.event, "-f", &opts.output_path, &pid.to_string()]).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testrun::{FnRunner, ok};

    #[test]
    fn capture_runs_asprof() {
        let run = FnRunner::new(|_, _| ok("Started [cpu] profiling\n"));
        let opts = FlamegraphOptions {
            asprof_path: "/opt/async-profiler/bin/asprof".into(),
            event: "wall".into(),
            duration_seconds: 7,
            output_path: "/tmp/wall.html".into(),
        };
        capture_flamegraph(42, &opts, &run).expect("capture");
        assert_eq!(run.calls(), vec![vec!["/opt/async-profiler/bin/asprof", "-d", "7", "-e", "wall", "-f", "/tmp/wall.html", "42"]]);
    }

    #[test]
    fn capture_requires_output_path() {
        let run = FnRunner::new(|_, _| panic!("runner should not be called without output path"));
        assert_eq!(capture_flamegraph(42, &FlamegraphOptions::default(), &run), Err("flamegraph output path is required".into()));
    }
}
