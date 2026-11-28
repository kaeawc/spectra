//! `spectra runtime [attach] <pid>` (`cmd/spectra/runtime.go`): a live process's language
//! runtime and the diagnostics available for it ([`spectra_jvm::attach`]). It only classifies;
//! it never signals or attaches.

use std::io::{self, Write};
use std::sync::Arc;

use spectra_base::gojson::Encoder;
use spectra_host::process::CollectOptions;
use spectra_jvm::attach::{self, Classification, HostProbes, Process};

use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, goconv};

/// What [`crate::api::runtime`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
}

/// No running process has the pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoProcess(pub i64);

impl std::fmt::Display for NoProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no running process with PID {}", self.0)
    }
}

impl std::error::Error for NoProcess {}

/// Go's `defaultProcLookup` and `runtimeattach.Classify`: the pid found in one process snapshot,
/// probed for Go build info and a .NET diagnostic socket through `ctx.fs` and `ctx.env`.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Classification, NoProcess> {
    let procs = spectra_host::process::collect_all(&ctx.process_seams(ctx.os.resolve()), &CollectOptions::default());
    let p = procs.into_iter().find(|p| p.pid == opts.pid).ok_or(NoProcess(opts.pid))?;
    let proc = Process { pid: p.pid, command: p.command, executable_path: p.executable_path, command_line: p.full_command_line };
    let probes = HostProbes { fs: Arc::clone(&ctx.fs), env: Arc::clone(&ctx.env) };
    Ok(attach::classify(&proc, &probes))
}

/// Go's `runRuntimeWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    // An optional leading verb: `spectra runtime attach <pid>`.
    let args = if args.first().is_some_and(|a| a == "attach") { &args[1..] } else { args };
    let mut fs = FlagSet::new("spectra runtime");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra runtime [attach] [--json] <pid>");
        return 2;
    }
    let raw = fs.arg(0).to_string();
    let pid = match goconv::parse_int(&raw) {
        Ok(p) if p > 0 => p,
        _ => {
            let _ = writeln!(cli.stderr, "invalid PID {}", goconv::quote(&raw));
            return 2;
        }
    };
    let result = match crate::api::runtime(cli.ctx, Options { pid }) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        let _ = Encoder { indent: true, escape_html: true }.encode(&mut *cli.stdout, &result);
        return 0;
    }
    let _ = write_result(cli.stdout, &result);
    0
}

/// Go's `printRuntimeResult`.
pub fn write_result(w: &mut dyn Write, r: &Classification) -> io::Result<()> {
    writeln!(w, "pid {}: {}", r.pid, r.command)?;
    if !r.executable_path.is_empty() {
        writeln!(w, "  exe:      {}", r.executable_path)?;
    }
    writeln!(w, "  runtime:  {} ({})", r.runtime, r.evidence)?;
    writeln!(w, "  you can ask it:")?;
    for c in &r.capabilities {
        writeln!(w, "    - {}\n        {}", c.name, c.how)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use spectra_jvm::attach::{FixedProbes, classify};

    use super::*;

    fn text(p: Process) -> String {
        let mut out = Vec::new();
        write_result(&mut out, &classify(&p, &FixedProbes::default())).expect("write");
        String::from_utf8(out).expect("utf8")
    }

    // Go: TestRunRuntimeClassifiesJVM.
    #[test]
    fn classifies_jvm() {
        let s = text(Process {
            pid: 321,
            command: "java".into(),
            executable_path: "/usr/bin/java".into(),
            command_line: "java -jar app.jar".into(),
        });
        assert!(s.contains("runtime:  jvm") && s.contains("spectra jvm 321"), "{s}");
    }

    // Go: TestRunRuntimeAcceptsAttachVerb (the verb itself is covered by the contract cases).
    #[test]
    fn classifies_node() {
        let s = text(Process { pid: 9, command: "node".into(), executable_path: "/usr/local/bin/node".into(), ..Process::default() });
        assert!(s.contains("runtime:  node"), "{s}");
    }

    // Go: TestRunRuntimeInvalidArgs and TestRunRuntimeMissingProcess.
    #[test]
    fn invalid_args_exit_2_before_collecting() {
        let ctx = Ctx { runner: Arc::new(spectra_base::proc::FakeRunner::new()), ..Ctx::system("test") };
        for args in [&[][..], &["notapid"], &["0"], &["1", "2"]] {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
            assert_eq!(run(&mut cli, &args), 2, "{args:?}");
        }
    }

    // Go: TestRunRuntimeJSON.
    #[test]
    fn json_has_runtime_and_capabilities() {
        let r = classify(
            &Process { pid: 5, command: "server".into(), executable_path: "/opt/server".into(), ..Process::default() },
            &FixedProbes::default(),
        );
        let json = String::from_utf8(Encoder { indent: true, escape_html: true }.encode_to_vec(&r).expect("json")).expect("utf8");
        assert!(json.contains("\"runtime\": \"native\"") && json.contains("\"capabilities\""), "{json}");
    }
}
