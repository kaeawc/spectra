//! What the daemon's crash and symbolicate methods collect (Go's `daemoncrash` defaults): the
//! CLI's own sweeps, decoder and `atos` over a clone of the command context with its commands tied
//! to the call's cancel token. The default reports directory and the macOS-only gates are answered
//! here, as the CLI answers them.

use std::sync::Arc;

use serde::Serialize;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_daemon::daemoncrash::{Collectors, InspectFn, SweepFn, SweepRequest, SymbolicateFn};
use spectra_daemon::jsonrpc::to_raw;
use spectra_daemon::server::{HandlerError, HandlerResult};
use spectra_macos::{crashquery, symbolicate};

use super::collectors::bound;
use crate::api::Ctx;
use crate::crash::SweepOptions;

/// How an RPC caller answers a crash sweep off macOS.
const DIR_HINT: &str = "pass dir with an absolute directory of .ips reports";

fn encode<T: Serialize>(v: &T) -> HandlerResult {
    to_raw(v).map_err(|e| HandlerError::internal(format!("json: {e}")))
}

/// What a macOS-only part answers elsewhere: the CLI's message (with the hint after a `; `),
/// carrying the `spectra <cmd> --json` unsupported object as data (Go's `unsupported`).
fn unsupported(cmd: &str, feature: &str, os: Kind, hint: &str) -> HandlerError {
    let err = Unsupported::new(feature, os);
    let message = if hint.is_empty() { err.to_string() } else { format!("{err}; {hint}") };
    HandlerError::internal(message).with_data(&err.command_report(cmd, hint))
}

/// The reports directory a sweep reads: `dir`, or the user's DiagnosticReports on macOS.
fn sweep_dir(ctx: &Ctx, cmd: &str, dir: &str) -> Result<String, HandlerError> {
    if !dir.is_empty() {
        return Ok(dir.to_string());
    }
    let os = ctx.os.resolve();
    if os != Kind::Darwin {
        return Err(unsupported(cmd, crashquery::REPORTS_FEATURE, os, DIR_HINT));
    }
    let dir = crate::crash::default_dir(ctx, os);
    if dir.is_empty() {
        return Err(HandlerError::internal(format!("{cmd}: cannot resolve the home directory; pass dir")));
    }
    Ok(dir)
}

fn sweep(ctx: &Ctx, cmd: &'static str, run: fn(&Ctx, &SweepOptions) -> HandlerResult) -> SweepFn {
    let c = ctx.clone();
    Arc::new(move |req: &SweepRequest, token| {
        let ctx = bound(&c, token);
        let dir = sweep_dir(&ctx, cmd, &req.dir)?;
        run(&ctx, &SweepOptions { dir, limit: req.limit })
    })
}

pub fn crash_collectors(ctx: &Ctx) -> Collectors {
    let list = sweep(ctx, "crash list", |c, o| {
        let r = crate::api::crash_list(c, o.clone()).map_err(HandlerError::internal)?;
        encode(&r.summaries)
    });
    let signatures = sweep(ctx, "crash signatures", |c, o| {
        let r = crate::api::crash_signatures(c, o.clone()).map_err(HandlerError::internal)?;
        encode(&r.signatures)
    });
    let oom = sweep(ctx, "crash oom", |c, o| {
        let r = crate::api::crash_oom(c, o.clone()).map_err(HandlerError::internal)?;
        // The CLI prints Go's nil slice, `null`, when there are no kills.
        encode(&crate::crash::Kills(&r.kills))
    });
    let c = ctx.clone();
    let inspect: InspectFn = Arc::new(move |path, source_lines, token| {
        let ctx = bound(&c, token);
        let report = crate::api::crash_inspect(&ctx, crate::crash::InspectOptions { path: path.to_string(), source_lines })?;
        to_raw(&report).map_err(|e| format!("json: {e}"))
    });
    let c = ctx.clone();
    let symbolicate: SymbolicateFn = Arc::new(move |req, token| {
        let ctx = bound(&c, token);
        let os = ctx.os.resolve();
        if os != Kind::Darwin {
            return Err(unsupported("symbolicate", symbolicate::FEATURE, os, ""));
        }
        let request = symbolicate::Request {
            binary: req.binary.clone(),
            load_address: req.load_address.clone(),
            arch: req.arch.clone(),
            addresses: req.addresses.clone(),
            full_path: false,
        };
        encode(&crate::api::symbolicate(&ctx, request).map_err(HandlerError::internal)?)
    });
    Collectors { list: Some(list), signatures: Some(signatures), oom: Some(oom), inspect: Some(inspect), symbolicate: Some(symbolicate) }
}

#[cfg(test)]
mod tests {
    use spectra_base::env::MapEnv;
    use spectra_base::fs::RootedFs;
    use spectra_base::proc::{CancelToken, FakeRunner, Output, match_prefix};
    use spectra_daemon::daemoncrash::SymbolicateRequest;

    use super::*;

    /// A context that touches nothing on the machine: a fake runner, files served from `root`, an
    /// environment of `home` only, and no reachable daemon.
    fn ctx_with(os: Kind, home: Option<&str>, runner: &Arc<FakeRunner>, root: &std::path::Path) -> Ctx {
        Ctx {
            os,
            runner: runner.clone(),
            fs: Arc::new(RootedFs::new(root)),
            env: Arc::new(home.map_or_else(MapEnv::default, |h| MapEnv::new([("HOME", h)]))),
            reports: Arc::new(crate::reports::NoDaemon),
            ..Ctx::system("test")
        }
    }

    /// A directory removed on drop.
    struct Temp(std::path::PathBuf);

    impl Temp {
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp() -> Temp {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "spectra-daemon-crash-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Temp(dir)
    }

    #[test]
    fn an_explicit_dir_is_used_as_given_on_any_host() {
        let dir = temp();
        for os in [Kind::Linux, Kind::Darwin] {
            let ctx = ctx_with(os, None, &Arc::new(FakeRunner::new()), dir.path());
            assert_eq!(sweep_dir(&ctx, "crash list", "/reports").expect("dir"), "/reports");
        }
    }

    #[test]
    fn without_a_dir_linux_is_unsupported_and_darwin_needs_a_home() {
        let dir = temp();
        let linux = ctx_with(Kind::Linux, Some("/home/me"), &Arc::new(FakeRunner::new()), dir.path());
        let err = sweep_dir(&linux, "crash list", "").expect_err("unsupported");
        assert!(format!("{err:?}").contains(DIR_HINT), "{err:?}");
        let darwin = ctx_with(Kind::Darwin, None, &Arc::new(FakeRunner::new()), dir.path());
        let err = sweep_dir(&darwin, "crash list", "").expect_err("no home");
        assert!(format!("{err:?}").contains("crash list: cannot resolve the home directory; pass dir"), "{err:?}");
        let homed = ctx_with(Kind::Darwin, Some("/Users/me"), &Arc::new(FakeRunner::new()), dir.path());
        assert_eq!(sweep_dir(&homed, "crash list", "").expect("default dir"), "/Users/me/Library/Logs/DiagnosticReports");
    }

    #[test]
    fn symbolication_is_macos_only_and_runs_atos_there() {
        let dir = temp();
        let request = SymbolicateRequest {
            binary: "/App".into(),
            load_address: "0x1000".into(),
            arch: String::new(),
            addresses: vec!["0x1010".into()],
        };
        let linux = ctx_with(Kind::Linux, None, &Arc::new(FakeRunner::new()), dir.path());
        let err = crash_collectors(&linux).symbolicate.expect("symbolicate")(&request, &CancelToken::new()).expect_err("unsupported");
        assert!(format!("{err:?}").contains(symbolicate::FEATURE), "{err:?}");

        let runner = Arc::new(FakeRunner::new());
        runner.on(match_prefix("atos", &[]), Output { stdout: b"main (in App) (main.swift:3)\n".to_vec(), ..Output::default() });
        let darwin = ctx_with(Kind::Darwin, None, &runner, dir.path());
        let answer = crash_collectors(&darwin).symbolicate.expect("symbolicate")(&request, &CancelToken::new()).expect("symbolicated");
        assert!(answer.get().contains("main"), "{}", answer.get());
        assert!(runner.calls().iter().all(|c| c.name == "atos"), "{:?}", runner.calls());
    }

    #[test]
    fn an_oom_sweep_of_an_empty_dir_answers_null() {
        let dir = temp();
        std::fs::create_dir(dir.path().join("reports")).expect("reports dir");
        let ctx = ctx_with(Kind::Darwin, Some("/Users/me"), &Arc::new(FakeRunner::new()), dir.path());
        let answer = crash_collectors(&ctx).oom.expect("oom")(&SweepRequest { dir: "/reports".into(), limit: 0 }, &CancelToken::new())
            .expect("oom sweep");
        assert_eq!(answer.get(), "null");
    }
}
