//! What the daemon's background Gatekeeper refresher assesses (Go's `startGatekeeperRefresh`): the
//! apps in `/Applications` and `/Applications/Utilities`, each through the same `spctl` assessment
//! `inspect --assess-gatekeeper` runs, remembered in memory and in the on-disk seal cache until its
//! verdict goes stale, so a later `inspect`, `snapshot` or `issues check` reuses it.

use std::sync::Arc;

use spectra_daemon::gatekeeper_refresh::{AppsFn, Refresh, RefreshFn};
use spectra_macos::detect::{self, Deps, VerdictCache};

use super::collectors::bound;
use crate::api::Ctx;

/// The directories scanned for apps.
const APP_DIRS: [&str; 2] = ["/Applications", "/Applications/Utilities"];

pub fn gatekeeper_collectors(ctx: &Ctx) -> (AppsFn, RefreshFn) {
    let c = ctx.clone();
    let apps: AppsFn = Arc::new(move || APP_DIRS.iter().flat_map(|d| crate::inspect::scan_app_dir(&c, d)).collect());
    let c = ctx.clone();
    let cache = Arc::new(VerdictCache::new());
    let seal_cache = crate::cache::seal_cache(ctx);
    let refresh: RefreshFn = Arc::new(move |app, token| {
        let ctx = bound(&c, token);
        let opts = detect::Options { assess_gatekeeper: true, os: ctx.os, seal_cache: seal_cache.clone(), ..detect::Options::default() };
        let deps = Deps { fs: ctx.fs.as_ref(), runner: ctx.runner.as_ref(), env: ctx.env.as_ref(), tz: &ctx.tz, now: ctx.clock.now() };
        let r = detect::refresh_gatekeeper(app, &opts, &deps, &cache);
        Refresh { assessed: r.assessed, status: r.status, err: r.err }
    });
    (apps, refresh)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)] // reason: tests build a fixture bundle and cache in a temp dir

    use spectra_base::clock::FakeClock;
    use spectra_base::env::MapEnv;
    use spectra_base::fs::RootedFs;
    use spectra_base::hostos::Kind;
    use spectra_base::proc::{CancelToken, FakeRunner, Output, match_exact};
    use spectra_store::RootedDisk;

    use super::*;

    const APP: &str = "/Applications/Zed.app";

    /// A scratch directory holding the filesystem (`fs/`) and the local disk the cache lives on.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("spectra-daemon-gatekeeper-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("fs")).expect("mkdir");
        dir
    }

    /// A Darwin context over `dir`, with its cache root under `dir` and `runner` for tools.
    fn ctx(dir: &std::path::Path, runner: &Arc<FakeRunner>) -> Ctx {
        Ctx {
            os: Kind::Darwin,
            runner: runner.clone(),
            fs: Arc::new(RootedFs::new(dir.join("fs"))),
            env: Arc::new(MapEnv::new([("HOME", "/Users/user")])),
            local: Arc::new(RootedDisk(dir.to_path_buf())),
            clock: Arc::new(FakeClock::new("2026-05-06T12:00:00Z".parse().expect("now"))),
            ..Ctx::system("test")
        }
    }

    fn signed(runner: &FakeRunner) {
        runner.on(match_exact("codesign", &["-dv", "--verbose=4", APP]), Output { stderr: b"CDHash=abc\n".to_vec(), ..Output::default() });
    }

    fn spctl_runs(runner: &FakeRunner) -> usize {
        runner.calls().iter().filter(|c| c.name == "spctl").count()
    }

    #[test]
    fn an_assessment_goes_through_the_contexts_runner_and_is_remembered() {
        let dir = scratch("remembered");
        let runner = Arc::new(FakeRunner::new());
        signed(&runner);
        runner.on(
            match_exact("spctl", &["--assess", "-v", "--type", "exec", APP]),
            Output { stderr: format!("{APP}: accepted\nsource=Notarized Developer ID\n").into_bytes(), ..Output::default() },
        );
        let ctx = ctx(&dir, &runner);
        let (_, refresh) = gatekeeper_collectors(&ctx);
        let first = refresh(APP, &CancelToken::new());
        assert_eq!((first.assessed, first.status.as_str()), (true, "accepted"));
        assert!(!refresh(APP, &CancelToken::new()).assessed, "a fresh verdict is not assessed again");
        // A restarted daemon finds the verdict on disk.
        let (_, restarted) = gatekeeper_collectors(&ctx);
        assert!(!restarted(APP, &CancelToken::new()).assessed, "the on-disk verdict outlives the daemon");
        assert_eq!(spctl_runs(&runner), 1);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    // #932: `inspect --assess-gatekeeper`, a separate process sharing the cache directory, serves
    // the verdict the daemon's refresher stored without running spctl.
    #[test]
    fn inspect_reuses_a_verdict_the_refresher_stored() {
        let dir = scratch("inspect");
        let contents = dir.join("fs/Applications/Zed.app/Contents");
        std::fs::create_dir_all(contents.join("MacOS")).expect("mkdir");
        std::fs::write(contents.join("Info.plist"), "<plist/>").expect("plist");
        std::fs::write(contents.join("MacOS/main"), "placeholder").expect("exe");

        let daemon_runner = Arc::new(FakeRunner::new());
        signed(&daemon_runner);
        daemon_runner.on(
            match_exact("spctl", &["--assess", "-v", "--type", "exec", APP]),
            Output {
                stderr: format!("{APP}: rejected\nsource=Unnotarized Developer ID\n").into_bytes(),
                exit_code: 3,
                ..Output::default()
            },
        );
        let (_, refresh) = gatekeeper_collectors(&ctx(&dir, &daemon_runner));
        assert_eq!(refresh(APP, &CancelToken::new()).status, "rejected");

        let cli_runner = Arc::new(FakeRunner::new());
        signed(&cli_runner);
        cli_runner.on_stdout(
            match_exact("plutil", &["-convert", "json", "-o", "-", &format!("{APP}/Contents/Info.plist")]),
            r#"{"CFBundleExecutable":"main"}"#,
        );
        let opts = crate::inspect::Options { paths: vec![APP.into()], assess_gatekeeper: true, ..crate::inspect::Options::default() };
        let report = crate::inspect::collect(&ctx(&dir, &cli_runner), &opts).expect("darwin");
        assert!(report.failures.is_empty(), "{:?}", report.failures);
        let r = &report.results[0];
        assert_eq!(
            (r.gatekeeper_status.as_str(), r.gatekeeper_source.as_str(), r.gatekeeper_method.as_str()),
            ("rejected", "Unnotarized Developer ID", "spctl")
        );
        assert_eq!(spctl_runs(&cli_runner), 0, "inspect served the daemon's verdict");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn apps_are_the_app_bundles_of_the_two_directories() {
        // The system's /Applications is absent on a Linux CI host; the scan then finds nothing.
        // The cache root is unresolvable (no HOME), so nothing touches the user's cache.
        let ctx = Ctx { env: Arc::new(MapEnv::default()), ..Ctx::system("test") };
        let (apps, _) = gatekeeper_collectors(&ctx);
        assert!(apps().iter().all(|a| a.ends_with(".app") && a.starts_with("/Applications/")));
    }
}
