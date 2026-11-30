//! Not wired into `daemon run` yet: `inspect` reads Go's on-disk verdict cache and this build has
//! none, so a refresh here would fill a cache nothing else reads (#932).
//!
//! What the daemon's background Gatekeeper refresher assesses (Go's `startGatekeeperRefresh`): the
//! apps in `/Applications` and `/Applications/Utilities`, each through the same `spctl` assessment
//! `inspect --assess-gatekeeper` runs, remembered until its verdict goes stale.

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
    let refresh: RefreshFn = Arc::new(move |app, token| {
        let ctx = bound(&c, token);
        let opts = detect::Options { assess_gatekeeper: true, os: ctx.os, ..detect::Options::default() };
        let deps = Deps { fs: ctx.fs.as_ref(), runner: ctx.runner.as_ref(), env: ctx.env.as_ref(), tz: &ctx.tz, now: ctx.clock.now() };
        let r = detect::refresh_gatekeeper(app, &opts, &deps, &cache);
        Refresh { assessed: r.assessed, status: r.status, err: r.err }
    });
    (apps, refresh)
}

#[cfg(test)]
mod tests {
    use spectra_base::hostos::Kind;
    use spectra_base::proc::{CancelToken, FakeRunner, Output, match_exact};

    use super::*;

    #[test]
    fn an_assessment_goes_through_the_contexts_runner_and_is_remembered() {
        let app = "/Applications/Zed.app";
        let runner = FakeRunner::new();
        runner.on(match_exact("codesign", &["-dv", "--verbose=4", app]), Output { stderr: b"CDHash=abc\n".to_vec(), ..Output::default() });
        runner.on(
            match_exact("spctl", &["--assess", "-v", "--type", "exec", app]),
            Output { stderr: format!("{app}: accepted\nsource=Notarized Developer ID\n").into_bytes(), ..Output::default() },
        );
        let runner = Arc::new(runner);
        let ctx = Ctx { os: Kind::Darwin, runner: runner.clone(), ..Ctx::system("test") };
        let (_, refresh) = gatekeeper_collectors(&ctx);
        let first = refresh(app, &CancelToken::new());
        assert_eq!((first.assessed, first.status.as_str()), (true, "accepted"));
        assert!(!refresh(app, &CancelToken::new()).assessed, "a fresh verdict is not assessed again");
        assert_eq!(runner.calls().iter().filter(|c| c.name == "spctl").count(), 1);
    }

    #[test]
    fn apps_are_the_app_bundles_of_the_two_directories() {
        // The system's /Applications is absent on a Linux CI host; the scan then finds nothing.
        let ctx = Ctx::system("test");
        let (apps, _) = gatekeeper_collectors(&ctx);
        assert!(apps().iter().all(|a| a.ends_with(".app") && a.starts_with("/Applications/")));
    }
}
