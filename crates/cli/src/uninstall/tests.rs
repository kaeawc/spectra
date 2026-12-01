//! Go's `cmd/spectra/uninstall_test.go`, over an in-memory host.

use std::sync::Arc;

use spectra_base::env::MapEnv;
use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, Runner};
use spectra_macos::uninstall::FixedUninstall;
use spectra_macos::uninstall::memfs::MemFs;

use crate::api::Ctx;

const HOME: &str = "/r/home";
const APP: &str = "/r/Applications/Foo.app";

/// Go's `uninstallFixture`: an app with one support folder under a fixture root; Spotlight
/// answers with only the canary Finder and every other command fails.
fn fixture() -> Arc<MemFs> {
    let fs = MemFs::new(501, 20);
    fs.dir(&format!("{APP}/Contents"));
    fs.dir(&format!("{HOME}/Library/Application Support/com.foo.app"));
    fs.dir(&format!("{HOME}/.Trash"));
    fs.dir("/r/Library");
    let info = |id: &str| {
        format!(r#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>{id}</string></dict></plist>"#)
    };
    fs.file(&format!("{APP}/Contents/Info.plist"), info("com.foo.app").as_bytes());
    fs.file("/System/Library/CoreServices/Finder.app/Contents/Info.plist", info("com.apple.finder").as_bytes());
    Arc::new(fs)
}

fn spotlight_runner() -> FakeRunner {
    let r = FakeRunner::new();
    r.on(Box::new(|c| c.name == "mdfind"), Output { stdout: b"/System/Library/CoreServices/Finder.app\n".to_vec(), ..Output::default() });
    r.on(Box::new(|_| true), Output { exit_code: 1, ..Output::default() });
    r
}

fn ctx(fs: &Arc<MemFs>, runner: impl Runner + 'static) -> Ctx {
    Ctx {
        os: Kind::Darwin,
        env: Arc::new(MapEnv::new([("HOME", HOME)])),
        runner: Arc::new(runner),
        fs: Arc::clone(fs) as Arc<dyn Fs>,
        system: Arc::new(spectra_host::syslimits::FixedIdentity { uid: 501, euid: 501, pid: 1 }),
        uninstall: Arc::new(FixedUninstall::new(Arc::clone(fs) as Arc<dyn spectra_macos::uninstall::fs::Fs>, vec![20], Vec::new())),
        clock: Arc::new(spectra_base::clock::FakeClock::new("2026-11-20T00:00:00Z".parse().expect("now"))),
        ..Ctx::system("test")
    }
}

/// `spectra uninstall <args>` through the dispatch. The CLI uses the default roots, which do not
/// scan `/r/Applications`, so plans are made by path.
fn run(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let args: Vec<String> = std::iter::once("uninstall").chain(args.iter().copied()).map(str::to_string).collect();
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

// Go: TestUninstallPlanThenApply.
#[test]
fn plan_then_apply() {
    let fs = fixture();
    let c = ctx(&fs, spotlight_runner());
    let (code, out, err) = run(&c, &["plan", APP, "-json"]);
    assert_eq!(code, 0, "{err}");
    let plan = spectra_macos::uninstall::plan_json::decode_plan(out.as_bytes()).expect("plan JSON");
    assert_eq!(plan.schema, spectra_macos::uninstall::PLAN_SCHEMA);
    assert_eq!(plan.items.len(), 2, "{:?}", plan.items);
    fs.file("/tmp/plan.json", out.as_bytes());

    let (code, out, err) = run(&c, &["apply", "--plan", "/tmp/plan.json", "--dry-run"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("dry run: nothing was changed") && out.contains(&format!("would move {APP}")), "{out}");
    assert!(fs.has(APP), "dry run moved the app");

    let (code, out, err) = run(&c, &["apply", "--plan", "/tmp/plan.json", "-json"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.matches("\"to\":").count() == 2, "{out}");
    let support = format!("{HOME}/Library/Application Support/com.foo.app");
    assert!(!fs.has(APP) && !fs.has(&support));

    // The bundle is gone: a re-run is refused unless --leftovers.
    let (code, _, err) = run(&c, &["apply", "--plan", "/tmp/plan.json"]);
    assert!(code == 1 && err.contains("--leftovers"), "{code} {err}");
    let (code, out, err) = run(&c, &["apply", "--plan", "/tmp/plan.json", "--leftovers", "--data-only"]);
    assert!(code == 0 && out.contains("leftovers:"), "{code} {out}{err}");
}

// Go: TestUninstallTextPlanAndUsage.
#[test]
fn text_plan_and_usage() {
    let fs = fixture();
    let c = ctx(&fs, spotlight_runner());
    let (code, out, err) = run(&c, &["plan", APP]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Moved to the Trash by apply: 2 items") && !out.contains("warning"), "{out}");
    let down = FakeRunner::new();
    down.on(Box::new(|_| true), Output { exit_code: 1, ..Output::default() });
    let (code, out, _) = run(&ctx(&fs, down), &["plan", APP]);
    assert!(code == 0 && out.contains("warning: Spotlight"), "{out}");
    for args in [&[][..], &["bogus"], &["plan"], &["apply"], &["apply", "x", "--plan", "p"]] {
        assert_eq!(run(&c, args).0, 2, "{args:?}");
    }
    fs.file("/tmp/bad.json", br#"{"schema":"other"}"#);
    assert_eq!(run(&c, &["apply", "--plan", "/tmp/bad.json"]).0, 1);
}

// Go: TestUninstallRegistered.
#[test]
fn registered() {
    assert!(matches!(crate::dispatch::find("uninstall").map(|s| s.handler), Some(crate::dispatch::Handler::Run(_))));
}

// Go: TestUninstallApplyExits3WhenBootoutFails.
#[test]
fn apply_exits_3_when_bootout_fails() {
    let fs = fixture();
    let agent = format!("{HOME}/Library/LaunchAgents/com.foo.app.plist");
    let plist = format!(
        r#"<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>com.foo.app</string><key>Program</key><string>{APP}/Contents/MacOS/Foo</string></dict></plist>"#
    );
    fs.file(&agent, plist.as_bytes());
    let runner = FakeRunner::new();
    runner.on(
        Box::new(|c| c.name == "launchctl"),
        Output { exit_code: 5, stderr: b"Boot-out failed: 5: Input/output error".to_vec(), ..Output::default() },
    );
    runner.on(
        Box::new(|c| c.name == "mdfind"),
        Output { stdout: b"/System/Library/CoreServices/Finder.app\n".to_vec(), ..Output::default() },
    );
    runner.on(Box::new(|_| true), Output { exit_code: 1, ..Output::default() });
    let c = ctx(&fs, runner);
    let (code, out, err) = run(&c, &["plan", APP, "-json"]);
    assert_eq!(code, 0, "{err}");
    fs.file("/tmp/plan.json", out.as_bytes());
    let (code, out, err) = run(&c, &["apply", "--plan", "/tmp/plan.json"]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(fs.has(&agent), "agent plist moved after a failed bootout");
    assert!(out.contains("bootout failed"), "{out}");
}
