//! Go's `hardening_test.go`.

use std::io;

use super::apply::{moved, skipped_reason};
use super::*;
use crate::uninstall::guard::{check_item_path, valid_id};
use crate::uninstall::matcher::collect;

#[test]
fn valid_id_rejects_path_components() {
    let long = format!("com.{}", "x".repeat(250));
    for bad in ["", ".", "..", "a/b", "com..x", ".com.x", "com.x.", "single", "com.x/..", "com.x\0y", &long] {
        assert!(!valid_id(bad), "validID({bad:?})");
    }
    for good in ["com.foo.app", "ABCDE12345.suite", "group.com.foo.app", "us.vendor.pkg.meeting", "com.Foo_bar-2.x"] {
        assert!(valid_id(good), "validID({good:?})");
    }
}

#[test]
fn plan_rejects_unsafe_bundle_ids() {
    for id in ["..", ".", "a/b", "com..x"] {
        let f = Fx::new();
        let other = f.mkdir(&f.user_path(&["Caches", "com.other.cache"]));
        f.write(&f.user_path(&["Application Support", "Other", "x"]), "data");
        let app = f.app(&f.apps, "Evil", id, "");
        assert!(f.try_plan(&app).is_err(), "BuildPlan accepted id {id:?}");
        assert!(f.exists(&other), "library disturbed");
    }
}

type PlanEdit = Box<dyn Fn(&mut Plan)>;

#[test]
fn apply_rejects_unsafe_ids_in_edited_plan() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    f.mkdir(&f.user_path(&["Caches", "com.other.cache"]));
    let sys_support = f.mkdir(&format!("{}/Application Support/com.other", f.sys_lib));
    let base = f.plan(&app);
    for bad in ["..", ".", "a/b", "com..x"] {
        let edits: [(&str, PlanEdit); 4] = [
            ("bundle", Box::new(move |p: &mut Plan| p.app.bundle_id = bad.into())),
            ("label", Box::new(move |p: &mut Plan| p.app.declared_jobs = vec![bad.into()])),
            ("group", Box::new(move |p: &mut Plan| p.app.app_groups = vec![bad.into()])),
            ("receipt", Box::new(move |p: &mut Plan| p.app.receipts = vec![bad.into()])),
        ];
        for (name, edit) in &edits {
            for leftovers in [false, true] {
                let mut p = base.clone();
                p.app.path = format!("{}/Gone.app", f.apps);
                p.items = vec![Item {
                    path: f.lib.clone(),
                    kind: kind::SUPPORT.into(),
                    reason: reason::BUNDLE_ID.into(),
                    confidence: CONFIDENCE_HIGH.into(),
                    action: action::TRASH.into(),
                    ..Item::default()
                }];
                edit(&mut p);
                let (r, err) = f.apply(&p, ApplyOptions { leftovers, ..ApplyOptions::default() });
                assert_eq!(kind_of(&err), Some(ErrorKind::PlanRejected), "{name} {bad} leftovers={leftovers}: {err:?}");
                assert!(r.moved.is_empty() && f.exists(&f.lib) && f.exists(&sys_support), "{name}: side effects");
            }
        }
    }
}

#[test]
fn check_item_path_guard() {
    let f = Fx::new();
    let app = format!("{}/Foo.app", f.apps);
    let it = |path: &str, kind: &str| Item { path: path.into(), kind: kind.into(), ..Item::default() };
    f.with_opts(|o| {
        let r = o.resolved();
        let ok = [
            it(&app, kind::BUNDLE),
            it(&f.user_path(&["Caches", "com.foo.app"]), kind::CACHE),
            it(&f.user_path(&["Preferences", "ByHost", "com.foo.app.0123456789AB.plist"]), kind::PREFERENCES),
            it(&format!("{}/LaunchDaemons/com.foo.app.plist", f.sys_lib), kind::LAUNCH_DAEMON),
            it("/usr/local/bin/footool", kind::RECEIPT_FILE),
        ];
        for i in &ok {
            assert!(check_item_path(&r, &app, i).is_ok(), "{}: {:?}", i.path, check_item_path(&r, &app, i));
        }
        let bad = [
            it(&f.user_path(&["Caches"]), kind::CACHE),
            it(&f.lib, kind::SUPPORT),
            it(&f.home, kind::OTHER),
            it(&f.sys_lib, kind::SUPPORT),
            it(&f.apps, kind::BUNDLE),
            it("/", kind::RECEIPT_FILE),
            it(&f.user_path(&["Caches", "x", "com.foo.app"]), kind::CACHE),
            it(&f.user_path(&["Caches", "com.foo.app"]), kind::GROUP_CONTAINER),
            it(&format!("{}/../Caches/com.foo.app", f.user_path(&["Caches"])), kind::CACHE),
            it(&format!("{}/Other.app", f.apps), kind::BUNDLE),
        ];
        for i in &bad {
            assert!(check_item_path(&r, &app, i).is_err(), "{} ({}) passed the guard", i.path, i.kind);
        }
    });
}

#[test]
fn apply_structural_guard_on_edited_plan() {
    let f = Fx::new();
    let a = f.foo_app();
    let cases = [
        ("location root", f.user_path(&["Caches"]), kind::CACHE, reason::BUNDLE_ID),
        ("library", f.lib.clone(), kind::SUPPORT, reason::BUNDLE_ID),
        ("home", f.home.clone(), kind::OTHER, reason::BUNDLE_ID),
        ("nested", format!("{}/com.foo.app", a.cache), kind::CACHE, reason::BUNDLE_ID),
        ("wrong location", a.support.clone(), kind::GROUP_CONTAINER, reason::ENTITLEMENT_GROUP),
        ("unclean", format!("{}/../Caches/com.foo.app", f.user_path(&["Caches"])), kind::CACHE, reason::BUNDLE_ID),
    ];
    for (name, path, k, r) in cases {
        let mut p = f.plan(&a.bundle);
        p.items.push(Item {
            path,
            kind: k.into(),
            reason: r.into(),
            confidence: CONFIDENCE_HIGH.into(),
            action: action::TRASH.into(),
            ..Item::default()
        });
        let (res, err) = f.apply(&p, ApplyOptions::default());
        assert_eq!(kind_of(&err), Some(ErrorKind::PlanRejected), "{name}");
        let msg = err.expect("err").message;
        assert!(
            msg.contains("protected location") || msg.contains("not directly inside") || msg.contains("clean absolute"),
            "{name}: {msg}"
        );
        assert!(res.moved.is_empty() && f.exists(&a.bundle) && f.exists(&a.cache), "{name}: side effects");
    }
}

#[test]
fn plan_foreign_declarations_are_shared() {
    let f = Fx::new();
    let app = f.app(
        &f.apps,
        "Evil",
        "com.evil.app",
        "<key>SMPrivilegedExecutables</key><dict><key>com.vendor.keystone.agent</key><string>x</string></dict>",
    );
    f.signing(&app, "", &["group.com.vendor.notes"]);
    let group = f.mkdir(&f.user_path(&["Group Containers", "group.com.vendor.notes"]));
    let agent =
        f.launchd(&f.user_path(&["LaunchAgents", "com.vendor.keystone.agent.plist"]), "com.vendor.keystone.agent", "/opt/vendor/agent", "");
    let tool = f.write(&format!("{}/PrivilegedHelperTools/com.vendor.keystone.agent", f.sys_lib), "bin");
    let assoc = f.launchd(
        &f.user_path(&["LaunchAgents", "com.vendor.shared.plist"]),
        "com.vendor.shared",
        "/opt/vendor/shared",
        "<key>AssociatedBundleIdentifiers</key><array><string>com.evil.app</string><string>com.vendor.app</string></array>",
    );
    let assoc_label = f.launchd(
        &f.user_path(&["LaunchAgents", "com.vendor.other.plist"]),
        "com.vendor.other",
        "/opt/vendor/other",
        "<key>AssociatedBundleIdentifiers</key><string>com.evil.app</string>",
    );
    let p = f.plan(&app);
    let all = [&group, &agent, &tool, &assoc, &assoc_label];
    for path in all {
        if let Some(it) = item_at(&p, path) {
            assert!(it.shared && it.action == action::REPORT_ONLY, "{path} = {it:?}");
        }
    }
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    for path in all {
        assert!(f.exists(path), "{path} was moved");
    }
    assert!(f.runner.called("launchctl").is_empty() && r.bootouts.is_empty());
}

#[test]
fn plan_owned_declarations_stay_owned() {
    let f = Fx::new();
    let app = f.app(
        &f.apps,
        "Foo",
        "com.foo.app",
        "<key>SMPrivilegedExecutables</key><dict><key>com.foo.app.helper</key><string>x</string></dict>",
    );
    f.signing(&app, "ABCDE12345", &["group.com.foo.app.shared", "ABCDE12345.com.foo"]);
    let agent = f.launchd(&f.user_path(&["LaunchAgents", "com.foo.app.helper.plist"]), "COM.Foo.App.Helper", "/opt/foo/helper", "");
    let assoc = f.launchd(
        &f.user_path(&["LaunchAgents", "com.foo.app.sync.plist"]),
        "com.foo.app.sync",
        "/opt/foo/sync",
        "<key>AssociatedBundleIdentifiers</key><string>com.foo.app</string>",
    );
    let g1 = f.mkdir(&f.user_path(&["Group Containers", "group.com.foo.app.shared"]));
    let g2 = f.mkdir(&f.user_path(&["Group Containers", "ABCDE12345.com.foo"]));
    let p = f.plan(&app);
    f.must_item(&p, &agent, kind::LAUNCH_AGENT, reason::HELPER_OF_BUNDLE, action::TRASH);
    f.must_item(&p, &assoc, kind::LAUNCH_AGENT, reason::BUNDLE_ID, action::TRASH);
    f.must_item(&p, &g1, kind::GROUP_CONTAINER, reason::ENTITLEMENT_GROUP, action::TRASH);
    f.must_item(&p, &g2, kind::GROUP_CONTAINER, reason::TEAM_ID, action::TRASH);
}

#[test]
fn plan_team_group_without_verified_team_is_shared() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    f.signing(&app, "ABCDE12345", &["ABCDE12345.com.foo.app"]);
    f.runner.on("", "Signature=adhoc\nTeamIdentifier=ABCDE12345\n", "codesign", &["-dv", &app]);
    let g = f.mkdir(&f.user_path(&["Group Containers", "ABCDE12345.com.foo.app"]));
    let p = f.plan(&app);
    assert_eq!(p.app.team_id, "", "ad-hoc team");
    assert!(f.must_item(&p, &g, kind::GROUP_CONTAINER, reason::ENTITLEMENT_GROUP, action::REPORT_ONLY).shared);
}

#[test]
fn plan_group_listed_by_system_app_is_shared() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    f.signing(&app, "", &["group.com.foo.app"]);
    let sys = f.app(&format!("{}/System/Applications/Utilities", f.root), "Notes", "com.example.notes", "");
    f.signing(&sys, "", &["GROUP.com.foo.app"]);
    let g = f.mkdir(&f.user_path(&["Group Containers", "group.com.foo.app"]));
    assert!(f.must_item(&f.plan(&app), &g, kind::GROUP_CONTAINER, reason::ENTITLEMENT_GROUP, action::REPORT_ONLY).shared);
}

#[test]
fn apply_refuses_missing_bundle() {
    let f = Fx::new();
    let foreign = f.mkdir(&f.user_path(&["Caches", "com.apple.Safari"]));
    let notes = f.mkdir(&f.user_path(&["Group Containers", "group.com.apple.notes"]));
    let app = f.app(&f.apps, "Gone", "com.gone.app", "");
    let mut p = f.plan(&app);
    p.app.path = format!("{}/Nope.app", f.apps);
    p.app.bundle_id = "com.apple.Safari".into();
    p.app.app_groups = vec!["group.com.apple.notes".into()];
    p.items = f.with_opts(|o| collect(&o.resolved(), &p.app).items);
    assert_eq!(kind_of(&f.apply(&p, ApplyOptions::default()).1), Some(ErrorKind::BundleMissing));
    let (_, err) = f.apply(&p, ApplyOptions { leftovers: true, ..ApplyOptions::default() });
    assert!(kind_of(&err) == Some(ErrorKind::PlanRejected) && err.expect("err").message.contains("com.apple"));
    assert!(f.exists(&foreign) && f.exists(&notes), "refused plan moved data");
}

#[test]
fn apply_leftovers_refuses_installed_ids() {
    let f = Fx::new();
    f.app(&f.apps, "Bar", "com.bar.app", "");
    f.app(&format!("{}/System/Applications", f.root), "Sys", "com.example.sys", "");
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let base = f.plan(&app);
    for id in ["com.bar.app", "COM.Bar.App", "com.example.sys"] {
        let data = f.mkdir(&f.user_path(&["Application Support", id]));
        let mut p = base.clone();
        p.app.path = format!("{}/Gone.app", f.apps);
        p.app.bundle_id = id.into();
        p.items = vec![Item {
            path: data.clone(),
            kind: kind::SUPPORT.into(),
            reason: reason::BUNDLE_ID.into(),
            confidence: CONFIDENCE_HIGH.into(),
            action: action::TRASH.into(),
            ..Item::default()
        }];
        let (_, err) = f.apply(&p, ApplyOptions { leftovers: true, ..ApplyOptions::default() });
        assert!(kind_of(&err) == Some(ErrorKind::PlanRejected) && err.expect("err").message.contains("installed app"), "{id}");
        assert!(f.exists(&data), "{id}: data moved");
    }
    // --leftovers is refused while the bundle is still there.
    assert_eq!(kind_of(&f.apply(&base, ApplyOptions { leftovers: true, ..ApplyOptions::default() }).1), Some(ErrorKind::PlanRejected));
}

#[test]
fn apply_leftovers_acts_only_on_exact_paths() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    f.helper(&app, "Frameworks", "Foo Helper.app", "com.foo.app.helper");
    f.signing(&app, "ABCDE12345", &["group.com.foo.app"]);
    let support = f.mkdir(&f.user_path(&["Application Support", "com.foo.app"]));
    let prefs = f.write(&f.user_path(&["Preferences", "com.foo.app.plist"]), "x");
    let helper_cache = f.mkdir(&f.user_path(&["Caches", "com.foo.app.helper"]));
    let by_host = f.write(&f.user_path(&["Preferences", "ByHost", "com.foo.app.0123456789AB.plist"]), "x");
    let group = f.mkdir(&f.user_path(&["Group Containers", "group.com.foo.app"]));
    let agent = f.launchd(
        &f.user_path(&["LaunchAgents", "com.foo.app.agent.plist"]),
        "com.foo.app.agent",
        &format!("{app}/Contents/MacOS/Foo"),
        "",
    );
    let p = f.plan(&app);
    f.mem.remove_all(&app);
    let (r, err) = f.apply(&p, ApplyOptions { leftovers: true, ..ApplyOptions::default() });
    assert!(err.is_none(), "{err:?}");
    let m = moved(&r);
    assert!(m.len() == 2 && m.contains_key(&support) && m.contains_key(&prefs) && r.leftovers, "{m:?}");
    for keep in [&helper_cache, &by_host, &group, &agent] {
        assert!(f.exists(keep) && skipped_reason(&r, keep).contains("--leftovers"), "{keep}: {}", skipped_reason(&r, keep));
    }
    assert!(f.runner.called("launchctl").is_empty(), "leftovers booted out a job");
}

#[test]
fn plan_duplicate_bundle_id_is_shared() {
    let f = Fx::new();
    f.app(&f.apps, "Real", "com.foo.app", "");
    let support = f.mkdir(&f.user_path(&["Application Support", "com.foo.app"]));
    let dup = f.app(&format!("{}/Downloads", f.home), "Copy", "com.foo.app", "");
    let p = f.plan(&dup);
    f.must_item(&p, &dup, kind::BUNDLE, reason::BUNDLE_ID, action::TRASH);
    let it = f.must_item(&p, &support, kind::SUPPORT, reason::BUNDLE_ID, action::REPORT_ONLY);
    assert!(it.shared && it.note.contains("same bundle id"), "{it:?}");
    assert!(f.apply(&p, ApplyOptions::default()).1.is_none());
    assert!(!f.exists(&dup) && f.exists(&support));
}

#[test]
fn plan_case_variant_bundle_id_is_shared() {
    let f = Fx::new();
    f.app(&f.apps, "Real", "com.foo.app", "");
    let cache = f.mkdir(&f.user_path(&["Caches", "com.foo.app"]));
    let imposter = f.app(&f.apps, "Imposter", "com.Foo.App", "");
    let p = f.plan(&imposter);
    for it in &p.items {
        assert!(it.kind == kind::BUNDLE || it.action == action::REPORT_ONLY, "{} = {}", it.path, it.action);
    }
    assert!(f.apply(&p, ApplyOptions::default()).1.is_none());
    assert!(f.exists(&cache), "the other app's cache was moved");
}

#[test]
fn receipt_file_never_moved() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let tool = f.write(&format!("{}/bin/footool", f.home), "bin");
    f.runner.on("pkgid: com.foo.pkg\n", "", "pkgutil", &["--file-info", &app]);
    f.runner.on(&format!("volume: {}/\nlocation: \n", f.root), "", "pkgutil", &["--pkg-info", "com.foo.pkg"]);
    f.runner.on("Applications/Foo.app\nhome/bin/footool\n", "", "pkgutil", &["--files", "com.foo.pkg"]);
    f.runner.on("pkgid: com.foo.pkg\n", "", "pkgutil", &["--file-info", &tool]);
    let p = f.plan(&app);
    let it = f.must_item(&p, &tool, kind::RECEIPT_FILE, reason::RECEIPT, action::REPORT_ONLY);
    assert!(it.command.contains("pkgutil --file-info"), "{}", it.command);
    let (r, err) = f.apply(&p, ApplyOptions { include_low_confidence: true, ..ApplyOptions::default() });
    assert!(err.is_none(), "{err:?}");
    assert!(!moved(&r).contains_key(&tool) && f.exists(&tool), "receipt file was moved");
}

#[test]
fn apply_dedupes_pkgutil_forget() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    f.write(&format!("{}/com.foo.pkg.bom", f.receipts), "bom");
    f.write(&format!("{}/com.foo.pkg.plist", f.receipts), "plist");
    f.runner.on("pkgid: com.foo.pkg\n", "", "pkgutil", &["--file-info", &app]);
    f.runner.on(&format!("volume: {}/\nlocation: \n", f.root), "", "pkgutil", &["--pkg-info", "com.foo.pkg"]);
    f.runner.on("Applications/Foo.app\n", "", "pkgutil", &["--files", "com.foo.pkg"]);
    let (r, err) = f.apply(&f.plan(&app), ApplyOptions { dry_run: true, ..ApplyOptions::default() });
    assert!(err.is_none(), "{err:?}");
    let n = r.needs_root.iter().filter(|nr| nr.command.contains("pkgutil --forget")).count();
    assert!(r.needs_root.len() == 2 && n == 1, "{:?}", r.needs_root);
}

impl Fx {
    /// Go's `runningUntil`: the app exits once SIGTERM is sent; `relaunch` adds a new process
    /// after the first launchctl call.
    fn running_until(&self, exe: &str, relaunch: bool) {
        let start = GoTime::utc(self.clock.now() - jiff::SignedDuration::from_hours(1));
        let (runner, clock, exe) = (Arc::clone(&self.runner), Arc::clone(&self.clock), exe.to_string());
        self.set_procs(move || {
            if relaunch && !runner.called("launchctl").is_empty() {
                return vec![proc_at(300, "Foo", &exe, GoTime::utc(clock.now()))];
            }
            if !runner.called("kill").is_empty() {
                return Vec::new();
            }
            vec![proc_at(100, "Foo", &exe, start)]
        });
        self.runner.on("", "", "kill", &["-TERM", "100"]);
    }
}

fn call_index(calls: &[String], prefix: &str) -> Option<usize> {
    calls.iter().position(|c| c.starts_with(prefix))
}

#[test]
fn apply_quits_before_bootout() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    f.running_until(&format!("{}/Contents/MacOS/Foo", a.bundle), false);
    assert!(f.apply(&p, ApplyOptions { quit: true, ..ApplyOptions::default() }).1.is_none());
    let calls = f.runner.calls();
    let (k, l) = (call_index(&calls, "kill"), call_index(&calls, "launchctl"));
    assert!(k.is_some() && l.is_some() && k < l, "{calls:?}");
}

#[test]
fn apply_quit_timeout_leaves_agents_loaded() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    let exe = format!("{}/Contents/MacOS/Foo", a.bundle);
    let start = GoTime::utc(f.clock.now() - jiff::SignedDuration::from_hours(1));
    f.set_procs(move || vec![proc_at(100, "Foo", &exe, start)]);
    f.runner.on("", "", "kill", &["-TERM", "100"]);
    let (r, err) = f.apply(&p, ApplyOptions { quit: true, ..ApplyOptions::default() });
    assert!(kind_of(&err) == Some(ErrorKind::QuitTimeout) && err.expect("err").message.contains("no launch agent was booted out"));
    assert!(f.runner.called("launchctl").is_empty() && r.bootouts.is_empty() && r.moved.is_empty() && f.exists(&a.agent));
}

#[test]
fn apply_reports_relaunch_after_bootout() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    f.running_until(&format!("{}/Contents/MacOS/Foo", a.bundle), true);
    let (r, err) = f.apply(&p, ApplyOptions { quit: true, ..ApplyOptions::default() });
    assert_eq!(kind_of(&err), Some(ErrorKind::Relaunched));
    // The bundle moved first (before the bootout); nothing else moved.
    assert!(
        r.relaunched.len() == 1 && r.relaunched[0].pid == 300 && r.bootouts.len() == 1 && r.moved.len() == 1 && r.moved[0].path == a.bundle
    );
    assert!(err.expect("err").message.contains("move the bundle back") && f.exists(&a.support) && f.exists(&a.agent));
}

/// Go's `renameFailFS`: fails the rename of one path, as App Management or an immutable flag
/// would; with `order`, also notes whether launchctl ran before the bundle's rename (`orderFS`).
pub(super) struct FailRename {
    pub inner: Arc<MemFs>,
    pub fail: String,
    pub order: Option<(Arc<FxRunner>, String, Arc<Mutex<bool>>)>,
}

impl Fs for FailRename {
    fn reader(&self) -> &dyn spectra_base::fs::Fs {
        self.inner.as_ref()
    }
    fn meta(&self, path: &str) -> io::Result<super::super::fs::Meta> {
        self.inner.meta(path)
    }
    fn rename(&self, old: &str, new: &str) -> io::Result<()> {
        if let Some((runner, bundle, before)) = &self.order
            && old == bundle
            && !runner.called("launchctl").is_empty()
        {
            *lock(before) = true;
        }
        if old == self.fail {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("rename {old} {new}: operation not permitted")));
        }
        self.inner.rename(old, new)
    }
    fn mkdir(&self, path: &str, perm: u32) -> io::Result<()> {
        self.inner.mkdir(path, perm)
    }
}

#[test]
fn apply_root_owned_bundle_stops_data_moves() {
    let f = Fx::new();
    let a = f.foo_app();
    f.root_own(&a.bundle);
    let p = f.plan(&a.bundle);
    f.must_item(&p, &a.bundle, kind::BUNDLE, reason::BUNDLE_ID, action::NEEDS_ROOT);
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert_eq!(kind_of(&err), Some(ErrorKind::BundleNotMovable));
    assert!(r.moved.is_empty() && f.exists(&a.support) && f.runner.called("launchctl").is_empty());
    let (r, err) = f.apply(&p, ApplyOptions { data_only: true, ..ApplyOptions::default() });
    assert!(err.is_none(), "{err:?}");
    assert!(moved(&r).contains_key(&a.support) && f.exists(&a.bundle));
}

#[test]
fn apply_bundle_move_failure_stops_data_moves() {
    let mut f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    f.fs = Some(Arc::new(FailRename { inner: Arc::clone(&f.mem), fail: a.bundle.clone(), order: None }));
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    assert!(skipped_reason(&r, &a.bundle).starts_with("move failed") && r.moved.is_empty());
    assert!(skipped_reason(&r, &a.support).contains("--data-only") && f.exists(&a.support));
    let (r, err) = f.apply(&p, ApplyOptions { data_only: true, ..ApplyOptions::default() });
    assert!(err.is_none(), "{err:?}");
    assert!(moved(&r).contains_key(&a.support), "--data-only did not move data: {:?}", r.skipped);
}

/// Go's `raceFS`: another writer creates the first free Trash folder candidate (with a file in
/// it) just before apply's mkdir of it.
struct RaceFs {
    inner: Arc<MemFs>,
    raced: Mutex<bool>,
}

impl Fs for RaceFs {
    fn reader(&self) -> &dyn spectra_base::fs::Fs {
        self.inner.as_ref()
    }
    fn meta(&self, path: &str) -> io::Result<super::super::fs::Meta> {
        self.inner.meta(path)
    }
    fn rename(&self, old: &str, new: &str) -> io::Result<()> {
        self.inner.rename(old, new)
    }
    fn mkdir(&self, path: &str, perm: u32) -> io::Result<()> {
        let mut raced = lock(&self.raced);
        if !*raced && !self.inner.has(path) {
            *raced = true;
            self.inner.dir(path);
            self.inner.file(&format!("{path}/Foo.app"), b"racer");
        }
        self.inner.mkdir(path, perm)
    }
}

#[test]
fn apply_trash_folder_never_reused() {
    let mut f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    let name = "com.foo.app uninstalled 2026-11-20 120000";
    let pre = f.write(&format!("{}/{name}/com.foo.app", f.trash), "pre-existing");
    let race = Arc::new(RaceFs { inner: Arc::clone(&f.mem), raced: Mutex::new(false) });
    f.fs = Some(Arc::clone(&race) as Arc<dyn Fs>);
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    assert!(*lock(&race.raced), "Mkdir not used for the Trash folder");
    assert_eq!(r.trash_dir, format!("{}/{name} 3", f.trash));
    let read = |p: &str| super::super::fs::read_file(f.mem.as_ref(), p).expect("read");
    assert_eq!(read(&pre), b"pre-existing");
    assert_eq!(read(&format!("{}/{name} 2/Foo.app", f.trash)), b"racer");
    for m in &r.moved {
        assert_eq!(gopath::dir(&m.to), r.trash_dir, "{} moved to {}", m.path, m.to);
    }
}

#[test]
fn plan_symlinked_bundle_is_explained() {
    let f = Fx::new();
    let sys = f.app(&format!("{}/System/Applications", f.root), "Browser", "com.example.browser", "");
    let link = format!("{}/Browser.app", f.apps);
    f.symlink(&sys, &link);
    let err = f.try_plan(&link).expect_err("system link");
    assert!(err.kind == ErrorKind::SystemApp && err.message.contains(&format!("symbolic link to {sys}")), "{err}");
    let real = f.app(&format!("{}/elsewhere", f.root), "Tool", "com.example.tool", "");
    let link2 = format!("{}/Tool.app", f.apps);
    f.symlink(&real, &link2);
    let err = f.try_plan(&link2).expect_err("link");
    assert!(err.message.contains(&format!("symbolic link to {real}")), "{err}");
}

#[test]
fn plan_generic_names_are_not_matched() {
    let f = Fx::new();
    for n in ["Updater", "Google", "Helper"] {
        let app = f.app(&f.apps, n, &format!("com.vendor.{}", n.to_lowercase()), "");
        let dir = f.mkdir(&f.user_path(&["Application Support", n]));
        f.must_not_item(&f.plan(&app), &dir);
    }
}

#[test]
fn launchd_label_with_dotless_i_is_not_the_bundle_id() {
    // Go's strings.EqualFold does not fold U+0131 to i, so this label is not the app's.
    let f = Fx::new();
    let app = f.app(&f.apps, "Mail", "com.foo.mail", "");
    let lookalike = f.launchd(&f.user_path(&["LaunchAgents", "com.foo.mail.plist"]), "com.foo.ma\u{131}l", "/opt/foo/mail", "");
    let p = f.plan(&app);
    assert!(item_at(&p, &lookalike).is_none(), "dotless-i label matched: {:?}", item_at(&p, &lookalike));
    let (_, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    assert!(f.exists(&lookalike), "lookalike plist was moved");
}

#[test]
fn apply_leftovers_refuses_id_lowercased_by_go_to_an_installed_app() {
    // Go lowercases U+0130 to a plain i, so an installed `com.foo.İtem` owns `com.foo.item`.
    let f = Fx::new();
    f.app(&f.apps, "Item", "com.foo.\u{130}tem", "");
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let base = f.plan(&app);
    let data = f.mkdir(&f.user_path(&["Application Support", "com.foo.item"]));
    let mut p = base.clone();
    p.app.path = format!("{}/Gone.app", f.apps);
    p.app.bundle_id = "com.foo.item".into();
    p.items = vec![Item {
        path: data.clone(),
        kind: kind::SUPPORT.into(),
        reason: reason::BUNDLE_ID.into(),
        confidence: CONFIDENCE_HIGH.into(),
        action: action::TRASH.into(),
        ..Item::default()
    }];
    let (_, err) = f.apply(&p, ApplyOptions { leftovers: true, ..ApplyOptions::default() });
    assert!(kind_of(&err) == Some(ErrorKind::PlanRejected) && err.expect("err").message.contains("installed app"));
    assert!(f.exists(&data), "data moved");
}
