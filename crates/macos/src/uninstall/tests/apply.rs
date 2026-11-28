//! Go's `apply_test.go`.

use super::*;

/// Go's `fooApp`: a user-owned support dir, cache, prefs and launch agent, a root-owned system
/// support dir and a shared group container.
pub(crate) struct FooApp {
    pub bundle: String,
    pub support: String,
    pub cache: String,
    pub prefs: String,
    pub agent: String,
    pub sys_support: String,
    pub shared: String,
}

impl Fx {
    pub fn foo_app(&self) -> FooApp {
        let bundle = self.app(&self.apps, "Foo", "com.foo.app", "");
        let support = self.mkdir(&self.user_path(&["Application Support", "com.foo.app"]));
        self.write(&format!("{support}/data.db"), "data");
        let cache = self.mkdir(&self.user_path(&["Caches", "com.foo.app"]));
        let prefs = self.write(&self.user_path(&["Preferences", "com.foo.app.plist"]), "prefs");
        let agent = self.launchd(
            &self.user_path(&["LaunchAgents", "com.foo.app.agent.plist"]),
            "com.foo.app.agent",
            &format!("{bundle}/Contents/MacOS/Foo"),
            "",
        );
        let sys_support = self.mkdir(&format!("{}/Application Support/com.foo.app", self.sys_lib));
        self.signing(&bundle, "ABCDE12345", &[]);
        let shared = self.mkdir(&self.user_path(&["Group Containers", "ABCDE12345.suite"]));
        FooApp { bundle, support, cache, prefs, agent, sys_support, shared }
    }
}

pub(crate) fn moved(r: &ApplyResult) -> BTreeMap<String, String> {
    r.moved.iter().map(|m| (m.path.clone(), m.to.clone())).collect()
}

pub(crate) fn skipped_reason(r: &ApplyResult, path: &str) -> String {
    r.skipped.iter().find(|s| s.path == path).map(|s| s.reason.clone()).unwrap_or_default()
}

#[test]
fn moves_planned_items_to_trash_with_unique_names() {
    let f = Fx::new();
    let a = f.foo_app();
    f.write(&format!("{}/com.foo.app", f.trash), "already in trash");
    let mut p = f.plan(&a.bundle);
    // The user dropped the prefs from the plan: apply must leave them.
    p.items.retain(|it| it.path != a.prefs);
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    let m = moved(&r);
    assert_eq!(gopath::dir(&r.trash_dir), f.trash);
    for src in [&a.bundle, &a.support, &a.cache, &a.agent] {
        let dest = m.get(src).unwrap_or_else(|| panic!("{src} not moved"));
        assert!(!f.exists(src) && f.exists(dest) && gopath::dir(dest) == r.trash_dir, "{src} -> {dest}");
    }
    assert_eq!(r.moved[0].path, a.bundle, "bundle moved first");
    assert_ne!(m[&a.support], m[&a.cache]);
    assert_eq!(super::super::fs::read_file(f.mem.as_ref(), &format!("{}/com.foo.app", f.trash)).expect("trash entry"), b"already in trash");
    assert!(f.exists(&format!("{}/data.db", m[&a.support])), "support contents not moved with the directory");
    for untouched in [&a.prefs, &a.sys_support, &a.shared] {
        assert!(f.exists(untouched), "{untouched} was touched");
    }
    assert!(r.needs_root.len() == 1 && r.needs_root[0].path == a.sys_support && r.needs_root[0].command.starts_with("sudo mv -n -- "));
    assert_eq!(skipped_reason(&r, &a.shared), "shared");
    assert_eq!(f.runner.called("launchctl"), vec![format!("launchctl bootout gui/{UID}/com.foo.app.agent")]);
}

#[test]
fn skips_drifted_and_missing_items() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    f.mem.remove_all(&a.cache);
    f.sized(&format!("{}/grew.bin", a.support), 3 << 20);
    f.mem.chmod(&a.prefs, 0o600);
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    assert_eq!(skipped_reason(&r, &a.cache), "gone");
    assert!(skipped_reason(&r, &a.support).starts_with("size changed") && f.exists(&a.support));
    assert!(moved(&r).contains_key(&a.prefs), "prefs with a mode change only should still move");
}

#[test]
fn skips_owner_drift() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    f.root_own(&a.prefs);
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    assert!(skipped_reason(&r, &a.prefs).starts_with("owner changed") && f.exists(&a.prefs));
}

#[test]
fn refuses_while_running() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    let (exe, now) = (format!("{}/Contents/MacOS/Foo", a.bundle), f.now());
    f.set_procs(move || vec![proc_at(500, "Foo", &exe, now)]);
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert_eq!(kind_of(&err), Some(ErrorKind::ProcessesRunning));
    assert!(r.moved.is_empty() && f.exists(&a.bundle) && f.runner.called("kill").is_empty() && f.runner.called("launchctl").is_empty());
}

#[test]
fn quit_terminates_only_identity_matched_processes() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    let exe = format!("{}/Contents/MacOS/Foo", a.bundle);
    let start = GoTime::utc(f.clock.now() - jiff::SignedDuration::from_hours(1));
    let later = GoTime::utc(start.instant + jiff::SignedDuration::from_mins(5));
    let calls = Mutex::new(0);
    f.set_procs(move || {
        let mut n = lock(&calls);
        *n += 1;
        match *n {
            // apply's check, then the re-check before signalling 100
            1 | 2 => {
                vec![proc_at(100, "Foo", &exe, start), proc_at(101, "Foo Helper", &exe, start), proc_at(200, "bash", "/bin/bash", start)]
            }
            // pid 101 was recycled by another process before its re-check
            3 => vec![proc_at(100, "Foo", &exe, start), proc_at(101, "Foo Helper", &exe, later)],
            _ => Vec::new(),
        }
    });
    f.runner.on("", "", "kill", &["-TERM", "100"]);
    let (r, err) = f.apply(&p, ApplyOptions { quit: true, ..ApplyOptions::default() });
    assert!(err.is_none(), "{err:?}");
    assert_eq!(f.runner.called("kill"), vec!["kill -TERM 100"]);
    assert!(!f.exists(&a.bundle) && !r.moved.is_empty(), "bundle not moved after the app quit");
}

#[test]
fn quit_aborts_when_processes_remain() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    let exe = format!("{}/Contents/MacOS/Foo", a.bundle);
    let start = GoTime::utc(f.clock.now() - jiff::SignedDuration::from_hours(1));
    f.set_procs(move || vec![proc_at(100, "Foo", &exe, start)]);
    f.runner.on("", "", "kill", &["-TERM", "100"]);
    let (r, err) = f.apply(&p, ApplyOptions { quit: true, ..ApplyOptions::default() });
    assert_eq!(kind_of(&err), Some(ErrorKind::QuitTimeout));
    assert!(f.runner.called("kill").iter().all(|c| c == "kill -TERM 100"));
    assert!(r.moved.is_empty() && f.exists(&a.bundle) && f.exists(&a.support), "items moved despite the abort");
}

#[test]
fn is_idempotent() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    let (_, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    let trash = f.mem.children(&f.trash);
    // The bundle is gone now, so a plain re-run is refused...
    assert_eq!(kind_of(&f.apply(&p, ApplyOptions::default()).1), Some(ErrorKind::BundleMissing));
    // ...and --leftovers finds nothing left to move.
    let (r, err) = f.apply(&p, ApplyOptions { leftovers: true, ..ApplyOptions::default() });
    assert!(err.is_none(), "{err:?}");
    assert!(r.moved.is_empty(), "{:?}", r.moved);
    for src in [&a.bundle, &a.support, &a.cache, &a.prefs, &a.agent] {
        assert_eq!(skipped_reason(&r, src), "gone", "{src}");
    }
    assert_eq!(f.mem.children(&f.trash), trash, "second run changed the Trash");
}

#[test]
fn dry_run_changes_nothing() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    let (exe, now) = (format!("{}/Contents/MacOS/Foo", a.bundle), f.now());
    f.set_procs(move || vec![proc_at(100, "Foo", &exe, now)]);
    let (r, err) = f.apply(&p, ApplyOptions { dry_run: true, quit: true, ..ApplyOptions::default() });
    assert!(err.is_none(), "{err:?}");
    assert!(r.dry_run && !r.moved.is_empty() && r.terminated.len() == 1 && r.bootouts.len() == 1, "{r:?}");
    for src in [&a.bundle, &a.support, &a.cache, &a.prefs, &a.agent] {
        assert!(f.exists(src), "dry run moved {src}");
    }
    assert!(f.runner.called("kill").is_empty() && f.runner.called("launchctl").is_empty());
    assert!(f.mem.children(&f.trash).is_empty(), "dry run wrote to the Trash");
    assert!(f.mem.log.entries().is_empty());
}

#[test]
fn moves_symlink_as_link() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let target_dir = f.mkdir(&format!("{}/elsewhere", f.root));
    let target_file = f.write(&format!("{target_dir}/keep"), "keep me");
    let link = f.user_path(&["Caches", "com.foo.app"]);
    f.symlink(&target_dir, &link);
    let (r, err) = f.apply(&f.plan(&app), ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    let dest = &moved(&r)[&link];
    assert!(f.mem.node(dest).is_some_and(|n| n.file_type == FileType::Symlink), "{dest} is not a symlink");
    assert_eq!(super::super::fs::read_file(f.mem.as_ref(), &target_file).expect("target"), b"keep me");
    assert!(!f.exists(&link));
}

#[test]
fn low_confidence_needs_flag() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let by_name = f.mkdir(&f.user_path(&["Application Support", "Foo"]));
    let p = f.plan(&app);
    let (r, err) = f.apply(&p, ApplyOptions { dry_run: true, ..ApplyOptions::default() });
    assert!(err.is_none());
    assert!(skipped_reason(&r, &by_name).starts_with("low confidence"));
    let (r, err) = f.apply(&p, ApplyOptions { include_low_confidence: true, ..ApplyOptions::default() });
    assert!(err.is_none());
    assert!(moved(&r).contains_key(&by_name) && !f.exists(&by_name));
}

#[test]
fn rejects_tampered_plan() {
    let f = Fx::new();
    let a = f.foo_app();
    let other = f.app(&f.apps, "Bar", "com.bar.app", "");
    let other_support = f.mkdir(&f.user_path(&["Application Support", "com.bar.app"]));
    let docs = f.mkdir(&format!("{}/Documents", f.home));
    let item = |path: &str, kind: &str| Item {
        path: path.into(),
        kind: kind.into(),
        reason: reason::BUNDLE_ID.into(),
        confidence: CONFIDENCE_HIGH.into(),
        action: action::TRASH.into(),
        ..Item::default()
    };
    type Edit<'a> = Box<dyn Fn(&mut Plan) + 'a>;
    let cases: Vec<(&str, Edit, ErrorKind)> = vec![
        ("foreign item", Box::new(|p: &mut Plan| p.items.push(item(&other_support, kind::SUPPORT))), ErrorKind::PlanRejected),
        ("documents", Box::new(|p: &mut Plan| p.items.push(item(&docs, kind::OTHER))), ErrorKind::PlanRejected),
        ("other app path", Box::new(|p: &mut Plan| p.app.path = other.clone()), ErrorKind::BundleMissing),
        ("widened helper", Box::new(|p: &mut Plan| p.app.helper_ids.push("com.bar.app".into())), ErrorKind::PlanRejected),
        ("other user", Box::new(|p: &mut Plan| p.uid += 1), ErrorKind::PlanRejected),
    ];
    for (name, edit, want) in cases {
        let mut p = f.plan(&a.bundle);
        edit(&mut p);
        let (r, err) = f.apply(&p, ApplyOptions::default());
        assert_eq!(kind_of(&err), Some(want), "{name}: {err:?}");
        assert!(r.moved.is_empty() && f.exists(&a.bundle) && f.exists(&other_support) && f.exists(&docs), "{name}: side effects");
    }
}

#[test]
fn refuses_root() {
    let mut f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    f.uid = 0;
    assert_eq!(kind_of(&f.apply(&p, ApplyOptions::default()).1), Some(ErrorKind::RunAsRoot));
}
