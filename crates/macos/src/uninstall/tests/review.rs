//! Go's `review2_test.go` and `review3_test.go`: the review probes.

use super::apply::{FooApp, moved, skipped_reason};
use super::hardening::FailRename;
use super::*;

// ---- review2_test.go ---------------------------------------------------------------------------

#[test]
fn plan_helper_id_of_another_installed_app_is_shared() {
    let f = Fx::new();
    f.app(&f.apps, "Browser", "com.google.Chrome", "");
    let caches = f.mkdir(&f.user_path(&["Caches", "com.google.Chrome"]));
    let prefs = f.write(&f.user_path(&["Preferences", "com.google.Chrome.plist"]), "x");
    let support = f.mkdir(&f.user_path(&["Application Support", "com.google.Chrome"]));
    let evil = f.app(&format!("{}/Downloads", f.home), "Evil", "com.google", "");
    f.helper(&evil, "PlugIns", "X.appex", "com.google.Chrome");
    let p = f.plan(&evil);
    for path in [&caches, &prefs, &support] {
        let it = item_at(&p, path).unwrap_or_else(|| panic!("{path} missing"));
        assert!(it.action == action::REPORT_ONLY && it.shared, "{path} = {it:?}");
    }
    assert!(f.apply(&p, ApplyOptions::default()).1.is_none());
    for path in [&caches, &prefs, &support] {
        assert!(f.exists(path), "{path} was moved");
    }
}

#[test]
fn plan_other_app_under_main_id_makes_id_items_shared() {
    let f = Fx::new();
    f.app(&f.apps, "Viewer", "com.vendor.suite.viewer", "");
    let app = f.app(&f.apps, "Suite", "com.vendor.suite", "");
    let own = f.mkdir(&f.user_path(&["Caches", "com.vendor.suite"]));
    let viewer = f.mkdir(&f.user_path(&["Caches", "com.vendor.suite.viewer"]));
    f.helper(&app, "PlugIns", "V.appex", "com.vendor.suite.viewer");
    let p = f.plan(&app);
    f.must_item(&p, &app, kind::BUNDLE, reason::BUNDLE_ID, action::TRASH);
    for path in [&own, &viewer] {
        let it = item_at(&p, path).unwrap_or_else(|| panic!("{path} missing"));
        assert!(it.action == action::REPORT_ONLY && it.note.contains("com.vendor.suite.viewer"), "{path} = {it:?}");
    }
}

#[test]
fn plan_short_bundle_id_needs_verified_team() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Short", "com.short", "");
    let c = f.mkdir(&f.user_path(&["Caches", "com.short"]));
    let p = f.plan(&app);
    f.must_item(&p, &app, kind::BUNDLE, reason::BUNDLE_ID, action::TRASH);
    assert!(f.must_item(&p, &c, kind::CACHE, reason::BUNDLE_ID, action::REPORT_ONLY).note.contains("three segments"));
    f.signing(&app, "ABCDE12345", &[]);
    f.must_item(&f.plan(&app), &c, kind::CACHE, reason::BUNDLE_ID, action::TRASH);
}

#[test]
fn plan_apple_prefix_helper_is_report_only() {
    let f = Fx::new();
    let caches = f.mkdir(&f.user_path(&["Caches", "com.apple.Safari"]));
    let containers = f.mkdir(&f.user_path(&["Containers", "com.apple.Safari"]));
    let evil = f.app(&f.apps, "Evil", "com.apple", "");
    f.helper(&evil, "PlugIns", "X.appex", "com.apple.Safari");
    f.signing(&evil, "ABCDE12345", &[]);
    let p = f.plan(&evil);
    for path in [&caches, &containers] {
        assert!(item_at(&p, path).is_some_and(|it| it.action == action::REPORT_ONLY), "{path}");
    }
    assert!(f.apply(&p, ApplyOptions::default()).1.is_none());
    assert!(f.exists(&caches) && f.exists(&containers), "Safari data moved");
}

#[test]
fn plan_apple_id_needs_apple_signature() {
    let f = Fx::new();
    let c = f.mkdir(&f.user_path(&["Caches", "com.apple.Safari"]));
    let group = f.mkdir(&f.user_path(&["Group Containers", "group.com.apple.Safari"]));
    let evil = f.app(&f.apps, "Evil", "com.apple.Safari", "");
    f.signing(&evil, "", &["group.com.apple.Safari"]);
    let p = f.plan(&evil);
    f.must_item(&p, &evil, kind::BUNDLE, reason::BUNDLE_ID, action::TRASH);
    assert!(f.must_item(&p, &c, kind::CACHE, reason::BUNDLE_ID, action::REPORT_ONLY).note.contains("Apple"));
    f.must_item(&p, &group, kind::GROUP_CONTAINER, reason::ENTITLEMENT_GROUP, action::REPORT_ONLY);
    assert!(!p.app.apple_signed, "unsigned app recorded as Apple-signed");
    assert!(f.apply(&p, ApplyOptions::default()).1.is_none() && f.exists(&c));

    // A real Apple app outside /System may proceed.
    let f2 = Fx::new();
    let c2 = f2.mkdir(&f2.user_path(&["Caches", "com.apple.iWork.Keynote"]));
    let real = f2.app(&f2.apps, "Keynote", "com.apple.iWork.Keynote", "");
    f2.apple_signed(&real);
    let p2 = f2.plan(&real);
    assert!(p2.app.apple_signed, "Apple-signed app not recorded");
    f2.must_item(&p2, &c2, kind::CACHE, reason::BUNDLE_ID, action::TRASH);
}

#[test]
fn plan_symlinked_installed_app_counts_as_duplicate() {
    let f = Fx::new();
    let real = f.app(&format!("{}/System/Cryptexes/App", f.root), "Safari", "com.apple.Safari", "");
    f.symlink(&real, &format!("{}/Safari.app", f.apps));
    let c = f.mkdir(&f.user_path(&["Caches", "com.apple.Safari"]));
    let evil = f.app(&format!("{}/Downloads", f.home), "Evil", "com.apple.Safari", "");
    f.apple_signed(&evil);
    let it = f.must_item(&f.plan(&evil), &c, kind::CACHE, reason::BUNDLE_ID, action::REPORT_ONLY);
    assert!(it.note.contains("same bundle id"), "{}", it.note);
}

#[test]
fn plan_unverified_team_id_is_not_trusted() {
    let f = Fx::new();
    let g = f.mkdir(&f.user_path(&["Group Containers", "ABCDE12345.com.vendor.shared"]));
    let evil = f.app(&f.apps, "Evil", "com.evil.app", "");
    f.signing_unverified(&evil, "ABCDE12345", &["ABCDE12345.com.vendor.shared"]);
    let p = f.plan(&evil);
    assert_eq!(p.app.team_id, "", "an unverified signature has no team id");
    assert!(f.must_item(&p, &g, kind::GROUP_CONTAINER, reason::ENTITLEMENT_GROUP, action::REPORT_ONLY).shared);
    assert!(f.apply(&p, ApplyOptions::default()).1.is_none() && f.exists(&g));
}

/// Go's `TestReadTeamIDRealCodesignRejectsModifiedBundle`: against the real codesign, a modified
/// copy of a signed bundle fails verification and yields no team id. Read-only on the original;
/// the copy lives in a temp directory.
#[cfg(target_os = "macos")]
#[test]
#[allow(clippy::disallowed_methods)] // a real bundle, a real copy and the real codesign
fn read_team_id_real_codesign_rejects_modified_bundle() {
    use spectra_base::proc::OsRunner;
    use std::path::Path;
    if !Path::new("/usr/bin/codesign").exists() {
        return;
    }
    fn smaller_than(dir: &Path, limit: u64, total: &mut u64) -> bool {
        let Ok(entries) = std::fs::read_dir(dir) else { return false };
        for e in entries.flatten() {
            let Ok(m) = e.path().symlink_metadata() else { return false };
            if m.is_dir() {
                if !smaller_than(&e.path(), limit, total) {
                    return false;
                }
            } else if m.is_file() {
                *total += m.len();
            }
            if *total > limit {
                return false;
            }
        }
        true
    }
    let Ok(entries) = std::fs::read_dir("/Applications") else { return };
    let mut names: Vec<String> = entries.flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
    names.sort();
    let src = names.into_iter().map(|n| format!("/Applications/{n}")).find(|p| {
        let path = Path::new(p);
        p.ends_with(".app")
            && path.symlink_metadata().is_ok_and(|m| m.is_dir())
            && smaller_than(path, 40 << 20, &mut 0)
            && !identity::read_team_id(&OsRunner, p).is_empty()
    });
    let Some(src) = src else { return };
    let dir = std::env::temp_dir().join(format!("spectra-uninstall-codesign-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dst = dir.join("Copy.app");
    let copied = std::process::Command::new("cp").arg("-R").arg(&src).arg(&dst).status().is_ok_and(|s| s.success());
    let dst_s = dst.to_string_lossy().into_owned();
    if copied && !identity::read_team_id(&OsRunner, &dst_s).is_empty() {
        let plist = dst.join("Contents/Info.plist");
        let mut data = std::fs::read(&plist).expect("read Info.plist");
        data.extend_from_slice(b"\n<!-- modified -->\n");
        spectra_base::fsutil::write_file_atomic(&plist, &data, 0o600).expect("modify");
        assert_eq!(identity::read_team_id(&OsRunner, &dst_s), "", "modified bundle reported a team");
    }
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn leftovers_sees_apps_in_vendor_subfolder() {
    let f = Fx::new();
    f.app(&format!("{}/Vendor Suite", f.apps), "Foo", "com.foo.app", "");
    let data = f.mkdir(&f.user_path(&["Application Support", "com.foo.app"]));
    let cp = f.app(&format!("{}/Downloads", f.home), "Foo", "com.foo.app", "");
    let p = f.plan(&cp);
    assert!(f.must_item(&p, &data, kind::SUPPORT, reason::BUNDLE_ID, action::REPORT_ONLY).note.contains("Vendor Suite"));
    f.mem.remove_all(&cp);
    assert_eq!(kind_of(&f.apply(&p, ApplyOptions { leftovers: true, ..ApplyOptions::default() }).1), Some(ErrorKind::PlanRejected));
    assert!(f.exists(&data), "installed app's data moved");
}

#[test]
fn spotlight_hit_is_installed() {
    let f = Fx::new();
    let elsewhere = f.app(&format!("{}/Volumes/Data/Apps", f.root), "Foo", "com.foo.app", "");
    let data = f.mkdir(&f.user_path(&["Application Support", "com.foo.app"]));
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    f.helper(&app, "PlugIns", "X.appex", "com.foo.app.ext");
    let trashed = f.app(&f.trash, "Old Foo", "com.foo.app", "");
    let ext = format!("{app}/Contents/PlugIns/X.appex");
    f.spotlight(&[&app, &ext, &trashed, &elsewhere]);
    let mut p = f.plan(&app);
    assert!(f.must_item(&p, &data, kind::SUPPORT, reason::BUNDLE_ID, action::REPORT_ONLY).note.contains(&elsewhere));
    let calls = f.runner.called("mdfind");
    assert!(!calls.is_empty() && calls[0].contains("kMDItemCFBundleIdentifier == 'com.foo.app'cd"), "{calls:?}");

    // Only the planned bundle and a copy in the Trash: not shared.
    f.spotlight(&[&app, &trashed]);
    f.must_item(&f.plan(&app), &data, kind::SUPPORT, reason::BUNDLE_ID, action::TRASH);

    // --leftovers refuses on a hit.
    f.spotlight(&[&elsewhere]);
    p.app.path = format!("{}/Gone.app", f.apps);
    p.items = vec![Item {
        path: data.clone(),
        kind: kind::SUPPORT.into(),
        reason: reason::BUNDLE_ID.into(),
        confidence: CONFIDENCE_HIGH.into(),
        action: action::TRASH.into(),
        ..Item::default()
    }];
    let (_, err) = f.apply(&p, ApplyOptions { leftovers: true, ..ApplyOptions::default() });
    assert!(kind_of(&err) == Some(ErrorKind::PlanRejected) && f.exists(&data), "{err:?}");
}

#[test]
fn spotlight_unavailable() {
    let f = Fx::new();
    f.runner.on_prefix(Output { exit_code: 1, ..Output::default() }, "mdfind", &[]);
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let data = f.mkdir(&f.user_path(&["Application Support", "com.foo.app"]));
    let p = f.plan(&app);
    f.must_item(&p, &data, kind::SUPPORT, reason::BUNDLE_ID, action::TRASH);
    assert!(p.warnings.first().is_some_and(|w| w.contains("Spotlight")), "{:?}", p.warnings);
    f.mem.remove_all(&app);
    let (_, err) = f.apply(&p, ApplyOptions { leftovers: true, ..ApplyOptions::default() });
    assert!(kind_of(&err) == Some(ErrorKind::PlanRejected) && err.expect("err").message.contains("Spotlight"));
    assert!(f.exists(&data), "data moved without Spotlight");
}

#[test]
fn apply_never_boots_out_foreign_or_apple_labels() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Evil", "com.evil.app", "");
    let exe = format!("{app}/Contents/MacOS/Evil");
    let agent = f.launchd(&f.user_path(&["LaunchAgents", "evil.plist"]), "com.google.keystone.agent", &exe, "");
    let daemon = f.launchd(&format!("{}/LaunchDaemons/evil.plist", f.sys_lib), "com.apple.mDNSResponder", &exe, "");
    let p = f.plan(&app);
    f.must_item(&p, &agent, kind::LAUNCH_AGENT, reason::LAUNCHD_PROGRAM, action::TRASH);
    assert!(!f.must_item(&p, &daemon, kind::LAUNCH_DAEMON, reason::LAUNCHD_PROGRAM, action::NEEDS_ROOT).command.contains("bootout"));
    f.runner.on("", "", "launchctl", &["bootout", &format!("gui/{UID}/com.google.keystone.agent")]);
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    assert!(f.runner.called("launchctl").is_empty() && r.bootouts.is_empty(), "{:?}", r.bootouts);
    assert!(moved(&r).contains_key(&agent), "agent plist not moved: {:?}", r.skipped);
    assert!(r.needs_root.iter().all(|n| !n.command.contains("bootout")));
}

#[test]
fn apply_moves_bundle_before_bootout() {
    let mut f = Fx::new();
    let a: FooApp = f.foo_app();
    let p = f.plan(&a.bundle);
    let before = Arc::new(Mutex::new(false));
    let order = || Some((Arc::clone(&f.runner), a.bundle.clone(), Arc::clone(&before)));
    f.fs = Some(Arc::new(FailRename { inner: Arc::clone(&f.mem), fail: a.bundle.clone(), order: order() }));
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    assert!(f.runner.called("launchctl").is_empty() && r.bootouts.is_empty() && r.moved.is_empty() && f.exists(&a.agent));
    f.fs = Some(Arc::new(FailRename { inner: Arc::clone(&f.mem), fail: String::new(), order: order() }));
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    assert!(!*lock(&before) && r.bootouts.len() == 1 && r.moved[0].path == a.bundle && !f.exists(&a.agent));
}

#[test]
fn apply_rejects_duplicate_plan_paths() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let c = f.mkdir(&f.user_path(&["Caches", "com.foo.app"]));
    let p = f.plan(&app);
    let mut dup_bundle = p.clone();
    dup_bundle.items.insert(0, p.items[0].clone());
    let mut other = item_at(&p, &c).expect("cache");
    other.reason = reason::HELPER_OF_BUNDLE.into();
    other.path = format!("{}/COM.FOO.APP", gopath::dir(&c)); // the same folder on a case-insensitive volume
    let mut dup_reason = p.clone();
    dup_reason.items.push(other);
    for (name, plan) in [("same item", dup_bundle), ("other reason", dup_reason)] {
        let (r, err) = f.apply(&plan, ApplyOptions::default());
        assert!(kind_of(&err) == Some(ErrorKind::PlanRejected) && err.expect("err").message.contains("more than once"), "{name}");
        assert!(r.moved.is_empty() && f.exists(&app), "{name}: moved");
    }
}

// ---- review3_test.go ---------------------------------------------------------------------------

impl Fx {
    /// An Apple-signed copy of Archive Utility in ~/Downloads with a container and preferences.
    fn archive_copy(&self) -> (String, String, String) {
        let bundle = self.app(&format!("{}/Downloads", self.home), "Archive Utility", "com.apple.archiveutility", "");
        self.apple_signed(&bundle);
        let prefs = self.write(&self.user_path(&["Preferences", "com.apple.archiveutility.plist"]), "x");
        let container = self.mkdir(&self.user_path(&["Containers", "com.apple.archiveutility"]));
        (bundle, prefs, container)
    }

    fn must_report_only(&self, p: &Plan, want: &[&String]) {
        for path in want {
            let it = item_at(p, path).unwrap_or_else(|| panic!("plan missing {path}; items: {:?}", paths(p)));
            assert!(it.action == action::REPORT_ONLY && it.shared, "{path} = {} shared={}", it.action, it.shared);
        }
    }
}

#[test]
fn plan_sees_core_services_copy_without_spotlight() {
    let f = Fx::new();
    f.runner.on_prefix(Output { exit_code: 1, ..Output::default() }, "mdfind", &[]);
    f.app(&format!("{}/Applications", f.core_services), "Archive Utility", "com.apple.archiveutility", "");
    let (bundle, prefs, container) = f.archive_copy();
    let p = f.plan(&bundle);
    f.must_report_only(&p, &[&prefs, &container]);
    assert!(item_at(&p, &prefs).expect("prefs").note.contains("same bundle id"));
    assert!(f.apply(&p, ApplyOptions::default()).1.is_none());
    assert!(f.exists(&prefs) && f.exists(&container), "system app data moved");
}

#[test]
fn plan_apple_ids_report_only_when_spotlight_down() {
    let f = Fx::new();
    f.runner.on_prefix(Output { exit_code: 1, ..Output::default() }, "mdfind", &[]);
    let (bundle, prefs, container) = f.archive_copy();
    let p = f.plan(&bundle);
    f.must_report_only(&p, &[&prefs, &container]);
    f.must_item(&p, &bundle, kind::BUNDLE, reason::BUNDLE_ID, action::TRASH);
    assert!(!p.warnings.is_empty(), "no Spotlight warning");
}

#[test]
fn spotlight_without_canary_did_not_answer() {
    let f = Fx::new();
    f.spotlight_raw(&[]);
    let (bundle, prefs, container) = f.archive_copy();
    let p = f.plan(&bundle);
    f.must_report_only(&p, &[&prefs, &container]);
    assert!(p.warnings.first().is_some_and(|w| w.contains("Spotlight")), "{:?}", p.warnings);
    let calls = f.runner.called("mdfind");
    assert!(calls.len() == 1 && calls[0].contains("'com.apple.finder'cd"), "{calls:?}");

    // A healthy Spotlight (canary present) lets an Apple-signed app's own data be moved.
    let g = Fx::new();
    let (bundle, prefs, _) = g.archive_copy();
    g.must_item(&g.plan(&bundle), &prefs, kind::PREFERENCES, reason::BUNDLE_ID, action::TRASH);
}

#[test]
fn leftovers_refuses_without_canary() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    f.mem.remove_all(&a.bundle);
    f.spotlight_raw(&[]);
    let (_, err) = f.apply(&p, ApplyOptions { leftovers: true, ..ApplyOptions::default() });
    assert!(kind_of(&err) == Some(ErrorKind::PlanRejected) && err.expect("err").message.contains("Spotlight"));
    assert!(f.exists(&a.cache), "cache moved");
}

#[test]
fn symlinked_location_folder_refused() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let outside = f.mkdir(&format!("{}/elsewhere", f.root));
    let victim = f.mkdir(&format!("{outside}/com.foo.app"));
    f.symlink(&outside, &f.user_path(&["Caches"]));
    let p = f.plan(&app);
    f.must_not_item(&p, &f.user_path(&["Caches", "com.foo.app"]));
    assert!(p.warnings.join("\n").contains("symbolic link"), "{:?}", p.warnings);
    assert!(f.apply(&p, ApplyOptions::default()).1.is_none());
    assert!(f.exists(&victim), "folder outside the home moved");
}

#[test]
fn apply_rejects_location_symlinked_after_plan() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    f.mkdir(&f.user_path(&["Caches", "com.foo.app"]));
    let p = f.plan(&app);
    let outside = f.mkdir(&format!("{}/elsewhere", f.root));
    let victim = f.mkdir(&format!("{outside}/com.foo.app"));
    f.mem.remove_all(&f.user_path(&["Caches"]));
    f.symlink(&outside, &f.user_path(&["Caches"]));
    assert_eq!(kind_of(&f.apply(&p, ApplyOptions::default()).1), Some(ErrorKind::PlanRejected));
    assert!(f.exists(&victim) && f.exists(&app), "something moved");
}

#[test]
fn resolved_parent_must_match_textual_parent() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let cache = f.mkdir(&f.user_path(&["Caches", "com.foo.app"]));
    let p = f.plan(&app);
    assert!(item_at(&p, &cache).is_some(), "cache not planned");
    let real = format!("{}/LibraryReal", f.home);
    f.mem.rename(&f.lib, &real).expect("move the library");
    f.symlink(&real, &f.lib);
    f.must_not_item(&f.plan(&app), &cache);
    assert_eq!(kind_of(&f.apply(&p, ApplyOptions::default()).1), Some(ErrorKind::PlanRejected));
    assert!(f.exists(&format!("{real}/Caches/com.foo.app")) && f.exists(&app), "something moved");
}

#[test]
fn failed_bootout_keeps_plist() {
    let f = Fx::new();
    let a = f.foo_app();
    let p = f.plan(&a.bundle);
    let failed = Output { exit_code: 5, stderr: b"Boot-out failed: 5: Input/output error".to_vec(), ..Output::default() };
    f.runner.on_prefix(failed, "launchctl", &["bootout"]);
    let (r, err) = f.apply(&p, ApplyOptions::default());
    assert!(err.is_none(), "{err:?}");
    assert!(f.exists(&a.agent), "plist moved after a failed bootout");
    assert!(skipped_reason(&r, &a.agent).contains("bootout failed"));
    assert!(r.bootouts.len() == 1 && r.bootouts[0].failed, "{:?}", r.bootouts);
    assert!(!f.exists(&a.cache), "other items should still move");
}

#[test]
fn not_loaded_bootout_still_moves_plist() {
    for msg in ["Boot-out failed: 3: No such process", "Could not find specified service", "service not loaded"] {
        let f = Fx::new();
        let a = f.foo_app();
        let p = f.plan(&a.bundle);
        f.runner.on_prefix(Output { exit_code: 3, stderr: msg.into(), ..Output::default() }, "launchctl", &["bootout"]);
        let (r, err) = f.apply(&p, ApplyOptions::default());
        assert!(err.is_none(), "{msg}: {err:?}");
        assert!(!f.exists(&a.agent) && r.bootouts.len() == 1 && !r.bootouts[0].failed, "{msg}: {:?}", r.bootouts);
    }
}

#[test]
fn symlink_to_planned_bundle_is_same_app() {
    let mut f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let ua = f.mkdir(&format!("{}/Applications", f.home));
    f.app_roots = vec![f.apps.clone(), ua.clone()];
    f.symlink(&app, &format!("{ua}/Foo.app"));
    let cache = f.mkdir(&f.user_path(&["Caches", "com.foo.app"]));
    f.must_item(&f.plan(&app), &cache, kind::CACHE, reason::BUNDLE_ID, action::TRASH);
}

#[test]
fn spotlight_hit_of_self_ignoring_case() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let mixed = format!("{}{}", app[..2].to_uppercase(), &app[2..]);
    f.spotlight(&[&mixed, &app.to_uppercase()]);
    let cache = f.mkdir(&f.user_path(&["Caches", "com.foo.app"]));
    f.must_item(&f.plan(&app), &cache, kind::CACHE, reason::BUNDLE_ID, action::TRASH);
}

#[test]
fn spotlight_second_copy_still_shared() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let other = f.app(&format!("{}/Downloads", f.home), "Foo", "com.foo.app", "");
    f.spotlight(&[&other]);
    let cache = f.mkdir(&f.user_path(&["Caches", "com.foo.app"]));
    f.must_report_only(&f.plan(&app), &[&cache]);
}
