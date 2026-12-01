//! Go's `internal/uninstall` tests, over the in-memory [`MemFs`] instead of a temp directory:
//! the fixture (`fixture_test.go`) and the plan tests (`plan_test.go`, `finder_metadata_test.go`);
//! apply, hardening and the review probes are in the submodules.

mod apply;
mod hardening;
mod review;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use spectra_base::clock::{Clock, FakeClock, Sleeper};
use spectra_base::fs::FileType;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind as OsKind;
use spectra_base::proc::{Cmd, Output, RunError, Runner};
use spectra_host::pressure::gopath;

use super::fs::Fs;
use super::memfs::{MemFs, Node};
use super::*;

pub(super) const UID: i64 = 501;
pub(super) const GID: i64 = 20;

/// Go's `fakeRunner`: answers by exact command line, then the longest prefix; anything
/// unscripted exits 1. Every call is recorded.
#[derive(Default)]
pub(super) struct FxRunner {
    exact: Mutex<BTreeMap<String, Output>>,
    prefix: Mutex<BTreeMap<String, Output>>,
    calls: Mutex<Vec<String>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn line(name: &str, args: &[&str]) -> String {
    std::iter::once(name).chain(args.iter().copied()).collect::<Vec<_>>().join(" ")
}

impl FxRunner {
    pub fn on(&self, stdout: &str, stderr: &str, name: &str, args: &[&str]) {
        lock(&self.exact).insert(line(name, args), Output { stdout: stdout.into(), stderr: stderr.into(), exit_code: 0 });
    }

    pub fn on_prefix(&self, out: Output, name: &str, args: &[&str]) {
        lock(&self.prefix).insert(line(name, args), out);
    }

    pub fn called(&self, prefix: &str) -> Vec<String> {
        lock(&self.calls).iter().filter(|c| c.starts_with(prefix)).cloned().collect()
    }

    pub fn calls(&self) -> Vec<String> {
        lock(&self.calls).clone()
    }
}

impl Runner for FxRunner {
    fn run(&self, cmd: &Cmd) -> std::result::Result<Output, RunError> {
        let key = cmd.display();
        lock(&self.calls).push(key.clone());
        if let Some(out) = lock(&self.exact).get(&key) {
            return Ok(out.clone());
        }
        let prefixes = lock(&self.prefix);
        let best = prefixes.iter().filter(|(p, _)| key.starts_with(p.as_str())).max_by_key(|(p, _)| p.len());
        Ok(best.map_or(Output { exit_code: 1, ..Output::default() }, |(_, o)| o.clone()))
    }
}

/// Go's fixture `Sleep`: every sleep moves the clock one second.
struct OneSecond(Arc<FakeClock>);

impl Sleeper for OneSecond {
    fn sleep(&self, _: Duration) {
        self.0.advance(Duration::from_secs(1));
    }
}

pub(super) type Procs = Arc<dyn Fn() -> Vec<ProcInfo> + Send + Sync>;

/// Go's `fixture`: a fake host under `/fx`, the user 501/20, Spotlight answering with only the
/// canary Finder and `launchctl bootout` succeeding unless a test says otherwise.
pub(super) struct Fx {
    pub root: String,
    pub home: String,
    pub lib: String,
    pub sys_lib: String,
    pub apps: String,
    pub receipts: String,
    pub trash: String,
    pub core_services: String,
    pub finder: String,
    pub runner: Arc<FxRunner>,
    pub mem: Arc<MemFs>,
    /// Replaces the filesystem the options hand out (a failing or racing wrapper).
    pub fs: Option<Arc<dyn Fs>>,
    pub clock: Arc<FakeClock>,
    sleeper: OneSecond,
    pub procs: Mutex<Procs>,
    pub root_owned: Vec<String>,
    pub uid: i64,
    pub app_roots: Vec<String>,
    pub os: OsKind,
}

impl Fx {
    pub fn new() -> Fx {
        let root = "/fx".to_string();
        let home = format!("{root}/home");
        let clock = Arc::new(FakeClock::new("2026-11-20T12:00:00Z".parse().expect("now")));
        let mut f = Fx {
            lib: format!("{home}/Library"),
            trash: format!("{home}/.Trash"),
            sys_lib: format!("{root}/Library"),
            apps: format!("{root}/Applications"),
            receipts: format!("{root}/var/db/receipts"),
            core_services: format!("{root}/System/Library/CoreServices"),
            finder: String::new(),
            runner: Arc::new(FxRunner::default()),
            mem: Arc::new(MemFs::new(UID, GID)),
            fs: None,
            sleeper: OneSecond(Arc::clone(&clock)),
            clock,
            procs: Mutex::new(Arc::new(Vec::new)),
            root_owned: vec![format!("{root}/Library"), format!("{root}/var"), format!("{root}/System")],
            uid: UID,
            app_roots: Vec::new(),
            os: OsKind::Darwin,
            root,
            home,
        };
        f.app_roots = vec![f.apps.clone()];
        for d in [f.lib.clone(), f.trash.clone(), f.sys_lib.clone(), f.apps.clone(), f.receipts.clone()] {
            f.mkdir(&d);
        }
        f.finder = f.app(&f.core_services.clone(), "Finder", "com.apple.finder", "");
        f.spotlight(&[]);
        f.runner.on_prefix(Output::default(), "launchctl", &["bootout"]);
        f
    }

    /// Go's `ownerFS`: root owns everything under `root_owned`.
    fn owner(&self, path: &str) -> (i64, i64) {
        if self.root_owned.iter().any(|r| identity::inside(path, r)) { (0, 0) } else { (UID, GID) }
    }

    /// Makes `p` root-owned, as adding it to Go's `ownerFS.rootOwned` does.
    pub fn root_own(&self, p: &str) {
        self.mem.chown_tree(p, 0, 0);
    }

    pub fn mkdir(&self, p: &str) -> String {
        let mut missing = Vec::new();
        let mut d = p.to_string();
        while !self.mem.has(&d) && d != "/" {
            missing.push(d.clone());
            d = gopath::dir(&d);
        }
        for q in missing.into_iter().rev() {
            let (uid, gid) = self.owner(&q);
            self.mem.insert(&q, Node { file_type: FileType::Dir, perm: 0o755, blocks: 8, uid, gid, ..Node::default() });
        }
        p.to_string()
    }

    fn file_node(&self, p: &str, size: u64, content: &[u8]) -> String {
        self.mkdir(&gopath::dir(p));
        let (uid, gid) = self.owner(p);
        self.mem.insert(p, Node { size, blocks: size.div_ceil(4096) * 8, uid, gid, content: content.to_vec(), ..Node::default() });
        p.to_string()
    }

    pub fn write(&self, p: &str, content: &str) -> String {
        self.file_node(p, content.len() as u64, content.as_bytes())
    }

    /// A file known by size only.
    pub fn sized(&self, p: &str, size: u64) -> String {
        self.file_node(p, size, b"")
    }

    pub fn symlink(&self, target: &str, link: &str) {
        self.mkdir(&gopath::dir(link));
        let (uid, gid) = self.owner(link);
        let node = Node {
            file_type: FileType::Symlink,
            size: target.len() as u64,
            perm: 0o755,
            uid,
            gid,
            target: target.into(),
            ..Node::default()
        };
        self.mem.insert(link, node);
    }

    pub fn exists(&self, p: &str) -> bool {
        self.mem.has(p)
    }

    pub fn user_path(&self, parts: &[&str]) -> String {
        let mut all = vec![self.lib.as_str()];
        all.extend_from_slice(parts);
        gopath::join(&all)
    }

    pub fn app(&self, dir: &str, name: &str, id: &str, extra: &str) -> String {
        let p = format!("{dir}/{name}.app");
        let info = plist_xml(&[("CFBundleIdentifier", id), ("CFBundleName", name), ("CFBundleShortVersionString", "1.0")], extra);
        self.write(&format!("{p}/Contents/Info.plist"), &info);
        self.write(&format!("{p}/Contents/MacOS/{name}"), "bin");
        p
    }

    pub fn helper(&self, bundle: &str, sub: &str, name: &str, id: &str) {
        self.write(&format!("{bundle}/Contents/{sub}/{name}/Contents/Info.plist"), &plist_xml(&[("CFBundleIdentifier", id)], ""));
    }

    pub fn signing(&self, bundle: &str, team: &str, groups: &[&str]) {
        if !team.is_empty() {
            self.runner.on("", "", "codesign", &["--verify", "--strict", bundle]);
        }
        self.signing_unverified(bundle, team, groups);
    }

    pub fn signing_unverified(&self, bundle: &str, team: &str, groups: &[&str]) {
        self.runner.on("", &format!("Identifier=x\nTeamIdentifier={team}\n"), "codesign", &["-dv", bundle]);
        let mut b = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.security.application-groups</key><array>"#,
        );
        for g in groups {
            b.push_str(&format!("<string>{g}</string>"));
        }
        b.push_str("</array></dict></plist>");
        self.runner.on(&b, "", "codesign", &["-d", "--entitlements", ":-", bundle]);
    }

    pub fn apple_signed(&self, bundle: &str) {
        self.runner.on("", "", "codesign", &["--verify", "--strict", "-R=anchor apple", bundle]);
    }

    pub fn spotlight(&self, hits: &[&str]) {
        let mut all: Vec<&str> = hits.to_vec();
        all.push(&self.finder);
        self.spotlight_raw(&all);
    }

    pub fn spotlight_raw(&self, hits: &[&str]) {
        let mut out = hits.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        self.runner.on_prefix(Output { stdout: out.into_bytes(), ..Output::default() }, "mdfind", &[]);
    }

    pub fn launchd(&self, path: &str, label: &str, program: &str, extra: &str) -> String {
        let mut kv = vec![("Label", label)];
        if !program.is_empty() {
            kv.push(("Program", program));
        }
        self.write(path, &plist_xml(&kv, extra))
    }

    pub fn set_procs(&self, procs: impl Fn() -> Vec<ProcInfo> + Send + Sync + 'static) {
        *lock(&self.procs) = Arc::new(procs);
    }

    pub fn now(&self) -> GoTime {
        GoTime::utc(self.clock.now())
    }

    /// The options for this fixture, handed to `f`.
    pub fn with_opts<T>(&self, f: impl FnOnce(&mut Options<'_>) -> T) -> T {
        let procs = Arc::clone(&lock(&self.procs));
        let call = move || procs();
        let cwd = || Some("/".to_string());
        let fs: &dyn Fs = match &self.fs {
            Some(fs) => fs.as_ref(),
            None => self.mem.as_ref(),
        };
        let mut o = Options {
            home: self.home.clone(),
            trash: String::new(),
            app_roots: Some(self.app_roots.clone()),
            user_library: String::new(),
            system_library: self.sys_lib.clone(),
            receipts: self.receipts.clone(),
            system_roots: Some(vec![format!("{}/System", self.root)]),
            system_app_roots: Some(vec![
                format!("{}/System/Applications", self.root),
                self.core_services.clone(),
                format!("{}/Applications", self.core_services),
            ]),
            uid: self.uid,
            gids: vec![GID],
            runner: self.runner.as_ref(),
            fs,
            procs: &call,
            clock: self.clock.as_ref(),
            sleeper: &self.sleeper,
            cwd: &cwd,
            self_pid: 4242,
            os: self.os,
        };
        f(&mut o)
    }

    pub fn try_plan(&self, target: &str) -> std::result::Result<Plan, Error> {
        self.with_opts(|o| build_plan(o, target))
    }

    pub fn plan(&self, target: &str) -> Plan {
        self.try_plan(target).unwrap_or_else(|e| panic!("BuildPlan: {e}"))
    }

    /// Apply after a JSON round trip, as the CLI does.
    pub fn apply(&self, p: &Plan, ao: ApplyOptions) -> (ApplyResult, Option<Error>) {
        let data = spectra_base::gojson::to_vec(p).expect("encode");
        let back = plan_json::decode_plan(&data).expect("decode");
        self.with_opts(|o| super::apply::apply(o, &back, ao))
    }

    pub fn must_item(&self, p: &Plan, path: &str, kind: &str, reason: &str, action: &str) -> Item {
        let it = item_at(p, path).unwrap_or_else(|| panic!("plan missing {path}; items: {:?}", paths(p)));
        assert_eq!((it.kind.as_str(), it.reason.as_str(), it.action.as_str()), (kind, reason, action), "{path}");
        it
    }

    pub fn must_not_item(&self, p: &Plan, path: &str) {
        assert!(item_at(p, path).is_none(), "plan unexpectedly includes {path}");
    }
}

pub(super) fn plist_xml(kv: &[(&str, &str)], extra: &str) -> String {
    let mut b = String::from(r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>"#);
    for (k, v) in kv {
        b.push_str(&format!("<key>{k}</key><string>{v}</string>"));
    }
    b.push_str(extra);
    b.push_str("</dict></plist>");
    b
}

pub(super) fn item_at(p: &Plan, path: &str) -> Option<Item> {
    p.items.iter().find(|it| it.path == path).cloned()
}

pub(super) fn paths(p: &Plan) -> Vec<String> {
    p.items.iter().map(|it| it.path.clone()).collect()
}

pub(super) fn proc_at(pid: i64, command: &str, exe: &str, start: GoTime) -> ProcInfo {
    ProcInfo { pid, command: command.into(), executable_path: exe.into(), full_command_line: String::new(), start_time: start }
}

pub(super) fn kind_of(e: &Option<Error>) -> Option<ErrorKind> {
    e.as_ref().map(|e| e.kind)
}

// ---- plan_test.go ------------------------------------------------------------------------------

#[test]
fn plan_matches_bundle_id_and_declared_helpers() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    f.helper(&app, "Frameworks", "Foo Helper.app", "com.foo.app.helper");
    f.helper(&app, "Frameworks", "Squirrel.app", "com.github.Squirrel");
    let support = f.mkdir(&f.user_path(&["Application Support", "com.foo.app"]));
    let helper_cache = f.mkdir(&f.user_path(&["Caches", "com.foo.app.helper"]));
    let prefs = f.write(&f.user_path(&["Preferences", "com.foo.app.plist"]), "x");
    let by_host = f.write(&f.user_path(&["Preferences", "ByHost", "com.foo.app.0123456789AB-CDEF.plist"]), "x");
    let container = f.mkdir(&f.user_path(&["Containers", "com.foo.app"]));
    let saved = f.mkdir(&f.user_path(&["Saved Application State", "com.foo.app.savedState"]));
    let cookies = f.write(&f.user_path(&["HTTPStorages", "com.foo.app.binarycookies"]), "x");
    let sys_support = f.mkdir(&format!("{}/Application Support/com.foo.app", f.sys_lib));
    let unrelated = [
        f.mkdir(&f.user_path(&["Caches", "com.github.Squirrel"])),
        f.mkdir(&f.user_path(&["Caches", "com.foo.application"])),
        f.write(&f.user_path(&["Preferences", "com.foo.application.plist"]), "x"),
        f.write(&f.user_path(&["Preferences", "ByHost", "com.foo.app.helper2.0123456789AB.plist"]), "x"),
        f.mkdir(&f.user_path(&["Application Support", "com.foo"])),
    ];
    let (exe, now) = (format!("{app}/Contents/MacOS/Foo"), f.now());
    f.set_procs(move || vec![proc_at(42, "Foo", &exe, now), proc_at(43, "other", "/usr/bin/other", GoTime::zero())]);

    let p = f.plan(&app);
    assert_eq!((p.app.bundle_id.as_str(), p.app.helper_ids.join(",")), ("com.foo.app", "com.foo.app.helper".to_string()));
    f.must_item(&p, &app, kind::BUNDLE, reason::BUNDLE_ID, action::TRASH);
    f.must_item(&p, &support, kind::SUPPORT, reason::BUNDLE_ID, action::TRASH);
    f.must_item(&p, &helper_cache, kind::CACHE, reason::HELPER_OF_BUNDLE, action::TRASH);
    f.must_item(&p, &prefs, kind::PREFERENCES, reason::BUNDLE_ID, action::TRASH);
    f.must_item(&p, &by_host, kind::PREFERENCES, reason::BUNDLE_ID, action::TRASH);
    f.must_item(&p, &container, kind::CONTAINER, reason::BUNDLE_ID, action::TRASH);
    f.must_item(&p, &saved, kind::SAVED_STATE, reason::BUNDLE_ID, action::TRASH);
    f.must_item(&p, &cookies, kind::HTTP_STORAGE, reason::BUNDLE_ID, action::TRASH);
    let root = f.must_item(&p, &sys_support, kind::SUPPORT, reason::BUNDLE_ID, action::NEEDS_ROOT);
    assert!(root.owner_uid == 0 && !root.removable_by_user && root.command.starts_with("sudo mv -n -- '"), "{root:?}");
    for u in &unrelated {
        f.must_not_item(&p, u);
    }
    assert_eq!(p.processes.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![42]);
}

#[test]
fn plan_launchd_by_program_and_label() {
    let f = Fx::new();
    let priv_exe = "<key>SMPrivilegedExecutables</key><dict><key>com.foo.app.privhelper</key><string>identifier x</string></dict>";
    let app = f.app(&f.apps, "Foo", "com.foo.app", priv_exe);
    f.helper(&app, "Library/LoginItems", "Foo Login.app", "com.foo.app.login");
    let agents = f.user_path(&["LaunchAgents"]);
    let by_program = f.launchd(&format!("{agents}/whatever.plist"), "com.vendor.updater", &format!("{app}/Contents/MacOS/Foo"), "");
    let by_label = f.launchd(&format!("{agents}/com.foo.app.login.plist"), "com.foo.app.login", "/usr/bin/true", "");
    let same_prefix = f.launchd(&format!("{agents}/com.foo.other.plist"), "com.foo.other", "/opt/foo/other", "");
    let other_app = f.launchd(&format!("{agents}/com.bar.plist"), "com.bar", "/Applications/Foo Pro.app/Contents/MacOS/x", "");
    let helper_tool = f.write(&format!("{}/PrivilegedHelperTools/com.foo.app.privhelper", f.sys_lib), "bin");
    let daemon =
        f.launchd(&format!("{}/LaunchDaemons/com.foo.app.privhelper.plist", f.sys_lib), "com.foo.app.privhelper", &helper_tool, "");
    let associated = f.launchd(
        &format!("{}/LaunchDaemons/com.foo.app.daemon.plist", f.sys_lib),
        "com.foo.app.daemon",
        "/usr/local/bin/food",
        "<key>AssociatedBundleIdentifiers</key><array><string>com.foo.app</string></array>",
    );
    let p = f.plan(&app);
    f.must_item(&p, &by_program, kind::LAUNCH_AGENT, reason::LAUNCHD_PROGRAM, action::TRASH);
    f.must_item(&p, &by_label, kind::LAUNCH_AGENT, reason::HELPER_OF_BUNDLE, action::TRASH);
    f.must_not_item(&p, &same_prefix);
    f.must_not_item(&p, &other_app);
    let d = f.must_item(&p, &daemon, kind::LAUNCH_DAEMON, reason::HELPER_OF_BUNDLE, action::NEEDS_ROOT);
    assert!(d.command.contains("sudo launchctl bootout system/'com.foo.app.privhelper'"), "{}", d.command);
    f.must_item(&p, &helper_tool, kind::PRIVILEGED_HELPER, reason::HELPER_OF_BUNDLE, action::NEEDS_ROOT);
    f.must_item(&p, &associated, kind::LAUNCH_DAEMON, reason::BUNDLE_ID, action::NEEDS_ROOT);
    assert_eq!(p.launchd_labels.join(","), "com.foo.app.daemon,com.foo.app.login,com.foo.app.privhelper,com.vendor.updater");
}

#[test]
fn plan_receipts_and_their_files() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let tool = f.write(&format!("{}/Foo/tool", f.sys_lib), "bin");
    let shared = f.write(&format!("{}/Shared/lib.dylib", f.sys_lib), "lib");
    let bom = f.write(&format!("{}/com.foo.pkg.bom", f.receipts), "bom");
    f.write(&format!("{}/com.foo.pkg.plist", f.receipts), "plist");
    let other_bom = f.write(&format!("{}/com.other.pkg.bom", f.receipts), "bom");
    f.runner.on(&format!("volume: /\npath: {app}\n\npkgid: com.foo.pkg\npkg-version: 1\n"), "", "pkgutil", &["--file-info", &app]);
    f.runner.on(&format!("package-id: com.foo.pkg\nvolume: {}/\nlocation: \n", f.root), "", "pkgutil", &["--pkg-info", "com.foo.pkg"]);
    let files = "Applications\nApplications/Foo.app\nApplications/Foo.app/Contents\nLibrary\nLibrary/Foo\nLibrary/Foo/tool\nLibrary/Shared/lib.dylib\n../etc/passwd\n";
    f.runner.on(files, "", "pkgutil", &["--files", "com.foo.pkg"]);
    f.runner.on("pkgid: com.foo.pkg\n", "", "pkgutil", &["--file-info", &tool]);
    f.runner.on("pkgid: com.foo.pkg\npkgid: com.other.pkg\n", "", "pkgutil", &["--file-info", &shared]);
    let p = f.plan(&app);
    assert_eq!(p.app.receipts, vec!["com.foo.pkg"]);
    let r = f.must_item(&p, &bom, kind::RECEIPT, reason::RECEIPT, action::NEEDS_ROOT);
    assert_eq!(r.command, "sudo pkgutil --forget 'com.foo.pkg'");
    let it = f.must_item(&p, &tool, kind::RECEIPT_FILE, reason::RECEIPT, action::REPORT_ONLY);
    assert!(it.command.starts_with("pkgutil --file-info '"), "{}", it.command);
    assert_eq!(item_at(&p, &format!("{}/com.foo.pkg.plist", f.receipts)).expect("plist").command, "", "pkgutil --forget repeated");
    assert!(f.must_item(&p, &shared, kind::RECEIPT_FILE, reason::RECEIPT, action::REPORT_ONLY).shared);
    f.must_not_item(&p, &format!("{}/Foo", f.sys_lib));
    f.must_not_item(&p, &f.sys_lib);
    f.must_not_item(&p, &other_bom);
}

#[test]
fn plan_receipt_not_listing_bundle_is_ignored() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let bom = f.write(&format!("{}/com.foo.pkg.bom", f.receipts), "bom");
    f.runner.on("pkgid: com.foo.pkg\n", "", "pkgutil", &["--file-info", &app]);
    f.runner.on(&format!("volume: {}/\nlocation: \n", f.root), "", "pkgutil", &["--pkg-info", "com.foo.pkg"]);
    f.runner.on("Applications/Other.app\n", "", "pkgutil", &["--files", "com.foo.pkg"]);
    f.must_not_item(&f.plan(&app), &bom);
}

#[test]
fn plan_group_containers_owned_vs_shared() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let other = f.app(&f.apps, "Bar", "com.foo.bar", "");
    f.signing(&app, "ABCDE12345", &["ABCDE12345.com.foo.app", "ABCDE12345.suite", "group.com.foo.app", "group.com.foo"]);
    f.signing(&other, "ABCDE12345", &["ABCDE12345.suite"]);
    let gc = |n: &str| f.mkdir(&f.user_path(&["Group Containers", n]));
    let owned = gc("ABCDE12345.com.foo.app");
    let suite = gc("ABCDE12345.suite");
    let unlisted = gc("ABCDE12345.unlisted");
    let ent = gc("group.com.foo.app");
    let vendor = gc("group.com.foo");
    let other_team = gc("ZZZZZ99999.com.foo.app");
    let p = f.plan(&app);
    assert_eq!(p.app.team_id, "ABCDE12345");
    f.must_item(&p, &owned, kind::GROUP_CONTAINER, reason::TEAM_ID, action::TRASH);
    f.must_item(&p, &ent, kind::GROUP_CONTAINER, reason::ENTITLEMENT_GROUP, action::TRASH);
    assert!(f.must_item(&p, &vendor, kind::GROUP_CONTAINER, reason::ENTITLEMENT_GROUP, action::REPORT_ONLY).shared);
    assert!(f.must_item(&p, &suite, kind::GROUP_CONTAINER, reason::TEAM_ID, action::REPORT_ONLY).shared);
    assert!(f.must_item(&p, &unlisted, kind::GROUP_CONTAINER, reason::TEAM_ID, action::REPORT_ONLY).shared);
    f.must_not_item(&p, &other_team);
}

#[test]
fn plan_name_match_is_low_confidence() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let by_name = f.mkdir(&f.user_path(&["Application Support", "Foo"]));
    let similar = f.mkdir(&f.user_path(&["Application Support", "Foo Pro"]));
    let p = f.plan(&app);
    assert_eq!(f.must_item(&p, &by_name, kind::SUPPORT, reason::NAME, action::REPORT_ONLY).confidence, CONFIDENCE_LOW);
    f.must_not_item(&p, &similar);
}

#[test]
fn plan_does_not_match_similarly_named_apps() {
    let f = Fx::new();
    let code = f.app(&f.apps, "Code", "com.example.code", "");
    let vscode = f.app(&f.apps, "Visual Studio Code", "com.microsoft.VSCode", "");
    // VS Code's CFBundleName is "Code", which claims the bare name.
    f.write(
        &format!("{vscode}/Contents/Info.plist"),
        &plist_xml(&[("CFBundleIdentifier", "com.microsoft.VSCode"), ("CFBundleName", "Code")], ""),
    );
    f.app(&f.apps, "Xcode", "com.apple.dt.Xcode", "");
    let leftovers = [
        f.mkdir(&f.user_path(&["Application Support", "Code"])),
        f.mkdir(&f.user_path(&["Application Support", "Xcode"])),
        f.mkdir(&f.user_path(&["Application Support", "Visual Studio Code"])),
        f.mkdir(&f.user_path(&["Caches", "com.microsoft.VSCode"])),
        f.mkdir(&f.user_path(&["Caches", "com.apple.dt.Xcode"])),
        f.mkdir(&f.user_path(&["Caches", "com.example.codesign"])),
    ];
    let p = f.plan(&code);
    for l in &leftovers {
        f.must_not_item(&p, l);
    }
    assert!(p.items.len() == 1 && p.items[0].kind == kind::BUNDLE, "{:?}", paths(&p));
}

#[test]
fn plan_refuses_system_app() {
    let f = Fx::new();
    let calc = f.app(&format!("{}/System/Applications", f.root), "Calculator", "com.apple.calculator", "");
    assert_eq!(f.try_plan(&calc).expect_err("system").kind, ErrorKind::SystemApp);
}

#[test]
fn plan_resolves_bundle_id() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    assert_eq!(f.plan("com.foo.app").app.path, app);
    assert_eq!(f.try_plan("com.missing.app").expect_err("missing").kind, ErrorKind::AppNotFound);
}

#[test]
fn plan_unsupported_off_darwin() {
    let mut f = Fx::new();
    f.os = OsKind::Linux;
    assert_eq!(f.try_plan("com.foo.app").expect_err("linux").kind, ErrorKind::Unsupported);
    let empty = plan_json::decode_plan(b"{}").expect("plan");
    let (_, err) = f.with_opts(|o| super::apply::apply(o, &empty, ApplyOptions::default()));
    assert_eq!(kind_of(&err), Some(ErrorKind::Unsupported));
}

#[test]
fn plan_symlink_item_is_the_link() {
    let f = Fx::new();
    let app = f.app(&f.apps, "Foo", "com.foo.app", "");
    let target = f.sized(&format!("{}/elsewhere/big", f.root), 1 << 16);
    let link = f.user_path(&["Caches", "com.foo.app"]);
    f.symlink(&gopath::dir(&target), &link);
    let it = f.must_item(&f.plan(&app), &link, kind::CACHE, reason::BUNDLE_ID, action::TRASH);
    assert!(it.symlink && it.size_bytes < 1 << 16, "{it:?}");
}

// ---- finder_metadata_test.go -------------------------------------------------------------------

const FINDER_DETRITUS: &str = "/x/App.app: resource fork, Finder information, or similar detritus not allowed\nIn subcomponent: /x/App.app/Contents/Frameworks/F.framework\n";

#[test]
fn read_team_id_finder_metadata() {
    use spectra_base::proc::{FakeRunner, match_exact, match_prefix};
    let strict = |code: i32, msg: &str| Output { exit_code: code, stderr: msg.into(), ..Output::default() };
    let both = format!("{FINDER_DETRITUS}/x/App.app: a sealed resource is missing\n");
    let cases = [
        ("detritus only, plain passes", strict(1, FINDER_DETRITUS), Output::default(), "ABCDE12345", 1),
        ("detritus only, plain fails", strict(1, FINDER_DETRITUS), strict(1, "invalid signature\n"), "", 1),
        (
            "other strict failure is not retried",
            strict(1, "invalid signature (code or signature have been modified)\n"),
            Output::default(),
            "",
            0,
        ),
        ("detritus plus other failure is not retried", strict(1, &both), Output::default(), "", 0),
    ];
    for (name, strict_out, plain, want, plain_n) in cases {
        let fake = FakeRunner::new();
        fake.on(match_exact("codesign", &["--verify", "--strict", "/x/App.app"]), strict_out);
        fake.on(match_exact("codesign", &["--verify", "/x/App.app"]), plain);
        let display = Output { stderr: b"Identifier=x\nTeamIdentifier=ABCDE12345\n".to_vec(), ..Output::default() };
        fake.on(match_prefix("codesign", &["-dv"]), display);
        assert_eq!(identity::read_team_id(&fake, "/x/App.app"), want, "{name}");
        let n = fake.calls().iter().filter(|c| c.name == "codesign" && c.args.join(" ") == "--verify /x/App.app").count();
        assert_eq!(n, plain_n, "{name}: plain verify runs");
    }
}

// ---- apply_test.go: TestShellQuote, TestSameSizeClass; review3: default roots -------------------

#[test]
fn shell_quote_and_size_class() {
    assert_eq!(matcher::shell_quote("/Library/It's Here"), r"'/Library/It'\''s Here'");
    for (a, b, want) in [(0, 4096, true), (10 << 20, 12 << 20, true), (10 << 20, 30 << 20, false), (4096, 3 << 20, false)] {
        assert_eq!(super::apply::same_size_class(a, b), want, "sameSizeClass({a},{b})");
    }
}

#[test]
fn default_system_app_roots_include_core_services() {
    let (runner, fs) = (FxRunner::default(), MemFs::new(UID, GID));
    let procs = Vec::new;
    let cwd = || None;
    let clock = FakeClock::new(jiff::Timestamp::UNIX_EPOCH);
    let sleeper = spectra_base::clock::FakeSleeper::new();
    let opts = Options {
        home: "/Users/x".into(),
        trash: String::new(),
        app_roots: None,
        user_library: String::new(),
        system_library: String::new(),
        receipts: String::new(),
        system_roots: None,
        system_app_roots: None,
        uid: 1,
        gids: Vec::new(),
        runner: &runner,
        fs: &fs,
        procs: &procs,
        clock: &clock,
        sleeper: &sleeper,
        cwd: &cwd,
        self_pid: 0,
        os: OsKind::Darwin,
    };
    let o = opts.resolved();
    for want in ["/System/Applications", "/System/Library/CoreServices", "/System/Library/CoreServices/Applications"] {
        assert!(identity::contains_fold(&o.system_app_roots, want), "{:?}", o.system_app_roots);
    }
    assert_eq!(o.trash, "/Users/x/.Trash");
    assert_eq!(o.app_roots, vec!["/Applications", "/Applications/Utilities", "/Users/x/Applications"]);
}
