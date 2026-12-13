//! Ports of `internal/startup/*_test.go`: parsers, listing, BTM store decoding, owner
//! attribution, changes and refusals, the oversize-plist label scan and the exported helpers,
//! over an in-memory tree and a launchd model that keeps disabled and loaded state.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::proc::{Output, RunError};

use super::btm::parse_dump_btm;
use super::btmstore::{
    WELL_KNOWN_UUID_PREFIX, btm_disposition, btm_type_name, btm_uid, check_bplist, decode_btm_store, decode_btm_store_within,
    parse_generated_uid,
};
use super::launchctl::{parse_domain_services, parse_print_disabled};
use super::plistlabel::{ScanError, scan_plist_label};
use super::*;
use crate::testfs::MemFs;

const TEST_UID: i64 = 501;
const TEST_USER_UUID: &str = "11111111-2222-3333-4444-555555555501";
const OTHER_USER_UUID: &str = "11111111-2222-3333-4444-555555555502";
const GUI: &str = "gui/501";
const DUMPBTM: &str = include_str!("../../testdata/startup/dumpbtm.txt");

fn nobody_uuid() -> String {
    format!("{WELL_KNOWN_UUID_PREFIX}FFFFFFFE")
}

/// Go's `fakeLaunchd`: launchd's disabled and loaded state per domain, so a change followed by a
/// re-read sees the new state; codesign answers with a fixed team id and sfltool with a fixture.
#[derive(Default)]
struct FakeLaunchd {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    calls: Vec<(String, Vec<String>)>,
    disabled: BTreeMap<String, BTreeMap<String, bool>>,
    loaded: BTreeMap<String, BTreeMap<String, ServiceState>>,
    plists: HashMap<String, String>,
    btm: String,
    fail: HashMap<String, bool>,
    result: HashMap<String, Output>,
    keep_loaded: bool,
}

impl FakeLaunchd {
    fn new() -> FakeLaunchd {
        let f = FakeLaunchd::default();
        {
            let mut s = f.lock();
            for d in [GUI, "system"] {
                s.disabled.insert(d.into(), BTreeMap::new());
                s.loaded.insert(d.into(), BTreeMap::new());
            }
        }
        f
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn load(&self, domain: &str, label: &str, pid: i64, last_exit: &str) {
        self.lock().loaded.entry(domain.into()).or_default().insert(label.into(), ServiceState { pid, last_exit: last_exit.into() });
    }

    fn set_disabled(&self, domain: &str, label: &str, d: bool) {
        self.lock().disabled.entry(domain.into()).or_default().insert(label.into(), d);
    }

    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.lock().calls.clone()
    }

    fn launchctl(s: &mut State, args: &[String]) -> Output {
        let ok = |stdout: String| Output { stdout: stdout.into_bytes(), ..Output::default() };
        if args.is_empty() {
            return Output { exit_code: 64, ..Output::default() };
        }
        if s.fail.get(&args[0]).copied().unwrap_or(false) {
            return Output { exit_code: 5, stderr: b"Input/output error".to_vec(), ..Output::default() };
        }
        let split = |t: &str| t.rsplit_once('/').map(|(d, l)| (d.to_string(), l.to_string())).unwrap_or_default();
        match args[0].as_str() {
            "print-disabled" => {
                let mut b = String::from("disabled services = {\n");
                for (label, d) in s.disabled.get(&args[1]).into_iter().flatten() {
                    b.push_str(&format!("\t\t\"{label}\" => {}\n", if *d { "disabled" } else { "enabled" }));
                }
                b.push_str("}\n");
                return ok(b);
            }
            "print" => {
                let mut b = format!("{} = {{\n\ttype = login\n\tservices = {{\n", args[1]);
                for (label, st) in s.loaded.get(&args[1]).into_iter().flatten() {
                    let exit = if st.last_exit.is_empty() { "-" } else { st.last_exit.as_str() };
                    b.push_str(&format!("\t\t{:>8} {exit:>6} \t{label}\n", st.pid));
                }
                b.push_str("\t}\n\n\tdisabled services = {\n\t}\n}\n");
                return ok(b);
            }
            "disable" | "enable" => {
                let (d, l) = split(&args[1]);
                s.disabled.entry(d).or_default().insert(l, args[0] == "disable");
            }
            "bootout" => {
                let (d, l) = split(&args[1]);
                if !s.keep_loaded {
                    s.loaded.entry(d).or_default().remove(&l);
                }
            }
            "bootstrap" => {
                let label =
                    s.plists.get(&args[2]).cloned().unwrap_or_else(|| gopath::base(&args[2]).trim_end_matches(".plist").to_string());
                s.loaded.entry(args[1].clone()).or_default().insert(label, ServiceState { pid: 4242, last_exit: String::new() });
            }
            _ => {}
        }
        s.result.get(&args[0]).cloned().unwrap_or_default()
    }
}

impl Runner for FakeLaunchd {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        let mut s = self.lock();
        s.calls.push((cmd.name.clone(), cmd.args.clone()));
        match cmd.name.as_str() {
            "codesign" => Ok(Output {
                stderr: b"Authority=Developer ID Application: Example (TEAM123456)\nTeamIdentifier=TEAM123456\n".to_vec(),
                ..Output::default()
            }),
            SFLTOOL => Ok(Output { stdout: s.btm.clone().into_bytes(), ..Output::default() }),
            LAUNCHCTL => Ok(FakeLaunchd::launchctl(&mut s, &cmd.args)),
            _ => Err(RunError::Unmatched { cmd: cmd.display() }),
        }
    }
}

/// Every launchctl verb that changes launchd state.
const MUTATING: &[&str] = &[
    "disable",
    "enable",
    "bootout",
    "bootstrap",
    "load",
    "unload",
    "remove",
    "kickstart",
    "kill",
    "submit",
    "start",
    "stop",
    "setenv",
    "unsetenv",
    "config",
];

fn mutating_calls(calls: &[(String, Vec<String>)]) -> Vec<String> {
    let mut out = Vec::new();
    for (name, args) in calls {
        if name == LAUNCHCTL && args.first().is_some_and(|a| MUTATING.contains(&a.as_str())) {
            out.push(args.join(" "));
        }
        if name == SFLTOOL && args.first().map(String::as_str) != Some("dumpbtm") {
            out.push(format!("sfltool {}", args.join(" ")));
        }
    }
    out
}

/// Go's `tree`: the fixture layout, with the launchd model and identity.
struct Tree {
    fs: Arc<MemFs>,
    f: Arc<FakeLaunchd>,
    accounts: FixedAccounts,
    env: MapEnv,
    clock: FakeClock,
    opts: Options,
}

const HOME: &str = "/root/home";
const USER_AGENTS: &str = "/root/home/Library/LaunchAgents";
const LIB_AGENTS: &str = "/root/Library/LaunchAgents";
const LIB_DAEMONS: &str = "/root/Library/LaunchDaemons";
const APPS: &str = "/root/Applications";
const BTM_DIR: &str = "/root/btm";

impl Tree {
    fn new() -> Tree {
        let fs = Arc::new(MemFs::new());
        for d in [USER_AGENTS, LIB_AGENTS, LIB_DAEMONS, APPS] {
            fs.dir(d);
        }
        let mut accounts = FixedAccounts { euid: TEST_UID, file_uid: Some(0), ..FixedAccounts::default() };
        accounts.homes.insert(TEST_UID, HOME.into());
        accounts.homes.insert(0, "/var/root".into());
        accounts.users.insert(0, "tester".into());
        accounts.uuids.insert(TEST_UID, TEST_USER_UUID.into());
        let opts = Options {
            plist_dirs: Some(vec![
                PlistDir { path: USER_AGENTS.into(), scope: Scope::User, kind: KIND_LAUNCH_AGENT, apple: false },
                PlistDir { path: LIB_AGENTS.into(), scope: Scope::System, kind: KIND_LAUNCH_AGENT, apple: false },
                PlistDir { path: LIB_DAEMONS.into(), scope: Scope::System, kind: KIND_LAUNCH_DAEMON, apple: false },
            ]),
            app_dirs: Some(vec![APPS.into()]),
            btm_store_dir: BTM_DIR.into(),
            ..Options::default()
        };
        let clock = FakeClock::new(jiff::Timestamp::from_second(1_700_000_000).expect("time"));
        Tree { fs, f: Arc::new(FakeLaunchd::new()), accounts, env: MapEnv::default(), clock, opts }
    }

    /// Runs as root under `sudo` from uid 501.
    fn sudo(&mut self) {
        self.accounts.euid = 0;
        self.env = MapEnv::new([("SUDO_UID", "501")]);
    }

    fn deps(&self) -> Deps<'_> {
        Deps {
            os: Kind::Darwin,
            fs: Arc::clone(&self.fs) as Arc<dyn Fs>,
            runner: Arc::clone(&self.f) as Arc<dyn Runner>,
            env: &self.env,
            clock: &self.clock,
            accounts: &self.accounts,
        }
    }

    fn list(&self) -> Report {
        list(&self.deps(), &self.opts).expect("darwin")
    }

    fn disable(&self, label: &str, scope: &str) -> (ChangeResult, Option<String>) {
        disable(&self.deps(), &self.opts, label, scope)
    }

    fn enable(&self, label: &str, scope: &str) -> (ChangeResult, Option<String>) {
        enable(&self.deps(), &self.opts, label, scope)
    }

    /// Go's `writeJob`: a launchd plist whose body is the given dict entries.
    fn job(&self, dir: &str, label: &str, entries: &str) -> String {
        let path = format!("{dir}/{label}.plist");
        self.fs.file(
            &path,
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>Label</key><string>{label}</string>{entries}</dict></plist>"),
        );
        path
    }

    /// Go's `writeApp`.
    fn app(&self, dir: &str, name: &str, bundle_id: &str) -> String {
        let app = format!("{dir}/{name}.app");
        self.fs.file(
            &format!("{app}/Contents/Info.plist"),
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n<key>CFBundleIdentifier</key><string>{bundle_id}</string>\n<key>CFBundleExecutable</key><string>{name}</string>\n</dict></plist>"),
        );
        self.fs.file(&format!("{app}/Contents/MacOS/{name}"), "not a real binary");
        app
    }
}

fn by_label(items: &[Item]) -> HashMap<String, Item> {
    items.iter().map(|it| (it.label.clone(), it.clone())).collect()
}

fn labels(items: &[Item]) -> Vec<String> {
    let mut out: Vec<String> = items.iter().map(|i| i.label.clone()).collect();
    out.sort();
    out
}

fn source<'a>(rep: &'a Report, name: &str) -> Option<&'a SourceStatus> {
    rep.sources.iter().find(|s| s.name == name)
}

// Go: TestParsePrintDisabled.
#[test]
fn parse_print_disabled_reads_both_forms() {
    let out = "\n\tdisabled services = {\n\t\t\"com.example.helper\" => enabled\n\t\t\"com.apple.example.agent\" => disabled\n\t\t\"com.example.old-off\" => true\n\t\t\"com.example.old-on\" => false\n\t\t\"com.example.weird\" => maybe\n\t\tnot a line\n\t}\n\tlogin item associations = {\n\t}\n";
    let got = parse_print_disabled(out.as_bytes());
    let want: HashMap<String, bool> =
        [("com.example.helper", false), ("com.apple.example.agent", true), ("com.example.old-off", true), ("com.example.old-on", false)]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
    assert_eq!(got, want);
}

// Go: TestParseDomainServices.
#[test]
fn parse_domain_services_reads_the_services_table() {
    let out = "gui/501 = {\n\ttype = login\n\tenvironment = {\n\t\tSSH_AUTH_SOCK => /var/run/x\n\t}\n\n\tservices = {\n\t\t    1160      - \tapplication.com.example.notes.1000000001.1000000002\n\t\t       0      0 \tcom.example.chat.ShipIt\n\t\t       0     78 \tcom.example.failed\n\t}\n\n\tdisabled services = {\n\t\t\"com.apple.example.daemon\" => disabled\n\t}\n}";
    let got = parse_domain_services(out.as_bytes());
    assert_eq!(got.len(), 3);
    assert_eq!(got["application.com.example.notes.1000000001.1000000002"], ServiceState { pid: 1160, last_exit: String::new() });
    assert_eq!(got["com.example.chat.ShipIt"], ServiceState { pid: 0, last_exit: "0".into() });
    assert_eq!(got["com.example.failed"], ServiceState { pid: 0, last_exit: "78".into() });
}

// Go: TestParseDumpBTMFixture.
#[test]
#[allow(clippy::cognitive_complexity)] // one assertion per fixture record, as in Go
fn parse_dump_btm_fixture() {
    let items = parse_dump_btm(DUMPBTM.as_bytes());
    assert!(items.iter().all(|i| i.btm.kind != "developer"), "developer item kept");
    let ids: HashMap<String, BtmItem> = items.iter().map(|i| (i.btm.identifier.clone(), i.clone())).collect();
    let vpnd = &ids["16.com.example.vpnd"];
    assert_eq!((vpnd.btm.uid, vpnd.btm.kind.as_str(), vpnd.btm.team_id.as_str()), (-2, "legacy daemon", "BCDEF23456"));
    assert_eq!(vpnd.btm.executable_path, "/Library/PrivilegedHelperTools/com.example.vpnd");
    assert_eq!(vpnd.plist_path(), "/Library/LaunchDaemons/com.example.vpnd.plist");
    assert_eq!(vpnd.btm.assoc_bundle_ids, vec!["com.example.vpn"]);
    assert_eq!(vpnd.btm.disposition, vec!["enabled", "allowed", "notified"]);
    assert_eq!((vpnd.label().as_str(), vpnd.scope()), ("com.example.vpnd", Scope::System));
    let mut helper = ids["8.com.example.chat.helper"].clone();
    assert_eq!((helper.btm.uid, helper.btm.kind.as_str()), (501, "agent"));
    assert_eq!(helper.btm.url, "Contents/Library/LaunchAgents/com.example.chat.helper.plist");
    helper.resolve(&ids);
    assert_eq!(helper.btm.executable_path, "/Applications/Example Chat Classic.app/Contents/Resources/ExampleChatHelper");
    assert_eq!(helper.plist_path(), "/Applications/Example Chat Classic.app/Contents/Library/LaunchAgents/com.example.chat.helper.plist");
    assert_eq!(ids["2.com.example.notes"].name, "Example Notes");
    assert!(!ids["2.com.example.notes"].starts_at_login(), "disabled parent app should not start at login");
    assert!(ids["2.com.example.clipboard"].starts_at_login());
    for id in ["2048.com.example.studio.QuickLook", "4096.com.example.studio.Spotlight", "8192.com.example.studio.DockTile"] {
        assert!(ids.get(id).is_some_and(|i| !i.starts_at_login()), "{id}");
    }
    assert!(!ids.contains_key("Unknown Developer"));
    assert_eq!(ids["2.com.example.meet"].btm.developer_name, "", "(null) parses as empty");
    assert_eq!(ids["8.com.example.otheruser"].btm.uid, 502);
}

// Go: TestParseDumpBTMIgnoresGarbage.
#[test]
fn parse_dump_btm_ignores_garbage() {
    assert!(parse_dump_btm(b"sfltool: something\n#1:\nno colon here\n").is_empty());
    assert!(parse_dump_btm(b"").is_empty());
}

// Go: TestParseDumpBTMKeepsFlags.
#[test]
fn parse_dump_btm_keeps_flags() {
    let flags: HashMap<String, Option<Vec<String>>> =
        parse_dump_btm(DUMPBTM.as_bytes()).into_iter().map(|r| (r.btm.identifier, r.flags)).collect();
    assert_eq!(flags["16.com.example.vpnd"].as_ref().map(|f| f.join(",")), Some("legacy,curated".into()));
    assert_eq!(flags["2.com.example.meet"], Some(Vec::new()), "an empty Flags line is an empty list");
    let missing = parse_dump_btm(b"Records for UID 0 : x\n #1:\n Identifier: 16.com.example.x\n Type: legacy daemon\n");
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].flags, None);
}

// Go: TestListPlistsTriggersAndState.
#[test]
#[allow(clippy::cognitive_complexity)] // one assertion per fixture job, as in Go
fn list_plists_triggers_and_state() {
    let mut t = Tree::new();
    t.job(
        USER_AGENTS,
        "com.example.args",
        "<key>ProgramArguments</key><array><string>/opt/bin/tool</string><string>--serve</string></array><key>RunAtLoad</key><true/>",
    );
    t.job(USER_AGENTS, "com.example.keep", "<key>Program</key><string>/opt/bin/keep</string><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>RunAtLoad</key><true/>");
    t.job(
        USER_AGENTS,
        "com.example.interval",
        "<key>Program</key><string>/opt/bin/i</string><key>StartInterval</key><integer>3600</integer>",
    );
    t.job(
        USER_AGENTS,
        "com.example.cal",
        "<key>Program</key><string>/opt/bin/c</string><key>StartCalendarInterval</key><dict><key>Hour</key><integer>3</integer></dict>",
    );
    t.job(USER_AGENTS, "com.example.demand", "<key>Program</key><string>/opt/bin/d</string><key>Disabled</key><true/>");
    t.job(LIB_DAEMONS, "com.example.daemon", "<key>Program</key><string>/opt/bin/daemon</string><key>RunAtLoad</key><true/>");
    t.fs.file(&format!("{USER_AGENTS}/broken.plist"), "<plist><dict><key>Label");
    t.fs.file(&format!("{USER_AGENTS}/nolabel.plist"), r#"<?xml version="1.0"?><plist version="1.0"><dict/></plist>"#);
    t.fs.file(&format!("{USER_AGENTS}/README.txt"), "ignored");
    t.f.set_disabled(GUI, "com.example.interval", true);
    t.f.set_disabled(GUI, "com.example.demand", false);
    t.f.load(GUI, "com.example.args", 77, "");
    t.f.load(GUI, "com.example.keep", 0, "1");
    t.f.load("system", "com.example.daemon", 9, "");
    let rep = t.list();
    let got = by_label(&rep.items);
    assert_eq!(rep.items.len(), 6, "{:?}", labels(&rep.items));
    let args = &got["com.example.args"];
    assert_eq!(args.program, "/opt/bin/tool");
    assert_eq!(args.program_arguments, vec!["/opt/bin/tool", "--serve"]);
    assert!(args.trigger == TRIGGER_LOGIN && args.running && args.pid == 77 && args.scope == Scope::User);
    assert!(args.domain == GUI && args.plist_owner == "tester" && args.kind == KIND_LAUNCH_AGENT, "{args:?}");
    let k = &got["com.example.keep"];
    assert_eq!(k.triggers, vec![TRIGGER_KEEP_ALIVE, TRIGGER_LOGIN]);
    assert!(k.loaded && !k.running && k.last_exit == "1");
    let i = &got["com.example.interval"];
    assert!(i.trigger == TRIGGER_INTERVAL && i.disabled && i.disabled_by == "launchctl override" && !i.loaded);
    assert_eq!(got["com.example.cal"].trigger, TRIGGER_CALENDAR);
    assert!(
        got["com.example.demand"].trigger == TRIGGER_ON_DEMAND && !got["com.example.demand"].disabled,
        "the override beats the plist key"
    );
    let d = &got["com.example.daemon"];
    assert!(d.trigger == TRIGGER_BOOT && d.scope == Scope::System && d.domain == "system" && d.pid == 9 && d.kind == KIND_LAUNCH_DAEMON);
    assert_eq!(rep.errors.len(), 2, "{:?}", rep.errors);
    assert!(rep.errors.iter().all(|e| e.path.ends_with("broken.plist") || e.path.ends_with("nolabel.plist")));
    assert_eq!(source(&rep, SOURCE_BTM).map(|s| s.status.as_str()), Some(STATUS_NEEDS_ROOT));
    assert!(t.f.calls().iter().all(|(n, _)| n != SFLTOOL), "sfltool must not run without root");

    t.opts.scope = "user".into();
    assert!(t.list().items.iter().all(|it| it.scope == Scope::User));
}

// Go: TestListSkipsAppleDirsUnlessIncluded.
#[test]
fn list_skips_apple_dirs_unless_included() {
    let mut t = Tree::new();
    let sys = "/root/System/Library/LaunchAgents";
    t.job(sys, "com.apple.thing", "<key>RunAtLoad</key><true/>");
    t.opts.plist_dirs.as_mut().expect("dirs").push(PlistDir {
        path: sys.into(),
        scope: Scope::System,
        kind: KIND_LAUNCH_AGENT,
        apple: true,
    });
    assert!(t.list().items.is_empty());
    t.opts.include_apple = true;
    let rep = t.list();
    assert!(rep.items.len() == 1 && rep.items[0].apple, "{:?}", rep.items);
}

// Go: TestListShowsDuplicateLabelsAsSeparateRows.
#[test]
fn list_shows_duplicate_labels_as_separate_rows() {
    let t = Tree::new();
    let user = t.job(USER_AGENTS, "com.example.dup", "<key>Program</key><string>/opt/mine</string>");
    let global = t.job(LIB_AGENTS, "com.example.dup", "<key>Program</key><string>/opt/global</string>");
    let rep = t.list();
    assert_eq!(rep.items.len(), 2);
    for it in &rep.items {
        let other = if it.plist_path == global { &user } else { &global };
        assert_eq!(it.domain, GUI);
        assert_eq!(&it.duplicate_of, &vec![other.clone()]);
    }
}

// Go: TestListMergesBTMWithoutDuplicates.
#[test]
fn list_merges_btm_without_duplicates() {
    let mut t = Tree::new();
    t.job(
        USER_AGENTS,
        "com.example.toolbox",
        "<key>Program</key><string>/Applications/Example Toolbox.app/Contents/MacOS/example-toolbox</string><key>RunAtLoad</key><true/>",
    );
    t.job(
        LIB_AGENTS,
        "com.example.meet.updater",
        "<key>Program</key><string>/opt/meet</string><key>StartInterval</key><integer>60</integer>",
    );
    t.f.lock().btm = DUMPBTM.into();
    t.f.load(GUI, "com.example.notes.launcher", 31, "");
    t.f.set_disabled(GUI, "com.example.notes.launcher", true);
    t.sudo();
    let rep = t.list();
    assert_eq!(rep.uid, 501, "SUDO_UID");
    let want = [
        "ABCDE12345.com.example.notes.browser-helper",
        "com.example.autoupdate",
        "com.example.chat.helper",
        "com.example.clipboard",
        "com.example.meet.daemon",
        "com.example.meet.updater",
        "com.example.meet.updater.login.check",
        "com.example.notes.launcher",
        "com.example.toolbox",
        "com.example.vpnd",
    ];
    assert_eq!(labels(&rep.items), want);
    let got = by_label(&rep.items);
    let tb = &got["com.example.toolbox"];
    assert!(
        tb.kind == KIND_LAUNCH_AGENT && tb.btm.is_some() && tb.sources[..2] == [SOURCE_PLIST, SOURCE_BTM] && tb.name == "Example Toolbox"
    );
    assert!(tb.owner.as_ref().is_some_and(|o| !o.team_id.is_empty()), "{:?}", tb.owner);
    let l = &got["com.example.notes.launcher"];
    assert!(l.kind == KIND_LOGIN_ITEM && l.plist_path.is_empty() && !l.disabled && l.running && l.pid == 31, "{l:?}");
    let o = l.owner.as_ref().expect("owner");
    assert_eq!((o.app.as_str(), o.team_id.as_str(), o.via.as_str()), ("Example Notes", "ABCDE12345", "btm"));
    let d = &got["com.example.vpnd"];
    assert!(d.scope == Scope::System && d.domain == "system" && d.trigger == TRIGGER_BOOT);
    let o = d.owner.as_ref().expect("vpnd owner");
    assert_eq!((o.team_id.as_str(), o.developer.as_str()), ("BCDEF23456", "Example Network Ltd"));
    let o = got["com.example.meet.daemon"].owner.as_ref().expect("meet owner");
    assert_eq!((o.app.as_str(), o.developer.as_str()), ("Example Meet", "Example Meet Inc."));
    let a = &got["com.example.clipboard"];
    assert_eq!(a.program, "/Applications/Example Clipboard 2.app");
    assert_eq!(a.owner.as_ref().map(|o| o.bundle_path.as_str()), Some("/Applications/Example Clipboard 2.app"));
    assert_eq!(source(&rep, SOURCE_BTM).map(|s| s.status.as_str()), Some(STATUS_OK));
}

// Go: TestListBTMSkipsOtherUsers.
#[test]
fn list_btm_skips_other_users() {
    let mut t = Tree::new();
    t.f.lock().btm = " Records for UID 502 : X\n #1:\n                 Name: theirs\n                 Type: legacy agent (0x10008)\n          Disposition: [enabled, allowed, notified] (0xb)\n           Identifier: 8.com.example.theirs\n Records for UID 501 : Y\n #1:\n                 Name: mine\n                 Type: legacy agent (0x10008)\n          Disposition: [disabled, allowed, notified] (0xa)\n           Identifier: 8.com.example.mine\n".into();
    t.sudo();
    let rep = t.list();
    assert_eq!(rep.items.len(), 1);
    let it = &rep.items[0];
    assert!(it.label == "com.example.mine" && it.disabled && it.disabled_by == "btm disposition", "{it:?}");
}

// Go: TestOwnerAttribution.
#[test]
fn owner_attribution() {
    let t = Tree::new();
    let app = t.app(APPS, "Widget", "com.example.widget");
    t.app(APPS, "WidgetPro", "com.example.widget.pro");
    t.app(&format!("{APPS}/Vendor"), "Other", "com.other.app");
    t.job(USER_AGENTS, "com.example.inbundle", &format!("<key>Program</key><string>{app}/Contents/MacOS/Widget</string>"));
    t.job(USER_AGENTS, "com.example.widget.pro.helper", "<key>Program</key><string>/opt/helper</string>");
    t.job(USER_AGENTS, "com.example.widget", "<key>Program</key><string>/opt/w</string>");
    t.job(
        USER_AGENTS,
        "net.assoc.job",
        "<key>Program</key><string>/opt/a</string><key>AssociatedBundleIdentifiers</key><array><string>com.other.app</string></array>",
    );
    t.job(USER_AGENTS, "org.nobody.job", "<key>Program</key><string>/opt/n</string>");
    let got = by_label(&t.list().items);
    for (label, app, via) in [
        ("com.example.inbundle", "Widget", "program_in_bundle"),
        ("com.example.widget.pro.helper", "WidgetPro", "bundle_id_prefix"),
        ("com.example.widget", "Widget", "bundle_id_prefix"),
        ("net.assoc.job", "Other", "associated_bundle_identifier"),
    ] {
        let o = got[label].owner.as_ref().unwrap_or_else(|| panic!("{label}: no owner"));
        assert_eq!((o.app.as_str(), o.via.as_str(), o.team_id.as_str()), (app, via, "TEAM123456"), "{label}");
    }
    assert!(got["org.nobody.job"].owner.is_none());
}

// Go: TestListRunsNoMutatingCommand.
#[test]
fn list_runs_no_mutating_command() {
    let mut t = Tree::new();
    t.app(APPS, "Widget", "com.example.widget");
    t.job(USER_AGENTS, "com.example.widget.agent", "<key>Program</key><string>/opt/w</string><key>RunAtLoad</key><true/>");
    t.job(LIB_DAEMONS, "com.example.d", "<key>Program</key><string>/opt/d</string>");
    t.f.lock().btm = DUMPBTM.into();
    t.opts.include_apple = true;
    t.list();
    t.sudo();
    t.list();
    assert!(mutating_calls(&t.f.calls()).is_empty(), "{:?}", mutating_calls(&t.f.calls()));
}

// Go: TestListUnsupportedOffDarwin. On Linux systemd answers instead (`systemd` tests); launchd is
// never asked.
#[test]
fn linux_never_asks_launchd() {
    let t = Tree::new();
    let deps = Deps { os: Kind::Linux, ..t.deps() };
    let _ = list(&deps, &t.opts);
    let _ = disable(&deps, &t.opts, "x", "");
    let calls = t.f.calls();
    assert!(calls.iter().all(|(name, _)| name == "systemctl"), "{calls:?}");
}

// Go: TestReportJSONShape.
#[test]
fn report_json_shape() {
    let t = Tree::new();
    t.job(USER_AGENTS, "com.example.j", "<key>Program</key><string>/opt/j</string><key>RunAtLoad</key><true/>");
    let v: serde_json::Value = serde_json::from_slice(&gojson::to_vec(&t.list()).expect("json")).expect("parse");
    for k in ["uid", "items", "sources", "collected_at"] {
        assert!(v.get(k).is_some(), "report JSON missing {k}");
    }
    let item = &v["items"][0];
    for k in
        ["label", "kind", "scope", "domain", "plist_path", "program", "trigger", "triggers", "disabled", "loaded", "running", "sources"]
    {
        assert!(item.get(k).is_some(), "item JSON missing {k}");
    }
    assert!(item.get("assoc").is_none());
}

// ---- BTM store (Go: btmstore_test.go) ----------------------------------------------------------

/// Go's `archive`: an NSKeyedArchiver binary plist laid out the way Foundation writes one.
struct Archive {
    objects: Vec<::plist::Value>,
    classes: HashMap<String, u64>,
}

type PDict = ::plist::Dictionary;

fn uid(u: u64) -> ::plist::Value {
    ::plist::Value::Uid(::plist::Uid::new(u))
}

#[derive(Default, Clone)]
struct Rec {
    name: &'static str,
    dev: &'static str,
    team: &'static str,
    id: &'static str,
    url: &'static str,
    base: &'static str,
    exe: &'static str,
    bundle: &'static str,
    parent: &'static str,
    typ: i64,
    disp: i64,
    assoc: Option<Vec<&'static str>>,
}

impl Archive {
    fn new() -> Archive {
        Archive { objects: vec![::plist::Value::String("$null".into())], classes: HashMap::new() }
    }

    fn add(&mut self, v: ::plist::Value) -> u64 {
        self.objects.push(v);
        (self.objects.len() - 1) as u64
    }

    fn class(&mut self, name: &str) -> u64 {
        if let Some(&u) = self.classes.get(name) {
            return u;
        }
        let mut d = PDict::new();
        d.insert("$classname".into(), name.into());
        d.insert("$classes".into(), ::plist::Value::Array(vec![name.into(), "NSObject".into()]));
        let u = self.add(d.into());
        self.classes.insert(name.into(), u);
        u
    }

    fn obj(&mut self, class: &str, mut fields: PDict) -> u64 {
        fields.insert("$class".into(), uid(self.class(class)));
        self.add(fields.into())
    }

    fn str(&mut self, s: &str) -> u64 {
        if s.is_empty() { 0 } else { self.add(s.into()) }
    }

    fn array(&mut self, class: &str, refs: &[u64]) -> u64 {
        let mut d = PDict::new();
        d.insert("NS.objects".into(), ::plist::Value::Array(refs.iter().map(|&r| uid(r)).collect()));
        self.obj(class, d)
    }

    fn dict(&mut self, keys: &[u64], vals: &[u64]) -> u64 {
        let mut d = PDict::new();
        d.insert("NS.keys".into(), ::plist::Value::Array(keys.iter().map(|&r| uid(r)).collect()));
        d.insert("NS.objects".into(), ::plist::Value::Array(vals.iter().map(|&r| uid(r)).collect()));
        self.obj("NSMutableDictionary", d)
    }

    fn url(&mut self, rel: &str, base: &str) -> u64 {
        if rel.is_empty() {
            return 0;
        }
        let b = if base.is_empty() { 0 } else { self.url(base, "") };
        let mut d = PDict::new();
        d.insert("NS.base".into(), uid(b));
        let r = self.str(rel);
        d.insert("NS.relative".into(), uid(r));
        self.obj("NSURL", d)
    }

    fn record(&mut self, r: &Rec) -> u64 {
        let assoc = match &r.assoc {
            Some(a) => {
                let refs: Vec<u64> = a.iter().map(|s| self.str(s)).collect();
                self.array("NSArray", &refs)
            }
            None => 0,
        };
        let mut d = PDict::new();
        for (k, v) in [
            ("name", r.name),
            ("developerName", r.dev),
            ("teamIdentifier", r.team),
            ("identifier", r.id),
            ("executablePath", r.exe),
            ("bundleIdentifier", r.bundle),
            ("container", r.parent),
        ] {
            let u = self.str(v);
            d.insert(k.into(), uid(u));
        }
        let u = self.url(r.url, r.base);
        d.insert("url".into(), uid(u));
        d.insert("type".into(), r.typ.into());
        d.insert("disposition".into(), r.disp.into());
        d.insert("flags".into(), 0i64.into());
        d.insert("associatedBundleIdentifiers".into(), uid(assoc));
        let items = self.array("NSArray", &[]);
        d.insert("items".into(), uid(items));
        self.obj("ItemRecord", d)
    }

    fn encode_root(self, top_version: i64, store: u64) -> Vec<u8> {
        let mut top = PDict::new();
        top.insert("version".into(), top_version.into());
        top.insert("store".into(), uid(store));
        let mut root = PDict::new();
        root.insert("$archiver".into(), "NSKeyedArchiver".into());
        root.insert("$version".into(), 100000i64.into());
        root.insert("$top".into(), top.into());
        root.insert("$objects".into(), ::plist::Value::Array(self.objects));
        let mut out = Vec::new();
        ::plist::Value::Dictionary(root).to_writer_binary(&mut out).expect("encode");
        out
    }

    fn encode(mut self, top_version: i64, users: &[(String, Vec<Rec>)]) -> Vec<u8> {
        let (mut ks, mut vs) = (Vec::new(), Vec::new());
        for (k, recs) in users {
            let refs: Vec<u64> = recs.iter().map(|r| self.record(r)).collect();
            ks.push(self.str(k));
            vs.push(self.array("NSMutableArray", &refs));
        }
        let items = self.dict(&ks, &vs);
        let settings = self.dict(&[], &[]);
        let mut store = PDict::new();
        store.insert("itemsByUserIdentifier".into(), uid(items));
        store.insert("userSettingsByUserIdentifier".into(), uid(settings));
        let store = self.obj("Storage", store);
        self.encode_root(top_version, store)
    }
}

/// Go's `fixtureStore`: testdata/dumpbtm.txt as store records.
fn fixture_store() -> Vec<u8> {
    const MEET: &str = "file:///Applications/Example%20Meet.app/";
    const NOTES: &str = "file:///Applications/Example%20Notes.app/";
    const CHAT: &str = "file:///Applications/Example%20Chat%20Classic.app/";
    const STD: &str = "file:///Applications/Example%20Studio.app/";
    let meet_exe = "/Applications/Example Meet.app/Contents/Library/LaunchAgents/ExampleMeetUpdater.app/Contents/MacOS/ExampleMeetUpdater";
    let r = Rec::default;
    let nobody = vec![
        Rec { name: "Example Network Ltd", dev: "Example Network Ltd", id: "Example Network Ltd", typ: 0x20, disp: 0x2, ..r() },
        Rec {
            name: "com.example.vpnd",
            dev: "Example Network Ltd",
            team: "BCDEF23456",
            typ: 0x10010,
            disp: 0xb,
            id: "16.com.example.vpnd",
            url: "file:///Library/LaunchDaemons/com.example.vpnd.plist",
            exe: "/Library/PrivilegedHelperTools/com.example.vpnd",
            assoc: Some(vec!["com.example.vpn"]),
            parent: "Example Network Ltd",
            ..r()
        },
        Rec {
            name: "Example Meet",
            team: "CDEFG34567",
            typ: 0x2,
            disp: 0x2,
            id: "2.com.example.meet",
            url: MEET,
            bundle: "com.example.meet",
            ..r()
        },
        Rec {
            name: "com.example.meet.daemon",
            dev: "Example Meet Inc.",
            team: "CDEFG34567",
            typ: 0x10010,
            disp: 0xb,
            id: "16.com.example.meet.daemon",
            url: "file:///Library/LaunchDaemons/com.example.meet.daemon.plist",
            exe: "/Library/PrivilegedHelperTools/com.example.meet.daemon",
            assoc: Some(vec!["com.example.meet"]),
            parent: "2.com.example.meet",
            ..r()
        },
    ];
    let user = vec![
        Rec { id: "Unknown Developer", typ: 0x20, disp: 0x2, ..r() },
        Rec {
            name: "example_autoupdate",
            typ: 0x10008,
            disp: 0xb,
            id: "8.com.example.autoupdate",
            url: "file:///Users/user/Library/LaunchAgents/com.example.autoupdate.plist",
            exe: "/Users/user/Library/Application Support/com.example.autoupdate/example_autoupdate",
            parent: "Unknown Developer",
            ..r()
        },
        Rec {
            name: "Example Notes",
            dev: "Example Software Inc.",
            team: "ABCDE12345",
            typ: 0x2,
            disp: 0x2,
            id: "2.com.example.notes",
            url: NOTES,
            bundle: "com.example.notes",
            ..r()
        },
        Rec {
            name: "Example Notes Browser Helper",
            dev: "Example Software Inc.",
            team: "ABCDE12345",
            typ: 0x4,
            disp: 0xb,
            id: "4.ABCDE12345.com.example.notes.browser-helper",
            url: "Contents/Library/LoginItems/Example%20Notes%20Browser%20Helper.app",
            base: NOTES,
            bundle: "ABCDE12345.com.example.notes.browser-helper",
            parent: "2.com.example.notes",
            ..r()
        },
        Rec {
            name: "Example Notes Launcher",
            dev: "Example Software Inc.",
            team: "ABCDE12345",
            typ: 0x4,
            disp: 0xb,
            id: "4.com.example.notes.launcher",
            url: "Contents/Library/LoginItems/Example%20Notes%20Launcher.app",
            base: NOTES,
            bundle: "com.example.notes.launcher",
            parent: "2.com.example.notes",
            ..r()
        },
        Rec {
            name: "Example Clipboard 2",
            team: "DEFGH45678",
            typ: 0x2,
            disp: 0xb,
            id: "2.com.example.clipboard",
            url: "file:///Applications/Example%20Clipboard%202.app/",
            bundle: "com.example.clipboard",
            ..r()
        },
        Rec {
            name: "Example Chat",
            dev: "Example Chat LLC",
            team: "EFGHI56789",
            typ: 0x2,
            disp: 0x2,
            id: "2.com.example.chat",
            url: CHAT,
            bundle: "com.example.chat",
            ..r()
        },
        Rec {
            name: "ExampleChatHelper",
            team: "EFGHI56789",
            typ: 0x8,
            disp: 0xb,
            id: "8.com.example.chat.helper",
            url: "Contents/Library/LaunchAgents/com.example.chat.helper.plist",
            base: CHAT,
            exe: "Contents/Resources/ExampleChatHelper",
            parent: "2.com.example.chat",
            ..r()
        },
        Rec {
            name: "Example Studio",
            team: "FGHIJ67890",
            typ: 0x2,
            disp: 0xa,
            id: "2.com.example.studio",
            url: STD,
            bundle: "com.example.studio",
            ..r()
        },
        Rec {
            name: "ExampleStudioQuickLook.appex",
            team: "FGHIJ67890",
            typ: 0x800,
            disp: 0x3,
            id: "2048.com.example.studio.QuickLook",
            url: "Contents/PlugIns/ExampleStudioQuickLook.appex",
            base: STD,
            bundle: "com.example.studio.QuickLook",
            parent: "2.com.example.studio",
            ..r()
        },
        Rec {
            name: "ExampleStudioSpotlight.appex",
            team: "FGHIJ67890",
            typ: 0x40,
            disp: 0x3,
            id: "4096.com.example.studio.Spotlight",
            url: "Contents/Library/Spotlight/ExampleStudioSpotlight.appex",
            base: STD,
            bundle: "com.example.studio.Spotlight",
            parent: "2.com.example.studio",
            ..r()
        },
        Rec {
            name: "ExampleStudioDockTile.plugin",
            team: "FGHIJ67890",
            typ: 0x80,
            disp: 0x3,
            id: "8192.com.example.studio.DockTile",
            url: "Contents/PlugIns/ExampleStudioDockTile.plugin",
            base: STD,
            bundle: "com.example.studio.DockTile",
            parent: "2.com.example.studio",
            ..r()
        },
        Rec { name: "Example Tools s.r.o.", dev: "Example Tools s.r.o.", id: "Example Tools s.r.o.", typ: 0x20, disp: 0x2, ..r() },
        Rec {
            name: "Example Toolbox",
            dev: "Example Tools s.r.o.",
            team: "GHIJK78901",
            typ: 0x10008,
            disp: 0xb,
            id: "8.com.example.toolbox",
            url: "file:///Users/user/Library/LaunchAgents/com.example.toolbox.plist",
            exe: "/Applications/Example Toolbox.app/Contents/MacOS/example-toolbox",
            parent: "Example Tools s.r.o.",
            ..r()
        },
        Rec {
            name: "Example Meet",
            team: "CDEFG34567",
            typ: 0x2,
            disp: 0xa,
            id: "2.com.example.meet",
            url: MEET,
            bundle: "com.example.meet",
            ..r()
        },
        Rec {
            name: "Example Meet Updater",
            dev: "Example Meet Inc.",
            team: "CDEFG34567",
            typ: 0x10008,
            disp: 0xb,
            id: "8.com.example.meet.updater.login.check",
            url: "file:///Library/LaunchAgents/com.example.meet.updater.login.check.plist",
            exe: meet_exe,
            assoc: Some(vec!["com.example.meet"]),
            parent: "2.com.example.meet",
            ..r()
        },
        Rec {
            name: "Example Meet Updater",
            dev: "Example Meet Inc.",
            team: "CDEFG34567",
            typ: 0x10008,
            disp: 0xb,
            id: "8.com.example.meet.updater",
            url: "file:///Library/LaunchAgents/com.example.meet.updater.plist",
            exe: meet_exe,
            assoc: Some(vec!["com.example.meet"]),
            parent: "2.com.example.meet",
            ..r()
        },
    ];
    let other = vec![
        Rec { name: "Example Network Ltd", dev: "Example Network Ltd", id: "Example Network Ltd", typ: 0x20, disp: 0xa, ..r() },
        Rec {
            name: "other_user_agent",
            typ: 0x10008,
            disp: 0xb,
            id: "8.com.example.otheruser",
            url: "file:///Users/other/Library/LaunchAgents/com.example.otheruser.plist",
            exe: "/Users/other/bin/other_user_agent",
            parent: "Unknown Developer",
            ..r()
        },
    ];
    Archive::new().encode(16, &[(nobody_uuid(), nobody), (TEST_USER_UUID.into(), user), (OTHER_USER_UUID.into(), other)])
}

fn test_uid_for(key: &str) -> Option<i64> {
    btm_uid(TEST_UID, key, TEST_USER_UUID)
}

// Go: TestDecodeBTMStoreMatchesDumpBTM.
#[test]
fn decode_btm_store_matches_dumpbtm() {
    let got = decode_btm_store(&fixture_store(), 16, &test_uid_for).expect("decode");
    let mut want: HashMap<(i64, String), BtmItem> = HashMap::new();
    for mut it in parse_dump_btm(DUMPBTM.as_bytes()) {
        if it.btm.uid != 502 {
            it.flags = None;
            want.insert((it.btm.uid, it.btm.identifier.clone()), it);
        }
    }
    assert_eq!(got.len(), want.len());
    for g in &got {
        let w = want.get(&(g.btm.uid, g.btm.identifier.clone())).unwrap_or_else(|| panic!("unexpected {g:?}"));
        assert_eq!(g, w);
    }
}

// Go: TestListFromStoreMatchesSfltool.
#[test]
fn list_from_store_matches_sfltool() {
    let mut t = Tree::new();
    t.job(USER_AGENTS, "com.example.toolbox", "<key>Program</key><string>/opt/t</string><key>RunAtLoad</key><true/>");
    t.job(
        LIB_AGENTS,
        "com.example.meet.updater",
        "<key>Program</key><string>/opt/meet</string><key>StartInterval</key><integer>60</integer>",
    );
    t.f.lock().btm = DUMPBTM.into();
    t.f.load(GUI, "com.example.notes.launcher", 31, "");
    t.sudo();
    let via_sfltool = t.list();
    t.fs.file(&format!("{BTM_DIR}/BackgroundItems-v16.btm"), fixture_store());
    t.fs.file(&format!("{BTM_DIR}/BackgroundItems-v13.btm"), "stale, older version");
    t.f.lock().calls.clear();
    t.accounts.euid = TEST_UID;
    t.env = MapEnv::default();
    let mut via_store = t.list();
    assert!(t.f.calls().iter().all(|(n, _)| n != SFLTOOL), "sfltool ran without root");
    let s = source(&via_store, SOURCE_BTM_STORE).expect("btm_store source");
    assert!(s.status == STATUS_OK && s.detail.contains("BackgroundItems-v16.btm"), "{s:?}");
    assert!(source(&via_store, SOURCE_BTM).is_none());
    for it in &mut via_store.items {
        for s in &mut it.sources {
            if s == SOURCE_BTM_STORE {
                *s = SOURCE_BTM.into();
            }
        }
    }
    assert!(via_store.items.len() >= 10);
    assert_eq!(via_store.items, via_sfltool.items);
}

// Go: TestBTMStoreFallsBackToNeedsRoot.
#[test]
fn btm_store_falls_back_to_needs_root() {
    let valid = fixture_store();
    type Files = Vec<(&'static str, Vec<u8>)>;
    let cases: Vec<(&str, Files, bool, &str)> = vec![
        ("no store", vec![], false, "store directory"),
        ("no store file", vec![("other.db", b"x".to_vec())], false, "no BackgroundItems"),
        (
            "newer unverified version",
            vec![("BackgroundItems-v16.btm", valid.clone()), ("BackgroundItems-v17.btm", valid.clone())],
            false,
            "unsupported store version 17",
        ),
        ("older version only", vec![("BackgroundItems-v13.btm", valid.clone())], false, "unsupported store version 13"),
        ("not a plist", vec![("BackgroundItems-v16.btm", b"garbage".to_vec())], false, "decode"),
        ("version mismatch", vec![("BackgroundItems-v16.btm", Archive::new().encode(15, &[]))], false, "$top.version"),
        ("uuid lookup fails", vec![("BackgroundItems-v16.btm", valid.clone())], true, "generated uuid"),
    ];
    for (name, files, uuid_fails, detail) in cases {
        let mut t = Tree::new();
        for (f, data) in files {
            t.fs.file(&format!("{BTM_DIR}/{f}"), data);
        }
        if uuid_fails {
            t.accounts.uuids.clear();
            t.accounts.uuid_error = "file does not exist".into();
        }
        let rep = t.list();
        let s = source(&rep, SOURCE_BTM).expect("btm");
        assert!(
            s.status == STATUS_NEEDS_ROOT && s.detail.contains(detail) && s.detail.contains("sudo spectra startup list"),
            "{name}: {s:?}"
        );
        assert!(rep.items.is_empty(), "{name}");
    }
}

// Go: TestDecodeBTMStoreRejectsMalformedArchives.
#[test]
fn decode_btm_store_rejects_malformed_archives() {
    let enc = |root: PDict| {
        let mut out = Vec::new();
        ::plist::Value::Dictionary(root).to_writer_binary(&mut out).expect("encode");
        out
    };
    let mut other = PDict::new();
    other.insert("$archiver".into(), "Other".into());
    let a = Archive::new();
    let dangling = a.encode_root(16, 99);
    let mut a = Archive::new();
    let r = a.obj("SomethingElse", PDict::new());
    let recs = a.array("NSArray", &[r]);
    let k = a.str(TEST_USER_UUID);
    let users = a.dict(&[k], &[recs]);
    let mut st = PDict::new();
    st.insert("itemsByUserIdentifier".into(), uid(users));
    let store = a.obj("Storage", st);
    let wrong_class = a.encode_root(16, store);
    let mut a = Archive::new();
    let mut st = PDict::new();
    st.insert("itemsByUserIdentifier".into(), "inline".into());
    let store = a.obj("Storage", st);
    let inline = a.encode_root(16, store);
    for (name, data) in [
        ("not keyed archiver", enc(other)),
        ("dangling reference", dangling),
        ("wrong record class", wrong_class),
        ("string where a reference belongs", inline),
    ] {
        assert!(decode_btm_store(&data, 16, &test_uid_for).is_err(), "{name}: decoded without error");
    }
}

// Go: TestBTMUID.
#[test]
fn btm_uid_maps_well_known_and_own_uuids() {
    let cases = [
        (TEST_USER_UUID.to_string(), Some(TEST_UID)),
        (TEST_USER_UUID.to_lowercase(), Some(TEST_UID)),
        (nobody_uuid(), Some(-2)),
        (format!("{WELL_KNOWN_UUID_PREFIX}00000000"), Some(0)),
        (OTHER_USER_UUID.to_string(), None),
        (format!("{WELL_KNOWN_UUID_PREFIX}nothex00"), None),
        ("FFFFEEEE-DDDD-CCCC-BBBB-AAAA0000000".to_string(), None),
    ];
    for (key, want) in cases {
        assert_eq!(test_uid_for(&key), want, "{key}");
    }
}

// Go: TestBTMTypeAndDisposition.
#[test]
fn btm_type_and_disposition() {
    for (t, want) in [
        (0x2, "app"),
        (0x4, "login item"),
        (0x10008, "legacy agent"),
        (0x10010, "legacy daemon"),
        (0x40, "spotlight"),
        (0x80, "dock tile"),
        (0x10080, "legacy dock tile"),
        (0x90008, "curated legacy agent"),
        (0x5, "login item"),
        (0x1000, "0x1000"),
    ] {
        assert_eq!(btm_type_name(t), want, "{t:#x}");
    }
    for (d, want) in [(0xb, "enabled allowed notified"), (0x2, "disabled allowed not notified"), (0x0, "disabled disallowed not notified")]
    {
        assert_eq!(btm_disposition(d).join(" "), want, "{d:#x}");
    }
}

// Go: TestParseGeneratedUID.
#[test]
fn parse_generated_uid_reads_dscl() {
    assert_eq!(parse_generated_uid(format!("GeneratedUID: {TEST_USER_UUID}\n").as_bytes()), Ok(TEST_USER_UUID.to_string()));
    for out in ["", "No such key: GeneratedUID\n", "GeneratedUID: not-a-uuid\n"] {
        assert!(parse_generated_uid(out.as_bytes()).is_err(), "{out:?}");
    }
}

// Go: TestChangeWithStoreKnowsLoginItems.
#[test]
fn change_with_store_knows_login_items() {
    let t = change_fixture();
    t.fs.file(&format!("{BTM_DIR}/BackgroundItems-v16.btm"), fixture_store());
    let (res, err) = t.disable("com.example.notes.launcher", "user");
    assert!(err.is_none() && res.reason == REFUSE_BTM_ONLY, "{res:?}");
    let (res, err) = t.disable("com.example.missing", "user");
    assert!(err.is_none() && res.reason == REFUSE_UNKNOWN && !res.message.contains("root"), "{res:?}");
    assert!(mutating_calls(&t.f.calls()).is_empty());
}

// Go: TestDecodeBTMStoreRejectsHostileInput.
#[test]
fn decode_btm_store_rejects_hostile_input() {
    let deep = format!(r#"<?xml version="1.0"?><plist>{}{}</plist>"#, "<array>".repeat(100_000), "</array>".repeat(100_000));
    let mut many = Vec::new();
    ::plist::Value::Array((0..16384 + 10).map(|i: i64| i.into()).collect()).to_writer_binary(&mut many).expect("encode");
    let mut small = Vec::new();
    ::plist::Value::Array(vec![1i64.into(), 2i64.into()]).to_writer_binary(&mut small).expect("encode");
    let patch = |off: usize, v: u8| {
        let mut d = small.clone();
        let n = d.len();
        d[n - 32 + off] = v;
        d
    };
    let cases = [
        ("xml store", deep.into_bytes(), "not a binary plist"),
        ("too many objects", many, "objects (limit"),
        ("truncated trailer", small[..20].to_vec(), "trailer"),
        ("zero ref size", patch(7, 0), "integer size"),
        ("huge offset size", patch(6, 99), "integer size"),
        ("top object past end", patch(23, 200), "top object"),
        ("offset table at 0", patch(31, 0), "offset table"),
    ];
    for (name, data, want) in cases {
        let err = decode_btm_store(&data, 16, &test_uid_for).expect_err(name);
        assert!(err.contains(want), "{name}: {err}");
    }
    assert!(check_bplist(&small).is_ok());
}

// Go: TestCuratedLegacyAgentStartsAtLogin.
#[test]
fn curated_legacy_agent_starts_at_login() {
    let it =
        BtmItem { btm: Btm { kind: btm_type_name(0x90008), disposition: btm_disposition(0xb), ..Btm::default() }, ..BtmItem::default() };
    assert!(it.starts_at_login());
}

// Go: TestUnmarshalBTMRecoversDecoderPanic.
#[test]
fn hostile_string_length_fails_fast() {
    let mut b = b"bplist00".to_vec();
    let obj = b.len();
    b.extend_from_slice(&[0x6F, 0x13]);
    b.extend_from_slice(&0x8000_0000_0000_0000u64.to_be_bytes());
    let table = b.len();
    b.push(obj as u8);
    let mut trailer = [0u8; 32];
    trailer[6] = 1;
    trailer[7] = 1;
    trailer[8..16].copy_from_slice(&1u64.to_be_bytes());
    trailer[24..32].copy_from_slice(&(table as u64).to_be_bytes());
    b.extend_from_slice(&trailer);
    let err = decode_btm_store(&b, 16, &test_uid_for).expect_err("hostile length");
    assert!(!err.contains("abandoned"), "{err}");
}

// ---- changes (Go: change_test.go) ---------------------------------------------------------------

/// Go's `changeFixture`.
fn change_fixture() -> Tree {
    let t = Tree::new();
    let plist = t.job(USER_AGENTS, "com.example.agent", "<key>Program</key><string>/opt/a</string><key>RunAtLoad</key><true/>");
    t.job(USER_AGENTS, "com.example.ondemand", "<key>Program</key><string>/opt/o</string>");
    t.job(USER_AGENTS, "com.apple.user.thing", "<key>Program</key><string>/opt/x</string>");
    t.job(LIB_DAEMONS, "com.example.daemon", "<key>Program</key><string>/opt/d</string><key>RunAtLoad</key><true/>");
    t.job(LIB_AGENTS, "com.example.global", "<key>Program</key><string>/opt/g</string><key>RunAtLoad</key><true/>");
    t.f.lock().plists.insert(plist, "com.example.agent".into());
    t
}

const AGENT_PLIST: &str = "/root/home/Library/LaunchAgents/com.example.agent.plist";

// Go: TestDisableLoadedRunsDisableThenBootout.
#[test]
fn disable_loaded_runs_disable_then_bootout() {
    let t = change_fixture();
    t.f.load(GUI, "com.example.agent", 12, "");
    let (res, err) = t.disable("com.example.agent", "user");
    assert!(err.is_none(), "{err:?}");
    assert_eq!(mutating_calls(&t.f.calls()), vec!["disable gui/501/com.example.agent", "bootout gui/501/com.example.agent"]);
    assert!(!res.refused && res.commands.len() == 2 && res.commands[0].argv[0] == LAUNCHCTL);
    assert!(res.before.as_ref().is_some_and(|b| b.running));
    assert!(res.after.as_ref().is_some_and(|a| a.disabled && !a.loaded), "{:?}", res.after);
}

// Go: TestDisableNotLoadedSkipsBootout.
#[test]
fn disable_not_loaded_skips_bootout() {
    let t = change_fixture();
    assert!(t.disable("com.example.agent", "").1.is_none());
    assert_eq!(mutating_calls(&t.f.calls()), vec!["disable gui/501/com.example.agent"]);
}

// Go: TestDisableReportsLaunchctlFailure.
#[test]
fn disable_reports_launchctl_failure() {
    let t = change_fixture();
    t.f.lock().fail.insert("disable".into(), true);
    t.f.load(GUI, "com.example.agent", 12, "");
    let (res, err) = t.disable("com.example.agent", "user");
    assert!(err.as_deref().is_some_and(|e| e.contains("exited 5")), "{err:?}");
    assert_eq!(mutating_calls(&t.f.calls()), vec!["disable gui/501/com.example.agent"], "bootout must not follow a failed disable");
    assert!(res.commands.len() == 1 && res.commands[0].exit_code == 5 && !res.commands[0].stderr.is_empty());
}

// Go: TestEnableBootstrapsRunAtLoadWhenNotLoaded.
#[test]
fn enable_bootstraps_when_not_loaded() {
    let t = change_fixture();
    t.f.set_disabled(GUI, "com.example.agent", true);
    let (res, err) = t.enable("com.example.agent", "user");
    assert!(err.is_none());
    assert_eq!(
        mutating_calls(&t.f.calls()),
        vec!["enable gui/501/com.example.agent".to_string(), format!("bootstrap gui/501 {AGENT_PLIST}")]
    );
    assert!(res.after.as_ref().is_some_and(|a| !a.disabled && a.running && a.pid == 4242), "{:?}", res.after);
}

// Go: TestEnableBootstrapsWheneverNotLoaded.
#[test]
fn enable_bootstraps_whenever_not_loaded() {
    let t = change_fixture();
    t.f.load(GUI, "com.example.agent", 0, "");
    assert!(t.enable("com.example.agent", "user").1.is_none());
    let (res, err) = t.enable("com.example.ondemand", "user");
    assert!(err.is_none());
    assert_eq!(
        mutating_calls(&t.f.calls()),
        vec![
            "enable gui/501/com.example.agent".to_string(),
            "enable gui/501/com.example.ondemand".to_string(),
            format!("bootstrap gui/501 {USER_AGENTS}/com.example.ondemand.plist"),
        ]
    );
    assert!(res.after.as_ref().is_some_and(|a| a.loaded) && res.mismatch.is_empty());
}

// Go: TestEnableUndoesDisableForIntervalJob.
#[test]
fn enable_undoes_disable_for_interval_job() {
    let t = change_fixture();
    t.job(USER_AGENTS, "com.example.interval", "<key>Program</key><string>/opt/i</string><key>StartInterval</key><integer>600</integer>");
    t.f.load(GUI, "com.example.interval", 0, "");
    let (res, err) = t.disable("com.example.interval", "user");
    assert!(err.is_none() && !res.after.as_ref().expect("after").loaded && res.mismatch.is_empty(), "{res:?}");
    let (res, err) = t.enable("com.example.interval", "user");
    assert!(err.is_none());
    let a = res.after.as_ref().expect("after");
    assert!(!a.disabled && a.loaded && res.mismatch.is_empty(), "{res:?}");
}

// Go: TestDisableRereadsStateAfterFailure.
#[test]
fn disable_rereads_state_after_failure() {
    let t = change_fixture();
    t.f.lock().fail.insert("bootout".into(), true);
    t.f.load(GUI, "com.example.agent", 12, "");
    let (res, err) = t.disable("com.example.agent", "user");
    assert!(err.is_some());
    let a = res.after.as_ref().expect("after");
    assert!(a.disabled && a.loaded && !res.mismatch.is_empty(), "{res:?}");
}

// Go: TestChangeRefusesWhenLaunchdStateIsUnreadable.
#[test]
fn change_refuses_when_launchd_state_is_unreadable() {
    for verb in ["print", "print-disabled"] {
        let t = change_fixture();
        t.f.lock().fail.insert(verb.into(), true);
        t.f.load(GUI, "com.example.agent", 12, "");
        let (_, err) = t.disable("com.example.agent", "user");
        assert!(err.as_deref().is_some_and(|e| e.contains("can't read launchd state")), "{verb}: {err:?}");
        assert!(t.f.calls().iter().all(|(_, a)| a.first().is_none_or(|v| v != "disable" && v != "bootout")));
    }
}

// Go: TestDisableBootoutRace.
#[test]
fn disable_bootout_race() {
    for (code, stderr, pending) in [
        (3, "Boot-out failed: 3: No such process", false),
        (113, "Boot-out failed: 113: Could not find specified service", false),
        (36, "Boot-out failed: 36: Operation now in progress", true),
    ] {
        let t = change_fixture();
        t.f.load(GUI, "com.example.agent", 12, "");
        {
            let mut s = t.f.lock();
            s.result.insert("bootout".into(), Output { exit_code: code, stderr: stderr.as_bytes().to_vec(), ..Output::default() });
            s.keep_loaded = pending;
        }
        let (res, err) = t.disable("com.example.agent", "user");
        assert!(err.is_none(), "{err:?}");
        assert!(res.pending == pending && !res.message.is_empty() && res.mismatch.is_empty(), "{res:?}");
        if pending {
            assert!(res.message.contains("in progress"));
        }
    }
}

// Go: TestDisableRefusesDuplicateLabels.
#[test]
fn disable_refuses_duplicate_labels() {
    let t = change_fixture();
    t.job(LIB_AGENTS, "com.example.agent", "<key>Program</key><string>/opt/other</string>");
    let (res, err) = t.disable("com.example.agent", "user");
    assert!(err.is_none());
    assert!(res.reason == REFUSE_DUPLICATE && res.message.contains(USER_AGENTS) && res.message.contains(LIB_AGENTS), "{res:?}");
    assert!(mutating_calls(&t.f.calls()).is_empty());
}

// Go: TestChangeRefusesLabelUnderSystem.
#[test]
fn change_refuses_label_under_system() {
    let mut t = change_fixture();
    let sys = "/root/System/Library/LaunchAgents";
    t.job(sys, "com.example.sshagent", "<key>Program</key><string>/usr/bin/agent</string>");
    t.opts.plist_dirs.as_mut().expect("dirs").push(PlistDir {
        path: sys.into(),
        scope: Scope::System,
        kind: KIND_LAUNCH_AGENT,
        apple: true,
    });
    for with_user_copy in [false, true] {
        if with_user_copy {
            t.job(USER_AGENTS, "com.example.sshagent", "<key>Program</key><string>/usr/bin/agent</string><key>RunAtLoad</key><true/>");
        }
        let (res, err) = t.disable("com.example.sshagent", "user");
        assert!(err.is_none());
        assert!(res.reason == REFUSE_APPLE_DIR && res.message.contains(sys), "user copy {with_user_copy}: {res:?}");
    }
    assert!(mutating_calls(&t.f.calls()).is_empty());
}

// Go: TestChangeUnderSudoActsOnInvokingUser.
#[test]
fn change_under_sudo_acts_on_invoking_user() {
    let mut t = change_fixture();
    t.f.load(GUI, "com.example.agent", 12, "");
    t.sudo();
    let (res, err) = t.disable("com.example.agent", "user");
    assert!(err.is_none() && res.mismatch.is_empty(), "{res:?} {err:?}");
    assert!(t.enable("com.example.agent", "user").1.is_none());
    assert_eq!(
        mutating_calls(&t.f.calls()),
        vec![
            "disable gui/501/com.example.agent".to_string(),
            "bootout gui/501/com.example.agent".to_string(),
            "enable gui/501/com.example.agent".to_string(),
            format!("bootstrap gui/501 {AGENT_PLIST}"),
        ]
    );
    assert_eq!(t.f.calls().iter().filter(|(n, _)| n == SFLTOOL).count(), 2, "sfltool runs once per change");
    let (res, err) = t.disable("com.example.daemon", "user");
    assert!(err.is_none() && res.reason == REFUSE_SYSTEM);
    assert!(!res.message.contains("sudo") && !res.message.contains("needs root") && !res.suggested.join(";").contains("sudo"), "{res:?}");
    assert_eq!(res.suggested[0], "launchctl disable system/com.example.daemon");
    let (res, err) = t.disable("com.example.missing", "user");
    assert!(err.is_none() && res.reason == REFUSE_UNKNOWN && res.suggested.is_empty(), "{res:?}");
}

// Go: TestChangeRefusals.
#[test]
fn change_refusals() {
    let settings = format!("open \"{LOGIN_ITEMS_SETTINGS_URL}\"");
    let cases: Vec<(&str, &str, &str, &str, &str, String, bool)> = vec![
        ("apple", "disable", "com.apple.user.thing", "", REFUSE_APPLE, "launchctl disable gui/501/com.apple.user.thing".into(), false),
        ("apple unknown", "enable", "com.apple.nope", "", REFUSE_APPLE, String::new(), false),
        (
            "system daemon",
            "disable",
            "com.example.daemon",
            "",
            REFUSE_SYSTEM,
            "sudo launchctl disable system/com.example.daemon".into(),
            false,
        ),
        ("system agent", "enable", "com.example.global", "", REFUSE_SYSTEM, "launchctl enable gui/501/com.example.global".into(), false),
        ("unknown", "disable", "com.example.missing", "", REFUSE_UNKNOWN, settings.clone(), false),
        ("scope flag", "disable", "com.example.agent", "system", REFUSE_SCOPE, String::new(), false),
        ("btm only", "disable", "com.example.notes.launcher", "", REFUSE_BTM_ONLY, settings, true),
    ];
    for (name, action, label, scope, reason, suggest, btm) in cases {
        let mut t = change_fixture();
        if btm {
            t.f.lock().btm = DUMPBTM.into();
            t.sudo();
        }
        let (res, err) = if action == "enable" { t.enable(label, scope) } else { t.disable(label, scope) };
        assert!(err.is_none(), "{name}: {err:?}");
        assert!(res.refused && res.reason == reason && !res.message.is_empty(), "{name}: {res:?}");
        if !suggest.is_empty() {
            assert_eq!(res.suggested.first(), Some(&suggest), "{name}");
        }
        assert!(mutating_calls(&t.f.calls()).is_empty(), "{name}");
        assert!(res.commands.is_empty(), "{name}");
    }
}

// Go: TestChangeResultJSONShape.
#[test]
fn change_result_json_shape() {
    let t = change_fixture();
    t.f.load(GUI, "com.example.agent", 3, "");
    let (res, err) = t.disable("com.example.agent", "user");
    assert!(err.is_none());
    let v: serde_json::Value = serde_json::from_slice(&gojson::to_vec(&res).expect("json")).expect("parse");
    for k in ["action", "label", "domain", "refused", "commands", "before", "after"] {
        assert!(v.get(k).is_some(), "missing {k}");
    }
    assert!(v["commands"][0].get("argv").is_some());
}

// Go: TestShellQuote.
#[test]
fn shell_quote_quotes_only_when_needed() {
    assert_eq!(shell_quote("gui/501/com.x"), "gui/501/com.x");
    assert_eq!(shell_quote("/Library/My Agents/it's.plist"), r"'/Library/My Agents/it'\''s.plist'");
    assert_eq!(shell_quote(""), "''");
}

// ---- oversize plists (Go: plistlabel_test.go) ----------------------------------------------------

const XML_HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n";

fn padding() -> String {
    format!("<key>Padding</key><string>{}</string>", "x".repeat(MAX_PLIST as usize + 1))
}

// Go: TestScanPlistLabel.
#[test]
fn scan_plist_label_cases() {
    let pad = padding();
    enum Want {
        Label(&'static str),
        NoLabel,
        Fail,
    }
    let cases: Vec<(&str, String, Want)> = vec![
        ("label first", format!("<plist><dict><key>Label</key><string>com.example.a</string>{pad}</dict></plist>"), Want::Label("com.example.a")),
        ("label after big value", format!("<plist version=\"1.0\"><dict>{pad}<key>Label</key><string>com.example.b</string></dict></plist>"), Want::Label("com.example.b")),
        (
            "nested label ignored",
            "<plist><dict><key>Sub</key><dict><key>Label</key><string>inner</string></dict><key>Arr</key><array><string>Label</string></array><key>Label</key><string>outer</string></dict></plist>".into(),
            Want::Label("outer"),
        ),
        (
            "duplicate label last wins",
            format!("<plist><dict><key>Label</key><string>com.example.first</string>{pad}<key>Label</key><string>com.example.last</string></dict></plist>"),
            Want::Label("com.example.last"),
        ),
        ("label key as a value", "<plist><dict><key>K</key><string>Label</string></dict></plist>".into(), Want::NoLabel),
        ("empty dict", "<plist version=\"1.0\"><dict/></plist>".into(), Want::NoLabel),
        ("empty label", "<plist><dict><key>Label</key><string></string></dict></plist>".into(), Want::NoLabel),
        ("label not a string", "<plist><dict><key>Label</key><integer>1</integer></dict></plist>".into(), Want::Fail),
        ("array root", "<plist><array/></plist>".into(), Want::Fail),
        ("not a plist", "<html></html>".into(), Want::Fail),
        ("truncated", format!("<plist><dict>{}", &pad[..1000]), Want::Fail),
    ];
    for (name, body, want) in cases {
        let got = scan_plist_label(format!("{XML_HEAD}{body}").as_bytes());
        match want {
            Want::Label(l) => assert_eq!(got, Ok(l.to_string()), "{name}"),
            Want::NoLabel => assert_eq!(got, Err(ScanError::NoLabel), "{name}"),
            Want::Fail => assert!(matches!(got, Err(ScanError::Other(_))), "{name}: {got:?}"),
        }
    }
    assert!(matches!(scan_plist_label(b"bplist00\x00\x01"), Err(ScanError::Other(_))));
    assert_eq!(
        scan_plist_label(b"<plist><dict>"),
        Err(ScanError::Other("scan: XML syntax error on line 1: unexpected EOF".into())),
        "encoding/xml's text for a truncated document"
    );
}

// Go: TestListScansOversizePlistLabel.
#[test]
fn list_scans_oversize_plist_label() {
    let t = Tree::new();
    let big = format!("{USER_AGENTS}/big.plist");
    t.fs.file(
        &big,
        format!("{XML_HEAD}<plist version=\"1.0\"><dict>{}<key>Label</key><string>com.example.big</string></dict></plist>", padding()),
    );
    let rep = t.list();
    assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
    let e = &rep.errors[0];
    assert!(e.path == big && e.label == "com.example.big" && e.gui, "{e:?}");
    assert_eq!(e.error, format!("read: {big}: file exceeds read limit (1048576 bytes)"));
}

// Go: TestChangeWithUnreadablePlists.
#[test]
fn change_with_unreadable_plists() {
    let pad = padding();
    let cases: Vec<(&str, &str, String, &str)> = vec![
        (
            "oversize, same label",
            USER_AGENTS,
            format!("{XML_HEAD}<plist><dict>{pad}<key>Label</key><string>com.example.agent</string></dict></plist>"),
            REFUSE_DUPLICATE,
        ),
        (
            "oversize, same label, system LaunchAgents",
            LIB_AGENTS,
            format!("{XML_HEAD}<plist><dict><key>Label</key><string>com.example.agent</string>{pad}</dict></plist>"),
            REFUSE_DUPLICATE,
        ),
        (
            "oversize, other label",
            USER_AGENTS,
            format!("{XML_HEAD}<plist><dict><key>Label</key><string>com.example.other</string>{pad}</dict></plist>"),
            "",
        ),
        ("oversize, no label", USER_AGENTS, format!("{XML_HEAD}<plist><dict>{pad}</dict></plist>"), ""),
        ("oversize binary", USER_AGENTS, format!("bplist00{}", "\0".repeat(MAX_PLIST as usize)), REFUSE_UNREADABLE),
        ("oversize truncated", USER_AGENTS, format!("{XML_HEAD}<plist><dict>{pad}"), REFUSE_UNREADABLE),
        ("broken", USER_AGENTS, "<plist><dict><key>Label".into(), REFUSE_UNREADABLE),
        ("broken in LaunchDaemons", LIB_DAEMONS, "<plist><dict><key>Label".into(), ""),
        ("empty dict", USER_AGENTS, format!("{XML_HEAD}<plist version=\"1.0\"><dict/></plist>"), ""),
        ("empty file", USER_AGENTS, String::new(), ""),
        ("dict without label", USER_AGENTS, format!("{XML_HEAD}<plist><dict><key>Program</key><string>/opt/x</string></dict></plist>"), ""),
    ];
    for (name, dir, body, reason) in cases {
        let t = change_fixture();
        let path = format!("{dir}/unreadable.plist");
        t.fs.file(&path, body);
        t.f.load(GUI, "com.example.agent", 12, "");
        let (res, err) = t.disable("com.example.agent", "user");
        assert!(err.is_none(), "{name}: {err:?}");
        assert!(res.unreadable.len() == 1 && res.unreadable[0].path == path, "{name}: {:?}", res.unreadable);
        let ran = mutating_calls(&t.f.calls());
        if !reason.is_empty() {
            assert!(res.refused && res.reason == reason && res.message.contains(&path) && ran.is_empty(), "{name}: {res:?} ran {ran:?}");
            continue;
        }
        assert!(
            !res.refused && ran == ["disable gui/501/com.example.agent", "bootout gui/501/com.example.agent"] && res.mismatch.is_empty(),
            "{name}: {res:?}"
        );
        assert!(res.message.contains(&path), "{name}: {}", res.message);
    }
}

// Go: TestChangeNotesUnreadableAfterBootoutNote.
#[test]
fn change_notes_unreadable_after_bootout_note() {
    let t = change_fixture();
    let path = format!("{USER_AGENTS}/empty.plist");
    t.fs.file(&path, format!("{XML_HEAD}<plist version=\"1.0\"><dict/></plist>"));
    t.f.load(GUI, "com.example.agent", 12, "");
    {
        let mut s = t.f.lock();
        s.keep_loaded = true;
        s.result.insert(
            "bootout".into(),
            Output { exit_code: 36, stderr: b"Boot-out failed: 36: Operation now in progress".to_vec(), ..Output::default() },
        );
    }
    let (res, err) = t.disable("com.example.agent", "user");
    assert!(err.is_none());
    assert!(res.pending && res.message.contains("bootout is in progress") && res.message.contains(&path), "{res:?}");
}

// ---- exported helpers (Go: export_test.go) -----------------------------------------------------

// Go: TestSystemScopeRefusalPrintsSudoCommandsAndRunsNothing.
#[test]
fn system_scope_refusal_prints_sudo_commands_and_runs_nothing() {
    let mut t = Tree::new();
    let dir = "/sysd";
    t.job(dir, "com.example.d", "<key>Program</key><string>/opt/d</string>");
    t.opts.plist_dirs = Some(vec![PlistDir { path: dir.into(), scope: Scope::System, kind: KIND_LAUNCH_DAEMON, apple: false }]);
    t.opts.app_dirs = Some(Vec::new());
    let (res, err) = system_scope_refusal(&t.deps(), &t.opts, "enable", "com.example.d");
    assert!(err.is_none());
    let want = format!("sudo launchctl enable system/com.example.d;sudo launchctl bootstrap system {dir}/com.example.d.plist");
    assert!(res.refused && res.reason == REFUSE_SYSTEM && res.suggested.join(";") == want, "{res:?}");
    assert!(t.f.calls().iter().all(|(_, a)| a[0] == "print" || a[0] == "print-disabled"), "{:?}", t.f.calls());
    assert_eq!(system_scope_refusal(&t.deps(), &t.opts, "disable", "com.example.none").0.reason, REFUSE_UNKNOWN);
    assert_eq!(
        system_manual_commands("disable", "com.x", "/p"),
        vec!["sudo launchctl disable system/com.x", "sudo launchctl bootout system/com.x"]
    );
}

// Go: unmarshalBTM bounds the plist decode; a slow one is abandoned with the context's text.
#[test]
fn btm_decode_past_budget_is_abandoned() {
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let err = super::btmstore::unmarshal_with(b"x", std::time::Duration::from_millis(20), move |_| {
        let _ = blocked.recv();
        Ok(::plist::Value::Boolean(true))
    })
    .expect_err("timeout");
    assert_eq!(err, "decode abandoned: context deadline exceeded");
    // The abandoned thread holds nothing the caller needs; letting it go is harmless.
    drop(release);
}

#[test]
fn btm_decode_within_budget_still_succeeds() {
    let store = fixture_store();
    let slow = decode_btm_store_within(&store, 16, std::time::Duration::from_secs(10), &test_uid_for).expect("decode");
    assert_eq!(slow, decode_btm_store(&store, 16, &test_uid_for).expect("decode"));
    let err = super::btmstore::unmarshal_with(b"x", std::time::Duration::from_secs(10), |_| panic!("boom")).expect_err("panic");
    assert_eq!(err, "decode panicked");
}
