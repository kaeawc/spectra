//! The VM-only integration suite for the helper's launchd disable/enable methods
//! (docs/design/helper-vm-test.md). It changes real system state as root: it installs a fixture
//! app in /Applications and plists in /Library/LaunchDaemons, and drives the real helper code over
//! a private Unix socket against the real launchctl, codesign and sfltool.
//!
//! It exists only under `--cfg spectra_vm_test` on macOS (scripts/helper-vm-test.sh sets it, in
//! the VM) and still skips unless `SPECTRA_VM_TEST=1`. With the opt-in it fails unless it runs as
//! root in a VM (`kern.hv_vmm_present` is 1). Inputs, all set by scripts/helper-vm/guest.sh:
//!
//! - `SPECTRA_VM_FIXTURE_APP`: the fixture app, signed with the VM-only self-signed identity
//! - `SPECTRA_VM_SIGNER_SHA1`: that identity's certificate SHA-1, the one signer the helper trusts
//! - `SPECTRA_VM_NONROOT_UID`: a non-root uid for the ownership refusal
//! - `SPECTRA_VM_AUDIT_LOG`: optional; the helper's audit lines are appended there
//!
//! The scenarios share one launchd label, so they run one after another inside a single test.
#![cfg(all(target_os = "macos", spectra_vm_test))]
#![allow(clippy::disallowed_methods)] // a real-host suite: the seams are what it bypasses on purpose

use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use spectra_helper::{Dispatcher, launchd, methods};
use spectra_host::helperclient::wire::{LaunchdChangeResult, LaunchdPrepareResult};
use spectra_host::helperclient::{Client, LaunchdTarget};

const LABEL: &str = "dev.spectra.vmfixture.agentd";
const SYMLINK_LABEL: &str = "dev.spectra.vmfixture.symlink";
const BUNDLE_ID: &str = "dev.spectra.vmfixture";
const APP: &str = "/Applications/SpectraVMFixture.app";
const MANAGED_DIR: &str = "/Library/Managed Preferences";
const MANAGED_PLIST: &str = "/Library/Managed Preferences/com.apple.servicemanagement.plist";

type Res = Result<(), String>;
type Scenario = (&'static str, fn() -> Res);

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

fn program() -> String {
    format!("{APP}/Contents/Library/LaunchServices/{LABEL}")
}

fn plist_for(label: &str) -> String {
    format!("/Library/LaunchDaemons/{label}.plist")
}

fn ensure(cond: bool, msg: impl FnOnce() -> String) -> Res {
    if cond { Ok(()) } else { Err(msg()) }
}

fn sh(name: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(name).args(args).output().map_err(|e| format!("{name}: {e}"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() { Ok(text) } else { Err(format!("{name} {}: {}\n{text}", args.join(" "), out.status)) }
}

fn loaded(label: &str) -> bool {
    Command::new("/bin/launchctl").args(["print", &format!("system/{label}")]).output().is_ok_and(|o| o.status.success())
}

/// launchd's override; macOS 13+ prints "disabled", older releases "true".
fn disabled(label: &str) -> Result<bool, String> {
    let out = sh("/bin/launchctl", &["print-disabled", "system"])?;
    for line in out.lines() {
        if let Some((key, val)) = line.trim().split_once("=>")
            && key.trim().trim_matches('"') == label
        {
            return Ok(matches!(val.trim(), "disabled" | "true"));
        }
    }
    Ok(false)
}

fn wait_for(what: &str, cond: impl Fn() -> bool) -> Res {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !cond() {
        ensure(Instant::now() < deadline, || format!("timed out waiting for {what}"))?;
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

fn daemon_plist(label: &str, program: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>{label}</string>\n\t<key>Program</key>\n\t<string>{program}</string>\n\
         \t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<true/>\n</dict>\n</plist>\n"
    )
}

/// Writes `path` as root:wheel 0644, the shape the helper accepts.
fn write_root_file(path: &str, data: &str) -> Res {
    fs::write(path, data).map_err(|e| format!("write {path}: {e}"))?;
    sh("/usr/sbin/chown", &["0:0", path])?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).map_err(|e| format!("chmod {path}: {e}"))
}

/// Unloads and forgets a fixture label, best effort, so every scenario starts and ends with no
/// job, no override and no plist.
fn remove_daemon(label: &str) {
    for args in [["bootout", &format!("system/{label}")], ["enable", &format!("system/{label}")]] {
        let _ = Command::new("/bin/launchctl").args(args).output();
    }
    let _ = fs::remove_file(plist_for(label));
}

/// Cleans every fixture on drop, so a failed scenario cannot leak into the next one.
struct Cleanup;

impl Cleanup {
    fn clean() {
        remove_daemon(LABEL);
        remove_daemon(SYMLINK_LABEL);
        let _ = fs::remove_dir_all(APP);
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        Cleanup::clean();
    }
}

fn install_fixture(load: bool) -> Res {
    Cleanup::clean();
    sh("/usr/bin/ditto", &[&env("SPECTRA_VM_FIXTURE_APP"), APP])?;
    sh("/usr/sbin/chown", &["-R", "root:wheel", APP])?;
    sh("/bin/chmod", &["-R", "go-w", APP])?;
    sh("/usr/bin/codesign", &["--verify", "--strict", APP])?;
    write_root_file(&plist_for(LABEL), &daemon_plist(LABEL, &program()))?;
    if load {
        sh("/bin/launchctl", &["bootstrap", "system", &plist_for(LABEL)])?;
        wait_for("the fixture to load", || loaded(LABEL))?;
    }
    Ok(())
}

/// Collects audit lines; the dispatcher writes from connection threads.
struct AuditSink {
    buf: Arc<Mutex<Vec<u8>>>,
    file: Option<fs::File>,
}

impl Write for AuditSink {
    fn write(&mut self, p: &[u8]) -> std::io::Result<usize> {
        self.buf.lock().map_err(|_| std::io::Error::other("audit lock"))?.extend_from_slice(p);
        if let Some(f) = self.file.as_mut() {
            f.write_all(p)?;
        }
        Ok(p.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A fresh helper (real commands, real filesystem) on a private socket, so an installed helper
/// and /var/run are never touched.
struct Helper {
    client: Client,
    audit: Arc<Mutex<Vec<u8>>>,
    dir: PathBuf,
    sock: PathBuf,
    stop: Arc<AtomicBool>,
}

impl Helper {
    fn start() -> Result<Helper, String> {
        // Not TMPDIR: Darwin limits a socket path to 104 bytes, which root's TMPDIR can exceed.
        let dir = PathBuf::from(format!("/tmp/spx-vm-{}-{}", std::process::id(), Instant::now().elapsed().as_nanos()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let sock = dir.join("helper.sock");
        let ln = UnixListener::bind(&sock).map_err(|e| format!("bind {}: {e}", sock.display()))?;
        let audit = Arc::new(Mutex::new(Vec::new()));
        let file = match env("SPECTRA_VM_AUDIT_LOG").as_str() {
            "" => None,
            p => Some(fs::OpenOptions::new().create(true).append(true).open(p).map_err(|e| format!("audit log: {e}"))?),
        };
        let d = Arc::new(Dispatcher::new());
        d.set_audit_writer(Box::new(AuditSink { buf: Arc::clone(&audit), file }));
        let launchd = launchd::Options { test_signer_sha1: Some(env("SPECTRA_VM_SIGNER_SHA1")), ..launchd::Options::default() };
        methods::register_all_with(&d, methods::Options { launchd, ..methods::Options::default() });
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            let _ = d.serve_listener(&ln, &flag);
        });
        let client = Client::with_path(&sock.to_string_lossy());
        Ok(Helper { client, audit, dir, sock, stop })
    }

    fn prepare(&self, label: &str, action: &str) -> Result<LaunchdPrepareResult, String> {
        self.client.launchd_system_prepare(label, action).map_err(|e| format!("prepare {action} {label}: {e}"))
    }

    fn prepare_ok(&self, label: &str, action: &str) -> Result<LaunchdPrepareResult, String> {
        let r = self.prepare(label, action)?;
        ensure(!r.refused, || format!("prepare {action} {label} refused: {}: {}", r.reason, r.message))?;
        ensure(!r.token.is_empty() && r.target.is_some() && r.before.is_some(), || format!("prepare {action}: incomplete result {r:?}"))?;
        Ok(r)
    }

    fn change(&self, action: &str, token: &str) -> Result<LaunchdChangeResult, String> {
        self.client.launchd_system_change(action, token).map_err(|e| format!("{action}: {e}"))
    }

    fn audit_text(&self) -> String {
        String::from_utf8_lossy(&self.audit.lock().map(|b| b.clone()).unwrap_or_default()).into_owned()
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.sock);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn cmd(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_string()).collect()
}

fn planned_for(action: &str) -> Vec<Vec<String>> {
    let l = format!("system/{LABEL}");
    let plist = plist_for(LABEL);
    if action == "disable" {
        vec![cmd(&["/bin/launchctl", "disable", &l]), cmd(&["/bin/launchctl", "bootout", &l])]
    } else {
        vec![cmd(&["/bin/launchctl", "enable", &l]), cmd(&["/bin/launchctl", "bootstrap", "system", &plist])]
    }
}

fn check_target(t: &LaunchdTarget) -> Res {
    ensure(t.plist_path == plist_for(LABEL) && t.program == program() && t.bundle_path == APP && t.bundle_id == BUNDLE_ID, || {
        format!("target = {t:?}")
    })?;
    ensure(!t.team_id.is_empty(), || "the verified target carries no signer".to_string())
}

fn want_refused(refused: bool, want: &str, reason: &str, msg: &str) -> Res {
    ensure(refused && reason == want, || format!("want refusal {want}, got refused={refused} reason={reason:?} message={msg:?}"))
}

fn ok_state(r: &LaunchdChangeResult, loaded: bool, disabled: bool) -> bool {
    r.outcome == "ok" && r.after.as_ref().is_some_and(|a| a.loaded == loaded && a.disabled == disabled)
}

/// The token never reaches the log, and the successful prepare and the disable it authorised
/// carry the same non-empty `token_hash`.
fn check_audit(h: &Helper, token: &str) -> Res {
    let log = h.audit_text();
    ensure(!log.contains(token), || "the audit log contains a confirmation token".to_string())?;
    let hash_of = |event: &str| {
        log.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|v| v["event"] == event && v["label"] == LABEL && v["outcome"] == "ok")
            .and_then(|v| v["token_hash"].as_str().map(str::to_string))
            .unwrap_or_default()
    };
    let (prep, dis) = (hash_of("launchd.system.prepare"), hash_of("launchd.system.disable"));
    ensure(!prep.is_empty() && prep == dis, || format!("prepare token_hash {prep:?} and disable token_hash {dis:?} must match:\n{log}"))
}

fn disable_then_enable() -> Res {
    install_fixture(true)?;
    let h = Helper::start()?;
    let prep = h.prepare_ok(LABEL, "disable")?;
    check_target(prep.target.as_ref().ok_or("no target")?)?;
    ensure(prep.before.as_ref().is_some_and(|b| b.loaded), || format!("before = {:?}, want loaded", prep.before))?;
    ensure(prep.planned == planned_for("disable"), || format!("planned = {:?}", prep.planned))?;
    let res = h.change("disable", &prep.token)?;
    ensure(ok_state(&res, false, true), || format!("disable = {res:?}"))?;
    ensure(!loaded(LABEL) && disabled(LABEL)?, || "launchctl disagrees with the disable result".to_string())?;
    check_audit(&h, &prep.token)?;

    let prep_e = h.prepare_ok(LABEL, "enable")?;
    ensure(prep_e.planned == planned_for("enable"), || format!("planned = {:?}", prep_e.planned))?;
    let res_e = h.change("enable", &prep_e.token)?;
    ensure(ok_state(&res_e, true, false), || format!("enable = {res_e:?}"))?;
    wait_for("the fixture to load after enable", || loaded(LABEL))?;
    ensure(!disabled(LABEL)?, || "launchctl still reports the override after enable".to_string())
}

fn replayed_token_acts_once() -> Res {
    install_fixture(true)?;
    let h = Helper::start()?;
    let prep = h.prepare_ok(LABEL, "disable")?;
    let first = h.change("disable", &prep.token)?;
    ensure(first.outcome == "ok", || format!("first disable = {first:?}"))?;
    // Put the daemon back by hand so a replay that acted would be visible.
    sh("/bin/launchctl", &["enable", &format!("system/{LABEL}")])?;
    sh("/bin/launchctl", &["bootstrap", "system", &plist_for(LABEL)])?;
    wait_for("the fixture to reload", || loaded(LABEL))?;
    let again = h.change("disable", &prep.token)?;
    want_refused(again.refused, "token_invalid", &again.reason, &again.message)?;
    ensure(again.commands.as_ref().is_none_or(Vec::is_empty), || format!("replayed token ran {:?}", again.commands))?;
    ensure(loaded(LABEL) && !disabled(LABEL)?, || "a replayed token changed the daemon".to_string())
}

fn enable_bootstraps_unloaded_daemon() -> Res {
    install_fixture(false)?;
    sh("/bin/launchctl", &["disable", &format!("system/{LABEL}")])?;
    let h = Helper::start()?;
    let prep = h.prepare_ok(LABEL, "enable")?;
    ensure(prep.before.as_ref().is_some_and(|b| !b.loaded && b.disabled), || {
        format!("before = {:?}, want unloaded and disabled", prep.before)
    })?;
    ensure(prep.planned == planned_for("enable"), || format!("planned = {:?}", prep.planned))?;
    let res = h.change("enable", &prep.token)?;
    ensure(res.outcome == "ok" && res.after.as_ref().is_some_and(|a| a.loaded), || format!("enable = {res:?}"))?;
    wait_for("the fixture to load", || loaded(LABEL))
}

fn target_changed_after_prepare() -> Res {
    install_fixture(true)?;
    let h = Helper::start()?;
    let prep = h.prepare_ok(LABEL, "disable")?;
    let edited = daemon_plist(LABEL, &program()).replacen(
        "<key>RunAtLoad</key>",
        "<key>ThrottleInterval</key>\n\t<integer>30</integer>\n\t<key>RunAtLoad</key>",
        1,
    );
    write_root_file(&plist_for(LABEL), &edited)?;
    let res = h.change("disable", &prep.token)?;
    want_refused(res.refused, "target_changed", &res.reason, &res.message)?;
    ensure(loaded(LABEL) && !disabled(LABEL)?, || "a refused change touched the daemon".to_string())
}

fn refuses_apple_label() -> Res {
    let h = Helper::start()?;
    let r = h.prepare("com.apple.spectra.vmtest", "disable")?;
    want_refused(r.refused, "apple_label", &r.reason, &r.message)
}

fn refuses_symlinked_plist() -> Res {
    install_fixture(false)?;
    let target = format!("/tmp/{SYMLINK_LABEL}.plist");
    write_root_file(&target, &daemon_plist(SYMLINK_LABEL, &program()))?;
    let link = plist_for(SYMLINK_LABEL);
    let _ = fs::remove_file(&link);
    symlink(&target, &link).map_err(|e| format!("symlink: {e}"))?;
    let h = Helper::start()?;
    let r = h.prepare(SYMLINK_LABEL, "disable");
    let _ = fs::remove_file(&target);
    let r = r?;
    want_refused(r.refused, "symlink", &r.reason, &r.message)?;
    ensure(!loaded(SYMLINK_LABEL) && !disabled(SYMLINK_LABEL)?, || "a refused prepare touched launchd".to_string())
}

fn refuses_non_root_plist() -> Res {
    let uid = env("SPECTRA_VM_NONROOT_UID");
    ensure(uid.parse::<u32>().is_ok_and(|u| u != 0), || format!("SPECTRA_VM_NONROOT_UID = {uid:?}: want a non-root uid"))?;
    install_fixture(false)?;
    sh("/usr/sbin/chown", &[&format!("{uid}:20"), &plist_for(LABEL)])?;
    let h = Helper::start()?;
    let r = h.prepare(LABEL, "disable")?;
    want_refused(r.refused, "plist_permissions", &r.reason, &r.message)?;
    ensure(!disabled(LABEL)?, || "a refused prepare added a launchd override".to_string())
}

fn refuses_service_management_rule() -> Res {
    install_fixture(true)?;
    let made_dir = fs::symlink_metadata(MANAGED_DIR).is_err();
    if made_dir {
        fs::create_dir(MANAGED_DIR).map_err(|e| format!("mkdir {MANAGED_DIR}: {e}"))?;
    }
    // A payload the image already carries is never ours to delete.
    let preexisting = fs::symlink_metadata(MANAGED_PLIST).is_ok();
    let res = (|| {
        ensure(!preexisting, || format!("{MANAGED_PLIST} already exists; the image must not carry a service-management payload"))?;
        write_root_file(
            MANAGED_PLIST,
            &format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>Rules</key>\n\t<array>\n\t\t<dict>\n\
                 \t\t\t<key>RuleType</key>\n\t\t\t<string>Label</string>\n\t\t\t<key>RuleValue</key>\n\t\t\t<string>{LABEL}</string>\n\t\t</dict>\n\t</array>\n</dict>\n</plist>\n"
            ),
        )?;
        let h = Helper::start()?;
        let r = h.prepare(LABEL, "disable")?;
        want_refused(r.refused, "managed", &r.reason, &r.message)?;
        ensure(loaded(LABEL) && !disabled(LABEL)?, || "a refused prepare touched the daemon".to_string())
    })();
    if !preexisting {
        let _ = fs::remove_file(MANAGED_PLIST);
    }
    if made_dir {
        let _ = fs::remove_dir(MANAGED_DIR);
    }
    res
}

/// Skips without the opt-in; fails loudly when the opt-in is set somewhere the suite must not run.
fn require_vm() -> Result<bool, String> {
    if env("SPECTRA_VM_TEST") != "1" {
        eprintln!("helper VM suite: set SPECTRA_VM_TEST=1 and run it only in the disposable VM (scripts/helper-vm-test.sh)");
        return Ok(false);
    }
    let euid = sh("/usr/bin/id", &["-u"])?;
    ensure(euid.trim() == "0", || "the helper VM suite must run as root inside the disposable VM".to_string())?;
    let hv = sh("/usr/sbin/sysctl", &["-n", "kern.hv_vmm_present"]).unwrap_or_default();
    ensure(hv.trim() == "1", || {
        format!("refusing to run: kern.hv_vmm_present is {:?}; this suite changes system launch daemons and runs only in a VM", hv.trim())
    })?;
    for var in ["SPECTRA_VM_FIXTURE_APP", "SPECTRA_VM_SIGNER_SHA1"] {
        ensure(!env(var).is_empty(), || format!("{var} is not set; scripts/helper-vm/guest.sh sets it"))?;
    }
    Ok(true)
}

#[test]
fn vm_launchd_suite() {
    if !require_vm().unwrap_or_else(|e| panic!("{e}")) {
        return;
    }
    let scenarios: [Scenario; 8] = [
        ("DisableThenEnable", disable_then_enable),
        ("ReplayedTokenActsOnce", replayed_token_acts_once),
        ("EnableBootstrapsUnloadedDaemon", enable_bootstraps_unloaded_daemon),
        ("TargetChangedAfterPrepare", target_changed_after_prepare),
        ("RefusesAppleLabel", refuses_apple_label),
        ("RefusesSymlinkedPlist", refuses_symlinked_plist),
        ("RefusesNonRootPlist", refuses_non_root_plist),
        ("RefusesServiceManagementRule", refuses_service_management_rule),
    ];
    let mut failed = Vec::new();
    for (name, run) in scenarios {
        let _clean = Cleanup;
        match run() {
            Ok(()) => println!("VM-SCENARIO PASS {name}"),
            Err(e) => {
                println!("VM-SCENARIO FAIL {name}: {e}");
                failed.push(name);
            }
        }
    }
    assert!(failed.is_empty(), "failed scenarios: {failed:?}");
}
