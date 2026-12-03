//! `spectra install-helper` (`cmd/spectra/helper.go`, `helper_systemd.go`): installs the
//! privileged helper as a LaunchDaemon (macOS) or a systemd system unit (Linux) through `sudo`,
//! removes it (`uninstall`), and asks a running helper for its health (`--status`).
//!
//! Everything outside the process goes through [`Source`] (`ctx.helper_install`): the
//! executable path, stat, the codesign checks, every `sudo` command (allowlisted per OS), the
//! temp files the plist, unit and denylist are copied from, and the helper client.

use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Map, Value};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_host::goerr;
use spectra_host::helperclient::{self, HelperError};
use spectra_macos::mutlog::{Log, Mutation};

use crate::api::Cli;
use crate::command::Command;
use crate::flags::FlagSet;

/// Where spectra-helper is installed on macOS.
const BINARY_DEST: &str = "/Library/PrivilegedHelperTools/spectra-helper";
/// The LaunchDaemon plist.
const PLIST: &str = "/Library/LaunchDaemons/dev.spectra.helper.plist";
const GROUP: &str = "_spectra";
const NEWSYSLOG_CONF: &str = "/etc/newsyslog.d/spectra-helper.conf";
/// The root-owned denylist the helper reads (Go's `helper.DenylistDir` and `DenylistPath`).
const DENYLIST_DIR: &str = "/Library/Application Support/Spectra";
const DENYLIST_PATH: &str = "/Library/Application Support/Spectra/helper-denylist.plist";

/// Linux install locations and identity.
const BINARY_DEST_LINUX: &str = "/usr/local/lib/spectra/spectra-helper";
const UNIT_PATH: &str = "/etc/systemd/system/spectra-helper.service";
const GROUP_LINUX: &str = "spectra";

/// The LaunchDaemon plist that starts spectra-helper at boot and keeps it alive.
pub const PLIST_CONTENT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>dev.spectra.helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/PrivilegedHelperTools/spectra-helper</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/spectra-helper.log</string>
</dict>
</plist>
"#;

/// The helper log's rotation (newsyslog).
pub const NEWSYSLOG_CONTENT: &str = "/var/log/spectra-helper.log\troot:wheel\t640\t7\t1024\t*\tJ\n";

/// The systemd unit: runs the helper as root at boot and keeps it alive; it logs to journald,
/// so no logfile or rotation is needed as on macOS.
pub const UNIT_CONTENT: &str = "[Unit]
Description=Spectra privileged helper
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/lib/spectra/spectra-helper
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
";

/// What install-helper touches outside the process (Go's `helperInstallDeps`, without `getenv`,
/// which is `ctx.env`). Errors carry Go's text.
pub trait Source: Send + Sync {
    /// Go's `os.Executable`.
    fn executable(&self) -> Result<String, String>;
    /// Go's `os.Stat`, for existence only.
    fn stat(&self, path: &str) -> Result<(), String>;
    /// Go's `runCommand`: combined output, and the error when it failed.
    fn run_check(&self, name: &str, args: &[&str]) -> (String, Option<String>);
    /// Go's `sudoRun` / `sudoRunLinux`: one allowlisted command as root.
    fn run_root(&self, name: &str, args: &[&str]) -> Result<(), String>;
    /// Go's `writeTempText`: a temp file holding `content`; its path.
    fn write_temp(&self, pattern: &str, content: &str) -> Result<String, String>;
    /// The temp file's cleanup.
    fn remove_temp(&self, path: &str);
    /// Go's `helperclient.Available`.
    fn available(&self) -> bool;
    /// Go's `helperclient.Health`.
    fn health(&self) -> Result<Option<Map<String, Value>>, String>;
}

/// The real host: `sudo`, codesign, the temp directory and the helper's socket.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostInstallHelper;

/// Go's `sudoCommandAllowed` (macOS) and `sudoCommandAllowedLinux`.
pub fn sudo_allowed(os: Kind, name: &str) -> bool {
    match os {
        Kind::Linux => matches!(name, "chmod" | "chown" | "cp" | "groupadd" | "mkdir" | "rm" | "systemctl" | "usermod"),
        _ => matches!(name, "chmod" | "chown" | "cp" | "dseditgroup" | "launchctl" | "mkdir" | "rm"),
    }
}

fn exit_text(status: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match status.code() {
        Some(code) => format!("exit status {code}"),
        None => format!("signal: {}", status.signal().unwrap_or(0)),
    }
}

impl Source for HostInstallHelper {
    fn executable(&self) -> Result<String, String> {
        std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).map_err(|e| goerr::errno_text(&e))
    }

    #[allow(clippy::disallowed_methods)] // install-helper checks the real binary beside itself
    fn stat(&self, path: &str) -> Result<(), String> {
        std::fs::metadata(path).map(|_| ()).map_err(|e| goerr::path_error("stat", path, &e))
    }

    #[allow(clippy::disallowed_methods)] // codesign's combined output, as Go's runCommand reads it
    fn run_check(&self, name: &str, args: &[&str]) -> (String, Option<String>) {
        match std::process::Command::new(name).args(args).output() {
            Ok(out) => {
                let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
                (text, (!out.status.success()).then(|| exit_text(out.status)))
            }
            Err(e) => (String::new(), Some(exec_error(name, &e))),
        }
    }

    #[allow(clippy::disallowed_methods)] // sudo with the terminal attached, for its password prompt
    fn run_root(&self, name: &str, args: &[&str]) -> Result<(), String> {
        if !sudo_allowed(Kind::current(), name) {
            return Err(format!("sudo command {} is not allowlisted", goerr::quote(name)));
        }
        let status = std::process::Command::new("sudo").arg(name).args(args).status().map_err(|e| exec_error("sudo", &e))?;
        if status.success() { Ok(()) } else { Err(exit_text(status)) }
    }

    #[allow(clippy::disallowed_methods)] // a temp file in the user's temp directory
    fn write_temp(&self, pattern: &str, content: &str) -> Result<String, String> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir();
        for _ in 0..100 {
            let name = pattern.replace('*', &format!("{}{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
            let path = dir.join(name);
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    let p = path.to_string_lossy().into_owned();
                    return match f.write_all(content.as_bytes()) {
                        Ok(()) => Ok(p),
                        Err(e) => {
                            let _ = std::fs::remove_file(&path);
                            Err(goerr::path_error("write", &p, &e))
                        }
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(goerr::path_error("open", &path.to_string_lossy(), &e)),
            }
        }
        Err(format!("open {}: file exists", dir.join(pattern).display()))
    }

    fn remove_temp(&self, path: &str) {
        let _ = std::fs::remove_file(path);
    }

    fn available(&self) -> bool {
        helperclient::Client::new().available()
    }

    fn health(&self) -> Result<Option<Map<String, Value>>, String> {
        helperclient::Client::new().health().map_err(|e| e.to_string())
    }
}

/// Go's `exec` start error for `name`.
fn exec_error(name: &str, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        return format!("exec: {}: executable file not found in $PATH", goerr::quote(name));
    }
    format!("fork/exec {name}: {}", goerr::errno_text(e))
}

/// A recorded host: answers from the case, and every check, sudo command, temp write and cleanup
/// logged in order instead of run.
pub struct FixedInstallHelper {
    pub executable: Result<String, String>,
    pub stat_errors: std::collections::BTreeMap<String, String>,
    pub root_errors: std::collections::BTreeMap<String, String>,
    pub check_out: std::collections::BTreeMap<String, String>,
    pub check_errors: std::collections::BTreeMap<String, String>,
    pub temp_error: Option<String>,
    pub available: bool,
    pub health: Result<Option<Map<String, Value>>, String>,
    pub log: Log,
    /// How many temp files were named so far.
    pub temps: Mutex<u64>,
}

impl Default for FixedInstallHelper {
    fn default() -> FixedInstallHelper {
        FixedInstallHelper {
            executable: Ok(String::new()),
            stat_errors: Default::default(),
            root_errors: Default::default(),
            check_out: Default::default(),
            check_errors: Default::default(),
            temp_error: None,
            available: false,
            health: Ok(None),
            log: Log::new(),
            temps: Mutex::new(0),
        }
    }
}

fn key(name: &str, args: &[&str]) -> String {
    std::iter::once(name).chain(args.iter().copied()).collect::<Vec<_>>().join(" ")
}

fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| (*a).to_string()).collect()
}

impl Source for FixedInstallHelper {
    fn executable(&self) -> Result<String, String> {
        self.executable.clone()
    }

    fn stat(&self, path: &str) -> Result<(), String> {
        self.stat_errors.get(path).map_or(Ok(()), |e| Err(e.clone()))
    }

    fn run_check(&self, name: &str, args: &[&str]) -> (String, Option<String>) {
        self.log.push(Mutation { op: "check".into(), name: name.into(), args: owned(args), ..Mutation::default() });
        let k = key(name, args);
        (self.check_out.get(&k).cloned().unwrap_or_default(), self.check_errors.get(&k).cloned())
    }

    fn run_root(&self, name: &str, args: &[&str]) -> Result<(), String> {
        let err = self.root_errors.get(&key(name, args)).cloned();
        self.log.push(Mutation {
            op: "run".into(),
            name: name.into(),
            args: owned(args),
            error: err.clone().unwrap_or_default(),
            ..Mutation::default()
        });
        err.map_or(Ok(()), Err)
    }

    fn write_temp(&self, pattern: &str, content: &str) -> Result<String, String> {
        if let Some(e) = &self.temp_error {
            self.log.push(Mutation { op: "write".into(), path: pattern.into(), error: e.clone(), ..Mutation::default() });
            return Err(e.clone());
        }
        let mut n = self.temps.lock().unwrap_or_else(PoisonError::into_inner);
        *n += 1;
        let path = format!("/tmp/{}{}", pattern.trim_end_matches('*'), *n);
        self.log.push(Mutation { op: "write".into(), path: path.clone(), data: content.into(), ..Mutation::default() });
        Ok(path)
    }

    fn remove_temp(&self, path: &str) {
        self.log.push(Mutation { op: "remove".into(), path: path.into(), ..Mutation::default() });
    }

    fn available(&self) -> bool {
        self.available
    }

    fn health(&self) -> Result<Option<Map<String, Value>>, String> {
        self.health.clone()
    }
}

/// The `install-helper` command.
pub const COMMAND: Command = Command::new("install-helper", 350, "Install the privileged helper daemon (requires sudo)", run);

/// Go's `runInstallHelperCmd`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    if !matches!(cli.os, Kind::Darwin | Kind::Linux) {
        let _ = writeln!(cli.stderr, "spectra install-helper: {}", Unsupported::new("privileged helper install", cli.os));
        return 1;
    }
    let linux = cli.os == Kind::Linux;
    match args.first().map(String::as_str) {
        Some("--status" | "status") => return run_status(cli, &args[1..]),
        Some("uninstall") => return run_uninstall(cli, &args[1..], linux),
        _ => {}
    }
    let mut fs = FlagSet::new("spectra install-helper");
    let usage = if linux {
        "macOS-only; ignored on Linux"
    } else {
        "require spectra-helper to carry a valid Developer ID signature before installing"
    };
    let require_signed = fs.bool("require-signed", false, usage);
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let res = if linux { install_linux(cli, require_signed.get()) } else { install(cli, require_signed.get()) };
    finish(cli, res)
}

fn finish(cli: &mut Cli<'_>, res: Result<(), String>) -> i32 {
    match res {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}

/// Go's `truthyEnv`.
pub fn truthy(v: &str) -> bool {
    matches!(v.trim().to_lowercase().as_str(), "1" | "t" | "true" | "yes" | "y" | "on")
}

fn getenv(cli: &Cli<'_>, key: &str) -> String {
    cli.ctx.env.var(key).unwrap_or_default()
}

/// Go's `helperInstallUser`: the sudo caller, else `$USER`.
fn install_user(cli: &Cli<'_>) -> String {
    let sudo = getenv(cli, "SUDO_USER");
    if sudo.is_empty() { getenv(cli, "USER") } else { sudo }
}

/// The helper binary beside this one, or how to build it.
fn helper_src(cli: &Cli<'_>) -> Result<String, String> {
    let src = cli.ctx.helper_install.as_ref();
    let exe = src.executable().map_err(|e| format!("install-helper: could not find executable path: {e}"))?;
    let path = format!("{}/spectra-helper", spectra_host::pressure::gopath::dir(&exe));
    src.stat(&path).map_err(|_| {
        format!("install-helper: spectra-helper binary not found at {path}\nBuild it with: cargo build --release -p kae-spectra-helper")
    })?;
    Ok(path)
}

type Step<'s> = (&'s str, Box<dyn Fn(&dyn Source) -> Result<(), String> + 's>);

/// Go's step loop: `  • <name>… done`, or `FAILED` and the error.
fn run_steps(cli: &mut Cli<'_>, steps: &[Step<'_>]) -> Result<(), String> {
    for (name, f) in steps {
        let _ = write!(cli.stdout, "  • {name}… ");
        if let Err(e) = f(cli.ctx.helper_install.as_ref()) {
            let _ = writeln!(cli.stdout, "FAILED");
            return Err(e);
        }
        let _ = writeln!(cli.stdout, "done");
    }
    Ok(())
}

/// Go's `installRootTextFile`: the content in a temp file, copied into place as root.
fn install_text(src: &dyn Source, dest: &str, content: &str) -> Result<(), String> {
    let tmp = src.write_temp("spectra-helper-*", content)?;
    let res = src.run_root("cp", &[&tmp, dest]);
    src.remove_temp(&tmp);
    res
}

/// Go's `verifyHelperSignature`.
fn verify_signature(src: &dyn Source, path: &str) -> Result<(), String> {
    let (out, err) = src.run_check("codesign", &["-dv", "--verbose=4", path]);
    if let Some(e) = err {
        return Err(format!("install-helper: {path} is not signed with a verifiable Developer ID signature: {e}\n{}", out.trim()));
    }
    if !out.contains("Authority=Developer ID Application:") {
        return Err(format!("install-helper: {path} is signed, but not with a Developer ID Application certificate"));
    }
    let (out, err) = src.run_check("codesign", &["--verify", "--strict", "--verbose=2", path]);
    if let Some(e) = err {
        return Err(format!("install-helper: {path} failed strict code-signature verification: {e}\n{}", out.trim()));
    }
    Ok(())
}

/// Go's `installHelperDenylist`: the root-owned directory, and the default denylist only when
/// no file exists (editing it is the administrator's job).
fn install_denylist(src: &dyn Source) -> Result<(), String> {
    src.run_root("mkdir", &["-p", DENYLIST_DIR])?;
    src.run_root("chown", &["root:wheel", DENYLIST_DIR])?;
    src.run_root("chmod", &["755", DENYLIST_DIR])?;
    if src.stat(DENYLIST_PATH).is_ok() {
        return Ok(());
    }
    install_text(src, DENYLIST_PATH, spectra_helper::launchd::DEFAULT_DENYLIST_PLIST)?;
    src.run_root("chown", &["root:wheel", DENYLIST_PATH])?;
    src.run_root("chmod", &["644", DENYLIST_PATH])
}

const PRIVILEGE_NOTE: &str = "This requires administrator privilege. You may be prompted for your password.\n\n";

/// Go's `installHelper` (macOS).
fn install(cli: &mut Cli<'_>, require_signed: bool) -> Result<(), String> {
    let helper = helper_src(cli)?;
    if require_signed || truthy(&getenv(cli, "SPECTRA_REQUIRE_SIGNED_HELPER")) {
        verify_signature(cli.ctx.helper_install.as_ref(), &helper)?;
    }
    let _ = write!(cli.stderr, "{PRIVILEGE_NOTE}");
    let user = install_user(cli);
    let steps: Vec<Step<'_>> = vec![
        (
            "Create _spectra group",
            Box::new(|s: &dyn Source| {
                if s.run_root("dseditgroup", &["-o", "read", GROUP]).is_ok() {
                    Ok(())
                } else {
                    s.run_root("dseditgroup", &["-o", "create", GROUP])
                }
            }),
        ),
        (
            "Add current user to _spectra group",
            Box::new(|s: &dyn Source| {
                if user.is_empty() || user == "root" {
                    return Ok(());
                }
                s.run_root("dseditgroup", &["-o", "edit", "-a", &user, "-t", "user", GROUP])
            }),
        ),
        (
            "Create /Library/PrivilegedHelperTools/",
            Box::new(|s: &dyn Source| s.run_root("mkdir", &["-p", "/Library/PrivilegedHelperTools"])),
        ),
        ("Copy spectra-helper binary", Box::new(|s: &dyn Source| s.run_root("cp", &[&helper, BINARY_DEST]))),
        (
            "Set ownership and permissions",
            Box::new(|s: &dyn Source| {
                s.run_root("chown", &["root:wheel", BINARY_DEST])?;
                s.run_root("chmod", &["755", BINARY_DEST])
            }),
        ),
        ("Install LaunchDaemon plist", Box::new(|s: &dyn Source| install_text(s, PLIST, PLIST_CONTENT))),
        ("Install helper log rotation", Box::new(|s: &dyn Source| install_text(s, NEWSYSLOG_CONF, NEWSYSLOG_CONTENT))),
        ("Install helper denylist", Box::new(install_denylist)),
        ("Load LaunchDaemon", Box::new(|s: &dyn Source| s.run_root("launchctl", &["load", "-w", PLIST]))),
    ];
    run_steps(cli, &steps)?;
    let _ = write!(
        cli.stdout,
        "\nspectra-helper installed successfully.\n\nTo grant Full Disk Access (required for TCC.db queries):\n  \
         System Settings → Privacy & Security → Full Disk Access → add spectra-helper\n\n\
         If this is the first install, log out and back in so group membership is refreshed.\n\n\
         Verify with: spectra install-helper --status\n"
    );
    Ok(())
}

/// Go's `installHelperLinux`.
fn install_linux(cli: &mut Cli<'_>, require_signed: bool) -> Result<(), String> {
    let helper = helper_src(cli)?;
    if require_signed || truthy(&getenv(cli, "SPECTRA_REQUIRE_SIGNED_HELPER")) {
        let _ = writeln!(cli.stderr, "install-helper: --require-signed is a macOS (codesign) option and is ignored on Linux.");
    }
    let _ = write!(cli.stderr, "{PRIVILEGE_NOTE}");
    let user = install_user(cli);
    let steps: Vec<Step<'_>> = vec![
        ("Create spectra group", Box::new(|s: &dyn Source| s.run_root("groupadd", &["-f", GROUP_LINUX]))),
        (
            "Add current user to spectra group",
            Box::new(|s: &dyn Source| {
                if user.is_empty() || user == "root" {
                    return Ok(());
                }
                s.run_root("usermod", &["-aG", GROUP_LINUX, &user])
            }),
        ),
        ("Create /usr/local/lib/spectra/", Box::new(|s: &dyn Source| s.run_root("mkdir", &["-p", "/usr/local/lib/spectra"]))),
        ("Copy spectra-helper binary", Box::new(|s: &dyn Source| s.run_root("cp", &[&helper, BINARY_DEST_LINUX]))),
        (
            "Set ownership and permissions",
            Box::new(|s: &dyn Source| {
                s.run_root("chown", &["root:root", BINARY_DEST_LINUX])?;
                s.run_root("chmod", &["755", BINARY_DEST_LINUX])
            }),
        ),
        ("Install systemd unit", Box::new(|s: &dyn Source| install_text(s, UNIT_PATH, UNIT_CONTENT))),
        ("Reload systemd", Box::new(|s: &dyn Source| s.run_root("systemctl", &["daemon-reload"]))),
        ("Enable and start helper", Box::new(|s: &dyn Source| s.run_root("systemctl", &["enable", "--now", "spectra-helper.service"]))),
    ];
    run_steps(cli, &steps)?;
    let _ = write!(
        cli.stdout,
        "\nspectra-helper installed successfully.\n\n\
         If this is the first install, log out and back in so group membership is refreshed.\n\n\
         Verify with: spectra install-helper --status\n"
    );
    Ok(())
}

/// Go's `runUninstallHelper` / `runUninstallHelperLinux`.
fn run_uninstall(cli: &mut Cli<'_>, args: &[String], linux: bool) -> i32 {
    let mut fs = FlagSet::new("spectra uninstall-helper");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let steps: Vec<Step<'_>> = if linux {
        vec![
            (
                "Disable and stop helper",
                Box::new(|s: &dyn Source| s.run_root("systemctl", &["disable", "--now", "spectra-helper.service"])),
            ),
            ("Remove systemd unit", Box::new(|s: &dyn Source| s.run_root("rm", &["-f", UNIT_PATH]))),
            ("Reload systemd", Box::new(|s: &dyn Source| s.run_root("systemctl", &["daemon-reload"]))),
            ("Remove binary", Box::new(|s: &dyn Source| s.run_root("rm", &["-f", BINARY_DEST_LINUX]))),
        ]
    } else {
        vec![
            ("Unload LaunchDaemon", Box::new(|s: &dyn Source| s.run_root("launchctl", &["unload", "-w", PLIST]))),
            ("Remove plist", Box::new(|s: &dyn Source| s.run_root("rm", &["-f", PLIST]))),
            ("Remove helper log rotation", Box::new(|s: &dyn Source| s.run_root("rm", &["-f", NEWSYSLOG_CONF]))),
            ("Remove binary", Box::new(|s: &dyn Source| s.run_root("rm", &["-f", BINARY_DEST]))),
        ]
    };
    let res = run_steps(cli, &steps).map(|()| {
        let _ = writeln!(cli.stdout, "\nspectra-helper uninstalled.");
    });
    finish(cli, res)
}

/// Go's `runHelperStatus`: a helper that does not answer exits 1 after one line on stdout.
fn run_status(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra install-helper --status");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let src = Arc::clone(&cli.ctx.helper_install);
    if !src.available() {
        let _ = writeln!(cli.stdout, "spectra-helper: not running (socket unreachable)");
        return 1;
    }
    match src.health() {
        Ok(h) => {
            let _ = writeln!(cli.stdout, "spectra-helper: running — {}", go_map_v(h.as_ref()));
            0
        }
        Err(e) => {
            let _ = writeln!(cli.stderr, "spectra-helper health check failed: {e}");
            1
        }
    }
}

/// Whether `e` is the helper's "not available" (Go's `helperclient.IsUnavailable`).
pub fn is_unavailable(e: &HelperError) -> bool {
    e.is_unavailable()
}

/// Go's `%v` of a decoded `map[string]any` (nil prints `map[]`).
pub fn go_map_v(m: Option<&Map<String, Value>>) -> String {
    let items: Vec<String> = m.into_iter().flatten().map(|(k, v)| format!("{k}:{}", go_v(v))).collect();
    format!("map[{}]", items.join(" "))
}

/// Go's `%v` of a JSON value decoded into `any`: numbers are float64, arrays `[a b]`, objects
/// `map[k:v]` with sorted keys, null `<nil>`.
pub fn go_v(v: &Value) -> String {
    match v {
        Value::Null => "<nil>".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => go_float(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => s.clone(),
        Value::Array(a) => format!("[{}]", a.iter().map(go_v).collect::<Vec<_>>().join(" ")),
        Value::Object(m) => go_map_v(Some(m)),
    }
}

/// Go's `%v` of a float64 (`strconv.FormatFloat(f, 'g', -1, 64)` with the exponent form from
/// exponent -5 down or 6 up, as fmt's shortest `%g` decides).
pub fn go_float(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    if !f.is_finite() {
        return if f.is_nan() {
            "NaN".into()
        } else if f > 0.0 {
            "+Inf".into()
        } else {
            "-Inf".into()
        };
    }
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let (neg, mantissa) = mantissa.strip_prefix('-').map_or((false, mantissa), |m| (true, m));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let sign = if neg { "-" } else { "" };
    if !(-4..6).contains(&exp) {
        let (first, rest) = digits.split_at(1);
        let frac = if rest.is_empty() { String::new() } else { format!(".{rest}") };
        let esign = if exp < 0 { '-' } else { '+' };
        return format!("{sign}{first}{frac}e{esign}{:02}", exp.unsigned_abs());
    }
    let point = exp + 1;
    let n = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    let body = if point <= 0 {
        format!("0.{}{digits}", "0".repeat(point.unsigned_abs() as usize))
    } else if point >= n {
        format!("{digits}{}", "0".repeat((point - n).unsigned_abs() as usize))
    } else {
        let (int, frac) = digits.split_at(point.unsigned_abs() as usize);
        format!("{int}.{frac}")
    };
    format!("{sign}{body}")
}

#[cfg(test)]
mod tests;
