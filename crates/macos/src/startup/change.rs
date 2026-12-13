//! Disabling and enabling user-scope launchd items (Go's `startup/change.go` and `export.go`):
//! `launchctl disable` then `bootout`, or `enable` then `bootstrap`, after refusing anything
//! that is not a single user-scope plist job, then re-reading the state to verify it.

use serde::Serialize;
use spectra_base::gojson;
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::Cmd;

use super::{
    BtmRead, Deps, Env, Item, LAUNCHCTL, Options, PlistError, Report, SOURCE_BTM, SOURCE_LAUNCHCTL, SOURCE_PRINT_DISABLED, STATUS_OK,
    STATUS_SKIPPED, Scope, SourceStatus, is_apple,
};

/// Opens System Settings > General > Login Items.
pub const LOGIN_ITEMS_SETTINGS_URL: &str = "x-apple.systempreferences:com.apple.LoginItems-Settings.extension";

/// Refusal reasons.
pub const REFUSE_SCOPE: &str = "unsupported_scope";
pub const REFUSE_APPLE: &str = "apple_label";
pub const REFUSE_APPLE_DIR: &str = "apple_plist";
pub const REFUSE_DUPLICATE: &str = "duplicate_label";
pub const REFUSE_UNKNOWN: &str = "unknown_label";
pub const REFUSE_SYSTEM: &str = "system_scope";
pub const REFUSE_BTM_ONLY: &str = "btm_only";
/// A plist in a LaunchAgents directory that could not be read and might define the same label.
pub const REFUSE_UNREADABLE: &str = "unreadable_plist";

/// One launchctl invocation a change ran.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Command {
    pub argv: Vec<String>,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub stderr: String,
}

/// A disable or enable: what ran and the state re-read afterwards, or why nothing ran (Go's
/// `startup.ChangeResult`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ChangeResult {
    pub action: String,
    pub label: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub domain: String,
    pub refused: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub message: String,
    /// Commands for the user to run themselves; Spectra never runs them.
    #[serde(rename = "suggested_commands", skip_serializing_if = "gojson::is_empty")]
    pub suggested: Vec<String>,
    pub commands: Vec<Command>,
    /// launchctl bootout reported the job still stopping, so `after` may show it loaded.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Item>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Item>,
    /// The plists the duplicate-label check could not parse.
    #[serde(rename = "unreadable_plists", skip_serializing_if = "gojson::is_empty")]
    pub unreadable: Vec<PlistError>,
    /// How the re-read state differs from what was asked; empty when the change took effect.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub mismatch: String,
}

/// Stops a user-scope launchd item from launching: `launchctl disable gui/<uid>/<label>`, then
/// `launchctl bootout` when it is loaded. `scope` must be "" or `user`. `Err` is the text Go
/// prints after `startup disable: `, alongside the result it still prints.
pub fn disable(deps: &Deps<'_>, opts: &Options, label: &str, scope: &str) -> (ChangeResult, Option<String>) {
    change(deps, opts, "disable", label, scope)
}

/// Lets a user-scope launchd item launch again: `launchctl enable gui/<uid>/<label>`, then
/// `launchctl bootstrap gui/<uid> <plist>` when it is not loaded.
pub fn enable(deps: &Deps<'_>, opts: &Options, label: &str, scope: &str) -> (ChangeResult, Option<String>) {
    change(deps, opts, "enable", label, scope)
}

fn change(deps: &Deps<'_>, opts: &Options, action: &str, label: &str, scope: &str) -> (ChangeResult, Option<String>) {
    let os = deps.os.resolve();
    if os == Kind::Linux {
        return super::systemd::change(deps, action, label, scope);
    }
    let mut res = ChangeResult { action: action.into(), label: label.into(), ..ChangeResult::default() };
    if os != Kind::Darwin {
        return (res, Some(Unsupported::new(format!("startup {action}"), os).to_string()));
    }
    // Read /System too, so a user plist reusing an Apple job's label is refused.
    let mut e = Env::new(deps, Options { scope: String::new(), include_apple: true, ..opts.clone() });
    e.owners_for = label.into();
    let btm = e.read_btm();
    e.btm_listed = btm.listed();
    let rep = e.list(&btm);
    res.unreadable = rep.errors.clone();
    // Without launchd's own view every job reads as not loaded and enabled.
    if let Err(err) = launchd_readable(&rep) {
        return (res, Some(format!("{action} {label}: {err}")));
    }
    let item = find(&rep.items, label, &e.gui_domain());
    if let Some(it) = &item {
        res.domain = it.domain.clone();
        res.before = Some(it.clone());
    }
    if e.refuse(&mut res, item.as_ref(), &plist_rows(&rep.items, label), &rep.errors, scope) {
        return (res, None);
    }
    let item = item.unwrap_or_default();
    let mut_err = e.mutate(&mut res, &item);
    res.note_unreadable();
    let after = e.list(&btm);
    if let Err(err) = launchd_readable(&after) {
        return (res, Some(join_errors(mut_err, format!("re-read after {action}: {err}"))));
    }
    res.after = find(&after.items, label, &item.domain);
    res.mismatch = res.verify();
    (res, mut_err)
}

/// Go's `errors.Join(mutErr, err)`.
fn join_errors(first: Option<String>, second: String) -> String {
    match first {
        Some(f) => format!("{f}\n{second}"),
        None => second,
    }
}

fn launchd_readable(rep: &Report) -> Result<(), String> {
    for s in &rep.sources {
        if (s.name == SOURCE_LAUNCHCTL || s.name == SOURCE_PRINT_DISABLED) && s.status != STATUS_OK {
            return Err(format!("can't read launchd state ({}: {} {})", s.name, s.status, s.detail));
        }
    }
    Ok(())
}

/// The row for `label`, preferring the user's GUI-domain row when it exists in several.
fn find(items: &[Item], label: &str, gui: &str) -> Option<Item> {
    let mut hit: Option<&Item> = None;
    for it in items.iter().filter(|it| it.label == label) {
        if hit.is_none() || (it.domain == gui && it.scope == Scope::User) {
            hit = Some(it);
        }
    }
    hit.cloned()
}

fn plist_rows(items: &[Item], label: &str) -> Vec<Item> {
    items.iter().filter(|it| it.label == label && !it.plist_path.is_empty()).cloned().collect()
}

impl ChangeResult {
    /// How the re-read state differs from what the change asked for.
    fn verify(&self) -> String {
        let Some(a) = &self.after else { return "the item was not found when re-read after the change".into() };
        let disable = self.action == "disable";
        if disable && !a.disabled {
            return "launchctl still reports the item enabled".into();
        }
        if disable && a.loaded && !self.pending {
            return "the item is still loaded".into();
        }
        if !disable && self.action == "enable" && a.disabled {
            return "launchctl still reports the item disabled".into();
        }
        if self.action == "enable" && !a.loaded {
            return "the item is not loaded".into();
        }
        String::new()
    }

    fn refuse(&mut self, reason: &str, msg: String, suggested: Vec<String>) -> bool {
        self.refused = true;
        self.reason = reason.into();
        self.message = msg;
        self.suggested = suggested;
        true
    }

    /// Names the plists that were not parsed, after any note a launchctl step left.
    fn note_unreadable(&mut self) {
        if self.unreadable.is_empty() {
            return;
        }
        let paths: Vec<&str> = self.unreadable.iter().map(|p| p.path.as_str()).collect();
        let note = format!(
            "plists not parsed and not counted as a second {} (empty, no Label, another label, or not in a LaunchAgents directory): {}",
            self.label,
            paths.join(", ")
        );
        self.message = if self.message.is_empty() { note } else { format!("{}; {note}", self.message) };
    }
}

/// Refuses a label defined under /System or by more than one plist: launchd runs one job per
/// label, so spectra cannot tell which file a change would act on.
fn refuse_copies(res: &mut ChangeResult, copies: &[Item]) -> bool {
    let paths: Vec<&str> = copies.iter().map(|c| c.plist_path.as_str()).collect();
    if let Some(c) = copies.iter().find(|c| c.apple_dir) {
        let msg = format!(
            "refusing to {} {}: a macOS job with this label is defined in {} (plists: {})",
            res.action,
            res.label,
            c.plist_path,
            paths.join(", ")
        );
        return res.refuse(REFUSE_APPLE_DIR, msg, Vec::new());
    }
    if copies.len() > 1 {
        let msg = format!(
            "refusing to {} {}: the label is defined by {} plists ({}) and launchd loads only one; remove or rename the extra plist first",
            res.action,
            res.label,
            copies.len(),
            paths.join(", ")
        );
        return res.refuse(REFUSE_DUPLICATE, msg, Vec::new());
    }
    false
}

/// Refuses when a plist loading into `gui/<uid>` could not be parsed and may define the same
/// label.
fn refuse_unreadable(res: &mut ChangeResult, errs: &[PlistError]) -> bool {
    let mut unknown = Vec::new();
    for pe in errs {
        if !pe.gui || pe.inert || (!pe.label.is_empty() && pe.label != res.label) {
            continue;
        }
        if pe.label == res.label {
            let msg = format!(
                "refusing to {} {}: {} also defines this label (read by scan; it is too large to parse) and launchd loads only one; remove or rename the extra plist first",
                res.action, res.label, pe.path
            );
            return res.refuse(REFUSE_DUPLICATE, msg, Vec::new());
        }
        unknown.push(pe.path.as_str());
    }
    if unknown.is_empty() {
        return false;
    }
    let msg = format!(
        "refusing to {} {}: spectra could not read the label of {}, so it cannot rule out a second job with this label; fix or remove the unreadable plist first",
        res.action,
        res.label,
        unknown.join(", ")
    );
    res.refuse(REFUSE_UNREADABLE, msg, Vec::new())
}

fn open_settings() -> Vec<String> {
    vec![format!("open \"{LOGIN_ITEMS_SETTINGS_URL}\"")]
}

impl Env<'_> {
    /// Fills `res` and returns true when the change must not run.
    fn refuse(&self, res: &mut ChangeResult, item: Option<&Item>, copies: &[Item], unreadable: &[PlistError], scope: &str) -> bool {
        if !scope.is_empty() && scope != Scope::User.as_str() {
            let msg = format!("only --scope user can be changed by spectra; {scope}-scope items need root");
            return res.refuse(REFUSE_SCOPE, msg, Vec::new());
        }
        if is_apple(&res.label) {
            let msg = format!(
                "refusing to {} Apple item {}: macOS components can break when disabled; run the command yourself if you are sure",
                res.action, res.label
            );
            let cmds = manual_commands(&res.action, item, self.root);
            return res.refuse(REFUSE_APPLE, msg, cmds);
        }
        if refuse_copies(res, copies) || refuse_unreadable(res, unreadable) {
            return true;
        }
        let Some(item) = item else { return self.refuse_unknown(res) };
        if item.plist_path.is_empty() {
            let msg = format!(
                "{} is a Background Task Management login item with no launchd plist; change it in System Settings > General > Login Items",
                res.label
            );
            return res.refuse(REFUSE_BTM_ONLY, msg, open_settings());
        }
        if item.scope != Scope::User {
            let msg = self.system_message(&res.label, item);
            let cmds = manual_commands(&res.action, Some(item), self.root);
            return res.refuse(REFUSE_SYSTEM, msg, cmds);
        }
        false
    }

    fn refuse_unknown(&self, res: &mut ChangeResult) -> bool {
        if self.root || self.btm_listed {
            let msg = format!("no startup item labelled {}; run `spectra startup list` to see labels", go_quote(&res.label));
            return res.refuse(REFUSE_UNKNOWN, msg, Vec::new());
        }
        let msg = format!(
            "no launchd plist labelled {}. It may be a Login Items entry: those are read only as root (`sudo spectra startup list`) and changed in System Settings > General > Login Items",
            go_quote(&res.label)
        );
        res.refuse(REFUSE_UNKNOWN, msg, open_settings())
    }

    fn system_message(&self, label: &str, item: &Item) -> String {
        if item.domain != "system" {
            return format!(
                "{label} is installed for every user ({}); spectra changes only items in ~/Library/LaunchAgents. To change it for your session, run:",
                item.plist_path
            );
        }
        if self.root {
            return format!(
                "{label} is a system-scope item ({}); spectra does not change system-scope items, even as root. Run:",
                item.plist_path
            );
        }
        format!("{label} is a system-scope item ({}); changing it needs root, which spectra does not use. Run:", item.plist_path)
    }

    /// The launchctl verbs for a validated user-scope item: the only mutating commands here.
    fn mutate(&self, res: &mut ChangeResult, item: &Item) -> Option<String> {
        let target = format!("{}/{}", self.gui_domain(), item.label);
        if res.action == "disable" {
            if let Err(e) = self.launchctl(res, &["disable", &target]) {
                return Some(e);
            }
            if item.loaded {
                return self.bootout(res, &target).err();
            }
            return None;
        }
        if let Err(e) = self.launchctl(res, &["enable", &target]) {
            return Some(e);
        }
        // enable only clears the override; a job disable booted out stays unloaded until
        // bootstrapped, whatever its trigger.
        if !item.loaded {
            return self.launchctl(res, &["bootstrap", &self.gui_domain(), &item.plist_path]).err();
        }
        None
    }

    /// Unloads `target`. A job that exited before the bootout is already what was asked for; one
    /// launchd is still stopping is reported as pending.
    fn bootout(&self, res: &mut ChangeResult, target: &str) -> Result<(), String> {
        let cmd = self.exec(res, &["bootout", target])?;
        if cmd.exit_code == 0 {
            return Ok(());
        }
        if cmd.exit_code == 3
            || cmd.stderr.contains("No such process")
            || cmd.exit_code == 113
            || cmd.stderr.contains("Could not find specified service")
        {
            res.message = "the job was no longer loaded when bootout ran".into();
            return Ok(());
        }
        if cmd.exit_code == 36 || cmd.stderr.contains("Operation now in progress") {
            res.pending = true;
            res.message = "bootout is in progress: launchd is still stopping the job, so it may still show as loaded".into();
            return Ok(());
        }
        Err(exit_error(&cmd))
    }

    fn launchctl(&self, res: &mut ChangeResult, args: &[&str]) -> Result<(), String> {
        let cmd = self.exec(res, args)?;
        if cmd.exit_code != 0 {
            return Err(exit_error(&cmd));
        }
        Ok(())
    }

    /// Runs launchctl and records the command; `Err` is only a failure to run.
    fn exec(&self, res: &mut ChangeResult, args: &[&str]) -> Result<Command, String> {
        let out = self.deps.runner.run(&Cmd::new(LAUNCHCTL, args.iter().copied()));
        let (exit_code, stderr) = match &out {
            Ok(o) => (o.exit_code, String::from_utf8_lossy(&o.stderr).trim().to_string()),
            Err(_) => (0, String::new()),
        };
        let cmd =
            Command { argv: std::iter::once(LAUNCHCTL.to_string()).chain(args.iter().map(|a| a.to_string())).collect(), exit_code, stderr };
        res.commands.push(cmd.clone());
        match out {
            Ok(_) => Ok(cmd),
            Err(e) => Err(format!("launchctl {}: {e}", args[0])),
        }
    }
}

fn exit_error(cmd: &Command) -> String {
    format!("launchctl {} exited {}: {}", cmd.argv[1..].join(" "), cmd.exit_code, cmd.stderr)
}

/// Go's `%q`.
fn go_quote(s: &str) -> String {
    spectra_host::goerr::quote(s)
}

/// The launchctl commands for the user to run by hand. Only the system domain needs sudo, and
/// not when already root.
fn manual_commands(action: &str, item: Option<&Item>, root: bool) -> Vec<String> {
    let Some(item) = item.filter(|i| !i.plist_path.is_empty()) else { return Vec::new() };
    let prefix = if item.domain == "system" && !root { "sudo " } else { "" };
    let target = format!("{}/{}", item.domain, item.label);
    if action == "disable" {
        return vec![
            format!("{prefix}launchctl disable {}", shell_quote(&target)),
            format!("{prefix}launchctl bootout {}", shell_quote(&target)),
        ];
    }
    vec![
        format!("{prefix}launchctl enable {}", shell_quote(&target)),
        format!("{prefix}launchctl bootstrap {} {}", shell_quote(&item.domain), shell_quote(&item.plist_path)),
    ]
}

/// A word the shell reads back as `s`: as is when it holds nothing special, else single-quoted.
pub fn shell_quote(s: &str) -> String {
    const SPECIAL: &str = " \t\n'\"\\$`!*?[]{}();&|<>~#";
    if !s.is_empty() && !s.chars().any(|c| SPECIAL.contains(c)) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The `sudo launchctl` commands an administrator runs to disable or enable a system job.
pub fn system_manual_commands(action: &str, label: &str, plist_path: &str) -> Vec<String> {
    let item = Item { label: label.into(), domain: "system".into(), plist_path: plist_path.into(), ..Item::default() };
    manual_commands(action, Some(&item), false)
}

/// What `spectra startup disable|enable --scope system` reports when the privileged helper
/// cannot make the change: the system item, why spectra did not change it, and the commands to
/// run by hand. It only reads.
pub fn system_scope_refusal(deps: &Deps<'_>, opts: &Options, action: &str, label: &str) -> (ChangeResult, Option<String>) {
    let mut res = ChangeResult { action: action.into(), label: label.into(), domain: "system".into(), ..ChangeResult::default() };
    let os = deps.os.resolve();
    if os != Kind::Darwin {
        return (res, Some(Unsupported::new(format!("startup {action}"), os).to_string()));
    }
    let mut e = Env::new(deps, Options { scope: String::new(), include_apple: true, ..opts.clone() });
    e.owners_for = label.into();
    let skipped = BtmRead {
        status: SourceStatus {
            name: SOURCE_BTM.into(),
            status: STATUS_SKIPPED.into(),
            detail: "not needed for a system-scope refusal".into(),
        },
        ..BtmRead::default()
    };
    let rep = e.list(&skipped);
    let item = rep.items.iter().find(|it| it.label == label && it.domain == "system" && !it.plist_path.is_empty()).cloned();
    let Some(item) = item else {
        let msg = format!("no system launch daemon labelled {}; run `spectra startup list --scope system` to see labels", go_quote(label));
        res.refuse(REFUSE_UNKNOWN, msg, Vec::new());
        return (res, None);
    };
    res.before = Some(item.clone());
    if is_apple(label) {
        let msg = format!(
            "refusing to {action} Apple item {label}: macOS components can break when disabled; run the command yourself if you are sure"
        );
        let cmds = manual_commands(action, Some(&item), e.root);
        res.refuse(REFUSE_APPLE, msg, cmds);
        return (res, None);
    }
    let msg = e.system_message(label, &item);
    let cmds = manual_commands(action, Some(&item), e.root);
    res.refuse(REFUSE_SYSTEM, msg, cmds);
    (res, None)
}
