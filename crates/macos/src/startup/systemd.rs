//! The Linux backend of [`super`]: what systemd starts at boot or login, as the same [`Item`]s
//! the launchd plists produce on macOS, and enabling or disabling a user unit.
//!
//! The items are the service and timer unit files `systemctl list-unit-files` reports with an
//! `[Install]` section (`enabled`, `disabled`, `masked`, `linked`, and their `-runtime` forms);
//! `static`, `indirect`, `generated`, `transient` and `alias` units are started by something
//! else, so they are left out, as are templates (`name@.service`). One `systemctl show` over
//! them supplies the rest. `--scope user` asks the user manager (`systemctl --user`), `system`
//! the system manager, `all` both.
//!
//! A unit maps as follows: the unit name is the label, `FragmentPath` the plist path, `MainPID`
//! the pid, a non-zero `ExecMainStatus` the last exit. An enabled user unit triggers at
//! `login`, a system one at `boot`; a timer adds `calendar` (an `OnCalendar`) or `interval` (an
//! `OnUnitActiveSec`/`OnUnitInactiveSec`), a `Restart=` other than `no` adds `keep_alive`. A
//! `disabled` or `masked` unit file state is `disabled`; an `active`, `activating` or
//! `reloading` unit is `loaded`.
//!
//! `disable` and `enable` change user units only: `systemctl --user disable --now` or
//! `enable --now`, then the state is read again to verify it. A system unit is refused with the
//! `sudo systemctl` commands to run instead, as launch daemons are on macOS.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::Deserialize;
use spectra_base::gojson::GoTime;
use spectra_base::proc::{self, Cmd};

use super::change::{Command, shell_quote};
use super::{
    ChangeResult, Deps, Item, Options, REFUSE_SCOPE, REFUSE_SYSTEM, REFUSE_UNKNOWN, Report, STATUS_ERROR, STATUS_OK, Scope, SourceStatus,
    TRIGGER_BOOT, TRIGGER_CALENDAR, TRIGGER_INTERVAL, TRIGGER_KEEP_ALIVE, TRIGGER_LOGIN, TRIGGER_ON_DEMAND,
};
use crate::services::systemd::{Properties, SYSTEMCTL, parse_show, parse_timespan, record_field};

/// A systemd service unit.
pub const KIND_SERVICE: &str = "service";
/// A systemd timer unit.
pub const KIND_TIMER: &str = "timer";

/// The source of every item, in `Item::sources`. `Report::sources` names it per manager:
/// `systemctl` and `systemctl --user`.
pub const SOURCE_SYSTEMCTL: &str = "systemctl";

const READ_TIMEOUT: Duration = Duration::from_secs(30);
const CHANGE_TIMEOUT: Duration = Duration::from_secs(90);

const UNIT_TYPES: &str = "--type=service,timer";

/// The `systemctl show` properties [`list`] reads.
pub const SHOW_PROPERTIES: &str = "--property=Id,LoadState,ActiveState,MainPID,ExecMainStatus,FragmentPath,UnitFileState,Restart,ExecStart,TimersCalendar,TimersMonotonic";

/// One row of `systemctl list-unit-files --output=json`.
#[derive(Deserialize)]
struct UnitFileRow {
    #[serde(default)]
    unit_file: String,
    #[serde(default)]
    state: String,
}

/// The manager of `scope`: `systemctl --user` or `systemctl`.
fn scope_args(scope: Scope) -> Vec<String> {
    if scope == Scope::User { vec!["--user".into()] } else { Vec::new() }
}

/// What `scope` (`user`, `system`, or "" / `all`) reads.
fn scopes(scope: &str) -> &'static [Scope] {
    match scope {
        "user" => &[Scope::User],
        "system" => &[Scope::System],
        _ => &[Scope::System, Scope::User],
    }
}

/// Lists the units systemd starts at boot or login.
pub fn list(deps: &Deps<'_>, opts: &Options) -> Report {
    let mut rep = Report { uid: deps.accounts.euid(), collected_at: GoTime::utc(deps.clock.now()), ..Report::default() };
    for &scope in scopes(&opts.scope) {
        let (items, source) = scope_items(deps, scope);
        rep.items.extend(items);
        rep.sources.push(source);
    }
    rep.items.sort_by(|a, b| (a.label.as_str(), a.scope.as_str()).cmp(&(b.label.as_str(), b.scope.as_str())));
    rep
}

/// Runs a read-only `systemctl`; a non-zero exit is reported by its code and stderr alone, as
/// `show`'s argv names every unit.
fn read(deps: &Deps<'_>, args: Vec<String>) -> Result<Vec<u8>, String> {
    proc::output(deps.runner.as_ref(), &Cmd::new(SYSTEMCTL, args).timeout(READ_TIMEOUT)).map_err(|e| match e {
        proc::RunError::Exit { code, stderr, .. } => format!("exited {code}: {stderr}"),
        other => other.to_string(),
    })
}

/// The name of `scope`'s manager in `Report::sources`.
pub fn source_name(scope: Scope) -> &'static str {
    if scope == Scope::User { "systemctl --user" } else { SOURCE_SYSTEMCTL }
}

/// One manager's startup units and the status of reading them.
fn scope_items(deps: &Deps<'_>, scope: Scope) -> (Vec<Item>, SourceStatus) {
    let status = |status: &str, detail: String| SourceStatus { name: source_name(scope).into(), status: status.into(), detail };
    let mut args = scope_args(scope);
    args.extend(["list-unit-files".to_string(), UNIT_TYPES.into(), "--output=json".into(), "--no-pager".into()]);
    let names = match read(deps, args) {
        Ok(out) => startup_units(&out),
        Err(e) => return (Vec::new(), status(STATUS_ERROR, format!("list-unit-files: {e}"))),
    };
    if names.is_empty() {
        return (Vec::new(), status(STATUS_OK, "0 units".into()));
    }
    let mut args = scope_args(scope);
    args.extend(["show".to_string(), SHOW_PROPERTIES.into(), "--no-pager".into(), "--".into()]);
    args.extend(names);
    match read(deps, args) {
        Ok(out) => {
            let items: Vec<Item> =
                parse_show(&out).iter().filter(|u| first(u, "LoadState") != "not-found").map(|u| item_from_properties(u, scope)).collect();
            let detail = format!("{} units", items.len());
            (items, status(STATUS_OK, detail))
        }
        Err(e) => (Vec::new(), status(STATUS_ERROR, format!("show: {e}"))),
    }
}

/// Whether a unit file state means the unit has an `[Install]` section someone enabled,
/// disabled or masked.
fn is_startup_state(state: &str) -> bool {
    matches!(state, "enabled" | "enabled-runtime" | "disabled" | "masked" | "masked-runtime" | "linked" | "linked-runtime")
}

fn is_listed_unit(name: &str) -> bool {
    let Some((stem, kind)) = name.rsplit_once('.') else { return false };
    matches!(kind, "service" | "timer") && !stem.is_empty() && !stem.ends_with('@')
}

/// The service and timer units in `systemctl list-unit-files` output whose state makes them a
/// startup item: sorted, without duplicates or templates. systemd before 248 prints a table
/// whatever `--output` says; its first two columns are read then.
pub fn startup_units(data: &[u8]) -> Vec<String> {
    let rows: Vec<(String, String)> = match serde_json::from_slice::<Vec<UnitFileRow>>(data) {
        Ok(rows) => rows.into_iter().map(|r| (r.unit_file.rsplit('/').next().unwrap_or_default().to_string(), r.state)).collect(),
        Err(_) => String::from_utf8_lossy(data)
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                Some((words.next()?.to_string(), words.next()?.to_string()))
            })
            .collect(),
    };
    let names: BTreeSet<String> = rows.into_iter().filter(|(n, s)| is_listed_unit(n) && is_startup_state(s)).map(|(n, _)| n).collect();
    names.into_iter().collect()
}

fn first<'p>(props: &'p Properties, key: &str) -> &'p str {
    props.get(key).and_then(|v| v.first()).map_or("", String::as_str)
}

fn all<'p>(props: &'p Properties, key: &str) -> &'p [String] {
    props.get(key).map_or(&[], Vec::as_slice)
}

/// Whether a timer's `TimersMonotonic` entries hold a repeating period.
fn has_period(entries: &[String]) -> bool {
    entries.iter().any(|t| {
        ["OnUnitActiveUSec", "OnUnitInactiveUSec"]
            .iter()
            .any(|k| record_field(t, k).and_then(|s| parse_timespan(&s)).is_some_and(|us| us > 0))
    })
}

/// One unit's item from its `systemctl show` properties.
pub fn item_from_properties(props: &Properties, scope: Scope) -> Item {
    let label = first(props, "Id").to_string();
    let timer = label.ends_with(".timer");
    let state = first(props, "UnitFileState");
    let enabled = matches!(state, "enabled" | "enabled-runtime");
    let disabled = matches!(state, "disabled" | "masked" | "masked-runtime");
    let restart = first(props, "Restart");
    let exec = all(props, "ExecStart").first().map(String::as_str).unwrap_or_default();
    let pid: i64 = first(props, "MainPID").trim().parse().unwrap_or(0);
    let status = first(props, "ExecMainStatus").trim();

    let mut triggers = Vec::new();
    if !restart.is_empty() && restart != "no" {
        triggers.push(TRIGGER_KEEP_ALIVE);
    }
    if enabled && !timer {
        triggers.push(if scope == Scope::User { TRIGGER_LOGIN } else { TRIGGER_BOOT });
    }
    if timer && has_period(all(props, "TimersMonotonic")) {
        triggers.push(TRIGGER_INTERVAL);
    }
    if timer && all(props, "TimersCalendar").iter().any(|t| record_field(t, "OnCalendar").is_some()) {
        triggers.push(TRIGGER_CALENDAR);
    }
    if triggers.is_empty() {
        triggers.push(TRIGGER_ON_DEMAND);
    }
    let triggers: Vec<String> = triggers.into_iter().map(String::from).collect();
    let program_arguments: Vec<String> =
        record_field(exec, "argv[]").map(|a| a.split_whitespace().map(String::from).collect()).unwrap_or_default();
    Item {
        label,
        kind: if timer { KIND_TIMER } else { KIND_SERVICE }.into(),
        scope,
        domain: scope.as_str().into(),
        plist_path: first(props, "FragmentPath").into(),
        program: record_field(exec, "path").unwrap_or_else(|| program_arguments.first().cloned().unwrap_or_default()),
        program_arguments,
        trigger: triggers[0].clone(),
        triggers,
        run_at_load: enabled,
        disabled,
        disabled_by: if disabled { format!("unit file state {state}") } else { String::new() },
        loaded: matches!(first(props, "ActiveState"), "active" | "activating" | "reloading"),
        running: pid > 0,
        pid,
        last_exit: if status.is_empty() || status == "0" { String::new() } else { status.into() },
        sources: vec![SOURCE_SYSTEMCTL.into()],
        ..Item::default()
    }
}

/// The `sudo systemctl` commands an administrator runs to change a system unit.
pub fn system_manual_commands(action: &str, label: &str) -> Vec<String> {
    vec![format!("sudo systemctl {action} --now -- {}", shell_quote(label))]
}

fn refuse(res: &mut ChangeResult, reason: &str, message: String, suggested: Vec<String>) {
    res.refused = true;
    res.reason = reason.into();
    res.message = message;
    res.suggested = suggested;
}

/// Enables or disables the user unit `label` (`scope` "" or `user`); `system` is refused with
/// the commands to run. `Err` is the text printed after `startup <action>: `.
pub fn change(deps: &Deps<'_>, action: &str, label: &str, scope: &str) -> (ChangeResult, Option<String>) {
    let mut res = ChangeResult { action: action.into(), label: label.into(), ..ChangeResult::default() };
    if !matches!(scope, "" | "user" | "system") {
        let msg = format!("only --scope user can be changed by spectra; {scope}-scope items need root");
        refuse(&mut res, REFUSE_SCOPE, msg, Vec::new());
        return (res, None);
    }
    let rep = list(deps, &Options { scope: String::new(), ..Options::default() });
    // A user change needs the user manager's view; a system refusal changes nothing and does not.
    if let Some(s) = rep.sources.iter().find(|s| scope != "system" && s.status != STATUS_OK && s.name == source_name(Scope::User)) {
        return (res, Some(format!("{action} {label}: can't read systemd state ({}: {} {})", s.name, s.status, s.detail)));
    }
    let user = rep.items.iter().find(|it| it.label == label && it.scope == Scope::User).cloned();
    let system = rep.items.iter().find(|it| it.label == label && it.scope == Scope::System).cloned();
    if scope == "system" || user.is_none() {
        let Some(item) = system else {
            let msg = format!("no startup unit named {}; run `spectra startup list` to see labels", spectra_host::goerr::quote(label));
            refuse(&mut res, REFUSE_UNKNOWN, msg, Vec::new());
            return (res, None);
        };
        res.domain = item.domain.clone();
        let msg = format!("{label} is a system unit ({}); spectra changes only user units (systemctl --user). Run:", item.plist_path);
        res.before = Some(item);
        refuse(&mut res, REFUSE_SYSTEM, msg, system_manual_commands(action, label));
        return (res, None);
    }
    let item = user.unwrap_or_default();
    res.domain = item.domain.clone();
    res.before = Some(item);
    let mut_err = mutate(deps, &mut res);
    let after = list(deps, &Options { scope: Scope::User.as_str().into(), ..Options::default() });
    res.after = after.items.into_iter().find(|it| it.label == label);
    res.mismatch = verify(&res);
    (res, mut_err)
}

/// `systemctl --user <action> --now -- <unit>`, recorded in `res`.
fn mutate(deps: &Deps<'_>, res: &mut ChangeResult) -> Option<String> {
    let args = vec!["--user".to_string(), res.action.clone(), "--now".into(), "--".into(), res.label.clone()];
    let out = deps.runner.run(&Cmd::new(SYSTEMCTL, args.clone()).timeout(CHANGE_TIMEOUT));
    let argv: Vec<String> = std::iter::once(SYSTEMCTL.to_string()).chain(args.iter().cloned()).collect();
    match out {
        Ok(o) => {
            let cmd = Command { argv, exit_code: o.exit_code, stderr: String::from_utf8_lossy(&o.stderr).trim().to_string() };
            let err = (cmd.exit_code != 0).then(|| format!("systemctl {} exited {}: {}", args.join(" "), cmd.exit_code, cmd.stderr));
            res.commands.push(cmd);
            err
        }
        Err(e) => {
            res.commands.push(Command { argv, exit_code: 0, stderr: String::new() });
            Some(format!("systemctl {}: {e}", res.action))
        }
    }
}

/// How the re-read state differs from what the change asked for.
fn verify(res: &ChangeResult) -> String {
    let Some(a) = &res.after else { return "the item was not found when re-read after the change".into() };
    if res.action == "disable" {
        if !a.disabled {
            return "systemctl still reports the unit enabled".into();
        }
        if a.loaded {
            return "the unit is still active".into();
        }
    } else if a.disabled {
        return "systemctl still reports the unit disabled".into();
    }
    String::new()
}

#[cfg(test)]
mod tests;
