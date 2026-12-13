//! The Linux backend of [`super`]: systemd service units reported as the same [`LaunchJob`]s
//! `launchctl` and the job plists produce on macOS.
//!
//! The unit names come from `systemctl list-units --all` (loaded units) and `list-unit-files`
//! (installed ones), both as JSON (or their table, which systemd before 248 prints instead); one
//! `systemctl show` over the services and timers among them supplies the rest. `--user` selects the user manager; `all` reads both managers.
//!
//! A service maps as follows: the unit name is the label, `MainPID` the pid, `ExecMainStatus`
//! the last exit status, `FragmentPath` (and its modification time) the plist path. A
//! `disabled` or `masked` `UnitFileState` is `disabled`, `enabled` is `run_at_load`, and a
//! `Restart=` other than `no` is `keep_alive`. The first `ExecStart` gives the program and its
//! arguments. A timer that activates the service adds its `OnCalendar` expressions to
//! `start_calendar` (joined with `"; "`) and an `OnUnitActiveSec`/`OnUnitInactiveSec` period, in
//! seconds, to `start_interval`. Units systemd cannot find and template units are left out.
//!
//! As with `launchctl` on macOS, a manager that cannot be reached (no systemd, no user bus)
//! contributes no jobs rather than failing the listing.

use serde::Deserialize;
use spectra_base::gojson::GoTime;
use spectra_base::proc::{self, Cmd};
use std::collections::BTreeMap;

use super::{Deps, LaunchInventory, LaunchJob, compute_on_demand, file_mtime, normalize_domain};

/// The systemd manager's control tool, found on `PATH`.
pub const SYSTEMCTL: &str = "systemctl";

const UNIT_TYPES: &str = "--type=service,timer";

/// The `systemctl show` properties [`list`] reads, for services and timers alike.
const SHOW_PROPERTIES: &str =
    "--property=Id,LoadState,MainPID,ExecMainStatus,FragmentPath,Restart,UnitFileState,ExecStart,Unit,TimersCalendar,TimersMonotonic";

/// One row of `systemctl list-units --output=json`.
#[derive(Deserialize)]
struct UnitRow {
    #[serde(default)]
    unit: String,
}

/// One row of `systemctl list-unit-files --output=json`.
#[derive(Deserialize)]
struct UnitFileRow {
    #[serde(default)]
    unit_file: String,
}

/// The properties `systemctl show` printed for one unit; a repeated property (`ExecStart`,
/// `TimersCalendar`) keeps every value in order.
pub type Properties = BTreeMap<String, Vec<String>>;

/// The units of `domain` (`system`, `user` or `all`) as jobs, by label and then domain.
pub fn list(deps: &Deps<'_>, domain: &str) -> LaunchInventory {
    let scopes: &[&str] = match normalize_domain(domain) {
        "user" => &["user"],
        "all" => &["system", "user"],
        _ => &["system"],
    };
    let mut jobs: Vec<LaunchJob> = scopes.iter().flat_map(|scope| scope_jobs(deps, scope)).collect();
    jobs.sort_by(|a, b| (a.label.as_str(), a.domain.as_str()).cmp(&(b.label.as_str(), b.domain.as_str())));
    LaunchInventory { jobs: Some(jobs), collected_at: GoTime::utc(deps.now) }
}

fn scope_jobs(deps: &Deps<'_>, scope: &str) -> Vec<LaunchJob> {
    let names = unit_names(deps, scope);
    if names.is_empty() {
        return Vec::new();
    }
    let mut args = scope_args(scope);
    args.extend(["show".to_string(), SHOW_PROPERTIES.to_string(), "--no-pager".into(), "--".into()]);
    args.extend(names);
    let Ok(out) = proc::output(deps.runner, &Cmd::new(SYSTEMCTL, args)) else {
        return Vec::new();
    };
    jobs_from_show(deps, &parse_show(&out), scope)
}

fn scope_args(scope: &str) -> Vec<String> {
    if scope == "user" { vec!["--user".into()] } else { Vec::new() }
}

/// The service and timer units `list-units --all` and `list-unit-files` name, sorted and
/// without duplicates or templates (`name@.service`).
fn unit_names(deps: &Deps<'_>, scope: &str) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    let listing = |verb: &str| {
        let mut args = scope_args(scope);
        args.push(verb.to_string());
        if verb == "list-units" {
            args.push("--all".into());
        }
        args.extend([UNIT_TYPES.to_string(), "--output=json".into(), "--no-pager".into()]);
        proc::output(deps.runner, &Cmd::new(SYSTEMCTL, args)).unwrap_or_default()
    };
    names.extend(parse_list_units(&listing("list-units")));
    names.extend(parse_list_unit_files(&listing("list-unit-files")));
    names.into_iter().filter(|n| is_listed_unit(n)).collect()
}

fn is_listed_unit(name: &str) -> bool {
    let Some((stem, kind)) = name.rsplit_once('.') else { return false };
    matches!(kind, "service" | "timer") && !stem.is_empty() && !stem.ends_with('@')
}

/// The unit names in `systemctl list-units --output=json`; output that does not decode names
/// none.
pub fn parse_list_units(data: &[u8]) -> Vec<String> {
    match serde_json::from_slice::<Vec<UnitRow>>(data) {
        Ok(rows) => rows.into_iter().map(|r| r.unit).collect(),
        Err(_) => table_unit_names(data),
    }
}

/// The unit names in `systemctl list-unit-files --output=json` (the base name, should a row
/// hold a path).
pub fn parse_list_unit_files(data: &[u8]) -> Vec<String> {
    match serde_json::from_slice::<Vec<UnitFileRow>>(data) {
        Ok(rows) => rows.into_iter().map(|r| r.unit_file.rsplit('/').next().unwrap_or_default().to_string()).collect(),
        Err(_) => table_unit_names(data),
    }
}

/// The first column of a listing printed as a table: systemd before 248 ignores `--output=json`
/// for `list-units` and `list-unit-files`. A leading state marker (`●`, `*`) is skipped; header
/// and legend words are dropped later, as they are not service or timer names.
fn table_unit_names(data: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(data)
        .lines()
        .filter_map(|line| line.split_whitespace().find(|w| !matches!(*w, "●" | "*")).map(String::from))
        .collect()
}

/// Splits `systemctl show` output into one property map per unit: blocks are separated by a
/// blank line, each line is `Key=Value`.
pub fn parse_show(data: &[u8]) -> Vec<Properties> {
    let text = String::from_utf8_lossy(data);
    let mut units = Vec::new();
    let mut current = Properties::new();
    for line in text.split('\n') {
        if line.trim().is_empty() {
            if !current.is_empty() {
                units.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            current.entry(key.to_string()).or_default().push(value.to_string());
        }
    }
    if !current.is_empty() {
        units.push(current);
    }
    units
}

fn first<'p>(props: &'p Properties, key: &str) -> &'p str {
    props.get(key).and_then(|v| v.first()).map_or("", String::as_str)
}

fn all<'p>(props: &'p Properties, key: &str) -> &'p [String] {
    props.get(key).map_or(&[], Vec::as_slice)
}

/// What the timers among `units` add to the services they activate: calendar expressions and a
/// period in seconds, by service name.
#[derive(Default)]
struct Schedule {
    calendar: Vec<String>,
    interval: i64,
}

fn schedules(units: &[Properties]) -> BTreeMap<String, Schedule> {
    let mut by_service: BTreeMap<String, Schedule> = BTreeMap::new();
    for timer in units.iter().filter(|u| first(u, "Id").ends_with(".timer")) {
        let service = first(timer, "Unit");
        if service.is_empty() {
            continue;
        }
        let s = by_service.entry(service.to_string()).or_default();
        s.calendar.extend(all(timer, "TimersCalendar").iter().filter_map(|t| record_field(t, "OnCalendar")));
        if s.interval == 0 {
            s.interval = all(timer, "TimersMonotonic").iter().find_map(|t| monotonic_period(t)).unwrap_or(0);
        }
    }
    by_service
}

/// The period of an `OnUnitActiveUSec`/`OnUnitInactiveUSec` timer entry, in whole seconds.
fn monotonic_period(entry: &str) -> Option<i64> {
    ["OnUnitActiveUSec", "OnUnitInactiveUSec"]
        .iter()
        .find_map(|base| record_field(entry, base))
        .and_then(|span| parse_timespan(&span))
        .map(|us| us / 1_000_000)
        .filter(|s| *s > 0)
}

fn jobs_from_show(deps: &Deps<'_>, units: &[Properties], scope: &str) -> Vec<LaunchJob> {
    let schedules = schedules(units);
    units
        .iter()
        .filter(|u| first(u, "Id").ends_with(".service") && first(u, "LoadState") != "not-found")
        .map(|u| {
            let mut job = job_from_properties(u, scope);
            job.plist_mtime = fragment_mtime(deps, &job.plist_path);
            if let Some(s) = schedules.get(&job.label) {
                job.start_calendar = s.calendar.join("; ");
                job.start_interval = s.interval;
            }
            job.on_demand = compute_on_demand(&job);
            job
        })
        .collect()
}

/// One service's job from its `systemctl show` properties, before its timers and unit file
/// time are added.
pub fn job_from_properties(props: &Properties, scope: &str) -> LaunchJob {
    let state = first(props, "UnitFileState");
    let restart = first(props, "Restart");
    let exec = all(props, "ExecStart").first().map(String::as_str).unwrap_or_default();
    LaunchJob {
        label: first(props, "Id").to_string(),
        domain: scope.to_string(),
        pid: parse_i32(first(props, "MainPID")),
        last_exit_status: parse_i32(first(props, "ExecMainStatus")),
        disabled: matches!(state, "disabled" | "masked" | "masked-runtime"),
        run_at_load: matches!(state, "enabled" | "enabled-runtime"),
        keep_alive: !restart.is_empty() && restart != "no",
        program: record_field(exec, "path").unwrap_or_default(),
        program_arguments: record_field(exec, "argv[]").map(|a| a.split_whitespace().map(String::from).collect()).unwrap_or_default(),
        plist_path: first(props, "FragmentPath").to_string(),
        ..LaunchJob::default()
    }
}

fn parse_i32(value: &str) -> i32 {
    value.trim().parse().unwrap_or(0)
}

/// A field of one of `systemctl show`'s records, `{ key=value ; key=value ; ... }`: the text
/// after `key=` up to the next ` ; ` or the closing ` }`.
pub fn record_field(record: &str, key: &str) -> Option<String> {
    let body = record.trim().strip_prefix('{').unwrap_or(record).trim_end();
    let body = body.strip_suffix('}').unwrap_or(body);
    body.split(" ; ").map(str::trim).find_map(|part| part.strip_prefix(key)?.strip_prefix('=').map(String::from))
}

/// A systemd time span (`1h 30min`, `15min`, `500ms`, `2d`) in microseconds; a bare number is
/// seconds.
pub fn parse_timespan(span: &str) -> Option<i64> {
    let mut total: i64 = 0;
    for word in span.split_whitespace() {
        let split = word.find(|c: char| !c.is_ascii_digit()).unwrap_or(word.len());
        let (digits, unit) = word.split_at(split);
        let n: i64 = digits.parse().ok()?;
        total = total.checked_add(n.checked_mul(unit_micros(unit)?)?)?;
    }
    (total > 0).then_some(total)
}

fn unit_micros(unit: &str) -> Option<i64> {
    Some(match unit {
        "us" | "usec" => 1,
        "ms" | "msec" => 1_000,
        "" | "s" | "sec" | "second" | "seconds" => 1_000_000,
        "m" | "min" | "minute" | "minutes" => 60_000_000,
        "h" | "hr" | "hour" | "hours" => 3_600_000_000,
        "d" | "day" | "days" => 86_400_000_000,
        "w" | "week" | "weeks" => 604_800_000_000,
        _ => return None,
    })
}

fn fragment_mtime(deps: &Deps<'_>, path: &str) -> GoTime {
    if path.is_empty() {
        return GoTime::default();
    }
    file_mtime(deps, path).unwrap_or_default()
}

#[cfg(test)]
mod tests;
