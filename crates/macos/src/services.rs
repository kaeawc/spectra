//! launchd jobs (Go's `internal/services`): the job plists under the launchd directories merged
//! with `launchctl list`'s pids and exit statuses. Plists are read through
//! [`spectra_base::fs::Fs`] and `launchctl` runs through [`spectra_base::proc::Runner`]. On Linux
//! the same listing reads systemd's service units through `systemctl` ([`systemd`]).

use crate::gostrings::go_to_lower;
use std::collections::BTreeMap;
use std::path::Path;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use spectra_base::fs::{FileType, Fs};
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::Kind;
use spectra_base::plist::Value;
use spectra_base::proc::{self, Cmd, Runner};

use crate::detect::gopath;
use crate::plistany;

pub mod systemd;

const LAUNCHCTL: &str = "/bin/launchctl";

/// One launchd job (Go's `services.LaunchJob`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LaunchJob {
    pub label: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub domain: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i32,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub last_exit_status: i32,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub on_demand: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub disabled: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub keep_alive: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub run_at_load: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub program: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub program_arguments: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub plist_path: String,
    /// Go's `time.Time` is a struct, so `omitempty` keeps the zero time.
    pub plist_mtime: GoTime,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub start_interval: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub start_calendar: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub watch_paths: Vec<String>,
    /// The plist key macOS 13+ uses to attribute a job to the app that installed it.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub associated_bundle_identifiers: Vec<String>,
}

/// The jobs and when they were read (Go's `services.LaunchInventory`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LaunchInventory {
    /// `None` is Go's nil slice (`"jobs": null`): a snapshot that skipped services, or a stored
    /// blob that predates the section. A collected inventory is always `Some`.
    pub jobs: Option<Vec<LaunchJob>>,
    pub collected_at: GoTime,
}

impl LaunchInventory {
    /// The jobs; a nil list reads as empty.
    pub fn jobs(&self) -> &[LaunchJob] {
        self.jobs.as_deref().unwrap_or_default()
    }
}

/// What [`list`] reads (Go's `services.Options` without its seams).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// `system` (also for "" and anything unknown), `user` or `all`.
    pub domain: String,
    /// The user's home, for `~/Library/LaunchAgents`; "" leaves that directory out.
    pub home: String,
    /// Overrides the launchd directories (tests).
    pub plist_dirs: Vec<String>,
    /// Which backend answers: launchd on macOS, systemd on Linux; the default is the host's.
    pub os: Kind,
}

/// The seams [`list`] reads through.
pub struct Deps<'a> {
    pub fs: &'a dyn Fs,
    pub runner: &'a dyn Runner,
    /// The zone plist modification times are shown in (Go's `time.Local`).
    pub tz: &'a TimeZone,
    pub now: Timestamp,
}

/// Narrows a job list the way `spectra services` flags do (Go's `services.Filter`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Keeps jobs whose label contains it, case-insensitively.
    pub label: String,
    /// Keeps jobs with a pid.
    pub running: bool,
    /// Keeps on-demand jobs.
    pub on_demand: bool,
}

impl Filter {
    /// The jobs the filter keeps.
    pub fn apply(&self, jobs: Vec<LaunchJob>) -> Vec<LaunchJob> {
        if self.label.is_empty() && !self.running && !self.on_demand {
            return jobs;
        }
        let label = go_lower(&self.label);
        jobs.into_iter()
            .filter(|j| label.is_empty() || go_lower(&j.label).contains(&label))
            .filter(|j| !self.running || j.pid != 0)
            .filter(|j| !self.on_demand || j.on_demand)
            .collect()
    }
}

/// Go's `strings.ToLower`.
fn go_lower(s: &str) -> String {
    go_to_lower(s)
}

/// Whether [`list`] understands `domain` by name (Go's `services.ValidDomain`).
pub fn valid_domain(domain: &str) -> bool {
    matches!(domain, "" | "system" | "user" | "all")
}

/// Lists the jobs and applies `filter` (Go's `services.Report`): what `spectra services --json`
/// prints.
pub fn report(deps: &Deps<'_>, opts: &Options, filter: &Filter) -> LaunchInventory {
    let mut inv = list(deps, opts);
    inv.jobs = inv.jobs.map(|jobs| filter.apply(jobs));
    inv
}

/// The plist jobs of the domain merged with `launchctl list`, by label (Go's `services.List`).
/// A plist read later replaces an earlier one with the same label; `launchctl list` supplies pid
/// and last exit status, and with `all` adds the loaded jobs no plist describes. On Linux, the
/// domain's systemd services ([`systemd::list`]).
pub fn list(deps: &Deps<'_>, opts: &Options) -> LaunchInventory {
    if opts.os.resolve() == Kind::Linux {
        return systemd::list(deps, &opts.domain);
    }
    let domain = normalize_domain(&opts.domain);
    let mut by_label: BTreeMap<String, LaunchJob> = BTreeMap::new();
    for job in read_plist_jobs(deps, opts, domain) {
        by_label.insert(job.label.clone(), job);
    }
    if let Ok(out) = proc::output(deps.runner, &Cmd::new(LAUNCHCTL, ["list"])) {
        for job in parse_launchctl_list(&out) {
            if let Some(existing) = by_label.get_mut(&job.label) {
                existing.pid = job.pid;
                existing.last_exit_status = job.last_exit_status;
            } else if domain == "all" {
                by_label.insert(job.label.clone(), job);
            }
        }
    }
    let jobs = by_label
        .into_values()
        .map(|mut j| {
            j.on_demand = compute_on_demand(&j);
            j
        })
        .collect();
    LaunchInventory { jobs: Some(jobs), collected_at: GoTime::utc(deps.now) }
}

/// Whether `launchctl print <domain>/<label>` succeeds (Go's `services.IsLoadedWithRunner`); a
/// label already holding a `/` is printed as given.
pub fn is_loaded_with_runner(runner: &dyn Runner, domain: &str, label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    let service = if label.contains('/') { label.to_string() } else { format!("{}/{label}", normalize_domain(domain)) };
    proc::output(runner, &Cmd::new(LAUNCHCTL, ["print", service.as_str()])).is_ok()
}

/// Reads `launchctl list`: `PID Status Label` rows, `-` for none (Go's `ParseLaunchctlList`).
pub fn parse_launchctl_list(data: &[u8]) -> Vec<LaunchJob> {
    String::from_utf8_lossy(data)
        .split('\n')
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 3 || fields[0] == "PID" {
                return None;
            }
            Some(LaunchJob {
                label: fields[2].to_string(),
                domain: "loaded".into(),
                pid: parse_launchctl_int(fields[0]),
                last_exit_status: parse_launchctl_int(fields[1]),
                ..LaunchJob::default()
            })
        })
        .collect()
}

/// Go's `strconv.ParseInt(v, 10, 32)` keeping its clamped value on overflow, 0 when unparsable.
fn parse_launchctl_int(value: &str) -> i32 {
    if value == "-" {
        return 0;
    }
    match value.parse::<i64>() {
        Ok(n) => i32::try_from(n).unwrap_or(if n < 0 { i32::MIN } else { i32::MAX }),
        Err(_) => overflow_clamp(value),
    }
}

/// What `strconv.ParseInt` returns with its range error: the bound in the number's direction.
fn overflow_clamp(value: &str) -> i32 {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    if value.starts_with('-') { i32::MIN } else { i32::MAX }
}

fn read_plist_jobs(deps: &Deps<'_>, opts: &Options, domain: &str) -> Vec<LaunchJob> {
    let dirs = if opts.plist_dirs.is_empty() { plist_dirs(domain, &opts.home) } else { opts.plist_dirs.clone() };
    let mut jobs = Vec::new();
    for dir in dirs {
        let _ = walk_dir(deps.fs, &dir, &mut |path, file_type| {
            if file_type == FileType::Dir || gopath_ext(path) != ".plist" {
                return;
            }
            if let Ok(job) = read_launch_plist(deps, path, domain_for_plist_path(path))
                && !job.label.is_empty()
            {
                jobs.push(job);
            }
        });
    }
    jobs
}

/// Go's `filepath.WalkDir` as `services` uses it: lexical order, symlinks not followed, and the
/// first error (the root missing, a directory unreadable) ends the walk.
fn walk_dir(fs: &dyn Fs, root: &str, visit: &mut dyn FnMut(&str, FileType)) -> std::io::Result<()> {
    let info = fs.symlink_metadata(Path::new(root))?;
    walk_entry(fs, root, info.file_type, visit)
}

fn walk_entry(fs: &dyn Fs, path: &str, file_type: FileType, visit: &mut dyn FnMut(&str, FileType)) -> std::io::Result<()> {
    visit(path, file_type);
    if file_type != FileType::Dir {
        return Ok(());
    }
    for e in fs.read_dir(Path::new(path))? {
        walk_entry(fs, &gopath::join(&[path, &e.name]), e.file_type, visit)?;
    }
    Ok(())
}

/// Go's `filepath.Ext`.
fn gopath_ext(path: &str) -> &str {
    let base_start = path.rfind('/').map_or(0, |i| i + 1);
    match path[base_start..].rfind('.') {
        Some(i) => &path[base_start + i..],
        None => "",
    }
}

fn plist_dirs(domain: &str, home: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    if domain == "system" || domain == "all" {
        dirs.push("/System/Library/LaunchDaemons".to_string());
        dirs.push("/Library/LaunchDaemons".to_string());
    }
    if (domain == "user" || domain == "all") && !home.is_empty() {
        dirs.push(gopath::join(&[home, "Library", "LaunchAgents"]));
    }
    dirs
}

fn read_launch_plist(deps: &Deps<'_>, path: &str, domain: &str) -> Result<LaunchJob, String> {
    let data = deps.fs.read(Path::new(path)).map_err(|e| e.to_string())?;
    let mtime = file_mtime(deps, path).map_err(|e| e.to_string())?;
    parse_launch_plist(&data, path, domain, mtime)
}

/// The modification time of `path` in the zone of `deps`; the zero time when it has none.
fn file_mtime(deps: &Deps<'_>, path: &str) -> std::io::Result<GoTime> {
    let info = deps.fs.metadata(Path::new(path))?;
    Ok(info
        .modified
        .and_then(|(s, ns)| Timestamp::new(s, i32::try_from(ns).ok()?).ok())
        .map(|t| GoTime { instant: t, offset: deps.tz.to_offset(t) })
        .unwrap_or_default())
}

/// Decodes the launchd job plist `data` read from `path` (Go's `services.ParseLaunchPlist`). It
/// does no I/O, so callers with their own filesystem reuse it.
pub fn parse_launch_plist(data: &[u8], path: &str, domain: &str, mtime: GoTime) -> Result<LaunchJob, String> {
    let root = plistany::decode_dict(data).map_err(|e| format!("decode {path}: {e}"))?;
    Ok(job_from_plist(&root, path, domain, mtime))
}

/// Go's `jobFromPlist`.
pub fn job_from_plist(root: &BTreeMap<String, Value>, path: &str, domain: &str, mtime: GoTime) -> LaunchJob {
    LaunchJob {
        label: string_value(root, "Label"),
        domain: domain.to_string(),
        disabled: bool_value(root, "Disabled"),
        keep_alive: keep_alive_value(root.get("KeepAlive")),
        run_at_load: bool_value(root, "RunAtLoad"),
        program: string_value(root, "Program"),
        plist_path: path.to_string(),
        plist_mtime: mtime,
        start_interval: int_value(root, "StartInterval"),
        start_calendar: root
            .get("StartCalendarInterval")
            .map(|v| plistany::marshal(v).unwrap_or_else(|| plistany::sprint(v)))
            .unwrap_or_default(),
        watch_paths: string_slice(root.get("WatchPaths")),
        program_arguments: string_slice(root.get("ProgramArguments")),
        associated_bundle_identifiers: string_slice(root.get("AssociatedBundleIdentifiers")),
        ..LaunchJob::default()
    }
}

fn compute_on_demand(job: &LaunchJob) -> bool {
    !job.keep_alive && !job.run_at_load && job.start_interval == 0 && job.start_calendar.is_empty() && job.watch_paths.is_empty()
}

fn normalize_domain(domain: &str) -> &str {
    match domain {
        "user" => "user",
        "all" => "all",
        _ => "system",
    }
}

fn domain_for_plist_path(path: &str) -> &'static str {
    if path.contains("/LaunchAgents/") { "user" } else { "system" }
}

/// Go's `stringValue`: a string as is, anything else as `fmt.Sprint` prints it.
fn string_value(m: &BTreeMap<String, Value>, key: &str) -> String {
    m.get(key).map(plistany::sprint).unwrap_or_default()
}

fn bool_value(m: &BTreeMap<String, Value>, key: &str) -> bool {
    matches!(m.get(key), Some(Value::Bool(true)))
}

fn keep_alive_value(raw: Option<&Value>) -> bool {
    match raw {
        Some(Value::Bool(b)) => *b,
        Some(Value::Dict(d)) => !d.is_empty(),
        _ => false,
    }
}

/// Go's `intValue`: `strconv.Atoi(fmt.Sprint(v))` when positive, else 0.
fn int_value(m: &BTreeMap<String, Value>, key: &str) -> i64 {
    m.get(key).and_then(|v| go_atoi(&plistany::sprint(v))).filter(|n| *n > 0).unwrap_or(0)
}

/// Go's `strconv.Atoi`: optional sign, ASCII digits, 64-bit range.
fn go_atoi(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Go's `stringSlice`: the strings of an array, a string as one element, else none.
fn string_slice(raw: Option<&Value>) -> Vec<String> {
    match raw {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests;
