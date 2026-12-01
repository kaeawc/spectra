//! Acting on a plan (Go's `apply.go`): re-derive every item from the current state, skip drift,
//! refuse while the app runs (or SIGTERM it with `--quit`, never SIGKILL), move the bundle into
//! one new Trash folder, boot out the user's own launch agents, then move the remaining items.
//! It never deletes; root-owned, shared and receipt-installed items are reported with a command.

use std::time::Duration;

use serde::Serialize;
use spectra_base::gojson::is_empty;
use spectra_base::proc::{Cmd, output};
use spectra_host::pressure::gopath;

use super::fs::{self as ufs};
use super::guard::{check_item_path, check_resolved_parent, id_path};
use super::identity::{id_segments, is_apple_id, read_identity, same_identity, under_any, validate_identity};
use super::matcher::{action_for, collect, collect_leftovers, root_command};
use super::others::OtherApps;
use super::{App, ERR_SYSTEM_APP, Error, ErrorKind, Item, Options, PLAN_SCHEMA, Plan, Process, Resolved, action, app_processes, kind};
use crate::gostrings::{go_equal_fold, go_to_lower};

pub const ERR_PROCESSES_RUNNING: &str = "the app is running; quit it or pass --quit";
pub const ERR_QUIT_TIMEOUT: &str = "processes still running after SIGTERM";
pub const ERR_PLAN_REJECTED: &str = "plan rejected";
pub const ERR_RUN_AS_ROOT: &str = "run apply as the user who owns the files, not root";
pub const ERR_BUNDLE_MISSING: &str =
    "the plan's app bundle is gone or is no longer that app; pass --leftovers to move only its exact bundle-id folders";
pub const ERR_BUNDLE_NOT_MOVABLE: &str =
    "the app bundle will not be moved, so its data is left alone; pass --data-only to move the data anyway";
pub const ERR_RELAUNCHED: &str = "the app started again after it quit";

/// How long apply waits for SIGTERMed processes to exit.
const QUIT_WAIT: Duration = Duration::from_secs(10);
/// How often it looks again meanwhile.
const QUIT_POLL: Duration = Duration::from_millis(250);

/// What apply may do (Go's `ApplyOptions`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyOptions {
    pub include_low_confidence: bool,
    pub dry_run: bool,
    pub quit: bool,
    /// Allows a plan whose bundle is gone; only exact `<location>/<bundle id>` paths are acted on.
    pub leftovers: bool,
    /// Moves the app's data even when the bundle cannot be moved.
    pub data_only: bool,
}

/// An item moved (or, in a dry run, to be moved) to the Trash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Moved {
    pub path: String,
    pub kind: String,
    pub to: String,
}

/// A planned item that was left alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub path: String,
    pub kind: String,
    pub reason: String,
}

/// An item Spectra will not touch, with a command for the user; empty when an earlier entry's
/// command already covers it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NeedsRoot {
    pub path: String,
    pub kind: String,
    pub command: String,
}

/// A `launchctl bootout` of a user launch agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Bootout {
    pub target: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub error: String,
    /// Set when the bootout failed for a reason other than the job not being loaded; the agent's
    /// plist is then left in place.
    #[serde(skip_serializing_if = "is_empty")]
    pub failed: bool,
}

/// The outcome of [`apply`] (Go's `Result`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Result {
    pub dry_run: bool,
    #[serde(skip_serializing_if = "is_empty")]
    pub leftovers: bool,
    pub app: String,
    pub bundle_id: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub trash_dir: String,
    pub moved: Vec<Moved>,
    pub skipped: Vec<Skipped>,
    pub needs_root: Vec<NeedsRoot>,
    pub running: Vec<Process>,
    pub terminated: Vec<Process>,
    pub bootouts: Vec<Bootout>,
    #[serde(skip_serializing_if = "is_empty")]
    pub relaunched: Vec<Process>,
}

impl Result {
    fn new(p: &Plan, dry: bool) -> Result {
        Result {
            dry_run: dry,
            leftovers: false,
            app: p.app.path.clone(),
            bundle_id: p.app.bundle_id.clone(),
            trash_dir: String::new(),
            moved: Vec::new(),
            skipped: Vec::new(),
            needs_root: Vec::new(),
            running: Vec::new(),
            terminated: Vec::new(),
            bootouts: Vec::new(),
            relaunched: Vec::new(),
        }
    }

    fn skip(&mut self, it: &Item, reason: impl Into<String>) {
        self.skipped.push(Skipped { path: it.path.clone(), kind: it.kind.clone(), reason: reason.into() });
    }
}

fn rejected(why: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::PlanRejected, format!("{ERR_PLAN_REJECTED}: {why}"))
}

/// Acts on the items of `plan` only (Go's `Apply`). Each item is re-derived from the current
/// state and skipped on drift; an item the app no longer matches at all rejects the whole plan
/// before anything changes. The result is returned with the error too, as Go's is.
pub fn apply(opts: &Options<'_>, plan: &Plan, ao: ApplyOptions) -> (Result, Option<Error>) {
    let mut res = Result::new(plan, ao.dry_run);
    let err = run(opts, plan, ao, &mut res).err();
    (res, err)
}

fn run(opts: &Options<'_>, plan: &Plan, ao: ApplyOptions, res: &mut Result) -> std::result::Result<(), Error> {
    opts.supported()?;
    let o = opts.resolved();
    if o.uid == 0 {
        return Err(Error::new(ErrorKind::RunAsRoot, ERR_RUN_AS_ROOT));
    }
    let (ident, leftovers) = verify_plan_identity(&o, plan, ao)?;
    res.leftovers = leftovers;
    check_plan_paths(&o, plan)?;
    let fresh = if leftovers { collect_leftovers(&o, &ident) } else { collect(&o, &ident).items };
    let todo = triage(&o, &ident, plan, &fresh, ao, leftovers, res)?;
    if !ufs::is_dir(o.fs, &o.trash) {
        return Err(Error::other(format!("trash {} is not a directory", o.trash)));
    }
    if !leftovers && !ao.data_only && !todo.iter().any(|it| it.kind == kind::BUNDLE) {
        return Err(Error::new(ErrorKind::BundleNotMovable, format!("{ERR_BUNDLE_NOT_MOVABLE} ({})", bundle_blocker(res, &ident.path))));
    }
    quit_and_move(&o, &ident, todo, ao, res)
}

/// Stops the app, moves the bundle, boots out its agents, then moves the remaining items.
/// Agents are booted out only after every process has exited and the bundle has moved, so a
/// failed quit or a bundle that will not move leaves launchd untouched.
fn quit_and_move(o: &Resolved<'_>, ident: &App, mut todo: Vec<Item>, ao: ApplyOptions, res: &mut Result) -> std::result::Result<(), Error> {
    let running = app_processes(&(o.procs)(), &ident.path);
    res.running.extend(running.iter().cloned());
    if !running.is_empty() && !ao.quit {
        return Err(Error::new(ErrorKind::ProcessesRunning, format!("{ERR_PROCESSES_RUNNING} ({} processes)", running.len())));
    }
    stop_processes(o, &ident.path, &running, ao.dry_run, res)?;
    if todo.is_empty() {
        return Ok(());
    }
    let mut mv = Mover::new(o, ao.dry_run);
    if let Err(e) = mv.make_trash_dir(ident, res) {
        for it in &todo {
            res.skip(it, format!("move failed: {e}"));
        }
        return Err(Error::other(format!("no Trash folder, so nothing was booted out or moved: {e}")));
    }
    // Go's sort.SliceStable with the bundle first.
    todo.sort_by_key(|it| it.kind != kind::BUNDLE);
    let mut rest: Vec<Item> = todo.clone();
    let mut bundle_dest = String::new();
    if todo[0].kind == kind::BUNDLE {
        rest = todo[1..].to_vec();
        match mv.move_item(&todo[0], res) {
            Some(dest) => bundle_dest = dest,
            None if !ao.data_only => {
                for it in &rest {
                    res.skip(
                        it,
                        "not moved: the app bundle could not be moved, so no launch agent was booted out (pass --data-only to move data anyway)",
                    );
                }
                return Ok(());
            }
            None => {}
        }
    }
    let failed = bootout_agents(o, ident, &rest, ao.dry_run, res);
    let rest = keep_loaded(rest, &failed, res);
    if !ao.dry_run
        && let Err(e) = check_relaunch(o, ident, &bundle_dest, res)
    {
        for it in &rest {
            res.skip(it, "not moved: the app started again");
        }
        return Err(e);
    }
    for it in &rest {
        mv.move_item(it, res);
    }
    Ok(())
}

/// Looks for app processes that appeared after the quit, from the bundle's old path or from
/// where it was moved in the Trash.
fn check_relaunch(o: &Resolved<'_>, ident: &App, bundle_dest: &str, res: &mut Result) -> std::result::Result<(), Error> {
    let procs = (o.procs)();
    let mut again = app_processes(&procs, &ident.path);
    if !bundle_dest.is_empty() {
        again.extend(app_processes(&procs, bundle_dest));
    }
    if again.is_empty() {
        return Ok(());
    }
    let n = again.len();
    res.relaunched = again;
    let mut where_ = "nothing was moved".to_string();
    if !bundle_dest.is_empty() {
        where_ = format!(
            "the bundle is already in {bundle_dest} and nothing else was moved; quit the app, move the bundle back to {}, then plan and apply again",
            ident.path
        );
    }
    Err(Error::new(
        ErrorKind::Relaunched,
        format!("{ERR_RELAUNCHED}: {n} processes run from the bundle after {} launch agents were booted out; {where_}", res.bootouts.len()),
    ))
}

/// Why the bundle is not among the items to move.
fn bundle_blocker(res: &Result, bundle: &str) -> String {
    if let Some(n) = res.needs_root.iter().find(|n| n.path == bundle) {
        return format!("you cannot move {bundle}: {}", n.command);
    }
    if let Some(s) = res.skipped.iter().find(|s| s.path == bundle) {
        return format!("{bundle} skipped: {}", s.reason);
    }
    format!("{bundle} is not in the plan")
}

/// Checks the plan against the rules and against the bundle on disk, and reports leftovers mode
/// when the bundle is gone and `ao.leftovers` allows that (Go's `verifyPlanIdentity`).
fn verify_plan_identity(o: &Resolved<'_>, plan: &Plan, ao: ApplyOptions) -> std::result::Result<(App, bool), Error> {
    if plan.schema != PLAN_SCHEMA {
        return Err(rejected(format!(
            "schema {}, want {}",
            super::identity::go_quote(&plan.schema),
            super::identity::go_quote(PLAN_SCHEMA)
        )));
    }
    if plan.uid != o.uid || gopath::clean(&plan.home) != gopath::clean(&o.home) {
        return Err(rejected(format!("built for uid {} home {}, running as uid {} home {}", plan.uid, plan.home, o.uid, o.home)));
    }
    validate_identity(&plan.app).map_err(rejected)?;
    if under_any(&plan.app.path, &o.system_roots) {
        return Err(rejected(format!("{}: {ERR_SYSTEM_APP}", plan.app.path)));
    }
    if ufs::exists(o.fs, &plan.app.path) {
        let mut fresh = read_identity(o, &plan.app.path).map_err(|e| rejected(e.message))?;
        if go_equal_fold(&fresh.bundle_id, &plan.app.bundle_id) {
            if ao.leftovers {
                return Err(rejected(format!("{} is still installed; --leftovers is only for an app whose bundle is gone", plan.app.path)));
            }
            same_identity(&plan.app, &fresh).map_err(rejected)?;
            fresh.receipts = plan.app.receipts.clone();
            return Ok((fresh, false));
        }
        if !ao.leftovers {
            return Err(Error::new(
                ErrorKind::BundleMissing,
                format!("{ERR_BUNDLE_MISSING}: {} now has bundle id {}, not {}", plan.app.path, fresh.bundle_id, plan.app.bundle_id),
            ));
        }
    } else if !ao.leftovers {
        return Err(Error::new(ErrorKind::BundleMissing, format!("{ERR_BUNDLE_MISSING}: {} does not exist", plan.app.path)));
    }
    leftovers_identity(o, &plan.app)
}

/// Keeps only the bundle id of a plan whose bundle is gone. With no bundle there is no signature
/// to check, so it refuses Apple's ids, ids of fewer than three segments, ids an installed app
/// has or sits under, and any id when Spotlight cannot be asked.
fn leftovers_identity(o: &Resolved<'_>, a: &App) -> std::result::Result<(App, bool), Error> {
    if is_apple_id(&a.bundle_id) {
        return Err(rejected(format!("--leftovers never acts on com.apple.* ids ({})", a.bundle_id)));
    }
    if id_segments(&a.bundle_id) < 3 {
        return Err(rejected(format!("--leftovers needs a bundle id of at least three segments; {} may be a vendor prefix", a.bundle_id)));
    }
    let mut others = OtherApps::new(o, "");
    if let Some(p) = others.same_id(&a.bundle_id) {
        return Err(rejected(format!("{} belongs to the installed app {p}", a.bundle_id)));
    }
    if !others.spotlight(&a.bundle_id, &[]) {
        return Err(rejected(format!(
            "Spotlight (mdfind) did not answer, so other installed copies of {} cannot be ruled out",
            a.bundle_id
        )));
    }
    if let Some(p) = others.same_id(&a.bundle_id) {
        return Err(rejected(format!("{} belongs to the installed app {p}", a.bundle_id)));
    }
    if let Some((id, p)) = others.under(&a.bundle_id) {
        return Err(rejected(format!("the installed app {p} has the id {id}, under {}", a.bundle_id)));
    }
    let app = App { path: a.path.clone(), bundle_id: a.bundle_id.clone(), name: a.name.clone(), ..App::default() };
    Ok((app, true))
}

/// Runs the structural guard on the app path and every item, then rejects a plan that lists a
/// path more than once under any kind or reason, ignoring case (Go's `checkPlanPaths`).
fn check_plan_paths(o: &Resolved<'_>, plan: &Plan) -> std::result::Result<(), Error> {
    let bundle = Item { path: plan.app.path.clone(), kind: kind::BUNDLE.into(), ..Item::default() };
    check_item_path(o, &plan.app.path, &bundle).map_err(rejected)?;
    let mut seen = std::collections::BTreeSet::new();
    for it in &plan.items {
        check_item_path(o, &plan.app.path, it).map_err(rejected)?;
        if let Err(e) = check_resolved_parent(o, it)
            && ufs::exists(o.fs, &it.path)
        {
            return Err(rejected(e));
        }
        if !seen.insert(go_to_lower(&it.path)) {
            return Err(rejected(format!("{} is listed more than once", it.path)));
        }
    }
    Ok(())
}

/// Compares every planned item with its freshly derived state and returns the ones to move. It
/// changes nothing (Go's `triage`).
fn triage(
    o: &Resolved<'_>,
    ident: &App,
    plan: &Plan,
    fresh_items: &[Item],
    ao: ApplyOptions,
    leftovers: bool,
    res: &mut Result,
) -> std::result::Result<Vec<Item>, Error> {
    let fresh: std::collections::BTreeMap<&str, &Item> = fresh_items.iter().map(|it| (it.path.as_str(), it)).collect();
    if !leftovers
        && let Some(it) = plan.items.iter().find(|it| !fresh.contains_key(gopath::clean(&it.path).as_str()) && ufs::exists(o.fs, &it.path))
    {
        return Err(rejected(format!("{} is not something {} owns", it.path, plan.app.bundle_id)));
    }
    let mut todo = Vec::new();
    let mut commands = std::collections::BTreeSet::new();
    for planned in &plan.items {
        let Some(cur) = fresh.get(gopath::clean(&planned.path).as_str()) else {
            let why = if ufs::exists(o.fs, &planned.path) {
                "not an exact <location>/<bundle id> path; --leftovers acts on nothing else"
            } else {
                "gone"
            };
            res.skip(planned, why);
            continue;
        };
        let why = drift(planned, cur);
        if !why.is_empty() {
            res.skip(cur, why);
            continue;
        }
        match action_for(cur, ao.include_low_confidence) {
            action::TRASH => todo.push((*cur).clone()),
            action::NEEDS_ROOT => {
                let mut cmd = root_command(o, ident, cur);
                if commands.contains(&cmd) {
                    cmd = String::new();
                }
                commands.insert(cmd.clone());
                res.needs_root.push(NeedsRoot { path: cur.path.clone(), kind: cur.kind.clone(), command: cmd });
            }
            _ => res.skip(cur, report_only_reason(cur)),
        }
    }
    Ok(todo)
}

fn report_only_reason(it: &Item) -> String {
    if it.kind == kind::RECEIPT_FILE {
        return format!("installed by a receipt; never moved (check with {})", it.command);
    }
    if it.shared {
        return "shared".into();
    }
    "low confidence (pass --include-low-confidence)".into()
}

/// Why the current state no longer matches the plan, or "".
fn drift(planned: &Item, cur: &Item) -> String {
    if planned.kind != cur.kind || planned.reason != cur.reason {
        return format!("match changed: planned {}/{}, now {}/{}", planned.kind, planned.reason, cur.kind, cur.reason);
    }
    if planned.shared && !cur.shared {
        return "the plan reported it as shared".into();
    }
    if planned.owner_uid != cur.owner_uid {
        return format!("owner changed: planned uid {}, now {}", planned.owner_uid, cur.owner_uid);
    }
    if planned.symlink != cur.symlink {
        return "file type changed".into();
    }
    if !same_size_class(planned.size_bytes, cur.size_bytes) {
        return format!("size changed: planned {} bytes, now {}", planned.size_bytes, cur.size_bytes);
    }
    String::new()
}

/// Tolerates normal churn (within 1 MiB, or within a factor of two) and flags anything larger.
pub(crate) fn same_size_class(a: u64, b: u64) -> bool {
    let (lo, hi) = (a.min(b), a.max(b));
    hi - lo <= 1 << 20 || hi - lo <= hi / 2
}

/// Sends SIGTERM to each identity-checked process and waits for all of them to exit; it never
/// escalates to SIGKILL.
fn stop_processes(o: &Resolved<'_>, bundle: &str, running: &[Process], dry: bool, res: &mut Result) -> std::result::Result<(), Error> {
    if running.is_empty() {
        return Ok(());
    }
    if dry {
        res.terminated.extend(running.iter().cloned());
        return Ok(());
    }
    for p in running {
        terminate(o, bundle, p)?;
        res.terminated.push(p.clone());
    }
    wait_gone(o, running)
}

fn same_process(a: &Process, b: &Process) -> bool {
    a.pid == b.pid && !a.start_time.is_zero() && a.start_time.instant.as_second() == b.start_time.instant.as_second()
}

/// Re-reads the process table and signals `p` only if the same process (pid and start time)
/// still runs from the bundle.
fn terminate(o: &Resolved<'_>, bundle: &str, p: &Process) -> std::result::Result<(), Error> {
    if p.pid <= 1 || p.pid == o.self_pid {
        return Err(Error::other(format!("refusing to signal pid {}", p.pid)));
    }
    if p.start_time.is_zero() {
        return Err(Error::other(format!("pid {} has no start time; not signalling an unverified process", p.pid)));
    }
    if app_processes(&(o.procs)(), bundle).iter().any(|cur| same_process(cur, p)) {
        output(o.runner, &Cmd::new("kill", ["-TERM".to_string(), p.pid.to_string()]))
            .map_err(|e| Error::other(format!("SIGTERM pid {}: {e}", p.pid)))?;
    }
    // Already gone, or the pid now belongs to another process.
    Ok(())
}

fn wait_gone(o: &Resolved<'_>, procs: &[Process]) -> std::result::Result<(), Error> {
    let deadline = o.clock.now() + QUIT_WAIT;
    loop {
        let left = (o.procs)()
            .iter()
            .map(|cur| Process { pid: cur.pid, name: String::new(), start_time: cur.start_time })
            .map(|c| procs.iter().filter(|p| same_process(&c, p)).count())
            .sum::<usize>();
        if left == 0 {
            return Ok(());
        }
        if o.clock.now() >= deadline {
            return Err(Error::new(
                ErrorKind::QuitTimeout,
                format!("{ERR_QUIT_TIMEOUT}: {left} left after 10s; no launch agent was booted out and nothing was moved"),
            ));
        }
        o.sleeper.sleep(QUIT_POLL);
    }
}

/// Unloads the user's own launch agents that are about to be moved, so launchd does not keep or
/// respawn them; only labels the app owns are booted out. Returns the plists whose bootout failed
/// for a reason other than the job not being loaded, with the error.
fn bootout_agents(o: &Resolved<'_>, ident: &App, todo: &[Item], dry: bool, res: &mut Result) -> Vec<(String, String)> {
    let mut failed = Vec::new();
    let user_agents = gopath::join(&[&o.user_library, "LaunchAgents"]);
    for it in todo {
        if it.kind != kind::LAUNCH_AGENT || gopath::dir(&it.path) != user_agents || !ident.boots_out(&it.detail) {
            continue;
        }
        let target = format!("gui/{}/{}", o.uid, it.detail);
        let mut b = Bootout { target: target.clone(), error: String::new(), failed: false };
        if !dry {
            match o.runner.run(&Cmd::new("launchctl", ["bootout".to_string(), target])) {
                Err(e) => b.error = e.to_string(),
                Ok(r) if r.exit_code != 0 => {
                    b.error = String::from_utf8_lossy(&r.stderr).trim().to_string();
                    if b.error.is_empty() {
                        b.error = format!("exit {}", r.exit_code);
                    }
                }
                Ok(_) => {}
            }
            if !b.error.is_empty() && !not_loaded(&b.error) {
                b.failed = true;
                failed.push((it.path.clone(), b.error.clone()));
            }
        }
        res.bootouts.push(b);
    }
    failed
}

/// Whether a bootout error only says the job was not loaded, which leaves nothing for launchd to
/// keep or respawn.
fn not_loaded(msg: &str) -> bool {
    let m = go_to_lower(msg);
    m.contains("not loaded") || m.contains("no such process") || m.contains("could not find specified service")
}

/// Drops the plists whose bootout failed and records them as skipped: moving the plist of a job
/// launchd still runs would leave it loaded with no file to boot it out by.
fn keep_loaded(items: Vec<Item>, failed: &[(String, String)], res: &mut Result) -> Vec<Item> {
    if failed.is_empty() {
        return items;
    }
    let mut out = Vec::new();
    for it in items {
        if let Some((_, why)) = failed.iter().find(|(p, _)| *p == it.path) {
            res.skip(&it, format!("not moved: launchctl bootout failed: {why}"));
            continue;
        }
        out.push(it);
    }
    out
}

/// Renames items into one new folder in the Trash. The folder is created with `mkdir`, which
/// fails if anything already has that name, so a file racing into the Trash is never
/// overwritten. A rename moves a symlink as the link and never copies or deletes; a move across
/// filesystems fails and the item is skipped.
struct Mover<'r, 'o, 'a> {
    o: &'r Resolved<'o>,
    dir: String,
    dry: bool,
    taken: std::collections::BTreeSet<String>,
    _a: std::marker::PhantomData<&'a ()>,
}

impl<'r, 'o, 'a> Mover<'r, 'o, 'a> {
    fn new(o: &'r Resolved<'o>, dry: bool) -> Self {
        Mover { o, dir: String::new(), dry, taken: std::collections::BTreeSet::new(), _a: std::marker::PhantomData }
    }

    /// Creates `<bundle id> uninstalled <time>` in the Trash, adding ` 2`, ` 3` and so on when
    /// the name exists. A dry run only picks the name.
    fn make_trash_dir(&mut self, ident: &App, res: &mut Result) -> std::result::Result<(), String> {
        let t = jiff::tz::Offset::UTC.to_datetime(self.o.clock.now());
        let stamp = format!("{:04}-{:02}-{:02} {:02}{:02}{:02}", t.year(), t.month(), t.day(), t.hour(), t.minute(), t.second());
        let base = format!("{} uninstalled {stamp}", ident.bundle_id);
        for i in 1..=100 {
            let name = if i > 1 { format!("{base} {i}") } else { base.clone() };
            let Some(p) = id_path(&self.o.trash, &name) else {
                return Err(format!("bad Trash folder name {}", super::identity::go_quote(&name)));
            };
            if self.dry {
                if !ufs::exists(self.o.fs, &p) {
                    return self.chose(p, res);
                }
                continue;
            }
            match self.o.fs.mkdir(&p, 0o700) {
                Ok(()) => return self.chose(p, res),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("create {p}: {e}")),
            }
        }
        Err("no free folder name in the Trash".into())
    }

    fn chose(&mut self, p: String, res: &mut Result) -> std::result::Result<(), String> {
        res.trash_dir = p.clone();
        self.dir = p;
        Ok(())
    }

    /// Renames one item and records the outcome; returns where it went.
    fn move_item(&mut self, it: &Item, res: &mut Result) -> Option<String> {
        let dest = unique_dest(self.o.fs, &self.dir, &gopath::base(&it.path), &self.taken);
        if !self.dry
            && let Err(e) = self.o.fs.rename(&it.path, &dest)
        {
            res.skip(it, format!("move failed: {e}"));
            return None;
        }
        self.taken.insert(dest.clone());
        res.moved.push(Moved { path: it.path.clone(), kind: it.kind.clone(), to: dest.clone() });
        Some(dest)
    }
}

/// A free name inside the folder apply just created, so the only possible collisions are
/// between items of this plan.
fn unique_dest(f: &dyn ufs::Fs, dir: &str, name: &str, taken: &std::collections::BTreeSet<String>) -> String {
    let ext = ufs::ext(name);
    let ext = if ext == name { "" } else { ext };
    let stem = name.strip_suffix(ext).unwrap_or(name);
    let mut i = 1;
    loop {
        let cand = if i > 1 { format!("{stem} {i}{ext}") } else { name.to_string() };
        let p = gopath::join(&[dir, &cand]);
        if !taken.contains(&p) && !ufs::exists(f, &p) {
            return p;
        }
        i += 1;
    }
}
