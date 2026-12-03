//! What starts at login or boot, and the background services launchd runs: read from the
//! command layer's `startup` and `services` (the daemon's `services.list` when it answers it),
//! grouped by the app they belong to, and changed (disable or enable) only for the person's own
//! launch agents, through the command layer's user-scope `startup_change`, one confirmed press at
//! a time. A system-scope change needs the privileged helper and is never offered here.

use std::cmp::Ordering;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rune::TextEdit;
use spectra_cli::Ctx;

use crate::app::App;
use crate::direct;
use crate::run::{Ended, RunError};

/// How long a listing may take. Spectra's own limit is two minutes; a listing takes a second or
/// two, a few with Apple's items.
pub const LIST_DEADLINE: Duration = Duration::from_secs(60);
/// How long a disable or enable may take: past it, the launchctl it's running is stopped. A
/// change takes about a second.
pub const CHANGE_DEADLINE: Duration = Duration::from_secs(150);
/// How long quitting waits for a change on its way, so it isn't cut off half done.
pub const QUIT_WAIT: Duration = Duration::from_secs(30);
/// The most a daemon's services answer may hold.
const MAX_OUTPUT: usize = 16 << 20;
/// Rows drawn before "and N more": Apple's items alone are nearly a thousand.
pub const MAX_ROWS: usize = 200;

/// Set when the app quits: a listing in flight is stopped. A change is not (see [`cancel_for`]).
pub static CANCEL: AtomicBool = AtomicBool::new(false);

/// Never set: what a change in flight watches instead of [`CANCEL`].
static NEVER: AtomicBool = AtomicBool::new(false);

/// Changes on their way, which quitting waits for.
static CHANGING: AtomicUsize = AtomicUsize::new(0);

/// The flag that stops a read or a change. A read stops at quit; a disable or enable doesn't,
/// since stopping it can leave an agent disabled but still loaded.
pub fn cancel_for(change: bool) -> &'static AtomicBool {
    if change { &NEVER } else { &CANCEL }
}

/// Waits, at quit, for a change on its way to finish, up to `limit`. True when none is left.
pub fn wait_for_change(limit: Duration) -> bool {
    let start = Instant::now();
    while CHANGING.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        if start.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// Counts one change in [`CHANGING`] for as long as it lives.
struct Changing;

impl Changing {
    fn new() -> Changing {
        CHANGING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Changing
    }
}

impl Drop for Changing {
    fn drop(&mut self) {
        CHANGING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// What the command layer's `startup` lists.
pub type Report = spectra_macos::startup::Report;
/// What the command layer's `services` lists.
pub type Inventory = spectra_macos::services::LaunchInventory;
/// What a disable or enable did, or why it did nothing.
pub type Change = spectra_macos::startup::ChangeResult;
/// The app an item belongs to.
pub type Owner = spectra_macos::startup::Owner;

/// What the Startup page reads and changes. Tests swap in a fake that records what it was
/// asked and changes nothing.
pub trait Source: Send + Sync {
    /// The startup items, stopping at `deadline` or at quit.
    fn list(
        &self,
        opts: spectra_cli::startup::Options,
        deadline: Duration,
    ) -> Result<Report, String>;

    /// The launchd jobs, stopping at `deadline` or at quit.
    fn services(
        &self,
        opts: spectra_cli::services::Options,
        deadline: Duration,
    ) -> Result<Inventory, String>;

    /// Disables or enables the person's own launch agent `label`: user scope, always. Quit
    /// doesn't stop it. The error beside the result is what Spectra printed after
    /// `startup <verb>: `.
    fn change(
        &self,
        action: Action,
        label: &str,
        deadline: Duration,
    ) -> Result<(Change, Option<String>), String>;
}

/// The command layer, in-process.
pub struct Direct(pub Arc<Ctx>);

impl Source for Direct {
    fn list(
        &self,
        opts: spectra_cli::startup::Options,
        deadline: Duration,
    ) -> Result<Report, String> {
        direct::call(&self.0, deadline, cancel_for(false), |ctx| {
            spectra_cli::startup::collect(ctx, &opts)
        })
        .map_err(direct::ended)?
        .map_err(|_| "Spectra can't list startup items on this system.".to_owned())
    }

    /// The daemon's answer when it takes `services.list`, else in-process on this thread.
    fn services(
        &self,
        opts: spectra_cli::services::Options,
        deadline: Duration,
    ) -> Result<Inventory, String> {
        let start = Instant::now();
        let cancel = cancel_for(false);
        let bin = std::env::var("SPECTRA_BIN").unwrap_or_else(|_| "spectra".into());
        let mut cmd = Command::new(&bin);
        cmd.args(["services", "--json", "--domain", &opts.domain]);
        if let Some(out) = crate::run::ask_daemon(&cmd, deadline, MAX_OUTPUT, cancel) {
            let out = out.map_err(direct::ended)?;
            return serde_json::from_slice(&out.stdout)
                .map_err(|e| format!("Spectra's services list didn't read as JSON: {e}"));
        }
        let left = deadline.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(direct::ended(Ended::Failed(RunError::Timeout(deadline))));
        }
        direct::call(&self.0, left, cancel, |ctx| {
            spectra_cli::services::collect(ctx, &opts)
        })
        .map_err(direct::ended)
    }

    fn change(
        &self,
        action: Action,
        label: &str,
        deadline: Duration,
    ) -> Result<(Change, Option<String>), String> {
        // The caller holds the `Changing` guard from before the worker thread spawns.
        direct::call(&self.0, deadline, cancel_for(true), |ctx| {
            spectra_cli::startup::change(ctx, action == Action::Enable, label, USER_SCOPE)
        })
        .map_err(direct::ended)
    }
}

/// The only scope the desktop changes: the person's own launch agents, without root. A
/// system-scope change goes through the privileged helper, which the desktop never runs.
const USER_SCOPE: &str = "user";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    LoginItem,
    LaunchAgent,
    LaunchDaemon,
    /// A launchd job `spectra services` lists that isn't a startup item.
    Service,
}

impl Kind {
    fn of(s: &str) -> Kind {
        match s {
            "login_item" => Kind::LoginItem,
            "launch_daemon" => Kind::LaunchDaemon,
            _ => Kind::LaunchAgent,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::LoginItem => "Login item",
            Kind::LaunchAgent => "Launch agent",
            Kind::LaunchDaemon => "Launch daemon",
            Kind::Service => "Background service",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The person's own: changeable without an administrator.
    User,
    /// Installed for every user: changing it needs root.
    System,
}

/// When launchd starts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trigger {
    Login,
    Boot,
    KeepAlive,
    Interval,
    Calendar,
    OnDemand,
    Other(String),
}

impl Trigger {
    fn of(s: &str) -> Trigger {
        match s {
            "login" => Trigger::Login,
            "boot" => Trigger::Boot,
            "keep_alive" => Trigger::KeepAlive,
            "interval" => Trigger::Interval,
            "calendar" => Trigger::Calendar,
            "on_demand" => Trigger::OnDemand,
            other => Trigger::Other(other.replace('_', " ")),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Trigger::Login => "At login".into(),
            Trigger::Boot => "At boot".into(),
            Trigger::KeepAlive => "Kept alive".into(),
            Trigger::Interval => "On an interval".into(),
            Trigger::Calendar => "On a schedule".into(),
            Trigger::OnDemand => "On demand".into(),
            Trigger::Other(s) => s.clone(),
        }
    }
}

/// Who an [`Owner`] is, as the page names and groups it.
pub trait OwnerName {
    /// What tells one app from another: its bundle, else its name.
    fn key(&self) -> &str;
    fn name(&self) -> &str;
}

impl OwnerName for Owner {
    fn key(&self) -> &str {
        if self.bundle_path.is_empty() {
            &self.app
        } else {
            &self.bundle_path
        }
    }

    fn name(&self) -> &str {
        if self.app.is_empty() {
            self.key()
        } else {
            &self.app
        }
    }
}

/// One thing that starts at login or boot, or one background service.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub label: String,
    pub name: String,
    pub kind: Kind,
    pub scope: Scope,
    pub program: String,
    pub plist_path: String,
    pub triggers: Vec<Trigger>,
    pub disabled: bool,
    pub loaded: bool,
    pub running: bool,
    pub pid: Option<u32>,
    pub apple: bool,
    pub owner: Option<Owner>,
    /// More than one plist defines its label.
    pub duplicate: bool,
}

impl Item {
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            &self.label
        } else {
            &self.name
        }
    }

    /// The triggers in words.
    pub fn trigger_text(&self) -> String {
        if self.triggers.is_empty() {
            return Trigger::OnDemand.label();
        }
        self.triggers
            .iter()
            .map(Trigger::label)
            .collect::<Vec<_>>()
            .join(" · ")
    }

    pub fn is_running(&self) -> bool {
        self.running || self.pid.is_some()
    }

    /// Why Disable / Enable is off for this item, or `None` when it can be changed: only the
    /// person's own launch agents, which Spectra changes without an administrator.
    pub fn change_refusal(&self) -> Option<&'static str> {
        if self.kind == Kind::Service {
            return Some("Not a startup item; Spectra Desktop changes only your own launch agents");
        }
        if self.scope == Scope::System || self.kind == Kind::LaunchDaemon {
            return Some("Needs an administrator; Spectra Desktop doesn't run sudo");
        }
        if self.kind == Kind::LoginItem {
            return Some("Change it in System Settings › General › Login Items");
        }
        if self.apple || self.label.starts_with("com.apple.") {
            return Some("An Apple item; Spectra Desktop leaves these alone");
        }
        if self.duplicate {
            return Some(
                "More than one plist uses this label, so a change can't say which it would act on",
            );
        }
        if self.plist_path.is_empty() {
            return Some("No launch agent plist to change");
        }
        None
    }

    fn matches(&self, q: &str) -> bool {
        if q.is_empty() {
            return true;
        }
        let has = |s: &str| s.to_lowercase().contains(q);
        has(&self.label)
            || has(&self.name)
            || has(&self.program)
            || has(self.kind.label())
            || self.pid.is_some_and(|p| p.to_string() == q)
            || self
                .owner
                .as_ref()
                .is_some_and(|o| has(&o.app) || has(&o.bundle_id) || has(&o.developer))
    }
}

/// One read of both commands.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listing {
    pub items: Vec<Item>,
    /// What Spectra couldn't read, in words: a source that needs root, unreadable plists, a
    /// failed `spectra services`.
    pub notes: Vec<String>,
    /// Read with `--include-apple`.
    pub apple: bool,
}

/// A startup item as the page shows it.
fn row(it: spectra_macos::startup::Item) -> Item {
    let mut triggers: Vec<Trigger> = it.triggers.iter().map(|t| Trigger::of(t)).collect();
    if triggers.is_empty() && !it.trigger.is_empty() {
        triggers.push(Trigger::of(&it.trigger));
    }
    let program = if it.program.is_empty() {
        it.program_arguments.first().cloned().unwrap_or_default()
    } else {
        it.program
    };
    Item {
        apple: it.apple
            || it.label.starts_with("com.apple.")
            || it.plist_path.starts_with("/System/"),
        label: it.label,
        name: it.name,
        kind: Kind::of(&it.kind),
        scope: match it.scope {
            spectra_macos::startup::Scope::User => Scope::User,
            spectra_macos::startup::Scope::System => Scope::System,
        },
        program,
        plist_path: it.plist_path,
        triggers,
        disabled: it.disabled,
        loaded: it.loaded,
        running: it.running,
        pid: u32::try_from(it.pid).ok().filter(|p| *p > 0),
        owner: it
            .owner
            .filter(|o| !o.app.is_empty() || !o.bundle_path.is_empty()),
        duplicate: !it.duplicate_of.is_empty(),
    }
}

/// A source's name in words.
fn source_name(name: &str) -> String {
    match name {
        "launchd_plist" => "Launch agent and daemon plists".into(),
        "launchctl_print_disabled" => "launchd's disabled list".into(),
        "launchctl_print" => "launchd's loaded jobs".into(),
        "btm" | "btm_store" => "Login Items".into(),
        "owner" => "Which app owns each item".into(),
        other => other.replace('_', " "),
    }
}

/// The startup items as the page shows them, and what couldn't be read, in words.
pub fn from_report(r: Report) -> (Vec<Item>, Vec<String>) {
    let mut notes = Vec::new();
    // BTM is read from its store; `btm` (the root fallback) is skipped then, which isn't news.
    let btm_ok = r
        .sources
        .iter()
        .any(|s| s.name.starts_with("btm") && s.status == "ok");
    for s in &r.sources {
        let why = match s.status.as_str() {
            "ok" | "skipped" | "" => continue,
            _ if btm_ok && s.name.starts_with("btm") => continue,
            "needs_root" => "need an administrator to read".to_owned(),
            _ if !s.detail.is_empty() => format!("couldn't be read: {}", s.detail),
            _ => "couldn't be read".to_owned(),
        };
        notes.push(format!("{} {why}.", source_name(&s.name)));
    }
    match r.errors.len() {
        0 => {}
        1 => notes.push(format!("1 plist couldn't be read: {}", r.errors[0].path)),
        n => notes.push(format!(
            "{n} plists couldn't be read, such as {}",
            r.errors[0].path
        )),
    }
    (r.items.into_iter().map(row).collect(), notes)
}

/// The launchd jobs as the page shows them. Launches of apps the person opened
/// (`application.…`) are left out: they're the apps themselves, not services.
pub fn from_inventory(inv: Inventory) -> Vec<Item> {
    inv.jobs
        .unwrap_or_default()
        .into_iter()
        .filter(|j| !j.label.is_empty() && !j.label.starts_with("application."))
        .map(|j| {
            let system = j.domain == "system";
            let mut triggers = Vec::new();
            if j.keep_alive {
                triggers.push(Trigger::KeepAlive);
            }
            if j.run_at_load {
                triggers.push(if system {
                    Trigger::Boot
                } else {
                    Trigger::Login
                });
            }
            if j.start_interval > 0 {
                triggers.push(Trigger::Interval);
            }
            if !j.start_calendar.is_empty() {
                triggers.push(Trigger::Calendar);
            }
            if triggers.is_empty() {
                triggers.push(Trigger::OnDemand);
            }
            let pid = u32::try_from(j.pid).ok().filter(|p| *p > 0);
            Item {
                apple: j.label.starts_with("com.apple.") || j.plist_path.starts_with("/System/"),
                name: String::new(),
                kind: Kind::Service,
                scope: if system { Scope::System } else { Scope::User },
                program: if j.program.is_empty() {
                    j.program_arguments.first().cloned().unwrap_or_default()
                } else {
                    j.program
                },
                plist_path: j.plist_path,
                triggers,
                disabled: j.disabled,
                loaded: true,
                running: pid.is_some(),
                pid,
                owner: None,
                duplicate: false,
                label: j.label,
            }
        })
        .collect()
}

/// The startup items, then the services that aren't one of them. A service whose label is an
/// owning app's bundle id, or under it, joins that app.
pub fn merge(mut items: Vec<Item>, services: Vec<Item>) -> Vec<Item> {
    let owners: Vec<Owner> = {
        let mut o: Vec<Owner> = items
            .iter()
            .filter_map(|i| i.owner.clone())
            .filter(|o| !o.bundle_id.is_empty())
            .collect();
        o.sort_by(|a, b| {
            b.bundle_id
                .len()
                .cmp(&a.bundle_id.len())
                .then_with(|| a.bundle_id.cmp(&b.bundle_id))
        });
        o.dedup_by(|a, b| a.bundle_id == b.bundle_id);
        o
    };
    let known: std::collections::HashSet<String> = items.iter().map(|i| i.label.clone()).collect();
    for mut s in services {
        if known.contains(&s.label) {
            continue;
        }
        s.owner = owners
            .iter()
            .find(|o| s.label == o.bundle_id || s.label.starts_with(&format!("{}.", o.bundle_id)))
            .cloned();
        items.push(s);
    }
    items
}

/// What the filters keep, in the order they're drawn.
pub fn shown<'a>(
    items: &'a [Item],
    query: &str,
    running_only: bool,
    not_apple: bool,
) -> Vec<&'a Item> {
    let q = query.trim().to_lowercase();
    items
        .iter()
        .filter(|i| !(not_apple && i.apple) && (!running_only || i.is_running()) && i.matches(&q))
        .collect()
}

/// Which heading a group sits under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Heading {
    /// An app: its login item, agents, daemons and helpers together.
    App(Owner),
    /// Startup items no app owns.
    Unowned,
    /// Background services no app owns.
    Services,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Group<'a> {
    pub heading: Heading,
    pub items: Vec<&'a Item>,
}

impl Group<'_> {
    pub fn title(&self) -> String {
        match &self.heading {
            Heading::App(o) => o.name().to_owned(),
            Heading::Unowned => "Not from an app".into(),
            Heading::Services => "Other background services".into(),
        }
    }

    /// Stable, and free of `/`, which element keys use.
    pub fn id(&self) -> String {
        match &self.heading {
            Heading::App(o) => format!("app-{}", o.key().replace('/', "_")),
            Heading::Unowned => "unowned".into(),
            Heading::Services => "services".into(),
        }
    }
}

fn caseless(a: &str, b: &str) -> Ordering {
    a.to_lowercase()
        .cmp(&b.to_lowercase())
        .then_with(|| a.cmp(b))
}

/// Groups by owning app (A to Z), then unowned startup items, then unowned services. Inside a
/// group: login items, agents, daemons, services, each A to Z.
pub fn group<'a>(items: &[&'a Item]) -> Vec<Group<'a>> {
    let mut apps: Vec<Group<'a>> = Vec::new();
    let (mut unowned, mut services) = (Vec::new(), Vec::new());
    for &i in items {
        match &i.owner {
            Some(o) => match apps
                .iter_mut()
                .find(|g| matches!(&g.heading, Heading::App(h) if h.key() == o.key()))
            {
                Some(g) => g.items.push(i),
                None => apps.push(Group {
                    heading: Heading::App(o.clone()),
                    items: vec![i],
                }),
            },
            None if i.kind == Kind::Service => services.push(i),
            None => unowned.push(i),
        }
    }
    apps.sort_by(|a, b| caseless(&a.title(), &b.title()).then_with(|| a.id().cmp(&b.id())));
    let mut out = apps;
    if !unowned.is_empty() {
        out.push(Group {
            heading: Heading::Unowned,
            items: unowned,
        });
    }
    if !services.is_empty() {
        out.push(Group {
            heading: Heading::Services,
            items: services,
        });
    }
    for g in &mut out {
        g.items.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| caseless(a.display_name(), b.display_name()))
                .then_with(|| a.label.cmp(&b.label))
        });
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Disable,
    Enable,
}

impl Action {
    pub fn verb(self) -> &'static str {
        match self {
            Action::Disable => "Disable",
            Action::Enable => "Enable",
        }
    }

    fn arg(self) -> &'static str {
        match self {
            Action::Disable => "disable",
            Action::Enable => "enable",
        }
    }
}

/// A change waiting for the person to confirm it: the item as it was drawn.
#[derive(Clone, Debug, PartialEq)]
pub struct Ask {
    pub item: Item,
    pub action: Action,
}

impl Ask {
    /// What will change, in lines: the first plain, the rest worth a second look.
    pub fn consequence(&self) -> Vec<String> {
        let name = self.item.display_name();
        let label = &self.item.label;
        match self.action {
            Action::Disable => {
                let mut lines = vec![format!(
                    "{name} ({label}) won't start again, at your next login or on its own, until you enable it. You can enable it again here."
                )];
                if self.item.is_running() {
                    let pid = self
                        .item
                        .pid
                        .map(|p| format!(" (pid {p})"))
                        .unwrap_or_default();
                    lines.push(format!(
                        "It's running now{pid}. Disabling also unloads it, which stops it."
                    ));
                } else if self.item.loaded {
                    lines.push("It's loaded. Disabling also unloads it.".into());
                }
                lines
            }
            Action::Enable => {
                let now = if self.item.loaded {
                    ""
                } else {
                    " and starts now"
                };
                vec![format!(
                    "{name} ({label}) can start again. It will start at your next login{now}."
                )]
            }
        }
    }
}

/// Where a confirmed change stands.
#[derive(Clone, Debug, PartialEq)]
pub enum ChangeStatus {
    Sending,
    Done(String),
    /// Spectra ran nothing, and says why.
    Refused(String),
    Failed(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChangeOutcome {
    pub name: String,
    pub label: String,
    pub action: Action,
    pub status: ChangeStatus,
}

impl ChangeOutcome {
    pub fn line(&self) -> String {
        match &self.status {
            ChangeStatus::Sending => format!(
                "{}ing {}…",
                self.action.verb().trim_end_matches('e'),
                self.name
            ),
            ChangeStatus::Done(s) | ChangeStatus::Refused(s) | ChangeStatus::Failed(s) => s.clone(),
        }
    }
}

/// What a change came to, from what the command layer answered: its result, and the error
/// Spectra printed after `startup <verb>: ` when there was one.
pub fn outcome(action: Action, name: &str, c: &Change, err: Option<&str>) -> ChangeStatus {
    let verb = action.arg();
    if c.refused {
        // "refusing to disable <label>: why" — the sentence around it already says that much.
        let message = match c
            .message
            .strip_prefix("refusing to ")
            .and_then(|m| m.split_once(": "))
        {
            Some((_, why)) => why.to_owned(),
            None => c.message.clone(),
        };
        let why = if message.is_empty() {
            c.reason.replace('_', " ")
        } else {
            message
        };
        return ChangeStatus::Refused(format!("Spectra didn't {verb} {name}: {why}"));
    }
    if !c.mismatch.is_empty() {
        return ChangeStatus::Failed(format!("{name} didn't change: {}", c.mismatch));
    }
    if let Some(e) = err {
        let failed = c.commands.iter().find(|cmd| cmd.exit_code != 0);
        let why = failed.map_or_else(
            || format!("startup {verb}: {e}"),
            |cmd| {
                let what = cmd
                    .argv
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
                match cmd.stderr.lines().map(str::trim).find(|l| !l.is_empty()) {
                    Some(line) => format!("{what} failed: {line}"),
                    None => format!("{what} exited with status {}", cmd.exit_code),
                }
            },
        );
        return ChangeStatus::Failed(format!("Couldn't {verb} {name}: {why}"));
    }
    let after = c.after.clone().map(row);
    ChangeStatus::Done(match action {
        Action::Disable => {
            let mut s = format!("{name} is disabled. It won't start again until you enable it.");
            if c.pending {
                s.push_str(" launchd is still stopping it.");
            } else if after.as_ref().is_some_and(|a| !a.is_running()) {
                s.push_str(" It isn't running.");
            }
            s
        }
        Action::Enable => {
            let mut s = format!("{name} is enabled.");
            if let Some(a) = &after {
                s.push_str(if a.is_running() {
                    " It's running."
                } else {
                    " It's loaded and starts when launchd next starts it."
                });
            }
            s
        }
    })
}

/// What a worker hands back.
pub enum Landed {
    Read {
        job: u64,
        result: Result<Listing, String>,
    },
    Changed {
        job: u64,
        status: ChangeStatus,
    },
}

/// The Startup page's state.
pub struct Startup {
    /// Reads the listing and sends a confirmed change.
    pub source: Arc<dyn Source>,
    /// Off in tests: work runs on the calling thread and lands on the next `land_startup`.
    pub threaded: bool,
    pub listing: Option<Listing>,
    /// A listing is being read.
    pub reading: bool,
    /// Why the last read failed; the listing before it stays.
    pub error: Option<String>,
    pub query: TextEdit,
    pub running_only: bool,
    /// Hides Apple's items (and reads without `--include-apple`).
    pub not_apple: bool,
    pub confirm: Option<Ask>,
    pub outcome: Option<ChangeOutcome>,
    /// A change has landed and the re-read that shows its effect hasn't: the rows still show the
    /// state from before it.
    settling: bool,
    read_job: u64,
    change_job: u64,
    tx: Sender<Landed>,
    rx: Receiver<Landed>,
}

impl Startup {
    pub fn new() -> Startup {
        let (tx, rx) = channel();
        Startup {
            source: Arc::new(Direct(direct::host())),
            threaded: true,
            listing: None,
            reading: false,
            error: None,
            query: TextEdit::new(""),
            running_only: false,
            not_apple: true,
            confirm: None,
            outcome: None,
            settling: false,
            read_job: 0,
            change_job: 0,
            tx,
            rx,
        }
    }

    /// Whether a confirmed change is still on its way.
    pub fn sending(&self) -> bool {
        self.outcome
            .as_ref()
            .is_some_and(|o| o.status == ChangeStatus::Sending)
    }

    /// Whether a change is on its way or its effect isn't on screen yet: no other can start.
    pub fn busy(&self) -> bool {
        self.sending() || self.settling
    }

    /// The listing's items the filters keep.
    pub fn shown(&self) -> Vec<&Item> {
        self.listing
            .as_ref()
            .map(|l| {
                shown(
                    &l.items,
                    &self.query.text,
                    self.running_only,
                    self.not_apple,
                )
            })
            .unwrap_or_default()
    }

    /// The changeable item a row stands for: its label and the plist it came from, so two
    /// rows sharing a label can't act on each other.
    pub fn item(&self, label: &str, plist_path: &str) -> Option<&Item> {
        self.listing
            .as_ref()?
            .items
            .iter()
            .find(|i| i.label == label && i.plist_path == plist_path && i.kind != Kind::Service)
    }
}

impl Default for Startup {
    fn default() -> Startup {
        Startup::new()
    }
}

/// What a read lists: every scope, Apple's items only when they're shown.
pub fn list_options(apple: bool) -> spectra_cli::startup::Options {
    spectra_cli::startup::Options {
        scope: "all".into(),
        include_apple: apple,
    }
}

/// What a read asks launchd for: the jobs of every domain, unfiltered.
pub fn services_options() -> spectra_cli::services::Options {
    spectra_cli::services::Options {
        domain: "all".into(),
        ..spectra_cli::services::Options::default()
    }
}

/// Reads both: a failed startup list fails the read; a failed services list is a note.
fn read(source: &dyn Source, apple: bool) -> Result<Listing, String> {
    let (items, mut notes) = from_report(source.list(list_options(apple), LIST_DEADLINE)?);
    let services = source
        .services(services_options(), LIST_DEADLINE)
        .map(from_inventory)
        .unwrap_or_else(|why| {
            notes.push(format!("Background services couldn't be read: {why}"));
            Vec::new()
        });
    Ok(Listing {
        items: merge(items, services),
        notes,
        apple,
    })
}

/// Runs `work` on a thread of its own (or here, in tests), turning a panic into `failed`, and
/// sends what it came to.
fn submit(
    st: &Startup,
    wake: Option<rune::Waker>,
    work: impl FnOnce() -> Landed + Send + 'static,
    failed: Landed,
) {
    let tx = st.tx.clone();
    if !st.threaded {
        let _ = tx.send(work());
        return;
    }
    // Taken once: by the thread if the work panics, or here if the thread never starts.
    let failed = Arc::new(Mutex::new(Some(failed)));
    let take = |f: &Mutex<Option<Landed>>| f.lock().ok().and_then(|mut f| f.take());
    let (on_panic, failed_tx, wake2) = (Arc::clone(&failed), tx.clone(), wake.clone());
    let job = move || {
        let landed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        if let Some(l) = landed.ok().or_else(|| take(&on_panic)) {
            let _ = tx.send(l);
        }
        if let Some(wake) = wake {
            wake();
        }
    };
    if std::thread::Builder::new()
        .name("spectra-startup".into())
        .spawn(job)
        .is_err()
    {
        if let Some(l) = take(&failed) {
            let _ = failed_tx.send(l);
        }
        if let Some(wake) = wake2 {
            wake();
        }
    }
}

impl App {
    /// Reads what starts at login, unless a read is already on its way.
    pub fn read_startup(&mut self) {
        let st = &mut self.startup;
        if st.reading {
            return;
        }
        st.reading = true;
        st.read_job += 1;
        let job = st.read_job;
        let apple = !st.not_apple;
        let source = Arc::clone(&st.source);
        let failed = Landed::Read {
            job,
            result: Err(
                "Couldn't ask Spectra for startup items: the reading thread failed. Try again."
                    .into(),
            ),
        };
        submit(
            st,
            self.wake.clone(),
            move || Landed::Read {
                job,
                result: read(source.as_ref(), apple),
            },
            failed,
        );
    }

    /// Lands what the Startup workers finished. True when anything landed.
    pub fn land_startup(&mut self) -> bool {
        let mut landed = false;
        while let Ok(l) = self.startup.rx.try_recv() {
            landed = true;
            let st = &mut self.startup;
            match l {
                Landed::Read { job, result } if job == st.read_job => {
                    st.reading = false;
                    st.settling = false;
                    match result {
                        Ok(listing) => {
                            st.listing = Some(listing);
                            st.error = None;
                        }
                        Err(why) => st.error = Some(why),
                    }
                }
                Landed::Read { .. } => {}
                Landed::Changed { job, status } => {
                    if job != st.change_job {
                        continue;
                    }
                    let Some(o) = st
                        .outcome
                        .as_mut()
                        .filter(|o| o.status == ChangeStatus::Sending)
                    else {
                        continue;
                    };
                    let changed = matches!(status, ChangeStatus::Done(_) | ChangeStatus::Failed(_));
                    o.status = status;
                    // Whatever launchd did, the list should show it.
                    if changed {
                        st.reading = false;
                        st.settling = true;
                        self.read_startup();
                    }
                }
            }
        }
        landed
    }

    /// "Not from Apple": hiding is a filter; showing reads Apple's items once.
    pub fn startup_toggle_apple(&mut self) {
        self.startup.not_apple = !self.startup.not_apple;
        let have_apple = self.startup.listing.as_ref().is_some_and(|l| l.apple);
        if !self.startup.not_apple && !have_apple {
            self.startup.reading = false;
            self.read_startup();
        }
    }

    pub fn startup_toggle_running(&mut self) {
        self.startup.running_only = !self.startup.running_only;
    }

    /// Opens the confirmation for changing `label`, as it is in the listing. It never changes
    /// anything itself, and opens nothing for an item that can't be changed or while another
    /// change is open or on its way.
    pub fn ask_startup(&mut self, label: &str, plist_path: &str, action: Action) {
        let st = &mut self.startup;
        if st.confirm.is_some() || st.busy() {
            return;
        }
        let Some(item) = st
            .item(label, plist_path)
            .filter(|i| i.change_refusal().is_none())
            .cloned()
        else {
            return;
        };
        st.confirm = Some(Ask { item, action });
    }

    pub fn cancel_startup(&mut self) {
        self.startup.confirm = None;
    }

    /// The confirmation's button: sends the one change. The confirmation is used up on the
    /// first press, so a second sends nothing.
    pub fn confirm_startup(&mut self) {
        let st = &mut self.startup;
        let Some(Ask { item, action }) = st.confirm.take() else {
            return;
        };
        st.change_job += 1;
        let job = st.change_job;
        let name = item.display_name().to_owned();
        st.outcome = Some(ChangeOutcome {
            name: name.clone(),
            label: item.label.clone(),
            action,
            status: ChangeStatus::Sending,
        });
        let source = Arc::clone(&st.source);
        let label = item.label.clone();
        // Taken here on the UI thread, not on the worker: a Quit processed before the thread
        // starts must still wait for this change. The closure owns it, so it also drops if the
        // thread never starts.
        let changing = Changing::new();
        let failed = Landed::Changed {
            job,
            status: ChangeStatus::Failed(format!(
                "Spectra hit an internal error while trying to {} {name}. Refresh to see where it stands.",
                action.arg()
            )),
        };
        submit(
            st,
            self.wake.clone(),
            move || {
                let _changing = changing;
                let status = match source.change(action, &label, CHANGE_DEADLINE) {
                    Ok((change, err)) => outcome(action, &name, &change, err.as_deref()),
                    Err(why) => {
                        ChangeStatus::Failed(format!("Couldn't {} {name}: {why}", action.arg()))
                    }
                };
                Landed::Changed { job, status }
            },
            failed,
        );
    }

    /// Dismisses the change's outcome, except while it's on its way.
    pub fn dismiss_startup_outcome(&mut self) {
        if !self.startup.busy() {
            self.startup.outcome = None;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use crate::sample_startup::{disabled, inventory, refused, report};

    /// What the fake was asked.
    #[derive(Clone, Debug, PartialEq)]
    pub enum Asked {
        List(spectra_cli::startup::Options),
        Services(spectra_cli::services::Options),
        Change(Action, String),
    }

    /// Records what it was asked and answers from a script: the listing and services from the
    /// fixtures, a change with `change`. It changes nothing.
    pub struct Fake {
        pub asked: Mutex<Vec<Asked>>,
        pub list: Result<Report, String>,
        pub services: Result<Inventory, String>,
        pub change: Result<(Change, Option<String>), String>,
        /// A list waits for this lock: a test holds it to keep a re-read in flight.
        pub gate: Arc<Mutex<()>>,
    }

    impl Fake {
        pub fn new() -> Fake {
            Fake {
                asked: Mutex::new(Vec::new()),
                list: Ok(report()),
                services: Ok(inventory()),
                change: Ok((disabled(), None)),
                gate: Arc::new(Mutex::new(())),
            }
        }

        pub fn calls(&self) -> Vec<Asked> {
            self.asked.lock().unwrap().clone()
        }

        /// The listings read.
        pub fn lists(&self) -> Vec<spectra_cli::startup::Options> {
            self.calls()
                .into_iter()
                .filter_map(|a| match a {
                    Asked::List(o) => Some(o),
                    _ => None,
                })
                .collect()
        }

        /// The changes sent: every disable or enable, with its label.
        pub fn changes(&self) -> Vec<(Action, String)> {
            self.calls()
                .into_iter()
                .filter_map(|a| match a {
                    Asked::Change(action, label) => Some((action, label)),
                    _ => None,
                })
                .collect()
        }
    }

    impl Source for Fake {
        fn list(&self, opts: spectra_cli::startup::Options, _: Duration) -> Result<Report, String> {
            self.asked.lock().unwrap().push(Asked::List(opts));
            drop(self.gate.lock());
            self.list.clone()
        }

        fn services(
            &self,
            opts: spectra_cli::services::Options,
            _: Duration,
        ) -> Result<Inventory, String> {
            self.asked.lock().unwrap().push(Asked::Services(opts));
            self.services.clone()
        }

        fn change(
            &self,
            action: Action,
            label: &str,
            _: Duration,
        ) -> Result<(Change, Option<String>), String> {
            self.asked
                .lock()
                .unwrap()
                .push(Asked::Change(action, label.to_owned()));
            drop(self.gate.lock());
            self.change.clone()
        }
    }

    fn listing() -> Vec<Item> {
        crate::sample_startup::listing().items
    }

    fn by<'a>(items: &'a [Item], label: &str) -> &'a Item {
        items
            .iter()
            .find(|i| i.label == label)
            .unwrap_or_else(|| panic!("no {label}"))
    }

    #[test]
    fn a_real_startup_list_reads_every_kind_and_scope() {
        let (items, notes) = from_report(report());
        assert_eq!(items.len(), 16);
        let helper = by(&items, "2BUA8C4S2C.com.1password.browser-helper");
        assert_eq!(helper.kind, Kind::LoginItem);
        assert_eq!(helper.scope, Scope::User);
        assert_eq!(helper.pid, Some(1107));
        assert!(helper.running);
        assert_eq!(helper.owner.as_ref().unwrap().app, "1Password");
        let vmnetd = by(&items, "com.docker.vmnetd");
        assert_eq!(
            (vmnetd.kind, vmnetd.scope),
            (Kind::LaunchDaemon, Scope::System)
        );
        assert_eq!(vmnetd.triggers, vec![Trigger::Boot]);
        let brew = by(&items, "com.github.domt4.homebrew-autoupdate");
        assert_eq!(brew.triggers, vec![Trigger::Login, Trigger::Interval]);
        assert_eq!(brew.trigger_text(), "At login · On an interval");
        assert!(brew.owner.is_none());
        assert!(!brew.plist_path.is_empty());
        assert!(
            items.iter().all(|i| !i.apple),
            "read without --include-apple"
        );
        assert_eq!(
            notes.len(),
            1,
            "two keystone plists without a Label: {notes:?}"
        );
        assert!(notes[0].starts_with("2 plists couldn't be read"));
    }

    #[test]
    fn a_real_services_list_reads_triggers_and_leaves_out_app_launches() {
        let services = from_inventory(inventory());
        assert!(
            services
                .iter()
                .all(|s| !s.label.starts_with("application."))
        );
        assert!(services.iter().all(|s| s.kind == Kind::Service));
        let sshd = by(&services, "com.openssh.sshd");
        assert!(sshd.apple, "its plist is under /System");
        assert!(sshd.disabled);
        assert_eq!(sshd.program, "/usr/libexec/sshd-keygen-wrapper");
        let watchman = by(&services, "com.github.facebook.watchman");
        assert_eq!(watchman.triggers, vec![Trigger::KeepAlive, Trigger::Login]);
        assert_eq!(watchman.pid, Some(1114));
        assert!(by(&services, "com.apple.Finder").apple);
    }

    #[test]
    fn missing_fields_never_fail_a_read() {
        let mut x = spectra_macos::startup::Item::default();
        x.label = "x".into();
        let bare = Report {
            items: vec![x],
            ..Report::default()
        };
        let (items, notes) = from_report(bare);
        assert_eq!(items[0].display_name(), "x");
        assert_eq!(items[0].kind, Kind::LaunchAgent);
        assert_eq!(items[0].trigger_text(), "On demand");
        assert!(items[0].owner.is_none(), "an owner with no app isn't one");
        assert!(notes.is_empty());
        let job = Inventory {
            jobs: Some(vec![spectra_macos::services::LaunchJob {
                label: "y".into(),
                pid: -1,
                ..Default::default()
            }]),
            ..Inventory::default()
        };
        assert!(from_inventory(job)[0].pid.is_none());
        // What the daemon answers for an item: only `user` is the person's own.
        let odd: Report = serde_json::from_str(
            r#"{"items":[{"label":"z","scope":"global","sources":null}],"sources":null}"#,
        )
        .unwrap();
        assert_eq!(from_report(odd).0[0].scope, Scope::System);
    }

    #[test]
    fn a_source_needing_root_is_a_note() {
        let r = Report {
            sources: vec![
                spectra_macos::startup::SourceStatus {
                    name: "btm".into(),
                    status: "needs_root".into(),
                    ..Default::default()
                },
                spectra_macos::startup::SourceStatus {
                    name: "launchd_plist".into(),
                    status: "ok".into(),
                    ..Default::default()
                },
            ],
            ..Report::default()
        };
        assert_eq!(
            from_report(r).1,
            vec!["Login Items need an administrator to read.".to_owned()]
        );
    }

    #[test]
    fn services_already_listed_are_merged_and_the_rest_join_their_app() {
        let items = listing();
        let n = items
            .iter()
            .filter(|i| i.label == "com.github.facebook.watchman")
            .count();
        assert_eq!(n, 1, "a service that is a startup item is listed once");
        assert_eq!(
            by(&items, "com.github.facebook.watchman").kind,
            Kind::LaunchAgent
        );
        let ipc = by(&items, "com.valvesoftware.steam.ipctool");
        assert_eq!(ipc.kind, Kind::Service);
        assert_eq!(
            ipc.owner.as_ref().map(|o| o.app.as_str()),
            Some("Steam"),
            "under Steam's bundle id"
        );
        assert!(
            by(&items, "com.anthropic.claudefordesktop.ShipIt")
                .owner
                .is_none()
        );
    }

    #[test]
    fn groups_are_apps_a_to_z_then_unowned_items_then_services() {
        let items = listing();
        let kept = shown(&items, "", false, true);
        let groups = group(&kept);
        let titles: Vec<String> = groups.iter().map(Group::title).collect();
        let apps = &titles[..titles.len() - 2];
        let mut sorted = apps.to_vec();
        sorted.sort_by_key(|t| t.to_lowercase());
        assert_eq!(apps, sorted.as_slice());
        assert_eq!(
            &titles[titles.len() - 2..],
            ["Not from an app", "Other background services"]
        );
        let docker = groups.iter().find(|g| g.title() == "Docker").unwrap();
        let kinds: Vec<Kind> = docker.items.iter().map(|i| i.kind).collect();
        assert_eq!(
            kinds,
            vec![Kind::LoginItem, Kind::LaunchDaemon],
            "its login item and its daemon together"
        );
        let steam = groups.iter().find(|g| g.title() == "Steam").unwrap();
        assert_eq!(
            steam.items.len(),
            3,
            "login item, agent and the ipc service"
        );
        assert!(groups.iter().all(|g| !g.id().contains('/')));
    }

    #[test]
    fn the_filters_keep_running_items_hide_apple_and_search() {
        let items = listing();
        let all = shown(&items, "", false, false);
        let no_apple = shown(&items, "", false, true);
        assert!(all.iter().any(|i| i.label == "com.apple.Finder"));
        assert!(no_apple.iter().all(|i| !i.apple));
        assert!(no_apple.len() < all.len());
        let running = shown(&items, "", true, true);
        assert!(!running.is_empty() && running.iter().all(|i| i.is_running()));
        assert!(running.iter().any(|i| i.label == "com.docker.vmnetd"));
        let q = shown(&items, "  DOCKER ", false, true);
        assert!(
            !q.is_empty()
                && q.iter().all(|i| i.label.contains("docker")
                    || i.owner.as_ref().is_some_and(|o| o.app == "Docker"))
        );
        assert_eq!(shown(&items, "1114", false, true).len(), 1, "by pid");
    }

    #[test]
    fn only_the_persons_own_launch_agents_can_change() {
        let items = listing();
        assert_eq!(
            by(&items, "com.github.domt4.homebrew-autoupdate").change_refusal(),
            None
        );
        assert_eq!(by(&items, "com.jetbrains.toolbox").change_refusal(), None);
        assert_eq!(
            by(&items, "com.docker.vmnetd").change_refusal(),
            Some("Needs an administrator; Spectra Desktop doesn't run sudo")
        );
        assert_eq!(
            by(&items, "us.zoom.updater").change_refusal(),
            Some("Needs an administrator; Spectra Desktop doesn't run sudo")
        );
        assert!(
            by(&items, "com.docker.helper")
                .change_refusal()
                .unwrap()
                .contains("Login Items")
        );
        assert!(
            by(&items, "com.valvesoftware.steam.ipctool")
                .change_refusal()
                .is_some()
        );
        let mut apple = by(&items, "com.jetbrains.toolbox").clone();
        apple.label = "com.apple.example".into();
        assert!(apple.change_refusal().unwrap().contains("Apple"));
        let mut dup = by(&items, "com.jetbrains.toolbox").clone();
        dup.duplicate = true;
        assert!(dup.change_refusal().is_some());
    }

    #[test]
    fn a_change_reads_as_spectra_said() {
        use spectra_macos::startup::Command;
        let done = outcome(Action::Disable, "brew", &disabled(), None);
        assert_eq!(
            done,
            ChangeStatus::Done(
                "brew is disabled. It won't start again until you enable it. It isn't running."
                    .into()
            )
        );
        let no = outcome(Action::Disable, "brew", &refused(), None);
        assert!(
            matches!(&no, ChangeStatus::Refused(s) if s.starts_with("Spectra didn't disable brew: the label is defined by 2 plists")),
            "{no:?}"
        );
        let mismatch = Change {
            action: "disable".into(),
            label: "x".into(),
            mismatch: "still enabled".into(),
            ..Change::default()
        };
        assert_eq!(
            outcome(Action::Disable, "x", &mismatch, None),
            ChangeStatus::Failed("x didn't change: still enabled".into())
        );
        let failed = Change {
            action: "disable".into(),
            label: "x".into(),
            commands: vec![Command {
                argv: ["launchctl", "disable", "gui/501/x"]
                    .map(String::from)
                    .to_vec(),
                exit_code: 5,
                stderr: "Input/output error".into(),
            }],
            ..Change::default()
        };
        assert_eq!(
            outcome(Action::Disable, "x", &failed, Some("exit status 5")),
            ChangeStatus::Failed(
                "Couldn't disable x: launchctl disable failed: Input/output error".into()
            )
        );
        let unread = Change {
            action: "enable".into(),
            label: "x".into(),
            ..Change::default()
        };
        assert_eq!(
            outcome(
                Action::Enable,
                "x",
                &unread,
                Some("enable x: can't read launchd state")
            ),
            ChangeStatus::Failed(
                "Couldn't enable x: startup enable: enable x: can't read launchd state".into()
            )
        );
    }

    #[test]
    fn a_failed_list_says_why() {
        let fake = Fake {
            list: Err("spectra took longer than 60 s and was stopped".into()),
            ..Fake::new()
        };
        assert_eq!(
            read(&fake, false).unwrap_err(),
            "spectra took longer than 60 s and was stopped"
        );
        assert!(
            fake.calls()
                .iter()
                .all(|a| !matches!(a, Asked::Services(_))),
            "no listing, no services read"
        );
    }

    #[test]
    fn a_failed_services_list_keeps_the_startup_items_and_says_so() {
        let fake = Fake {
            services: Err("spectra took longer than 60 s and was stopped".into()),
            ..Fake::new()
        };
        let l = read(&fake, false).unwrap();
        assert_eq!(l.items.len(), 16);
        assert!(
            l.notes
                .iter()
                .any(|n| n.starts_with("Background services couldn't be read"))
        );
    }

    #[test]
    fn the_read_asks_for_apple_only_when_shown() {
        let fake = Fake::new();
        read(&fake, false).unwrap();
        read(&fake, true).unwrap();
        let calls = fake.calls();
        assert_eq!(calls[0], Asked::List(list_options(false)));
        assert_eq!(calls[1], Asked::Services(services_options()));
        assert_eq!(calls[2], Asked::List(list_options(true)));
        assert_eq!(
            (
                list_options(false).scope.as_str(),
                services_options().domain.as_str()
            ),
            ("all", "all")
        );
        assert!(services_options().filter == spectra_macos::services::Filter::default());
    }

    /// Serializes the tests that look at the process-wide [`CHANGING`] count.
    static CHANGING_TESTS: Mutex<()> = Mutex::new(());

    #[test]
    fn a_confirmed_change_holds_quit_before_its_thread_starts() {
        let _serial = CHANGING_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let fake = Arc::new(Fake::new());
        let mut s = crate::app::init();
        s.startup.source = fake.clone();
        s.startup.listing = Some(crate::sample_startup::listing());
        s.ask_startup(
            "com.github.facebook.watchman",
            "/Users/me/Library/LaunchAgents/com.github.facebook.watchman.plist",
            Action::Disable,
        );
        assert!(s.startup.confirm.is_some(), "the confirmation opened");
        // The change blocks on the gate, so the worker can't finish (or have started) yet.
        let gate = fake.gate.lock().unwrap();
        s.confirm_startup();
        assert!(
            !wait_for_change(Duration::ZERO),
            "quit must wait from the confirm press"
        );
        drop(gate);
        assert!(
            wait_for_change(Duration::from_secs(5)),
            "released when done"
        );
        assert_eq!(fake.changes().len(), 1);
    }

    #[test]
    fn quit_stops_a_read_but_not_a_change() {
        let _serial = CHANGING_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        assert!(std::ptr::eq(cancel_for(false), &CANCEL));
        let flag = cancel_for(true);
        assert!(
            !std::ptr::eq(flag, &CANCEL),
            "a change isn't stopped at quit"
        );
        assert!(!flag.load(std::sync::atomic::Ordering::SeqCst));
        assert!(wait_for_change(Duration::ZERO), "no change on its way");
        let held = Changing::new();
        assert!(
            !wait_for_change(Duration::from_millis(20)),
            "quit waits for it"
        );
        drop(held);
        assert!(wait_for_change(Duration::ZERO));
    }

    #[test]
    fn the_confirmation_says_when_it_starts_and_what_unloads() {
        let mut item = by(&listing(), "com.jetbrains.toolbox").clone();
        let ask = |item: &Item, action| {
            Ask {
                item: item.clone(),
                action,
            }
            .consequence()
        };
        item.loaded = false;
        item.running = false;
        item.pid = None;
        assert_eq!(ask(&item, Action::Enable).len(), 1);
        assert!(
            ask(&item, Action::Enable)[0]
                .ends_with("It will start at your next login and starts now.")
        );
        item.loaded = true;
        assert!(ask(&item, Action::Enable)[0].ends_with("It will start at your next login."));
        assert!(
            ask(&item, Action::Disable)
                .iter()
                .any(|l| l.contains("loaded") && l.contains("unloads"))
        );
        item.loaded = false;
        assert_eq!(ask(&item, Action::Disable).len(), 1);
    }

    /// launchd as the fixed sources model it: what's disabled and what's loaded in the
    /// person's GUI domain, changed by `disable`, `enable`, `bootout` and `bootstrap`, so a
    /// change's re-read sees what it did. Every command is recorded; anything else fails.
    #[derive(Default)]
    struct Launchd {
        state: Mutex<LaunchdState>,
    }

    #[derive(Default)]
    struct LaunchdState {
        calls: Vec<Vec<String>>,
        /// Overrides in the GUI domain, by label.
        disabled: Vec<(String, bool)>,
        /// Labels loaded in the GUI domain.
        loaded: Vec<String>,
    }

    impl spectra_base::proc::Runner for Launchd {
        fn run(
            &self,
            cmd: &spectra_base::proc::Cmd,
        ) -> Result<spectra_base::proc::Output, spectra_base::proc::RunError> {
            use spectra_base::proc::{Output, RunError};
            let mut st = self.state.lock().unwrap();
            let LaunchdState {
                calls,
                disabled,
                loaded,
            } = &mut *st;
            calls.push(
                std::iter::once(cmd.name.clone())
                    .chain(cmd.args.iter().cloned())
                    .collect(),
            );
            if cmd.name != "/bin/launchctl" {
                return Err(RunError::Unmatched { cmd: cmd.display() });
            }
            let a: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
            let label = |t: &str| {
                t.rsplit_once('/')
                    .map(|(_, l)| l.to_owned())
                    .unwrap_or_default()
            };
            let mut out = String::new();
            match a.as_slice() {
                ["print-disabled", "gui/501"] => {
                    out.push_str("disabled services = {\n");
                    for (l, d) in disabled.iter() {
                        let state = if *d { "disabled" } else { "enabled" };
                        out.push_str(&format!("\t\t\"{l}\" => {state}\n"));
                    }
                    out.push_str("}\n");
                }
                ["print-disabled", _] => out.push_str("disabled services = {\n}\n"),
                ["print", d @ ("gui/501" | "system")] => {
                    out.push_str(&format!("{d} = {{\n\tservices = {{\n"));
                    if *d == "gui/501" {
                        for l in loaded.iter() {
                            out.push_str(&format!("\t\t     777      - \t{l}\n"));
                        }
                    }
                    out.push_str("\t}\n}\n");
                }
                ["disable" | "enable", target] => {
                    let l = label(target);
                    disabled.retain(|(x, _)| *x != l);
                    disabled.push((l, a[0] == "disable"));
                }
                ["bootout", target] => {
                    let l = label(target);
                    loaded.retain(|x| *x != l);
                }
                _ => {}
            }
            Ok(Output {
                stdout: out.into_bytes(),
                ..Output::default()
            })
        }
    }

    /// The page's real reader and its one change, in-process on fixed sources: the person's
    /// launch agent in a folder of the test's own, a modelled launchd and a fixed identity.
    /// Nothing on this Mac is read, run or changed.
    #[test]
    fn the_page_reads_and_disables_an_agent_in_process() {
        use crate::direct::fixed;
        use spectra_macos::startup::FixedAccounts;

        let root = fixed::root("startup");
        let plist = |label: &str| {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>Label</key><string>{label}</string><key>Program</key><string>/usr/local/bin/agent</string><key>RunAtLoad</key><true/></dict></plist>"
            )
        };
        let agent = "com.example.agent";
        let agent_plist = format!("{}/Library/LaunchAgents/{agent}.plist", fixed::HOME);
        fixed::file(&root, &agent_plist, plist(agent).as_bytes());
        fixed::file(
            &root,
            "/Library/LaunchDaemons/com.example.daemon.plist",
            plist("com.example.daemon").as_bytes(),
        );
        let launchd = Arc::new(Launchd::default());
        launchd.state.lock().unwrap().loaded.push(agent.into());
        let mut accounts = FixedAccounts {
            euid: 501,
            file_uid: Some(501),
            ..FixedAccounts::default()
        };
        accounts.homes.insert(501, fixed::HOME.into());
        accounts.users.insert(501, "me".into());
        accounts
            .uuids
            .insert(501, "11111111-2222-3333-4444-555555555501".into());
        let mut ctx = (*fixed::ctx(&root, launchd.clone())).clone();
        ctx.accounts = Arc::new(accounts);
        let source = Direct(Arc::new(ctx));

        let listing = read(&source, false).expect("the listing reads");
        let row = listing
            .items
            .iter()
            .find(|i| i.label == agent && i.kind == Kind::LaunchAgent)
            .expect("the agent is listed");
        assert_eq!(
            (row.scope, row.loaded, row.disabled),
            (Scope::User, true, false)
        );
        assert_eq!(
            row.change_refusal(),
            None,
            "the person's own agent can change"
        );
        let daemon = listing
            .items
            .iter()
            .find(|i| i.label == "com.example.daemon" && i.kind == Kind::LaunchDaemon)
            .expect("the daemon is listed");
        assert!(
            daemon.change_refusal().is_some(),
            "a daemon needs an administrator"
        );
        let mutating = |l: &Launchd| {
            l.state
                .lock()
                .unwrap()
                .calls
                .iter()
                .filter(|c| {
                    matches!(
                        c.get(1).map(String::as_str),
                        Some("disable" | "enable" | "bootout" | "bootstrap")
                    )
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        assert!(mutating(&launchd).is_empty(), "reading changes nothing");

        let (change, err) = source
            .change(Action::Disable, agent, CHANGE_DEADLINE)
            .expect("the change runs");
        assert_eq!(err, None);
        assert_eq!(
            outcome(Action::Disable, "agent", &change, err.as_deref()),
            ChangeStatus::Done(
                "agent is disabled. It won't start again until you enable it. It isn't running."
                    .into()
            )
        );
        assert_eq!(
            mutating(&launchd),
            [
                vec!["/bin/launchctl", "disable", "gui/501/com.example.agent"],
                vec!["/bin/launchctl", "bootout", "gui/501/com.example.agent"],
            ],
            "user scope, in the person's own domain"
        );

        // A system item is refused before anything runs: the desktop asks for user scope only.
        let (change, err) = source
            .change(Action::Disable, "com.example.daemon", CHANGE_DEADLINE)
            .expect("the change answers");
        assert!(change.refused && err.is_none(), "{change:?}");
        assert_eq!(mutating(&launchd).len(), 2, "nothing more ran");
        let _ = std::fs::remove_dir_all(&root);
    }
}
