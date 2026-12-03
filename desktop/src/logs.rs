//! A page's Logs: recent unified-log entries for its process, from the command layer's `logs`
//! (the daemon's `logs.query` when it answers it, else in-process). The person picks how far
//! back and the lowest level, presses Show logs, and can Follow: a short query every few seconds
//! while the page is open, merged in at the top. Nothing runs on its own, and leaving the page or
//! quitting stops whatever is in flight.
//!
//! Spectra matches by process name, not pid. The row cap keeps the earliest entries of the
//! window, so the query asks for more than the page keeps and keeps the newest.

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rune::TextEdit;
use spectra_base::gojson::GoDuration;
use spectra_cli::Ctx;
use spectra_cli::flags::goconv;
use spectra_macos::logquery::{LogEntry, LogResult, Query};

use crate::app::App;
use crate::direct;
use crate::inspect::{Failure, Landed, RunState, Subject, stopped};
use crate::procs::{Info, ProcRow};
use crate::run::{self, Ended, RunError};
use crate::tools::Report;

/// The most entries a page keeps.
pub const MAX_ROWS: usize = 500;
/// The most entries Spectra is asked for; it keeps the earliest, the page the newest.
pub const QUERY_TOP: usize = 2000;
/// The most a query may print: 2,000 entries are about 1.5 MB.
pub const MAX_OUTPUT: usize = 8 << 20;
/// How long a query may take; `log show` scans the whole window.
pub const DEADLINE: Duration = Duration::from_secs(30);
/// How far back a Follow round looks; rounds overlap and only newer entries are added.
pub const FOLLOW_LAST: GoDuration = GoDuration(60 * SECOND);
const SECOND: i64 = 1_000_000_000;
/// How long Follow rests after a round lands, in seconds.
pub const FOLLOW_REST: f64 = 5.0;

/// How far back a query looks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Window {
    #[default]
    Min5,
    Min15,
    Hour,
}

impl Window {
    pub const ALL: [Window; 3] = [Window::Min5, Window::Min15, Window::Hour];

    pub fn label(self) -> &'static str {
        match self {
            Window::Min5 => "5 min",
            Window::Min15 => "15 min",
            Window::Hour => "1 h",
        }
    }

    /// How far back it looks.
    pub fn last(self) -> GoDuration {
        GoDuration(
            SECOND
                * match self {
                    Window::Min5 => 5 * 60,
                    Window::Min15 => 15 * 60,
                    Window::Hour => 60 * 60,
                },
        )
    }

    pub fn words(self) -> &'static str {
        match self {
            Window::Min5 => "the last 5 minutes",
            Window::Min15 => "the last 15 minutes",
            Window::Hour => "the last hour",
        }
    }
}

/// The lowest level a query keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Level {
    #[default]
    All,
    Error,
    Fault,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::All, Level::Error, Level::Fault];

    pub fn label(self) -> &'static str {
        match self {
            Level::All => "All",
            Level::Error => "Error",
            Level::Fault => "Fault",
        }
    }

    /// The query's lowest level, when there is one.
    pub fn arg(self) -> Option<&'static str> {
        match self {
            Level::All => None,
            Level::Error => Some("Error"),
            Level::Fault => Some("Fault"),
        }
    }

    /// Whether an entry of `kind` is at this level or above.
    pub fn admits(self, kind: Kind) -> bool {
        match self {
            Level::All => true,
            Level::Error => matches!(kind, Kind::Error | Kind::Fault),
            Level::Fault => kind == Kind::Fault,
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Level::All => "",
            Level::Error => " at Error or Fault",
            Level::Fault => " at Fault",
        }
    }
}

/// An entry's level, or what kind of event it is when it has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Debug,
    Info,
    Default,
    Error,
    Fault,
    /// An activity starting: it has a name but no level.
    Activity,
    Other,
}

impl Kind {
    fn of(message_type: &str, event_type: &str) -> Kind {
        match message_type {
            "Debug" => Kind::Debug,
            "Info" => Kind::Info,
            "Default" => Kind::Default,
            "Error" => Kind::Error,
            "Fault" => Kind::Fault,
            _ if event_type.starts_with("activity") => Kind::Activity,
            _ => Kind::Other,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Debug => "Debug",
            Kind::Info => "Info",
            Kind::Default => "Default",
            Kind::Error => "Error",
            Kind::Fault => "Fault",
            Kind::Activity => "Activity",
            Kind::Other => "Other",
        }
    }

    /// Errors and faults stand out.
    pub fn loud(self) -> bool {
        matches!(self, Kind::Error | Kind::Fault)
    }
}

/// One entry, as the command layer reads it.
pub type Entry = LogEntry;

/// What the page shows of an [`Entry`].
pub trait Shown {
    /// Its level, or what kind of event it is.
    fn kind(&self) -> Kind;
    /// The time of day, to the millisecond: `23:19:24.215`.
    fn clock(&self) -> String;
    /// Where it came from: subsystem and category, else the sender.
    fn source(&self) -> String;
    /// Whether `query` (any case) is in its message, source or level.
    fn matches(&self, query: &str) -> bool;
}

impl Shown for Entry {
    fn kind(&self) -> Kind {
        Kind::of(&self.message_type, &self.event_type)
    }

    fn clock(&self) -> String {
        // `2026-11-21T10:00:00.215-05:00`: the time runs from character 11 up to the zone
        // offset, and the fraction is optional.
        let stamp = self.timestamp.to_string();
        let rest = stamp.get(11..).unwrap_or(&stamp);
        let end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == ':' || c == '.'))
            .unwrap_or(rest.len());
        let time = &rest[..end];
        // Keep milliseconds at most.
        time.get(..12).unwrap_or(time).to_owned()
    }

    fn source(&self) -> String {
        match (self.subsystem.as_str(), self.category.as_str()) {
            ("", "") => self.sender.trim_matches('.').to_owned(),
            (s, "") => s.to_owned(),
            ("", c) => c.to_owned(),
            (s, c) => format!("{s} · {c}"),
        }
    }

    fn matches(&self, query: &str) -> bool {
        let q = query.trim().to_lowercase();
        q.is_empty()
            || [
                self.event_message.as_str(),
                self.subsystem.as_str(),
                self.category.as_str(),
                self.sender.trim_matches('.'),
                self.kind().label(),
            ]
            .iter()
            .any(|f| f.to_lowercase().contains(&q))
    }
}

/// A query's answer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogsReport {
    /// Newest first, at most [`MAX_ROWS`].
    pub entries: Vec<Entry>,
    /// Spectra stopped at [`QUERY_TOP`]: the window holds more, and these are its earliest.
    pub truncated: bool,
    /// Entries left out because another process of the same name logged them.
    pub others: usize,
    /// A Follow round came back cut off at [`QUERY_TOP`], so entries between rounds are missing.
    pub follow_gaps: bool,
}

impl LogsReport {
    /// The entries `query` matches, newest first.
    pub fn shown(&self, query: &str) -> Vec<&Entry> {
        self.entries.iter().filter(|e| e.matches(query)).collect()
    }
}

/// What the page keeps of a query's result: entries newest first. `log show`'s closing count
/// line comes through as an entry with no time and no message, and is dropped.
pub fn report(r: LogResult) -> LogsReport {
    let mut entries: Vec<Entry> = r
        .entries
        .unwrap_or_default()
        .into_iter()
        .filter(|e| !(e.timestamp.is_zero() && e.event_message.is_empty()))
        .collect();
    entries.reverse();
    LogsReport {
        entries,
        truncated: r.truncated,
        ..LogsReport::default()
    }
}

/// Reads a query's result as the daemon (or `spectra logs --json`) answers it.
pub fn parse(json: &str) -> Result<LogsReport, String> {
    let r: LogResult = crate::jvm_tools::read(json)?;
    Ok(report(r))
}

/// Keeps `level` and up and, when `only` names a pid, that process's entries; then the newest
/// [`MAX_ROWS`].
pub fn narrow(mut r: LogsReport, level: Level, only: Option<u32>) -> LogsReport {
    r.entries.retain(|e| level.admits(e.kind()));
    if let Some(pid) = only {
        let before = r.entries.len();
        r.entries
            .retain(|e| e.pid == 0 || i64::from(e.pid) == i64::from(pid));
        r.others += before - r.entries.len();
    }
    r.entries.truncate(MAX_ROWS);
    r
}

/// What a query asks the command layer for: `name`'s entries over `last`, at `level` and up, at
/// most [`QUERY_TOP`]. The name is only ever a name, never read as a flag.
pub fn options(name: &str, last: GoDuration, level: Level) -> spectra_cli::logs::Options {
    spectra_cli::logs::Options {
        query: Query {
            process: name.to_owned(),
            min_level: level.arg().unwrap_or_default().to_owned(),
            last,
            max_rows: QUERY_TOP as i64,
            ..Query::default()
        },
        grep: String::new(),
    }
}

/// The CLI call a query stands for, which the daemon routes by. The process name goes in as its
/// own argument after `--process`, which Go's flag package takes as the value whatever it starts
/// with.
pub fn args(o: &spectra_cli::logs::Options) -> Vec<String> {
    let q = &o.query;
    let mut v: Vec<String> = ["logs", "--json", "--process", &q.process]
        .map(str::to_owned)
        .to_vec();
    v.extend(["--last".to_owned(), goconv::format_duration(q.last)]);
    if !q.min_level.is_empty() {
        v.extend(["--level".to_owned(), q.min_level.clone()]);
    }
    v.extend(["--top".to_owned(), q.max_rows.to_string()]);
    v
}

/// A query: the daemon's answer when it takes `logs.query`, else the command layer's, in-process
/// on this thread. Out of time counts the whole deadline, the daemon's wait included.
pub fn query(
    ctx: &Ctx,
    opts: spectra_cli::logs::Options,
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<LogResult, Failure> {
    let start = Instant::now();
    let bin = std::env::var("SPECTRA_BIN").unwrap_or_else(|_| "spectra".into());
    let mut cmd = Command::new(&bin);
    cmd.args(args(&opts));
    if let Some(out) = run::ask_daemon(&cmd, deadline, MAX_OUTPUT, cancel) {
        let out = out.map_err(stopped)?;
        return crate::jvm_tools::read(&String::from_utf8_lossy(&out.stdout))
            .map_err(Failure::Failed);
    }
    let out_of_time = || stopped(Ended::Failed(RunError::Timeout(deadline)));
    let left = deadline.saturating_sub(start.elapsed());
    if left.is_zero() {
        return Err(out_of_time());
    }
    match direct::call(ctx, left, cancel, |ctx| {
        spectra_cli::logs::collect(ctx, &opts)
    }) {
        // What `spectra logs` printed on failure.
        Ok(r) => r.map_err(|e| Failure::Failed(e.message)),
        Err(Ended::Failed(RunError::Timeout(_))) => Err(out_of_time()),
        Err(e) => Err(stopped(e)),
    }
}

/// The name the unified log knows a process by: its executable's file name.
pub fn process_name(p: &Info) -> String {
    match p.executable_path.rsplit('/').find(|n| !n.is_empty()) {
        Some(n) => n.to_owned(),
        None => p.name().into_owned(),
    }
}

/// What a failed query says, in the page's words for the two it can do something about.
pub fn explain(why: &str) -> String {
    if why.contains("took longer than") {
        format!(
            "The log query took longer than {} s and was stopped. Pick a shorter window or Error.",
            DEADLINE.as_secs()
        )
    } else if why.contains("printed more than") {
        "The log query printed too much and was stopped. Pick a shorter window or Error.".into()
    } else {
        why.to_owned()
    }
}

/// Whose logs a page reads.
#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub name: String,
    pub pid: u32,
    /// Other running processes with the same name: Spectra can't tell them apart.
    pub namesakes: usize,
}

struct Flight {
    job: u64,
    cancel: Arc<AtomicBool>,
    follow: bool,
}

/// What a page's Logs keeps. A new page starts over.
#[derive(Default)]
pub struct LogsPage {
    pub window: Window,
    pub level: Level,
    pub filter: TextEdit,
    pub follow: bool,
    /// The last full query: running, its answer (merged with Follow's), or why it failed.
    pub state: Option<RunState>,
    /// Why Follow stopped, when a round failed.
    pub follow_error: Option<String>,
    flight: Option<Flight>,
    next_follow: f64,
}

impl LogsPage {
    /// Asks the query in flight to stop.
    pub fn cancel(&mut self) {
        if let Some(f) = self.flight.take() {
            f.cancel.store(true, Ordering::Relaxed);
        }
    }

    pub fn report(&self) -> Option<&LogsReport> {
        match self.state.as_ref()? {
            RunState::Done(r) => match &**r {
                Report::Logs(l) => Some(l),
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether a Follow round is in flight.
    pub fn following_now(&self) -> bool {
        self.flight.as_ref().is_some_and(|f| f.follow)
    }
}

impl App {
    /// Whose logs the open page reads, or why it can't: a process page reads its process, an
    /// app page its main process.
    pub fn logs_target(&self) -> Result<Target, String> {
        let pid = match self.inspect.subject.as_ref() {
            Some(Subject::Process { pid, .. }) => {
                if self.ended_page().is_some() {
                    return Err("That process has ended".into());
                }
                *pid
            }
            Some(Subject::App(path)) => self.app_lead(path).ok_or("Not running now")?,
            None => return Err("Open a process to read its logs".into()),
        };
        let p = self
            .process(pid)
            .ok_or("That process is no longer listed")?;
        let name = process_name(p);
        let namesakes = self
            .procs
            .iter()
            .filter(|o| o.pid32() != pid && process_name(o) == name)
            .count();
        Ok(Target {
            name,
            pid,
            namesakes,
        })
    }

    /// Reads the open page's logs for the picked window and level, stopping a query in flight.
    pub fn run_logs(&mut self) {
        let Ok(t) = self.logs_target() else { return };
        let page = &mut self.inspect.logs;
        page.cancel();
        page.follow_error = None;
        let (window, level) = (page.window, page.level);
        page.state = Some(RunState::Running { since: self.now });
        self.submit_logs(options(&t.name, window.last(), level), level, &t, false);
    }

    /// A Follow round: the last minute, merged in when it lands.
    fn follow_logs(&mut self) {
        let Ok(t) = self.logs_target() else { return };
        let level = self.inspect.logs.level;
        self.submit_logs(options(&t.name, FOLLOW_LAST, level), level, &t, true);
    }

    fn submit_logs(
        &mut self,
        opts: spectra_cli::logs::Options,
        level: Level,
        t: &Target,
        follow: bool,
    ) {
        let (job, cancel) = self.inspect.next_job();
        let host = Arc::clone(&self.inspect.host);
        let flag = Arc::clone(&cancel);
        self.inspect.logs.flight = Some(Flight {
            job,
            cancel,
            follow,
        });
        let only = (t.namesakes > 0).then_some(t.pid);
        self.submit_inspect(
            Box::new(move || {
                let result = host
                    .logs(opts, DEADLINE, &flag)
                    .map(|r| narrow(report(r), level, only));
                Landed::Logs { job, result }
            }),
            Landed::Logs {
                job,
                result: Err(Failure::Failed(
                    "Spectra Desktop hit an internal error reading the log.".into(),
                )),
            },
        );
    }

    /// Stops the query running; the page says it was cancelled.
    pub fn cancel_logs(&mut self) {
        let page = &mut self.inspect.logs;
        if matches!(page.state, Some(RunState::Running { .. })) {
            page.cancel();
            page.follow = false;
            page.state = Some(RunState::Cancelled);
        }
    }

    /// Picks how far back to look, and reads again when the page already has.
    pub fn set_logs_window(&mut self, w: Window) {
        let page = &mut self.inspect.logs;
        if page.window != w {
            page.window = w;
            if page.state.is_some() {
                self.run_logs();
            }
        }
    }

    /// Picks the lowest level, and reads again when the page already has.
    pub fn set_logs_level(&mut self, l: Level) {
        let page = &mut self.inspect.logs;
        if page.level != l {
            page.level = l;
            if page.state.is_some() {
                self.run_logs();
            }
        }
    }

    /// Turns Follow on (reading first when nothing has been read) or off.
    pub fn toggle_logs_follow(&mut self) {
        let page = &mut self.inspect.logs;
        page.follow = !page.follow;
        page.follow_error = None;
        if !page.follow {
            if page.following_now() {
                page.cancel();
            }
            return;
        }
        page.next_follow = self.now + FOLLOW_REST;
        if page.report().is_none() && !matches!(page.state, Some(RunState::Running { .. })) {
            self.run_logs();
        }
    }

    /// Starts the next Follow round when it's due: Follow is on, the page has an answer and
    /// nothing is in flight. Runs only while the page is open and the window is shown.
    pub fn tick_logs(&mut self) {
        let page = &self.inspect.logs;
        if self.inspect.auto
            && self.window_shown()
            && page.follow
            && page.flight.is_none()
            && page.report().is_some()
            && self.now >= page.next_follow
        {
            self.follow_logs();
        }
    }

    /// Lands a query: a full one replaces the page's entries, a Follow round adds what's newer.
    pub fn land_logs(&mut self, job: u64, result: Result<LogsReport, Failure>) {
        let now = self.now;
        let page = &mut self.inspect.logs;
        let Some(flight) = page.flight.take_if(|f| f.job == job) else {
            return;
        };
        page.next_follow = now + FOLLOW_REST;
        if flight.follow {
            match result {
                Ok(new) => {
                    if let Some(RunState::Done(r)) = &mut page.state
                        && let Report::Logs(old) = &mut **r
                    {
                        merge(old, new);
                    }
                }
                Err(Failure::Cancelled) => {}
                Err(Failure::Failed(why)) => {
                    page.follow = false;
                    page.follow_error = Some(explain(&why));
                }
            }
            return;
        }
        page.state = Some(match result {
            Ok(r) => RunState::Done(Box::new(Report::Logs(r))),
            Err(Failure::Cancelled) => RunState::Cancelled,
            Err(Failure::Failed(why)) => {
                page.follow = false;
                RunState::Failed(explain(&why))
            }
        });
    }
}

/// Adds `new`'s entries newer than `old`'s newest at the top, keeping the newest [`MAX_ROWS`].
pub fn merge(old: &mut LogsReport, new: LogsReport) {
    let newest = old.entries.first().map(|e| e.timestamp.instant);
    let mut fresh: Vec<Entry> = new
        .entries
        .into_iter()
        .filter(|e| newest.is_none_or(|n| e.timestamp.instant > n))
        .collect();
    old.others += new.others;
    old.follow_gaps |= new.truncated;
    fresh.append(&mut old.entries);
    fresh.truncate(MAX_ROWS);
    old.entries = fresh;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use spectra_base::gojson::GoTime;

    /// Captured from `spectra logs --json --process Finder --last 5m`, one entry of each kind,
    /// with `log show`'s closing count line as Spectra passes it on: read as the command layer's
    /// result.
    pub const FINDER: &str = include_str!("../tests/fixtures/logs/finder.json");

    fn finder() -> LogsReport {
        report(crate::inspect::tests::typed(FINDER))
    }

    #[test]
    fn a_cut_off_follow_round_is_remembered_as_gaps() {
        let mut old = LogsReport::default();
        merge(
            &mut old,
            LogsReport {
                truncated: false,
                ..Default::default()
            },
        );
        assert!(!old.follow_gaps);
        merge(
            &mut old,
            LogsReport {
                truncated: true,
                ..Default::default()
            },
        );
        assert!(
            old.follow_gaps && !old.truncated,
            "the first query's own note stays as it was"
        );
    }

    #[test]
    fn keeps_the_result_newest_first_and_drops_the_count_line() {
        let r = finder();
        assert_eq!(r.entries.len(), 4, "the closing count line is dropped");
        assert!(!r.truncated);
        let kinds: Vec<Kind> = r.entries.iter().map(Shown::kind).collect();
        assert_eq!(
            kinds,
            [Kind::Default, Kind::Error, Kind::Info, Kind::Activity],
            "newest first"
        );
        let e = &r.entries[1];
        assert_eq!(e.clock(), "23:23:18.532");
        assert_eq!(e.source(), "com.apple.CarbonCore · FileIDMap");
        assert_eq!(e.pid, 685);
        assert!(e.kind().loud() && !r.entries[0].kind().loud());
        assert_eq!(
            r.entries[3].source(),
            "CoreServicesInternal",
            "no subsystem: the sender"
        );
    }

    #[test]
    fn missing_fields_and_null_arrays_never_fail_a_daemon_answer() {
        assert_eq!(parse(r#"{"entries":null,"clock":{}}"#).unwrap().entries, []);
        assert_eq!(parse("{}").unwrap(), LogsReport::default());
        let r = parse(r#"{"entries":[{"event_message":"hi"},{"timestamp":"2026-11-21T10:00:00-05:00","subsystem":"","pid":0}],"truncated":true}"#).unwrap();
        assert!(r.truncated);
        assert_eq!(r.entries.len(), 2);
        assert_eq!(r.entries[0].clock(), "10:00:00", "no fraction");
        assert_eq!(
            (r.entries[0].kind(), r.entries[0].source()),
            (Kind::Other, String::new())
        );
        assert_eq!(r.entries[1].event_message, "hi");
        assert!(
            parse("usage: spectra logs")
                .unwrap_err()
                .starts_with("Couldn't read Spectra's output")
        );
    }

    #[test]
    fn a_query_asks_for_the_process_by_name_and_more_rows_than_it_keeps() {
        let o = options("Finder", Window::Min5.last(), Level::All);
        assert_eq!(
            (
                o.query.process.as_str(),
                o.query.last,
                o.query.min_level.as_str(),
                o.query.max_rows
            ),
            ("Finder", GoDuration(300 * SECOND), "", 2000)
        );
        assert!(o.grep.is_empty() && o.query.predicate.is_empty());
        let e = options("Chat Helper (GPU)", FOLLOW_LAST, Level::Error);
        assert_eq!(e.query.min_level, "Error");
        assert_eq!(e.query.last, GoDuration(60 * SECOND));
        assert_eq!(Window::ALL.map(|w| w.last().0 / SECOND), [300, 900, 3600]);
    }

    #[test]
    fn the_cli_call_a_query_stands_for_keeps_the_name_one_argument() {
        assert_eq!(
            args(&options("Finder", Window::Min5.last(), Level::All)),
            [
                "logs",
                "--json",
                "--process",
                "Finder",
                "--last",
                "5m0s",
                "--top",
                "2000"
            ]
        );
        let a = args(&options("--level", Window::Hour.last(), Level::Fault));
        assert_eq!(
            a,
            [
                "logs",
                "--json",
                "--process",
                "--level",
                "--last",
                "1h0m0s",
                "--level",
                "Fault",
                "--top",
                "2000"
            ]
        );
        assert_eq!(
            args(&options("Chat Helper (GPU)", FOLLOW_LAST, Level::Error))[3],
            "Chat Helper (GPU)",
            "spaces stay in one argument"
        );
    }

    #[test]
    fn the_level_filter_keeps_that_level_and_up() {
        let r = finder();
        assert_eq!(narrow(r.clone(), Level::All, None).entries.len(), 4);
        let errors = narrow(r.clone(), Level::Error, None);
        assert_eq!(
            errors.entries.iter().map(Shown::kind).collect::<Vec<_>>(),
            [Kind::Error]
        );
        assert!(narrow(r, Level::Fault, None).entries.is_empty());
        assert!(Level::Error.admits(Kind::Fault) && !Level::Fault.admits(Kind::Error));
        assert_eq!(
            Level::ALL.map(Level::arg),
            [None, Some("Error"), Some("Fault")]
        );
    }

    #[test]
    fn a_shared_name_keeps_only_the_pages_process_and_counts_the_rest() {
        let mut r = finder();
        r.entries[0].pid = 900;
        let mine = narrow(r.clone(), Level::All, Some(685));
        assert_eq!((mine.entries.len(), mine.others), (3, 1));
        assert_eq!(
            narrow(r, Level::All, None).others,
            0,
            "a unique name keeps every pid: a restart is still it"
        );
    }

    #[test]
    fn rows_are_capped_newest_kept_and_follow_merges_only_newer() {
        let entry = |i: usize| Entry {
            timestamp: GoTime::parse_rfc3339(&format!(
                "2026-11-21T10:{:02}:{:02}.000000-05:00",
                i / 60,
                i % 60
            ))
            .unwrap(),
            pid: 1,
            message_type: "Info".into(),
            sender: "x".into(),
            event_message: format!("m{i}"),
            ..Entry::default()
        };
        let many = LogsReport {
            entries: (0..700).rev().map(entry).collect(),
            ..LogsReport::default()
        };
        let kept = narrow(many, Level::All, None);
        assert_eq!(kept.entries.len(), MAX_ROWS);
        assert_eq!(kept.entries[0].event_message, "m699", "the newest kept");
        let mut old = LogsReport {
            entries: vec![entry(5), entry(4)],
            ..LogsReport::default()
        };
        merge(
            &mut old,
            LogsReport {
                entries: vec![entry(7), entry(6), entry(5), entry(4)],
                ..LogsReport::default()
            },
        );
        let msgs: Vec<&str> = old
            .entries
            .iter()
            .map(|e| e.event_message.as_str())
            .collect();
        assert_eq!(msgs, ["m7", "m6", "m5", "m4"]);
    }

    #[test]
    fn the_filter_matches_message_source_and_level_in_any_case() {
        let r = finder();
        assert_eq!(r.shown("").len(), 4);
        assert_eq!(r.shown("fileidmap").len(), 1);
        assert_eq!(r.shown("ERROR").len(), 1);
        assert_eq!(
            r.shown("trash")[0].event_message,
            "Checking empty state isEmpty=0"
        );
        assert!(r.shown("nothing like it").is_empty());
    }

    #[test]
    fn a_timeout_and_too_much_output_say_what_to_do() {
        use crate::run::RunError;
        let timeout = crate::procs::run_failure("spectra", RunError::Timeout(DEADLINE));
        assert_eq!(
            explain(&timeout),
            "The log query took longer than 30 s and was stopped. Pick a shorter window or Error."
        );
        let big = crate::procs::run_failure("spectra", RunError::TooLarge(MAX_OUTPUT));
        assert!(explain(&big).starts_with("The log query printed too much"));
        assert_eq!(explain("log: bad predicate"), "log: bad predicate");
    }

    /// The page's real reader, in-process on fixed sources: a scripted `log show`. Nothing on
    /// this Mac is read or run, and with no daemon installed it never asks one.
    #[test]
    fn a_query_reads_the_unified_log_in_process() {
        use crate::direct::fixed;
        use crate::inspect::{Direct, Host};
        use spectra_base::proc::{Output, match_prefix};

        let runner = fixed::runner();
        runner.on_stdout(
            match_prefix("/usr/bin/log", &["show", "--style", "ndjson", "--info"]),
            concat!(
                r#"{"timestamp":"2026-11-21 23:23:18.521969-0500","processImagePath":"/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder","processID":685,"senderImagePath":"/usr/lib/libxpc.dylib","subsystem":"com.apple.xpc","category":"connection","eventType":"logEvent","messageType":"Error","eventMessage":"older"}"#,
                "\n",
                r#"{"timestamp":"2026-11-21 23:23:19.000001-0500","processImagePath":"/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder","processID":685,"senderImagePath":"/usr/lib/libxpc.dylib","eventType":"logEvent","messageType":"Info","eventMessage":"newer"}"#,
                "\n",
                r#"{"count":2,"finished":1}"#,
                "\n",
            ),
        );
        let root = fixed::root("logs");
        let host = Direct(fixed::ctx(&root, runner.clone()));
        let never = AtomicBool::new(false);
        let r = host
            .logs(
                options("Finder", Window::Min5.last(), Level::All),
                DEADLINE,
                &never,
            )
            .expect("the query reads");
        let shown = narrow(report(r), Level::All, None);
        let msgs: Vec<&str> = shown
            .entries
            .iter()
            .map(|e| e.event_message.as_str())
            .collect();
        assert_eq!(
            msgs,
            ["newer", "older"],
            "newest first, the count line dropped"
        );
        assert_eq!(shown.entries[1].kind(), Kind::Error);
        assert_eq!(shown.entries[1].clock(), "23:23:18.521");
        let call = runner.calls().pop().expect("log show ran");
        assert!(
            call.args
                .iter()
                .any(|a| a.contains("process == \"Finder\"")),
            "{:?}",
            call.args
        );
        assert!(
            call.args.windows(2).any(|w| w == ["--last", "5m"]),
            "{:?}",
            call.args
        );

        let failing = fixed::runner();
        failing.on(
            match_prefix("/usr/bin/log", &["show"]),
            Output {
                exit_code: 1,
                ..Output::default()
            },
        );
        let host = Direct(fixed::ctx(&root, failing));
        assert_eq!(
            host.logs(
                options("Finder", FOLLOW_LAST, Level::Error),
                DEADLINE,
                &never
            ),
            Err(Failure::Failed("exit status 1".into()))
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
