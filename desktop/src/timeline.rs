//! What changed before it got slow: the command layer's `timeline` (processes that started and
//! are still running, error lines in the system log, installs) merged with its `updates
//! --history` (installs and updates, with who made them) over a chosen window, newest first,
//! both called in-process ([`spectra_cli::api`]) on a reading thread. Error lines
//! from one process close together read as one burst. Read when the Timeline page opens, when
//! its window changes and on Refresh; never on a timer.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use spectra_base::gojson::GoDuration;
use spectra_cli::Ctx;
use spectra_cli::updates::HistoryOptions;
use spectra_store::timeline::Severity;

use crate::app::App;
use crate::direct;
use crate::groups::Nav;
use crate::inspect::Failure;
use crate::procs::ProcRow;
use crate::run::Ended;

/// How long `spectra timeline` may take: a week of the system log can be slow to read.
pub const DEADLINE: Duration = Duration::from_secs(90);
/// How long `spectra updates --history` may take.
pub const UPDATES_DEADLINE: Duration = Duration::from_secs(45);
/// Error lines one process wrote no further apart than this, in seconds, are one burst.
pub const BURST_GAP: i64 = 60;
/// Spectra keeps this many error lines of a window, the earliest first.
pub const LOG_CAP: usize = 5000;
/// How far before the load climbed, in seconds, a row counts as "around when things got slow".
pub const SLOW_BEFORE: i64 = 5 * 60;
/// And how far after, since the 1-minute load lags what it measures.
pub const SLOW_AFTER: i64 = 60;

/// How far back the page looks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Window {
    #[default]
    Hour,
    Hours6,
    Day,
    Week,
}

impl Window {
    pub const ALL: [Window; 4] = [Window::Hour, Window::Hours6, Window::Day, Window::Week];

    pub fn label(self) -> &'static str {
        match self {
            Window::Hour => "Last hour",
            Window::Hours6 => "6 h",
            Window::Day => "24 h",
            Window::Week => "7 days",
        }
    }

    pub fn secs(self) -> i64 {
        match self {
            Window::Hour => 3600,
            Window::Hours6 => 6 * 3600,
            Window::Day => 24 * 3600,
            Window::Week => 7 * 24 * 3600,
        }
    }

    /// "in the last hour", for sentences.
    pub fn words(self) -> &'static str {
        match self {
            Window::Hour => "in the last hour",
            Window::Hours6 => "in the last 6 hours",
            Window::Day => "in the last 24 hours",
            Window::Week => "in the last 7 days",
        }
    }
}

/// What a row is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A process that started in the window and is still running.
    Start,
    /// Error lines one process wrote to the system log.
    Errors,
    /// Software installed or updated.
    Install,
}

/// Which rows show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Filter {
    #[default]
    All,
    Only(Kind),
}

impl Filter {
    pub const ALL: [Filter; 4] = [
        Filter::All,
        Filter::Only(Kind::Start),
        Filter::Only(Kind::Errors),
        Filter::Only(Kind::Install),
    ];

    pub fn label(self) -> &'static str {
        match self {
            Filter::All => "Everything",
            Filter::Only(Kind::Start) => "Starts",
            Filter::Only(Kind::Errors) => "Errors",
            Filter::Only(Kind::Install) => "Installs",
        }
    }

    pub fn admits(self, kind: Kind) -> bool {
        match self {
            Filter::All => true,
            Filter::Only(k) => k == kind,
        }
    }
}

/// An install or update.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Install {
    pub name: String,
    pub version: String,
    /// `Apple` or `3rd Party`, as Spectra has it; empty when it didn't say.
    pub source: String,
}

impl Install {
    pub fn apple(&self) -> bool {
        self.source.eq_ignore_ascii_case("apple")
    }
}

/// One line of the timeline.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// Unix seconds: when it happened, or a burst's first line.
    pub at: i64,
    /// A burst's last line; `at` for anything else.
    pub until: i64,
    pub kind: Kind,
    /// The process that started or wrote the errors; empty for an install.
    pub process: String,
    /// A start's pid.
    pub pid: Option<u32>,
    /// Error lines in a burst.
    pub count: usize,
    /// A burst's first message.
    pub message: String,
    /// Whether any line in a burst was a fault or error rather than a warning.
    pub loud: bool,
    pub install: Option<Install>,
}

impl Row {
    /// One plain sentence.
    pub fn sentence(&self) -> String {
        match self.kind {
            Kind::Start => match self.pid {
                Some(pid) => format!("{} started (pid {pid}).", self.process),
                None => format!("{} started.", self.process),
            },
            Kind::Errors => {
                let who = if self.process.is_empty() {
                    "A process"
                } else {
                    &self.process
                };
                let (what, one) = if self.loud {
                    ("error", "an error")
                } else {
                    ("warning", "a warning")
                };
                let msg = short(&self.message, 160);
                if self.count <= 1 {
                    format!("{who} logged {one}: {msg}")
                } else {
                    format!(
                        "{who} logged {} {what}s in {}: {msg}",
                        self.count,
                        span(self.until - self.at)
                    )
                }
            }
            Kind::Install => {
                let Some(i) = &self.install else {
                    return "Something was installed.".into();
                };
                let mut s = format!("Installed {}", i.name);
                if !i.version.is_empty() {
                    s.push(' ');
                    s.push_str(&i.version);
                }
                if i.apple() {
                    s.push_str(" (Apple)");
                } else if !i.source.is_empty() {
                    s.push_str(" (third party)");
                }
                s.push('.');
                s
            }
        }
    }

    /// Tells this row from the others, for its key.
    pub fn id(&self) -> String {
        let kind = match self.kind {
            Kind::Start => "s",
            Kind::Errors => "e",
            Kind::Install => "i",
        };
        let who = match (&self.install, self.pid) {
            (Some(i), _) => i.name.clone(),
            (None, Some(pid)) => pid.to_string(),
            (None, None) => self.process.clone(),
        };
        format!("{kind}-{}-{}", self.at, who.replace(' ', "_"))
    }
}

/// `under a minute`, `3 min`, `2 h`.
fn span(secs: i64) -> String {
    match secs.max(0) {
        0..60 => "under a minute".into(),
        s @ 60..3600 => format!("{} min", s / 60),
        s => format!("{} h", s / 3600),
    }
}

/// `s` cut to about `n` characters, on a character boundary, with an ellipsis.
fn short(s: &str, n: usize) -> String {
    let s = s.trim();
    match s.char_indices().nth(n) {
        Some((i, _)) => format!("{}…", s[..i].trim_end()),
        None => s.to_owned(),
    }
}

/// The merged timeline, newest first.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Timeline {
    pub rows: Vec<Row>,
    /// Seconds east of UTC the machine's clock reads, from Spectra's own times; None when no
    /// time carried an offset.
    pub offset: Option<i64>,
    /// Error lines Spectra listed: at [`LOG_CAP`], later ones in the window may be missing.
    pub log_lines: usize,
    /// Why the install history couldn't be read, when it couldn't; installs then come from the
    /// timeline alone.
    pub updates_error: Option<String>,
}

impl Timeline {
    pub fn shown(&self, filter: Filter) -> Vec<&Row> {
        self.rows.iter().filter(|r| filter.admits(r.kind)).collect()
    }

    /// Whether Spectra stopped at its cap on error lines.
    pub fn log_capped(&self) -> bool {
        self.log_lines >= LOG_CAP
    }
}

/// The install history the command layer reads (`spectra updates --history`).
pub use spectra_macos::updates::InstallHistory;
/// One event of the command layer's timeline: when (in the offset it was written in), its
/// source (`process`, `log` or `update`), severity and summary.
pub use spectra_store::timeline::Event;

/// When an event happened, in Unix seconds.
pub fn at(e: &Event) -> i64 {
    e.time.instant.as_second()
}

/// Seconds east of UTC an event's time was written in; None for UTC.
pub fn offset(e: &Event) -> Option<i64> {
    let secs = i64::from(e.time.offset.seconds());
    (secs != 0).then_some(secs)
}

/// Each install in the history and when; one without a name or a time is left out.
pub fn installs(h: &InstallHistory) -> Vec<(i64, Install)> {
    h.entries
        .iter()
        .flatten()
        .filter(|e| !e.name.trim().is_empty() && !e.install_date.is_zero())
        .map(|e| {
            (
                e.install_date.instant.as_second(),
                Install {
                    name: e.name.trim().to_owned(),
                    version: e.version.trim().to_owned(),
                    source: e.source.trim().to_owned(),
                },
            )
        })
        .collect()
}

/// `name [pid] started` as its name and pid.
fn read_start(summary: &str) -> Option<(String, u32)> {
    let rest = summary.trim().strip_suffix(" started")?;
    let open = rest.rfind(" [")?;
    let pid = rest[open + 2..].strip_suffix(']')?.parse().ok()?;
    Some((rest[..open].to_owned(), pid))
}

/// `installed name version`, the timeline's own words for an install, as best it can be split:
/// the last word is the version when it starts with a digit.
fn read_install(summary: &str) -> Install {
    let rest = summary.trim();
    let rest = rest.strip_prefix("installed ").unwrap_or(rest);
    match rest.rsplit_once(' ') {
        Some((name, v)) if v.starts_with(|c: char| c.is_ascii_digit()) => Install {
            name: name.to_owned(),
            version: v.to_owned(),
            source: String::new(),
        },
        _ => Install {
            name: rest.to_owned(),
            ..Install::default()
        },
    }
}

/// Merges the timeline's events with the install history into rows, newest first. With the
/// history (`installs` is Some) its installs replace the timeline's own, which name neither
/// who made them nor always the version; without it the timeline's stand. Only what happened
/// at or after `since` is kept.
pub fn merge(events: &[Event], installs: Option<&[(i64, Install)]>, since: i64) -> Timeline {
    let mut rows = Vec::new();
    let offset = events
        .iter()
        .filter(|e| offset(e).is_some())
        .max_by_key(|e| at(e))
        .and_then(offset);
    let mut logs: Vec<&Event> = Vec::new();
    for e in events.iter().filter(|e| at(e) >= since) {
        let when = at(e);
        match e.source.as_str() {
            "process" => match read_start(&e.summary) {
                Some((name, pid)) => rows.push(Row {
                    at: when,
                    until: when,
                    kind: Kind::Start,
                    process: name,
                    pid: Some(pid),
                    count: 1,
                    message: String::new(),
                    loud: false,
                    install: None,
                }),
                None => rows.push(Row {
                    at: when,
                    until: when,
                    kind: Kind::Start,
                    process: e.summary.trim().trim_end_matches(" started").to_owned(),
                    pid: None,
                    count: 1,
                    message: String::new(),
                    loud: false,
                    install: None,
                }),
            },
            "log" => logs.push(e),
            "update" if installs.is_none() => {
                rows.push(install_row(when, read_install(&e.summary)))
            }
            _ => {}
        }
    }
    for (at, i) in installs.unwrap_or_default() {
        if *at >= since {
            rows.push(install_row(*at, i.clone()));
        }
    }
    let log_lines = events.iter().filter(|e| e.source == "log").count();
    rows.extend(bursts(&mut logs));
    // Newest first; ties keep a stable order by kind and who.
    rows.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.id().cmp(&b.id())));
    Timeline {
        rows,
        offset,
        log_lines,
        updates_error: None,
    }
}

fn install_row(at: i64, install: Install) -> Row {
    Row {
        at,
        until: at,
        kind: Kind::Install,
        process: String::new(),
        pid: None,
        count: 1,
        message: String::new(),
        loud: false,
        install: Some(install),
    }
}

/// Error lines as bursts: one process's lines no more than [`BURST_GAP`] apart are one row.
fn bursts(logs: &mut [&Event]) -> Vec<Row> {
    logs.sort_by_key(|e| at(e));
    let mut open: HashMap<String, Row> = HashMap::new();
    let mut out = Vec::new();
    for e in logs.iter() {
        let (who, msg) = match e.summary.split_once(": ") {
            Some((who, msg)) if !who.contains(' ') || who.len() <= 40 => {
                (who.trim().to_owned(), msg.to_owned())
            }
            _ => (String::new(), e.summary.clone()),
        };
        let loud = e.severity != Severity::Warn;
        let when = at(e);
        match open.get_mut(&who) {
            Some(r) if when - r.until <= BURST_GAP => {
                r.until = when;
                r.count += 1;
                r.loud |= loud;
            }
            _ => {
                let row = Row {
                    at: when,
                    until: when,
                    kind: Kind::Errors,
                    process: who.clone(),
                    pid: None,
                    count: 1,
                    message: msg,
                    loud,
                    install: None,
                };
                if let Some(done) = open.insert(who, row) {
                    out.push(done);
                }
            }
        }
    }
    out.extend(open.into_values());
    out
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A civil date from days since 1970-01-01 (Howard Hinnant's civil_from_days).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The clock time of `at` on a clock `offset` seconds east: `21:07`, or `Nov 19, 21:07` when it
/// isn't the same day as `now`.
pub fn clock(at: i64, now: i64, offset: i64) -> String {
    let local = at + offset;
    let (day, secs) = (local.div_euclid(86_400), local.rem_euclid(86_400));
    let hm = format!("{:02}:{:02}", secs / 3600, secs % 3600 / 60);
    if day == (now + offset).div_euclid(86_400) {
        hm
    } else {
        let (_, m, d) = civil(day);
        format!("{} {d}, {hm}", MONTHS[(m - 1) as usize])
    }
}

/// How long ago: `just now`, `40 s ago`, `12 min ago`, `3 h ago`, `2 days ago`.
pub fn ago(secs: i64) -> String {
    match secs.max(0) {
        0..5 => "just now".into(),
        s @ 5..60 => format!("{s} s ago"),
        s @ 60..3600 => format!("{} min ago", s / 60),
        s @ 3600..86_400 => format!("{} h ago", s / 3600),
        s if s < 2 * 86_400 => "1 day ago".into(),
        s => format!("{} days ago", s / 86_400),
    }
}

/// Where a row leads.
#[derive(Clone, Debug, PartialEq)]
pub enum Go {
    Process(u32),
    App(String),
}

/// How far apart two load readings may land, `every` seconds apart plus the round's own time,
/// before the gap between them is one the history can't see into (the window was hidden, or
/// readings failed); also how old the last may be to still say the load is high. The Machine
/// page's own allowance for a reading going stale (`Section::stale`), so a round slowed by
/// load, its three reads taking up to 20 s each, still counts.
pub fn gap_allowance(every: f64) -> f64 {
    3.0 * (every + 2.0)
}

/// A climb the load history saw.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Slow {
    /// When the load climbed, in Unix seconds.
    pub at: i64,
    /// Whether the last reading is recent enough to say it's still high.
    pub fresh: bool,
}

/// When the load last climbed past one per core and has stayed there, from the Machine page's
/// load history: `(window clock it landed, 1-minute load)`, oldest first, read every `every`
/// seconds while the window shows. None when it isn't high in the last reading, it was already
/// high when the history begins, or a gap in the readings (the window hidden, a failed read)
/// falls where it climbed or since, so when isn't known.
pub fn slow_since(
    points: &[(f64, f64)],
    cpus: u32,
    every: f64,
    now: f64,
    wall: i64,
) -> Option<Slow> {
    if cpus == 0 {
        return None;
    }
    let high = |l: f64| l >= f64::from(cpus);
    let run = points.iter().rev().take_while(|p| high(p.1)).count();
    if run == 0 || run == points.len() {
        return None;
    }
    let first = points.len() - run;
    // The calm reading before the climb and every high one since, with no gap between.
    if points[first - 1..]
        .windows(2)
        .any(|w| w[1].0 - w[0].0 > gap_allowance(every))
    {
        return None;
    }
    let last = points.last()?.0;
    Some(Slow {
        at: wall - (now - points[first].0).round() as i64,
        fresh: now - last <= gap_allowance(every),
    })
}

/// Transitions of the Mac's time zone: `(from Unix seconds, seconds east)`, oldest first.
type Zone = Vec<(i64, i64)>;

/// Reads a compiled time zone file (TZif, as in `/etc/localtime`): its 64-bit block when it has
/// one, else the 32-bit one. Before the first transition the first standard-time type holds.
pub fn parse_tzif(b: &[u8]) -> Option<Zone> {
    fn be(b: &[u8], at: usize, n: usize) -> Option<i64> {
        let s = b.get(at..at + n)?;
        Some(match n {
            4 => i64::from(i32::from_be_bytes(s.try_into().ok()?)),
            _ => i64::from_be_bytes(s.try_into().ok()?),
        })
    }
    fn counts(b: &[u8], at: usize) -> Option<[usize; 6]> {
        if b.get(at..at + 4)? != b"TZif" {
            return None;
        }
        let mut c = [0usize; 6];
        for (i, v) in c.iter_mut().enumerate() {
            *v = usize::try_from(be(b, at + 20 + i * 4, 4)?).ok()?;
        }
        Some(c)
    }
    // isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt.
    // The bytes a block's counts say it holds, None when that overflows: a corrupt count can't
    // ask for more than the file has.
    fn block(c: &[usize; 6], n: usize) -> Option<usize> {
        let parts = [
            c[3].checked_mul(n + 1)?,
            c[4].checked_mul(6)?,
            c[5],
            c[2].checked_mul(n + 4)?,
            c[1],
            c[0],
        ];
        parts.iter().try_fold(0usize, |a, p| a.checked_add(*p))
    }
    let fits = |at: usize, c: &[usize; 6], n: usize| {
        block(c, n)
            .and_then(|s| at.checked_add(s))
            .is_some_and(|end| end <= b.len())
    };
    let c = counts(b, 0)?;
    if !fits(44, &c, 4) {
        return None;
    }
    let (mut at, mut n) = (44, 4);
    if *b.get(4)? >= b'2' {
        at = 44 + block(&c, 4)?;
        n = 8;
    }
    let c = if n == 8 { counts(b, at)? } else { c };
    let at = if n == 8 { at + 44 } else { at };
    if !fits(at, &c, n) {
        return None;
    }
    let (times, types) = (c[3], c[4]);
    if types == 0 {
        return None;
    }
    let idx_at = at + times * n;
    let info_at = idx_at + times;
    let utoff = |t: usize| be(b, info_at + t * 6, 4);
    let dst = |t: usize| b.get(info_at + t * 6 + 4).copied();
    let first = (0..types).find(|t| dst(*t) == Some(0)).unwrap_or(0);
    let mut zone = vec![(i64::MIN, utoff(first)?)];
    for i in 0..times {
        let t = usize::from(*b.get(idx_at + i)?);
        if t >= types {
            return None;
        }
        zone.push((be(b, at + i * n, n)?, utoff(t)?));
    }
    Some(zone)
}

/// The offset `zone` gives at `at`.
pub fn zone_offset(zone: &[(i64, i64)], at: i64) -> Option<i64> {
    zone.iter().rev().find(|(from, _)| *from <= at).map(|z| z.1)
}

/// The zone `tz` (the `TZ` variable) names, else the Mac's own: `TZ`'s file first when it names
/// one, then `/etc/localtime`, so a `TZ` holding a rule (`CET-1CEST,M3.5.0,M10.5.0/3`) or a
/// zone that isn't there still gets the Mac's clock.
pub fn read_zone(tz: Option<&str>, read: impl Fn(&str) -> Option<Vec<u8>>) -> Option<Zone> {
    let mut paths = Vec::new();
    if let Some(tz) = tz.map(|t| t.trim_start_matches(':'))
        && !tz.is_empty()
        && !tz.contains("..")
    {
        paths.push(if tz.starts_with('/') {
            tz.to_owned()
        } else {
            format!("/usr/share/zoneinfo/{tz}")
        });
    }
    paths.push("/etc/localtime".to_owned());
    paths.iter().find_map(|p| parse_tzif(&read(p)?))
}

/// The Mac's own offset from UTC at `at`, in seconds east, from its time zone file (`TZ` when
/// it names a zone, else `/etc/localtime`), read once. None when it can't be read.
pub fn local_offset(at: i64) -> Option<i64> {
    static ZONE: std::sync::OnceLock<Option<Zone>> = std::sync::OnceLock::new();
    let zone = ZONE.get_or_init(|| {
        let tz = std::env::var("TZ").ok();
        read_zone(tz.as_deref(), |p| std::fs::read(p).ok())
    });
    zone_offset(zone.as_ref()?, at)
}

/// Whether a row happened around when the load climbed at `onset`.
pub fn around(row: &Row, onset: i64) -> bool {
    row.until >= onset - SLOW_BEFORE && row.at <= onset + SLOW_AFTER
}

/// What `spectra timeline --since <w>` reads.
pub fn timeline_options(w: Window) -> spectra_cli::timeline::Options {
    spectra_cli::timeline::Options { since: since(w) }
}

/// What `spectra updates --history --since <w>` reads.
pub fn updates_options(w: Window) -> HistoryOptions {
    HistoryOptions {
        since: since(w),
        ..HistoryOptions::default()
    }
}

fn since(w: Window) -> GoDuration {
    GoDuration(w.secs() * 1_000_000_000)
}

/// The timeline and the install history for a window, each stopping at `deadline` or once
/// `cancel` is set. Tests swap in a fake that answers from a script.
pub trait Timelines: Send + Sync {
    /// The events. A source that failed (the log, say) leaves its events out.
    fn timeline(
        &self,
        w: Window,
        deadline: Duration,
        cancel: &AtomicBool,
    ) -> Result<Vec<Event>, Failure>;
    fn updates(
        &self,
        w: Window,
        deadline: Duration,
        cancel: &AtomicBool,
    ) -> Result<InstallHistory, Failure>;
}

/// The command layer's `timeline` and `updates --history`, in-process.
pub struct Direct(pub Arc<Ctx>);

fn ended<T>(r: Result<T, Ended>) -> Result<T, Failure> {
    r.map_err(|e| match e {
        Ended::Cancelled => Failure::Cancelled,
        e => Failure::Failed(direct::ended(e)),
    })
}

impl Timelines for Direct {
    fn timeline(
        &self,
        w: Window,
        deadline: Duration,
        cancel: &AtomicBool,
    ) -> Result<Vec<Event>, Failure> {
        let opts = timeline_options(w);
        ended(direct::call(&self.0, deadline, cancel, |ctx| {
            spectra_cli::timeline::collect(ctx, &opts)
        }))
        .map(|r| r.timeline.events)
    }

    fn updates(
        &self,
        w: Window,
        deadline: Duration,
        cancel: &AtomicBool,
    ) -> Result<InstallHistory, Failure> {
        let opts = updates_options(w);
        ended(direct::call(&self.0, deadline, cancel, |ctx| {
            spectra_cli::updates::collect_history(ctx, &opts)
        }))?
        .map_err(|e| Failure::Failed(format!("updates: {}", e.message)))
    }
}

/// Reads the timeline and the install history for `w`, as of `wall`.
pub fn read(
    source: &dyn Timelines,
    w: Window,
    wall: i64,
    cancel: &AtomicBool,
) -> Result<Timeline, Failure> {
    let events = source.timeline(w, DEADLINE, cancel)?;
    let installs = source
        .updates(w, UPDATES_DEADLINE, cancel)
        .map(|h| installs(&h));
    let since = wall - w.secs();
    Ok(match installs {
        Ok(i) => merge(&events, Some(&i), since),
        Err(Failure::Cancelled) => return Err(Failure::Cancelled),
        Err(Failure::Failed(why)) => Timeline {
            updates_error: Some(why),
            ..merge(&events, None, since)
        },
    })
}

/// Sample scenes never read.
impl Timelines for crate::inspect::Inert {
    fn timeline(&self, _: Window, _: Duration, _: &AtomicBool) -> Result<Vec<Event>, Failure> {
        Err(Failure::Failed(SAMPLE.into()))
    }

    fn updates(&self, _: Window, _: Duration, _: &AtomicBool) -> Result<InstallHistory, Failure> {
        Err(Failure::Failed(SAMPLE.into()))
    }
}

const SAMPLE: &str = "This is sample data; there is no timeline to read.";

/// One reading's answer.
pub struct Landed {
    pub job: u64,
    pub result: Result<Timeline, Failure>,
}

struct Flight {
    job: u64,
    cancel: Arc<AtomicBool>,
    window: Window,
}

/// The Timeline page's state.
pub struct TimelinePage {
    pub window: Window,
    pub filter: Filter,
    /// The last good reading, its window, and the wall clock when it was asked for.
    pub data: Option<(Timeline, Window, i64)>,
    pub error: Option<String>,
    pub source: Arc<dyn Timelines>,
    /// False in tests: a reading runs on the calling thread.
    pub threaded: bool,
    /// The Mac's offset from UTC at a time; sample scenes fix it so they render the same anywhere.
    pub local: fn(i64) -> Option<i64>,
    /// A crash the Crashes page opened this page around, in Unix seconds: rows near it are
    /// marked. Leaving the page forgets it.
    pub anchor: Option<i64>,
    /// The window the page was on before an anchor widened it, put back when the anchor goes.
    pub prior_window: Option<Window>,
    flight: Option<Flight>,
    job: u64,
    tx: Sender<Landed>,
    rx: Receiver<Landed>,
}

impl Default for TimelinePage {
    fn default() -> TimelinePage {
        TimelinePage::new()
    }
}

impl TimelinePage {
    pub fn new() -> TimelinePage {
        let (tx, rx) = channel();
        TimelinePage {
            window: Window::default(),
            filter: Filter::default(),
            data: None,
            error: None,
            source: Arc::new(Direct(direct::host())),
            threaded: true,
            local: local_offset,
            anchor: None,
            prior_window: None,
            flight: None,
            job: 0,
            tx,
            rx,
        }
    }

    /// The window being read, if a reading is on its way.
    pub fn reading(&self) -> Option<Window> {
        self.flight.as_ref().map(|f| f.window)
    }

    /// A reading that never lands and runs nothing, so a sample scene shows the page reading.
    pub fn sample_flight(&mut self) {
        self.job += 1;
        self.flight = Some(Flight {
            job: self.job,
            cancel: Arc::new(AtomicBool::new(false)),
            window: self.window,
        });
    }

    /// Stops the reading on its way, if any; its answer, when it comes, is dropped.
    pub fn cancel(&mut self) {
        if let Some(f) = self.flight.take() {
            f.cancel.store(true, Ordering::SeqCst);
        }
    }
}

impl App {
    /// Reads the timeline for the page's window, stopping any reading already on its way.
    pub fn read_timeline(&mut self) {
        let wall = (self.wall)();
        let wake = self.wake.clone();
        let t = &mut self.timeline;
        t.cancel();
        t.job += 1;
        let (job, window, cancel) = (t.job, t.window, Arc::new(AtomicBool::new(false)));
        t.flight = Some(Flight {
            job,
            cancel: Arc::clone(&cancel),
            window,
        });
        let (source, tx) = (Arc::clone(&t.source), t.tx.clone());
        if !t.threaded {
            let result = read(source.as_ref(), window, wall, &cancel);
            let _ = tx.send(Landed { job, result });
            return;
        }
        // Quit waits for this from now until it's done, even before the reading starts.
        let hold = crate::run::pending();
        let thread_tx = tx.clone();
        let started = std::thread::Builder::new()
            .name("spectra-timeline".into())
            .spawn(move || {
                let result = read(source.as_ref(), window, wall, &cancel);
                let _ = thread_tx.send(Landed { job, result });
                drop(hold);
                if let Some(wake) = wake {
                    wake();
                }
            });
        if let Err(e) = started {
            let _ = tx.send(Landed {
                job,
                result: Err(Failure::Failed(format!(
                    "Couldn't start a thread to read the timeline: {e}."
                ))),
            });
        }
    }

    /// A different window reads again at once.
    pub fn set_timeline_window(&mut self, w: Window) {
        // A window the person picks is theirs to keep.
        self.timeline.prior_window = None;
        if self.timeline.window != w {
            self.timeline.window = w;
            self.read_timeline();
        }
    }

    pub fn set_timeline_filter(&mut self, f: Filter) {
        self.timeline.filter = f;
    }

    /// Lands finished readings. True when one changed the page.
    pub fn land_timeline(&mut self) -> bool {
        let mut changed = false;
        while let Ok(l) = self.timeline.rx.try_recv() {
            let t = &mut self.timeline;
            let Some(f) = t.flight.as_ref().filter(|f| f.job == l.job) else {
                continue;
            };
            let window = f.window;
            t.flight = None;
            match l.result {
                Ok(tl) => {
                    t.data = Some((tl, window, (self.wall)()));
                    t.error = None;
                }
                Err(Failure::Cancelled) => {}
                Err(Failure::Failed(why)) => t.error = Some(why),
            }
            changed = true;
        }
        changed
    }

    /// Leaving the page stops a reading on its way; opening it reads.
    pub fn timeline_nav(&mut self, from: Nav, to: Nav) {
        if from == Nav::Timeline && to != Nav::Timeline {
            self.timeline.cancel();
            self.timeline.anchor = None;
            if let Some(w) = self.timeline.prior_window.take() {
                self.timeline.window = w;
            }
        }
        if to == Nav::Timeline {
            self.read_timeline();
        }
    }

    /// Where a row leads, if anywhere: a start to its process while that pid still runs under
    /// the same name; errors to the one running process with that name, or its app; an install
    /// to the running app of the same name.
    pub fn timeline_go(&self, r: &Row) -> Option<Go> {
        match r.kind {
            Kind::Start => {
                let pid = r.pid?;
                self.same_process(pid, &r.process)
                    .then_some(Go::Process(pid))
            }
            Kind::Errors => {
                if r.process.is_empty() {
                    return None;
                }
                let mut named = self.procs.iter().filter(|p| p.name() == r.process.as_str());
                let first = named.next()?;
                if named.next().is_none() {
                    return Some(Go::Process(first.pid32()));
                }
                first.bundle_path().map(|path| Go::App(path.to_owned()))
            }
            Kind::Install => {
                let name = r.install.as_ref()?.name.to_lowercase();
                self.procs.iter().find_map(|p| {
                    let app = p.app.as_ref()?;
                    (app.name.to_lowercase() == name).then(|| Go::App(app.bundle_path.clone()))
                })
            }
        }
    }

    /// When the load climbed, if it's high now and the Machine page's history saw it climb.
    pub fn slow_since(&self) -> Option<Slow> {
        let load = &self.system.load;
        let last = load.last.as_ref()?;
        let points: Vec<(f64, f64)> = self
            .system
            .cpu_history
            .iter()
            .map(|p| (p.at, p.load1))
            .collect();
        slow_since(
            &points,
            u32::try_from(last.cpus).unwrap_or(0),
            load.every.as_secs_f64(),
            self.now,
            (self.wall)(),
        )
    }

    /// The offset a clock time on the page is shown in: the Mac's own, else what Spectra's times
    /// carried, else UTC.
    pub fn timeline_offset(&self, at: i64) -> i64 {
        (self.timeline.local)(at)
            .or_else(|| self.timeline.data.as_ref().and_then(|d| d.0.offset))
            .unwrap_or(0)
    }

    pub fn follow_timeline(&mut self, go: Go) {
        match go {
            Go::Process(pid) => self.open(pid),
            Go::App(path) => self.open_app(&path),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sample_timeline::{events, history};
    use std::sync::Mutex;

    pub const TIMELINE: &str = include_str!("../tests/fixtures/timeline/timeline.json");
    pub const UPDATES: &str = include_str!("../tests/fixtures/timeline/updates.json");
    /// Invented, in the shape Spectra prints: local and UTC times, fractions, every source.
    pub const MIXED: &str = include_str!("../tests/fixtures/timeline/timeline-mixed.json");
    pub const UPDATES_MIXED: &str = include_str!("../tests/fixtures/timeline/updates-mixed.json");
    pub const EMPTY: &str = include_str!("../tests/fixtures/timeline/timeline-empty.json");
    pub const UPDATES_EMPTY: &str = include_str!("../tests/fixtures/timeline/updates-empty.json");

    /// 2026-11-20T12:00:00Z, the sample's clock.
    pub const NOW: i64 = 1_795_176_000;

    /// What the fake was asked for.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Asked {
        Timeline(Window),
        Updates(Window),
    }

    /// The command layer standing in with set answers (the fixtures' JSON, decoded), recording
    /// what it was asked.
    pub struct Fake {
        pub timeline: Result<Vec<Event>, String>,
        pub updates: Result<InstallHistory, String>,
        pub calls: Mutex<Vec<Asked>>,
    }

    impl Fake {
        pub fn new(timeline: Result<&str, &str>, updates: Result<&str, &str>) -> Fake {
            Fake {
                timeline: timeline.map(events).map_err(str::to_owned),
                updates: updates.map(history).map_err(str::to_owned),
                calls: Mutex::new(Vec::new()),
            }
        }

        pub fn calls(&self) -> Vec<Asked> {
            self.calls.lock().unwrap().clone()
        }

        fn answer<T: Clone>(
            &self,
            asked: Asked,
            reply: &Result<T, String>,
            cancel: &AtomicBool,
        ) -> Result<T, Failure> {
            self.calls.lock().unwrap().push(asked);
            if cancel.load(Ordering::Relaxed) {
                return Err(Failure::Cancelled);
            }
            reply.clone().map_err(Failure::Failed)
        }
    }

    impl Timelines for Fake {
        fn timeline(
            &self,
            w: Window,
            _: Duration,
            cancel: &AtomicBool,
        ) -> Result<Vec<Event>, Failure> {
            self.answer(Asked::Timeline(w), &self.timeline, cancel)
        }

        fn updates(
            &self,
            w: Window,
            _: Duration,
            cancel: &AtomicBool,
        ) -> Result<InstallHistory, Failure> {
            self.answer(Asked::Updates(w), &self.updates, cancel)
        }
    }

    fn sample() -> Timeline {
        merge(
            &events(TIMELINE),
            Some(&installs(&history(UPDATES))),
            NOW - Window::Day.secs(),
        )
    }

    #[test]
    fn a_mixed_reading_parses_every_kind() {
        let events = events(MIXED);
        assert_eq!(events.len(), 6);
        let kinds = |s: &str| events.iter().filter(|e| e.source == s).count();
        assert_eq!((kinds("process"), kinds("log"), kinds("update")), (3, 2, 1));
        // 05:42:05 at -06:00 and 11:45:00.25Z are both read as UTC seconds.
        assert_eq!(at(&events[2]) - at(&events[0]), 2 * 60 + 55);
        assert_eq!(
            (offset(&events[0]), offset(&events[2])),
            (Some(-6 * 3600), None)
        );
        assert_eq!(
            read_start("Example Helper (Renderer) [4420] started"),
            Some(("Example Helper (Renderer)".into(), 4420))
        );
        let t = merge(&events, None, 0);
        assert_eq!(t.offset, Some(-6 * 3600));
        let odd = t
            .rows
            .iter()
            .find(|r| r.pid.is_none() && r.kind == Kind::Start);
        assert_eq!(odd.unwrap().sentence(), "a name without a pid started.");
        assert_eq!(t.rows.iter().filter(|r| r.kind == Kind::Errors).count(), 2);
        // A blank name is left out.
        let installs = installs(&history(UPDATES_MIXED));
        assert_eq!(installs.len(), 2);
        assert_eq!(installs[1].1.name, "Example Audio Driver 0.7.1");
        assert_eq!(installs[1].1.version, "");
        assert!(!installs[1].1.apple() && installs[0].1.apple());
    }

    #[test]
    fn empty_readings_and_installs_without_a_name_or_time_are_nothing() {
        assert!(events(EMPTY).is_empty());
        assert!(installs(&history(UPDATES_EMPTY)).is_empty());
        assert!(merge(&[], Some(&[]), 0).rows.is_empty());
        // An install without a name, or without a time, is left out.
        let ups = installs(&history(
            r#"{"entries": [{"install_date": "2026-11-20T06:00:00Z"}, {"name": "x"}]}"#,
        ));
        assert!(ups.is_empty());
        let evs = events(
            r#"{"events": [{"time": "2026-11-20T06:00:00Z", "source": "process", "severity": "info", "summary": "a [1] started"}]}"#,
        );
        assert_eq!(offset(&evs[0]), None, "UTC");
    }

    #[test]
    fn the_window_is_what_the_cli_would_pass_as_since() {
        assert_eq!(
            timeline_options(Window::Day).since,
            GoDuration(86_400_000_000_000)
        );
        let u = updates_options(Window::Hour);
        assert_eq!(u.since, GoDuration(3_600_000_000_000));
        assert!(u.source.is_empty() && u.grep.is_empty());
    }

    /// The real calls, in-process on Linux with a fixed process table: the timeline answers
    /// with process starts only, and the install history, macOS-only, says why it can't.
    #[test]
    fn the_timeline_is_read_in_process_through_the_command_layer() {
        use crate::direct::fixed;
        let root = fixed::root("timeline");
        let ctx = Ctx {
            os: spectra_base::hostos::Kind::Linux,
            ..(*fixed::ctx(&root, fixed::runner())).clone()
        };
        let direct = Direct(Arc::new(ctx));
        let never = AtomicBool::new(false);
        let t = read(&direct, Window::Hour, NOW, &never).unwrap();
        assert!(t.updates_error.is_some(), "no install history off macOS");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rows_are_newest_first_with_bursts_folded() {
        let t = sample();
        assert!(t.rows.windows(2).all(|w| w[0].at >= w[1].at));
        assert_eq!(t.offset, Some(-5 * 3600));
        // Nine examplesyncd lines, each within a minute of the last, are one burst.
        let sharing: Vec<&Row> = t
            .rows
            .iter()
            .filter(|r| r.process == "examplesyncd")
            .collect();
        assert_eq!(sharing.len(), 1);
        assert_eq!(sharing[0].count, 9);
        assert_eq!(
            sharing[0].sentence(),
            "examplesyncd logged 9 errors in 1 min: could not reach the sync service, will retry"
        );
        // A lone warning reads as one.
        let mds = t.rows.iter().find(|r| r.process == "mds_stores").unwrap();
        assert_eq!(
            mds.sentence(),
            "mds_stores logged a warning: Failed to open index store at <private>"
        );
        let start = t.rows.iter().find(|r| r.pid == Some(901)).unwrap();
        assert_eq!(
            start.sentence(),
            "Slack Helper (Renderer) started (pid 901)."
        );
    }

    #[test]
    fn the_history_replaces_the_timelines_own_installs() {
        let t = sample();
        let installs: Vec<String> = t
            .rows
            .iter()
            .filter(|r| r.kind == Kind::Install)
            .map(Row::sentence)
            .collect();
        // One Slack, from the history, saying who made it; the two from before the window are out.
        assert_eq!(
            installs,
            [
                "Installed Slack 4.41.105 (third party).",
                "Installed Example Audio Driver 0.7.1 (third party).",
            ]
        );
        // Without the history, the timeline's own install stands.
        let events = events(TIMELINE);
        let alone = merge(&events, None, NOW - Window::Day.secs());
        let own: Vec<String> = alone
            .rows
            .iter()
            .filter(|r| r.kind == Kind::Install)
            .map(Row::sentence)
            .collect();
        assert_eq!(own, ["Installed Slack 4.41.105."]);
    }

    #[test]
    fn a_window_keeps_only_what_happened_in_it() {
        let events = events(TIMELINE);
        let installs = installs(&history(UPDATES));
        let hour = merge(&events, Some(&installs), NOW - Window::Hour.secs());
        assert!(hour.rows.iter().all(|r| r.at >= NOW - 3600));
        assert!(hour.rows.len() < sample().rows.len());
        assert_eq!(hour.shown(Filter::Only(Kind::Install)).len(), 1);
    }

    #[test]
    fn filters_count_and_narrow() {
        let t = sample();
        let total = t.shown(Filter::All).len();
        let parts: usize = Filter::ALL[1..].iter().map(|f| t.shown(*f).len()).sum();
        assert_eq!(total, parts);
        assert!(
            t.shown(Filter::Only(Kind::Errors))
                .iter()
                .all(|r| r.kind == Kind::Errors)
        );
    }

    #[test]
    fn clocks_and_ages_read_plainly() {
        let off = -5 * 3600;
        assert_eq!(clock(NOW - 600, NOW, off), "06:50");
        assert_eq!(clock(NOW - 12 * 3600, NOW, off), "Nov 19, 19:00");
        assert_eq!(clock(NOW, NOW, 0), "12:00");
        assert_eq!(ago(2), "just now");
        assert_eq!(ago(42), "42 s ago");
        assert_eq!(ago(600), "10 min ago");
        assert_eq!(ago(3 * 3600 + 5), "3 h ago");
        assert_eq!(ago(30 * 3600), "1 day ago");
        assert_eq!(ago(3 * 86_400), "3 days ago");
        let e = |time: &str| {
            events(&format!(
                r#"{{"events": [{{"time": "{time}", "source": "log", "severity": "info", "summary": "x"}}]}}"#
            ))
            .remove(0)
        };
        assert_eq!(
            offset(&e("2026-11-20T06:50:03.5-05:30")),
            Some(-(5 * 3600 + 1800))
        );
        assert_eq!(offset(&e("2026-11-20T06:50:03Z")), None);
    }

    #[test]
    fn the_load_onset_is_where_it_last_climbed() {
        // Calm, then high for the last three readings, 5 s apart; the last landed 2 s ago.
        let pts = |l: &[(f64, f64)]| l.to_vec();
        let loads = pts(&[
            (80.0, 2.0),
            (85.0, 3.0),
            (90.0, 9.0),
            (95.0, 12.0),
            (100.0, 11.0),
        ]);
        let slow = slow_since(&loads, 8, 5.0, 102.0, NOW).unwrap();
        assert_eq!(
            slow,
            Slow {
                at: NOW - 12,
                fresh: true
            }
        );
        // Not high now, high all along, or no cores: not known.
        assert_eq!(
            slow_since(&pts(&[(0.0, 9.0), (5.0, 2.0)]), 8, 5.0, 5.0, NOW),
            None
        );
        assert_eq!(
            slow_since(&pts(&[(0.0, 9.0), (5.0, 9.0)]), 8, 5.0, 5.0, NOW),
            None
        );
        assert_eq!(slow_since(&loads, 0, 5.0, 102.0, NOW), None);
        // The window was hidden for an hour around the climb: when isn't known, rather than
        // placed at the first reading after the gap.
        let hidden = pts(&[(0.0, 2.0), (3600.0, 9.0), (3605.0, 9.0)]);
        assert_eq!(slow_since(&hidden, 8, 5.0, 3606.0, NOW), None);
        let gap_since = pts(&[(0.0, 2.0), (5.0, 9.0), (3600.0, 9.0)]);
        assert_eq!(slow_since(&gap_since, 8, 5.0, 3600.0, NOW), None);
        // Rounds slowed by the load itself land 8 to 12 s apart: still no gap, still fresh.
        let slowed = pts(&[
            (0.0, 2.0),
            (9.0, 3.0),
            (17.0, 9.0),
            (29.0, 12.0),
            (39.0, 11.0),
        ]);
        let slow = slow_since(&slowed, 8, 5.0, 50.0, NOW).unwrap();
        assert_eq!(
            slow,
            Slow {
                at: NOW - 33,
                fresh: true
            }
        );
        // A climb seen without gaps, but the last reading is ten minutes old: not "still" high.
        let stale = slow_since(&loads, 8, 5.0, 700.0, NOW).unwrap();
        assert_eq!(
            stale,
            Slow {
                at: NOW - 610,
                fresh: false
            }
        );
        let onset = NOW - 4 * 60;
        let t = sample();
        let marked: Vec<String> = t
            .rows
            .iter()
            .filter(|r| around(r, onset))
            .map(|r| r.process.clone() + r.install.as_ref().map_or("", |i| i.name.as_str()))
            .collect();
        assert_eq!(
            marked,
            [
                "mds_stores",
                "WindowServer",
                "Slack Helper (Renderer)",
                "Slack",
                "Slack"
            ]
        );
    }

    #[test]
    fn reading_asks_for_both_and_survives_a_failed_history() {
        let fake = Fake::new(Ok(TIMELINE), Err("updates: system_profiler failed"));
        let t = read(&fake, Window::Day, NOW, &AtomicBool::new(false)).unwrap();
        assert_eq!(
            fake.calls(),
            [Asked::Timeline(Window::Day), Asked::Updates(Window::Day)]
        );
        assert_eq!(
            t.updates_error.as_deref(),
            Some("updates: system_profiler failed")
        );
        assert_eq!(t.shown(Filter::Only(Kind::Install)).len(), 1);
        let failed = Fake::new(Err("spectra timeline took longer than 90 s"), Ok(UPDATES));
        assert!(matches!(
            read(&failed, Window::Day, NOW, &AtomicBool::new(false)),
            Err(Failure::Failed(why)) if why.contains("90 s")
        ));
        assert_eq!(failed.calls().len(), 1, "no history without a timeline");
    }

    /// A TZif file: version 2 with an empty 32-bit block, then 64-bit data for New York's 2026
    /// switches (EST -5 h, EDT -4 h).
    fn tzif() -> Vec<u8> {
        let header = |times: u32, types: u32, chars: u32| {
            let mut h = b"TZif2".to_vec();
            h.extend([0u8; 15]);
            for c in [0, 0, 0, times, types, chars] {
                h.extend(u32::to_be_bytes(c));
            }
            h
        };
        let mut b = header(0, 1, 4);
        b.extend([0, 0, 0, 0, 0, 0]);
        b.extend(b"UTC\0");
        b.extend(header(2, 2, 8));
        // 2026-03-08T07:00Z to EDT, 2026-11-01T06:00Z back to EST.
        for t in [1_772_953_200i64, 1_793_512_800] {
            b.extend(t.to_be_bytes());
        }
        b.extend([1, 0]);
        for (off, dst, idx) in [(-5 * 3600i32, 0u8, 0u8), (-4 * 3600, 1, 4)] {
            b.extend(off.to_be_bytes());
            b.extend([dst, idx]);
        }
        b.extend(b"EST\0EDT\0");
        b.extend(b"\nEST5EDT\n");
        b
    }

    #[test]
    fn the_macs_zone_gives_clock_times_not_utc() {
        let zone = parse_tzif(&tzif()).unwrap();
        // Summer is EDT, the sample's November is EST, and before any switch it's standard time.
        assert_eq!(zone_offset(&zone, 1_783_000_000), Some(-4 * 3600));
        assert_eq!(zone_offset(&zone, NOW), Some(-5 * 3600));
        assert_eq!(zone_offset(&zone, 0), Some(-5 * 3600));
        assert!(parse_tzif(b"not a zone").is_none());
        // A corrupt count asking for billions of types or transitions is refused at once.
        let mut bad = tzif();
        let second = 44 + 10;
        bad[second + 36..second + 40].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_tzif(&bad).is_none());
        let mut bad = tzif();
        bad[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_tzif(&bad).is_none());
        // A TZ that names a zone reads it; one holding a rule, or naming a missing zone, falls
        // back to /etc/localtime rather than UTC.
        let file = tzif();
        let only = |want: &'static str| {
            let file = file.clone();
            move |p: &str| (p == want).then(|| file.clone())
        };
        let ny = "/usr/share/zoneinfo/America/New_York";
        assert!(read_zone(Some(":America/New_York"), only(ny)).is_some());
        let rule = Some("CET-1CEST,M3.5.0,M10.5.0/3");
        let zone = read_zone(rule, only("/etc/localtime")).unwrap();
        assert_eq!(zone_offset(&zone, NOW), Some(-5 * 3600));
        assert!(read_zone(Some("Nowhere/Missing"), only("/etc/localtime")).is_some());
        assert!(read_zone(None, only("/etc/localtime")).is_some());
        assert!(read_zone(rule, |_| None).is_none());
        // A reading with only UTC times still shows the Mac's clock.
        let events = events(
            r#"{"events": [{"time": "2026-11-20T11:52:00Z", "source": "update", "severity": "info", "summary": "installed Slack 4.41.105"}]}"#,
        );
        let mut s = crate::app::init();
        s.timeline.data = Some((merge(&events, None, 0), Window::Day, NOW));
        assert_eq!(s.timeline.data.as_ref().unwrap().0.offset, None);
        s.timeline.local = |_| Some(-5 * 3600);
        let at = s.timeline.data.as_ref().unwrap().0.rows[0].at;
        assert_eq!(clock(at, NOW, s.timeline_offset(at)), "06:52");
        // Only when the Mac's zone can't be read does Spectra's own offset, then UTC, stand in.
        s.timeline.local = |_| None;
        assert_eq!(clock(at, NOW, s.timeline_offset(at)), "11:52");
        // And the real one reads on this machine.
        assert!(local_offset(NOW).is_some_and(|o| o.abs() <= 14 * 3600));
    }

    #[test]
    fn long_messages_are_cut_on_a_character() {
        let s = "é".repeat(200);
        let cut = short(&s, 160);
        assert_eq!(cut.chars().count(), 161);
        assert!(cut.ends_with('…'));
        assert_eq!(short("  short  ", 10), "short");
    }
}
