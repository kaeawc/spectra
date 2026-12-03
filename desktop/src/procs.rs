//! The process feed: every process on the machine with what Spectra could tell about it (its
//! role, runtime, owning app and signature), as the command layer's typed rows
//! ([`spectra_host::process::Info`]). A reading comes from Spectra's daemon when it answers
//! `process.list`, else in-process from [`spectra_cli::process::collect_classified`] with one classifier
//! kept warm for the app's lifetime. A daemon's or remote host's JSON reads into the same rows.

use std::borrow::Cow;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use spectra_cli::Ctx;
use spectra_cli::process::{Options, View};
use spectra_host::classify::{self, Classifier};

pub use spectra_host::classify::{App, Signing};
pub use spectra_host::process::Info;

use crate::direct;
use crate::run::{self, Ended, Output, RunError};

/// What a process is for, as the list groups and labels it: [`classify::Role`] with the
/// unclassified as `Other`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    App,
    AppHelper,
    AiAgent,
    Terminal,
    Shell,
    Cli,
    System,
    #[default]
    Other,
}

impl From<classify::Role> for Role {
    fn from(r: classify::Role) -> Role {
        match r {
            classify::Role::App => Role::App,
            classify::Role::AppHelper => Role::AppHelper,
            classify::Role::AiAgent => Role::AiAgent,
            classify::Role::Terminal => Role::Terminal,
            classify::Role::Shell => Role::Shell,
            classify::Role::Cli => Role::Cli,
            classify::Role::System => Role::System,
            classify::Role::Unset => Role::Other,
        }
    }
}

impl From<Role> for classify::Role {
    fn from(r: Role) -> classify::Role {
        match r {
            Role::App => classify::Role::App,
            Role::AppHelper => classify::Role::AppHelper,
            Role::AiAgent => classify::Role::AiAgent,
            Role::Terminal => classify::Role::Terminal,
            Role::Shell => classify::Role::Shell,
            Role::Cli => classify::Role::Cli,
            Role::System => classify::Role::System,
            Role::Other => classify::Role::Unset,
        }
    }
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::App => "App",
            Role::AppHelper => "App helper",
            Role::AiAgent => "AI agent",
            Role::Terminal => "Terminal",
            Role::Shell => "Shell",
            Role::Cli => "Tool",
            Role::System => "System",
            Role::Other => "Other",
        }
    }
}

/// What a process is built with or runs on, as the sidebar lists it: [`classify::Runtime`] with
/// the unclassified as `Unknown`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Runtime {
    Electron,
    Jvm,
    Node,
    Bun,
    Deno,
    Go,
    Rust,
    Python,
    Ruby,
    Shell,
    Native,
    #[default]
    Unknown,
}

impl From<classify::Runtime> for Runtime {
    fn from(r: classify::Runtime) -> Runtime {
        match r {
            classify::Runtime::Electron => Runtime::Electron,
            classify::Runtime::Jvm => Runtime::Jvm,
            classify::Runtime::Node => Runtime::Node,
            classify::Runtime::Bun => Runtime::Bun,
            classify::Runtime::Deno => Runtime::Deno,
            classify::Runtime::Go => Runtime::Go,
            classify::Runtime::Rust => Runtime::Rust,
            classify::Runtime::Python => Runtime::Python,
            classify::Runtime::Ruby => Runtime::Ruby,
            classify::Runtime::Shell => Runtime::Shell,
            classify::Runtime::Native => Runtime::Native,
            classify::Runtime::Unknown | classify::Runtime::Unset => Runtime::Unknown,
        }
    }
}

impl From<Runtime> for classify::Runtime {
    fn from(r: Runtime) -> classify::Runtime {
        match r {
            Runtime::Electron => classify::Runtime::Electron,
            Runtime::Jvm => classify::Runtime::Jvm,
            Runtime::Node => classify::Runtime::Node,
            Runtime::Bun => classify::Runtime::Bun,
            Runtime::Deno => classify::Runtime::Deno,
            Runtime::Go => classify::Runtime::Go,
            Runtime::Rust => classify::Runtime::Rust,
            Runtime::Python => classify::Runtime::Python,
            Runtime::Ruby => classify::Runtime::Ruby,
            Runtime::Shell => classify::Runtime::Shell,
            Runtime::Native => classify::Runtime::Native,
            Runtime::Unknown => classify::Runtime::Unknown,
        }
    }
}

impl Runtime {
    /// Every runtime, in the order the sidebar lists them.
    pub const ALL: [Runtime; 12] = [
        Runtime::Electron,
        Runtime::Jvm,
        Runtime::Node,
        Runtime::Bun,
        Runtime::Deno,
        Runtime::Go,
        Runtime::Rust,
        Runtime::Python,
        Runtime::Ruby,
        Runtime::Shell,
        Runtime::Native,
        Runtime::Unknown,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Runtime::Electron => "Electron",
            Runtime::Jvm => "JVM",
            Runtime::Node => "Node",
            Runtime::Bun => "Bun",
            Runtime::Deno => "Deno",
            Runtime::Go => "Go",
            Runtime::Rust => "Rust",
            Runtime::Python => "Python",
            Runtime::Ruby => "Ruby",
            Runtime::Shell => "Shell script",
            Runtime::Native => "Native",
            Runtime::Unknown => "Unknown",
        }
    }

    /// A stable id for keys.
    pub fn id(self) -> &'static str {
        match self {
            Runtime::Electron => "electron",
            Runtime::Jvm => "jvm",
            Runtime::Node => "node",
            Runtime::Bun => "bun",
            Runtime::Deno => "deno",
            Runtime::Go => "go",
            Runtime::Rust => "rust",
            Runtime::Python => "python",
            Runtime::Ruby => "ruby",
            Runtime::Shell => "shell",
            Runtime::Native => "native",
            Runtime::Unknown => "unknown",
        }
    }
}

/// How a process's executable is signed ([`classify::SigningStatus`]). Ordered worst first, so
/// the worst of a group sorts lowest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignStatus {
    Invalid,
    Unsigned,
    Adhoc,
    #[default]
    Unknown,
    DeveloperId,
    Apple,
}

impl From<classify::SigningStatus> for SignStatus {
    fn from(s: classify::SigningStatus) -> SignStatus {
        match s {
            classify::SigningStatus::Apple => SignStatus::Apple,
            classify::SigningStatus::DeveloperId => SignStatus::DeveloperId,
            classify::SigningStatus::Adhoc => SignStatus::Adhoc,
            classify::SigningStatus::Unsigned => SignStatus::Unsigned,
            classify::SigningStatus::Invalid => SignStatus::Invalid,
            classify::SigningStatus::Unknown | classify::SigningStatus::Unset => {
                SignStatus::Unknown
            }
        }
    }
}

impl From<SignStatus> for classify::SigningStatus {
    fn from(s: SignStatus) -> classify::SigningStatus {
        match s {
            SignStatus::Apple => classify::SigningStatus::Apple,
            SignStatus::DeveloperId => classify::SigningStatus::DeveloperId,
            SignStatus::Adhoc => classify::SigningStatus::Adhoc,
            SignStatus::Unsigned => classify::SigningStatus::Unsigned,
            SignStatus::Invalid => classify::SigningStatus::Invalid,
            SignStatus::Unknown => classify::SigningStatus::Unknown,
        }
    }
}

impl SignStatus {
    pub fn label(self) -> &'static str {
        match self {
            SignStatus::Apple => "Apple",
            SignStatus::DeveloperId => "Developer ID",
            SignStatus::Adhoc => "Ad hoc",
            SignStatus::Unsigned => "Unsigned",
            SignStatus::Invalid => "Invalid",
            SignStatus::Unknown => "Unknown",
        }
    }

    /// Unsigned or ad hoc: runs, but nobody identified stands behind it.
    pub fn is_unidentified(self) -> bool {
        matches!(self, SignStatus::Unsigned | SignStatus::Adhoc)
    }
}

/// A signature as the list shows it: what it claims and whether that was checked. Orders least
/// trusted first, so a group's is its worst member's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Trust {
    Invalid,
    Unsigned,
    Adhoc,
    #[default]
    Unknown,
    /// Claims Developer ID or Apple, as displayed; nobody checked it.
    Unverified(SignStatus),
    /// Checked against its anchor.
    Verified(SignStatus),
}

impl Trust {
    pub fn label(self) -> String {
        match self {
            Trust::Invalid => "Invalid".into(),
            Trust::Unsigned => "Unsigned".into(),
            Trust::Adhoc => "Ad hoc".into(),
            Trust::Unknown => "Unknown".into(),
            Trust::Unverified(s) => format!("{} · not verified", s.label()),
            Trust::Verified(s) => s.label().into(),
        }
    }
}

/// Whether the `signing:` evidence line says the signature was checked. Spectra writes
/// "validated by codesign --verify" for a checked one and "not validated" otherwise.
fn evidence_validated(evidence: &[String]) -> bool {
    evidence
        .iter()
        .find(|l| l.starts_with("signing:"))
        .is_some_and(|l| l.contains(" validated by ") && !l.contains("not validated"))
}

/// What the list and pages read off a process row: its app-side pid, the classes the list
/// groups by, and its figures in the units they're shown in.
pub trait ProcRow {
    /// Its pid as the app's ([`pid32`]).
    fn pid32(&self) -> u32;
    fn ppid32(&self) -> u32;
    /// The short name: its command, else its executable's file name.
    fn name(&self) -> Cow<'_, str>;
    fn role(&self) -> Role;
    fn runtime(&self) -> Runtime;
    fn sign_status(&self) -> SignStatus;
    /// Whether its signature was checked against its anchor.
    fn validated(&self) -> bool;
    fn trust(&self) -> Trust;
    /// The `signing:` line of its evidence, if Spectra gave one.
    fn signing_evidence(&self) -> Option<&str>;
    /// When it started as Unix seconds; `None` for a row without a start time.
    fn start_secs(&self) -> Option<i64>;
    /// Seconds it had been running at `now` (Unix seconds), from its start time, else from the
    /// reading's `elapsed`. `None` when neither says.
    fn age_secs(&self, now: i64) -> Option<i64>;
    fn bundle_path(&self) -> Option<&str>;
    /// When it started, as `2026-11-19 19:28` in the time zone Spectra reported; empty without
    /// a start time.
    fn started(&self) -> String;
    /// Resident memory, KiB.
    fn rss(&self) -> f64;
    fn threads(&self) -> u64;
    fn sample(&self) -> ProcSample;
}

impl ProcRow for Info {
    fn pid32(&self) -> u32 {
        pid32(self.pid)
    }

    fn ppid32(&self) -> u32 {
        pid32(self.ppid)
    }

    fn name(&self) -> Cow<'_, str> {
        if !self.command.is_empty() {
            return Cow::Borrowed(&self.command);
        }
        match self.executable_path.rsplit('/').find(|p| !p.is_empty()) {
            Some(n) => Cow::Borrowed(n),
            None => Cow::Owned(format!("pid {}", self.pid)),
        }
    }

    fn role(&self) -> Role {
        self.role.into()
    }

    fn runtime(&self) -> Runtime {
        self.runtime.into()
    }

    fn sign_status(&self) -> SignStatus {
        self.signing
            .as_ref()
            .map_or(SignStatus::Unknown, |s| s.status.into())
    }

    fn validated(&self) -> bool {
        self.signing.as_ref().is_some_and(|s| s.validated)
    }

    fn trust(&self) -> Trust {
        match self.sign_status() {
            SignStatus::Invalid => Trust::Invalid,
            SignStatus::Unsigned => Trust::Unsigned,
            SignStatus::Adhoc => Trust::Adhoc,
            SignStatus::Unknown => Trust::Unknown,
            s if self.validated() => Trust::Verified(s),
            s => Trust::Unverified(s),
        }
    }

    fn signing_evidence(&self) -> Option<&str> {
        self.evidence
            .iter()
            .find(|l| l.starts_with("signing:"))
            .map(String::as_str)
    }

    fn start_secs(&self) -> Option<i64> {
        unix_secs(&self.started_at)
    }

    fn age_secs(&self, now: i64) -> Option<i64> {
        self.start_secs()
            .map(|t| now - t)
            .or_else(|| (self.elapsed.0 > 0).then_some(self.elapsed.0 / 1_000_000_000))
    }

    fn bundle_path(&self) -> Option<&str> {
        self.app
            .as_ref()
            .map(|a| a.bundle_path.as_str())
            .filter(|p| !p.is_empty())
    }

    fn started(&self) -> String {
        if self.started_at.is_zero() {
            String::new()
        } else {
            fmt_time(&self.started_at)
        }
    }

    fn rss(&self) -> f64 {
        self.rss_kib as f64
    }

    fn threads(&self) -> u64 {
        u64::try_from(self.thread_count).unwrap_or(0)
    }

    fn sample(&self) -> ProcSample {
        ProcSample {
            cpu: self.cpu_pct,
            rss_kib: self.rss(),
            threads: self.threads(),
        }
    }
}

/// `t` as Unix seconds; `None` for Go's zero time (no time at all).
pub fn unix_secs(t: &spectra_base::gojson::GoTime) -> Option<i64> {
    (!t.is_zero()).then(|| t.instant.as_second())
}

/// `2026-11-19T19:28:38-05:00` as a row's start time, kept in the offset it was written in; a
/// text that isn't RFC 3339 is no start time.
pub fn start_time(s: &str) -> spectra_base::gojson::GoTime {
    spectra_base::gojson::GoTime::parse_rfc3339(s).unwrap_or_default()
}

/// A command-layer pid as the app's; one out of range (never a real process) is 0.
pub fn pid32(pid: i64) -> u32 {
    u32::try_from(pid).unwrap_or(0)
}

/// `t` as `2026-11-19 19:28`, in the time zone it was given in ([`fmt_start`] of its RFC 3339).
pub fn fmt_time(t: &spectra_base::gojson::GoTime) -> String {
    fmt_start(&t.to_string())
}

/// `2026-11-19T19:28:38-05:00` as `2026-11-19 19:28`, in the time zone it was given in.
pub fn fmt_start(s: &str) -> String {
    match (s.get(..10), s.get(11..16)) {
        (Some(d), Some(t)) if s.as_bytes().get(10) == Some(&b'T') => format!("{d} {t}"),
        _ => s.to_owned(),
    }
}

/// `2026-11-19T19:28:38-05:00` (or `Z`) as Unix seconds.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    // Skip fractional seconds.
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    let offset = match b.get(i)? {
        b'Z' | b'z' => 0,
        sign @ (b'+' | b'-') => {
            let (oh, om) = (num(i + 1..i + 3)?, num(i + 4..i + 6)?);
            let o = oh * 3600 + om * 60;
            if *sign == b'-' { -o } else { o }
        }
        _ => return None,
    };
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from 1970-01-01 to y-mo-d (Howard Hinnant's days_from_civil).
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec - offset)
}

/// One reading of a process, kept in its history.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ProcSample {
    pub cpu: f64,
    pub rss_kib: f64,
    pub threads: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ProcError {
    /// The Spectra it ran doesn't know `--classify`.
    TooOld(String),
    Failed(String),
}

pub type ProcFeed = Result<Vec<Info>, ProcError>;

/// Reads a daemon's or remote host's rows (what `spectra process --json --classify` prints).
/// Entries that don't parse are skipped rather than failing the whole list.
pub fn parse(json: &str) -> ProcFeed {
    // Straight into rows when every entry reads, without a tree of values per entry first: a
    // busy machine's list is a few MB every couple of seconds.
    let mut procs = match serde_json::from_str::<Vec<Info>>(json) {
        // No entry has a role (an escaped quote inside a command can't spell `"role"`).
        Ok(procs) if !procs.is_empty() && !json.contains("\"role\"") => {
            return Err(ProcError::TooOld(
                "Spectra listed processes without classifying them.".into(),
            ));
        }
        Ok(procs) => procs,
        Err(_) => {
            let raw: Vec<serde_json::Value> = serde_json::from_str(json)
                .map_err(|e| ProcError::Failed(format!("Couldn't read Spectra's output: {e}")))?;
            // Without --classify every entry lacks a role; a Spectra that ignored the flag is
            // too old.
            if !raw.is_empty() && raw.iter().all(|v| v.get("role").is_none()) {
                return Err(ProcError::TooOld(
                    "Spectra listed processes without classifying them.".into(),
                ));
            }
            raw.into_iter()
                .filter_map(|v| serde_json::from_value(v).ok())
                .collect()
        }
    };
    // A Spectra from before `validated` leaves it out of every signature; its evidence says
    // whether the signature was checked instead.
    if !json.contains("\"validated\"") {
        for p in &mut procs {
            if let Some(s) = &mut p.signing {
                s.validated = evidence_validated(&p.evidence);
            }
        }
    }
    settled(procs)
}

/// The list sorted by pid; an empty one failed.
fn settled(mut procs: Vec<Info>) -> ProcFeed {
    // Every machine runs something; an empty list means the reading went wrong.
    if procs.is_empty() {
        return Err(ProcError::Failed("Spectra listed no processes.".into()));
    }
    procs.sort_by_key(|p| p.pid);
    Ok(procs)
}

/// What a failed run means: Go's flag package names an unknown flag this way.
pub fn classify_failure(bin: &str, stderr: &str) -> ProcError {
    let stderr = stderr.trim();
    if stderr.contains("not defined: -classify") || stderr.contains("unknown command") {
        ProcError::TooOld(format!(
            "{bin} can't classify processes (it has no --classify)."
        ))
    } else {
        let first = stderr.lines().next().unwrap_or("no output");
        ProcError::Failed(format!("{bin} process failed: {first}"))
    }
}

/// How long a reading may take before it's stopped. A cold classification takes about 20 s.
pub const DEADLINE: Duration = Duration::from_secs(30);
/// The most a reading may print; a busy machine's is a few MB.
pub const MAX_OUTPUT: usize = 64 << 20;

/// What a run that didn't finish means, for `bin`.
pub fn run_failure(bin: &str, e: RunError) -> String {
    match e {
        RunError::Spawn(e) => {
            format!("Couldn't run {bin}: {e}. Install Spectra or set SPECTRA_BIN.")
        }
        RunError::Timeout(d) => format!(
            "{bin} took longer than {} s and was stopped",
            d.as_secs_f64().round()
        ),
        RunError::TooLarge(cap) => {
            format!("{bin} printed more than {} MB and was stopped", cap >> 20)
        }
        RunError::Io(e) => format!("Couldn't read {bin}'s output: {e}"),
    }
}

/// The CLI call a reading stands for, which the daemon routes by.
const ARGS: [&str; 3] = ["process", "-json", "--classify"];

/// Set when the app quits: a reading in flight is stopped.
pub static CANCEL: AtomicBool = AtomicBool::new(false);

/// What the feed asks the command layer for: every process, classified.
fn options() -> Options {
    Options {
        sort: "pid".into(),
        classify: true,
        ..Options::default()
    }
}

/// Where readings come from in-process: the command layer's seams and one classifier made the
/// first time it's needed and kept, so only the first reading classifies every executable cold
/// (about 20 s of `codesign` on a busy Mac) and later ones only the new ones.
pub struct Feed {
    ctx: Arc<Ctx>,
    classifier: OnceLock<Classifier>,
}

impl Feed {
    pub fn new(ctx: Arc<Ctx>) -> Feed {
        Feed {
            ctx,
            classifier: OnceLock::new(),
        }
    }

    /// This machine's feed, shared by every reading the app takes.
    pub fn host() -> &'static Feed {
        static HOST: OnceLock<Feed> = OnceLock::new();
        HOST.get_or_init(|| Feed::new(direct::host()))
    }

    fn classifier(&self) -> &Classifier {
        self.classifier
            .get_or_init(|| spectra_cli::process::classifier_for(&self.ctx))
    }

    /// One reading: the daemon's when it answers the feed, else in-process on this thread.
    /// `bin` is never run: the daemon routes by it, and a failed reading names it.
    pub fn read(&self, bin: &str, deadline: Duration, cancel: &AtomicBool) -> ProcFeed {
        let start = Instant::now();
        let mut cmd = Command::new(bin);
        cmd.args(ARGS);
        if let Some(out) = run::ask_daemon(&cmd, deadline, MAX_OUTPUT, cancel) {
            return printed(bin, out);
        }
        // Time spent waiting for a daemon that was connecting counts against the same deadline.
        let left = deadline.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(ProcError::Failed(run_failure(
                bin,
                RunError::Timeout(deadline),
            )));
        }
        self.in_process(left, cancel)
    }

    /// A reading from [`spectra_cli::process::collect_classified`] with the kept classifier, stopped at `deadline` or
    /// once `cancel` is set (the classifier's own `codesign` runs too, through the call's token).
    pub fn in_process(&self, deadline: Duration, cancel: &AtomicBool) -> ProcFeed {
        let c = self.classifier();
        let call = direct::call_with_token(&self.ctx, deadline, cancel, |ctx, token| {
            spectra_cli::process::collect_classified(ctx, options(), c, token)
        });
        match call {
            Err(e) => Err(ProcError::Failed(direct::ended(e))),
            Ok(Err(e)) => Err(ProcError::Failed(format!("spectra process failed: {e}"))),
            // A classification stopped early leaves the rest unknown, as the CLI's list did.
            Ok(Ok(r)) => match r.view {
                View::Rows(rows) => settled(rows),
                _ => settled(Vec::new()),
            },
        }
    }
}

/// What the daemon answered for the feed, read as the CLI's output was.
fn printed(bin: &str, out: Result<Output, Ended>) -> ProcFeed {
    let out = out.map_err(|e| {
        ProcError::Failed(match e {
            Ended::Cancelled => format!("{bin} process was stopped"),
            Ended::Failed(e) => run_failure(bin, e),
        })
    })?;
    if !out.status.success() {
        return Err(classify_failure(bin, &String::from_utf8_lossy(&out.stderr)));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Go's flag package prints usage to stderr but can exit 0; an empty stdout then is the tell.
    if stdout.trim().is_empty() {
        return Err(classify_failure(bin, &String::from_utf8_lossy(&out.stderr)));
    }
    parse(&stdout)
}

/// Takes one reading of the feed. Call it off the UI thread.
pub fn fetch() -> ProcFeed {
    let bin = std::env::var("SPECTRA_BIN").unwrap_or_else(|_| "spectra".into());
    Feed::host().read(&bin, DEADLINE, &CANCEL)
}

/// Memory, from KiB: one decimal under 10 MB, whole MB below a GB, then GB. The thresholds are
/// where the rounded figure would reach the next unit, so 1023.96 MB reads 1.0 GB, not 1024 MB.
pub fn fmt_mem(kib: f64) -> String {
    let mb = kib / 1024.0;
    if mb >= 1023.5 {
        format!("{:.1} GB", mb / 1024.0)
    } else if mb >= 9.95 {
        format!("{mb:.0} MB")
    } else {
        format!("{mb:.1} MB")
    }
}

pub fn fmt_cpu(pct: f64) -> String {
    format!("{pct:.1}%")
}

/// `1971` as `1,971`.
pub fn fmt_count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_base::gojson::GoDuration;
    use spectra_base::proc::{
        self, Cmd, FakeRunner, Output as RunOutput, match_exact, match_prefix,
    };
    use spectra_host::process::{Details, FixedProcesses, PS_COLUMNS};

    /// One entry as the real feed prints it, extra fields and all, from a Spectra that doesn't
    /// say `validated`.
    const REAL: &str = r#"[{"pid":1836,"ppid":97562,"uid":501,"user":"user","command":"qemu-system-aarch64-headless",
        "bsd_name":"qemu-system-aarch64-headless","executable_path":"/Users/x/qemu-system-aarch64-headless",
        "full_command_line":"/Users/x/qemu-system-aarch64-headless -avd fold -no-window","rss_kib":8622592,
        "vsize_kib":441676384,"vsz_bytes":452276617216,"thread_count":162,"cpu_pct":211.6,"cpu_percent":211.6,
        "mem_percent":6.42,"start_time":"2026-11-19T19:28:38-05:00","started_at":"2026-11-19T19:28:38-05:00",
        "elapsed":201000000000,"role":"cli","runtime":"native",
        "signing":{"status":"developer_id","team_id":"EQHXZ8M8AV","hardened_runtime":true},
        "evidence":["role: no app, system, shell, terminal or agent signal"]},
        {"pid":73802,"ppid":1,"uid":-2,"user":"nobody","command":"Claude","role":"app","runtime":"electron",
        "app":{"name":"Claude","bundle_path":"/Applications/Claude.app","bundle_id":"com.anthropic.claudefordesktop"},
        "signing":{"status":"developer_id"}}]"#;

    #[test]
    fn parses_the_real_feeds_shape() {
        let p = parse(REAL).unwrap();
        assert_eq!(p.len(), 2);
        let q = &p[0];
        assert_eq!(
            (q.pid32(), q.role(), q.runtime()),
            (1836, Role::Cli, Runtime::Native)
        );
        assert_eq!(q.sign_status(), SignStatus::DeveloperId);
        assert!(q.signing.as_ref().unwrap().hardened_runtime);
        assert_eq!(q.rss(), 8_622_592.0);
        assert_eq!(q.threads(), 162);
        assert_eq!(q.started(), "2026-11-19 19:28");
        assert_eq!(q.elapsed, GoDuration(201_000_000_000));
        let c = &p[1];
        assert_eq!(c.uid, -2);
        assert_eq!(c.bundle_path(), Some("/Applications/Claude.app"));
        assert_eq!(c.runtime(), Runtime::Electron);
    }

    #[test]
    fn missing_fields_take_defaults_and_unknown_words_dont_fail() {
        let p = parse(r#"[{"pid":5,"role":"martian","runtime":"cobol","signing":{"status":"weird"}},{"pid":4,"role":"shell"}]"#)
            .unwrap();
        assert_eq!(p[0].pid, 4, "sorted by pid");
        assert_eq!(p[1].role(), Role::Other);
        assert_eq!(p[1].runtime(), Runtime::Unknown);
        assert_eq!(p[1].sign_status(), SignStatus::Unknown);
        assert_eq!(p[0].sign_status(), SignStatus::Unknown, "no signing at all");
        assert_eq!(p[0].name(), "pid 4");
        assert_eq!(p[0].started(), "");
        assert_eq!(p[0].age_secs(100), None);
    }

    #[test]
    fn a_broken_entry_is_skipped() {
        let p = parse(r#"[{"pid":"seven","role":"cli"},{"pid":8,"role":"cli"}]"#).unwrap();
        assert_eq!(p.iter().map(|p| p.pid).collect::<Vec<_>>(), [8]);
    }

    #[test]
    fn the_quick_read_and_the_entry_by_entry_read_agree() {
        let quick = parse(REAL).unwrap();
        // One broken entry sends the whole list down the entry-by-entry path.
        let broken = format!("[{{\"pid\":\"x\",\"role\":\"cli\"}},{}", &REAL.trim()[1..]);
        let slow = parse(&broken).unwrap();
        assert_eq!(quick, slow);
        // A role only inside a command line doesn't count as classified.
        let unclassified = r#"[{"pid":1,"command":"x \"role\" y"}]"#;
        assert!(matches!(parse(unclassified), Err(ProcError::TooOld(_))));
    }

    /// The parse cost on a saved feed: `PERF_PROCS_JSON=<file> cargo test --release -- --ignored parse_cost --nocapture`.
    #[test]
    #[ignore]
    fn parse_cost() {
        let Ok(path) = std::env::var("PERF_PROCS_JSON") else {
            return;
        };
        let json = std::fs::read_to_string(path).unwrap();
        let slow = |j: &str| -> usize {
            let raw: Vec<serde_json::Value> = serde_json::from_str(j).unwrap();
            raw.into_iter()
                .filter_map(|v| serde_json::from_value::<Info>(v).ok())
                .count()
        };
        let t = std::time::Instant::now();
        for _ in 0..10 {
            assert!(slow(&json) > 0);
        }
        let before = t.elapsed() / 10;
        let t = std::time::Instant::now();
        for _ in 0..10 {
            assert!(!parse(&json).unwrap().is_empty());
        }
        println!(
            "parse of {} bytes: entry by entry {before:?}, quick {:?}",
            json.len(),
            t.elapsed() / 10
        );
    }

    #[test]
    fn spots_a_spectra_too_old_to_classify() {
        let err = classify_failure(
            "spectra",
            "flag provided but not defined: -classify\nUsage of spectra process:",
        );
        assert!(matches!(err, ProcError::TooOld(_)));
        assert!(matches!(
            classify_failure("spectra", "permission denied"),
            ProcError::Failed(_)
        ));
        assert!(matches!(
            parse(r#"[{"pid":1,"command":"launchd"}]"#),
            Err(ProcError::TooOld(_))
        ));
    }

    #[test]
    fn an_empty_list_is_a_failed_reading() {
        assert!(matches!(parse("[]"), Err(ProcError::Failed(_))));
        assert!(
            matches!(
                parse(r#"[{"pid":"x","role":"cli"}]"#),
                Err(ProcError::Failed(_))
            ),
            "nothing parsed"
        );
    }

    /// The real feed's `signing:` lines, team ids changed.
    const DEV_ID: &str = "signing: developer_id, team ABCDE12345 as displayed by codesign -dv, not validated; verdict is for the file on disk";
    const APPLE: &str = r#"signing: platform binary validated by codesign --verify --ignore-resources -R="anchor apple"; verdict is for the file on disk"#;

    #[test]
    fn a_signature_is_verified_only_when_spectra_checked_it() {
        // A Spectra from before `validated`: the evidence decides, and no word is not verified.
        let old = format!(
            r#"[{{"pid":1,"role":"system","signing":{{"status":"apple"}},"evidence":[{APPLE:?}]}},
               {{"pid":2,"role":"app","signing":{{"status":"developer_id","team_id":"ABCDE12345"}},"evidence":[{DEV_ID:?}]}},
               {{"pid":3,"role":"cli","signing":{{"status":"developer_id"}}}}]"#
        );
        let p = parse(&old).unwrap();
        let trust: Vec<Trust> = p.iter().map(ProcRow::trust).collect();
        assert_eq!(
            trust,
            [
                Trust::Verified(SignStatus::Apple),
                Trust::Unverified(SignStatus::DeveloperId),
                Trust::Unverified(SignStatus::DeveloperId),
            ]
        );
        assert_eq!(trust[1].label(), "Developer ID · not verified");
        assert_eq!(trust[0].label(), "Apple");
        assert_eq!(p[1].signing_evidence(), Some(DEV_ID));
        // One that says it: Spectra's word decides, whatever the evidence reads.
        let now = format!(
            r#"[{{"pid":4,"role":"cli","signing":{{"status":"developer_id","validated":true}},"evidence":[{DEV_ID:?}]}},
               {{"pid":5,"role":"cli","signing":{{"status":"apple","validated":false}},"evidence":[{APPLE:?}]}}]"#
        );
        let said: Vec<Trust> = parse(&now).unwrap().iter().map(ProcRow::trust).collect();
        assert_eq!(
            said,
            [
                Trust::Verified(SignStatus::DeveloperId),
                Trust::Unverified(SignStatus::Apple),
            ]
        );
        // Least trusted first: an unverified Developer ID sits below every verified one.
        let mut all = trust.clone();
        all.extend(said);
        all.extend([Trust::Adhoc, Trust::Invalid, Trust::Unknown]);
        all.sort();
        assert_eq!(
            &all[..4],
            [
                Trust::Invalid,
                Trust::Adhoc,
                Trust::Unknown,
                Trust::Unverified(SignStatus::DeveloperId)
            ]
        );
        assert_eq!(all.last(), Some(&Trust::Verified(SignStatus::Apple)));
    }

    #[test]
    fn reads_start_times_and_ages() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339("2026-11-19T19:28:38-05:00"),
            Some(1_795_134_518)
        );
        assert_eq!(
            parse_rfc3339("2026-11-20T00:28:38.123+00:00"),
            Some(1_795_134_518)
        );
        assert_eq!(parse_rfc3339("yesterday"), None);
        let mut p = Info {
            started_at: start_time("2026-11-19T19:28:38-05:00"),
            ..Info::default()
        };
        assert_eq!(p.start_secs(), Some(1_795_134_518));
        assert_eq!(p.age_secs(1_795_134_518 + 90), Some(90));
        assert_eq!(p.started(), "2026-11-19 19:28");
        p.started_at = start_time("yesterday");
        assert!(p.started_at.is_zero(), "not a time is no start time");
        p.elapsed = GoDuration(201_000_000_000);
        assert_eq!(
            p.age_secs(0),
            Some(201),
            "the reading's elapsed when there's no start time"
        );
        p.elapsed = GoDuration(0);
        assert_eq!(p.age_secs(0), None);
    }

    #[test]
    fn the_ui_classes_follow_the_typed_ones() {
        for r in [
            Role::App,
            Role::AppHelper,
            Role::AiAgent,
            Role::Terminal,
            Role::Shell,
            Role::Cli,
            Role::System,
            Role::Other,
        ] {
            assert_eq!(Role::from(classify::Role::from(r)), r);
        }
        for r in Runtime::ALL {
            assert_eq!(Runtime::from(classify::Runtime::from(r)), r);
        }
        assert_eq!(Runtime::from(classify::Runtime::Unset), Runtime::Unknown);
        for s in [
            SignStatus::Invalid,
            SignStatus::Unsigned,
            SignStatus::Adhoc,
            SignStatus::Unknown,
            SignStatus::DeveloperId,
            SignStatus::Apple,
        ] {
            assert_eq!(SignStatus::from(classify::SigningStatus::from(s)), s);
        }
        assert_eq!(
            SignStatus::from(classify::SigningStatus::Unset),
            SignStatus::Unknown
        );
    }

    /// The command layer on a fixed Mac: `ps` lists launchd, a shell and a tool whose
    /// executable is this crate's manifest (a regular file the classifier can read), and
    /// `codesign` calls it ad hoc. Every command goes to the one fake runner.
    fn fixed(runner: Arc<FakeRunner>) -> Ctx {
        let exe = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        runner.on_stdout(
            match_exact("ps", &["-axwwo", PS_COLUMNS]),
            format!(
                "20 10 5.0 2048 4096 501 me Sat May 2 22:37:01 2026 {exe} --fast\n\
                 1 0 0.0 0 100 0 root Sat May 2 22:30:00 2026 /sbin/launchd\n\
                 10 1 0.0 100 100 501 me Sat May 2 22:37:01 2026 -zsh\n"
            ),
        );
        runner.on(
            match_prefix("codesign", &["-dv"]),
            RunOutput {
                stderr: b"Signature=adhoc\nTeamIdentifier=not set\n".to_vec(),
                ..RunOutput::default()
            },
        );
        let details = Details {
            thread_count: 3,
            bsd_name: "Cargo.toml".into(),
            executable_path: exe.into(),
        };
        Ctx {
            os: spectra_base::hostos::Kind::Darwin,
            env: Arc::new(spectra_base::env::MapEnv::default()),
            // Rows carry `elapsed` (now minus start); a real clock makes two readings differ
            // whenever a second boundary falls between them.
            clock: Arc::new(spectra_base::clock::FakeClock::new(
                "2026-05-03T00:00:00Z".parse().unwrap(),
            )),
            runner,
            processes: Arc::new(FixedProcesses {
                details: [(20, details)].into(),
                ..FixedProcesses::default()
            }),
            ..Ctx::system("test")
        }
    }

    fn codesigns(runner: &FakeRunner) -> usize {
        runner
            .calls()
            .iter()
            .filter(|c| c.name == "codesign")
            .count()
    }

    #[test]
    fn a_reading_in_process_lists_every_process_classified() {
        let runner = Arc::new(FakeRunner::new());
        let feed = Feed::new(Arc::new(fixed(runner)));
        let p = feed.in_process(DEADLINE, &AtomicBool::new(false)).unwrap();
        assert_eq!(
            p.iter().map(|p| p.pid32()).collect::<Vec<_>>(),
            [1, 10, 20],
            "sorted by pid"
        );
        let tool = &p[2];
        assert_eq!(tool.ppid32(), 10);
        assert_eq!(tool.threads(), 3);
        assert_eq!(tool.rss(), 2048.0);
        assert_eq!(tool.cpu_pct, 5.0);
        assert_eq!(tool.sign_status(), SignStatus::Adhoc);
        assert_eq!(tool.trust(), Trust::Adhoc);
        assert!(tool.signing_evidence().is_some());
        assert!(tool.start_secs().is_some());
        assert_eq!(p[1].role(), Role::Shell, "a login shell");
        assert!(
            p.iter().all(|p| !p.evidence.is_empty()),
            "every row classified"
        );
    }

    #[test]
    fn the_next_reading_reuses_the_classifier() {
        let runner = Arc::new(FakeRunner::new());
        let feed = Feed::new(Arc::new(fixed(runner.clone())));
        let read = || feed.in_process(DEADLINE, &AtomicBool::new(false)).unwrap();
        let first = read();
        let cold = codesigns(&runner);
        assert!(cold > 0, "the first reading signs the tool");
        let second = read();
        assert_eq!(second, first, "the same rows");
        assert_eq!(
            codesigns(&runner),
            cold,
            "no second cold classification: codesign ran only for the first reading"
        );
        // A feed of its own starts cold again.
        Feed::new(Arc::new(fixed(runner.clone())))
            .in_process(DEADLINE, &AtomicBool::new(false))
            .unwrap();
        assert_eq!(codesigns(&runner), 2 * cold);
    }

    /// `ps` never answers until the reading's token stops it.
    struct HungPs;

    impl proc::Runner for HungPs {
        fn run(&self, cmd: &Cmd) -> Result<RunOutput, proc::RunError> {
            while !cmd.cancel.as_ref().is_some_and(|t| t.is_cancelled()) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(proc::RunError::Cancelled { cmd: cmd.display() })
        }
    }

    #[test]
    fn a_hung_reading_is_stopped_and_reported() {
        let ctx = Ctx {
            os: spectra_base::hostos::Kind::Darwin,
            runner: Arc::new(HungPs),
            ..Ctx::system("test")
        };
        let start = Instant::now();
        let err = Feed::new(Arc::new(ctx))
            .in_process(Duration::from_millis(200), &AtomicBool::new(false))
            .unwrap_err();
        let ProcError::Failed(why) = err else {
            panic!("{err:?}")
        };
        assert!(
            why.contains("took longer than") && why.contains("was stopped"),
            "{why}"
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        let stopped = Feed::new(Arc::new(Ctx {
            runner: Arc::new(HungPs),
            ..Ctx::system("test")
        }))
        .in_process(DEADLINE, &AtomicBool::new(true));
        assert_eq!(
            stopped,
            Err(ProcError::Failed("spectra was stopped".into()))
        );
    }

    #[test]
    fn a_reading_that_lists_nothing_has_failed() {
        let runner = Arc::new(FakeRunner::new());
        runner.on_stdout(match_exact("ps", &["-axwwo", PS_COLUMNS]), "");
        let ctx = Ctx {
            os: spectra_base::hostos::Kind::Darwin,
            runner,
            processes: Arc::new(FixedProcesses::default()),
            ..Ctx::system("test")
        };
        assert!(matches!(
            Feed::new(Arc::new(ctx)).in_process(DEADLINE, &AtomicBool::new(false)),
            Err(ProcError::Failed(_))
        ));
    }

    #[test]
    fn formats_memory_cpu_and_counts() {
        assert_eq!(fmt_mem(736.0), "0.7 MB");
        assert_eq!(fmt_mem(272_464.0), "266 MB");
        assert_eq!(fmt_mem(8_622_592.0), "8.2 GB");
        assert_eq!(
            fmt_mem(1023.96 * 1024.0),
            "1.0 GB",
            "rounds up into GB, never 1024 MB"
        );
        assert_eq!(fmt_mem(1023.4 * 1024.0), "1023 MB");
        assert_eq!(fmt_mem(9.97 * 1024.0), "10 MB");
        assert_eq!(fmt_cpu(211.64), "211.6%");
        assert_eq!(fmt_cpu(0.0), "0.0%");
        assert_eq!(fmt_count(1971), "1,971");
        assert_eq!(fmt_count(12), "12");
    }

    #[test]
    fn worst_signing_sorts_first() {
        let mut s = [
            SignStatus::Apple,
            SignStatus::Adhoc,
            SignStatus::Invalid,
            SignStatus::DeveloperId,
        ];
        s.sort();
        assert_eq!(s[0], SignStatus::Invalid);
        assert_eq!(s[3], SignStatus::Apple);
    }

    /// Reads this Mac's processes in-process, cold then warm:
    /// `cargo test -- --ignored fetches_the_live_process_feed --nocapture`.
    #[test]
    #[ignore]
    fn fetches_the_live_process_feed() {
        let feed = Feed::new(direct::host());
        let t = Instant::now();
        let procs = feed.in_process(DEADLINE, &AtomicBool::new(false)).unwrap();
        let cold = t.elapsed();
        let t = Instant::now();
        feed.in_process(DEADLINE, &AtomicBool::new(false)).unwrap();
        println!(
            "{} processes: cold {cold:?}, warm {:?}",
            procs.len(),
            t.elapsed()
        );
        let count = |f: &dyn Fn(&Info) -> bool| procs.iter().filter(|p| f(p)).count();
        for r in [
            Role::App,
            Role::AppHelper,
            Role::AiAgent,
            Role::Terminal,
            Role::Shell,
            Role::Cli,
            Role::System,
            Role::Other,
        ] {
            println!("  role {:<11} {}", r.label(), count(&|p| p.role() == r));
        }
        for rt in Runtime::ALL {
            println!(
                "  runtime {:<12} {}",
                rt.label(),
                count(&|p| p.runtime() == rt)
            );
        }
        for st in [
            SignStatus::Apple,
            SignStatus::DeveloperId,
            SignStatus::Adhoc,
            SignStatus::Unsigned,
            SignStatus::Invalid,
            SignStatus::Unknown,
        ] {
            println!(
                "  signing {:<12} {}",
                st.label(),
                count(&|p| p.sign_status() == st)
            );
        }
        let validated = procs.iter().filter(|p| p.validated()).count();
        println!(
            "  {validated} signatures verified, {} not",
            procs.iter().filter(|p| p.signing.is_some()).count() - validated
        );
        let groups = crate::groups::group(
            &procs.iter().collect::<Vec<_>>(),
            crate::groups::Sort::default(),
        );
        println!(
            "{} groups, {} of them apps",
            groups.len(),
            groups
                .iter()
                .filter(|g| g.kind == crate::groups::GroupKind::App)
                .count()
        );
        assert!(!procs.is_empty());
    }
}
