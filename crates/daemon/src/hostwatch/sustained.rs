//! The sustained per-process CPU detector (Go's `sustained.go`): a clock-free state machine that
//! says which processes have stayed above the CPU threshold for a whole window, and the alert
//! text for them.

use std::collections::BTreeMap;

use jiff::Timestamp;
use regex::Regex;
use spectra_base::gojson::GoDuration;
use spectra_base::goregexp;
use spectra_host::pressure::gopath;

use super::config::SustainedConfig;
use spectra_base::goduration::{format_duration, round};

/// The key prefix of sustained-CPU alerts: `cpu.sustained:<name>:<pid>`.
pub(super) const SUSTAINED_KEY_PREFIX: &str = "cpu.sustained:";

const SECOND: i64 = 1_000_000_000;
const MINUTE: i64 = 60 * SECOND;

/// Absorbs the one-second resolution of `ps` etime when a process start time is derived as
/// now-etime on successive samples.
const START_TOLERANCE: i64 = 3 * SECOND;
/// The floor for the suspend-gap threshold: a longer gap between observations means the daemon
/// was suspended or the host slept, and is never counted as continuous load.
const MIN_GAP: i64 = 5 * MINUTE;
/// How many samples must be in the window before a still-active finding can be disproved (capped
/// by how many the window can hold).
const MIN_CLEAR_POINTS: usize = 4;
/// The hysteresis floor: an active finding keeps firing until fewer than this share of window
/// samples are above threshold.
const CLEAR_FRACTION: f64 = 0.5;

/// Nanoseconds from `b` to `a`, saturating as Go's `Time.Sub` does.
pub fn diff(a: Timestamp, b: Timestamp) -> i64 {
    let d = a.as_nanosecond() - b.as_nanosecond();
    i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
}

/// `t` plus `nanos`, saturating at the representable range.
pub fn add(t: Timestamp, nanos: i64) -> Timestamp {
    let n = t.as_nanosecond().saturating_add(i128::from(nanos));
    Timestamp::from_nanosecond(n).unwrap_or(if nanos < 0 { Timestamp::MIN } else { Timestamp::MAX })
}

/// One process observation fed to the [`SustainedTracker`] (Go's `ProcObs`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcObs {
    pub pid: i64,
    pub ppid: i64,
    pub name: String,
    pub cpu_pct: f64,
    /// `None` when unknown (Go's zero time).
    pub started: Option<Timestamp>,
    /// Marks a process that is present but has no usable CPU reading this tick (for example a
    /// transient `/proc` read failure). The tracker keeps its state instead of treating it as
    /// exited.
    pub skip: bool,
}

/// A process that has stayed above the CPU threshold for the configured window.
#[derive(Clone, Debug, PartialEq)]
pub struct SustainedFinding {
    pub pid: i64,
    pub name: String,
    pub started: Option<Timestamp>,
    pub since: Timestamp,
    pub duration: i64,
    pub avg_cpu: f64,
    pub fraction: f64,
}

#[derive(Clone, Copy, Debug)]
struct CpuPoint {
    at: Timestamp,
    above: bool,
    cpu: f64,
}

#[derive(Clone, Debug)]
struct Entry {
    name: String,
    started: Option<Timestamp>,
    points: Vec<CpuPoint>,
    /// `None` until the criteria are first met.
    since: Option<Timestamp>,
    /// When the entry last received a real CPU reading; skipped ticks do not advance it, so a
    /// permanently unreadable process ages out.
    last_good: Timestamp,
    /// An entry seeded from a restored alert: its start time is unknown until the process is next
    /// seen.
    adopt: bool,
}

/// Go's `sameStart`: two start times within the tolerance (unknown equals only unknown).
fn same_start(a: Option<Timestamp>, b: Option<Timestamp>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => diff(a, b).saturating_abs() <= START_TOLERANCE,
        (None, None) => true,
        _ => false,
    }
}

/// The pure state machine: the caller supplies the observation time. Processes are keyed by pid
/// plus start time so a reused pid starts a fresh history (Go's `SustainedTracker`).
pub struct SustainedTracker {
    cfg: SustainedConfig,
    entries: BTreeMap<i64, Entry>,
    last: Option<Timestamp>,
}

impl SustainedTracker {
    pub fn new(cfg: SustainedConfig) -> SustainedTracker {
        SustainedTracker { cfg, entries: BTreeMap::new(), last: None }
    }

    /// Records a full process snapshot taken at `at` and returns the processes currently
    /// considered sustained, ordered by pid.
    pub fn observe(&mut self, at: Timestamp, procs: &[ProcObs]) -> Vec<SustainedFinding> {
        if let Some(last) = self.last
            && (diff(at, last) > self.max_gap() || at < last)
        {
            self.reset_after_gap();
        }
        self.last = Some(at);
        let mut seen = std::collections::BTreeSet::new();
        for p in procs {
            if p.pid <= 0 || allowed(&self.cfg.allowlist, &p.name) {
                continue;
            }
            seen.insert(p.pid);
            self.drop_if_reused(p);
            if p.skip {
                continue;
            }
            self.record(at, p);
        }
        self.entries.retain(|pid, _| seen.contains(pid));
        self.evaluate(at)
    }

    /// Forgets an entry whose pid now belongs to a process with a different start time, whether or
    /// not this tick has a CPU reading for it.
    fn drop_if_reused(&mut self, p: &ProcObs) {
        let Some(e) = self.entries.get_mut(&p.pid) else { return };
        if e.adopt && gopath::base(&p.name) == gopath::base(&e.name) && (e.started.is_none() || same_start(e.started, p.started)) {
            e.started = p.started;
            e.adopt = false;
        } else if e.adopt || !same_start(e.started, p.started) {
            self.entries.remove(&p.pid);
        }
    }

    /// Registers a finding restored after a daemon restart as a carried entry: it keeps being
    /// reported (so its alert is not resolved) until fresh samples disprove it, exactly like an
    /// alert carried across a suspend gap. A known `started` pins the process identity: only a
    /// process with that start time adopts the entry, so a reused pid with the same name does not.
    pub fn seed(&mut self, at: Timestamp, pid: i64, name: &str, since: Timestamp, started: Option<Timestamp>) {
        self.entries
            .insert(pid, Entry { name: name.to_string(), started, points: Vec::new(), since: Some(since), last_good: at, adopt: true });
    }

    /// The observation gap treated as a suspend. The service sets `max_gap` from the worst-case
    /// backed-off tick; without it, the floor applies.
    fn max_gap(&self) -> i64 {
        self.cfg.max_gap.0.max(MIN_GAP)
    }

    /// Discards history that spans a suspend, so the gap is never counted as continuous load.
    /// Entries that were already firing keep their since-time and stay reported until fresh
    /// samples disprove them, so the alert does not resolve and refire under a new id across sleep.
    fn reset_after_gap(&mut self) {
        self.entries.retain(|_, e| e.since.is_some());
        for e in self.entries.values_mut() {
            e.points.clear();
        }
    }

    /// How many samples the window holds at the worst-case effective interval (4x the base,
    /// self-guard backoff); zero when the interval is unknown.
    fn capacity(&self) -> usize {
        if self.cfg.interval.0 <= 0 {
            return 0;
        }
        usize::try_from(self.cfg.window.0 / self.cfg.interval.0.saturating_mul(4)).unwrap_or(0)
    }

    /// The in-window samples required before a firing finding may be disproved: at most
    /// [`MIN_CLEAR_POINTS`], capped by what the window holds, but never below two so one low
    /// sample cannot clear an alert.
    fn min_clear_points(&self) -> usize {
        let mut n = MIN_CLEAR_POINTS;
        let c = self.capacity();
        if c > 0 && c < n {
            n = c;
        }
        n.max(2)
    }

    /// How many above-threshold samples firing needs: at least three, or half the window's
    /// capacity at the effective interval.
    fn min_above_points(&self) -> usize {
        (self.capacity() / 2).max(3)
    }

    /// Whether the entry's newest sample is too old to be continuous with a reading taken at `at`:
    /// a run of skipped ticks is not evidence of load, so the history before it must not stand in
    /// for window coverage. The limit is twice the worst-case backed-off tick.
    fn stale_history(&self, e: &Entry, at: Timestamp) -> bool {
        if self.cfg.interval.0 <= 0 {
            return false;
        }
        e.points.last().is_some_and(|p| diff(at, p.at) > self.cfg.interval.0.saturating_mul(8))
    }

    fn record(&mut self, at: Timestamp, p: &ProcObs) {
        let above = p.cpu_pct >= self.cfg.cpu_pct;
        if !above && !self.entries.contains_key(&p.pid) {
            return;
        }
        self.entries.entry(p.pid).or_insert_with(|| Entry {
            name: p.name.clone(),
            started: p.started,
            points: Vec::new(),
            since: None,
            last_good: at,
            adopt: false,
        });
        let stale = self.entries.get(&p.pid).is_some_and(|e| self.stale_history(e, at));
        let cutoff = add(at, self.cfg.window.0.saturating_neg());
        let min_clear = self.min_clear_points();
        let Some(e) = self.entries.get_mut(&p.pid) else { return };
        if stale {
            e.points.clear();
        }
        e.last_good = at;
        e.points.push(CpuPoint { at, above, cpu: p.cpu_pct });
        trim_points(&mut e.points, cutoff);
        let inw = in_window(&e.points, cutoff);
        let carried = e.since.is_some() && inw.len() < min_clear;
        if !any_above(inw) && !carried {
            self.entries.remove(&p.pid);
        }
    }

    fn evaluate(&mut self, at: Timestamp) -> Vec<SustainedFinding> {
        let window = self.cfg.window.0;
        let cutoff = add(at, window.saturating_neg());
        let (min_above, min_clear, min_fraction) = (self.min_above_points(), self.min_clear_points(), self.cfg.min_fraction);
        let mut out = Vec::new();
        let mut aged = Vec::new();
        for (pid, e) in &mut self.entries {
            if diff(at, e.last_good) >= window {
                aged.push(*pid); // unreadable for a whole window: age out
                continue;
            }
            trim_points(&mut e.points, cutoff);
            let inw = in_window(&e.points, cutoff);
            if inw.is_empty() {
                continue; // carried across a gap with no fresh sample yet
            }
            let (frac, avg) = summarize(inw);
            let covered = e.points.first().is_some_and(|first| diff(at, first.at) >= window);
            if e.since.is_none() && covered && frac >= min_fraction && count_above(inw) >= min_above {
                e.since = Some(inw[0].at);
            } else if e.since.is_some() && frac < CLEAR_FRACTION && inw.len() >= min_clear && last_below(inw, 2) {
                e.since = None;
            }
            if let Some(since) = e.since {
                out.push(SustainedFinding {
                    pid: *pid,
                    name: e.name.clone(),
                    started: e.started,
                    since,
                    duration: diff(at, since),
                    avg_cpu: avg,
                    fraction: frac,
                });
            }
        }
        for pid in aged {
            self.entries.remove(&pid);
        }
        out
    }
}

/// Drops samples older than the window but keeps the newest of them as an anchor. Coverage is
/// then measured from the anchor, so tick jitter (the period is interval plus work) can never
/// make a full window unreachable.
fn trim_points(points: &mut Vec<CpuPoint>, cutoff: Timestamp) {
    let mut k = 0;
    while k + 1 < points.len() && points[k + 1].at < cutoff {
        k += 1;
    }
    points.drain(..k);
}

/// The samples inside `[cutoff, now]`, excluding the anchor.
fn in_window(points: &[CpuPoint], cutoff: Timestamp) -> &[CpuPoint] {
    match points.first() {
        Some(first) if first.at < cutoff => &points[1..],
        _ => points,
    }
}

fn summarize(points: &[CpuPoint]) -> (f64, f64) {
    let (mut above, mut sum) = (0_usize, 0.0_f64);
    for p in points {
        sum += p.cpu;
        if p.above {
            above += 1;
        }
    }
    let n = points.len() as f64;
    (above as f64 / n, sum / n)
}

fn count_above(points: &[CpuPoint]) -> usize {
    points.iter().filter(|p| p.above).count()
}

/// Whether the `n` most recent samples are all below threshold.
fn last_below(points: &[CpuPoint], n: usize) -> bool {
    points.len() >= n && points[points.len() - n..].iter().all(|p| !p.above)
}

fn any_above(points: &[CpuPoint]) -> bool {
    points.iter().any(|p| p.above)
}

/// Whether `name` matches an allowlist entry: case-insensitive `path.Match` patterns against the
/// process base name.
pub fn allowed(allowlist: &[String], name: &str) -> bool {
    let base = gopath::base(name).to_lowercase();
    allowlist.iter().any(|pattern| matches!(path_match(&pattern.to_lowercase(), &base), Ok(true)))
}

/// One ancestor in a process's owner chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainLink {
    pub pid: i64,
    pub name: String,
}

/// Walks ppids from `pid` up to `max_depth` ancestors using a process table, returned
/// outermost-first and ending with the process itself.
pub fn parent_chain(table: &BTreeMap<i64, ProcObs>, pid: i64, max_depth: usize) -> Vec<ChainLink> {
    let mut rev = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut cur = pid;
    while rev.len() <= max_depth && !seen.contains(&cur) {
        let Some(p) = table.get(&cur) else { break };
        seen.insert(cur);
        rev.push(ChainLink { pid: p.pid, name: gopath::base(&p.name) });
        if p.ppid <= 0 {
            break;
        }
        cur = p.ppid;
    }
    rev.reverse();
    rev
}

fn format_chain(chain: &[ChainLink]) -> String {
    chain.iter().map(|l| format!("{}({})", l.name, l.pid)).collect::<Vec<_>>().join(" > ")
}

const UNIFIED_LOG_HINT: &str = "sustained load usually means a client is polling or streaming the unified log (`log stream`, `log show`, OSLogStore); look for those clients";

/// Known-offender guidance for a process name.
pub fn offender_hint(name: &str) -> &'static str {
    match gopath::base(name).to_lowercase().as_str() {
        "diagnosticd" | "oslogservice" => UNIFIED_LOG_HINT,
        "mds_stores" => {
            "Spotlight is re-indexing or a client keeps triggering indexing; check `mdutil -s /` and recently changed large directories"
        }
        _ => "",
    }
}

/// The shell command most likely to explain the load.
pub fn suggest_next_command(goos: &str, pid: i64) -> String {
    if goos == "darwin" { format!("sample {pid} 10") } else { format!("top -H -p {pid}") }
}

/// Go's `Time.Format(time.RFC3339)` of an instant in UTC: whole seconds, `Z`.
pub fn rfc3339(t: Timestamp) -> String {
    let secs = t.as_second();
    let dt = jiff::tz::Offset::UTC.to_datetime(Timestamp::from_second(secs).unwrap_or(t));
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
}

/// The process age. The exact start time rides along so a restarted daemon can tell the same
/// process from a pid reuse (see [`parse_restored_ident`]) without a schema change.
fn up_description(f: &SustainedFinding, at: Timestamp) -> String {
    let age = match f.started {
        Some(s) => diff(at, s),
        None => i64::MAX,
    };
    let up = format!("up {}", format_duration(round(GoDuration(age), GoDuration(MINUTE))));
    match f.started {
        Some(s) => format!("{up} (started {})", rfc3339(s)),
        None => up,
    }
}

/// What a restored alert's detail says about the process it described.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoredIdent {
    pub since: Option<Timestamp>,
    pub started: Option<Timestamp>,
}

/// Recovers the original since-time and process start time from an alert detail rendered by
/// [`sustained_detail`].
pub fn parse_restored_ident(detail: &str) -> RestoredIdent {
    // Go's regexps, where `\S` is ASCII.
    let (Ok(since_re), Ok(started_re)) = (goregexp::compile(r"\) averaged [^;]* since (\S+?);"), goregexp::compile(r"\(started (\S+?)\)"))
    else {
        return RestoredIdent::default();
    };
    let parse = |re: &Regex| {
        re.captures(detail)
            .and_then(|m| m.get(1))
            .and_then(|m| spectra_base::gojson::GoTime::parse_rfc3339(m.as_str()).ok())
            .map(|t| t.instant)
    };
    RestoredIdent { since: parse(&since_re), started: parse(&started_re) }
}

/// Renders the single-line alert detail.
pub fn sustained_detail(f: &SustainedFinding, at: Timestamp, chain: &[ChainLink], goos: &str, sample_summary: &str) -> String {
    let mut parts = vec![
        format!(
            "{} (pid {}) averaged {:.0}% CPU for {} since {}",
            f.name,
            f.pid,
            f.avg_cpu,
            format_duration(round(GoDuration(f.duration), GoDuration(MINUTE))),
            rfc3339(f.since)
        ),
        up_description(f, at),
    ];
    if !chain.is_empty() {
        parts.push(format!("owner chain: {}", format_chain(chain)));
    }
    let hint = offender_hint(&f.name);
    if !hint.is_empty() {
        parts.push(format!("hint: {hint}"));
    }
    if !sample_summary.is_empty() {
        parts.push(sample_summary.to_string());
    }
    parts.push(format!("next: {}", suggest_next_command(goos, f.pid)));
    parts.join("; ")
}

/// Go's `path.Match` error: the pattern is malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadPattern;

/// Go's `path.Match`: whether `name` matches the shell pattern (`*`, `?`, `[...]`, `\` escapes).
pub fn path_match(pattern: &str, name: &str) -> Result<bool, BadPattern> {
    let mut pattern = pattern.as_bytes();
    let mut name = name.as_bytes();
    'pattern: while !pattern.is_empty() {
        let (star, chunk, rest) = scan_chunk(pattern);
        pattern = rest;
        if star && chunk.is_empty() {
            // A trailing star matches the rest of the name unless it has a separator.
            return Ok(!name.contains(&b'/'));
        }
        // Look for a match at the current position; on the last chunk the name must be used up,
        // or the star may still match more.
        let first = match_chunk(chunk, name);
        if let Ok(Some(t)) = first
            && (t.is_empty() || !pattern.is_empty())
        {
            name = t;
            continue;
        }
        first?;
        if star {
            // Look for a match skipping i+1 bytes; a star cannot skip a separator.
            let mut i = 0;
            while i < name.len() && name[i] != b'/' {
                if let Some(t) = match_chunk(chunk, &name[i + 1..])? {
                    if pattern.is_empty() && !t.is_empty() {
                        i += 1;
                        continue;
                    }
                    name = t;
                    continue 'pattern;
                }
                i += 1;
            }
        }
        // Before reporting no match, check that the rest of the pattern is well-formed.
        while !pattern.is_empty() {
            let (_, chunk, rest) = scan_chunk(pattern);
            pattern = rest;
            match_chunk(chunk, b"")?;
        }
        return Ok(false);
    }
    Ok(name.is_empty())
}

/// Splits off the leading stars and the next star-free chunk of `pattern`.
fn scan_chunk(mut pattern: &[u8]) -> (bool, &[u8], &[u8]) {
    let mut star = false;
    while pattern.first() == Some(&b'*') {
        pattern = &pattern[1..];
        star = true;
    }
    let mut in_range = false;
    let mut i = 0;
    while i < pattern.len() {
        match pattern[i] {
            b'\\' => {
                // A trailing backslash is a bad pattern, which `match_chunk` reports.
                if i + 1 < pattern.len() {
                    i += 1;
                }
            }
            b'[' => in_range = true,
            b']' => in_range = false,
            b'*' if !in_range => break,
            _ => {}
        }
        i += 1;
    }
    (star, &pattern[..i], &pattern[i..])
}

/// Matches `chunk` (no stars) at the start of `s`, returning what is left of `s`. After a failure
/// it keeps reading `chunk` to report a malformed pattern, as Go does.
fn match_chunk<'a>(mut chunk: &[u8], mut s: &'a [u8]) -> Result<Option<&'a [u8]>, BadPattern> {
    let mut failed = false;
    while !chunk.is_empty() {
        if !failed && s.is_empty() {
            failed = true;
        }
        match chunk[0] {
            b'[' => {
                let mut r = char::REPLACEMENT_CHARACTER;
                if !failed {
                    let (c, n) = decode_rune(s);
                    r = c;
                    s = &s[n..];
                }
                let (matched, rest) = match_class(&chunk[1..], r)?;
                chunk = rest;
                failed |= !matched;
            }
            b'?' => {
                if !failed {
                    if s[0] == b'/' {
                        failed = true;
                    }
                    let (_, n) = decode_rune(s);
                    s = &s[n..];
                }
                chunk = &chunk[1..];
            }
            c => {
                if c == b'\\' {
                    chunk = &chunk[1..];
                    if chunk.is_empty() {
                        return Err(BadPattern);
                    }
                }
                if !failed {
                    if chunk[0] != s[0] {
                        failed = true;
                    }
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    Ok(if failed { None } else { Some(s) })
}

/// One possibly escaped character of a class, and the chunk after it.
fn get_esc(chunk: &[u8]) -> Result<(char, &[u8]), BadPattern> {
    if chunk.is_empty() || chunk[0] == b'-' || chunk[0] == b']' {
        return Err(BadPattern);
    }
    let mut chunk = chunk;
    if chunk[0] == b'\\' {
        chunk = &chunk[1..];
        if chunk.is_empty() {
            return Err(BadPattern);
        }
    }
    let (r, n) = decode_rune(chunk);
    let rest = &chunk[n..];
    if (r == char::REPLACEMENT_CHARACTER && n == 1) || rest.is_empty() {
        return Err(BadPattern);
    }
    Ok((r, rest))
}

/// Go's `utf8.DecodeRuneInString`: the first rune and its width; an empty input is `U+FFFD` of
/// width 0 and an invalid byte `U+FFFD` of width 1.
fn decode_rune(s: &[u8]) -> (char, usize) {
    if s.is_empty() {
        return (char::REPLACEMENT_CHARACTER, 0);
    }
    let len = match s[0] {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return (char::REPLACEMENT_CHARACTER, 1),
    };
    match s.get(..len).and_then(|b| std::str::from_utf8(b).ok()).and_then(|t| t.chars().next()) {
        Some(c) => (c, len),
        None => (char::REPLACEMENT_CHARACTER, 1),
    }
}

#[cfg(test)]
impl SustainedTracker {
    pub(super) fn entries_for_test(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn max_points_for_test(&self) -> usize {
        self.entries.values().map(|e| e.points.len()).max().unwrap_or(0)
    }

    pub(super) fn min_above_points_for_test(&self) -> usize {
        self.min_above_points()
    }

    pub(super) fn max_gap_for_test(&self) -> i64 {
        self.max_gap()
    }
}

/// Matches `r` against the character class that follows its `[`: whether it matches, and the
/// chunk after the closing `]`.
fn match_class(mut chunk: &[u8], r: char) -> Result<(bool, &[u8]), BadPattern> {
    // A class may be negated.
    let negated = chunk.first() == Some(&b'^');
    if negated {
        chunk = &chunk[1..];
    }
    let mut matched = false;
    let mut nrange = 0;
    loop {
        if chunk.first() == Some(&b']') && nrange > 0 {
            chunk = &chunk[1..];
            break;
        }
        let (lo, after) = get_esc(chunk)?;
        chunk = after;
        let mut hi = lo;
        if chunk.first() == Some(&b'-') {
            let (h, after) = get_esc(&chunk[1..])?;
            hi = h;
            chunk = after;
        }
        if lo <= r && r <= hi {
            matched = true;
        }
        nrange += 1;
    }
    Ok((matched != negated, chunk))
}
