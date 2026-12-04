//! Attributes a busy XPC/Mach service to the client processes driving it (Go's
//! `internal/xpcattr`).
//!
//! NSXPCConnection names the queue of each accepted connection
//! `com.apple.NSXPCConnection.user.<service>.<pid>` (or `.user.anonymous.<pid>`), so sample(1)
//! output carries the client PID; when it does not, `lsmp` port ownership is the fallback.
//! Parsing runs on any host; only capturing the evidence ([`capture`]) is macOS-only. `sample`
//! and `lsmp` run through a [`Runner`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::Serialize;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::env::Env;
use spectra_base::gojson::{self, GoDuration};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{Cmd, RunError, Runner};
use spectra_host::process::Info;

use crate::detect::gopath;
use crate::xattrinspect::go_string;

pub const SOURCE_SAMPLE: &str = "sample";
pub const SOURCE_LSMP: &str = "lsmp";

/// sample(1) cuts dispatch queue labels at this length; a label this long may have lost digits of
/// its PID, so it is dropped rather than attributed to the wrong process.
pub const MAX_QUEUE_LABEL: usize = 127;

const QUEUE_PREFIX: &[u8] = b"com.apple.NSXPCConnection.user.";

/// One process in a parent chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProcRef {
    pub pid: i64,
    pub name: String,
}

/// One process driving the service.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Client {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command_line: String,
    /// Samples (`sample`) or ports (`lsmp`).
    pub weight: i64,
    /// The fraction of the attributed weight, 0..1.
    pub share: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub chain: Vec<ProcRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launcher: Option<ProcRef>,
}

/// The resolved client picture of one service.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Attribution {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    pub source: String,
    pub clients: Vec<Client>,
}

/// Go's `\s` (RE2's ASCII class).
fn is_re_space(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

/// Go's `queueLine` regexp on one line: the leading sample count and the server-side queue label.
fn queue_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut i = line.iter().take_while(|&&b| is_re_space(b) || b"+!:|".contains(&b)).count();
    let digits_start = i;
    i += line[i..].iter().take_while(|b| b.is_ascii_digit()).count();
    if i == digits_start || !line.get(i).copied().is_some_and(is_re_space) {
        return None;
    }
    let count = &line[digits_start..i];
    let mut from = i + 1;
    while let Some(at) = find(&line[from..], QUEUE_PREFIX) {
        let start = from + at;
        let tail = start + QUEUE_PREFIX.len();
        let run = line[tail..].iter().take_while(|&&b| !is_re_space(b)).count();
        if run > 0 {
            return Some((count, &line[start..tail + run]));
        }
        from = start + 1;
    }
    None
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `strconv.Atoi` of ASCII bytes.
fn atoi(b: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(b).ok()?;
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Go's `ParseQueueClients`: the sample counts of threads on a server-side NSXPCConnection
/// queue, summed per client PID. Lines without a leading count, with an unparseable or possibly
/// truncated PID, or of any other shape are ignored.
pub fn parse_queue_clients(out: &[u8]) -> BTreeMap<i64, i64> {
    let mut res = BTreeMap::new();
    for line in out.split(|&b| b == b'\n') {
        let Some((count, label)) = queue_line(line) else { continue };
        if label.len() >= MAX_QUEUE_LABEL {
            continue;
        }
        let dot = label.iter().rposition(|&b| b == b'.').map_or(0, |i| i + 1);
        let (Some(n), Some(pid)) = (atoi(count), atoi(&label[dot..])) else { continue };
        if pid <= 0 || n <= 0 {
            continue;
        }
        *res.entry(pid).or_insert(0i64) += n;
    }
    res
}

/// Go's `ParseLsmpHolders`: per remote PID, the rights in `lsmp -p` output that tie a client to
/// the service. Indented `+ send ... <- 0x... (PID) name` rows under one of the service's receive
/// ports, and top-level `send-once ... -> ... (PID) name` rows (a reply the service owes), count;
/// launchd and the service itself never do.
pub fn parse_lsmp_holders(out: &str, self_pid: i64) -> BTreeMap<i64, i64> {
    let mut res = BTreeMap::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(arrow) = lsmp_client_arrow(&fields) else { continue };
        let Some(at) = line.find(arrow) else { continue };
        let Some(pid) = first_paren_pid(&line[at..]) else { continue };
        if pid <= 1 || pid == self_pid {
            continue;
        }
        *res.entry(pid).or_insert(0i64) += 1;
    }
    res
}

/// Go's `lsmpPID` regexp, `\((\d+)\)`: the first parenthesized run of digits.
fn first_paren_pid(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let mut i = 0;
    while let Some(open) = b[i..].iter().position(|&c| c == b'(') {
        let start = i + open + 1;
        let n = b[start..].iter().take_while(|c| c.is_ascii_digit()).count();
        if n > 0 && b.get(start + n) == Some(&b')') {
            return s[start..start + n].parse().ok();
        }
        i = start;
    }
    None
}

fn is_lsmp_hex(f: &str) -> bool {
    f.strip_prefix("0x").is_some_and(|h| !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// Go's `lsmpClientArrow`.
fn lsmp_client_arrow(fields: &[&str]) -> Option<&'static str> {
    if fields.len() > 2 && fields[0] == "+" && (fields[1] == "send" || fields[1] == "send-once") && fields.contains(&"<-") {
        return Some("<-");
    }
    if fields.len() > 3 && is_lsmp_hex(fields[0]) && fields[2] == "send-once" && fields.contains(&"->") {
        return Some("->");
    }
    None
}

/// Go's `Resolve`: weights become clients with their command line, parent chain and launching
/// tool, heaviest first (then by PID).
pub fn resolve(weights: &BTreeMap<i64, i64>, procs: &[Info]) -> Vec<Client> {
    let by_pid: BTreeMap<i64, &Info> = procs.iter().map(|p| (p.pid, p)).collect();
    let total: i64 = weights.values().sum();
    let mut clients: Vec<Client> = weights
        .iter()
        .map(|(&pid, &w)| {
            let mut c = Client { pid, weight: w, ..Client::default() };
            if total > 0 {
                c.share = w as f64 / total as f64;
            }
            if let Some(p) = by_pid.get(&pid) {
                c.name = proc_name(p);
                c.command_line.clone_from(&p.full_command_line);
                c.chain = parent_chain(p, &by_pid);
                c.launcher = launcher_of(&c.chain);
            }
            c
        })
        .collect();
    clients.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.pid.cmp(&b.pid)));
    clients
}

/// Go's `procName`: the executable's base name (the kernel cuts `comm` at 16 characters).
pub fn proc_name(p: &Info) -> String {
    if !p.executable_path.is_empty() {
        return gopath::base(&p.executable_path);
    }
    gopath::base(&p.command)
}

/// Go's `parentChain`: the ancestors of `p`, nearest first, stopping at launchd, a missing
/// parent or a cycle.
fn parent_chain(p: &Info, by_pid: &BTreeMap<i64, &Info>) -> Vec<ProcRef> {
    let mut chain = Vec::new();
    let mut seen = BTreeSet::from([p.pid]);
    let mut cur = p;
    while cur.ppid > 1 && !seen.contains(&cur.ppid) {
        let Some(parent) = by_pid.get(&cur.ppid) else { break };
        seen.insert(parent.pid);
        chain.push(ProcRef { pid: parent.pid, name: proc_name(parent) });
        cur = parent;
    }
    chain
}

const LAUNCHERS: &[&str] = &["xcodebuild", "Xcode", "swift-build", "swift-test", "gradle", "make", "ninja", "bazel"];

/// Go's `launcherOf`: the outermost known build or test driver in the chain.
fn launcher_of(chain: &[ProcRef]) -> Option<ProcRef> {
    chain.iter().rev().find(|r| LAUNCHERS.contains(&r.name.as_str())).cloned()
}

/// Go's `FromSample`: clients from sample text, or from `lsmp` output when the sample names no
/// queue PIDs and `lsmp_out` is not empty.
pub fn from_sample(pid: i64, name: &str, sample_out: &[u8], lsmp_out: &str, procs: &[Info]) -> Attribution {
    let mut a = Attribution { pid, name: name.to_string(), source: SOURCE_SAMPLE.to_string(), clients: Vec::new() };
    let mut w = parse_queue_clients(sample_out);
    if w.is_empty() && !lsmp_out.is_empty() {
        a.source = SOURCE_LSMP.to_string();
        w = parse_lsmp_holders(lsmp_out, pid);
    }
    a.clients = resolve(&w, procs);
    a
}

/// What a live attribution runs (Go's `Options`, with the runner and process table passed to
/// [`capture`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
    pub duration: GoDuration,
    /// Run `sample` and `lsmp` under `sudo -n`.
    pub sudo: bool,
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    /// The whole capture's budget (Go's one `context.WithTimeout`, shared by `sample` and `lsmp`):
    /// each tool gets what is left of it; `None` is no limit.
    pub timeout: Option<Duration>,
    /// The `sample` and `lsmp` binaries an unprivileged run uses instead of [`SAMPLE_BIN`] and
    /// [`LSMP_BIN`]; empty keeps the default. See [`Options::with_tool_overrides`].
    pub sample_bin: String,
    pub lsmp_bin: String,
}

/// The tools' default paths, and the variables that point an unprivileged run at another binary
/// (a test's stub, or a `sample` or `lsmp` installed elsewhere).
pub const SAMPLE_BIN: &str = "/usr/bin/sample";
pub const LSMP_BIN: &str = "/usr/bin/lsmp";
pub const ENV_SAMPLE_BIN: &str = "SPECTRA_SAMPLE_BIN";
pub const ENV_LSMP_BIN: &str = "SPECTRA_LSMP_BIN";

impl Options {
    /// Reads the tool overrides from `env`, as Go's `Capture` reads them from `Options.Getenv`.
    pub fn with_tool_overrides(mut self, env: &dyn Env) -> Self {
        self.sample_bin = env.var(ENV_SAMPLE_BIN).unwrap_or_default();
        self.lsmp_bin = env.var(ENV_LSMP_BIN).unwrap_or_default();
        self
    }

    /// The binary to run for a capture tool: the override when set, else `default`. Under sudo it
    /// is always `default`, so the environment never picks what runs as root.
    fn tool_path<'a>(&'a self, over: &'a str, default: &'a str) -> &'a str {
        if self.sudo || over.is_empty() { default } else { over }
    }
}

/// Go's `Capture`: samples the service (and, when the sample names no clients, reads its Mach
/// ports) and resolves the clients against `procs`, which is taken before sampling. macOS only.
/// The error is Go's text.
pub fn capture(o: &Options, runner: &dyn Runner, procs: &dyn Fn() -> Vec<Info>) -> Result<Attribution, String> {
    capture_with_clock(o, runner, procs, &SystemClock)
}

/// [`capture`] measuring [`Options::timeout`] on `clock`.
pub fn capture_with_clock(
    o: &Options,
    runner: &dyn Runner,
    procs: &dyn Fn() -> Vec<Info>,
    clock: &dyn Clock,
) -> Result<Attribution, String> {
    let budget = Budget { total: o.timeout, start: clock.now(), clock };
    let os = o.os.resolve();
    if os != Kind::Darwin {
        return Err(Unsupported::new("XPC client attribution (sample/lsmp)", os).to_string());
    }
    if o.pid <= 0 {
        return Err("xpc attribution requires positive pid".to_string());
    }
    let duration = if o.duration.0 <= 0 { 3_000_000_000 } else { o.duration.0 };
    let secs = (round_second(duration) / 1_000_000_000).max(1);
    // Snapshot processes before sampling so a PID recycled during the sample is less likely to be
    // mislabeled.
    let table = procs();
    let pid = o.pid.to_string();
    // -file /dev/stdout stops sample from also leaving a report in /tmp.
    let sample_out = run_tool(
        o,
        runner,
        &budget,
        "sample",
        o.tool_path(&o.sample_bin, SAMPLE_BIN),
        &[&pid, &secs.to_string(), "10", "-file", "/dev/stdout"],
    )?;
    let mut lsmp_out = Vec::new();
    if parse_queue_clients(&sample_out).is_empty() {
        match run_tool(o, runner, &budget, "lsmp", o.tool_path(&o.lsmp_bin, LSMP_BIN), &["-p", &pid]) {
            Ok(out) => lsmp_out = out,
            Err(e) if o.sudo => return Err(e),
            Err(_) => {}
        }
    }
    Ok(from_sample(o.pid, &name_from_sample(&sample_out), &sample_out, &go_string(&lsmp_out), &table))
}

/// Go's `Duration.Round(time.Second)` for a positive duration.
fn round_second(d: i64) -> i64 {
    const M: i64 = 1_000_000_000;
    let r = d % M;
    if r + r < M { d - r } else { d.checked_add(M - r).unwrap_or(i64::MAX) }
}

/// Go's `run`: the tool under `sudo -n` when asked, its stdout, or an error naming the tool and,
/// where the cause is known, what to do about it.
fn run_tool(o: &Options, runner: &dyn Runner, budget: &Budget<'_>, tool: &str, path: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    let cmd = if o.sudo {
        let mut a = vec!["-n", path];
        a.extend_from_slice(args);
        Cmd::new("/usr/bin/sudo", a)
    } else {
        Cmd::new(path, args.iter().copied())
    };
    let run = match budget.remaining() {
        // Go's exec.CommandContext refuses to start under an expired context.
        Some(left) if left.is_zero() => Err(RunError::TimedOut { cmd: cmd.display(), after: Duration::ZERO }),
        Some(left) => runner.run(&cmd.clone().timeout(left)),
        None => runner.run(&cmd),
    };
    let out = run.map_err(|e| format!("{tool} pid {}: {}", o.pid, go_run_error(&cmd.name, &e)))?;
    if out.exit_code != 0 {
        let msg = crate::leveldbcheck::go_trim_space(&go_string(&out.stderr)).to_string();
        return Err(format!("{tool} pid {}: exit {}: {msg}{}", o.pid, out.exit_code, hint(&msg, o.sudo)));
    }
    Ok(out.stdout)
}

/// The time a capture has left: Go's one context deadline, started when `capture` began.
struct Budget<'a> {
    total: Option<Duration>,
    start: jiff::Timestamp,
    clock: &'a dyn Clock,
}

impl Budget<'_> {
    /// `None` without a limit; else the rest of the budget (zero once spent).
    fn remaining(&self) -> Option<Duration> {
        let total = self.total?;
        let spent = self.clock.now().duration_since(self.start);
        let spent = Duration::try_from(spent).unwrap_or(Duration::ZERO);
        Some(total.saturating_sub(spent))
    }
}

/// Go's text for a command `proc.OS` could not run: `exec`'s start errors, or the context's.
pub fn go_run_error(name: &str, e: &RunError) -> String {
    match e {
        RunError::Spawn { source, .. } if source.kind() == std::io::ErrorKind::Other => source.to_string(),
        RunError::Spawn { source, .. } if !name.contains('/') && source.kind() == std::io::ErrorKind::NotFound => {
            format!("exec: \"{name}\": executable file not found in $PATH")
        }
        RunError::Spawn { source, .. } => format!("fork/exec {name}: {}", crate::detect::errno_text(source)),
        RunError::TimedOut { .. } => format!("{name}: context deadline exceeded"),
        RunError::Cancelled { .. } => format!("{name}: context canceled"),
        other => other.to_string(),
    }
}

/// Go's `hint`: a fix for the permission failures sample, lsmp and `sudo -n` report.
pub fn hint(stderr: &str, sudo: bool) -> &'static str {
    if stderr.contains("a password is required") {
        " (--sudo runs sudo -n, which cannot prompt; run `sudo -v` first, then retry)"
    } else if sudo {
        ""
    } else if stderr.contains("appropriate privileges") || stderr.contains("task_for_pid") {
        " (the process is not inspectable as this user; run `sudo -v`, then retry with --sudo)"
    } else {
        ""
    }
}

/// Go's `processLine` regexp, `(?m)^Process:\s+(.+?)\s+\[\d+\]`: the sampled process's name.
fn name_from_sample(out: &[u8]) -> String {
    let mut line_start = 0;
    while line_start <= out.len() {
        if let Some(name) = process_line_at(out, line_start) {
            return go_string(name);
        }
        match out[line_start..].iter().position(|&b| b == b'\n') {
            Some(nl) => line_start += nl + 1,
            None => break,
        }
    }
    String::new()
}

fn process_line_at(out: &[u8], at: usize) -> Option<&[u8]> {
    let rest = out.get(at..)?.strip_prefix(b"Process:")?;
    let base = at + b"Process:".len();
    let ws = rest.iter().take_while(|&&b| is_re_space(b)).count();
    // \s+ backtracks from the longest run; (.+?) then grows from one byte, never past a newline.
    for k in (1..=ws).rev() {
        let start = base + k;
        let mut end = start + 1;
        while end <= out.len() && !out[start..end].contains(&b'\n') {
            if tail_matches(out, end) {
                return Some(&out[start..end]);
            }
            end += 1;
        }
    }
    None
}

/// Whether `\s+\[\d+\]` matches at `at`.
fn tail_matches(out: &[u8], at: usize) -> bool {
    let ws = out[at..].iter().take_while(|&&b| is_re_space(b)).count();
    if ws == 0 || out.get(at + ws) != Some(&b'[') {
        return false;
    }
    let digits = out[at + ws + 1..].iter().take_while(|b| b.is_ascii_digit()).count();
    digits > 0 && out.get(at + ws + 1 + digits) == Some(&b']')
}

impl Attribution {
    /// Go's `Summary`: the one-line phrasing, e.g. "OSLogService (17874) busy, driven by Runner
    /// (17649), launched by xcodebuild (17491)"; empty without clients.
    pub fn summary(&self) -> String {
        let Some(top) = self.clients.first() else { return String::new() };
        let name = if self.name.is_empty() { "process" } else { &self.name };
        let client = if top.name.is_empty() { "unknown process" } else { &top.name };
        let mut s = format!("{name} ({}) busy, driven by {client} ({})", self.pid, top.pid);
        if let Some(l) = &top.launcher {
            s.push_str(&format!(", launched by {} ({})", l.name, l.pid));
        }
        s
    }
}

const KNOWN_SERVICES: &[&str] = &["OSLogService", "diagnosticd", "mds", "mds_stores", "logd", "distnoted", "cfprefsd", "trustd"];

/// Go's `LooksLikeService`: whether `p` plausibly serves XPC clients (an executable under
/// `/usr/libexec`, inside an `XPCServices` directory or `.xpc` bundle, or a known daemon).
pub fn looks_like_service(p: &Info) -> bool {
    let path = &p.executable_path;
    if path.starts_with("/usr/libexec/") || path.contains("/XPCServices/") || path.contains(".xpc/") {
        return true;
    }
    KNOWN_SERVICES.contains(&proc_name(p).as_str())
}

#[cfg(test)]
mod tests;
