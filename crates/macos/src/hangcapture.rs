//! Whether a process's main thread is genuinely hung, and why (a lock, synchronous I/O or a CPU
//! spin), or merely idle waiting for events, read from a native `sample(1)` report (Go's
//! `internal/hangcapture`). Pure text work, so it runs on any host.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use spectra_base::gojson;

use crate::flamegraph::sanitize;

/// The classification of a main thread's state (Go's `Verdict`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    #[serde(rename = "idle")]
    Idle,
    #[serde(rename = "lock-blocked")]
    LockBlocked,
    #[serde(rename = "io-blocked")]
    IoBlocked,
    #[serde(rename = "spinning")]
    Spinning,
    #[default]
    #[serde(rename = "unknown")]
    Unknown,
}

impl Verdict {
    /// The verdict as Go prints it.
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Idle => "idle",
            Verdict::LockBlocked => "lock-blocked",
            Verdict::IoBlocked => "io-blocked",
            Verdict::Spinning => "spinning",
            Verdict::Unknown => "unknown",
        }
    }

    /// Whether the thread is genuinely hung (a lock, I/O or a spin), so `spectra hang` exits 3.
    pub fn is_hung(self) -> bool {
        matches!(self, Verdict::LockBlocked | Verdict::IoBlocked | Verdict::Spinning)
    }
}

/// The analysis of a process's main thread (Go's `MainThread`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MainThread {
    pub found: bool,
    pub verdict: Verdict,
    pub reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub leaf: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub top_frames: Vec<String>,
}

/// The whole hang analysis of a sample (Go's `Analysis`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Analysis {
    pub main_thread: MainThread,
}

// Go's `\s`, `\S` and `\d` are ASCII; spelled out for the regex crate.
/// A call-graph row. Real `sample` output prefixes nested frames with tree-drawing markers
/// ("+", "!", ":", "|"), so the indent group absorbs them; its length is the frame's depth.
static FRAME_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([ \t]+[ \t+!:|]*?)([0-9]+)[\t\n\f\r ]+(.*[^\t\n\f\r ])[\t\n\f\r ]*$").expect("frame line pattern"));
static OFFSET_TAIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\t\n\f\r ]+\+[\t\n\f\r ]+[0-9]+$").expect("offset pattern"));

/// Leaf symbols that mean the thread is blocked on a lock.
const LOCK_WAITS: &[&str] = &[
    "__psynch_mutexwait",
    "__psynch_cvwait",
    "__ulock_wait",
    "__ulock_wait2",
    "pthread_mutex_lock",
    "pthread_cond_wait",
    "pthread_rwlock_wrlock",
    "pthread_rwlock_rdlock",
    "os_unfair_lock_lock_slow",
];

/// Leaf symbols that mean the thread is blocked in a syscall.
const IO_WAITS: &[&str] = &[
    "read",
    "__read_nocancel",
    "write",
    "__write_nocancel",
    "select",
    "poll",
    "__select",
    "open",
    "__open_nocancel",
    "stat64",
    "fstat64",
    "lstat64",
    "connect",
    "__connect_nocancel",
    "recvfrom",
    "recvmsg",
    "sendto",
    "fcntl",
    "__getdirentries64",
    "fsync",
    "flock",
    "waitpid",
    "__wait4",
    "kevent",
    "kevent_id",
    "kevent_qos",
];

/// Frames that reach `__semwait_signal` as a deliberate timed sleep rather than a wait on
/// another thread.
const TIMED_SLEEPS: &[&str] = &["nanosleep", "usleep", "sleep", "clock_nanosleep"];

/// Leaf symbols that park the thread in the Mach messaging layer; under a CFRunLoop that is a
/// healthy idle wait for events.
const MACH_MSG: &[&str] = &["mach_msg_trap", "mach_msg2_trap", "mach_msg", "mach_msg2_internal"];

/// Go's `Analyze`: the main thread found in a `sample` call graph, classified.
pub fn analyze(sample_output: &str) -> Analysis {
    let Some(chain) = main_thread_chain(sample_output) else {
        return Analysis {
            main_thread: MainThread {
                found: false,
                verdict: Verdict::Unknown,
                reason: "no main thread (com.apple.main-thread) found in the sample".into(),
                ..MainThread::default()
            },
        };
    };
    let leaf = chain.last().cloned().unwrap_or_default();
    let (verdict, reason) = classify(&leaf, &chain);
    Analysis { main_thread: MainThread { found: true, verdict, reason, leaf, top_frames: top_frames(&chain, 8) } }
}

/// Go's `classify`: the verdict from the leaf frame and the thread's stack.
fn classify(leaf: &str, chain: &[String]) -> (Verdict, String) {
    if LOCK_WAITS.contains(&leaf) {
        return (Verdict::LockBlocked, format!("main thread is blocked acquiring a lock ({leaf}) — it should never wait on a lock"));
    }
    if MACH_MSG.contains(&leaf) {
        if stack_has_run_loop(chain) {
            return (Verdict::Idle, format!("main thread is idle in its run loop waiting for events ({leaf})"));
        }
        return (
            Verdict::LockBlocked,
            format!("main thread is parked in mach_msg outside the run loop ({leaf}) — likely a synchronous IPC/wait"),
        );
    }
    if leaf == "__semwait_signal" {
        return classify_semwait(chain);
    }
    if IO_WAITS.contains(&leaf) {
        return (Verdict::IoBlocked, format!("main thread is blocked in a synchronous syscall ({leaf})"));
    }
    if leaf.is_empty() {
        return (Verdict::Unknown, "main thread stack could not be read".into());
    }
    (Verdict::Spinning, format!("main thread is on-CPU in application code ({leaf}) — a compute hang"))
}

/// Go's `classifySemwait`: `__semwait_signal` split by caller. nanosleep, usleep and sleep bottom
/// out there, as do semaphore and legacy pthread condition timed waits; neither is I/O.
fn classify_semwait(chain: &[String]) -> (Verdict, String) {
    for f in chain.iter().rev().skip(1) {
        if TIMED_SLEEPS.contains(&f.as_str()) {
            return (Verdict::Idle, format!("main thread is in a timed sleep ({f} → __semwait_signal), not blocked on I/O or a lock"));
        }
    }
    (Verdict::LockBlocked, "main thread is waiting on a semaphore or condition variable (__semwait_signal)".into())
}

fn stack_has_run_loop(chain: &[String]) -> bool {
    chain.iter().any(|f| f.contains("CFRunLoop") || f.contains("__CFRunLoopServiceMachPort"))
}

/// Go's `mainThreadChain`: the main thread's frames root to leaf, following the heaviest
/// (first-listed) child at each level so a branching thread still yields its hottest path.
fn main_thread_chain(out: &str) -> Option<Vec<String>> {
    let lines: Vec<&str> = out.split('\n').collect();
    let (start, header_indent) = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("main-thread"))
        .find_map(|(i, line)| FRAME_LINE.captures(line).map(|m| (i, m[1].len())))?;
    let mut chain = vec![clean_symbol(&line_text(lines[start]))];
    let mut cur_indent = header_indent;
    for line in &lines[start + 1..] {
        let Some(m) = FRAME_LINE.captures(line) else {
            if line.trim().is_empty() {
                continue;
            }
            break; // left the call graph
        };
        let indent = m[1].len();
        if indent <= header_indent {
            break; // the next thread
        }
        if indent <= cur_indent {
            // A sibling or shallower frame: the chosen (heaviest, listed first) branch has
            // ended. Continuing would splice a lighter branch's descendants onto it.
            break;
        }
        chain.push(clean_symbol(&m[3]));
        cur_indent = indent;
    }
    Some(chain)
}

fn line_text(line: &str) -> String {
    match FRAME_LINE.captures(line) {
        Some(m) => m[3].to_string(),
        None => line.trim().to_string(),
    }
}

/// Go's `topFrames`: the deepest (leaf-most) `n` frames.
fn top_frames(chain: &[String], n: usize) -> Vec<String> {
    chain[chain.len().saturating_sub(n)..].to_vec()
}

/// Go's `cleanSymbol` (hangcapture's copy): a call-graph frame's text reduced to a bare symbol.
pub fn clean_symbol(s: &str) -> String {
    let mut s = s;
    if let Some(i) = s.find("  (in ") {
        s = &s[..i];
    } else if let Some(i) = s.find(" (in ") {
        s = &s[..i];
    } else if let Some(i) = s.find("   ") {
        s = &s[..i];
    }
    if let Some(i) = s.find("  [") {
        s = &s[..i];
    }
    let s = OFFSET_TAIL.replace(s, "");
    sanitize(s.trim())
}

#[cfg(test)]
mod tests;
