//! `jcmd Thread.print` dumps parsed into the runtime-neutral [`threadinspect`] model (Go's
//! `threads.go`): thread headers, states, locks, top frames, wait categories and the HotSpot
//! deadlock sections.

use std::sync::LazyLock;

use regex::Regex;
use spectra_base::gojson::GoTime;
use spectra_base::proc::Runner;

use crate::threadinspect::{
    self, DeadlockCycle, DeadlockWait, Snapshot, Summary, Thread, WAIT_MONITOR, WAIT_PARK, WAIT_RUNNING, WAIT_SLEEPING, WAIT_UNKNOWN,
    WAIT_WAIT,
};

/// Go's RE2 classes: `\s` is ASCII whitespace and `\b` an ASCII word boundary, so both are
/// spelled out rather than left to Rust's Unicode defaults.
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|e| panic!("thread dump pattern {pattern}: {e}"))
}

static THREAD_HEADER: LazyLock<Regex> = LazyLock::new(|| re(r#"^"([^"]*)"[\t\n\f\r ]+#([0-9]+)(?-u:\b)(.*)$"#));
static STATE_LINE: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[\t\n\f\r ]+java\.lang\.Thread\.State:[\t\n\f\r ]+([A-Z_]+)(?:[\t\n\f\r ]+\(([^)]*)\))?"));
static LOCK_OWNER: LazyLock<Regex> = LazyLock::new(|| re(r#"owned by "([^"]+)" Id=([0-9]+)"#));
static MONITOR_WAIT: LazyLock<Regex> =
    LazyLock::new(|| re(r"waiting to lock monitor [^\t\n\f\r ]+ \(object (0x[0-9a-fA-F]+), a ([^)]+)\)"));
static OWNABLE_WAIT: LazyLock<Regex> = LazyLock::new(|| re(r"waiting for ownable synchronizer (0x[0-9a-fA-F]+), \(a ([^)]+)\)"));
static HELD_BY: LazyLock<Regex> = LazyLock::new(|| re(r#"which is held by "([^"]+)""#));

/// HotSpot prints one section per cycle, then the stacks of the threads in it. Only the cycle
/// section is parsed; matching "deadlock" anywhere else (thread names, frames) would invent
/// cycles.
const DEADLOCK_SECTION_START: &str = "Found one Java-level deadlock:";
const DEADLOCK_SECTION_END: &str = "Java stack information for the threads listed above:";

/// Go's `ParseThreadDump`.
pub fn parse_thread_dump(out: &str, captured_at: GoTime) -> Snapshot {
    let threads: Vec<Thread> = split_thread_blocks(out).iter().filter_map(|b| parse_thread_block(b)).collect();
    Snapshot {
        runtime: threadinspect::RUNTIME_JVM.into(),
        pid: 0,
        captured_at,
        threads: (!threads.is_empty()).then_some(threads),
        deadlocks: parse_deadlocks(out),
    }
}

/// Go's `ThreadDumpCapturer.CaptureThreads`: one `Thread.print`, parsed and stamped with `pid`.
pub fn capture_threads(pid: i64, runner: &dyn Runner, captured_at: GoTime) -> Result<Snapshot, String> {
    let raw = super::jcmd::thread_dump(pid, runner)?;
    let mut dump = parse_thread_dump(&String::from_utf8_lossy(&raw), captured_at);
    dump.pid = pid;
    Ok(dump)
}

/// Go's `SummarizeThreads`.
pub fn summarize_threads(dump: &Snapshot) -> Summary {
    threadinspect::summarize(dump)
}

fn split_thread_blocks(out: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    for line in out.split('\n') {
        if THREAD_HEADER.is_match(line) {
            if !current.is_empty() {
                blocks.push(current.join("\n"));
            }
            current = vec![line];
            continue;
        }
        if !current.is_empty() {
            if line.trim().is_empty() {
                blocks.push(current.join("\n"));
                current.clear();
                continue;
            }
            current.push(line);
        }
    }
    if !current.is_empty() {
        blocks.push(current.join("\n"));
    }
    blocks
}

fn parse_thread_block(block: &str) -> Option<Thread> {
    let lines: Vec<&str> = block.split('\n').collect();
    let caps = THREAD_HEADER.captures(lines[0])?;
    let java_id = spectra_host::goerr::parse_int(&caps[2]).unwrap_or_else(|e| e.value);
    let rest = caps.get(3).map_or("", |m| m.as_str());
    let mut t = Thread {
        name: caps[1].to_string(),
        runtime_id: threadinspect::runtime_id_from_int(java_id),
        raw_header: lines[0].to_string(),
        raw_block: block.to_string(),
        daemon: rest.contains(" daemon "),
        is_virtual: rest.contains(" virtual ") || rest.contains("VirtualThread"),
        native_id: header_value(rest, "nid="),
        ..Thread::default()
    };
    for line in &lines[1..] {
        let trimmed = line.trim();
        if let Some(state) = STATE_LINE.captures(line) {
            t.state = state[1].to_string();
            t.detail = state.get(2).map_or("", |m| m.as_str()).to_string();
            continue;
        }
        if trimmed.starts_with("- ") {
            parse_lock_line(trimmed, &mut t);
            continue;
        }
        if let Some(frame) = trimmed.strip_prefix("at ")
            && t.top_frame.is_empty()
        {
            t.top_frame = frame.to_string();
        }
        if !trimmed.is_empty() {
            t.stack.push(trimmed.to_string());
        }
    }
    if t.state.is_empty() {
        t.state = threadinspect::STATE_UNKNOWN.into();
    }
    t.category = classify_wait(&t).into();
    Some(t)
}

fn parse_lock_line(line: &str, t: &mut Thread) {
    if (line.contains("parking to wait for") || line.contains("waiting on") || line.contains("waiting to lock") || line.contains("locked"))
        && let Some(start) = line.find('<')
        && let Some(end) = line[start..].find('>')
    {
        t.lock = line[start..=start + end].to_string();
    }
    if let Some(owner) = LOCK_OWNER.captures(line) {
        t.lock_owner = owner[1].to_string();
        t.lock_owner_id = owner[2].to_string();
    }
}

fn classify_wait(t: &Thread) -> &'static str {
    let detail = spectra_macos::gostrings::go_to_lower(&t.detail);
    let block = spectra_macos::gostrings::go_to_lower(&t.raw_block);
    match t.state.as_str() {
        threadinspect::STATE_RUNNABLE => WAIT_RUNNING,
        threadinspect::STATE_BLOCKED => WAIT_MONITOR,
        threadinspect::STATE_WAITING | threadinspect::STATE_TIMED_WAITING => {
            if detail.contains("sleeping") {
                WAIT_SLEEPING
            } else if detail.contains("parking") || block.contains("parking to wait for") {
                WAIT_PARK
            } else {
                WAIT_WAIT
            }
        }
        _ => WAIT_UNKNOWN,
    }
}

fn parse_deadlocks(out: &str) -> Vec<DeadlockCycle> {
    let mut cycles = Vec::new();
    let mut current: Option<DeadlockCycle> = None;
    let flush = |current: &mut Option<DeadlockCycle>, cycles: &mut Vec<DeadlockCycle>| {
        if let Some(c) = current.take()
            && c.threads.len() > 1
        {
            cycles.push(c);
        }
    };
    for line in out.split('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with(DEADLOCK_SECTION_START) {
            flush(&mut current, &mut cycles);
            current = Some(DeadlockCycle::default());
        } else if current.is_none() {
        } else if trimmed.starts_with(DEADLOCK_SECTION_END) || is_deadlock_total_line(trimmed) {
            flush(&mut current, &mut cycles);
        } else if let Some(c) = current.as_mut() {
            parse_deadlock_line(c, trimmed);
        }
    }
    flush(&mut current, &mut cycles);
    cycles
}

fn is_deadlock_total_line(line: &str) -> bool {
    line.starts_with("Found ") && (line.ends_with(" deadlock.") || line.ends_with(" deadlocks."))
}

fn parse_deadlock_line(c: &mut DeadlockCycle, line: &str) {
    if let Some(name) = parse_deadlock_thread_line(line) {
        c.threads.push(name.to_string());
        c.waits.push(DeadlockWait { thread: name.to_string(), ..DeadlockWait::default() });
        return;
    }
    let Some(w) = c.waits.last_mut() else { return };
    let lock = deadlock_lock(line);
    if !lock.is_empty() && w.lock.is_empty() {
        w.lock = lock.clone();
        c.locks.push(lock);
        return;
    }
    if let Some(m) = HELD_BY.captures(line)
        && w.held_by.is_empty()
    {
        w.held_by = m[1].to_string();
    }
}

/// A cycle entry header such as `"worker-1":`.
fn parse_deadlock_thread_line(line: &str) -> Option<&str> {
    if line.len() < 4 || !line.starts_with('"') || !line.ends_with("\":") {
        return None;
    }
    Some(&line[1..line.len() - 2])
}

/// The awaited lock in the `<addr> (a Class)` form stack frames use, so it correlates with the
/// dump.
fn deadlock_lock(line: &str) -> String {
    for re in [&*MONITOR_WAIT, &*OWNABLE_WAIT] {
        if let Some(m) = re.captures(line) {
            return format!("<{}> (a {})", &m[1], &m[2]);
        }
    }
    if line.starts_with("waiting to lock") || line.starts_with("waiting for ") {
        return line.strip_suffix(',').unwrap_or(line).to_string();
    }
    String::new()
}

/// Go's `headerValue`: the token after `key`, up to a space or tab, commas trimmed.
fn header_value(header: &str, key: &str) -> String {
    let Some(i) = header.find(key) else { return String::new() };
    let value = &header[i + key.len()..];
    let value = value.find([' ', '\t']).map_or(value, |end| &value[..end]);
    value.trim_matches(',').to_string()
}

#[cfg(test)]
mod tests;
