//! Go's `cmd/spectra/fswatch_test.go` and `fswatch_holders_test.go`.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use spectra_base::clock::{FakeClock, Sleeper};
use spectra_host::fswatch::{Entry, TreeError};

use super::*;

/// Go's `fakeWatchFS`, grown by the sleeper: `build(tick)` is the tree after `tick` polls.
struct Growing {
    tick: Mutex<i64>,
    build: Box<dyn Fn(i64) -> HashMap<String, Vec<Entry>> + Send + Sync>,
}

impl Tree for Growing {
    fn read_dir(&self, path: &str) -> Result<Vec<Entry>, TreeError> {
        let tick = *self.tick.lock().expect("tick");
        (self.build)(tick).remove(path).ok_or(TreeError { message: "no such dir".into(), not_exist: false })
    }
}

/// Each sleep is one more poll's worth of change, and moves the clock.
struct Advance {
    clock: Arc<FakeClock>,
    tree: Arc<Growing>,
}

impl Sleeper for Advance {
    fn sleep(&self, d: std::time::Duration) {
        *self.tree.tick.lock().expect("tick") += 1;
        self.clock.advance(d);
    }
}

fn epoch() -> jiff::Timestamp {
    "2026-01-01T00:00:00Z".parse().expect("epoch")
}

/// Go's `fswatchTestDeps`: `/r/log` grows by one byte on every poll.
fn log_tree() -> Growing {
    Growing {
        tick: Mutex::new(0),
        build: Box::new(|tick| [("/r".to_string(), vec![Entry { name: "log".into(), size: tick + 1, ..Entry::default() }])].into()),
    }
}

/// Go's `growingDeps`: n files growing by one byte per poll, plus a symlink `g` whose mtime
/// changes every poll.
fn growing_tree(n: usize) -> Growing {
    Growing {
        tick: Mutex::new(0),
        build: Box::new(move |tick| {
            let mut es: Vec<Entry> = (0..n).map(|i| Entry { name: format!("f{i:02}"), size: tick, ..Entry::default() }).collect();
            es.push(Entry {
                name: "g".into(),
                is_symlink: true,
                size: tick,
                mod_time: Some((epoch().as_second() + tick, 0)),
                ..Entry::default()
            });
            [("/r".to_string(), es)].into()
        }),
    }
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn run_tree(args: &[&str], tree: Growing, holders: HolderLookup<'_>, interrupt_after: Option<i64>, stdout: Option<&mut dyn Write>) -> Run {
    let clock = Arc::new(FakeClock::new(epoch()));
    let tree = Arc::new(tree);
    let interrupt: Arc<dyn crate::api::Interrupt> = match interrupt_after {
        Some(n) => Arc::new(AfterTicks { tree: Arc::clone(&tree), n }),
        None => Arc::new(crate::api::NoInterrupt),
    };
    let ctx = Ctx {
        clock: Arc::clone(&clock) as _,
        sleeper: Arc::new(Advance { clock, tree: Arc::clone(&tree) }),
        interrupt,
        tz: jiff::tz::TimeZone::UTC,
        ..Ctx::system("test")
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let code = {
        let w: &mut dyn Write = match stdout {
            Some(w) => w,
            None => &mut out,
        };
        let mut cli = Cli::new(&ctx, false, w, &mut err);
        run_with(&mut cli, &args, &Hooks { tree: tree.as_ref(), holders, ctx: &ctx })
    };
    Run { code, out: String::from_utf8(out).expect("utf8"), err: String::from_utf8(err).expect("utf8") }
}

/// Ctrl-C once the tree has changed `n` times.
struct AfterTicks {
    tree: Arc<Growing>,
    n: i64,
}

impl crate::api::Interrupt for AfterTicks {
    fn catch(&self) {}
    fn raised(&self) -> bool {
        *self.tree.tick.lock().expect("tick") >= self.n
    }
}

fn writer(_: &str, _: jiff::Timestamp) -> Result<(Vec<Holder>, bool), String> {
    Ok((vec![Holder { pid: 42, command: "writer".into(), mode: "fd w".into() }], false))
}

// Go: TestFswatchText.
#[test]
fn text() {
    let r = run_tree(&["--duration", "3s", "/r"], log_tree(), &writer, None, None);
    assert_eq!(r.code, 0, "{}", r.err);
    for want in ["modified", "/r/log", "3 events", "held by pid 42 writer", "polling misses files"] {
        assert!(r.out.contains(want), "{want}: {}", r.out);
    }
}

// Go: TestFswatchFlagsAfterPath.
#[test]
fn flags_after_path() {
    let r = run_tree(&["/r", "--duration", "2s", "--json"], log_tree(), &writer, None, None);
    assert_eq!(r.code, 0, "{}", r.err);
    let v: serde_json::Value = serde_json::from_str(&r.out).expect("json");
    assert_eq!(
        (v["root"].as_str(), v["duration_ms"].as_i64(), v["interval_ms"].as_i64(), v["polls"].as_i64()),
        (Some("/r"), Some(2000), Some(1000), Some(2))
    );
    assert_eq!((v["events"].as_array().map(Vec::len), v["summary"]["total_events"].as_i64()), (Some(2), Some(2)));
    assert!(!v["limitations"].as_array().expect("limitations").is_empty());
}

// Go: TestFswatchCancelPrintsSummary.
#[test]
fn cancel_prints_summary() {
    let r = run_tree(&["--json", "/r"], log_tree(), &writer, Some(2), None);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("\"duration_ms\": 2000"), "{}", r.out);
    assert!(r.out.contains("holder lookup skipped: context canceled"), "{}", r.out);
}

struct FailWriter;

impl Write for FailWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("boom"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Go: TestFswatchWriteError, TestFswatchUnreadableRoot.
#[test]
fn write_error_and_unreadable_root() {
    let r = run_tree(&["--duration", "2s", "/r"], log_tree(), &writer, None, Some(&mut FailWriter));
    assert_eq!((r.code, r.err.as_str()), (1, "fswatch: write output: boom\n"));
    let r = run_tree(&["/missing"], log_tree(), &writer, None, None);
    assert_eq!((r.code, r.err.as_str()), (1, "fswatch: no such dir\n"));
}

// Go: TestFswatchUsageErrors.
#[test]
fn usage_errors() {
    for args in [
        &[][..],
        &["/r", "/s"],
        &["--duration", "0s", "/r"],
        &["--interval", "-1s", "/r"],
        &["--top", "0", "/r"],
        &["--max-entries", "0", "/r"],
        &["--duration", "1s", "--interval", "2s", "/r"],
        &["--bogus", "/r"],
        &["--holders-timeout", "-1s", "/r"],
    ] {
        assert_eq!(run_tree(args, log_tree(), &writer, None, None).code, 2, "{args:?}");
    }
}

// Go: TestFswatchHolderLookupSkipsSymlinksAndCapsAtFive.
#[test]
fn holder_lookup_skips_symlinks_and_caps_at_five() {
    let seen = RefCell::new(Vec::new());
    let lookup = |p: &str, _| {
        seen.borrow_mut().push(p.to_string());
        Ok((Vec::new(), false))
    };
    let r = run_tree(&["--duration", "2s", "--top", "20", "/r"], growing_tree(8), &lookup, None, None);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(seen.borrow().len(), 5, "{:?}", seen.borrow());
    assert!(seen.borrow().iter().all(|p| !p.ends_with("/g")));
    assert!(r.out.contains("symlink"), "{}", r.out);
}

// Go: TestFswatchHoldersTimeoutIsReportedIncomplete, TestFswatchHolderLookupIgnoringContextDoesNotBlock.
#[test]
fn holders_timeout_is_reported_incomplete() {
    let calls = Cell::new(0);
    // A lookup that outlives the deadline: the rest are skipped.
    let slow = |_: &str, end: jiff::Timestamp| {
        calls.set(calls.get() + 1);
        Err(format!("owner lookup: lsof: timed out at {end}"))
    };
    let r = run_tree(&["--duration", "2s", "--holders-timeout", "30ms", "--json", "/r"], growing_tree(2), &slow, None, None);
    assert_eq!(r.code, 0);
    assert!(r.out.contains("\"holders_incomplete\": true") && r.out.contains("\"kind\": \"file\""), "{}", r.out);
    let incomplete = |_: &str, _| Ok((Vec::new(), true));
    let r = run_tree(&["--duration", "2s", "/r"], growing_tree(1), &incomplete, None, None);
    assert!(r.out.contains("Holders may be incomplete"), "{}", r.out);
}

// Go: TestFswatchHoldersTimeoutZeroDisablesLookup.
#[test]
fn holders_timeout_zero_disables_lookup() {
    let calls = Cell::new(0);
    let lookup = |_: &str, _| {
        calls.set(calls.get() + 1);
        Ok((Vec::new(), false))
    };
    let r = run_tree(&["--duration", "2s", "--holders-timeout", "0", "/r"], growing_tree(2), &lookup, None, None);
    assert_eq!(r.code, 0);
    assert_eq!(calls.get(), 0);
    assert!(!r.out.contains("incomplete"), "{}", r.out);
}

#[test]
fn event_line_format() {
    let t =
        GoTime { instant: "2026-11-23T10:00:01.5Z".parse().expect("t"), offset: jiff::tz::Offset::from_seconds(-21600).expect("offset") };
    let e = Event { kind: "modified", entry_kind: "file", path: "/r/a".into(), time: t, size: 42 };
    assert_eq!(format_event(&e), "04:00:01.500  modified file            42 B  /r/a");
}
