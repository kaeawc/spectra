//! Spectra's daemon: one long-lived connection to its socket through the daemon crate's typed
//! client ([`spectra_daemon::Client`]), so a reading the daemon already holds costs a message
//! instead of a new `spectra` process. The framing and the decoding of answers are the client's;
//! this module only decides which calls go to the daemon and what its answers mean.
//!
//! Every Spectra call still goes through [`crate::run::run_until`]; it asks [`answer`] first,
//! and [`route`] decides, in one table, whether the daemon answers that call or the CLI runs.
//! The Machine page's readings, a page's Logs, the Startup page's services and the Overview's
//! "Right now" ask through [`crate::run::ask_daemon`] instead: when the daemon doesn't answer
//! one, the command layer reads it in-process rather than the CLI.
//! Each entry applies only while `daemon.status` lists its method, so a newer daemon's methods
//! switch on by themselves.
//!
//! The connection is made, and remade after the daemon restarts, on a thread of its own: no call
//! waits on another call's reconnect, a call the daemon won't answer never waits at all, and one
//! it would answer waits at most half its deadline for the connection before the CLI runs it.
//! Host samples and alert events come on a second connection, through
//! [`WatchClient::subscribe`], for as long as the first one is kept.
//!
//! A generic `exec` method (with `exec.cancel`) that runs any CLI interface inside the daemon
//! would plug in at [`route`]: a call [`TABLE`] doesn't name would go to it once the daemon lists
//! it, mapping its answer's stdout, stderr and exit code onto [`crate::run::Output`]. No daemon
//! lists it yet, so those calls run the CLI.

use std::cell::Cell;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use spectra_base::env::{Env, SystemEnv};
use spectra_base::gojson;
use spectra_base::hostos::Kind;
use spectra_daemon::client::{CallError, Client, check_version, is_unavailable};
use spectra_daemon::hostwatch::{Alert, Sample};
use spectra_daemon::protocol::{
    CODE_INVALID_PARAMS, CODE_METHOD_NOT_FOUND, METHOD_STATUS, StatusResult,
};
use spectra_daemon::stop::Stop;
use spectra_daemon::watchclient::{self, WatchClient};
use spectra_host::classify::Role;
use spectra_host::process::Info;

/// Pushes `watch.sample` (and `alerts.event`) notifications on the connection that asked.
const SUBSCRIBE: &str = "alerts.subscribe";
/// The process list from the daemon's short-lived shared snapshot: `{sampled_at, processes}`,
/// the rows `spectra process --json` prints; asked with `classify: true` for the `--classify`
/// fields, which a daemon without that leaves out (or refuses as invalid params), and with
/// `refresh: true` for one taken now rather than the snapshot.
const PROCESS_LIST: &str = "process.list";
/// Every JVM, as `spectra jvm --json` prints them.
const JVM_LIST: &str = "jvm.list";
/// The host sample: load, CPUs, memory pressure.
const WATCH: &str = "watch.current";
/// The Machine page's readings, in the CLI's `--json` shape.
const MEMORY: &str = "memory.current";
const THERMAL: &str = "thermal.current";
const POWER: &str = "power.current";
const NETWORK: &str = "network.current";
const WHATSWRONG: &str = "whatswrong.current";
/// The alert history: `[alert]`, asked with `{state, limit}`, as `spectra alerts --json` prints.
const ALERTS_LIST: &str = "alerts.list";
/// Acknowledges one alert, `{id}`, and answers it. A write: it only ever runs for an explicit
/// press, and an answer to it that isn't a plain success is never retried through the CLI.
const ALERTS_ACK: &str = "alerts.ack";
/// `spectra logs --json`'s bounded query, asked with `{process, level, last_ms, top}`.
const LOGS: &str = "logs.query";
/// `spectra services --json`'s launchd jobs, asked with `{domain}`.
const SERVICES: &str = "services.list";
/// JSON-RPC's "method not found" and "invalid params": the daemon can't take the call at all,
/// so its route is dropped until the next connection. Any other error is this call's alone.
const NOT_FOUND: i64 = CODE_METHOD_NOT_FOUND;
const INVALID_PARAMS: i64 = CODE_INVALID_PARAMS;
/// A pushed host sample younger than this answers a load reading without asking.
const FRESH: Duration = Duration::from_secs(20);
/// How often a waiting call looks at its cancel flag.
const CHECK: Duration = Duration::from_millis(50);
/// How long after a subscription ends it's taken again: from the first, doubling to the second.
/// One that lasted the second resets it.
const RESUBSCRIBE: (Duration, Duration) = (Duration::from_millis(250), Duration::from_secs(30));

/// How long connecting may take.
#[derive(Clone, Copy, Debug)]
struct Timing {
    /// For the connection to say which methods it has.
    hello: Duration,
    /// After the daemon couldn't be reached, how long calls go to the CLI before it's tried again.
    retry: Duration,
    /// For the socket to appear after `spectra daemon start`.
    start_wait: Duration,
}

const TIMING: Timing = Timing {
    hello: Duration::from_secs(3),
    retry: Duration::from_secs(30),
    start_wait: Duration::from_secs(5),
};

#[derive(Clone, Debug, PartialEq)]
pub enum Error {
    /// No daemon to talk to: the socket is missing or refused, it was tried too recently, or it
    /// has nothing to say yet.
    Unavailable(String),
    /// The daemon answered with a JSON-RPC error.
    Rpc {
        code: i64,
        message: String,
    },
    /// The connection dropped before the answer came.
    Disconnected,
    /// The connection had gone before the call was sent: nothing reached the daemon.
    Gone,
    Timeout,
    Cancelled,
    /// The answer wasn't the shape the call expects.
    Shape(String),
    /// The daemon answered but couldn't do all of it, and said why (it couldn't classify the
    /// processes this time): a failed reading, not a reason to stop asking it.
    Warned(String),
}

impl Error {
    /// What went wrong, in words.
    pub fn why(&self) -> String {
        match self {
            Error::Unavailable(why) | Error::Shape(why) | Error::Warned(why) => why.clone(),
            Error::Rpc { code, message } => format!("{message} ({code})"),
            Error::Disconnected | Error::Gone => "the connection dropped".into(),
            Error::Timeout => "it didn't answer in time".into(),
            Error::Cancelled => "stopped".into(),
        }
    }
}

impl From<CallError> for Error {
    fn from(e: CallError) -> Error {
        match e {
            CallError::Rpc(e) => Error::Rpc {
                code: e.code,
                message: e.message,
            },
            CallError::Closed | CallError::Send(_) => Error::Disconnected,
            CallError::Timeout => Error::Timeout,
            CallError::Decode(why) => Error::Shape(why),
        }
    }
}

/// The last host sample the daemon pushed, and when it came.
type Pushed = Arc<Mutex<Option<(Instant, Sample)>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The subscription's own connection: host samples and alert events, until it's stopped.
struct Subscription {
    stop: Stop,
    /// The subscription's connection now; it's dialled again whenever the subscription ends.
    watch: Arc<Mutex<Option<Arc<WatchClient>>>>,
}

impl Subscription {
    fn close(&self) {
        self.stop.stop();
        if let Some(w) = lock(&self.watch).take() {
            w.close();
        }
    }
}

/// One open connection, and the subscription that lives as long as it. Dropping the last handle
/// closes both, so the client's threads end with them.
struct Conn {
    client: Client,
    /// Replies heard so far, to tell a daemon that went silent from one slow at one call.
    heard: AtomicU64,
    sub: Option<Subscription>,
}

impl Conn {
    /// Ends the connection now: every call still waiting on it fails.
    fn close(&self) {
        self.client.close();
        if let Some(s) = &self.sub {
            s.close();
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.close();
    }
}

/// The connection's state, changed only briefly under its lock; connecting happens outside it.
#[derive(Default)]
struct Link {
    conn: Option<Arc<Conn>>,
    /// A connection is being made on its own thread.
    connecting: bool,
    /// When the last attempt failed.
    failed_at: Option<Instant>,
    /// Whether an attempt has finished, so the methods the daemon lists are known.
    tried: bool,
}

/// The connection as a call finds it.
enum Ready {
    Conn(Arc<Conn>),
    /// Being made; `tried` once an earlier attempt finished, so the methods are known.
    Pending {
        tried: bool,
    },
    /// Unreachable, and not tried again yet.
    Down,
}

struct Shared {
    socket: PathBuf,
    /// Starts the daemon when its socket is missing; tried once per run.
    start: Box<dyn Fn() + Send + Sync>,
    started: AtomicBool,
    timing: Timing,
    link: Mutex<Link>,
    /// Told when a connection attempt ends.
    changed: Condvar,
    /// The methods the daemon listed when last connected: read without waiting on a connection.
    methods: Mutex<HashSet<String>>,
    sample: Pushed,
}

impl Shared {
    /// Makes a connection, on the connecting thread, and says how it went.
    fn reconnect(&self) {
        let r = self.open();
        let mut l = lock(&self.link);
        match r {
            Ok((conn, methods)) => {
                *lock(&self.methods) = methods;
                l.conn = Some(Arc::new(conn));
                l.failed_at = None;
            }
            Err(_) => {
                lock(&self.methods).clear();
                l.failed_at = Some(Instant::now());
            }
        }
        l.tried = true;
        l.connecting = false;
        drop(l);
        self.changed.notify_all();
    }

    fn socket(&self) -> Result<&str, Error> {
        self.socket
            .to_str()
            .ok_or_else(|| Error::Unavailable(format!("{}: not UTF-8", self.socket.display())))
    }

    /// Dials (starting the daemon once if its socket is missing), asks which methods it has, and
    /// subscribes to the host samples it pushes. Any failure drops the connection, which closes
    /// it and so ends the client's threads.
    fn open(&self) -> Result<(Conn, HashSet<String>), Error> {
        if !self.socket.exists() && !self.started.swap(true, Ordering::SeqCst) {
            (self.start)();
            let since = Instant::now();
            while !self.socket.exists() && since.elapsed() < self.timing.start_wait {
                std::thread::sleep(CHECK);
            }
        }
        let client = Client::dial(self.socket()?).map_err(Error::Unavailable)?;
        let status = client.status(self.timing.hello)?;
        // A daemon speaking another protocol can't be asked anything; the desktop isn't released
        // in step with the daemon, so its release version isn't compared.
        check_version(&status, "").map_err(Error::Unavailable)?;
        let methods: HashSet<String> = status.methods.into_iter().collect();
        // Without the subscription the load reading asks instead of reading pushes.
        let sub = if methods.contains(SUBSCRIBE) {
            self.subscribe()
        } else {
            None
        };
        let conn = Conn {
            client,
            heard: AtomicU64::new(0),
            sub,
        };
        Ok((conn, methods))
    }

    /// Takes the subscription on a connection of its own, on a thread that keeps the last host
    /// sample pushed. The typed client gives a subscription up when the daemon is slow to answer
    /// its probe or pushes a sample it can't read; while the main connection lives it's taken
    /// again, backing off, and it ends only when it's closed.
    fn subscribe(&self) -> Option<Subscription> {
        let socket = self.socket().ok()?.to_owned();
        let (stop, watch) = (Stop::new(), Arc::new(Mutex::new(None)));
        let (s, current, pushed) = (stop.clone(), Arc::clone(&watch), Arc::clone(&self.sample));
        std::thread::Builder::new()
            .name("spectra-daemon-subscription".into())
            .spawn(move || {
                let mut backoff = RESUBSCRIBE.0;
                while !s.is_stopped() {
                    if let Ok(c) = Client::dial(&socket) {
                        let w = Arc::new(WatchClient::new(c));
                        *lock(&current) = Some(Arc::clone(&w));
                        // Closed while dialling: `close` took the earlier one, or none.
                        if s.is_stopped() {
                            w.close();
                            break;
                        }
                        let began = Instant::now();
                        // Alert events need nothing here yet: the alerts page reads
                        // `alerts.list`.
                        let _ = w.subscribe(
                            &s,
                            true,
                            |_| {},
                            |sample| *lock(&pushed) = Some((Instant::now(), sample)),
                        );
                        w.close();
                        if began.elapsed() >= RESUBSCRIBE.1 {
                            backoff = RESUBSCRIBE.0;
                        }
                    }
                    if s.wait_timeout(backoff) {
                        break;
                    }
                    backoff = (backoff * 2).min(RESUBSCRIBE.1);
                }
            })
            .ok()?;
        Some(Subscription { stop, watch })
    }
}

/// A CLI call the daemon can answer, and how.
pub struct Entry {
    /// The CLI call's leading words.
    pub cli: &'static [&'static str],
    /// The daemon method that has to be listed for this entry to apply.
    pub method: &'static str,
    /// Answers the call with what the CLI would have printed.
    answer: fn(&Daemon, &[&str], Duration, &AtomicBool) -> Result<String, Error>,
}

/// The one table of which CLI calls the daemon answers instead of a new process.
pub static TABLE: &[Entry] = &[
    // The main process feed, from the daemon's shared snapshot, asked for on the feed's cadence.
    Entry {
        cli: &["process", "-json", "--classify"],
        method: PROCESS_LIST,
        answer: processes,
    },
    // Every JVM, from the daemon's cached list (a reading runs a JDK tool per JVM).
    Entry {
        cli: &["jvm", "-json"],
        method: "jvm.list",
        answer: jvms,
    },
    // `spectra load` lists every process for a load average the host sample already holds.
    Entry {
        cli: &["load"],
        method: WATCH,
        answer: load,
    },
    // The Machine page's readings, each the same JSON the CLI's `--json` prints. One the daemon
    // doesn't answer is read in-process, never by the CLI.
    Entry {
        cli: &["memory", "--json"],
        method: MEMORY,
        answer: memory,
    },
    Entry {
        cli: &["thermal", "--json"],
        method: THERMAL,
        answer: thermal,
    },
    Entry {
        cli: &["power", "--json"],
        method: POWER,
        answer: power,
    },
    Entry {
        cli: &["network", "--json"],
        method: NETWORK,
        answer: network,
    },
    // The Overview's "Right now", from the daemon's cached look (stale by at most minutes). One
    // the daemon doesn't answer is read in-process, never by the CLI.
    Entry {
        cli: &["whatswrong", "--json"],
        method: WHATSWRONG,
        answer: whatswrong,
    },
    // The Memory and alerts page: the alert history, and acknowledging one alert (a write).
    Entry {
        cli: &["alerts", "--json"],
        method: ALERTS_LIST,
        answer: alert_list,
    },
    Entry {
        cli: &["alerts", "ack"],
        method: ALERTS_ACK,
        answer: alert_ack,
    },
    // A page's Logs and the Startup page's background services, each the JSON the CLI prints.
    // One the daemon doesn't answer is read in-process, never by the CLI.
    Entry {
        cli: &["logs", "--json"],
        method: LOGS,
        answer: logs,
    },
    Entry {
        cli: &["services", "--json"],
        method: SERVICES,
        answer: services,
    },
];

/// The daemon's own management, which always runs the CLI.
fn management(args: &[&str]) -> bool {
    matches!(args.first(), None | Some(&"daemon") | Some(&"capabilities"))
}

/// The entry that answers `args`, given the methods the daemon lists; `None` runs the CLI.
pub fn route(args: &[&str], methods: &HashSet<String>) -> Option<&'static Entry> {
    if management(args) {
        return None;
    }
    TABLE
        .iter()
        .find(|e| args.starts_with(e.cli) && methods.contains(e.method))
}

thread_local! {
    /// Set while this thread's process list should be taken now rather than from the snapshot.
    static FRESH_LIST: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with any process list it asks the daemon for taken now, not from the shared
/// snapshot: after a Quit or Kill, so the ended process goes from the list at once.
pub fn fresh<T>(f: impl FnOnce() -> T) -> T {
    FRESH_LIST.with(|c| c.set(true));
    let r = f();
    FRESH_LIST.with(|c| c.set(false));
    r
}

pub struct Daemon {
    s: Arc<Shared>,
}

/// What a call's outcome means for the call and for its route.
#[derive(Debug, PartialEq)]
enum Settled {
    /// This is the call's answer.
    Answer(Result<String, Error>),
    /// The CLI runs it.
    Cli,
    /// The daemon can't take this call the CLI's way: the CLI runs it, and the route is dropped
    /// until the next connection.
    Unroute,
    /// The connection had gone: ask again on a new one.
    Retry,
}

/// What `r`, an answer to `method`, settles. `retried` once the call was asked again already.
fn settle(method: &str, r: Result<String, Error>, retried: bool) -> Settled {
    match r {
        Ok(s) => Settled::Answer(Ok(s)),
        Err(e @ (Error::Cancelled | Error::Timeout | Error::Warned(_))) => Settled::Answer(Err(e)),
        // A daemon that restarted since the last call: a read is asked again on the new
        // connection. A write the daemon may have taken is never sent twice.
        Err(Error::Disconnected) if !retried && method != ALERTS_ACK => Settled::Retry,
        // Nothing was sent, so even a write is asked again on the new connection.
        Err(Error::Gone) if !retried => Settled::Retry,
        Err(e) if method == ALERTS_ACK && !matches!(e, Error::Unavailable(_)) => {
            Settled::Answer(Err(e))
        }
        // A daemon that lists the method but can't take this call the CLI's way (an older one
        // that doesn't classify processes) isn't asked again until it reconnects: the CLI runs
        // instead of a wasted round trip every reading.
        Err(
            Error::Shape(_)
            | Error::Rpc {
                code: NOT_FOUND | INVALID_PARAMS,
                ..
            },
        ) => Settled::Unroute,
        // The connection went away before the call was sent: no daemon to ask, so the CLI.
        Err(Error::Unavailable(_)) => Settled::Cli,
        // Anything else (its own collection timing out on a busy Mac, a dropped connection) is a
        // failed reading from a daemon that has the method: it's asked again next time, and no
        // process is started for it.
        Err(e) => Settled::Answer(Err(e)),
    }
}

impl Daemon {
    pub fn new(socket: PathBuf, start: Box<dyn Fn() + Send + Sync>) -> Daemon {
        Daemon::with_timing(socket, start, TIMING)
    }

    fn with_timing(socket: PathBuf, start: Box<dyn Fn() + Send + Sync>, timing: Timing) -> Daemon {
        Daemon {
            s: Arc::new(Shared {
                socket,
                start,
                started: AtomicBool::new(false),
                timing,
                link: Mutex::default(),
                changed: Condvar::new(),
                methods: Mutex::default(),
                sample: Arc::default(),
            }),
        }
    }

    /// The connection as it is now, without waiting for one: starts connecting on its own thread
    /// when there's no connection, none is being made, and the last attempt wasn't too recent.
    /// `since` is when the asking call began; an attempt that failed after it is down for it.
    fn link(&self, since: Instant) -> Ready {
        let mut l = lock(&self.s.link);
        if let Some(c) = l.conn.as_ref() {
            return Ready::Conn(Arc::clone(c));
        }
        if l.connecting {
            return Ready::Pending { tried: l.tried };
        }
        if l.failed_at
            .is_some_and(|at| at >= since || at.elapsed() < self.s.timing.retry)
        {
            return Ready::Down;
        }
        l.connecting = true;
        let tried = l.tried;
        drop(l);
        let s = Arc::clone(&self.s);
        let spawned = std::thread::Builder::new()
            .name("spectra-daemon-connect".into())
            .spawn(move || s.reconnect());
        if spawned.is_err() {
            let mut l = lock(&self.s.link);
            l.connecting = false;
            l.failed_at = Some(Instant::now());
            l.tried = true;
            return Ready::Down;
        }
        Ready::Pending { tried }
    }

    /// Waits up to `limit` for a connection attempt to end.
    fn wait_change(&self, limit: Duration) {
        let l = lock(&self.s.link);
        if l.connecting {
            let _ = self.s.changed.wait_timeout(l, limit);
        }
    }

    /// Drops `conn` if it's still the live one, so the next call reconnects.
    fn forget(&self, conn: &Arc<Conn>) {
        let mut l = lock(&self.s.link);
        if l.conn.as_ref().is_some_and(|c| Arc::ptr_eq(c, conn)) {
            l.conn = None;
        }
        drop(l);
        conn.close();
    }

    #[cfg(test)]
    fn has(&self, method: &str) -> bool {
        lock(&self.s.methods).contains(method)
    }

    /// The last host sample the daemon pushed, if it's fresh and holds a reading.
    fn pushed_sample(&self) -> Option<Sample> {
        let s = lock(&self.s.sample);
        s.as_ref()
            .filter(|(at, v)| at.elapsed() < FRESH && taken(v))
            .map(|(_, v)| v.clone())
    }

    /// Calls `method` with `params` (none when `None`) on the live connection and decodes its
    /// result as `T`; never waits for a connection to be made. The typed client's call runs on a
    /// thread of its own, so this one can stop waiting the moment `cancel` is raised.
    fn call<P, T>(
        &self,
        method: &'static str,
        params: Option<P>,
        deadline: Duration,
        cancel: &AtomicBool,
    ) -> Result<T, Error>
    where
        P: Serialize + Send + 'static,
        T: DeserializeOwned + Default + Send + 'static,
    {
        let start = Instant::now();
        let Ready::Conn(conn) = self.link(start) else {
            return Err(Error::Unavailable("not connected to the daemon".into()));
        };
        let heard = conn.heard.load(Ordering::SeqCst);
        let (tx, rx) = channel();
        let c = Arc::clone(&conn);
        std::thread::Builder::new()
            .name("spectra-daemon-call".into())
            .spawn(move || {
                let r = c.client.call::<P, T>(method, params.as_ref(), deadline);
                if matches!(r, Ok(_) | Err(CallError::Rpc(_) | CallError::Decode(_))) {
                    c.heard.fetch_add(1, Ordering::SeqCst);
                }
                let _ = tx.send(r);
            })
            .map_err(|e| Error::Unavailable(e.to_string()))?;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let left = deadline.saturating_sub(start.elapsed());
            let r = if left.is_zero() {
                Err(CallError::Timeout)
            } else {
                match rx.recv_timeout(left.min(CHECK)) {
                    Ok(r) => r,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => Err(CallError::Closed),
                }
            };
            return r.map_err(|e| {
                // A daemon that has said nothing at all since is hung, and one whose connection
                // is gone can't answer: either is dropped, so the next call reconnects. One
                // still answering other calls is only slow at this one.
                let hung =
                    matches!(e, CallError::Timeout) && conn.heard.load(Ordering::SeqCst) == heard;
                if hung || is_unavailable(&e) {
                    self.forget(&conn);
                }
                Error::from(e)
            });
        }
    }

    /// Answers `args` from the daemon when [`route`] sends it there. `None` runs the CLI: the
    /// table doesn't name the call, the daemon is unreachable or still connecting after half the
    /// deadline, or it doesn't know the call (an older daemon). Any other failure of a listed
    /// method is a failed reading, never a CLI run.
    pub fn answer(
        &self,
        args: &[&str],
        deadline: Duration,
        cancel: &AtomicBool,
    ) -> Option<Result<String, Error>> {
        // A call no daemon method could ever answer runs the CLI at once, even while the first
        // connection is still being made.
        if management(args) || !TABLE.iter().any(|e| args.starts_with(e.cli)) {
            return None;
        }
        let start = Instant::now();
        // The CLI keeps at least the other half if the connection doesn't come.
        let patience = deadline / 2;
        let mut retried = false;
        loop {
            let entry = loop {
                let ready = self.link(start);
                let entry = route(args, &lock(&self.s.methods));
                match ready {
                    Ready::Conn(_) => break entry?,
                    Ready::Down => return None,
                    // The methods are known from the last connection: one it won't answer runs
                    // the CLI without waiting.
                    Ready::Pending { tried: true } if entry.is_none() => return None,
                    Ready::Pending { .. } => {
                        if cancel.load(Ordering::Relaxed) {
                            return Some(Err(Error::Cancelled));
                        }
                        let waited = start.elapsed();
                        if waited >= patience {
                            return None;
                        }
                        self.wait_change((patience - waited).min(CHECK));
                    }
                }
            };
            let left = deadline.saturating_sub(start.elapsed());
            match settle(
                entry.method,
                (entry.answer)(self, args, left, cancel),
                retried,
            ) {
                Settled::Answer(r) => return Some(r),
                Settled::Cli => return None,
                Settled::Unroute => {
                    lock(&self.s.methods).remove(entry.method);
                    return None;
                }
                Settled::Retry => retried = true,
            }
        }
    }
}

/// An answer passed on as the daemon sent it: each of these methods answers exactly the JSON the
/// matching `spectra <command> --json` prints. `None` is no result, or a `null` one.
#[derive(Default, Deserialize)]
#[serde(transparent)]
struct Passed(Option<Box<RawValue>>);

impl Passed {
    /// The answer, when it's a JSON object.
    fn object(self) -> Option<String> {
        self.0
            .filter(|r| r.get().starts_with('{'))
            .map(|r| r.get().to_owned())
    }

    /// The answer, when it's a list; no result is an empty one.
    fn list(self) -> Option<String> {
        match self.0 {
            None => Some("[]".into()),
            Some(r) => r.get().starts_with('[').then(|| r.get().to_owned()),
        }
    }
}

/// No parameters: `{}`.
#[derive(Serialize)]
struct NoParams {}

/// `value` as Go's `json.Marshal` writes it: the bytes the CLI prints.
fn encode<T: Serialize + ?Sized>(value: &T) -> Result<String, Error> {
    gojson::to_vec(value)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| Error::Shape("couldn't write the daemon's answer".into()))
}

/// `process.list`'s answer: the rows, and why classification failed when it did.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Listed {
    processes: Option<Vec<Info>>,
    warning: String,
}

/// The rows as the CLI prints them. Rows without a role weren't classified, which the process
/// feed needs: the error carries the daemon's `warning` when it said why, and is `None` for a
/// daemon that doesn't classify at all.
fn process_rows(listed: Listed) -> Result<String, Option<String>> {
    let rows = listed.processes.ok_or(None)?;
    if rows.iter().all(|r| r.role == Role::Unset) {
        return Err(Some(listed.warning).filter(|w| !w.is_empty()));
    }
    encode(&rows).map_err(|e| Some(e.why()))
}

/// `process.list`'s parameters.
#[derive(Serialize)]
struct ListParams {
    classify: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    refresh: bool,
}

/// The main process feed: `spectra process -json --classify`'s rows, from the daemon's shared
/// snapshot, or taken now inside [`fresh`].
fn processes(
    d: &Daemon,
    _: &[&str],
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    let start = Instant::now();
    let fresh = FRESH_LIST.with(Cell::get);
    let params = |refresh| {
        Some(ListParams {
            classify: true,
            refresh,
        })
    };
    let listed: Listed = match d.call(PROCESS_LIST, params(fresh), deadline, cancel) {
        // A daemon that doesn't take `refresh` gives its snapshot instead.
        Err(Error::Rpc {
            code: INVALID_PARAMS,
            ..
        }) if fresh => d.call(
            PROCESS_LIST,
            params(false),
            deadline.saturating_sub(start.elapsed()),
            cancel,
        )?,
        r => r?,
    };
    process_rows(listed).map_err(|warning| match warning {
        Some(why) => Error::Warned(why),
        None => Error::Shape("process.list had no classified processes".into()),
    })
}

/// `spectra jvm -json`'s list.
fn jvms(d: &Daemon, _: &[&str], deadline: Duration, cancel: &AtomicBool) -> Result<String, Error> {
    d.call::<_, Passed>(JVM_LIST, Some(NoParams {}), deadline, cancel)?
        .list()
        .ok_or_else(|| Error::Shape("jvm.list had no list".into()))
}

/// Whether a host sample holds a reading: until the daemon takes its first, a few seconds after
/// it starts, `watch.current` answers zeros (no CPUs, a zero time).
fn taken(s: &Sample) -> bool {
    s.ncpu > 0 && !s.at.is_zero()
}

/// `watch.current`'s answer; its active alerts aren't read here.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Current {
    sample: Option<Sample>,
}

/// The host sample: the last one pushed, else asked for. One not taken yet is unavailable, so
/// the CLI reads this one and the daemon is asked again next time.
fn sample(d: &Daemon, deadline: Duration, cancel: &AtomicBool) -> Result<Sample, Error> {
    if let Some(s) = d.pushed_sample() {
        return Ok(s);
    }
    match d.call::<(), Current>(WATCH, None, deadline, cancel)?.sample {
        Some(s) if taken(&s) => Ok(s),
        Some(_) => Err(Error::Unavailable(
            "the daemon hasn't taken a host sample yet".into(),
        )),
        None => Err(Error::Shape("watch.current had no sample".into())),
    }
}

/// `spectra load --json`'s numbers, from the host sample.
fn load(d: &Daemon, _: &[&str], deadline: Duration, cancel: &AtomicBool) -> Result<String, Error> {
    #[derive(Serialize)]
    struct Load {
        load1: f64,
        cpus: i64,
    }
    let s = sample(d, deadline, cancel)?;
    encode(&Load {
        load1: s.load1,
        cpus: s.ncpu,
    })
}

/// A reading the daemon answers in the CLI's `--json` shape, passed on as it came.
fn reading(
    d: &Daemon,
    method: &'static str,
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    d.call::<_, Passed>(method, Some(NoParams {}), deadline, cancel)?
        .object()
        .ok_or_else(|| Error::Shape(format!("{method} had no reading")))
}

/// `spectra memory --json`.
fn memory(
    d: &Daemon,
    _: &[&str],
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    reading(d, MEMORY, deadline, cancel)
}

/// `spectra thermal --json`.
fn thermal(
    d: &Daemon,
    _: &[&str],
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    reading(d, THERMAL, deadline, cancel)
}

/// `spectra power --json`.
fn power(d: &Daemon, _: &[&str], deadline: Duration, cancel: &AtomicBool) -> Result<String, Error> {
    reading(d, POWER, deadline, cancel)
}

/// `spectra network --json`.
fn network(
    d: &Daemon,
    _: &[&str],
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    reading(d, NETWORK, deadline, cancel)
}

/// `spectra whatswrong --json`.
fn whatswrong(
    d: &Daemon,
    _: &[&str],
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    reading(d, WHATSWRONG, deadline, cancel)
}

/// The value after `flag` in `args`.
fn flag_value<'a>(args: &[&'a str], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| *a == flag)
        .and_then(|i| args.get(i + 1))
        .copied()
}

/// `spectra alerts --json [--state S] [--limit N]`: the alert history.
fn alert_list(
    d: &Daemon,
    args: &[&str],
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    #[derive(Serialize)]
    struct Params {
        state: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    }
    let params = Params {
        state: flag_value(args, "--state").unwrap_or("firing").to_owned(),
        limit: flag_value(args, "--limit").and_then(|n| n.parse().ok()),
    };
    let alerts: Option<Vec<Alert>> = d.call(ALERTS_LIST, Some(params), deadline, cancel)?;
    encode(&alerts.unwrap_or_default())
}

/// `spectra alerts ack <id> --json`: the acknowledged alert.
fn alert_ack(
    d: &Daemon,
    args: &[&str],
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    #[derive(Serialize)]
    struct Params {
        id: String,
    }
    let id = args
        .get(2)
        .filter(|id| !id.starts_with('-'))
        .ok_or_else(|| Error::Shape("alerts ack had no id".into()))?;
    let params = Params {
        id: (*id).to_owned(),
    };
    // A write goes only on a connection known to be there. The typed client doesn't say when
    // its connection has closed (after the daemon restarted, say), so a read asks first: one
    // that finds it gone is retried on a new connection, before anything was sent.
    let start = Instant::now();
    d.call::<(), StatusResult>(METHOD_STATUS, None, deadline / 2, cancel)
        .map_err(|e| match e {
            Error::Disconnected => Error::Gone,
            e => e,
        })?;
    let left = deadline.saturating_sub(start.elapsed());
    let acked: Option<Alert> = d.call(ALERTS_ACK, Some(params), left, cancel)?;
    encode(&acked.ok_or_else(|| Error::Shape("alerts.ack had no alert".into()))?)
}

/// `spectra logs --json --process P --last D [--level L] --top N`: the query's result.
fn logs(
    d: &Daemon,
    args: &[&str],
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    #[derive(Serialize)]
    struct Params {
        #[serde(skip_serializing_if = "Option::is_none")]
        process: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        level: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        last_ms: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        top: Option<u32>,
    }
    let last_ms = flag_value(args, "--last")
        .map(|last| {
            spectra_cli::flags::goconv::parse_duration(last)
                .map(|d| d.0 / 1_000_000)
                .map_err(|e| Error::Shape(format!("logs --last: {e}")))
        })
        .transpose()?;
    let params = Params {
        process: flag_value(args, "--process").map(str::to_owned),
        level: flag_value(args, "--level").map(str::to_owned),
        last_ms,
        top: flag_value(args, "--top").and_then(|n| n.parse().ok()),
    };
    d.call::<_, Passed>(LOGS, Some(params), deadline, cancel)?
        .object()
        .ok_or_else(|| Error::Shape("logs.query had no result".into()))
}

/// `spectra services --json [--domain D]`: the launchd jobs.
fn services(
    d: &Daemon,
    args: &[&str],
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<String, Error> {
    #[derive(Serialize)]
    struct Params {
        domain: String,
    }
    let params = Params {
        domain: flag_value(args, "--domain").unwrap_or("system").to_owned(),
    };
    d.call::<_, Passed>(SERVICES, Some(params), deadline, cancel)?
        .object()
        .ok_or_else(|| Error::Shape("services.list had no jobs".into()))
}

fn bin() -> String {
    std::env::var("SPECTRA_BIN").unwrap_or_else(|_| "spectra".into())
}

/// Where the daemon listens, as Spectra itself decides: `$SPECTRA_DAEMON_DIR`, else
/// `$XDG_RUNTIME_DIR/spectra` on Linux, else `~/.spectra`. `None` when daemon access is turned
/// off (`SPECTRA_NO_DAEMON`) or there's no home to put it in.
pub fn socket_path() -> Option<PathBuf> {
    socket_path_in(&SystemEnv, Kind::default().resolve())
}

fn socket_path_in(env: &dyn Env, os: Kind) -> Option<PathBuf> {
    if watchclient::disabled(env) {
        return None;
    }
    let home = || {
        env.var("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| "$HOME is not defined".to_owned())
    };
    let paths = spectra_daemon::paths::default_paths(env, &home, os).ok()?;
    Some(PathBuf::from(paths.socket))
}

/// Runs `spectra daemon start`, then waits for it to finish forking the daemon.
fn start_daemon() {
    let Ok(mut child) = Command::new(bin())
        .args(["daemon", "start"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let since = Instant::now();
    while since.elapsed() < TIMING.start_wait {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(CHECK);
    }
}

static DAEMON: OnceLock<Daemon> = OnceLock::new();

/// Sends the Spectra calls the daemon can answer to it from now on. Connects on the first call.
pub fn install() {
    if let Some(socket) = socket_path() {
        let _ = DAEMON.set(Daemon::new(socket, Box::new(start_daemon)));
    }
}

/// The daemon's answer for `cmd`, when it's a Spectra call the daemon takes. `None` runs `cmd`.
pub fn answer(
    cmd: &Command,
    deadline: Duration,
    cancel: &AtomicBool,
) -> Option<Result<String, Error>> {
    answer_with(DAEMON.get()?, cmd, deadline, cancel)
}

/// A call with its own environment always runs the CLI.
fn answer_with(
    d: &Daemon,
    cmd: &Command,
    deadline: Duration,
    cancel: &AtomicBool,
) -> Option<Result<String, Error>> {
    if cmd.get_program() != OsStr::new(&bin()) || cmd.get_envs().next().is_some() {
        return None;
    }
    let args: Vec<&str> = cmd.get_args().map(OsStr::to_str).collect::<Option<_>>()?;
    d.answer(&args, deadline, cancel)
}

#[cfg(test)]
#[path = "daemon_tests.rs"]
mod tests;
