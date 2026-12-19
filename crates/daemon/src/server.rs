//! The per-user daemon server (Go's `internal/daemon/server.go`): one Unix socket in a private
//! directory, guarded by the single-instance lock, serving newline-delimited JSON-RPC 2.0 to
//! peers whose uid the kernel vouches for.
//!
//! The server answers the built-in `daemon.*` methods itself; everything else is a [`Handler`]
//! registered before [`Server::run`] (the collector, alert and job methods of the Go daemon
//! register here as they are ported). It stops when its cancel future resolves, on
//! `daemon.shutdown`, after `idle_timeout` with no connections, or when its socket is removed
//! or replaced; then it runs the shutdown hooks, closes connections and waits up to five
//! seconds for them and their handlers to finish.
//!
//! The socket, lock and pid file are real OS objects, so this module touches the filesystem
//! directly rather than through `spectra_base::fs::Fs`.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::gojson::GoTime;
use spectra_base::logger::{self, Logger, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};

use crate::jsonrpc;
use crate::lifecycle::{self, Error};
use crate::paths::{MAX_SOCKET_PATH, Paths};
use crate::protocol::{self, StatusResult};

/// The most requests one connection runs at once; reading waits while that many are in flight.
const MAX_IN_FLIGHT: usize = 32;
/// How long shutdown waits for connections and handlers to finish.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long [`Server::run_blocking`] waits for blocking jobs (collections, classification) once
/// the server has stopped and their tokens are cancelled.
pub const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Decides whether a peer uid may use the daemon.
pub type AllowUid = Arc<dyn Fn(u32) -> bool + Send + Sync>;

/// How a [`Server`] runs (Go's `Options`).
#[derive(Clone)]
pub struct Options {
    pub paths: Paths,
    /// What `daemon.status` reports as `version`.
    pub version: String,
    pub logger: Arc<dyn Logger>,
    /// Stamps `started_at` and measures uptime and idleness.
    pub clock: Arc<dyn Clock>,
    /// The zone `started_at` is shown in (Go's `time.Local`).
    pub tz: jiff::tz::TimeZone,
    /// Stop after this long with no connection and no request; zero never stops.
    pub idle_timeout: Duration,
    /// How often the server checks that its socket is still its own; zero means five seconds.
    pub socket_check_interval: Duration,
    /// Who may connect; `None` allows only this process's uid.
    pub allow_uid: Option<AllowUid>,
    /// What `daemon.status` reports as `pid`; zero means this process.
    pub pid: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            paths: Paths::default(),
            version: String::new(),
            logger: logger::discard(),
            clock: Arc::new(SystemClock),
            tz: jiff::tz::TimeZone::UTC,
            idle_timeout: Duration::ZERO,
            socket_check_interval: Duration::ZERO,
            allow_uid: None,
            pid: 0,
        }
    }
}

/// A one-way flag that tasks can wait on: a connection closing, the server shutting down.
#[derive(Clone, Debug)]
pub struct Signal(watch::Receiver<bool>);

impl Signal {
    /// Whether the flag is up.
    pub fn is_set(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once the flag is up (at once if it already is).
    pub async fn wait(&self) {
        let mut rx = self.0.clone();
        let _ = rx.wait_for(|up| *up).await;
    }
}

/// Raises a [`Signal`].
#[derive(Debug)]
pub(crate) struct Trigger(watch::Sender<bool>);

impl Trigger {
    pub(crate) fn fire(&self) {
        self.0.send_replace(true);
    }
}

pub(crate) fn signal() -> (Trigger, Signal) {
    let (tx, rx) = watch::channel(false);
    (Trigger(tx), Signal(rx))
}

/// Why a [`Notifier`] could not send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotifyError {
    /// The connection is gone (Go's `net.ErrClosed`).
    Closed,
    /// The params do not encode.
    Encode(String),
}

impl std::fmt::Display for NotifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotifyError::Closed => f.write_str("daemon notify: use of closed network connection"),
            NotifyError::Encode(e) => write!(f, "daemon notify: {e}"),
        }
    }
}

impl std::error::Error for NotifyError {}

/// Notifications one connection may have queued before its client has read them. Go's notify
/// blocks in the socket write instead; this bounds the memory a client that stops reading holds.
const NOTIFY_QUEUE: usize = 256;

/// One queued line. A notification holds its slot in the connection's budget until it is written.
struct Outgoing {
    line: Vec<u8>,
    _slot: Option<OwnedSemaphorePermit>,
}

impl From<Vec<u8>> for Outgoing {
    fn from(line: Vec<u8>) -> Self {
        Outgoing { line, _slot: None }
    }
}

/// Sends notifications to the client a request came from, in order with its replies (Go's
/// `Request.Notify`). [`Notifier::notify`] never blocks, so blocking handlers may call it for a
/// bounded burst. A stream that runs as long as the connection must use
/// [`Notifier::notify_wait`], which waits for the client to read once [`NOTIFY_QUEUE`]
/// notifications are queued, as Go's blocking write does.
#[derive(Clone, Debug)]
pub struct Notifier {
    tx: mpsc::UnboundedSender<Outgoing>,
    done: Signal,
    budget: Arc<Semaphore>,
}

impl Notifier {
    pub fn notify<T: Serialize + ?Sized>(&self, method: &str, params: &T) -> Result<(), NotifyError> {
        self.tx.send(self.line(method, params)?.into()).map_err(|_| NotifyError::Closed)
    }

    /// Like [`Notifier::notify`], but waits for the client to read when its queue is full, and
    /// gives up when the connection closes.
    pub async fn notify_wait<T: Serialize + ?Sized>(&self, method: &str, params: &T) -> Result<(), NotifyError> {
        let line = self.line(method, params)?;
        let slot = tokio::select! {
            () = self.done.wait() => return Err(NotifyError::Closed),
            slot = self.budget.clone().acquire_owned() => slot.map_err(|_| NotifyError::Closed)?,
        };
        self.tx.send(Outgoing { line, _slot: Some(slot) }).map_err(|_| NotifyError::Closed)
    }

    fn line<T: Serialize + ?Sized>(&self, method: &str, params: &T) -> Result<Vec<u8>, NotifyError> {
        if self.done.is_set() {
            return Err(NotifyError::Closed);
        }
        let params = jsonrpc::to_raw(params).map_err(|e| NotifyError::Encode(e.to_string()))?;
        Ok(jsonrpc::notification_line(method, Some(&params)))
    }
}

/// One call to a registered method (Go's `Request`).
#[derive(Debug)]
pub struct Request {
    pub method: String,
    /// The raw `params`, `None` when the request had none.
    pub params: Option<Box<RawValue>>,
    /// The kernel-reported uid of the caller.
    pub peer_uid: u32,
    pub notifier: Notifier,
    /// Raised when the caller's connection closes (Go's `Request.Done`).
    pub done: Signal,
    /// Raised when the server starts shutting down (Go's handler `ctx`).
    pub shutdown: Signal,
}

/// A handler's failure (Go's handler `error`): `-32602` for [`HandlerError::invalid_params`],
/// `-32603` otherwise, optionally with structured `data` (Go's `DataError`).
#[derive(Clone, Debug)]
pub struct HandlerError {
    code: i64,
    message: String,
    data: Option<Box<RawValue>>,
}

impl HandlerError {
    /// An internal error (`-32603`) with `message` (Go's plain `error`).
    pub fn internal(message: impl Into<String>) -> HandlerError {
        HandlerError { code: protocol::CODE_INTERNAL_ERROR, message: message.into(), data: None }
    }

    /// An invalid-params error (`-32602`; Go's `InvalidParams`).
    pub fn invalid_params(message: impl Into<String>) -> HandlerError {
        HandlerError { code: protocol::CODE_INVALID_PARAMS, message: message.into(), data: None }
    }

    /// The same error carrying `data`, encoded now. Detail that cannot be encoded is dropped, so
    /// the code and message still go out (Go's `sendError`).
    pub fn with_data<T: Serialize + ?Sized>(mut self, data: &T) -> HandlerError {
        self.data = jsonrpc::to_raw(data).ok();
        self
    }

    fn into_rpc(self) -> jsonrpc::Error {
        jsonrpc::Error { code: self.code, message: self.message, data: self.data }
    }
}

/// What a handler returns: the encoded result, or its error.
pub type HandlerResult = Result<Box<RawValue>, HandlerError>;
/// A running handler.
pub type HandlerFuture = Pin<Box<dyn Future<Output = HandlerResult> + Send>>;
/// A registered method (Go's `Handler`). A panic answers `-32603 internal error`.
pub type Handler = Arc<dyn Fn(Request) -> HandlerFuture + Send + Sync>;

/// `value` as a handler result, encoded as Go's `json.Marshal` would.
pub fn reply<T: Serialize + ?Sized>(value: &T) -> HandlerResult {
    jsonrpc::to_raw(value).map_err(|e| HandlerError::internal(format!("json: {e}")))
}

/// Where the methods of the Go daemon's services register as they are ported: everything
/// `spectra daemon run` serves beyond the built-ins. The CLI calls [`Services::register`] once,
/// before the server starts.
pub trait Services: Send + Sync {
    /// Registers this build's methods and shutdown hooks on `server`. `Err` stops `daemon run`
    /// before it listens.
    fn register(&self, server: &Server, env: &ServiceEnv) -> Result<(), String>;
}

/// What a [`Services`] gets from `spectra daemon run` (its flags and the daemon's own seams).
#[derive(Clone)]
pub struct ServiceEnv {
    pub paths: Paths,
    pub version: String,
    pub logger: Arc<dyn Logger>,
    /// `--watch-interval`: how often host monitoring samples.
    pub watch_interval: Duration,
    /// `--no-notify`: no desktop notifications.
    pub no_notify: bool,
    /// `--assess-gatekeeper`: re-assess installed apps in the background (macOS).
    pub assess_gatekeeper: bool,
    /// What the services run commands and read files through: this machine's, or a recorded
    /// one's.
    pub host: crate::hostwatch::Host,
    /// The clock the services stamp and measure with.
    pub clock: Arc<dyn Clock>,
    /// What the host-facts methods collect; the CLI supplies its own collectors.
    pub collectors: crate::daemonhost::Collectors,
    /// Builds `whatswrong.current` from the host-watch service the services start (Go's
    /// `DefaultWhatswrong(watch)`), replacing `collectors.whatswrong`; `None` keeps that one.
    pub whatswrong: Option<crate::daemonhost::WatchedFn>,
    /// What the process methods collect.
    pub processes: crate::daemonprocess::Collectors,
    /// What the lineage, owner, services and logs methods collect.
    pub procinfo: crate::daemonprocinfo::Collectors,
    /// What the JVM methods collect.
    pub jvm: crate::daemonjvm::Collectors,
    /// What the crash and symbolicate methods collect.
    pub crash: crate::daemoncrash::Collectors,
    /// What `toolchain.current` collects.
    pub toolchain: Option<crate::daemoninventory::ToolchainFn>,
    /// The installed bundles the Gatekeeper refresher keeps assessed (`--assess-gatekeeper`).
    pub gatekeeper_apps: Option<crate::gatekeeper_refresh::AppsFn>,
    /// Assesses one bundle for the Gatekeeper refresher.
    pub gatekeeper_refresh: Option<crate::gatekeeper_refresh::RefreshFn>,
    /// What `timeline.report` collects.
    pub timeline: Option<crate::daemoninventory::TimelineFn>,
    /// What a `timeline.report` call that names a range reads.
    pub timeline_range: Option<crate::daemoninventory::TimelineRangeFn>,
    /// What `snapshot.diff` compares.
    pub snapshot_diff: Option<crate::daemoninventory::SnapshotDiffFn>,
    /// What the `profile.*` jobs capture.
    pub profile: crate::daemonprofile::Collectors,
    /// The mode of a newly created flamegraph SVG: 0644 less the process umask. Zero is 0644.
    pub profile_create_perm: u32,
    /// Where `process.focus` samples the front app (macOS); `None` records nothing.
    pub focus: Option<Arc<dyn crate::daemonfocus::Watcher>>,
}

/// Only the built-in `daemon.*` methods: the Rust build until the services are ported.
#[derive(Clone, Copy, Debug, Default)]
pub struct BuiltinsOnly;

impl Services for BuiltinsOnly {
    fn register(&self, _server: &Server, _env: &ServiceEnv) -> Result<(), String> {
        Ok(())
    }
}

/// Counts running tasks and wakes a waiter when none are left (Go's `sync.WaitGroup`).
#[derive(Clone, Default)]
struct WaitGroup(Arc<(AtomicUsize, Notify)>);

struct WaitGuard(WaitGroup);

impl WaitGroup {
    fn add(&self) -> WaitGuard {
        self.0.0.fetch_add(1, Ordering::SeqCst);
        WaitGuard(self.clone())
    }

    fn count(&self) -> usize {
        self.0.0.load(Ordering::SeqCst)
    }

    async fn wait(&self) {
        loop {
            let notified = self.0.1.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.count() == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for WaitGuard {
    fn drop(&mut self) {
        if self.0.0.0.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.0.1.notify_waiters();
        }
    }
}

struct State {
    started: jiff::Timestamp,
    last_activity: jiff::Timestamp,
}

struct Inner {
    opts: Options,
    allow_uid: AllowUid,
    handlers: RwLock<BTreeMap<String, Handler>>,
    on_start: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
    on_shutdown: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
    state: Mutex<State>,
    conns: AtomicUsize,
    stop: Trigger,
    stopped: Signal,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The daemon server (Go's `Server`). Register methods, then [`Server::run`].
#[derive(Clone)]
pub struct Server {
    inner: Arc<Inner>,
}

impl Server {
    /// A server with `opts`' defaults filled in (Go's `New`).
    pub fn new(mut opts: Options) -> Server {
        if opts.socket_check_interval.is_zero() {
            opts.socket_check_interval = Duration::from_secs(5);
        }
        let allow_uid = opts.allow_uid.clone().unwrap_or_else(|| {
            let me = u32::try_from(spectra_sys::uid()).unwrap_or(u32::MAX);
            Arc::new(move |uid| uid == me)
        });
        let now = opts.clock.now();
        let (stop, stopped) = signal();
        Server {
            inner: Arc::new(Inner {
                opts,
                allow_uid,
                handlers: RwLock::new(BTreeMap::new()),
                on_start: Mutex::new(Vec::new()),
                on_shutdown: Mutex::new(Vec::new()),
                state: Mutex::new(State { started: now, last_activity: now }),
                conns: AtomicUsize::new(0),
                stop,
                stopped,
            }),
        }
    }

    /// Registers `method` (Go's `Register`).
    ///
    /// # Panics
    ///
    /// On an empty name, a reserved `daemon.` name, or a name already registered, as Go does:
    /// registration happens at startup, so these are programming errors.
    pub fn register(&self, method: &str, handler: Handler) {
        assert!(!method.is_empty() && !method.starts_with("daemon."), "daemon: reserved or empty method");
        let mut handlers = self.inner.handlers.write().unwrap_or_else(PoisonError::into_inner);
        assert!(!handlers.contains_key(method), "daemon: duplicate method: {method}");
        handlers.insert(method.to_string(), handler);
    }

    /// Registers a blocking `method`: `f` runs on the runtime's blocking pool, so it may call
    /// collectors that shell out or sleep.
    pub fn register_blocking<F>(&self, method: &str, f: F)
    where
        F: Fn(Request) -> HandlerResult + Send + Sync + 'static,
    {
        let f = Arc::new(f);
        self.register(
            method,
            Arc::new(move |req| {
                let f = Arc::clone(&f);
                Box::pin(async move {
                    match tokio::task::spawn_blocking(move || f(req)).await {
                        Ok(res) => res,
                        // Re-raise the handler's panic so the request answers `internal error`.
                        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
                        Err(_) => Err(HandlerError::internal("internal error")),
                    }
                })
            }),
        );
    }

    /// Registers `f` to run once the server holds the lock and its socket, before it accepts
    /// connections. Background work started here never runs in a daemon refused as a second
    /// instance, and the shutdown hooks stop it.
    pub fn on_start(&self, f: impl Fn() + Send + Sync + 'static) {
        lock(&self.inner.on_start).push(Arc::new(f));
    }

    /// Registers `f` to run once shutdown starts, before the server waits for connections and
    /// handlers to drain (Go's `OnShutdown`), so work that outlives connections stops promptly.
    pub fn on_shutdown(&self, f: impl Fn() + Send + Sync + 'static) {
        lock(&self.inner.on_shutdown).push(Arc::new(f));
    }

    /// Asks a running server to stop, as `daemon.shutdown` does. Callable from any thread.
    pub fn stop(&self) {
        self.inner.stop.fire();
    }

    /// The registered and built-in method names, sorted (`daemon.status`'s `methods`).
    pub fn methods(&self) -> Vec<String> {
        let mut methods: Vec<String> =
            [protocol::METHOD_PROFILE, protocol::METHOD_SHUTDOWN, protocol::METHOD_STATUS].iter().map(|m| m.to_string()).collect();
        methods.extend(self.inner.handlers.read().unwrap_or_else(PoisonError::into_inner).keys().cloned());
        methods.sort();
        methods
    }

    /// Runs the server on its own multi-threaded runtime until `cancel` resolves or it stops on
    /// its own (Go's `Run`). Shutting the runtime down drops its tasks, which cancels the tokens of
    /// the collections they started, and then waits at most [`RUNTIME_SHUTDOWN_TIMEOUT`] for those
    /// blocking jobs: Go's daemon exits without waiting for its goroutines, so a job that ignores
    /// its token is left behind for the process exit rather than holding the daemon up.
    pub fn run_blocking<F: Future<Output = ()> + Send>(&self, cancel: F) -> Result<(), Error> {
        let rt =
            tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| Error::Other(format!("daemon: runtime: {e}")))?;
        let result = rt.block_on(self.run(cancel));
        rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
        result
    }

    /// Takes the lock, listens on the socket, writes the pid file and serves until `cancel`
    /// resolves or the server stops; the socket and pid file are removed on the way out (Go's
    /// `Run`). Must run inside a Tokio runtime with I/O and time enabled.
    pub async fn run<F: Future<Output = ()>>(&self, cancel: F) -> Result<(), Error> {
        let p = &self.inner.opts.paths;
        if p.dir.is_empty() || p.socket.is_empty() || p.lock.is_empty() || p.pid.is_empty() || p.socket.len() > MAX_SOCKET_PATH {
            return Err(Error::Other("daemon: invalid paths".into()));
        }
        lifecycle::mkdir_all(&p.dir, 0o700).map_err(|e| Error::Other(format!("daemon: create directory: {e}")))?;
        set_mode(&p.dir, 0o700).map_err(|e| Error::Other(format!("daemon: secure directory: {e}")))?;
        let _lock = lifecycle::acquire_lock(&p.lock, &p.pid)?;
        prepare_socket(&p.socket)?;
        let ln = tokio::net::UnixListener::bind(&p.socket)
            .map_err(|e| Error::Other(format!("daemon: listen: listen unix {}: bind: {}", p.socket, errno(&e))))?;
        let owned = socket_id(&p.socket).map_err(|e| Error::Other(format!("daemon: stat socket: {e}")))?;
        let result = self.serve_owned(ln, owned, cancel).await;
        if socket_id(&p.socket).ok() == Some(owned) {
            let _ = std::fs::remove_file(&p.socket);
        }
        result
    }

    async fn serve_owned<F: Future<Output = ()>>(&self, ln: tokio::net::UnixListener, owned: (u64, u64), cancel: F) -> Result<(), Error> {
        let p = &self.inner.opts.paths;
        set_mode(&p.socket, 0o600).map_err(|e| Error::Other(format!("daemon: secure socket: {e}")))?;
        let pid = format!("{}\n", self.pid());
        spectra_base::fsutil::write_file_atomic(std::path::Path::new(&p.pid), pid.as_bytes(), 0o600)
            .map_err(|e| Error::Other(format!("daemon: write pid: {e}")))?;
        let res = self.serve(ln, owned, cancel).await;
        let _ = std::fs::remove_file(&p.pid);
        res
    }

    fn pid(&self) -> u32 {
        match self.inner.opts.pid {
            0 => std::process::id(),
            pid => pid,
        }
    }

    async fn serve<L: Listener, F: Future<Output = ()>>(&self, ln: L, owned: (u64, u64), cancel: F) -> Result<(), Error> {
        let inner = &self.inner;
        {
            let now = inner.opts.clock.now();
            let mut st = lock(&inner.state);
            st.started = now;
            st.last_activity = now;
        }
        inner.opts.logger.info("daemon started", &[("socket", Value::from(inner.opts.paths.socket.clone()))]);
        self.run_start_hooks();
        let (closing_trigger, closing) = signal();
        let conns = WaitGroup::default();
        let handlers = WaitGroup::default();
        let (accept_err_tx, mut accept_err) = mpsc::channel::<Error>(1);
        let accept = tokio::spawn(self.clone().accept(ln, closing.clone(), conns.clone(), handlers.clone(), accept_err_tx));
        let mut interval = inner.opts.socket_check_interval;
        if !inner.opts.idle_timeout.is_zero() && inner.opts.idle_timeout < interval {
            interval = inner.opts.idle_timeout;
        }
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        tokio::pin!(cancel);
        let stopped = inner.stopped.clone();
        let mut run_err = None;
        loop {
            tokio::select! {
                () = &mut cancel => break,
                () = stopped.wait() => break,
                Some(e) = accept_err.recv() => { run_err = Some(e); break }
                _ = ticker.tick() => {
                    if socket_id(&inner.opts.paths.socket).ok() != Some(owned) {
                        inner.opts.logger.warn("daemon socket removed or replaced", &[]);
                        break;
                    }
                    if self.idle() {
                        inner.opts.logger.info("daemon idle timeout", &[]);
                        break;
                    }
                }
            }
        }
        // Stop accepting and tell every connection and handler that shutdown has begun.
        closing_trigger.fire();
        let hooks = lock(&inner.on_shutdown).clone();
        for f in hooks {
            // A hook may wait on a thread for seconds; keep it off the runtime's workers.
            let _ = tokio::task::spawn_blocking(move || f()).await;
        }
        let _ = accept.await;
        let drained = tokio::time::timeout(DRAIN_TIMEOUT, async {
            conns.wait().await;
            handlers.wait().await;
        })
        .await;
        if drained.is_err() {
            inner.opts.logger.warn("daemon connection drain timed out", &[]);
        }
        inner.opts.logger.info("daemon stopped", &[]);
        run_err.map_or(Ok(()), Err)
    }

    fn run_start_hooks(&self) {
        let hooks = lock(&self.inner.on_start).clone();
        for f in hooks {
            f();
        }
    }

    fn idle(&self) -> bool {
        let opts = &self.inner.opts;
        if opts.idle_timeout.is_zero() {
            return false;
        }
        let last = lock(&self.inner.state).last_activity;
        let connected = self.inner.conns.load(Ordering::SeqCst) > 0;
        let idle_for = opts.clock.now().duration_since(last);
        !connected && idle_for >= jiff::SignedDuration::try_from(opts.idle_timeout).unwrap_or(jiff::SignedDuration::MAX)
    }

    async fn accept<L: Listener>(self, mut ln: L, closing: Signal, conns: WaitGroup, handlers: WaitGroup, errors: mpsc::Sender<Error>) {
        let mut delay = Duration::ZERO;
        loop {
            let accepted = tokio::select! {
                () = closing.wait() => return,
                r = ln.accept() => r,
            };
            let stream = match accepted {
                Ok(s) => s,
                Err(e) if retryable_accept_error(&e) => {
                    delay = if delay.is_zero() { Duration::from_millis(5) } else { (delay * 2).min(Duration::from_secs(1)) };
                    self.inner.opts.logger.warn(
                        "daemon accept temporarily failed",
                        &[("error", Value::from(errno(&e))), ("retry_in", Value::from(format!("{delay:?}")))],
                    );
                    tokio::select! {
                        () = closing.wait() => return,
                        () = tokio::time::sleep(delay) => continue,
                    }
                }
                Err(e) => {
                    let _ = errors.send(Error::Other(format!("daemon: accept: {}", errno(&e)))).await;
                    return;
                }
            };
            delay = Duration::ZERO;
            let uid = match crate::peercred::peer_uid(&stream) {
                Ok(uid) if (self.inner.allow_uid)(uid) => uid,
                Ok(uid) => {
                    self.inner.opts.logger.warn("daemon peer rejected", &[("uid", Value::from(uid))]);
                    continue;
                }
                Err(e) => {
                    self.inner.opts.logger.warn("daemon peer rejected", &[("error", Value::from(errno(&e)))]);
                    continue;
                }
            };
            self.inner.conns.fetch_add(1, Ordering::SeqCst);
            let guard = conns.add();
            let server = self.clone();
            let (closing, handlers) = (closing.clone(), handlers.clone());
            tokio::spawn(async move {
                server.serve_conn(stream, uid, closing, handlers).await;
                server.inner.conns.fetch_sub(1, Ordering::SeqCst);
                drop(guard);
            });
        }
    }

    async fn serve_conn(&self, stream: UnixStream, uid: u32, closing: Signal, handlers: WaitGroup) {
        let (rd, wr) = stream.into_split();
        let (tx, rx) = mpsc::unbounded_channel::<Outgoing>();
        let (done_trigger, done) = signal();
        let writer = tokio::spawn(write_loop(wr, rx, done.clone()));
        let sem = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        let budget = Arc::new(Semaphore::new(NOTIFY_QUEUE));
        let mut reader = BufReader::new(rd);
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = tokio::select! {
                () = closing.wait() => break,
                r = reader.read_until(b'\n', &mut line) => r,
            };
            match read {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    self.inner.opts.logger.debug("daemon read failed", &[("error", Value::from(errno(&e)))]);
                    break;
                }
            }
            let Some(raw) = jsonrpc::trim_line(&line) else { continue };
            let Some(call) = self.parse_call(raw, &tx) else { continue };
            let permit = tokio::select! {
                () = closing.wait() => break,
                p = Arc::clone(&sem).acquire_owned() => match p { Ok(p) => p, Err(_) => break },
            };
            let guard = handlers.add();
            let server = self.clone();
            let notifier = Notifier { tx: tx.clone(), done: done.clone(), budget: Arc::clone(&budget) };
            let (tx, done, closing) = (tx.clone(), done.clone(), closing.clone());
            tokio::spawn(async move {
                if let Some(line) = server.handle(call, uid, notifier, done, closing, &tx).await {
                    let _ = tx.send(line.into());
                }
                drop(permit);
                drop(guard);
            });
        }
        // Like Go's deferred close: the connection is gone for in-flight handlers too; the
        // writer still flushes what was already queued (a shutdown reply) before closing.
        done_trigger.fire();
        drop(tx);
        let _ = writer.await;
    }

    /// Decodes one request line; protocol errors are answered here and yield `None`, as do
    /// notifications (no `id`), which get no reply.
    fn parse_call(&self, raw: &[u8], tx: &mpsc::UnboundedSender<Outgoing>) -> Option<Call> {
        let Ok(msg) = serde_json::from_slice::<Incoming>(raw) else {
            let _ = tx.send(jsonrpc::error_line(None, &jsonrpc::Error::new(protocol::CODE_PARSE_ERROR, "parse error")).into());
            return None;
        };
        if msg.jsonrpc != "2.0" || msg.method.is_empty() {
            let err = jsonrpc::Error::new(protocol::CODE_INVALID_REQUEST, "invalid request");
            let _ = tx.send(jsonrpc::error_line(msg.id.as_deref(), &err).into());
            return None;
        }
        let id = msg.id?;
        Some(Call { id, method: msg.method, params: msg.params })
    }

    /// Answers one call; `None` when the answer was already sent (`daemon.shutdown`).
    async fn handle(
        &self,
        call: Call,
        uid: u32,
        notifier: Notifier,
        done: Signal,
        closing: Signal,
        tx: &mpsc::UnboundedSender<Outgoing>,
    ) -> Option<Vec<u8>> {
        let inner = &self.inner;
        lock(&inner.state).last_activity = inner.opts.clock.now();
        let Call { id, method, params } = call;
        let result: HandlerResult = match method.as_str() {
            protocol::METHOD_STATUS => reply(&self.status()),
            protocol::METHOD_SHUTDOWN => {
                // The reply is queued before the stop, so it reaches the caller first.
                let ok = RawValue::from_string(r#"{"ok":true}"#.into()).unwrap_or_else(|_| RawValue::NULL.to_owned());
                let _ = tx.send(jsonrpc::success_line(Some(&id), &ok).into());
                self.stop();
                return None;
            }
            protocol::METHOD_PROFILE => match protocol::parse_profile_params(params.as_deref().map(|p| p.get().as_bytes())) {
                Ok(_) => Err(HandlerError::internal(protocol::PROFILE_UNAVAILABLE)),
                Err(e) => Err(HandlerError::invalid_params(e)),
            },
            _ => {
                let h = inner.handlers.read().unwrap_or_else(PoisonError::into_inner).get(&method).cloned();
                let Some(h) = h else {
                    let err = jsonrpc::Error::new(protocol::CODE_METHOD_NOT_FOUND, "method not found");
                    return Some(jsonrpc::error_line(Some(&id), &err));
                };
                let req = Request { method: method.clone(), params, peer_uid: uid, notifier, done, shutdown: closing };
                match tokio::spawn(async move { h(req).await }).await {
                    Ok(res) => res,
                    Err(e) => {
                        let what = if e.is_panic() { "panic" } else { "cancelled" };
                        inner
                            .opts
                            .logger
                            .error("daemon handler panicked", &[("method", Value::from(method)), ("panic", Value::from(what))]);
                        let err = jsonrpc::Error::new(protocol::CODE_INTERNAL_ERROR, "internal error");
                        return Some(jsonrpc::error_line(Some(&id), &err));
                    }
                }
            }
        };
        let line = match result {
            Ok(r) => jsonrpc::success_line(Some(&id), &r),
            Err(e) => jsonrpc::error_line(Some(&id), &e.into_rpc()),
        };
        Some(line)
    }

    /// `daemon.status`'s answer now (Go's `status`).
    pub fn status(&self) -> StatusResult {
        let opts = &self.inner.opts;
        let started = lock(&self.inner.state).started;
        let uptime = opts.clock.now().duration_since(started).as_secs_f64();
        StatusResult {
            protocol: protocol::PROTOCOL_VERSION.into(),
            version: opts.version.clone(),
            pid: i64::from(self.pid()),
            started_at: GoTime { instant: started, offset: opts.tz.to_offset(started) },
            uptime_seconds: uptime,
            socket: opts.paths.socket.clone(),
            methods: self.methods(),
        }
    }
}

/// One request to answer.
struct Call {
    id: Box<RawValue>,
    method: String,
    params: Option<Box<RawValue>>,
}

/// A request line. A present `id` or `params` is kept even when it is `null`, as Go's
/// `json.RawMessage` keeps it; only an absent `id` makes a notification.
#[derive(Deserialize)]
struct Incoming {
    #[serde(default)]
    jsonrpc: String,
    #[serde(default, deserialize_with = "present")]
    id: Option<Box<RawValue>>,
    #[serde(default)]
    method: String,
    #[serde(default, deserialize_with = "present")]
    params: Option<Box<RawValue>>,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(d).map(Some)
}

/// Writes queued lines in order until the connection is done, then flushes what is still
/// queued and closes the write side.
async fn write_loop(mut wr: OwnedWriteHalf, mut rx: mpsc::UnboundedReceiver<Outgoing>, done: Signal) {
    loop {
        tokio::select! {
            biased;
            msg = rx.recv() => match msg {
                Some(out) => if wr.write_all(&out.line).await.is_err() { return },
                None => break,
            },
            () = done.wait() => break,
        }
    }
    while let Ok(out) = rx.try_recv() {
        if wr.write_all(&out.line).await.is_err() {
            return;
        }
    }
    let _ = wr.shutdown().await;
}

/// Accepts connections; the seam that lets tests inject accept failures (Go's `net.Listener`).
pub(crate) trait Listener: Send + 'static {
    fn accept(&mut self) -> impl Future<Output = io::Result<UnixStream>> + Send;
}

impl Listener for tokio::net::UnixListener {
    async fn accept(&mut self) -> io::Result<UnixStream> {
        tokio::net::UnixListener::accept(self).await.map(|(s, _)| s)
    }
}

/// Out of descriptors or an aborted handshake: worth retrying (Go's `retryableAcceptError`).
fn retryable_accept_error(e: &io::Error) -> bool {
    const EMFILE: i32 = 24;
    const ENFILE: i32 = 23;
    const ECONNABORTED: i32 = if cfg!(target_os = "linux") { 103 } else { 53 };
    matches!(e.raw_os_error(), Some(EMFILE | ENFILE | ECONNABORTED))
}

fn errno(e: &io::Error) -> String {
    spectra_host::goerr::errno_text(e)
}

/// Go's `os.Chmod` with its error text.
fn set_mode(path: &str, mode: u32) -> Result<(), String> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| spectra_host::goerr::path_error("chmod", path, &e))
}

/// The socket file's identity (device, inode), to tell whether it is still ours (Go's
/// `os.SameFile` on `Lstat`s).
fn socket_id(path: &str) -> Result<(u64, u64), String> {
    std::fs::symlink_metadata(path).map(|m| (m.dev(), m.ino())).map_err(|e| spectra_host::goerr::path_error("lstat", path, &e))
}

/// Removes a stale socket, or refuses when a daemon still answers on it (Go's `prepareSocket`).
fn prepare_socket(path: &str) -> Result<(), Error> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::Other(format!("daemon: inspect socket: {}", spectra_host::goerr::path_error("lstat", path, &e)))),
        Ok(_) => {}
    }
    if lifecycle::answers(path) {
        return Err(Error::AlreadyRunning(lifecycle::ALREADY_RUNNING.into()));
    }
    std::fs::remove_file(path)
        .map_err(|e| Error::Other(format!("daemon: remove stale socket: {}", spectra_host::goerr::path_error("remove", path, &e))))
}

/// Waits for SIGINT or SIGTERM (Go's `signal.NotifyContext(ctx, os.Interrupt, SIGTERM)`).
pub async fn termination_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut int), Ok(mut term)) = (signal(SignalKind::interrupt()), signal(SignalKind::terminate())) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = int.recv() => {}
        _ = term.recv() => {}
    }
}

#[cfg(test)]
mod tests;
