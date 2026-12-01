//! The persistent daemon client (Go's `internal/daemonclient`): one connection, many concurrent
//! calls matched to their replies by id, and server notifications delivered in order on their
//! own thread. Plain std threads, so a CLI that only asks for status starts no async runtime.

use std::collections::HashMap;
use std::fmt;
use std::io::{BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::jsonrpc;
use crate::paths::Paths;
use crate::protocol::{self, StatusResult};

/// An error the daemon answered with (Go's `RPCError`).
#[derive(Clone, Debug, Deserialize)]
pub struct RpcError {
    #[serde(default)]
    pub code: i64,
    #[serde(default)]
    pub message: String,
    /// The error's optional structured detail.
    #[serde(default)]
    pub data: Option<Box<RawValue>>,
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "daemon RPC {}: {}", self.code, self.message)
    }
}

/// Why a [`Client::call`] failed; the texts are Go's.
#[derive(Clone, Debug)]
pub enum CallError {
    /// The daemon answered with an error.
    Rpc(RpcError),
    /// The connection is closed (Go's `net.ErrClosed`).
    Closed,
    /// No reply within the call's timeout (Go's `context.DeadlineExceeded`).
    Timeout,
    /// The request could not be encoded or written.
    Send(String),
    /// The reply's result does not decode into the expected type.
    Decode(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallError::Rpc(e) => e.fmt(f),
            CallError::Closed => f.write_str("use of closed network connection"),
            CallError::Timeout => f.write_str("context deadline exceeded"),
            CallError::Send(s) | CallError::Decode(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for CallError {}

/// Whether `err` means no daemon is there to answer rather than that the daemon refused (Go's
/// `IsUnavailable`).
pub fn is_unavailable(err: &CallError) -> bool {
    matches!(err, CallError::Closed | CallError::Send(_))
}

/// The prefix of a version-mismatch error (Go's `ErrVersionMismatch`).
pub const VERSION_MISMATCH: &str = "daemon client: version mismatch";

/// Go's `buildversion.IsDev`: `dev`, `dev+<rev>` or `dev+<rev>.dirty`.
fn is_dev(v: &str) -> bool {
    v == "dev" || v.starts_with("dev+")
}

/// Refuses a daemon speaking another protocol, or a release daemon whose version differs from a
/// release client's (Go's `CheckVersion`); source builds match anything.
pub fn check_version(st: &StatusResult, client_version: &str) -> Result<(), String> {
    if st.protocol != protocol::PROTOCOL_VERSION {
        return Err(format!("{VERSION_MISMATCH}: protocol {}", spectra_host::goerr::quote(&st.protocol)));
    }
    if st.version.is_empty() || is_dev(&st.version) || client_version.is_empty() || is_dev(client_version) {
        return Ok(());
    }
    if st.version != client_version {
        return Err(format!("{VERSION_MISMATCH}: daemon {}, client {client_version}", st.version));
    }
    Ok(())
}

type Reply = Result<Option<Box<RawValue>>, RpcError>;
type NotifyFn = Arc<dyn Fn(&str, Option<&RawValue>) + Send + Sync>;

struct Shared {
    pending: Mutex<HashMap<u64, mpsc::Sender<Reply>>>,
    closed: AtomicBool,
    on_notification: Mutex<Option<NotifyFn>>,
}

/// The daemon pid to show: the kernel's view of the socket peer when it has one (Linux), else
/// what the daemon reported about itself (macOS, or a peer in a namespace this process cannot
/// see, for which the kernel reports 0).
fn visible_pid(reported: i64, peer: Option<u32>) -> i64 {
    match peer {
        Some(pid) if pid > 0 => i64::from(pid),
        _ => reported,
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A connection to the daemon (Go's `Client`). Calls may run from many threads at once.
pub struct Client {
    stream: UnixStream,
    write: Mutex<UnixStream>,
    next: AtomicU64,
    shared: Arc<Shared>,
    /// The daemon's pid as the kernel recorded it at `connect`; `None` off Linux and for
    /// [`Client::from_stream`], whose peer is whatever the caller wired up.
    peer_pid: Option<u32>,
}

impl Client {
    /// Connects to `socket` (Go's `Dial`). `Err` is Go's text.
    pub fn dial(socket: &str) -> Result<Client, String> {
        let stream = UnixStream::connect(socket)
            .map_err(|e| format!("daemon client dial: dial unix {socket}: connect: {}", spectra_host::goerr::errno_text(&e)))?;
        let peer_pid = crate::peercred::peer_pid(&stream).ok();
        let mut c = Client::from_stream(stream).map_err(|e| format!("daemon client dial: {e}"))?;
        c.peer_pid = peer_pid;
        Ok(c)
    }

    /// A client over an already-connected stream, such as one end of a socket pair.
    pub fn from_stream(stream: UnixStream) -> std::io::Result<Client> {
        let read = stream.try_clone()?;
        let write = stream.try_clone()?;
        let shared =
            Arc::new(Shared { pending: Mutex::new(HashMap::new()), closed: AtomicBool::new(false), on_notification: Mutex::new(None) });
        let (notify_tx, notify_rx) = mpsc::channel::<(NotifyFn, String, Option<Box<RawValue>>)>();
        // Notifications are delivered in read order on their own thread, so a slow callback
        // never holds up replies; callbacks may still be running when a call returns.
        std::thread::spawn(move || {
            for (f, method, params) in notify_rx {
                f(&method, params.as_deref());
            }
        });
        let reader_shared = Arc::clone(&shared);
        std::thread::spawn(move || read_loop(read, &reader_shared, &notify_tx));
        Ok(Client { stream, write: Mutex::new(write), next: AtomicU64::new(0), shared, peer_pid: None })
    }

    /// A client when a daemon answers on `paths.socket` (Go's `Discover`).
    pub fn discover(paths: &Paths) -> Option<Client> {
        Client::dial(&paths.socket).ok()
    }

    /// Sets the callback that receives server notifications (Go's `OnNotification`).
    pub fn on_notification(&self, f: impl Fn(&str, Option<&RawValue>) + Send + Sync + 'static) {
        *lock(&self.shared.on_notification) = Some(Arc::new(f));
    }

    /// Calls `method` with already-encoded `params` (omitted when `None`) and returns the raw
    /// result (`None` when the reply carried none), waiting at most `timeout`.
    pub fn call_raw(&self, method: &str, params: Option<&RawValue>, timeout: Duration) -> Result<Option<Box<RawValue>>, CallError> {
        if self.shared.closed.load(Ordering::SeqCst) {
            return Err(CallError::Closed);
        }
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = mpsc::channel();
        lock(&self.shared.pending).insert(id, tx);
        // The reader marks the client closed before it drops the pending replies, so a call
        // registered after that sees the mark instead of waiting out its timeout.
        if self.shared.closed.load(Ordering::SeqCst) {
            lock(&self.shared.pending).remove(&id);
            return Err(CallError::Closed);
        }
        let res = self.send_and_wait(id, method, params, timeout, &rx);
        lock(&self.shared.pending).remove(&id);
        res
    }

    fn send_and_wait(
        &self,
        id: u64,
        method: &str,
        params: Option<&RawValue>,
        timeout: Duration,
        rx: &mpsc::Receiver<Reply>,
    ) -> Result<Option<Box<RawValue>>, CallError> {
        #[derive(Serialize)]
        struct Msg<'a> {
            jsonrpc: &'static str,
            id: u64,
            method: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            params: Option<&'a RawValue>,
        }
        let mut data = spectra_base::gojson::to_vec(&Msg { jsonrpc: "2.0", id, method, params })
            .map_err(|e| CallError::Send(format!("daemon client marshal: {e}")))?;
        data.push(b'\n');
        lock(&self.write)
            .write_all(&data)
            .map_err(|e| CallError::Send(format!("daemon client write: {}", spectra_host::goerr::errno_text(&e))))?;
        // A reply that arrived before the connection closed is still in the channel, so a
        // server that answers and hangs up (shutdown) yields its reply, not `Closed`.
        match rx.recv_timeout(timeout) {
            Ok(reply) => reply.map_err(CallError::Rpc),
            Err(RecvTimeoutError::Timeout) => Err(CallError::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(CallError::Closed),
        }
    }

    /// [`Client::call_raw`] with `params` encoded as Go's `json.Marshal` would and the result
    /// decoded into `T` (left at its default when the reply has no result or a `null` one).
    pub fn call<P: Serialize + ?Sized, T: DeserializeOwned + Default>(
        &self,
        method: &str,
        params: Option<&P>,
        timeout: Duration,
    ) -> Result<T, CallError> {
        let params = params.map(jsonrpc::to_raw).transpose().map_err(|e| CallError::Send(format!("daemon client marshal: {e}")))?;
        let raw = self.call_raw(method, params.as_deref(), timeout)?;
        match raw {
            Some(r) if r.get() != "null" => {
                serde_json::from_str(r.get()).map_err(|e| CallError::Decode(format!("daemon client decode: {e}")))
            }
            _ => Ok(T::default()),
        }
    }

    /// `daemon.status` (Go's `Status`).
    ///
    /// `pid` is the daemon's pid as this process sees it. The daemon reports its own `getpid`,
    /// which inside a pid namespace (a container or sandbox) is namespace-local, such as 2. On
    /// Linux the kernel translates the socket peer's pid into the caller's namespace, so that
    /// pid, read at [`Client::dial`], wins when it is known.
    pub fn status(&self, timeout: Duration) -> Result<StatusResult, CallError> {
        let mut st = self.call::<(), StatusResult>(protocol::METHOD_STATUS, None, timeout)?;
        st.pid = visible_pid(st.pid, self.peer_pid);
        Ok(st)
    }

    /// Closes the connection; pending and later calls fail with [`CallError::Closed`].
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Deserialize)]
struct Incoming {
    #[serde(default)]
    id: Option<Box<RawValue>>,
    #[serde(default)]
    method: String,
    #[serde(default)]
    params: Option<Box<RawValue>>,
    #[serde(default)]
    result: Option<Box<RawValue>>,
    #[serde(default)]
    error: Option<RpcError>,
}

fn read_loop(stream: UnixStream, shared: &Shared, notify: &mpsc::Sender<(NotifyFn, String, Option<Box<RawValue>>)>) {
    let mut r = BufReader::new(stream);
    while let Ok(Some(line)) = jsonrpc::read_message(&mut r) {
        let Ok(msg) = serde_json::from_slice::<Incoming>(&line) else { continue };
        if !msg.method.is_empty() {
            let f = lock(&shared.on_notification).clone();
            if let Some(f) = f {
                let _ = notify.send((f, msg.method, msg.params));
            }
            continue;
        }
        let Some(id) = msg.id.and_then(|raw| serde_json::from_str::<u64>(raw.get()).ok()) else { continue };
        let tx = lock(&shared.pending).get(&id).cloned();
        if let Some(tx) = tx {
            let _ = tx.send(match msg.error {
                Some(e) => Err(e),
                None => Ok(msg.result),
            });
        }
    }
    shared.closed.store(true, Ordering::SeqCst);
    // Dropping the senders wakes every waiting call; a reply already sent is still received.
    lock(&shared.pending).clear();
}

#[cfg(test)]
mod tests;
