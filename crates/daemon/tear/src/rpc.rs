//! Model 1: the daemon's JSON-RPC over its Unix socket. One real `spectra_daemon::Server`
//! listens in a private directory; the test drives up to three raw socket clients that connect,
//! call a fast method (`tear.echo`) or a slow one (`tear.slow`), abandon a slow call by closing
//! mid-call, and close. Steps may run two actions at once.
//!
//! The oracle keeps only what the server can't report: the ids each client sent. Invariants:
//! every request gets exactly one response, carrying its own id (a stray or duplicate line shows
//! up as the next call's mismatch); a call answers within its deadline however other clients
//! behave, so a closed client never blocks another; and at quiet no handler is still running
//! once its client has gone.
//!
//! The socket and the runtime are real, so this model runs on wall time; the deadlines are wide
//! enough that only a stuck server misses them.
//!
//! Planted bug `ignore-close`: the slow handler ignores its connection closing (Go's
//! `Request.Done`) and runs to its full length, the leak a handler that skips the select has.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spectra_daemon::Paths;
use spectra_daemon::server::{Options, Server, reply};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq, parallel_round};

const HOST: &str = "daemon";
const CLIENTS: usize = 3;
const BUG: &str = "ignore-close";
/// How long `tear.slow` works before it answers.
const SLOW: Duration = Duration::from_millis(40);
/// How long the buggy slow handler runs when it ignores the close: well past the drain deadline.
const SLOW_IGNORING_CLOSE: Duration = Duration::from_secs(8);
/// How long a call may take to answer before the server counts as stuck.
const CALL_DEADLINE: Duration = Duration::from_secs(5);
/// How long `settle` waits for handlers to finish after their clients have gone. A handler takes
/// at most `SLOW`; the margin absorbs a loaded CI runner (one clean-variant run in a few thousand
/// missed a one-second deadline under load and did not replay).
const DRAIN_DEADLINE: Duration = Duration::from_secs(3);
/// How long `open` waits for the socket to accept.
const START_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Method {
    Echo,
    Slow,
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Method::Echo => "tear.echo",
            Method::Slow => "tear.slow",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Action {
    Connect {
        client: usize,
    },
    Call {
        client: usize,
        method: Method,
    },
    /// Send a slow call and close the connection without reading its answer.
    Abandon {
        client: usize,
    },
    Close {
        client: usize,
    },
}

impl Action {
    fn client(&self) -> usize {
        match self {
            Action::Connect { client } | Action::Call { client, .. } | Action::Abandon { client } | Action::Close { client } => *client,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Connected,
    NotConnected,
    /// A call's answer: the id sent, the ids of the lines read for it, and its result.
    Answered {
        sent: u64,
        got: Vec<Value>,
        result: Option<Value>,
        error: Option<Value>,
    },
    /// No answer within the deadline (or the connection failed).
    Stuck {
        sent: u64,
        why: String,
    },
    Closed,
}

struct Conn {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
}

pub struct App {
    server: Server,
    thread: Option<JoinHandle<()>>,
    dir: String,
    socket: String,
    clients: Vec<Mutex<Option<Conn>>>,
    next_id: AtomicU64,
    /// `tear.slow` handlers running now.
    active: Arc<AtomicUsize>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Decrements the running-handler count when the handler ends, however it ends.
struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

static TRIALS: AtomicU64 = AtomicU64::new(0);

fn register(server: &Server, active: &Arc<AtomicUsize>, ignore_close: bool) {
    server.register("tear.echo", Arc::new(|req| Box::pin(async move { reply(&req.params) })));
    let active = Arc::clone(active);
    server.register(
        "tear.slow",
        Arc::new(move |req| {
            active.fetch_add(1, Ordering::SeqCst);
            let running = Running(Arc::clone(&active));
            Box::pin(async move {
                let _running = running;
                if ignore_close {
                    tokio::time::sleep(SLOW_IGNORING_CLOSE).await;
                    return reply(&"slow");
                }
                tokio::select! {
                    () = tokio::time::sleep(SLOW) => reply(&"slow"),
                    () = req.done.wait() => reply(&"closed"),
                }
            })
        }),
    );
}

impl App {
    fn start(bug: bool) -> Result<App, Failure> {
        // A short directory: the socket path must fit in sun_path (103 bytes).
        let n = TRIALS.fetch_add(1, Ordering::SeqCst);
        let dir = format!("/tmp/sdtear-{}-{n}", std::process::id());
        let paths = Paths::in_dir(&dir);
        let socket = paths.socket.clone();
        let server = Server::new(Options { paths, ..Options::default() });
        let active = Arc::new(AtomicUsize::new(0));
        register(&server, &active, bug);
        let s = server.clone();
        let thread = std::thread::spawn(move || {
            if let Err(e) = s.run_blocking(std::future::pending::<()>()) {
                eprintln!("spectra-daemon-tear: server: {e}");
            }
        });
        let app = App {
            server,
            thread: Some(thread),
            dir,
            socket,
            clients: (0..CLIENTS).map(|_| Mutex::new(None)).collect(),
            next_id: AtomicU64::new(1),
            active,
        };
        let start = Instant::now();
        while UnixStream::connect(&app.socket).is_err() {
            if start.elapsed() > START_DEADLINE {
                return Err(Failure::assert("open", "the daemon never accepted on its socket"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(app)
    }

    fn connect(&self) -> Result<Conn, String> {
        let stream = UnixStream::connect(&self.socket).map_err(|e| format!("connect: {e}"))?;
        stream.set_read_timeout(Some(CALL_DEADLINE)).map_err(|e| e.to_string())?;
        let reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        Ok(Conn { stream, reader })
    }

    fn send(&self, conn: &mut Conn, method: Method) -> Result<u64, String> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let line = json!({ "jsonrpc": "2.0", "id": id, "method": method.name(), "params": { "n": id } });
        let mut bytes = line.to_string().into_bytes();
        bytes.push(b'\n');
        conn.stream.write_all(&bytes).map_err(|e| format!("write: {e}"))?;
        Ok(id)
    }

    fn call(&self, conn: &mut Conn, method: Method) -> Reply {
        let sent = match self.send(conn, method) {
            Ok(id) => id,
            Err(why) => return Reply::Stuck { sent: 0, why },
        };
        let mut line = String::new();
        match conn.reader.read_line(&mut line) {
            Ok(0) => return Reply::Stuck { sent, why: "the daemon closed the connection".into() },
            Ok(_) => {}
            Err(e) => return Reply::Stuck { sent, why: format!("read: {e}") },
        }
        let msg: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        Reply::Answered { sent, got: vec![msg["id"].clone()], result: msg.get("result").cloned(), error: msg.get("error").cloned() }
    }

    fn apply(&self, action: Action) -> Reply {
        let mut slot = lock(&self.clients[action.client() % CLIENTS]);
        match action {
            Action::Connect { .. } => {
                if slot.is_none() {
                    match self.connect() {
                        Ok(c) => *slot = Some(c),
                        Err(why) => return Reply::Stuck { sent: 0, why },
                    }
                }
                Reply::Connected
            }
            Action::Call { method, .. } => match slot.as_mut() {
                Some(conn) => self.call(conn, method),
                None => Reply::NotConnected,
            },
            Action::Abandon { .. } => match slot.take() {
                Some(mut conn) => {
                    let _ = self.send(&mut conn, Method::Slow);
                    Reply::Closed
                }
                None => Reply::NotConnected,
            },
            Action::Close { .. } => {
                *slot = None;
                Reply::Closed
            }
        }
    }
}

pub struct RpcHost;

impl Host for RpcHost {
    type App = App;
    type Action = Action;
    type Reply = Reply;
    type Snap = Value;

    fn open(&self, ctx: &HostCtx) -> Result<App, Failure> {
        App::start(ctx.bug.as_deref() == Some(BUG))
    }

    fn act(&self, app: &mut App, action: Action, _ctx: &HostCtx) -> Result<Reply, Failure> {
        Ok(app.apply(action))
    }

    fn round(&self, app: &mut App, actions: Vec<Action>, _ctx: &HostCtx) -> Result<Vec<Reply>, Failure> {
        parallel_round(app, actions, |app: &App, action| Ok(app.apply(action)))
    }

    fn observe(&self, app: &App, _ctx: &HostCtx) -> Option<Value> {
        let open: Vec<bool> = app.clients.iter().map(|c| lock(c).is_some()).collect();
        Some(json!({ "clients": open, "slow_handlers": app.active.load(Ordering::SeqCst) }))
    }

    /// Handlers whose clients have gone end on the server's runtime; wait for them, up to the
    /// drain deadline, so `check` judges a quiet server.
    fn settle(&self, app: &mut App, _ctx: &HostCtx) -> Result<(), String> {
        let start = Instant::now();
        while app.active.load(Ordering::SeqCst) > 0 && start.elapsed() < DRAIN_DEADLINE {
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }

    fn close(&self, mut app: App, _ctx: &HostCtx) {
        for c in &app.clients {
            lock(c).take();
        }
        app.server.stop();
        // A handler still running holds the server's drain for five seconds; a failing trial
        // leaves that thread to finish on its own rather than stalling the next one.
        if app.active.load(Ordering::SeqCst) == 0
            && let Some(t) = app.thread.take()
        {
            let _ = t.join();
        }
        let _ = std::fs::remove_dir_all(&app.dir);
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// Answered calls.
    pub answered: u64,
}

pub struct RpcTest;

impl Test for RpcTest {
    type State = State;
    type Action = Action;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "daemon-rpc".to_owned(),
            description: Some(
                "every daemon request gets exactly one response with its id; a closed client never blocks another; no handler outlives its client"
                    .to_owned(),
            ),
            max_steps: Some(10),
            bug: Some(BUG.to_owned()),
            services: None,
            hosts: vec![HOST.to_owned()],
            concurrency: Some(2),
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host(HOST, RpcHost)
    }

    fn state(&self) -> State {
        State::default()
    }

    fn choices(&self, _w: &World<'_, State>) -> Vec<Choice<Action>> {
        let mut out = Vec::new();
        for client in 0..CLIENTS {
            out.push(Choice::exact(Action::Connect { client }).weight(2));
            out.push(Choice::exact(Action::Call { client, method: Method::Echo }).weight(3));
            out.push(Choice::exact(Action::Call { client, method: Method::Slow }).weight(2));
            out.push(Choice::exact(Action::Abandon { client }).weight(2));
            out.push(Choice::exact(Action::Close { client }));
        }
        out
    }

    fn act(&self, w: &mut World<'_, State>, action: Action) -> Result<(), Failure> {
        w.send(HOST, action);
        Ok(())
    }

    fn reply(&self, w: &mut World<'_, State>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let reply: Reply =
            serde_json::from_value(reply).map_err(|e| Failure::assert("reply", format!("the reply isn't a daemon reply: {e}")))?;
        let action: Action = sent.decode().map_err(|e| Failure::assert("reply", format!("the sent action doesn't decode: {e}")))?;
        match reply {
            Reply::Stuck { sent, why } => Err(Failure::assert("answered", format!("call {sent} got no answer: {why}"))),
            Reply::Answered { sent: id, got, result, error } => {
                expect_eq!("one-response-per-id", got, vec![json!(id)]);
                expect_eq!("no-error", error, None::<Value>);
                let expected = match action {
                    Action::Call { method: Method::Echo, .. } => json!({ "n": id }),
                    _ => json!("slow"),
                };
                expect_eq!("result", result, Some(expected));
                w.state.answered += 1;
                Ok(())
            }
            Reply::Connected | Reply::NotConnected | Reply::Closed => Ok(()),
        }
    }

    fn check(&self, w: &World<'_, State>) -> Result<(), Failure> {
        let app = w.app::<App>(HOST);
        let open = app.clients.iter().filter(|c| lock(c).is_some()).count();
        let running = app.active.load(Ordering::SeqCst);
        // A slow handler whose client is still connected may be mid-call only inside a step; at
        // quiet every call has been answered, so none may run.
        if running > 0 {
            return Err(Failure::mismatch(
                "handlers-drain",
                json!({ "slow_handlers": 0, "open_clients": open }),
                json!({ "slow_handlers": running, "open_clients": open }),
            ));
        }
        Ok(())
    }
}
