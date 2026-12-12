//! Model 1: the daemon's JSON-RPC server over its Unix socket (#1289).
//!
//! The host runs a real [`Server`] in a short temporary directory with two test methods:
//! `test.echo` answers its params at once, and `test.gate` holds its reply until the model
//! releases the gate, or ends when its caller's connection closes (`Request::done`). Up to three
//! [`Client`]s connect, call, close mid-call and reconnect, two actions per step on scoped
//! threads.
//!
//! Invariants, judged at quiet:
//! - `one-response`: every request gets exactly one response, carrying its own id (the echoed
//!   token); a held call is answered once released, and fails `Closed` once its client closes.
//! - `closed-client-isolated`: an echo never times out, whatever another client left behind.
//! - `no-leaked-handlers`: a held handler ends once its client closes.
//!
//! The planted bug `ignore-done` makes `test.gate` ignore `Request::done`, which leaks a handler
//! for every closed client that had a call held.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use spectra_base::clock::{Sleeper, SystemClock, SystemSleeper};
use spectra_daemon::client::CallError;
use spectra_daemon::server::{HandlerError, Options, Request, Server, reply};
use spectra_daemon::{Client, Paths};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, parallel_round};

use crate::wait::Watched;

pub const BUG: &str = "ignore-done";
const HOST: &str = "daemon";
const CLIENTS: u8 = 3;
/// A call that should be answered and isn't by then is a hang (the live report was a 15s
/// `whatswrong.current` timeout under load).
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// A held call waits for its release or its client's close, never for this.
const HELD_TIMEOUT: Duration = Duration::from_secs(60);
/// How long quiet waits for the server to answer what it should and drop what it should.
const SETTLE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Connect {
        client: u8,
    },
    /// `token` is filled in by the model's `act`, so concurrent sends stay deterministic.
    Echo {
        client: u8,
        token: u64,
    },
    Hold {
        client: u8,
        token: u64,
    },
    Release,
    Close {
        client: u8,
    },
}

/// Every reply is the same: what a call returned is judged by the host (a racing close makes it
/// timing-dependent), so replays compare equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ack {
    Ok,
}

/// How a held call ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Outcome {
    Answered(u64),
    Closed,
    Failed(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct HeldCall {
    pub client: u8,
    /// Which connection of `client` made the call.
    pub epoch: u64,
    /// The gate generation the call waits to pass.
    pub generation: u64,
    pub outcome: Option<Outcome>,
}

/// What the host's threads and the server's handlers report.
#[derive(Default, Debug)]
pub struct Shared {
    pub held: BTreeMap<u64, HeldCall>,
    /// Tokens whose `test.gate` handler is running.
    pub active: BTreeSet<u64>,
    /// Connections closed by the model, by `(client, epoch)`.
    pub closed: BTreeSet<(u8, u64)>,
    pub generation: u64,
    /// Echoes that were answered wrongly: `(token, what came back)`.
    pub bad_echoes: Vec<(u64, String)>,
}

impl Shared {
    fn released(&self, call: &HeldCall) -> bool {
        self.generation > call.generation
    }

    fn is_closed(&self, call: &HeldCall) -> bool {
        self.closed.contains(&(call.client, call.epoch))
    }

    /// Whether everything the server should have answered or dropped is answered or dropped.
    fn quiet(&self) -> bool {
        self.held.iter().all(|(token, call)| match &call.outcome {
            Some(_) => !self.active.contains(token),
            None => !self.released(call) && !self.is_closed(call) && self.active.contains(token),
        })
    }
}

struct Slot {
    client: Option<Arc<Client>>,
    epoch: u64,
}

pub struct DaemonApp {
    paths: Paths,
    server: Server,
    stop: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    done: Mutex<std::sync::mpsc::Receiver<()>>,
    gate: tokio::sync::watch::Sender<u64>,
    slots: Vec<Mutex<Slot>>,
    pub shared: Arc<Watched<Shared>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Deserialize)]
struct HoldParams {
    token: u64,
    generation: u64,
}

/// Counts a `test.gate` handler as running until it is dropped, however it ends.
struct ActiveGuard {
    shared: Arc<Watched<Shared>>,
    token: u64,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.shared.changed(|s| s.active.remove(&self.token));
    }
}

fn register(server: &Server, shared: &Arc<Watched<Shared>>, gate: &tokio::sync::watch::Sender<u64>, ignore_done: bool) {
    server.register(
        "test.echo",
        Arc::new(|req: Request| {
            Box::pin(async move {
                let params: Value = req.params.as_deref().map_or(Value::Null, |p| serde_json::from_str(p.get()).unwrap_or(Value::Null));
                reply(&params)
            })
        }),
    );
    let shared = Arc::clone(shared);
    let gate = gate.clone();
    server.register(
        "test.gate",
        Arc::new(move |req: Request| {
            let shared = Arc::clone(&shared);
            let mut rx = gate.subscribe();
            Box::pin(async move {
                let p: HoldParams = req
                    .params
                    .as_deref()
                    .and_then(|p| serde_json::from_str(p.get()).ok())
                    .ok_or_else(|| HandlerError::invalid_params("token and generation"))?;
                shared.changed(|s| s.active.insert(p.token));
                let _guard = ActiveGuard { shared, token: p.token };
                let released = rx.wait_for(|g| *g > p.generation);
                if ignore_done {
                    let _ = released.await;
                } else {
                    tokio::select! {
                        _ = released => {}
                        () = req.done.wait() => return Err(HandlerError::internal("client gone")),
                    }
                }
                reply(&serde_json::json!({ "token": p.token }))
            })
        }),
    );
}

/// A directory short enough for a socket path (`$TMPDIR` on macOS is not).
fn short_dir() -> Result<String, Failure> {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    for _ in 0..1000 {
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = format!("/tmp/sdtear-{}-{n}", std::process::id());
        if std::fs::create_dir(&dir).is_ok() {
            return Ok(dir);
        }
    }
    Err(Failure::assert("open", "no temporary directory for the socket"))
}

fn token_of(raw: Option<&RawValue>) -> Option<u64> {
    let v: Value = serde_json::from_str(raw?.get()).ok()?;
    v.get("token")?.as_u64()
}

impl DaemonApp {
    fn open(bug: bool) -> Result<DaemonApp, Failure> {
        let dir = short_dir()?;
        let paths = Paths::in_dir(&dir);
        let server = Server::new(Options { paths: paths.clone(), version: "tear".into(), ..Options::default() });
        let shared = Arc::new(Watched::new(Shared::default()));
        let (gate, _) = tokio::sync::watch::channel(0_u64);
        register(&server, &shared, &gate, bug);
        let (stop, cancel) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done) = std::sync::mpsc::channel();
        let s = server.clone();
        std::thread::spawn(move || {
            let _ = s.run_blocking(async {
                let _ = cancel.await;
            });
            let _ = done_tx.send(());
        });
        let app = DaemonApp {
            paths,
            server,
            stop: Mutex::new(Some(stop)),
            done: Mutex::new(done),
            gate,
            slots: (0..CLIENTS).map(|_| Mutex::new(Slot { client: None, epoch: 0 })).collect(),
            shared,
        };
        if let Err(e) = app.wait_for_socket() {
            app.shut_down();
            return Err(e);
        }
        Ok(app)
    }

    fn wait_for_socket(&self) -> Result<(), Failure> {
        let clock = SystemClock;
        let start = spectra_base::clock::Clock::now(&clock);
        loop {
            if let Ok(c) = Client::dial(&self.paths.socket) {
                c.close();
                return Ok(());
            }
            if spectra_base::clock::Clock::now(&clock).duration_since(start) > jiff::SignedDuration::from_secs(5) {
                return Err(Failure::assert("open", "the daemon did not listen within 5s"));
            }
            SystemSleeper.sleep(Duration::from_millis(5));
        }
    }

    fn client(&self, client: u8) -> Option<(Arc<Client>, u64)> {
        let slot = lock(self.slots.get(usize::from(client))?);
        slot.client.clone().map(|c| (c, slot.epoch))
    }

    pub fn connected(&self, client: u8) -> bool {
        self.client(client).is_some()
    }

    pub fn holding(&self) -> bool {
        let s = self.shared.lock();
        s.held.values().any(|c| c.outcome.is_none() && !s.released(c))
    }

    fn apply(&self, action: Action) -> Result<Ack, Failure> {
        match action {
            Action::Connect { client } => self.connect(client)?,
            Action::Echo { client, token } => self.echo(client, token)?,
            Action::Hold { client, token } => self.hold(client, token),
            Action::Release => {
                let generation = self.shared.changed(|s| {
                    s.generation += 1;
                    s.generation
                });
                self.gate.send_replace(generation);
            }
            Action::Close { client } => self.close(client),
        }
        Ok(Ack::Ok)
    }

    fn connect(&self, client: u8) -> Result<(), Failure> {
        let Some(slot) = self.slots.get(usize::from(client)) else { return Ok(()) };
        let mut slot = lock(slot);
        if slot.client.is_none() {
            let c = Client::dial(&self.paths.socket).map_err(|e| Failure::assert("connect", e))?;
            slot.client = Some(Arc::new(c));
            slot.epoch += 1;
        }
        Ok(())
    }

    fn echo(&self, client: u8, token: u64) -> Result<(), Failure> {
        let Some((c, epoch)) = self.client(client) else { return Ok(()) };
        let params =
            serde_json::value::to_raw_value(&serde_json::json!({ "token": token })).map_err(|e| Failure::assert("echo", e.to_string()))?;
        match c.call_raw("test.echo", Some(&params), CALL_TIMEOUT) {
            Ok(raw) if token_of(raw.as_deref()) == Some(token) => Ok(()),
            Ok(raw) => {
                let got = raw.map_or_else(|| "no result".to_string(), |r| r.get().to_string());
                self.shared.changed(|s| s.bad_echoes.push((token, got)));
                Ok(())
            }
            // A close racing this call in the same round.
            Err(CallError::Closed | CallError::Send(_)) if self.shared.lock().closed.contains(&(client, epoch)) => Ok(()),
            Err(CallError::Timeout) => Err(Failure::assert(
                "closed-client-isolated",
                format!("echo {token} on client {client} had no reply within {CALL_TIMEOUT:?}"),
            )),
            Err(e) => Err(Failure::assert("one-response", format!("echo {token} on client {client}: {e}"))),
        }
    }

    fn hold(&self, client: u8, token: u64) {
        let Some((c, epoch)) = self.client(client) else { return };
        let generation = self.shared.changed(|s| {
            let generation = s.generation;
            s.held.insert(token, HeldCall { client, epoch, generation, outcome: None });
            generation
        });
        let shared = Arc::clone(&self.shared);
        std::thread::spawn(move || {
            let params = serde_json::value::to_raw_value(&serde_json::json!({ "token": token, "generation": generation }));
            let outcome = match params.map(|p| c.call_raw("test.gate", Some(&p), HELD_TIMEOUT)) {
                Ok(Ok(raw)) => token_of(raw.as_deref()).map_or_else(|| Outcome::Failed("no token".into()), Outcome::Answered),
                // Closing races the write as well as the reply.
                Ok(Err(CallError::Closed | CallError::Send(_))) => Outcome::Closed,
                Ok(Err(e)) => Outcome::Failed(e.to_string()),
                Err(e) => Outcome::Failed(e.to_string()),
            };
            shared.changed(|s| {
                if let Some(call) = s.held.get_mut(&token) {
                    call.outcome = Some(outcome);
                }
            });
        });
        // Returns once the server runs the handler (or the call already ended), so a close in a
        // later step always finds the handler running.
        self.shared.wait(SETTLE, |s| s.active.contains(&token) || s.held.get(&token).is_some_and(|c| c.outcome.is_some()));
    }

    fn close(&self, client: u8) {
        let Some(slot) = self.slots.get(usize::from(client)) else { return };
        let mut slot = lock(slot);
        if let Some(c) = slot.client.take() {
            let epoch = slot.epoch;
            self.shared.changed(|s| s.closed.insert((client, epoch)));
            c.close();
        }
    }

    fn shut_down(&self) {
        let generation = self.shared.changed(|s| {
            s.generation += 1;
            s.generation
        });
        self.gate.send_replace(generation);
        for client in 0..CLIENTS {
            self.close(client);
        }
        self.server.stop();
        if let Some(stop) = lock(&self.stop).take() {
            let _ = stop.send(());
        }
        // Removing the directory under a server that is still running would pull its socket away;
        // a server that didn't stop in time leaves the directory behind instead.
        if lock(&self.done).recv_timeout(Duration::from_secs(10)).is_ok() {
            let _ = std::fs::remove_dir_all(&self.paths.dir);
        }
    }
}

/// The invariants, over what the host recorded once quiet.
pub fn check_shared(s: &Shared) -> Result<(), Failure> {
    if let Some((token, got)) = s.bad_echoes.first() {
        return Err(Failure::mismatch("one-response", serde_json::json!({ "token": token }), got));
    }
    for (token, call) in &s.held {
        match &call.outcome {
            Some(Outcome::Answered(t)) if t != token => return Err(Failure::mismatch("one-response", token, t)),
            Some(Outcome::Closed) if !s.is_closed(call) => {
                return Err(Failure::assert("one-response", format!("held call {token} failed Closed on an open client")));
            }
            Some(Outcome::Failed(e)) => return Err(Failure::assert("one-response", format!("held call {token}: {e}"))),
            None if s.released(call) => {
                return Err(Failure::assert("one-response", format!("held call {token} was released but not answered")));
            }
            None if s.is_closed(call) => {
                return Err(Failure::assert("one-response", format!("held call {token} still waits after its client closed")));
            }
            None if !s.active.contains(token) => {
                return Err(Failure::assert("one-response", format!("held call {token} never reached its handler")));
            }
            _ => {}
        }
    }
    let waiting: BTreeSet<u64> = s.held.iter().filter(|(_, c)| c.outcome.is_none()).map(|(t, _)| *t).collect();
    let leaked: Vec<u64> = s.active.difference(&waiting).copied().collect();
    if !leaked.is_empty() {
        return Err(Failure::assert("no-leaked-handlers", format!("handlers still running for finished calls {leaked:?}")));
    }
    Ok(())
}

pub struct DaemonHost;

impl Host for DaemonHost {
    type App = DaemonApp;
    type Action = Action;
    type Reply = Ack;
    type Snap = Value;

    fn open(&self, ctx: &HostCtx) -> Result<DaemonApp, Failure> {
        DaemonApp::open(ctx.bug.as_deref() == Some(BUG))
    }

    fn act(&self, app: &mut DaemonApp, action: Action, _ctx: &HostCtx) -> Result<Ack, Failure> {
        app.apply(action)
    }

    fn round(&self, app: &mut DaemonApp, actions: Vec<Action>, _ctx: &HostCtx) -> Result<Vec<Ack>, Failure> {
        parallel_round(app, actions, |app: &DaemonApp, action| app.apply(action))
    }

    fn settle(&self, app: &mut DaemonApp, _ctx: &HostCtx) -> Result<(), String> {
        // A leak never quiets; `check` names it once the wait is over.
        app.shared.wait(SETTLE, Shared::quiet);
        Ok(())
    }

    fn close(&self, app: DaemonApp, _ctx: &HostCtx) {
        app.shut_down();
    }
}

#[derive(Debug, Default, Serialize)]
pub struct RpcState {
    pub next_token: u64,
}

pub struct RpcTest;

impl Test for RpcTest {
    type State = RpcState;
    type Action = Action;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "daemon-rpc".to_owned(),
            description: Some("the daemon's JSON-RPC server: clients connect, call, close mid-call and reconnect".to_owned()),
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
        Hosts::new().host(HOST, DaemonHost)
    }

    fn state(&self) -> RpcState {
        RpcState::default()
    }

    fn choices(&self, w: &World<'_, RpcState>) -> Vec<Choice<Action>> {
        let app = w.app::<DaemonApp>(HOST);
        let mut out = Vec::new();
        for client in 0..CLIENTS {
            if app.connected(client) {
                out.push(Choice::exact(Action::Echo { client, token: 0 }).weight(3));
                out.push(Choice::exact(Action::Hold { client, token: 0 }).weight(2));
                out.push(Choice::exact(Action::Close { client }));
            } else {
                out.push(Choice::exact(Action::Connect { client }).weight(2));
            }
        }
        if app.holding() {
            out.push(Choice::exact(Action::Release));
        }
        out
    }

    fn act(&self, w: &mut World<'_, RpcState>, action: Action) -> Result<(), Failure> {
        let action = match action {
            Action::Echo { client, .. } | Action::Hold { client, .. } => {
                w.state.next_token += 1;
                let token = w.state.next_token;
                if matches!(action, Action::Echo { .. }) { Action::Echo { client, token } } else { Action::Hold { client, token } }
            }
            other => other,
        };
        w.send(HOST, action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, RpcState>, _sent: &Sent, reply: Value) -> Result<(), Failure> {
        let _: Ack = serde_json::from_value(reply).map_err(|e| Failure::assert("reply", format!("not an ack: {e}")))?;
        Ok(())
    }

    fn check(&self, w: &World<'_, RpcState>) -> Result<(), Failure> {
        check_shared(&w.app::<DaemonApp>(HOST).shared.lock())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(app: &DaemonApp, actions: &[Action]) {
        for a in actions {
            app.apply(*a).expect("action");
        }
        app.shared.wait(SETTLE, Shared::quiet);
    }

    #[test]
    fn a_closed_client_ends_its_held_handler() {
        let app = DaemonApp::open(false).expect("open");
        run(
            &app,
            &[
                Action::Connect { client: 0 },
                Action::Connect { client: 1 },
                Action::Hold { client: 0, token: 1 },
                Action::Hold { client: 1, token: 2 },
                Action::Echo { client: 1, token: 3 },
            ],
        );
        check_shared(&app.shared.lock()).expect("two held calls are waiting");
        run(&app, &[Action::Close { client: 0 }, Action::Echo { client: 1, token: 4 }]);
        check_shared(&app.shared.lock()).expect("the closed client's handler ended");
        run(&app, &[Action::Release]);
        check_shared(&app.shared.lock()).expect("the released call was answered");
        assert_eq!(app.shared.lock().held.get(&2).and_then(|c| c.outcome.clone()), Some(Outcome::Answered(2)));
        app.shut_down();
    }

    #[test]
    fn the_planted_bug_leaks_a_handler() {
        let app = DaemonApp::open(true).expect("open");
        run(&app, &[Action::Connect { client: 0 }, Action::Hold { client: 0, token: 1 }, Action::Close { client: 0 }]);
        let err = check_shared(&app.shared.lock()).expect_err("the handler outlives its client");
        assert_eq!(err.name.as_deref(), Some("no-leaked-handlers"));
        app.shut_down();
    }
}
