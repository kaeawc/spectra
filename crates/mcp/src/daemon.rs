//! The running daemon as the MCP server reaches it (Go's `daemon.go` and `streamConnector`): a
//! lazily connected request client for the `host_health` and `alerts` tools and the two live
//! resources, a dedicated connection for the watcher's stream, and the local host sample a host
//! without a daemon is read from.
//!
//! The daemon is found through the command layer's `daemon` seam, so `SPECTRA_NO_DAEMON` and a
//! missing socket both read as "not running", and recorded cases replay a scripted daemon.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::value::RawValue;
use spectra_base::clock::Clock;
use spectra_base::gojson;
use spectra_base::logger;
use spectra_base::proc::CancelToken;
use spectra_cli::api::Ctx;
use spectra_cli::daemon::daemon_paths;
use spectra_daemon::client::{CallError, is_unavailable};
use spectra_daemon::hostwatch::{Alert as DaemonAlert, Collector, RealSys, Sample as DaemonSample, Sampler as _};
use spectra_daemon::stop::Stop;
use spectra_daemon::watchclient::{self, WatchClient};

use crate::ctx::{Cancel, lock};
use crate::live::{Alert, HostWatch, Sample, Stream, WatchError};
use crate::result::{ToolResult, tool_text_error};

/// Go's `defaultDaemonCallTimeout`.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(2);
/// Go's `localSampleTimeout`.
pub const LOCAL_SAMPLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Why a daemon call failed, as Go's `withDaemon` tells them apart.
#[derive(Debug)]
pub enum Failure {
    /// "spectra daemon is not running".
    Unavailable,
    /// "spectra daemon call timed out".
    Timeout,
    /// The daemon answered with an error, or its reply did not decode.
    Call(CallError),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Unavailable => f.write_str("spectra daemon is not running"),
            Failure::Timeout => f.write_str("spectra daemon call timed out"),
            Failure::Call(e) => e.fmt(f),
        }
    }
}

impl From<Failure> for WatchError {
    fn from(f: Failure) -> WatchError {
        match f {
            Failure::Unavailable => WatchError::Unavailable,
            Failure::Timeout => WatchError::Timeout,
            Failure::Call(e) => WatchError::Daemon(e.to_string()),
        }
    }
}

/// Go's `daemonToolError`.
pub fn tool_error(f: &Failure) -> ToolResult {
    let (error, message) = match f {
        Failure::Timeout => (
            "daemon_timeout",
            "the spectra daemon did not respond within 2s; check `spectra daemon status` / `spectra daemon logs`".to_string(),
        ),
        Failure::Unavailable => {
            ("daemon_unavailable", format!("{f}; start it with `spectra daemon start` or install it with `spectra daemon install`"))
        }
        Failure::Call(e) => ("daemon_error", e.to_string()),
    };
    tool_text_error(&serde_json::json!({ "error": error, "message": message }))
}

/// The daemon's request connection (Go's `s.daemon` and `withDaemon`). A call that finds the
/// connection gone is retried once on a new one; a call that times out drops the connection so
/// the next call starts clean. Calls are serialized, as Go's call slot does, and one tool call
/// has one deadline however many daemon calls it makes.
pub struct Link {
    ctx: Arc<Ctx>,
    timeout: Duration,
    client: Mutex<Option<WatchClient>>,
}

/// The connection one tool call uses: every call it makes draws on the call's single deadline.
pub struct Call<'a> {
    client: &'a WatchClient,
    clock: &'a dyn Clock,
    deadline: Timestamp,
}

impl Call<'_> {
    /// The client, limited to what is left of the deadline; a spent deadline is a timeout.
    fn armed(&self) -> Result<&WatchClient, CallError> {
        let left = self.deadline.duration_since(self.clock.now());
        if !left.is_positive() {
            return Err(CallError::Timeout);
        }
        self.client.set_timeout(left.unsigned_abs());
        Ok(self.client)
    }

    pub fn current(&self) -> Result<(DaemonSample, Option<Vec<DaemonAlert>>), CallError> {
        self.armed()?.current()
    }

    /// The daemon's newest `limit` samples; `None` is its `null`.
    pub fn samples(&self, limit: i64) -> Result<Option<Vec<DaemonSample>>, CallError> {
        self.armed()?.samples(None, limit)
    }

    pub fn alerts(&self, state: &str, limit: i64) -> Result<Option<Vec<DaemonAlert>>, CallError> {
        self.armed()?.alerts(state, limit)
    }

    pub fn ack(&self, id: &str) -> Result<DaemonAlert, CallError> {
        self.armed()?.ack(id)
    }
}

impl Link {
    pub fn new(ctx: Arc<Ctx>) -> Link {
        Link { ctx, timeout: CALL_TIMEOUT, client: Mutex::new(None) }
    }

    /// The same link with every tool call limited to `timeout`.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Link {
        self.timeout = timeout;
        self
    }

    /// Go's `watchclient.Connect`: no client when `SPECTRA_NO_DAEMON` turns the daemon off, its
    /// paths cannot be found, or nothing answers on its socket.
    fn dial(&self) -> Option<WatchClient> {
        if watchclient::disabled(self.ctx.env.as_ref()) {
            return None;
        }
        let paths = daemon_paths(&self.ctx, self.ctx.os.resolve()).ok()?;
        if paths.socket.is_empty() {
            return None;
        }
        self.ctx.daemon.discover(&paths).map(WatchClient::new)
    }

    /// Runs `f` on the connected client, within one deadline of `timeout`.
    pub fn with<T>(&self, f: impl Fn(&Call<'_>) -> Result<T, CallError>) -> Result<T, Failure> {
        let mut slot = lock(&self.client);
        let clock = self.ctx.clock.as_ref();
        let budget = jiff::SignedDuration::try_from(self.timeout).unwrap_or(jiff::SignedDuration::MAX);
        let deadline = clock.now().checked_add(budget).unwrap_or(Timestamp::MAX);
        for _ in 0..2 {
            if slot.is_none() {
                *slot = Some(self.dial().ok_or(Failure::Unavailable)?);
            }
            let client = slot.as_ref().ok_or(Failure::Unavailable)?;
            match f(&Call { client, clock, deadline }) {
                Ok(v) => return Ok(v),
                Err(CallError::Timeout) => {
                    drop_client(&mut slot);
                    return Err(Failure::Timeout);
                }
                Err(e) if !is_unavailable(&e) => return Err(Failure::Call(e)),
                Err(_) => drop_client(&mut slot),
            }
        }
        Err(Failure::Unavailable)
    }

    /// A dedicated connection for a stream: it owns the client's notification handler, so it
    /// cannot share the request client.
    fn stream(&self) -> Option<WatchClient> {
        self.dial()
    }
}

fn drop_client(slot: &mut Option<WatchClient>) {
    if let Some(c) = slot.take() {
        c.close();
    }
}

/// The daemon's alert as the live resources pass it through: the bytes Go's `json.Marshal` of
/// the decoded `hostwatch.Alert` writes.
fn raw_alert(a: &DaemonAlert) -> Alert {
    let text = gojson::to_vec(a).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    RawValue::from_string(text).unwrap_or_else(|_| RawValue::NULL.to_owned())
}

/// What a live resource reads of the daemon's sample.
pub fn sample_of(s: &DaemonSample) -> Sample {
    Sample {
        at: (!s.at.is_zero()).then_some(s.at.instant),
        ncpu: s.ncpu,
        load1: s.load1,
        load5: s.load5,
        load15: s.load15,
        memory_pressure: s.memory_pressure.clone(),
        swap_used_mb: s.swap_used_mb,
        mem_free_pct: s.mem_free_pct,
        data_free_gb: s.data_free_gb,
        thermal_throttled: s.thermal_throttled,
    }
}

/// The live resources' source over the running daemon, and the real host sampler for a host
/// without one.
pub struct DaemonWatch {
    ctx: Arc<Ctx>,
    link: Arc<Link>,
    collector: OnceLock<Collector>,
}

impl DaemonWatch {
    pub fn new(ctx: Arc<Ctx>, link: Arc<Link>) -> DaemonWatch {
        DaemonWatch { ctx, link, collector: OnceLock::new() }
    }

    /// Go's `hostwatch.Collector`, over the command layer's seams.
    fn collector(&self) -> &Collector {
        self.collector.get_or_init(|| {
            let c = &self.ctx;
            Collector::new(c.os, Arc::clone(&c.runner), Arc::clone(&c.clock), Arc::clone(&c.fs), Arc::new(RealSys), logger::discard())
        })
    }
}

impl HostWatch for DaemonWatch {
    fn current(&self, _: &Cancel) -> Result<(Sample, Vec<Alert>), WatchError> {
        let (sample, alerts) = self.link.with(|c| c.current())?;
        Ok((sample_of(&sample), alerts.unwrap_or_default().iter().map(raw_alert).collect()))
    }

    fn alerts(&self, _: &Cancel, state: &str, limit: i64) -> Result<Option<Vec<Alert>>, WatchError> {
        let alerts = self.link.with(|c| c.alerts(state, limit))?;
        Ok(alerts.map(|a| a.iter().map(raw_alert).collect()))
    }

    fn connect(&self) -> Option<Box<dyn Stream>> {
        self.link.stream().map(|client| Box::new(DaemonStream { client: Some(Arc::new(client)) }) as Box<dyn Stream>)
    }

    fn local_sample(&self, cancel: &Cancel) -> Result<Sample, String> {
        let token = CancelToken::new();
        let done = Arc::new(AtomicBool::new(false));
        let watchdog = {
            let (token, cancel, done) = (token.clone(), cancel.clone(), Arc::clone(&done));
            std::thread::spawn(move || {
                let mut left = LOCAL_SAMPLE_TIMEOUT;
                let tick = Duration::from_millis(20);
                while !done.load(Ordering::SeqCst) && !left.is_zero() {
                    if cancel.wait_timeout(tick) {
                        break;
                    }
                    left = left.saturating_sub(tick);
                }
                if !done.load(Ordering::SeqCst) {
                    token.cancel();
                }
            })
        };
        let sample = self.collector().collect(&token);
        done.store(true, Ordering::SeqCst);
        let _ = watchdog.join();
        sample.map(|s| sample_of(&s))
    }
}

/// What a stream's reader leaves for its consumer: an alert event happened, the newest sample,
/// and how the stream ended. Both are coalesced, so a consumer that falls behind loses nothing
/// the watcher needs and the daemon's pushes never queue up.
#[derive(Default)]
struct Pending {
    event: bool,
    sample: Option<DaemonSample>,
    end: Option<Result<(), String>>,
}

#[derive(Default)]
struct Mailbox {
    pending: Mutex<Pending>,
    cv: Condvar,
}

impl Mailbox {
    fn put(&self, f: impl FnOnce(&mut Pending)) {
        f(&mut lock(&self.pending));
        self.cv.notify_all();
    }

    /// Waits up to `d` for something to take.
    fn take(&self, d: Duration) -> Pending {
        let g = lock(&self.pending);
        let (mut g, _) = self
            .cv
            .wait_timeout_while(g, d, |p| !p.event && p.sample.is_none() && p.end.is_none())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *g)
    }
}

/// A dedicated daemon connection streaming alert events and host samples (Go's
/// `daemonStreamClient`).
struct DaemonStream {
    client: Option<Arc<WatchClient>>,
}

/// How often a stream looks at its cancellation.
const STREAM_TICK: Duration = Duration::from_millis(20);

impl Stream for DaemonStream {
    fn subscribe(&mut self, cancel: &Cancel, on_event: &mut dyn FnMut(), on_sample: &mut dyn FnMut(Sample)) -> Result<(), String> {
        let client = self.client.take().ok_or_else(|| "the stream was already used".to_string())?;
        let mail = Arc::new(Mailbox::default());
        let stop = Stop::new();
        let reader: JoinHandle<()> = {
            let (mail, stop, client) = (Arc::clone(&mail), stop.clone(), Arc::clone(&client));
            std::thread::spawn(move || {
                let (on_ev, on_s) = (Arc::clone(&mail), Arc::clone(&mail));
                let res = client.subscribe(&stop, true, move |_| on_ev.put(|p| p.event = true), move |s| on_s.put(|p| p.sample = Some(s)));
                client.close();
                mail.put(|p| p.end = Some(res));
            })
        };
        let result = loop {
            if cancel.is_cancelled() {
                stop.stop();
                // A daemon that never answers `alerts.subscribe` holds the reader in that call,
                // which only the connection closing ends.
                client.close();
            }
            let got = mail.take(STREAM_TICK);
            if got.event {
                on_event();
            }
            if let Some(s) = got.sample {
                on_sample(sample_of(&s));
            }
            if let Some(end) = got.end {
                break end;
            }
        };
        let _ = reader.join();
        if cancel.is_cancelled() { Ok(()) } else { result }
    }
}

#[cfg(test)]
mod mailbox_tests {
    use super::*;

    fn sample(load1: f64) -> DaemonSample {
        DaemonSample { load1, ..DaemonSample::default() }
    }

    // A consumer that falls behind is handed only the newest sample, never the ones it missed.
    #[test]
    fn a_stalled_consumer_takes_only_the_newest_sample() {
        let mail = Mailbox::default();
        for i in 0..60 {
            mail.put(|p| p.sample = Some(sample(100.0 + f64::from(i))));
        }
        mail.put(|p| p.event = true);
        mail.put(|p| p.event = true);
        let got = mail.take(Duration::ZERO);
        assert_eq!(got.sample.map(|s| s.load1), Some(159.0));
        assert!(got.event, "the events coalesce into one");
        let next = mail.take(Duration::ZERO);
        assert!(next.sample.is_none() && !next.event && next.end.is_none(), "nothing is left queued behind it");
    }
}
