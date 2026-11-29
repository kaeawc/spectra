//! Desktop notifications for alerts (Go's `notify.go`, `notify_darwin.go` and
//! `notify_linux.go`): `osascript` on macOS, `notify-send` on Linux, and the rate limit in front.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_base::proc::{self, CancelToken, Cmd, Runner};

use super::model::Alert;
use super::sustained::diff;

const MINUTE: i64 = 60_000_000_000;

/// Tells the user about an alert.
pub trait Notifier: Send + Sync {
    fn notify(&self, cancel: &CancelToken, alert: &Alert) -> Result<(), String>;
}

/// Notifies nobody.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopNotifier;

impl Notifier for NoopNotifier {
    fn notify(&self, _cancel: &CancelToken, _alert: &Alert) -> Result<(), String> {
        Ok(())
    }
}

/// Posts a desktop notification through the host's tool (Go's `DesktopNotifier`).
pub struct DesktopNotifier {
    pub os: Kind,
    pub runner: Arc<dyn Runner>,
    /// Finds `notify-send` on Linux.
    pub fs: Arc<dyn Fs>,
    pub env: Arc<dyn Env>,
}

impl Notifier for DesktopNotifier {
    fn notify(&self, cancel: &CancelToken, a: &Alert) -> Result<(), String> {
        match self.os.resolve() {
            Kind::Darwin => {
                let script =
                    format!("display notification \"{}\" with title \"Spectra: {}\"", apple_escape(&a.detail), apple_escape(&a.title));
                let cmd = Cmd::new("osascript", ["-e", script.as_str()]).cancel(cancel.clone());
                proc::output(self.runner.as_ref(), &cmd).map(drop).map_err(|e| e.to_string())
            }
            Kind::Linux => {
                let Some(path) = spectra_host::devices::look_path(self.fs.as_ref(), self.env.as_ref(), "notify-send") else {
                    return Ok(());
                };
                let title = format!("Spectra: {}", a.title);
                let cmd = Cmd::new(path, [title.as_str(), a.detail.as_str()]).cancel(cancel.clone());
                proc::output(self.runner.as_ref(), &cmd).map(drop).map_err(|e| e.to_string())
            }
            Kind::Unknown => Ok(()),
        }
    }
}

/// Makes `s` safe inside an AppleScript string: control characters dropped, quotes and backslashes
/// escaped, at most 240 bytes (Go's `appleEscape`).
pub fn apple_escape(s: &str) -> String {
    let mut b = String::new();
    for r in s.chars() {
        if b.len() >= 240 {
            break;
        }
        if r.is_control() {
            continue;
        }
        if r == '\\' || r == '"' {
            b.push('\\');
        }
        b.push(r);
    }
    b
}

struct Limits {
    last: BTreeMap<String, Timestamp>,
    sent: Vec<Timestamp>,
}

/// Notifies an alert at most once per 15 minutes (critical ones always) and six times an hour
/// (Go's `RateLimitedNotifier`).
pub struct RateLimitedNotifier {
    pub inner: Option<Arc<dyn Notifier>>,
    pub clock: Arc<dyn Clock>,
    state: Mutex<Limits>,
}

impl RateLimitedNotifier {
    pub fn new(inner: Arc<dyn Notifier>, clock: Option<Arc<dyn Clock>>) -> RateLimitedNotifier {
        RateLimitedNotifier {
            inner: Some(inner),
            clock: clock.unwrap_or_else(|| Arc::new(SystemClock)),
            state: Mutex::new(Limits { last: BTreeMap::new(), sent: Vec::new() }),
        }
    }
}

impl Notifier for RateLimitedNotifier {
    fn notify(&self, cancel: &CancelToken, a: &Alert) -> Result<(), String> {
        let Some(inner) = &self.inner else { return Ok(()) };
        let at = self.clock.now();
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(prev) = st.last.get(&a.key)
                && diff(at, *prev) < 15 * MINUTE
                && a.severity != "critical"
            {
                return Ok(());
            }
            st.sent.retain(|v| diff(at, *v) < 60 * MINUTE);
            if st.sent.len() >= 6 {
                return Ok(());
            }
            st.last.insert(a.key.clone(), at);
            st.sent.push(at);
        }
        inner.notify(cancel, a)
    }
}
