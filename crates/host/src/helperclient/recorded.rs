//! A helper that answers from a recorded exchange log: the Go build's contract cases record each
//! helper-client call (method, parameters) and the answer it got, and [`RecordedHelper`] replays
//! the answers in order through the same parameter building and result decoding as [`Client`],
//! logging what it was asked so a case can check the requests match too.
//!
//! [`Client`]: super::Client

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;

use super::{Call, EsSample, HelperError, HelperSource, LaunchdChangeResult, LaunchdPrepareResult, NetCaptureStart, ResultMap};

/// One recorded helper call and its answer.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Exchange {
    pub method: String,
    pub params: Value,
    /// The raw `result` JSON; absent when the response carried none.
    pub result: Option<String>,
    pub error: Option<ExchangeError>,
}

/// A recorded failure: `unavailable` (no helper), `rpc` (a JSON-RPC error with `code` and
/// `message`) or `other` (any other error, `message` its text).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ExchangeError {
    pub kind: String,
    pub code: i64,
    pub message: String,
}

impl ExchangeError {
    fn to_error(&self) -> HelperError {
        match self.kind.as_str() {
            "unavailable" => HelperError::Unavailable,
            "rpc" => HelperError::Rpc { code: self.code, message: self.message.clone() },
            _ => HelperError::Other(self.message.clone()),
        }
    }
}

/// Replays [`Exchange`]s in order; [`RecordedHelper::sent`] is what it was asked.
#[derive(Debug, Default)]
pub struct RecordedHelper {
    left: Mutex<VecDeque<Exchange>>,
    sent: Mutex<Vec<(String, Value)>>,
}

impl RecordedHelper {
    /// A helper that answers `exchanges` in order.
    pub fn new(exchanges: Vec<Exchange>) -> RecordedHelper {
        RecordedHelper { left: Mutex::new(exchanges.into()), sent: Mutex::new(Vec::new()) }
    }

    /// The methods and parameters asked so far, in order.
    pub fn sent(&self) -> Vec<(String, Value)> {
        self.sent.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl Call for RecordedHelper {
    fn call_raw(&self, method: &str, params: &Value, _timeout: Duration) -> Result<Option<Box<RawValue>>, HelperError> {
        self.sent.lock().unwrap_or_else(PoisonError::into_inner).push((method.to_string(), params.clone()));
        let Some(ex) = self.left.lock().unwrap_or_else(PoisonError::into_inner).pop_front() else {
            return Err(HelperError::Other(format!("recorded helper: no answer left for {method}")));
        };
        if let Some(e) = &ex.error {
            return Err(e.to_error());
        }
        ex.result.map(|r| RawValue::from_string(r).map_err(|e| HelperError::Other(format!("recorded helper: result: {e}")))).transpose()
    }
}

impl HelperSource for RecordedHelper {
    fn powermetrics_tasks(&self, duration_ms: i64) -> Result<Vec<u8>, HelperError> {
        super::powermetrics_tasks_via(self, duration_ms)
    }

    fn firewall_rules(&self) -> Result<Option<ResultMap>, HelperError> {
        super::firewall_rules_via(self)
    }

    fn net_capture_start(&self, opts: &NetCaptureStart) -> Result<Option<ResultMap>, HelperError> {
        super::net_capture_start_via(self, opts)
    }

    fn net_capture_stop(&self, handle: &str) -> Result<Option<ResultMap>, HelperError> {
        super::net_capture_stop_via(self, handle)
    }

    fn launchd_system_prepare(&self, label: &str, action: &str) -> Result<LaunchdPrepareResult, HelperError> {
        super::launchd_system_prepare_via(self, label, action)
    }

    fn launchd_system_change(&self, action: &str, token: &str) -> Result<LaunchdChangeResult, HelperError> {
        super::launchd_system_change_via(self, action, token)
    }

    fn systemd_system_prepare(&self, unit: &str, action: &str) -> Result<LaunchdPrepareResult, HelperError> {
        super::systemd_system_prepare_via(self, unit, action)
    }

    fn systemd_system_change(&self, action: &str, token: &str) -> Result<LaunchdChangeResult, HelperError> {
        super::systemd_system_change_via(self, action, token)
    }

    fn eslogger_sample(&self, duration_ms: i64, max_events: i64) -> Result<EsSample, HelperError> {
        super::eslogger_sample_via(self, duration_ms, max_events)
    }
}
