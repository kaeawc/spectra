//! A whole bounded trace in one document (Go's `report.go`): the events the CLI streams as JSON
//! lines, then its final summary line.

use std::fmt;
use std::time::Duration;

use serde::Serialize;
use spectra_base::gojson::{self, GoDuration};

use super::{Config, Event, Summary, run};
use crate::process::Info;

/// Go's `ErrInvalidOptions` text: a non-positive interval or duration, or a negative pid.
pub const ERR_INVALID_OPTIONS: &str = "interval and duration must be positive and pid must not be negative";
/// Go's `ErrIntervalTooLong` text: an interval longer than the duration.
pub const ERR_INTERVAL_TOO_LONG: &str = "interval must not exceed duration";

/// A trace's inputs (the CLI's flags), durations as Go's signed nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub interval: GoDuration,
    pub duration: GoDuration,
    /// Scopes the trace to this process and its descendants; 0 is all.
    pub pid: i64,
}

impl Default for Options {
    /// Go's `DefaultOptions`: the CLI flag defaults.
    fn default() -> Self {
        Options {
            interval: GoDuration::from_std(Duration::from_millis(250)),
            duration: GoDuration::from_std(Duration::from_secs(10)),
            pid: 0,
        }
    }
}

/// Why options are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionsError {
    /// Go's `ErrInvalidOptions`.
    Invalid,
    /// Go's `ErrIntervalTooLong`.
    IntervalTooLong,
}

impl fmt::Display for OptionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OptionsError::Invalid => ERR_INVALID_OPTIONS,
            OptionsError::IntervalTooLong => ERR_INTERVAL_TOO_LONG,
        })
    }
}

impl std::error::Error for OptionsError {}

/// Go's `Validate`: rejects the option values the CLI rejects as usage errors.
pub fn validate(o: &Options) -> Result<(), OptionsError> {
    if o.interval.0 <= 0 || o.duration.0 <= 0 || o.pid < 0 {
        return Err(OptionsError::Invalid);
    }
    if o.interval.0 > o.duration.0 {
        return Err(OptionsError::IntervalTooLong);
    }
    Ok(())
}

/// A whole bounded trace in one document (Go's `Report`).
#[derive(Clone, Debug, Serialize)]
pub struct TraceReport {
    pub events: Vec<Event>,
    /// Events past the cap; the summary still counts them.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub events_dropped: i64,
    /// The one-off notices the CLI writes to stderr.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub notes: Vec<String>,
    pub summary: Summary,
}

/// Why a trace produced no report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceError {
    /// Go's `pid %d: pid not found in the process table`.
    RootNotFound(i64),
}

impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TraceError::RootNotFound(pid) => write!(f, "pid {pid}: pid not found in the process table"),
        }
    }
}

impl std::error::Error for TraceError {}

/// The host seams a trace needs (Go's `Deps`).
pub struct Deps<'a> {
    pub collect: &'a dyn Fn() -> Vec<Info>,
    pub clock: &'a dyn spectra_base::clock::Clock,
    pub sleeper: &'a dyn spectra_base::clock::Sleeper,
    pub interrupted: &'a dyn Fn() -> bool,
    pub tz: &'a jiff::tz::TimeZone,
    /// Go's `Duration.String`, for the summary's note.
    pub format_duration: &'a dyn Fn(i64) -> String,
    /// This process's direct children (the tracer's own `ps` runs) are hidden.
    pub self_pid: i64,
}

/// Go's `Trace`: runs a trace to completion and collects it, keeping at most `max_events` events
/// (0 keeps all). `opts` must already be valid.
pub fn trace(
    opts: &Options,
    deps: &Deps<'_>,
    max_events: usize,
    mut progress: Option<&mut dyn FnMut(Duration, i64)>,
) -> Result<TraceReport, TraceError> {
    let mut events: Vec<Event> = Vec::new();
    let mut dropped = 0;
    let mut notes: Vec<String> = Vec::new();
    let sum = {
        let mut emit = |e: Event| {
            if max_events > 0 && events.len() >= max_events {
                dropped += 1;
                return;
            }
            events.push(e);
        };
        let mut notify = |m: &str| notes.push(m.to_string());
        let mut cfg = Config {
            collect: deps.collect,
            clock: deps.clock,
            sleeper: deps.sleeper,
            interrupted: deps.interrupted,
            tz: deps.tz,
            format_duration: deps.format_duration,
            interval: Duration::from_nanos(u64::try_from(opts.interval.0).unwrap_or(0)),
            duration: Duration::from_nanos(u64::try_from(opts.duration.0).unwrap_or(0)),
            root: opts.pid,
            ignore_children_of: deps.self_pid,
            emit: &mut emit,
            notify: Some(&mut notify),
            progress: progress.as_mut().map(|p| &mut **p as &mut dyn FnMut(Duration, i64)),
        };
        run(&mut cfg)
    };
    if sum.root_not_found {
        return Err(TraceError::RootNotFound(opts.pid));
    }
    Ok(TraceReport { events, events_dropped: dropped, notes, summary: sum })
}
