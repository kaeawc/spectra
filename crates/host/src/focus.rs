//! The focused app and when each process was last focused (#864): which app is frontmost now,
//! and the per-process `last_focused_at` stamps the daemon records from app activations.
//!
//! macOS only. The frontmost app is `NSWorkspace.frontmostApplication` (through `spectra_sys`);
//! the stamps come from a running daemon, which observes
//! `NSWorkspaceDidActivateApplicationNotification`. Without a daemon only the focused app is
//! known. Linux reports no focus data: [`annotate`] leaves every row as it was.
//!
//! Only the activated process (the app's main process) is stamped; helpers and children are not.

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};
use spectra_base::hostos::Kind;

use crate::process::{Family, Info};
use crate::spawnorigin::START_TOLERANCE;

/// The frontmost application.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FocusedApp {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub bundle_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    /// The bundle's path, or the executable's when the app has no bundle.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
}

/// When one live process was last focused, keyed by pid and start time so a reused pid never
/// inherits another process's stamp.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stamp {
    pub pid: i64,
    pub start_time: GoTime,
    pub last_focused_at: GoTime,
}

/// The daemon's answer to `process.focus`: the app focused now (by the daemon's own observation)
/// and the stamps of the live processes it saw focused.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Recorded {
    pub focused: Option<FocusedApp>,
    pub processes: Vec<Stamp>,
}

/// Where focus facts come from. The real one is [`HostFocus`] (plus a daemon client in the
/// command layer); tests replay a [`FixedFocus`].
pub trait FocusSource: Send + Sync {
    /// The frontmost app now; `None` when there is none or it cannot be read (no GUI session).
    fn frontmost(&self) -> Option<FocusedApp>;
    /// The running daemon's stamps; `None` when no daemon answered.
    fn recorded(&self) -> Option<Recorded>;
}

/// This machine's frontmost app, through AppKit on macOS (nothing elsewhere), and no daemon.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostFocus;

impl FocusSource for HostFocus {
    #[cfg(target_os = "macos")]
    fn frontmost(&self) -> Option<FocusedApp> {
        spectra_sys::darwin::focus::frontmost_app().map(from_sys)
    }

    #[cfg(not(target_os = "macos"))]
    fn frontmost(&self) -> Option<FocusedApp> {
        None
    }

    fn recorded(&self) -> Option<Recorded> {
        None
    }
}

/// The FFI's description as a [`FocusedApp`].
#[cfg(target_os = "macos")]
pub fn from_sys(a: spectra_sys::darwin::focus::FrontApp) -> FocusedApp {
    FocusedApp { pid: i64::from(a.pid), bundle_id: a.bundle_id, name: a.name, path: a.path }
}

/// A fixed answer: no focus at all by default (what recorded contract cases replay).
#[derive(Clone, Debug, Default)]
pub struct FixedFocus {
    pub frontmost: Option<FocusedApp>,
    pub recorded: Option<Recorded>,
}

impl FocusSource for FixedFocus {
    fn frontmost(&self) -> Option<FocusedApp> {
        self.frontmost.clone()
    }

    fn recorded(&self) -> Option<Recorded> {
        self.recorded.clone()
    }
}

/// One reading of the focus facts, ready to apply to process rows.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reading {
    pub focused: Option<FocusedApp>,
    pub stamps: Vec<Stamp>,
}

/// Reads `source` for `os`: nothing off macOS. The focused app is the one this process sees, else
/// the daemon's; its process is stamped `now`, since it is focused at the moment of reading.
/// Times are shown in `tz`, as process start times are.
pub fn read(os: Kind, source: &dyn FocusSource, now: jiff::Timestamp, tz: &jiff::tz::TimeZone) -> Reading {
    if os.resolve() != Kind::Darwin {
        return Reading::default();
    }
    let local = |instant: jiff::Timestamp| GoTime { instant, offset: tz.to_offset(instant) };
    let recorded = source.recorded().unwrap_or_default();
    let mut stamps: Vec<Stamp> =
        recorded.processes.into_iter().map(|s| Stamp { last_focused_at: local(s.last_focused_at.instant), ..s }).collect();
    let focused = source.frontmost().or(recorded.focused);
    if let Some(f) = &focused {
        stamps.retain(|s| s.pid != f.pid);
        stamps.push(Stamp { pid: f.pid, start_time: GoTime::default(), last_focused_at: local(now) });
    }
    Reading { focused, stamps }
}

impl Reading {
    /// Whether this reading holds anything to apply.
    pub fn is_empty(&self) -> bool {
        self.focused.is_none() && self.stamps.is_empty()
    }
}

fn start_of(p: &Info) -> &GoTime {
    if p.start_time.is_zero() { &p.started_at } else { &p.start_time }
}

/// Whether `s` is `p`'s stamp: the same pid and, when the stamp has one, a start time within the
/// tolerance the spawn-origin records use (`ps` has 1s resolution).
fn stamp_matches(s: &Stamp, p: &Info) -> bool {
    if s.pid != p.pid {
        return false;
    }
    if s.start_time.is_zero() {
        return true;
    }
    let start = start_of(p);
    if start.is_zero() {
        return false;
    }
    let diff = s.start_time.instant.as_nanosecond() - start.instant.as_nanosecond();
    diff.abs() <= START_TOLERANCE.as_nanos() as i128
}

/// Marks the focused app's process and sets each process's `last_focused_at` from `reading`.
pub fn annotate(procs: &mut [Info], reading: &Reading) {
    if reading.is_empty() {
        return;
    }
    let focused = reading.focused.as_ref().map(|f| f.pid);
    for p in procs {
        p.focused = focused == Some(p.pid);
        p.last_focused_at = reading.stamps.iter().filter(|s| stamp_matches(s, p)).map(|s| s.last_focused_at).max_by_key(|t| t.instant);
    }
}

/// Sorts most recently focused first; processes never focused keep their order, last.
pub fn sort_by_last_focused(procs: &mut [Info]) {
    procs.sort_by(|a, b| newest_first(a.last_focused_at.as_ref(), b.last_focused_at.as_ref()));
}

/// Sorts families by their newest member stamp, the same way.
pub fn sort_families_by_last_focused(fams: &mut [Family]) {
    fams.sort_by(|a, b| newest_first(a.last_focused_at.as_ref(), b.last_focused_at.as_ref()));
}

fn newest_first(a: Option<&GoTime>, b: Option<&GoTime>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(a), Some(b)) => b.instant.cmp(&a.instant),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

#[cfg(test)]
mod tests;
