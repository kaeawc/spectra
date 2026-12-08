mod classify;
mod common;
mod config;
mod engine;
mod evaluate;
mod jvm;
mod notify;
mod origins;
mod proctable;
mod service;
mod spawn;
mod subqueue;
mod sustained;
mod sustained_service;
#[cfg(spectra_loom)]
mod ticker;

use spectra_base::gojson::GoTime;

pub(super) fn at(secs: i64) -> GoTime {
    let base: jiff::Timestamp = "2026-01-01T00:00:00Z".parse().expect("timestamp");
    GoTime::utc(base.checked_add(jiff::SignedDuration::from_secs(secs)).expect("in range"))
}
