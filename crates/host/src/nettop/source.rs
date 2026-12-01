//! Where a basis's counters come from (Go's `Source`, `SourceFor`, `nettopMeasurer` and
//! `ssSampler`): `nettop` measuring each interval on macOS, `ss` polled on Linux. Each run of the
//! tool dies with the window: [`with_cancel`] turns the `cancelled` check into the run's
//! [`CancelToken`].

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use spectra_base::hostos::{Kind, Unsupported};
use spectra_base::proc::{CancelToken, Cmd, Runner};

use super::{BASIS_NETTOP, BASIS_SS_TCP, Counter, SECOND, SampleError};
use crate::netstate::{self, SocketBytes};

/// How long one measuring run may overrun its interval before it is killed and counted as
/// failed.
const MEASURE_SLACK: Duration = Duration::from_secs(30);

/// How long one ss poll may take.
const SS_TIMEOUT: Duration = Duration::from_secs(10);

/// The shortest interval the ss source accepts (100ms).
pub const MIN_SS_INTERVAL: i64 = 100_000_000;

/// A basis and the tool behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub basis: &'static str,
    pub tool: &'static str,
    /// Whether the tool measures each interval itself (nettop) rather than being polled (ss).
    pub measures: bool,
    /// The interval granularity the tool supports, in nanoseconds; 0 when any.
    pub step: i64,
    /// The shortest interval the source accepts, in nanoseconds; 0 when any.
    pub min_interval: i64,
}

impl Source {
    /// Go's `Round`: `d` rounded up to a multiple of the step.
    pub fn round(&self, d: i64) -> i64 {
        if self.step <= 0 || d <= 0 || d % self.step == 0 {
            return d;
        }
        (d / self.step + 1) * self.step
    }
}

/// Go's `SourceFor`.
pub fn source_for(kind: Kind) -> Result<Source, Unsupported> {
    match kind.resolve() {
        Kind::Darwin => Ok(Source { basis: BASIS_NETTOP, tool: "nettop", measures: true, step: SECOND, min_interval: 0 }),
        Kind::Linux => Ok(Source { basis: BASIS_SS_TCP, tool: "ss", measures: false, step: 0, min_interval: MIN_SS_INTERVAL }),
        other => Err(Unsupported::new("network top", other)),
    }
}

/// Runs `f` with a token that is cancelled as soon as `cancelled()` turns true, so a tool run
/// dies with the window (Go's context).
pub fn with_cancel<T>(cancelled: &(dyn Fn() -> bool + Sync), f: impl FnOnce(CancelToken) -> T) -> T {
    let token = CancelToken::new();
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let watcher = s.spawn(|| {
            while !done.load(Ordering::SeqCst) {
                if cancelled() {
                    token.cancel();
                    return;
                }
                std::thread::park_timeout(Duration::from_millis(20));
            }
        });
        let out = f(token.clone());
        done.store(true, Ordering::SeqCst);
        watcher.thread().unpark();
        out
    })
}

/// Go's `nettopMeasurer`: one `nettop` delta run of `interval` nanoseconds, killed after the
/// interval plus [`MEASURE_SLACK`] or when `token` is cancelled.
pub fn nettop_measure(runner: &dyn Runner, interval: i64, token: CancelToken) -> Result<Vec<Counter>, SampleError> {
    let d = Duration::from_nanos(u64::try_from(interval).unwrap_or(0));
    let template = Cmd::default().timeout(d + MEASURE_SLACK).cancel(token);
    let rows = netstate::collect_process_bytes(runner, d, &template).map_err(SampleError::from_tool)?;
    Ok(rows
        .into_iter()
        .map(|r| Counter { pid: r.pid, command: r.command, r#in: r.bytes_in, out: r.bytes_out, ..Counter::default() })
        .collect())
}

/// Go's `ssSampler`: one `ss -tinpeH` poll under [`SS_TIMEOUT`], loopback sockets dropped.
pub fn ss_sample(runner: &dyn Runner, token: CancelToken) -> Result<Vec<Counter>, SampleError> {
    let template = Cmd::default().timeout(SS_TIMEOUT).cancel(token);
    let socks = netstate::collect_socket_bytes(runner, &template).map_err(SampleError::from_tool)?;
    Ok(socks
        .into_iter()
        .filter(|s| !is_loopback(&s.remote_addr))
        .map(|s| Counter {
            pid: s.pid,
            command: s.command.clone(),
            socket: socket_id(&s),
            remote: s.remote_addr.clone(),
            r#in: s.bytes_in,
            out: s.bytes_out,
            start: 0,
        })
        .collect())
}

/// Go's `socketID`: the kernel cookie when ss prints one, else the endpoints.
pub fn socket_id(s: &SocketBytes) -> String {
    if s.cookie.is_empty() { format!("{}->{}", s.local_addr, s.remote_addr) } else { format!("sk:{}", s.cookie) }
}

/// Go's `isLoopback` for an ss `addr:port` (`[v6]:port`, `v6%zone:port`).
pub fn is_loopback(addr_port: &str) -> bool {
    let mut host = addr_port;
    if let Some(i) = host.rfind(':') {
        host = &host[..i];
    }
    host = host.strip_prefix('[').unwrap_or(host);
    host = host.strip_suffix(']').unwrap_or(host);
    if let Some(i) = host.find('%') {
        host = &host[..i];
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
        Err(_) => false,
    }
}
