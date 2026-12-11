//! Host-wide CPU: how the time of every logical core split between user, system and idle over
//! the window between two tick samples. Unlike a sum over processes, it counts work that has no
//! long-lived process and can't overcount short ones.
//!
//! - Linux reads the aggregate `cpu` line of `/proc/stat`.
//! - macOS has no backend yet and reads `None`.

use std::path::Path;

use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;

/// Cumulative ticks since boot, summed over every logical core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ticks {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl Ticks {
    fn fields(&self) -> [u64; 8] {
        [self.user, self.nice, self.system, self.idle, self.iowait, self.irq, self.softirq, self.steal]
    }
}

/// The share of all logical cores' time over one window, each in `0.0..=1.0`. `user`, `system`
/// and `idle` add up to 1; `iowait` is the part of `idle` spent waiting on I/O.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HostCpu {
    pub user: f64,
    pub system: f64,
    pub idle: f64,
    pub iowait: f64,
}

impl HostCpu {
    /// The busy share: everything but idle.
    pub fn busy(&self) -> f64 {
        1.0 - self.idle
    }
}

/// The aggregate `cpu` line of a `/proc/stat`. Kernels before 2.6.11 print fewer columns; the
/// missing ones read as zero.
pub fn parse_proc_stat(text: &str) -> Option<Ticks> {
    let line = text.lines().find(|l| l.split_whitespace().next() == Some("cpu"))?;
    let mut v = [0u64; 8];
    let mut cols = line.split_whitespace().skip(1);
    for (slot, col) in v.iter_mut().zip(cols.by_ref()) {
        *slot = col.parse().ok()?;
    }
    let [user, nice, system, idle, iowait, irq, softirq, steal] = v;
    Some(Ticks { user, nice, system, idle, iowait, irq, softirq, steal })
}

/// The host's ticks now, or `None` where there is no backend or it couldn't be read.
pub fn read(os: Kind, fs: &dyn Fs) -> Option<Ticks> {
    match os.resolve() {
        Kind::Linux => {
            let raw = fs.read(Path::new("/proc/stat")).ok()?;
            parse_proc_stat(&String::from_utf8_lossy(&raw))
        }
        _ => None,
    }
}

/// The split over the window from `prev` to `cur`: user + nice is user; system + irq + softirq +
/// steal is system; idle + iowait is idle. `None` when a counter went backwards (a reset, or a
/// different source) or no time passed.
pub fn between(prev: &Ticks, cur: &Ticks) -> Option<HostCpu> {
    let (a, b) = (prev.fields(), cur.fields());
    if a.iter().zip(&b).any(|(x, y)| y < x) {
        return None;
    }
    let d = Ticks {
        user: cur.user - prev.user,
        nice: cur.nice - prev.nice,
        system: cur.system - prev.system,
        idle: cur.idle - prev.idle,
        iowait: cur.iowait - prev.iowait,
        irq: cur.irq - prev.irq,
        softirq: cur.softirq - prev.softirq,
        steal: cur.steal - prev.steal,
    };
    let total: u64 = d.fields().iter().sum();
    if total == 0 {
        return None;
    }
    let share = |n: u64| n as f64 / total as f64;
    // Each share is its own tick count over the total, so none can round below 0 or above 1.
    Some(HostCpu {
        user: share(d.user + d.nice),
        system: share(d.system + d.irq + d.softirq + d.steal),
        idle: share(d.idle + d.iowait),
        iowait: share(d.iowait),
    })
}

/// Keeps the last sample, so each call reads the window since the one before.
#[derive(Clone, Debug, Default)]
pub struct Sampler {
    last: Option<Ticks>,
}

impl Sampler {
    /// Reads the ticks and returns the split since the previous call. The first call, a failed
    /// read and a counter reset return `None`; the next call measures from the new sample.
    pub fn sample(&mut self, os: Kind, fs: &dyn Fs) -> Option<HostCpu> {
        let Some(cur) = read(os, fs) else {
            self.last = None;
            return None;
        };
        let prev = self.last.replace(cur)?;
        between(&prev, &cur)
    }
}

#[cfg(test)]
mod tests;
