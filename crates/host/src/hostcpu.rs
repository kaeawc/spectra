//! Host-wide CPU use: user, system and idle as fractions of every logical core, from the deltas
//! between two readings of the kernel's cumulative tick counters. Unlike a sum over processes it
//! counts work no listed process owns (interrupts, exited processes, other users) and tells a
//! busy machine from one whose threads are waiting.
//!
//! On Linux it reads the aggregate `cpu` line of `/proc/stat` through [`Fs`]. macOS has no
//! backend yet (#1279), so [`read`] answers `None` there and callers fall back to their own
//! figure.

use std::path::Path;

use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;

/// The aggregate tick counters since boot, summed over every logical core.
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

    fn total(&self) -> u64 {
        self.fields().iter().sum()
    }
}

/// CPU use over one window, each a fraction of all logical cores; `user`, `system` and `idle`
/// sum to 1.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Usage {
    /// User and nice time.
    pub user: f64,
    /// System, interrupt, softirq and steal time.
    pub system: f64,
    /// Idle time, iowait included.
    pub idle: f64,
    /// The part of `idle` with I/O outstanding.
    pub iowait: f64,
}

impl Usage {
    /// The busy fraction: user plus system.
    pub fn busy(&self) -> f64 {
        self.user + self.system
    }
}

/// The aggregate `cpu` line of `/proc/stat`. Fields a kernel doesn't report (steal before 2.6.11)
/// read as zero; guest time is already inside user and nice, so it is not counted again.
pub fn parse_proc_stat(text: &str) -> Option<Ticks> {
    let line = text.lines().find(|l| l.split_whitespace().next() == Some("cpu"))?;
    let nums = line.split_whitespace().skip(1).map(str::parse::<u64>).collect::<Result<Vec<_>, _>>().ok()?;
    if nums.len() < 4 {
        return None;
    }
    let at = |i: usize| nums.get(i).copied().unwrap_or(0);
    Some(Ticks { user: at(0), nice: at(1), system: at(2), idle: at(3), iowait: at(4), irq: at(5), softirq: at(6), steal: at(7) })
}

/// The host's tick counters now, or `None` where there is no backend or the read failed.
pub fn read(fs: &dyn Fs, os: Kind) -> Option<Ticks> {
    match os.resolve() {
        Kind::Linux => fs.read(Path::new("/proc/stat")).ok().and_then(|b| parse_proc_stat(&String::from_utf8_lossy(&b))),
        _ => None,
    }
}

/// CPU use between two readings. `None` when no time passed or any counter went backwards (a
/// counter reset, or readings from different boots), since such a delta means nothing.
pub fn between(prev: &Ticks, cur: &Ticks) -> Option<Usage> {
    if prev.fields().iter().zip(cur.fields()).any(|(a, b)| b < *a) {
        return None;
    }
    let total = cur.total() - prev.total();
    if total == 0 {
        return None;
    }
    let d = |f: fn(&Ticks) -> u64| (f(cur) - f(prev)) as f64 / total as f64;
    let iowait = d(|t| t.iowait);
    Some(Usage {
        user: d(|t| t.user + t.nice),
        system: d(|t| t.system + t.irq + t.softirq + t.steal),
        idle: d(|t| t.idle) + iowait,
        iowait,
    })
}

/// What a load average means once host-wide idle time is known. Load counts threads waiting in
/// the kernel (on I/O or locks) as well as threads that want a core, so a high load alone is
/// not a demand for cores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadMeaning {
    /// Load per core above 1 with more than [`WAITING_IDLE`] of the CPU idle: the threads are
    /// waiting in the kernel, not short of CPU.
    Waiting,
    /// Load per core above 1 with less than [`STARVED_IDLE`] of the CPU idle.
    Starved,
    /// Nothing to say beyond the number, or no idle reading to judge it by.
    Plain,
}

/// Idle above this, with load per core above 1, reads as threads waiting in the kernel.
pub const WAITING_IDLE: f64 = 0.20;
/// Idle below this, with load per core above 1, reads as CPU-starved.
pub const STARVED_IDLE: f64 = 0.05;

/// Reads `load_per_core` against the host's idle fraction.
pub fn load_meaning(load_per_core: f64, usage: Option<&Usage>) -> LoadMeaning {
    match usage {
        Some(u) if load_per_core > 1.0 && u.idle < STARVED_IDLE => LoadMeaning::Starved,
        Some(u) if load_per_core > 1.0 && u.idle > WAITING_IDLE => LoadMeaning::Waiting,
        _ => LoadMeaning::Plain,
    }
}

/// Keeps the last reading, so each [`Sampler::sample`] answers the use since the one before.
pub struct Sampler {
    os: Kind,
    prev: Option<Ticks>,
}

impl Sampler {
    pub fn new(os: Kind) -> Sampler {
        Sampler { os, prev: None }
    }

    /// The use since the last call. `None` on the first call, after a failed read, after a
    /// counter reset (the new reading becomes the baseline), and wherever there is no backend.
    pub fn sample(&mut self, fs: &dyn Fs) -> Option<Usage> {
        let cur = read(fs, self.os);
        let usage = self.prev.as_ref().zip(cur.as_ref()).and_then(|(p, c)| between(p, c));
        self.prev = cur;
        usage
    }
}

#[cfg(test)]
mod tests;
