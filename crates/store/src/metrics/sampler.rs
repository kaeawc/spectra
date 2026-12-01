//! The sampler that feeds a [`Collector`] (Go's `sampler.go`): `ps` on macOS, procfs on Linux.

use std::time::Duration;

use spectra_base::clock::Sleeper;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::proc::{self, CancelToken, Cmd};
use spectra_host::process::{self, CollectOptions};

use super::ring::{Collector, Sample};

/// Collects process metrics at a fixed interval into a [`Collector`]. The seams pick the backend:
/// on macOS it parses one `ps -axwwo` fork; on Linux it reads procfs (under `seams.proc_fs`)
/// through the process collector.
pub struct Sampler<'a> {
    collector: &'a Collector,
    interval: Duration,
    seams: process::Seams<'a>,
}

impl<'a> Sampler<'a> {
    /// Go's `NewSampler`: a sampler pushing into `collector` every `interval`.
    pub fn new(collector: &'a Collector, interval: Duration, seams: process::Seams<'a>) -> Sampler<'a> {
        Sampler { collector, interval, seams }
    }

    /// Go's `Run`: samples every interval until `cancel` is cancelled, as Go stops on `ctx`.
    pub fn run_until(&self, sleeper: &dyn Sleeper, cancel: &CancelToken) {
        self.run(sleeper, &|| cancel.is_cancelled());
    }

    /// [`Sampler::run_until`] over any stop condition: samples every interval until `stopped` says so. It waits in short slices, so a
    /// stop is noticed well before the next tick.
    pub fn run(&self, sleeper: &dyn Sleeper, stopped: &dyn Fn() -> bool) {
        const SLICE: Duration = Duration::from_millis(20);
        loop {
            let mut left = self.interval;
            while !left.is_zero() {
                if stopped() {
                    return;
                }
                let step = left.min(SLICE);
                sleeper.sleep(step);
                left -= step;
            }
            if stopped() {
                return;
            }
            let now = self.seams.clock.now();
            self.sample(GoTime { instant: now, offset: self.seams.tz.to_offset(now) });
        }
    }

    /// Go's `sample`: records one sample per process.
    pub fn sample(&self, at: GoTime) {
        if self.seams.os.resolve() == Kind::Linux {
            self.sample_linux(at);
            return;
        }
        // pid=, rss=, vsz=, pcpu=: no comm= to avoid space issues.
        let cmd = Cmd::new("ps", ["-axwwo", "pid=,rss=,vsz=,pcpu="]).bounded();
        let Ok(out) = proc::output(self.seams.runner, &cmd) else { return };
        for line in String::from_utf8_lossy(&out).split('\n') {
            if let Some(sample) = parse_sample_line(line, at) {
                self.collector.add(sample);
            }
        }
    }

    fn sample_linux(&self, at: GoTime) {
        let seams = process::Seams { os: Kind::Linux, ..self.seams };
        for p in process::collect_all(&seams, &CollectOptions::default()) {
            self.collector.add(Sample { taken_at: at, pid: p.pid, rss_kib: p.rss_kib, vsize_kib: p.vsize_kib, cpu_pct: p.cpu_pct });
        }
    }
}

/// Go's `parseSampleLine`: one line of `ps -axwwo pid=,rss=,vsz=,pcpu=`, such as
/// `"  412   12345  67890  1.2"`. A field after the pid that does not parse reads as zero.
pub fn parse_sample_line(line: &str, at: GoTime) -> Option<Sample> {
    let mut fields = line.split_whitespace();
    let (pid, rss, vsz, cpu) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?);
    let pid: i64 = pid.parse().ok().filter(|&p| p > 0)?;
    Some(Sample { taken_at: at, pid, rss_kib: parse_int(rss), vsize_kib: parse_int(vsz), cpu_pct: cpu.parse().unwrap_or(0.0) })
}

/// Go's `strconv.ParseInt(s, 10, 64)` with its error dropped: a malformed number is 0 and an
/// out-of-range one is the nearest limit.
fn parse_int(s: &str) -> i64 {
    match s.parse::<i64>() {
        Ok(v) => v,
        Err(e) => match e.kind() {
            std::num::IntErrorKind::PosOverflow => i64::MAX,
            std::num::IntErrorKind::NegOverflow => i64::MIN,
            _ => 0,
        },
    }
}
