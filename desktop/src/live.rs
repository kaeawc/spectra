//! The live readings an open page takes while it's open: network in and out from the command
//! layer's `network top` for the page's pid, and energy impact from its `impact`, both called
//! in-process. Each gives one point of a short series.

use std::collections::VecDeque;
use std::time::Duration;

use spectra_base::gojson::GoDuration;
use spectra_host::nettop;
use spectra_host::sysinfo::energy_impact::ScoredImpact;

/// Points kept per series: a few minutes at one every few seconds.
pub const POINTS: usize = 60;
/// How long the page rests after a round lands before the next. A round costs about half a
/// core while Spectra samples (network top alone measured 131% CPU over 2.3 s), so this stays at
/// 10 s or more.
pub const REST: f64 = 10.0;
/// How many times in a row a series may fail and be tried again before it's turned off.
pub const RETRIES: u32 = 3;
/// The extra wait after a first failure; it doubles with each failure after.
pub const BACKOFF: f64 = 5.0;

/// The extra rest after `fails` failures in a row: none after a success.
pub fn backoff(fails: u32) -> f64 {
    if fails == 0 {
        0.0
    } else {
        BACKOFF * f64::from(1u32 << (fails - 1).min(6))
    }
}
/// How long network top watches, in seconds.
pub const NET_SECS: u64 = 2;
pub const NET_DEADLINE: Duration = Duration::from_secs(15);
pub const IMPACT_DEADLINE: Duration = Duration::from_secs(10);

/// Asks for every pid's score, so the page's own are among them.
const IMPACT_TOP: i64 = 100_000;

/// `pid`'s (and its descendants') traffic over a [`NET_SECS`] window.
pub fn net_options(pid: u32) -> spectra_cli::network::top::Options {
    spectra_cli::network::top::Options {
        pid: i64::from(pid),
        duration: GoDuration(i64::try_from(NET_SECS).unwrap_or(0) * 1_000_000_000),
        ..spectra_cli::network::top::Options::default()
    }
}

/// Every pid's energy impact over the default window.
pub fn impact_options() -> spectra_cli::impact::Options {
    spectra_cli::impact::Options {
        top: IMPACT_TOP,
        ..spectra_cli::impact::Options::default()
    }
}

/// Bytes a second in and out, averaged over the window.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NetPoint {
    pub in_bps: f64,
    pub out_bps: f64,
}

/// The pid's (and its descendants') traffic over the window.
pub fn net_point(r: &nettop::Report) -> Result<NetPoint, String> {
    if r.samples == 0 {
        return Err("Spectra measured no intervals".into());
    }
    Ok(NetPoint {
        in_bps: r.totals.avg_in_rate,
        out_bps: r.totals.avg_out_rate,
    })
}

/// The summed energy impact of `pids`, or `None` when none of them was scored this round.
pub fn energy(all: &[ScoredImpact], pids: &[u32]) -> Option<f64> {
    let mine: Vec<f64> = all
        .iter()
        .filter(|i| pids.iter().any(|p| i64::from(*p) == i.input.pid))
        .map(|i| i.breakdown.total)
        .collect();
    (!mine.is_empty()).then(|| mine.iter().sum())
}

/// One series' latest points, and why it stopped if it did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Series<T> {
    pub points: VecDeque<T>,
    /// Set once a reading failed more than [`RETRIES`] times in a row; the page stops asking for
    /// this series until it's opened again.
    pub off: Option<String>,
    /// Failures in a row, reset by a reading.
    pub fails: u32,
}

impl<T> Series<T> {
    pub fn push(&mut self, v: T) {
        self.fails = 0;
        self.points.push_back(v);
        if self.points.len() > POINTS {
            self.points.pop_front();
        }
    }

    /// Notes a failed reading: the series is turned off, with `why`, once it has failed
    /// [`RETRIES`] times after the first. Returns the extra rest before the next try.
    pub fn fail(&mut self, why: String) -> f64 {
        self.fails += 1;
        if self.fails > RETRIES {
            self.off = Some(why);
        }
        backoff(self.fails)
    }
}

/// A round's readings, as the worker hands them back. `None` is a series not asked for.
#[derive(Clone, Debug, PartialEq)]
pub struct Round {
    pub net: Option<Result<NetPoint, String>>,
    pub energy: Option<Result<Option<f64>, String>>,
}

/// `1.2 MB/s`, `48 KB/s`, `0 B/s`.
pub fn fmt_rate(bps: f64) -> String {
    let b = bps.max(0.0);
    if b < 1.0 {
        "0 B/s".into()
    } else if b < 1000.0 {
        format!("{b:.0} B/s")
    } else if b < 1000.0 * 1024.0 {
        format!("{:.0} KB/s", b / 1024.0)
    } else {
        format!("{:.1} MB/s", b / 1024.0 / 1024.0)
    }
}

pub fn fmt_score(v: f64) -> String {
    if v >= 10.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.1}")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use spectra_host::sysinfo::energy_impact::{ImpactBreakdown, ImpactInput};

    /// Shaped like `network top --pid N --json` (limitations shortened).
    pub const NET: &str = r#"{"duration_ms":2037,"interval_ms":1000,"samples":3,"samples_failed":0,"samples_skipped":0,
        "basis":"nettop","remotes_basis":"end-snapshot","pid":4242,
        "totals":{"bytes_in":5794615,"bytes_out":8540,"avg_in_bytes_per_sec":2840731.26,"avg_out_bytes_per_sec":4186.6,
                  "peak_in_bytes_per_sec":3819645.6,"peak_out_bytes_per_sec":5286.4,"peak_total_bytes_per_sec":3824932,"active_processes":1},
        "processes":[],"started":[],"stopped":[],"limitations":["nettop -t external: loopback traffic is not counted"]}"#;

    /// `NET` as the command layer answers it.
    pub fn net() -> nettop::Report {
        serde_json::from_str(NET).expect("the network top fixture reads")
    }

    fn scored(pid: i64, command: &str, total: f64) -> ScoredImpact {
        ScoredImpact {
            input: ImpactInput {
                pid,
                command: command.into(),
                interval: GoDuration(1_000_000_000),
                ..ImpactInput::default()
            },
            breakdown: ImpactBreakdown {
                total,
                ..ImpactBreakdown::default()
            },
        }
    }

    /// Chat (900), its helper (901) and another app, as `impact` scores them.
    pub fn impact() -> Vec<ScoredImpact> {
        vec![
            scored(77, "other", 20.1),
            scored(900, "Chat", 6.25),
            scored(901, "Chat Helper", 1.5),
        ]
    }

    #[test]
    fn network_top_gives_the_average_in_and_out() {
        let p = net_point(&net()).unwrap();
        assert_eq!(
            p,
            NetPoint {
                in_bps: 2840731.26,
                out_bps: 4186.6
            }
        );
        assert_eq!(fmt_rate(p.in_bps), "2.7 MB/s");
        assert_eq!(fmt_rate(p.out_bps), "4 KB/s");
        assert_eq!(fmt_rate(0.2), "0 B/s");
        assert!(
            net_point(&nettop::Report::default()).is_err(),
            "nothing measured"
        );
        let o = net_options(9);
        assert_eq!(
            (o.pid, o.duration, o.interval, o.top),
            (9, GoDuration(2_000_000_000), GoDuration(1_000_000_000), 10)
        );
    }

    #[test]
    fn impact_sums_the_pages_pids() {
        let all = impact();
        assert_eq!(energy(&all, &[900, 901]), Some(7.75));
        assert_eq!(energy(&all, &[900]), Some(6.25));
        assert_eq!(energy(&all, &[5]), None, "not scored this round");
        assert_eq!(fmt_score(7.75), "7.8");
        assert_eq!(fmt_score(20.1), "20");
        assert_eq!(impact_options().top, 100_000);
    }

    #[test]
    fn the_rest_between_rounds_is_at_least_ten_seconds() {
        const { assert!(REST >= 10.0) };
    }

    #[test]
    fn a_series_retries_with_backoff_before_it_gives_up() {
        let mut s: Series<u8> = Series::default();
        assert_eq!(s.fail("x".into()), 5.0);
        assert_eq!(s.fail("x".into()), 10.0);
        assert_eq!(s.fail("x".into()), 20.0);
        assert_eq!(s.off, None, "three failures are still retried");
        s.push(1);
        assert_eq!(s.fails, 0, "a reading starts the count over");
        for _ in 0..RETRIES {
            s.fail("x".into());
        }
        assert_eq!(s.off, None);
        s.fail("gone".into());
        assert_eq!(s.off.as_deref(), Some("gone"));
    }

    #[test]
    fn a_series_keeps_its_latest_points() {
        let mut s = Series::default();
        for i in 0..(POINTS + 5) {
            s.push(i);
        }
        assert_eq!(s.points.len(), POINTS);
        assert_eq!(s.points.front(), Some(&5));
    }
}
