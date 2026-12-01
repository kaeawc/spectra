//! The trend verdict (Go's `verdict.go`): a Theil–Sen slope projected over the observed span,
//! and an oscillating series judged by its troughs, never by where the endpoints land.

use super::{
    MIN_SAMPLES, Sample, Summary, VERDICT_GROWING, VERDICT_INSUFFICIENT, VERDICT_SAWTOOTH, VERDICT_SHRINKING, VERDICT_STEADY,
    VERDICT_UNREADABLE,
};

/// Projected trend change, relative to the median, that counts as growth or shrinkage.
const CHANGE_FRAC: f64 = 0.05;
/// Absolute threshold floor, so page-level noise in tiny processes is not growth.
const FLOOR_KIB: f64 = 1024.0;
/// Swing between turning points, relative to the median, that counts as a reversal.
const SWING_FRAC: f64 = 0.10;
/// Turning points that make two full cycles.
const MIN_TURNS: usize = 4;
/// Troughs needed to fit a trend under a sawtooth.
const MIN_TROUGHS: usize = 3;
/// Samples kept for the O(n²) Theil–Sen fit.
pub(super) const MAX_FIT: usize = 2000;
/// Slopes smaller than this are reported as exactly zero.
const SNAP_KIB_MIN: f64 = 0.05;
const MS_PER_MINUTE: f64 = 60000.0;

/// A growing or shrinking verdict whose series also oscillates, so the trend was fitted over the
/// troughs.
pub const PATTERN_SAWTOOTH: &str = "sawtooth";

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Point {
    pub x: f64,
    pub y: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Turn {
    pub point: Point,
    pub max: bool,
}

/// The verdict for one series.
struct Trend {
    verdict: &'static str,
    pattern: &'static str,
    /// The Theil–Sen slope over every sample.
    slope: f64,
}

pub(super) fn points_of(samples: &[Sample], val: impl Fn(&Sample) -> i64) -> Vec<Point> {
    samples.iter().map(|s| Point { x: s.elapsed_ms as f64 / MS_PER_MINUTE, y: val(s) as f64 }).collect()
}

/// Go's `classify` for a series of (minutes, KiB) points.
fn classify(pts: &[Point]) -> Trend {
    if pts.is_empty() {
        return Trend { verdict: VERDICT_INSUFFICIENT, pattern: "", slope: 0.0 };
    }
    if pts.iter().all(|p| p.y == 0.0) {
        return Trend { verdict: VERDICT_UNREADABLE, pattern: "", slope: 0.0 };
    }
    let slope = theil_sen(pts);
    let mut tr = Trend { verdict: VERDICT_INSUFFICIENT, pattern: "", slope: snap(slope) };
    if (pts.len() as i64) < MIN_SAMPLES {
        return tr;
    }
    let med = median(&pts.iter().map(|p| p.y).collect::<Vec<_>>());
    let thr = (CHANGE_FRAC * med).max(FLOOR_KIB);
    let span = pts[pts.len() - 1].x - pts[0].x;
    let turns = turning_points(pts, SWING_FRAC * med);
    if turns.len() < MIN_TURNS {
        tr.verdict = direction(slope * span, thr, VERDICT_STEADY);
        return tr;
    }
    tr.verdict = VERDICT_SAWTOOTH;
    let v = sawtooth_direction(&turns, slope * span, span, thr);
    if v != VERDICT_SAWTOOTH {
        (tr.verdict, tr.pattern) = (v, PATTERN_SAWTOOTH);
    }
    tr
}

/// Go's `sawtoothDirection`: with enough troughs they are fitted; with fewer, the all-sample
/// projection decides, and two troughs must also agree with it in sign (as must the peaks, when
/// there are two).
fn sawtooth_direction(turns: &[Turn], all_proj: f64, span: f64, thr: f64) -> &'static str {
    let troughs: Vec<Point> = turns.iter().filter(|t| !t.max).map(|t| t.point).collect();
    if troughs.len() >= MIN_TROUGHS {
        return direction(theil_sen(&troughs) * span, thr, VERDICT_SAWTOOTH);
    }
    let v = direction(all_proj, thr, VERDICT_SAWTOOTH);
    if v == VERDICT_SAWTOOTH || troughs.len() != 2 {
        return v;
    }
    let peaks: Vec<Point> = turns.iter().filter(|t| t.max).map(|t| t.point).collect();
    if peaks.len() < 2 {
        return VERDICT_SAWTOOTH;
    }
    if same_sign(troughs[1].y - troughs[0].y, all_proj) && same_sign(peaks[peaks.len() - 1].y - peaks[0].y, all_proj) {
        return v;
    }
    VERDICT_SAWTOOTH
}

fn same_sign(a: f64, b: f64) -> bool {
    a * b > 0.0
}

fn direction(projected: f64, thr: f64, flat: &'static str) -> &'static str {
    if projected >= thr {
        VERDICT_GROWING
    } else if projected <= -thr {
        VERDICT_SHRINKING
    } else {
        flat
    }
}

fn median(v: &[f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 }
}

/// Go's `theilSen`: the median of every pairwise slope, which ignores up to ~29% of outliers.
pub(super) fn theil_sen(pts: &[Point]) -> f64 {
    let pts = downsample(pts, MAX_FIT);
    let mut slopes = Vec::new();
    for i in 0..pts.len() {
        for j in i + 1..pts.len() {
            let dx = pts[j].x - pts[i].x;
            if dx != 0.0 {
                slopes.push((pts[j].y - pts[i].y) / dx);
            }
        }
    }
    median(&slopes)
}

pub(super) fn downsample(pts: &[Point], n: usize) -> Vec<Point> {
    if pts.len() <= n {
        return pts.to_vec();
    }
    (0..n).map(|i| pts[i * (pts.len() - 1) / (n - 1)]).collect()
}

/// Go's `snap`: float cancellation noise is zero, and NaN and Inf never reach the JSON.
pub(super) fn snap(v: f64) -> f64 {
    if v.is_nan() || v.is_infinite() || v.abs() < SNAP_KIB_MIN { 0.0 } else { v }
}

/// Go's `zigzag`: a turning point is confirmed only once the series has reversed from it by at
/// least `swing`, so small wiggles and a lone trailing extreme are ignored.
struct Zigzag {
    swing: f64,
    /// 0 until the first move of `swing`, then +1 rising or -1 falling.
    dir: i32,
    lo: Point,
    hi: Point,
    cand: Point,
    turns: Vec<Turn>,
}

pub(super) fn turning_points(pts: &[Point], swing: f64) -> Vec<Turn> {
    if pts.is_empty() || swing <= 0.0 {
        return Vec::new();
    }
    let mut z = Zigzag { swing, dir: 0, lo: pts[0], hi: pts[0], cand: Point { x: 0.0, y: 0.0 }, turns: Vec::new() };
    for &p in &pts[1..] {
        z.step(p);
    }
    z.turns
}

impl Zigzag {
    fn step(&mut self, p: Point) {
        match self.dir {
            0 => self.start(p),
            1 => {
                if p.y >= self.cand.y {
                    self.cand = p;
                } else if self.cand.y - p.y >= self.swing {
                    self.turns.push(Turn { point: self.cand, max: true });
                    (self.dir, self.cand) = (-1, p);
                }
            }
            _ => {
                if p.y <= self.cand.y {
                    self.cand = p;
                } else if p.y - self.cand.y >= self.swing {
                    self.turns.push(Turn { point: self.cand, max: false });
                    (self.dir, self.cand) = (1, p);
                }
            }
        }
    }

    /// The first move of `swing` from the opening extremes; the opening extreme itself is a
    /// trace boundary, not a turning point.
    fn start(&mut self, p: Point) {
        if p.y - self.lo.y >= self.swing {
            (self.dir, self.cand) = (1, p);
        } else if self.hi.y - p.y >= self.swing {
            (self.dir, self.cand) = (-1, p);
        } else if p.y < self.lo.y {
            self.lo = p;
        } else if p.y > self.hi.y {
            self.hi = p;
        }
    }
}

/// Go's `Summarize`: first, last and net change are facts only; the verdict comes from the
/// trend, which does not depend on where the two endpoints land.
pub fn summarize(samples: &[Sample]) -> Summary {
    let mut s = Summary { samples: samples.len() as i64, ..Summary::default() };
    let rss = classify(&points_of(samples, |x| x.rss_kib));
    (s.verdict, s.pattern, s.growth_kib_per_min) = (rss.verdict.to_string(), rss.pattern.to_string(), rss.slope);
    let (Some(first), Some(last)) = (samples.first(), samples.last()) else { return s };
    (s.first_kib, s.last_kib) = (first.rss_kib, last.rss_kib);
    s.min_kib = samples.iter().map(|x| x.rss_kib).min().unwrap_or_default();
    s.max_kib = samples.iter().map(|x| x.rss_kib).max().unwrap_or_default();
    s.net_change_kib = s.last_kib - s.first_kib;
    if first.processes > 0 {
        (s.subtree_first_kib, s.subtree_last_kib) = (first.subtree_rss_kib, last.subtree_rss_kib);
        let sub = classify(&points_of(samples, |x| x.subtree_rss_kib));
        (s.subtree_verdict, s.subtree_pattern, s.subtree_growth_min) = (sub.verdict.to_string(), sub.pattern.to_string(), sub.slope);
    }
    s
}
