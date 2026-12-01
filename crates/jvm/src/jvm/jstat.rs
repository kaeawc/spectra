//! One-shot `jstat` counters (Go's `jstat.go`).

use serde::{Deserialize, Serialize};
use spectra_base::proc::Runner;
use spectra_host::goerr;

use super::{output, pid_arg};

/// `jstat -gc <pid>` (Go's `GCStats`): capacities and utilizations in KiB, GC times in seconds.
/// A column the collector does not print reads as 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GcStats {
    pub s0c: f64,
    pub s1c: f64,
    pub s0u: f64,
    pub s1u: f64,
    pub ec: f64,
    pub eu: f64,
    pub oc: f64,
    pub ou: f64,
    pub mc: f64,
    pub mu: f64,
    pub ccsc: f64,
    pub ccsu: f64,
    pub ygc: i64,
    pub ygct: f64,
    pub fgc: i64,
    pub fgct: f64,
    pub gct: f64,
}

/// `jstat -class <pid>` (Go's `ClassStats`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassStats {
    pub loaded: i64,
    pub loaded_kib: f64,
    pub unloaded: i64,
    pub unloaded_kib: f64,
    pub class_load_time: f64,
}

/// Go's `CollectGCStats`.
pub fn collect_gc_stats(pid: i64, runner: &dyn Runner) -> Result<GcStats, String> {
    let out = output(runner, "jstat", &["-gc", &pid_arg(pid)]).map_err(|e| format!("jstat: {e}"))?;
    parse_gc_stats(&String::from_utf8_lossy(&out))
}

/// Go's `CollectClassStats`.
pub fn collect_class_stats(pid: i64, runner: &dyn Runner) -> Result<ClassStats, String> {
    let out = output(runner, "jstat", &["-class", &pid_arg(pid)]).map_err(|e| format!("jstat class: {e}"))?;
    parse_class_stats(&String::from_utf8_lossy(&out))
}

/// The header row and the last row, or Go's error under `prefix`.
fn table<'a>(out: &'a str, prefix: &str) -> Result<(Vec<&'a str>, Vec<&'a str>), String> {
    let lines: Vec<&str> = out.trim().split('\n').collect();
    if lines.len() < 2 {
        return Err(format!("{prefix}: unexpected output (got {} lines)", lines.len()));
    }
    let headers: Vec<&str> = lines[0].split_whitespace().collect();
    let values: Vec<&str> = lines[lines.len() - 1].split_whitespace().collect();
    if headers.len() != values.len() {
        return Err(format!("{prefix}: header/value count mismatch ({} vs {})", headers.len(), values.len()));
    }
    Ok((headers, values))
}

/// The value under the `occurrence`th header named `name` (case-insensitive), as Go's
/// `strconv.ParseFloat` with the error ignored.
fn col_f(headers: &[&str], values: &[&str], name: &str, occurrence: usize) -> f64 {
    let mut seen = 0;
    for (i, h) in headers.iter().enumerate() {
        if h.eq_ignore_ascii_case(name) {
            seen += 1;
            if seen == occurrence {
                return goerr::parse_float(values[i]).unwrap_or_else(|e| e.value);
            }
        }
    }
    0.0
}

fn col_i(headers: &[&str], values: &[&str], name: &str) -> i64 {
    headers.iter().position(|h| h.eq_ignore_ascii_case(name)).map_or(0, |i| goerr::parse_int(values[i]).unwrap_or_else(|e| e.value))
}

/// Go's `parseGCStats`: the header row names the columns, the last row holds the data.
pub fn parse_gc_stats(out: &str) -> Result<GcStats, String> {
    let (h, v) = table(out, "jstat")?;
    let f = |n: &str| col_f(&h, &v, n, 1);
    Ok(GcStats {
        s0c: f("S0C"),
        s1c: f("S1C"),
        s0u: f("S0U"),
        s1u: f("S1U"),
        ec: f("EC"),
        eu: f("EU"),
        oc: f("OC"),
        ou: f("OU"),
        mc: f("MC"),
        mu: f("MU"),
        ccsc: f("CCSC"),
        ccsu: f("CCSU"),
        ygc: col_i(&h, &v, "YGC"),
        ygct: f("YGCT"),
        fgc: col_i(&h, &v, "FGC"),
        fgct: f("FGCT"),
        gct: f("GCT"),
    })
}

/// Go's `parseClassStats`: `Bytes` appears twice (loaded, then unloaded).
pub fn parse_class_stats(out: &str) -> Result<ClassStats, String> {
    let (h, v) = table(out, "jstat class")?;
    Ok(ClassStats {
        loaded: col_i(&h, &v, "Loaded"),
        loaded_kib: col_f(&h, &v, "Bytes", 1),
        unloaded: col_i(&h, &v, "Unloaded"),
        unloaded_kib: col_f(&h, &v, "Bytes", 2),
        class_load_time: col_f(&h, &v, "Time", 1),
    })
}
