//! The Linux process table read straight from `/proc`, in place of `ps`: one `stat` read per
//! process gives what `ps -eo pid=,ppid=,rss=,%cpu=,etime=,comm=` printed.

use std::path::Path;

use jiff::Timestamp;
use spectra_base::fs::{FileType, Fs};

use super::spawn::{LINUX_CLOCK_TICKS, parse_btime};

/// One process of a walk, in the units `ps` printed.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct ProcRow {
    pub pid: i64,
    pub ppid: i64,
    /// What `ps comm=` prints: the kernel comm, with ` <defunct>` after a zombie's.
    pub comm: String,
    pub rss_kib: i64,
    /// Cumulative user plus system CPU time, in clock ticks.
    pub cpu_ticks: i64,
    /// `ps` `%cpu`: CPU time over the time since the process started.
    pub cpu_pct: f64,
    /// The start time to the second; `None` without a boot time.
    pub started: Option<Timestamp>,
}

/// A walk of `/proc`: the processes it read, ordered by pid as `ps` lists them, and the pids it
/// listed but could not read (most of them exited between the listing and the read).
#[derive(Debug, Default)]
pub(super) struct Walk {
    pub rows: Vec<ProcRow>,
    pub unreadable: Vec<i64>,
}

/// Reads every process under `/proc` at `now`. Only a failed listing is an error.
pub(super) fn walk(fs: &dyn Fs, now: Timestamp, page_size: u64) -> Result<Walk, String> {
    let entries = fs.read_dir(Path::new("/proc")).map_err(|e| format!("read /proc: {e}"))?;
    let btime = fs.read(Path::new("/proc/stat")).ok().and_then(|b| parse_btime(&String::from_utf8_lossy(&b)));
    let clock = Uptime { ticks: read_uptime_ticks(fs), btime, now };
    let page_kib = i64::try_from(page_size / 1024).unwrap_or(0).max(1);
    let mut w = Walk::default();
    for e in entries {
        let Ok(pid) = e.name.parse::<i64>() else { continue };
        if pid <= 0 || e.file_type != FileType::Dir {
            continue;
        }
        let row = fs.read(Path::new(&format!("/proc/{pid}/stat"))).ok().and_then(|b| parse_stat(pid, &b, &clock, page_kib));
        match row {
            Some(r) => w.rows.push(r),
            None => w.unreadable.push(pid),
        }
    }
    // The listing is sorted by name, so "10" comes before "9".
    w.rows.sort_by_key(|r| r.pid);
    w.unreadable.sort_unstable();
    Ok(w)
}

/// `/proc/<pid>/cmdline` with its NUL separators as spaces, as `ps args=` prints it; `None` when
/// unreadable or empty (a kernel thread or a zombie).
pub(super) fn cmdline(fs: &dyn Fs, pid: i64) -> Option<String> {
    let b = fs.read(Path::new(&format!("/proc/{pid}/cmdline"))).ok()?;
    let text = String::from_utf8_lossy(&b);
    let args = text.trim_end_matches('\0').split('\0').collect::<Vec<_>>().join(" ");
    let args = args.trim();
    (!args.is_empty()).then(|| args.to_string())
}

/// What the age of a process is measured against: the fractional uptime in clock ticks from
/// `/proc/uptime` (procps 4's `boot_tics`), else whole seconds since `btime`.
struct Uptime {
    ticks: Option<f64>,
    btime: Option<Timestamp>,
    now: Timestamp,
}

impl Uptime {
    /// Clock ticks since a process that started `starttime` ticks after boot began.
    fn elapsed_ticks(&self, starttime: i64) -> Option<f64> {
        #[allow(clippy::cast_precision_loss)] // tick counts stay far below 2^52
        let start = starttime as f64;
        if let Some(t) = self.ticks {
            return Some(t - start);
        }
        #[allow(clippy::cast_precision_loss)]
        self.btime.map(|b| ((self.now.as_second() - b.as_second()) * LINUX_CLOCK_TICKS) as f64 - start)
    }
}

/// `/proc/uptime`'s first field in clock ticks.
fn read_uptime_ticks(fs: &dyn Fs) -> Option<f64> {
    let b = fs.read(Path::new("/proc/uptime")).ok()?;
    let secs = String::from_utf8_lossy(&b).split_whitespace().next()?.parse::<f64>().ok()?;
    #[allow(clippy::cast_precision_loss)]
    let hz = LINUX_CLOCK_TICKS as f64;
    secs.is_finite().then_some(secs * hz)
}

/// One `/proc/<pid>/stat` line. The comm (field 2) is parenthesised and may hold spaces and
/// parentheses, so the numeric fields come from after the last `)`: field N is `f[N - 3]`.
fn parse_stat(pid: i64, data: &[u8], clock: &Uptime, page_kib: i64) -> Option<ProcRow> {
    let text = String::from_utf8_lossy(data);
    let (open, close) = (text.find('(')?, text.rfind(')')?);
    if close < open {
        return None;
    }
    let f: Vec<&str> = text[close + 1..].split_whitespace().collect();
    let n = |field: usize| f.get(field - 3).and_then(|v| v.parse::<i64>().ok());
    let (ppid, utime, stime, starttime, rss) = (n(4)?, n(14)?, n(15)?, n(22)?, n(24)?);
    let mut comm = text[open + 1..close].to_string();
    if f.first() == Some(&"Z") {
        comm.push_str(" <defunct>");
    }
    let cpu_ticks = utime.saturating_add(stime);
    let start_secs = starttime / LINUX_CLOCK_TICKS;
    let started = clock.btime.and_then(|b| Timestamp::from_second(b.as_second().saturating_add(start_secs)).ok());
    let cpu_pct = clock.elapsed_ticks(starttime).map_or(0.0, |t| lifetime_pct(cpu_ticks, t));
    Some(ProcRow { pid, ppid, comm, rss_kib: rss.saturating_mul(page_kib), cpu_ticks, cpu_pct, started })
}

/// procps 4's `pr_pcpu` over its `UTILIZATION`: CPU ticks over the ticks since the process
/// started, kept fractional, in tenths of a percent truncated; printed with one decimal below 100%
/// and as whole percents from there, so the value is exactly what parsing `ps` output gave.
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(super) fn lifetime_pct(cpu_ticks: i64, elapsed_ticks: f64) -> f64 {
    if elapsed_ticks <= 0.0 || !elapsed_ticks.is_finite() {
        return 0.0;
    }
    let permille = ((cpu_ticks as f64 * 100.0) / elapsed_ticks * 10.0) as u64;
    if permille > 999 { (permille / 10) as f64 } else { permille as f64 / 10.0 }
}
