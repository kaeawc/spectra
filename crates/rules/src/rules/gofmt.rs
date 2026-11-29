//! The `fmt` and `time` formatting the rules print with, byte for byte as Go prints it.

use spectra_base::gojson::GoTime;

pub(crate) use spectra_host::goerr::quote;
pub(crate) use spectra_macos::detect::govalue::format_g;

/// Go's `%.<prec>f`.
pub(crate) fn fixed(f: f64, prec: usize) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    format!("{f:.prec$}")
}

/// Go's `time.RFC3339` (`2006-01-02T15:04:05Z07:00`) of `t` in its own offset.
pub(crate) fn rfc3339(t: &GoTime) -> String {
    let dt = t.offset.to_datetime(t.instant);
    let mut out =
        format!("{}-{:02}-{:02}T{:02}:{:02}:{:02}", year(i32::from(dt.year())), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second());
    out.push_str(&zone(t.offset.seconds()));
    out
}

/// Go's `t.UTC().Format(time.RFC3339)`.
pub(crate) fn rfc3339_utc(t: &GoTime) -> String {
    rfc3339(&GoTime::utc(t.instant))
}

/// Go's `t.Format("2006-01-02")`.
pub(crate) fn date(t: &GoTime) -> String {
    let dt = t.offset.to_datetime(t.instant);
    format!("{}-{:02}-{:02}", year(i32::from(dt.year())), dt.month(), dt.day())
}

fn year(y: i32) -> String {
    if y < 0 { format!("-{:04}", -y) } else { format!("{y:04}") }
}

fn zone(secs: i32) -> String {
    if secs == 0 {
        return "Z".into();
    }
    let sign = if secs < 0 { '-' } else { '+' };
    let abs = secs.unsigned_abs();
    format!("{sign}{:02}:{:02}", abs / 3600, abs % 3600 / 60)
}

/// Go's `formatBytes` in the rules package: GiB with one decimal, whole MiB, else bytes.
pub(crate) fn format_bytes(bytes: i64) -> String {
    const GIB: i64 = 1 << 30;
    const MIB: i64 = 1 << 20;
    if bytes >= GIB {
        return format!("{} GiB", fixed(bytes as f64 / GIB as f64, 1));
    }
    if bytes >= MIB {
        return format!("{} MiB", fixed(bytes as f64 / MIB as f64, 0));
    }
    format!("{bytes} B")
}
