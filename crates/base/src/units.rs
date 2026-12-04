//! Binary (1024-based) byte sizes with IEC labels, so a size printed as GiB is not mistaken for
//! the decimal GB that `df -H` and disk vendors use (#1027).

const K: u64 = 1024;

/// `n` bytes as `1.5 GiB`, `12 MiB`, `3 KiB` or `12 B`; a negative count stays in bytes.
pub fn iec(n: i64) -> String {
    match u64::try_from(n) {
        Ok(n) => iec_u64(n),
        Err(_) => format!("{n} B"),
    }
}

/// [`iec`] for an unsigned count.
pub fn iec_u64(n: u64) -> String {
    let f = n as f64;
    if n >= K * K * K {
        format!("{:.1} GiB", f / (K * K * K) as f64)
    } else if n >= K * K {
        format!("{:.0} MiB", f / (K * K) as f64)
    } else if n >= K {
        format!("{:.0} KiB", f / K as f64)
    } else {
        format!("{n} B")
    }
}

/// [`iec_u64`] with a TiB step above 1024 GiB.
pub fn iec_tib(n: u64) -> String {
    if n >= K * K * K * K { format!("{:.1} TiB", n as f64 / (K * K * K * K) as f64) } else { iec_u64(n) }
}

/// [`iec_u64`] without the space (`1.5GiB`), for `key=value` lines.
pub fn iec_compact(n: u64) -> String {
    iec_u64(n).replace(' ', "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_carry_iec_labels() {
        assert_eq!(iec(17_179_869_184), "16.0 GiB");
        assert_eq!(iec(1536 * 1024), "2 MiB");
        assert_eq!(iec(1536), "2 KiB");
        assert_eq!(iec(12), "12 B");
        assert_eq!(iec(-5), "-5 B");
        assert_eq!(iec_tib(2 * K * K * K * K), "2.0 TiB");
        assert_eq!(iec_compact(3 * K * K * K / 2), "1.5GiB");
    }
}
