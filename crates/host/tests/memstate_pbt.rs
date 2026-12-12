//! memstate: `/proc/meminfo`, `vm_stat` text and the `xsw_usage` struct.
use spectra_host::memstate::{parse_meminfo, parse_vm_stat, parse_xsw_usage};
use tear_pbt::prelude::*;

fn noisy_text() -> Gen<String> {
    gens::string_of(
        gens::constant_from([
            'P', 'a', 'g', 'e', 's', ' ', 'f', 'r', ':', '.', '0', '9', '\n', '\t', '\r', 'k', 'B', '-', 'é', 'M', 'T', 'o', 'l',
        ]),
        0..=60,
    )
}

#[tear_pbt::test]
fn vm_stat_never_panics() {
    property((noisy_text(), gens::u64_range(0..=u64::MAX), gens::u64_range(0..=u64::MAX)), |_cx, (s, page, phys)| {
        let ms = parse_vm_stat(&s, page, phys);
        prop_assert!(ms.pressure_free_percent.is_finite() || phys == 0);
    })
    .check();
}

/// A `vm_stat` page count, with or without `.` thousands separators and the final period,
/// reads back as pages times the page size.
#[tear_pbt::test]
fn vm_stat_fields_round_trip() {
    let keys = gens::constant_from(["Pages free", "Pages active", "Pages wired down", "Swapins", "Compressions"]);
    property(
        (keys, gens::u64_range(0..=1 << 40), gens::constant_from([4096u64, 16384]), gens::bool(), gens::usize_range(1..=6)),
        |_cx, (key, pages, page, dots, pad)| {
            let mut num = pages.to_string();
            if dots {
                let b: Vec<char> = num.chars().collect();
                num = b.rchunks(3).rev().map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(".");
            }
            let text = format!("Mach Virtual Memory Statistics: (page size of {page} bytes)\n{key}:{}{num}.\n", " ".repeat(pad));
            let ms = parse_vm_stat(&text, page, 1 << 34);
            let got = match key {
                "Pages free" => ms.free,
                "Pages active" => ms.active,
                "Pages wired down" => ms.wired,
                "Swapins" => ms.swap_ins,
                _ => ms.compressions,
            };
            let want = if key.starts_with("Pages") { pages * page } else { pages };
            prop_assert_eq!(got, want, "{text:?}");
        },
    )
    .check();
}

#[tear_pbt::test]
fn meminfo_never_panics() {
    property(gens::bytes().map(|b| b.into_iter().take(80).collect::<Vec<u8>>()), |_cx, b| {
        let _ = parse_meminfo(&b);
    })
    .check();
    property(noisy_text(), |_cx, s| {
        let _ = parse_meminfo(format!("MemTotal: 1 kB\n{s}").as_bytes());
    })
    .check();
}

/// Realistic `/proc/meminfo` text: the fields read back in bytes, swap used never exceeds
/// total, and the free percentage is finite.
#[tear_pbt::test]
fn meminfo_round_trips() {
    let kib = || gens::u64_range(0..=1 << 40);
    property(
        (gens::u64_range(1..=1 << 40), kib(), gens::option(kib()), kib(), kib(), kib(), kib(), gens::usize_range(1..=9)),
        |cx, (total, free, avail, swap_total, swap_free, cached, buffers, pad)| {
            let sp = " ".repeat(pad);
            let mut text = format!("MemTotal:{sp}{total} kB\nMemFree:{sp}{free} kB\n");
            if let Some(a) = avail {
                text += &format!("MemAvailable:{sp}{a} kB\n");
            }
            text += &format!(
                "Buffers: {buffers} kB\nCached: {cached} kB\nSwapTotal: {swap_total} kB\nSwapFree: {swap_free} kB\nHugePages_Total: 0\n"
            );
            let ms = parse_meminfo(text.as_bytes()).expect("MemTotal is set");
            cx.collect(if avail.is_some() { "MemAvailable" } else { "pre-3.14" });
            prop_assert_eq!(ms.physical_bytes, total * 1024);
            prop_assert_eq!(ms.free, free * 1024);
            prop_assert_eq!(ms.available_bytes, avail.map_or((free + cached + buffers) * 1024, |a| a * 1024));
            prop_assert_eq!(ms.swap.total_bytes, swap_total * 1024);
            prop_assert!(ms.swap.used_bytes <= ms.swap.total_bytes);
            prop_assert_eq!(ms.swap.used_bytes, swap_total.saturating_sub(swap_free) * 1024);
            prop_assert!(ms.pressure_free_percent.is_finite() && ms.pressure_free_percent >= 0.0);
        },
    )
    .check();
}

#[tear_pbt::test]
fn meminfo_without_memtotal_is_an_error() {
    property(gens::u64_range(0..=1000), |_cx, free| {
        prop_assert!(parse_meminfo(format!("MemFree: {free} kB\n").as_bytes()).is_err());
        prop_assert!(parse_meminfo(format!("MemTotal: 0 kB\nMemFree: {free} kB\n").as_bytes()).is_err());
    })
    .check();
}

#[tear_pbt::test]
fn xsw_usage_short_is_error_long_round_trips() {
    property(
        (gens::bytes(), gens::u64_range(0..=u64::MAX), gens::u64_range(0..=u64::MAX), gens::bool()),
        |_cx, (junk, total, used, enc)| {
            if junk.len() < 28 {
                prop_assert!(parse_xsw_usage(&junk).is_err());
            }
            let mut b = Vec::new();
            b.extend_from_slice(&total.to_le_bytes());
            b.extend_from_slice(&total.wrapping_sub(used).to_le_bytes());
            b.extend_from_slice(&used.to_le_bytes());
            b.extend_from_slice(&u32::from(enc).to_le_bytes());
            b.extend_from_slice(&junk);
            let s = parse_xsw_usage(&b).expect("28 bytes");
            prop_assert_eq!((s.total_bytes, s.used_bytes, s.encrypted), (total, used, enc));
        },
    )
    .check();
}
