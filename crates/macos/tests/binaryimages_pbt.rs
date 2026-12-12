//! binaryimages: Binary Images lines round-trip through parse_line; address lookup agrees with a
//! linear scan; arch and hex helpers; no panic on report-shaped soup.

use spectra_macos::binaryimages::{self, Image};
use tear_pbt::prelude::*;

const UUID: &str = "0123ABCD-0123-4ABC-8DEF-0123456789AB";

fn path() -> Gen<String> {
    gens::constant_from(["/usr/lib/libSystem.B.dylib", "/Applications/X.app/Contents/MacOS/X", "/a/b.framework/Versions/A/b", "/x"])
        .map(String::from)
}

fn render(start: u64, end: Option<u64>, name: &str, path: &str, star: bool) -> String {
    let end = end.map_or("???".to_string(), |e| format!("{e:#x}"));
    format!("  {}{start:#x} - {end}  {name} (1.0) <{UUID}> {path}", if star { "*" } else { "" })
}

#[tear_pbt::test]
fn line_round_trips() {
    property(
        (gens::u64_range(0..=u64::MAX / 2), gens::option(gens::u64_range(0..=0xffff)), path(), gens::bool(), gens::bool()),
        |cx, (start, len, path, star, lower)| {
            let end = len.map(|l| start + l);
            let uuid = if lower { UUID.to_ascii_lowercase() } else { UUID.to_string() };
            let line = render(start, end, "com.example.name", &path, star).replace(UUID, &uuid);
            let im = binaryimages::parse_line(&line).expect("generated line parses");
            cx.collect(if end.is_some() { "end" } else { "no end" });
            prop_assert_eq!(im.start, start);
            prop_assert_eq!(im.end, end.unwrap_or(0));
            prop_assert_eq!(im.uuid, UUID);
            prop_assert_eq!(im.path.as_str(), path.as_str());
            prop_assert_eq!(im.name.as_str(), path.rsplit('/').next().expect("non-empty"));
        },
    )
    .check();
}

#[tear_pbt::test]
fn end_before_start_is_rejected() {
    property((gens::u64_range(1..=u64::MAX), gens::u64_range(1..=0x1000)), |_cx, (start, d)| {
        let end = start.saturating_sub(d);
        let line = render(start, Some(end), "n", "/p", false);
        prop_assert_eq!(binaryimages::parse_line(&line).is_some(), end >= start);
    })
    .check();
}

fn images() -> Gen<(Vec<Image>, Vec<u64>)> {
    gens::tuple((
        gens::vec(gens::tuple((gens::u64_range(1..=300), gens::u64_range(0..=200), gens::bool())), 0..=6),
        gens::vec(gens::u64_range(0..=2000), 1..=12),
    ))
    .map(|(spec, probes)| {
        let mut at = 100u64;
        let mut out = Vec::new();
        for (i, (gap, len, open)) in spec.into_iter().enumerate() {
            let start = at + gap;
            let end = if open { 0 } else { start + len };
            out.push(Image { name: format!("img{i}"), path: format!("/lib/img{i}"), uuid: String::new(), start, end });
            at = start + len + 1;
        }
        (out, probes)
    })
}

#[tear_pbt::test]
fn lookup_matches_a_linear_scan() {
    property(images(), |cx, (imgs, probes)| {
        let mut shuffled = imgs.clone();
        shuffled.reverse();
        let table = binaryimages::Table::new(&shuffled, "ARM64");
        prop_assert_eq!(table.len(), imgs.len());
        for addr in probes {
            let want = imgs.iter().enumerate().find(|(i, im)| {
                let next = imgs.get(i + 1).map(|n| n.start);
                addr >= im.start && if im.end != 0 { addr <= im.end } else { next.is_none_or(|n| addr < n) }
            });
            let got = table.lookup(addr);
            cx.collect(if got.is_some() { "hit" } else { "miss" });
            prop_assert_eq!(got.is_some(), want.is_some(), "addr {addr} in {imgs:?}");
            if let (Some(l), Some((_, im))) = (got, want) {
                prop_assert_eq!(l.image, im.name.clone());
                prop_assert_eq!(l.image_base, format!("{:#x}", im.start));
                prop_assert_eq!(l.image_offset, format!("{:#x}", addr - im.start));
                prop_assert_eq!(l.address, format!("{addr:#x}"));
                prop_assert_eq!(l.arch.as_str(), "arm64");
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn frame_address_takes_the_last_bracketed_address() {
    property(gens::vec(gens::u64_range(0..=u64::MAX), 0..=3), |_cx, addrs| {
        let text = addrs.iter().map(|a| format!("fn [{a:#x}] +")).collect::<Vec<_>>().join(" ");
        prop_assert_eq!(binaryimages::frame_address(&text), addrs.last().copied());
    })
    .check();
}

#[tear_pbt::test]
fn hex_and_arch_helpers() {
    property(gens::string_of(gens::constant_from(['0', 'f', 'F', 'g', 'x', '+', '-', ' ', '_']), 0..=18), |_cx, s| {
        let want = (!s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())).then(|| u64::from_str_radix(&s, 16).ok()).flatten();
        prop_assert_eq!(binaryimages::parse_hex(&s), want, "{s:?}");
        let n = binaryimages::normalize_arch(&s);
        prop_assert_eq!(binaryimages::normalize_arch(&n), n.clone(), "{s:?}");
    })
    .check();
}

fn soup() -> Gen<String> {
    let words = [
        "Binary Images:",
        "Code Type:",
        "Architecture:",
        "ARM64",
        "X86-64",
        "0x1000",
        "0xfff",
        "-",
        "???",
        "*0x2000",
        "<AAAAAAAA-0000-0000-0000-000000000000>",
        "/usr/lib/x.dylib",
        "+com.foo",
        "(1.0)",
        "[0x1010]",
        "",
    ];
    gens::vec(gens::vec(gens::constant_from(words), 0..=7).map(|w| w.join(" ")), 0..=8).map(|l| l.join("\n"))
}

#[tear_pbt::test]
fn report_soup_never_panics() {
    property((soup(), gens::u64_range(0..=u64::MAX)), |_cx, (text, addr)| {
        let t = binaryimages::from_report(&text);
        if let Some(l) = t.lookup(addr) {
            prop_assert!(l.address.starts_with("0x"));
        }
        let _ = t.lookup_frame(&text);
        let _ = binaryimages::header_arch(&text);
    })
    .check();
}
