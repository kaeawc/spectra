//! pressure: PSI file parsing.
use spectra_host::pressure::{Line, parse_resource};
use tear_pbt::prelude::*;

fn line_gen() -> Gen<Line> {
    gens::tuple((gens::u32_range(0..=10000), gens::u32_range(0..=10000), gens::u32_range(0..=10000), gens::u64_range(0..=u64::MAX)))
        .map(|(a, b, c, t)| Line { avg10: f64::from(a) / 100.0, avg60: f64::from(b) / 100.0, avg300: f64::from(c) / 100.0, total_usec: t })
}

fn render(kind: &str, l: &Line) -> String {
    format!("{kind} avg10={:.2} avg60={:.2} avg300={:.2} total={}\n", l.avg10, l.avg60, l.avg300, l.total_usec)
}

#[tear_pbt::test]
fn resource_round_trips() {
    property(gens::tuple((line_gen(), gens::option(line_gen()))), |cx, (some, full)| {
        let mut text = render("some", &some);
        if let Some(f) = &full {
            text.push_str(&render("full", f));
        }
        cx.collect(if full.is_some() { "with full" } else { "some only" });
        let r = parse_resource(text.as_bytes()).expect("well-formed");
        prop_assert_eq!(r.some, some);
        prop_assert_eq!(r.full, full);
    })
    .check();
}

/// Line order and unknown lines or keys do not matter; a file with no `some` line is an error.
#[tear_pbt::test]
fn resource_ignores_order_and_unknown_keys() {
    property(gens::tuple((line_gen(), line_gen(), gens::bool())), |cx, (some, full, full_first)| {
        let (s, f) = (render("some", &some), render("full", &full));
        let text = if full_first { format!("{f}{s}") } else { format!("{s}{f}") };
        let text = format!("{}extra avg10=1.0 weird=zz\n", text.replace(" total=", " future=1 total="));
        cx.collect(if full_first { "full first" } else { "some first" });
        let r = parse_resource(text.as_bytes()).expect("parses");
        prop_assert_eq!((r.some, r.full), (some, Some(full)));
        prop_assert!(parse_resource(f.as_bytes()).is_err());
    })
    .check();
}

#[tear_pbt::test]
fn resource_never_panics() {
    const V: &[&str] = &[
        "some",
        "full",
        " ",
        "\n",
        "avg10=",
        "avg60=",
        "avg300=",
        "total=",
        "1.5",
        "-1",
        "nan",
        "inf",
        "1e400",
        "18446744073709551616",
        "=",
        "x",
        "\r",
    ];
    let g = gens::vec(gens::constant_from(V.to_vec()), 0..=20).map(|v| v.concat());
    property(g, |_cx, s| {
        let _ = parse_resource(s.as_bytes());
    })
    .check();
    property(gens::bytes_len(0..=40), |_cx, b| {
        let _ = parse_resource(&b);
    })
    .check();
}
