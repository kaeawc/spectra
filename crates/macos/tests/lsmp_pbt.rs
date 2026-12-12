//! lsmp: Mach port rights counted from `lsmp -p` rows; counts add up and the leak note appears
//! only above the threshold.

use spectra_macos::lsmp::{self, PORT_LEAK_THRESHOLD};
use tear_pbt::prelude::*;

fn row() -> Gen<(String, &'static str, usize)> {
    gens::tuple((
        gens::constant_from(["0x1103", "-", "0xAbC", "0x", "1103", "zz"]).map(String::from),
        gens::constant_from(["send", "recv", "send-once", "port-set", "dead-name", "other"]),
        gens::usize_range(1..=4),
    ))
}

#[tear_pbt::test]
fn rights_are_counted_by_keyword() {
    property(gens::vec(row(), 0..=12), |cx, rows| {
        let text = rows.iter().map(|(n, r, pad)| format!("{n}{}{r}  extra", " ".repeat(*pad))).collect::<Vec<_>>().join("\n");
        let s = lsmp::parse(&text);
        let valid: Vec<_> = rows.iter().filter(|(n, ..)| matches!(n.as_str(), "0x1103" | "-" | "0xAbC")).collect();
        let count = |k: &str| valid.iter().filter(|(_, r, _)| *r == k).count() as i64;
        prop_assert_eq!(s.total_ports, valid.len() as i64);
        prop_assert_eq!(s.send_rights, count("send"));
        prop_assert_eq!(s.recv_rights, count("recv"));
        prop_assert_eq!(s.send_once_rights, count("send-once"));
        prop_assert_eq!(s.port_sets, count("port-set"));
        prop_assert!(s.send_rights + s.recv_rights + s.send_once_rights + s.port_sets <= s.total_ports);
        cx.collect(if valid.is_empty() { "none" } else { "some" });
    })
    .check();
}

/// Every count around the threshold, once: a generated count would re-parse ten thousand rows
/// per case for no extra coverage.
#[test]
fn leak_note_only_above_the_threshold() {
    for n in PORT_LEAK_THRESHOLD - 2..=PORT_LEAK_THRESHOLD + 2 {
        let s = lsmp::parse(&"0x1 send\n".repeat(n as usize));
        assert_eq!(s.total_ports, n);
        assert_eq!(!s.notes.is_empty(), n > PORT_LEAK_THRESHOLD, "{n} ports");
    }
}

#[tear_pbt::test]
fn arbitrary_text_never_panics() {
    property(gens::string().max_len(40), |_cx, t| {
        let s = lsmp::parse(&t);
        prop_assert!(s.total_ports >= 0);
    })
    .check();
}
