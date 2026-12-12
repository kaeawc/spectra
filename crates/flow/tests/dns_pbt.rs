//! dns: name decoding round-trips and compresses, the limits hold at their boundaries, and a
//! damaged message errors or parses without panicking.

mod support;

use std::net::Ipv4Addr;

use spectra_flow::{DnsError, DnsMessage, parse_dns, parse_dns_tcp};
use tear_pbt::prelude::*;

/// Up to 6 labels of 1 to 20 arbitrary bytes: every octet a label can hold, `.` and `\` included.
fn labels() -> Gen<Vec<Vec<u8>>> {
    gens::vec(gens::vec(gens::u8_range(0..=255), 1..=20), 0..=6)
}

/// A message header with one question per entry of `qnames` (already in wire form), qtype A.
fn header(id: u16, flags: u16, qd: u16, an: u16) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    for v in [flags, qd, an, 0, 0] {
        m.extend_from_slice(&v.to_be_bytes());
    }
    m
}

fn wire_name(labels: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in labels {
        out.push(u8::try_from(l.len()).expect("label fits"));
        out.extend_from_slice(l);
    }
    out.push(0);
    out
}

fn query_of(labels: &[Vec<u8>]) -> Vec<u8> {
    let mut m = header(7, 0x0100, 1, 0);
    m.extend_from_slice(&wire_name(labels));
    m.extend_from_slice(&[0, 1, 0, 1]);
    m
}

/// The presentation form back to labels: `\DDD` is one octet, a bare `.` ends a label.
fn unescape(name: &str) -> Vec<Vec<u8>> {
    let (mut out, mut cur) = (Vec::new(), Vec::new());
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        match c {
            '.' => out.push(std::mem::take(&mut cur)),
            '\\' => {
                let digits: String = chars.by_ref().take(3).collect();
                cur.push(digits.parse::<u8>().expect("three decimal digits"));
            }
            c => cur.push(u8::try_from(c).expect("ascii")),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[tear_pbt::test]
fn name_with_any_octets_round_trips_lowercased() {
    property(labels(), |_cx, ls| {
        let m = parse_dns(&query_of(&ls)).expect("a well-formed name parses");
        let want: Vec<Vec<u8>> = ls.iter().map(|l| l.to_ascii_lowercase()).collect();
        prop_assert_eq!(unescape(&m.questions[0].name), want);
    })
    .check();
}

/// Labels of 1 to 63 octets whose wire length (length bytes included, root excluded) is `wire`.
fn labels_of_wire_len(wire: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut left = wire;
    while left > 0 {
        let take = left.min(64);
        out.push(vec![b'a'; take.max(2) - 1]);
        left -= take.max(2).min(left);
    }
    out
}

#[tear_pbt::test]
fn name_limit_is_254_wire_octets() {
    property(gens::usize_range(240..=270), |cx, wire| {
        let ls = labels_of_wire_len(wire);
        let real: usize = ls.iter().map(|l| l.len() + 1).sum();
        cx.filter(real == wire);
        cx.collect(if wire <= 254 { "within" } else { "over" });
        let got = parse_dns(&query_of(&ls));
        if wire <= 254 {
            prop_assert!(got.is_ok(), "wire {wire}: {got:?}");
        } else {
            prop_assert_eq!(got, Err(DnsError::NameTooLong));
        }
    })
    .check();
}

#[tear_pbt::test]
fn every_strict_prefix_of_a_message_is_an_error() {
    property((gens::u16_range(0..=u16::MAX), labels(), gens::bool()), |_cx, (id, ls, answer)| {
        let name = ls.iter().map(|l| String::from_utf8_lossy(l).replace('.', "x")).filter(|l| !l.is_empty()).collect::<Vec<_>>();
        let name = if name.is_empty() { "a".to_owned() } else { name.join(".") };
        let msg = if answer {
            support::dns_cname_answer(id, &name, "t.example", Ipv4Addr::new(192, 0, 2, 1))
        } else {
            support::dns_query(id, &name)
        };
        prop_assert!(parse_dns(&msg).is_ok(), "the whole message parses");
        for cut in 0..msg.len() {
            prop_assert!(parse_dns(&msg[..cut]).is_err(), "prefix of {cut} of {} parsed", msg.len());
        }
    })
    .check();
}

/// Up to 4 `(position, xor)` byte flips, positions taken modulo the message length.
fn flips() -> Gen<Vec<(usize, u8)>> {
    gens::vec(gens::tuple((gens::usize_range(0..=4096), gens::u8_range(1..=255))), 1..=4)
}

fn flipped(msg: &[u8], flips: &[(usize, u8)]) -> Vec<u8> {
    let mut m = msg.to_vec();
    for &(at, x) in flips {
        let i = at % m.len();
        m[i] ^= x;
    }
    m
}

fn check_counts(bytes: &[u8], m: &DnsMessage) -> Result<(), String> {
    let (qd, an) = (usize::from(u16::from_be_bytes([bytes[4], bytes[5]])), usize::from(u16::from_be_bytes([bytes[6], bytes[7]])));
    if (m.questions.len(), m.answers.len()) != (qd, an) {
        return Err(format!("counts {:?} vs header {qd}/{an}", (m.questions.len(), m.answers.len())));
    }
    Ok(())
}

#[tear_pbt::test]
fn damaged_message_parses_consistently_with_its_header() {
    let base = support::dns_cname_answer(0x1234, "www.example.com", "cdn.example.net", Ipv4Addr::new(198, 51, 100, 7));
    property(flips(), move |cx, fl| {
        let bytes = flipped(&base, &fl);
        match parse_dns(&bytes) {
            Ok(m) => {
                cx.collect("ok");
                prop_assert!(check_counts(&bytes, &m).is_ok(), "{:?}", check_counts(&bytes, &m));
                // A TCP frame around the same bytes reads the same message.
                let mut framed = u16::try_from(bytes.len()).expect("small").to_be_bytes().to_vec();
                framed.extend_from_slice(&bytes);
                prop_assert_eq!(parse_dns_tcp(&framed), Ok(m));
            }
            Err(_) => cx.collect("err"),
        }
    })
    .check();
}

#[tear_pbt::test]
fn tcp_frame_length_must_match_exactly() {
    property((gens::u16_range(0..=u16::MAX), gens::i32_range(-3..=3)), |_cx, (id, delta)| {
        let msg = support::dns_query(id, "example.com");
        let claimed = i64::try_from(msg.len()).expect("small") + i64::from(delta);
        let mut framed = u16::try_from(claimed).expect("positive").to_be_bytes().to_vec();
        framed.extend_from_slice(&msg);
        let got = parse_dns_tcp(&framed);
        if delta == 0 {
            prop_assert_eq!(got, parse_dns(&msg));
        } else {
            prop_assert!(got.is_err(), "length off by {delta} parsed");
        }
    })
    .check();
}

#[tear_pbt::test]
fn pointers_may_only_point_backwards() {
    // The second question's name is `x` then a pointer; the first question's name is at 12.
    property((gens::string_of(gens::char_range('a'..='z'), 1..=8), gens::u16_range(0..=0x3fff)), |cx, (x, target)| {
        let mut m = header(1, 0, 2, 0);
        m.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        let second = m.len();
        m.push(u8::try_from(x.len()).expect("short"));
        m.extend_from_slice(x.as_bytes());
        m.extend_from_slice(&(0xc000 | target).to_be_bytes());
        m.extend_from_slice(&[0, 1, 0, 1]);
        let t = usize::from(target);
        // Pointing into the first name's label or its root is a valid suffix; anything at or
        // past this name is a loop.
        if t >= second {
            cx.collect("forward");
            prop_assert_eq!(parse_dns(&m), Err(DnsError::PointerLoop));
        } else if t == 12 {
            cx.collect("to-name");
            let got = parse_dns(&m).expect("a backward pointer to a name parses");
            prop_assert_eq!(got.questions[1].name.clone(), format!("{x}.a"));
        } else {
            cx.collect("elsewhere");
            let _ = parse_dns(&m);
        }
    })
    .check();
}

#[tear_pbt::test]
fn pointer_chain_is_bounded_at_64() {
    property(gens::usize_range(0..=70), |cx, k| {
        let mut m = header(1, 0, u16::try_from(k + 1).expect("small"), 0);
        let mut prev = m.len();
        m.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        for _ in 0..k {
            let here = m.len();
            m.extend_from_slice(&(0xc000 | u16::try_from(prev).expect("small")).to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 1]);
            prev = here;
        }
        cx.collect(if k <= 64 { "within" } else { "over" });
        match parse_dns(&m) {
            Ok(got) => {
                prop_assert!(k <= 64, "{k} pointers parsed");
                prop_assert!(got.questions.iter().all(|q| q.name == "a"));
            }
            Err(e) => {
                prop_assert!(k > 64, "{k} pointers failed: {e}");
                prop_assert_eq!(e, DnsError::PointerLoop);
            }
        }
    })
    .check();
}
