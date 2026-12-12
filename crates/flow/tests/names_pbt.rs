//! names: the address-to-name cache against a first-in-first-out model, and what `record`
//! takes from a DNS answer.

mod support;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use spectra_flow::{NameCache, parse_dns};
use tear_pbt::prelude::*;

fn addr(i: u8) -> IpAddr {
    if i < 4 { IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)) } else { IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(i))) }
}

/// The model: addresses in insertion order, each with its latest name.
fn model_insert(model: &mut Vec<(IpAddr, String)>, cap: usize, a: IpAddr, name: &str) {
    if cap == 0 {
        return;
    }
    if let Some(slot) = model.iter_mut().find(|e| e.0 == a) {
        slot.1 = name.to_owned();
        return;
    }
    while model.len() >= cap {
        model.remove(0);
    }
    model.push((a, name.to_owned()));
}

#[tear_pbt::test]
fn cache_matches_a_fifo_model() {
    let ops = gens::vec(gens::tuple((gens::u8_range(0..=7), gens::constant_from(["a.test", "b.test", "c.test"]))), 0..=16);
    property((gens::usize_range(0..=5), ops), |cx, (cap, ops)| {
        let mut cache = NameCache::new(cap);
        let mut model = Vec::new();
        for (i, name) in &ops {
            cache.insert(addr(*i), name);
            model_insert(&mut model, cap, addr(*i), name);
            prop_assert!(cache.len() <= cap);
            prop_assert_eq!(cache.len(), model.len());
        }
        cx.collect(if model.len() == cap && cap > 0 { "full" } else { "not-full" });
        for i in 0..8 {
            let want = model.iter().find(|e| e.0 == addr(i)).map(|e| e.1.as_str());
            prop_assert_eq!(cache.get(&addr(i)), want, "address {i}");
        }
        prop_assert_eq!(cache.is_empty(), model.is_empty());
    })
    .check();
}

fn host() -> Gen<String> {
    gens::string_of(gens::char_range('A'..='z'), 1..=8).map(|s| s.replace(['[', '\\', ']', '^', '_', '`', '.'], "x"))
}

#[tear_pbt::test]
fn a_cname_answer_labels_the_address_with_the_asked_name() {
    property((host(), host(), gens::u8_range(0..=255)), |_cx, (asked, target, last)| {
        let a = Ipv4Addr::new(198, 51, 100, last);
        let msg = parse_dns(&support::dns_cname_answer(1, &format!("{asked}.example"), &format!("{target}.cdn"), a)).expect("parses");
        let mut cache = NameCache::new(4);
        prop_assert_eq!(cache.record(&msg), 1);
        prop_assert_eq!(cache.get(&IpAddr::V4(a)), Some(format!("{asked}.example").to_ascii_lowercase().as_str()));
    })
    .check();
}

#[tear_pbt::test]
fn only_successful_responses_are_recorded() {
    property((gens::bool(), gens::u8_range(0..=15)), |cx, (response, rcode)| {
        let mut bytes = support::dns_cname_answer(1, "www.example", "t.cdn", Ipv4Addr::new(198, 51, 100, 1));
        bytes[2] = if response { 0x81 } else { 0x01 };
        bytes[3] = 0x80 | rcode;
        let mut cache = NameCache::new(4);
        let n = cache.record(&parse_dns(&bytes).expect("parses"));
        cx.collect(if response && rcode == 0 { "recorded" } else { "ignored" });
        prop_assert_eq!(n, usize::from(response && rcode == 0));
        prop_assert_eq!(cache.len(), n);
    })
    .check();
}
