//! idgen: UUID formatting and Sequence numbering.

use std::sync::Mutex;

use spectra_base::idgen::{IdGen, RandomSource, Sequence, UuidGen};
use tear_pbt::prelude::*;

struct Bytes(Mutex<Vec<u8>>);

impl RandomSource for Bytes {
    fn fill(&self, buf: &mut [u8]) {
        let mut src = self.0.lock().expect("bytes");
        for b in buf.iter_mut() {
            *b = if src.is_empty() { 0 } else { src.remove(0) };
        }
    }
}

#[tear_pbt::test]
fn uuid_is_the_lowercase_hex_of_the_bytes() {
    property(gens::vec(gens::u8_range(0..=255), 16..=16), |_cx, bytes| {
        let id = UuidGen::with_random(Bytes(Mutex::new(bytes.clone()))).next();
        prop_assert_eq!(id.len(), 32);
        prop_assert!(id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{id}");
        let back: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&id[2 * i..2 * i + 2], 16).expect("hex")).collect();
        prop_assert_eq!(back, bytes);
    })
    .check();
}

#[tear_pbt::test]
fn sequence_counts_from_one_and_resets() {
    let prefix = gens::string().max_len(6);
    property(gens::tuple((prefix, gens::usize_range(0..=20), gens::usize_range(0..=5))), |_cx, (p, n, m)| {
        let seq = Sequence::new(&p);
        let want = if p.is_empty() { "id" } else { p.as_str() };
        let ids: Vec<String> = (0..n).map(|_| seq.next()).collect();
        for (i, id) in ids.iter().enumerate() {
            prop_assert_eq!(id, &format!("{want}-{}", i + 1));
        }
        prop_assert!(ids.iter().all(|i| !i.is_empty()));
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        prop_assert_eq!(sorted.len(), ids.len(), "duplicates");
        seq.reset();
        for i in 0..m {
            prop_assert_eq!(seq.next(), format!("{want}-{}", i + 1));
        }
    })
    .check();
}

#[tear_pbt::test]
fn short_random_source_still_yields_32_hex_chars() {
    property(gens::vec(gens::u8_range(0..=255), 0..=15), |_cx, bytes| {
        let id = UuidGen::with_random(Bytes(Mutex::new(bytes))).next();
        prop_assert_eq!(id.len(), 32);
    })
    .check();
}
