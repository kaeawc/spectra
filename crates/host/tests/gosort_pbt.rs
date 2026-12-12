//! gosort: the Go sort.Slice port sorts, permutes and tolerates an inconsistent comparator.

use spectra_host::gosort;
use tear_pbt::prelude::*;

fn keys() -> Gen<Vec<u8>> {
    gens::frequency([
        (2, gens::vec(gens::u8_range(0..=3), 0..=80)),
        (2, gens::vec(gens::u8_range(0..=255), 0..=200)),
        (
            1,
            gens::tuple((gens::usize_range(0..=200), gens::bool()))
                .map(|(n, desc)| (0..n).map(|i| if desc { (n - i) as u8 } else { (i / 3) as u8 }).collect()),
        ),
    ])
}

#[tear_pbt::test]
fn gosort_sorts_and_permutes() {
    property(keys(), |_cx, ks| {
        let mut v: Vec<(u8, usize)> = ks.iter().copied().enumerate().map(|(i, k)| (k, i)).collect();
        gosort::slice(&mut v, |a, b| a.0 < b.0);
        prop_assert!(v.windows(2).all(|w| w[0].0 <= w[1].0), "not sorted");
        let mut ids: Vec<usize> = v.iter().map(|x| x.1).collect();
        ids.sort_unstable();
        prop_assert_eq!(ids, (0..ks.len()).collect::<Vec<_>>());
        // With a total order (ties broken by index), it agrees with std's stable sort.
        let mut a: Vec<(u8, usize)> = ks.iter().copied().enumerate().map(|(i, k)| (k, i)).collect();
        let mut b = a.clone();
        gosort::slice(&mut a, |x, y| x > y);
        b.sort_by(|x, y| y.cmp(x));
        prop_assert_eq!(a, b);
    })
    .check();
}

#[tear_pbt::test]
fn gosort_inconsistent_comparator_does_not_panic() {
    property((keys(), gens::vec(gens::bool(), 1..=64)), |_cx, (ks, bits)| {
        let mut v = ks.clone();
        let mut i = 0usize;
        gosort::slice(&mut v, |_, _| {
            i += 1;
            bits[i % bits.len()]
        });
        let (mut x, mut y) = (v, ks);
        x.sort_unstable();
        y.sort_unstable();
        prop_assert_eq!(x, y);
    })
    .check();
}
