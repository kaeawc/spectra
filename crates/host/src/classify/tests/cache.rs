//! The in-memory caches are bounded and recency-ordered (issue #869).

use std::sync::Arc;

use spectra_base::hostos::Kind;
use spectra_base::proc::FakeRunner;

use super::fixtures::*;
use crate::classify::{Classifier, DEFAULT_CACHE_CAP, Runtime};

const N: i64 = 6;

fn fixture() -> Arc<FakeFs> {
    let fs = FakeFs::new();
    for i in 0..N {
        fs.add(&format!("/proc/{}/exe", 10 + i), build_elf(&[(".go.buildinfo", b"\xff Go buildinf:")]));
    }
    fs
}

fn classify_all(c: &Classifier) -> Vec<(Runtime, String)> {
    (0..N)
        .map(|i| {
            let exe = format!("/opt/t{i}/tool");
            let r = classify_one(c, input(10 + i, 501, "tool", &exe, &exe));
            (r.runtime, evidence(&r))
        })
        .collect()
}

#[test]
fn the_verdict_map_is_capped_and_an_evicted_verdict_is_recomputed_identically() {
    let c = Classifier::new(opts(Kind::Linux, fixture(), Arc::new(FakeRunner::new()))).with_cache_cap(3);
    let first = classify_all(&c);
    assert!(first.iter().all(|(rt, _)| *rt == Runtime::Go));
    assert_eq!(c.cached().0, 3, "filling past the cap evicted down to it");
    // The first three were evicted; classifying them again is a miss that reclassifies.
    assert_eq!(classify_all(&c), first, "same verdicts after eviction");
    assert_eq!(c.cached().0, 3);
}

#[test]
fn one_call_larger_than_the_cap_still_answers_every_input() {
    let c = Classifier::new(opts(Kind::Linux, fixture(), Arc::new(FakeRunner::new()))).with_cache_cap(2);
    let inputs: Vec<_> = (0..N)
        .map(|i| {
            let exe = format!("/opt/t{i}/tool");
            input(10 + i, 501, "tool", &exe, &exe)
        })
        .collect();
    let (res, err) = c.classify(&inputs, &no_argv, &spectra_base::proc::CancelToken::new());
    assert!(err.is_none());
    assert!(res.iter().all(|r| r.runtime == Runtime::Go), "no verdict lost mid-call");
    assert_eq!(c.cached().0, 2);
}

#[test]
fn the_default_cap_is_generous_and_nonzero_is_enforced() {
    assert_eq!(DEFAULT_CACHE_CAP, 4096);
    let c = Classifier::new(opts(Kind::Linux, fixture(), Arc::new(FakeRunner::new()))).with_cache_cap(0);
    classify_all(&c);
    assert_eq!(c.cached().0, 1, "a zero cap means one, not unbounded or empty");
}
