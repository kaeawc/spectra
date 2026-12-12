//! hostos reports and the fake clock and sleeper.

use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::{Clock, FakeClock, FakeSleeper, Sleeper};
use spectra_base::gojson;
use spectra_base::hostos::{Kind, Unsupported};
use tear_pbt::prelude::*;

fn kind() -> Gen<Kind> {
    gens::constant_from([Kind::Unknown, Kind::Darwin, Kind::Linux])
}

fn word() -> Gen<String> {
    gens::string().max_len(10)
}

#[tear_pbt::test]
fn resolve_is_idempotent_and_never_unknown_on_supported_hosts() {
    property(kind(), |_cx, k| {
        prop_assert_eq!(k.resolve().resolve(), k.resolve());
        if k != Kind::Unknown {
            prop_assert_eq!(k.resolve(), k);
        }
        prop_assert_eq!(k.to_string(), k.as_str());
    })
    .check();
}

#[tear_pbt::test]
fn unsupported_message_and_report_agree() {
    property(gens::tuple((word(), kind(), word(), word())), |_cx, (feature, k, cmd, hint)| {
        let u = Unsupported::new(feature.clone(), k);
        prop_assert_eq!(u.os, k.resolve());
        let r = u.report();
        prop_assert_eq!(r.error, "unsupported_platform");
        prop_assert_eq!(&r.message, &u.to_string());
        prop_assert_eq!(&r.os, &u.os.to_string());
        let c = u.command_report(&cmd, &hint);
        prop_assert_eq!(&c.command, &cmd);
        prop_assert_eq!(&c.report.hint, &hint);
        prop_assert_eq!(&c.report.message, &r.message);
        // omitempty: feature and hint vanish exactly when empty; the command stays first.
        let json = String::from_utf8(gojson::to_vec(&c).expect("json")).expect("utf8");
        prop_assert!(json.starts_with("{\"command\":"), "{json}");
        let v: serde_json::Value = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}: {json}"));
        prop_assert_eq!(v.get("feature").is_some(), !feature.is_empty(), "{json}");
        prop_assert_eq!(v.get("hint").is_some(), !hint.is_empty(), "{json}");
    })
    .check();
}

fn ts() -> Gen<Timestamp> {
    gens::i64_range(-200_000_000_000..=200_000_000_000).map(|s| Timestamp::new(s, 0).expect("in range"))
}

#[tear_pbt::test]
fn fake_clock_advance_is_additive_and_saturates() {
    let step = gens::frequency([(3, gens::u64_range(0..=10_000_000)), (1, gens::u64_range(0..=u64::MAX))]);
    property(gens::tuple((ts(), gens::vec(step, 0..=6))), |_cx, (start, secs)| {
        let c = FakeClock::new(start);
        let mut model = start;
        for s in &secs {
            c.advance(Duration::from_secs(*s));
            prop_assert!(c.now() >= model, "clock went backwards");
            model =
                i64::try_from(*s).ok().and_then(|s| model.checked_add(jiff::SignedDuration::from_secs(s)).ok()).unwrap_or(Timestamp::MAX);
            prop_assert_eq!(c.now(), model);
        }
        c.set(start);
        prop_assert_eq!(c.now(), start);
    })
    .check();
}

#[tear_pbt::test]
fn fake_sleeper_records_in_order() {
    property(gens::vec(gens::u64_range(0..=u64::MAX), 0..=8), |_cx, ms| {
        let s = FakeSleeper::new();
        let ds: Vec<Duration> = ms.iter().map(|m| Duration::from_millis(*m)).collect();
        for d in &ds {
            s.sleep(*d);
        }
        prop_assert_eq!(s.slept(), ds);
    })
    .check();
}
