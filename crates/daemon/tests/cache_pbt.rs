//! The stale marker the daemon's reply cache adds to an old reading.

use jiff::Timestamp;
use serde_json::Value;
use serde_json::value::RawValue;
use spectra_daemon::cache::mark_stale;
use tear_pbt::prelude::*;

fn payload() -> Gen<String> {
    gens::one_of(vec![
        gens::vec(gens::tuple((gens::constant_from(["n", "a", "sampled_at", "stale", "z"]), gens::i64_range(-5..=5))), 0..=4).map(|kv| {
            let mut obj = serde_json::Map::new();
            for (k, v) in kv {
                obj.insert(k.to_string(), Value::from(v));
            }
            Value::Object(obj).to_string()
        }),
        gens::constant_from(["[]", "[1]", "3", "\"s\"", "true", "null"]).map(String::from),
    ])
}

fn reason() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', ' ', '"', '\\', '<', '\n', '\u{e9}']), 0..=8)
}

#[tear_pbt::test]
fn marking_a_reading_stale_keeps_its_fields_and_adds_the_stale_ones() {
    property(gens::tuple((payload(), gens::i64_range(0..=4_000_000_000), reason())), |cx, (p, secs, why)| {
        let raw = RawValue::from_string(p.clone()).expect("json");
        let at = Timestamp::from_second(secs).expect("ts");
        let out = mark_stale(raw, at, &why).expect("marked");
        let before: Value = serde_json::from_str(&p).expect("json");
        let after: Value = serde_json::from_str(out.get()).expect("json");
        match (&before, &after) {
            (Value::Object(b), Value::Object(a)) => {
                cx.collect("object");
                prop_assert_eq!(&a["stale"], &Value::Bool(true));
                prop_assert_eq!(&a["stale_reason"], &Value::String(why.clone()));
                for (k, v) in b.iter().filter(|(k, _)| !matches!(k.as_str(), "stale" | "stale_reason")) {
                    prop_assert_eq!(&a[k], v, "field {k} changed");
                }
                prop_assert!(a.contains_key("sampled_at"));
                if !b.contains_key("sampled_at") {
                    prop_assert!(a["sampled_at"].as_str().is_some_and(|s| s.ends_with('Z')), "{}", a["sampled_at"]);
                }
                // Keys come out sorted, as Go encodes the map.
                let keys: Vec<&String> = a.keys().collect();
                prop_assert!(keys.windows(2).all(|w| w[0] <= w[1]));
                // Marking again keeps the original sampled_at and replaces only the reason.
                let again = mark_stale(out.clone(), Timestamp::from_second(1).expect("ts"), "later").expect("marked");
                let twice: Value = serde_json::from_str(again.get()).expect("json");
                prop_assert_eq!(&twice["sampled_at"], &a["sampled_at"]);
                prop_assert_eq!(&twice["stale_reason"], &Value::String("later".into()));
            }
            _ => {
                cx.collect("not an object");
                prop_assert_eq!(&after, &before);
                prop_assert_eq!(out.get(), p.as_str());
            }
        }
    })
    .check();
}
