//! logger: Value attrs through the JSON and text encoders, level filtering, `with` ordering.

use std::io::Write;
use std::sync::{Arc, Mutex};

use spectra_base::clock::FakeClock;
use spectra_base::logger::{self, Capture, Config, Format, Level, Logger, Value};
use tear_pbt::prelude::*;

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("buf").extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("buf").clone()).expect("utf8")
    }
}

fn make(buf: &Buf, format: Format, level: Level) -> Arc<dyn Logger> {
    let clock = Arc::new(FakeClock::new("2026-05-28T13:38:24.123456789Z".parse().expect("ts")));
    logger::new(Config { writer: Some(Box::new(buf.clone())), format, level: Some(level), clock: Some(clock), tz: None })
}

fn text() -> Gen<String> {
    gens::frequency([
        (
            3,
            gens::string_of(
                gens::constant_from([
                    'a',
                    'b',
                    ' ',
                    '=',
                    '"',
                    '\\',
                    '\n',
                    '\t',
                    '\r',
                    '\u{1}',
                    '\u{7f}',
                    '\u{e9}',
                    '\u{2028}',
                    '\u{fffd}',
                    '\u{1f600}',
                ]),
                0..=8,
            ),
        ),
        (1, gens::string().max_len(8)),
    ])
}

fn scalar() -> Gen<Value> {
    gens::one_of(vec![
        text().map(Value::String),
        gens::bool().map(Value::Bool),
        gens::i64_range(i64::MIN..=i64::MAX).map(Value::from),
        gens::u64_range(0..=u64::MAX).map(Value::from),
        gens::f64().allow_nan(false).allow_infinity(false).map(Value::from),
        gens::constant(Value::Null),
    ])
}

fn value() -> Gen<Value> {
    gens::frequency([
        (4, scalar()),
        (1, gens::vec(scalar(), 0..=3).map(Value::Array)),
        (1, gens::vec(gens::tuple((text(), scalar())), 0..=3).map(|kv| Value::Object(kv.into_iter().collect()))),
    ])
}

fn level() -> Gen<Level> {
    gens::constant_from([Level::Debug, Level::Info, Level::Warn, Level::Error])
}

fn attrs() -> Gen<Vec<(String, Value)>> {
    // Distinct keys that cannot clash with time, level or msg.
    gens::vec(value(), 0..=4).map(|vs| vs.into_iter().enumerate().map(|(i, v)| (format!("k{i}"), v)).collect())
}

fn borrow(a: &[(String, Value)]) -> Vec<(&str, Value)> {
    a.iter().map(|(k, v)| (k.as_str(), v.clone())).collect()
}

#[tear_pbt::test]
fn json_lines_parse_back_to_what_was_logged() {
    property(gens::tuple((text(), level(), attrs())), |cx, (msg, lvl, at)| {
        let buf = Buf::default();
        make(&buf, Format::Json, Level::Debug).log(lvl, &msg, &borrow(&at));
        let out = buf.text();
        cx.collect(format!("{} attrs", at.len()));
        prop_assert!(out.ends_with('\n') && !out[..out.len() - 1].contains('\n'), "not one line: {out:?}");
        let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        prop_assert_eq!(&v["msg"], &Value::String(msg.clone()));
        prop_assert_eq!(&v["level"], &Value::String(lvl.as_str().to_string()));
        prop_assert_eq!(&v["time"], &Value::String("2026-05-28T13:38:24.123456789Z".to_string()));
        for (k, want) in &at {
            prop_assert_eq!(&v[k.as_str()], want, "attr {k} in {out:?}");
        }
        // Keys keep their order after time, level and msg.
        let positions: Vec<_> = at.iter().map(|(k, _)| out.find(&format!(",\"{k}\":"))).collect();
        prop_assert!(positions.windows(2).all(|w| w[0] < w[1]), "{out:?}");
    })
    .check();
}

#[tear_pbt::test]
fn text_records_are_single_lines_that_start_with_the_header() {
    property(gens::tuple((text(), level(), attrs())), |_cx, (msg, lvl, at)| {
        let buf = Buf::default();
        make(&buf, Format::Text, Level::Debug).log(lvl, &msg, &borrow(&at));
        let out = buf.text();
        prop_assert!(out.ends_with('\n') && !out[..out.len() - 1].contains('\n'), "raw newline in {out:?}");
        let head = format!("time=2026-05-28T13:38:24.123Z level={} msg=", lvl.as_str());
        prop_assert!(out.starts_with(&head), "{out:?}");
        // A raw carriage return would split the line in a terminal as well.
        prop_assert!(!out.contains('\r'), "{out:?}");
    })
    .check();
}

#[tear_pbt::test]
fn text_floats_read_back_exactly() {
    property(gens::f64().allow_nan(false).allow_infinity(false), |_cx, f| {
        let buf = Buf::default();
        make(&buf, Format::Text, Level::Debug).info("m", &[("f", Value::from(f))]);
        let out = buf.text();
        let got = out.trim_end().rsplit_once(" f=").expect("f attr").1;
        let back: f64 = got.parse().unwrap_or_else(|e| panic!("{got:?}: {e}"));
        prop_assert!(back == f && back.is_sign_negative() == f.is_sign_negative(), "{f:e} printed as {got}");
    })
    .check();
}

#[tear_pbt::test]
fn level_filter_matches_ordering() {
    property(gens::tuple((level(), level())), |cx, (min, lvl)| {
        let buf = Buf::default();
        let l = make(&buf, Format::Json, min);
        l.log(lvl, "m", &[]);
        let cap = Capture::new(min);
        cap.log(lvl, "m", &[]);
        let want = lvl >= min;
        cx.collect(want.to_string());
        prop_assert_eq!(!buf.text().is_empty(), want);
        prop_assert_eq!(cap.records().len(), usize::from(want));
        prop_assert_eq!(l.enabled(lvl), want);
        prop_assert_eq!(cap.enabled(lvl), want);
    })
    .check();
}

#[tear_pbt::test]
fn with_attrs_come_first_and_later_capture_values_win() {
    property(gens::tuple((attrs(), attrs())), |_cx, (base, extra)| {
        let buf = Buf::default();
        let l = make(&buf, Format::Json, Level::Debug).with(&borrow(&base));
        l.info("m", &borrow(&extra));
        let out = buf.text();
        let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        for (k, want) in base.iter().filter(|(k, _)| !extra.iter().any(|(k2, _)| k2 == k)) {
            prop_assert_eq!(&v[k.as_str()], want);
        }
        let cap = Capture::new(Level::Debug).child(&borrow(&base));
        cap.log(Level::Info, "m", &borrow(&extra));
        let rec = &cap.records()[0];
        for (k, want) in base.iter().chain(extra.iter()) {
            // `k0` repeats across base and extra: the call-site value overrides the bound one.
            let expect = extra.iter().find(|(k2, _)| k2 == k).map_or(want, |(_, v)| v);
            prop_assert_eq!(&rec.attrs[k.as_str()], expect, "{k}");
        }
    })
    .check();
}
