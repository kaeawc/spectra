//! devices: adb, emulator and simctl parsers.
use spectra_host::devices::{
    emulator_console_port, parse_adb_devices, parse_emu_avd_name, parse_simctl, parse_simctl_booted, runtime_name,
};
use std::collections::BTreeMap;
use tear_pbt::prelude::*;

fn token() -> Gen<String> {
    gens::string_of(gens::constant_from(['a', 'b', '1', '-', '_', '.']), 1..=6)
}

#[tear_pbt::test]
fn adb_devices_read_back_every_field() {
    let serial = gens::one_of(vec![
        token().map(|t| format!("R{t}")),
        gens::u32_range(1..=99999).map(|p| format!("emulator-{p}")),
        gens::tuple((token(), gens::u32_range(1..=65535))).map(|(h, p)| format!("{h}:{p}")),
        token().map(|t| format!("adb-{t}._adb-tls-connect._tcp")),
    ]);
    let row = gens::tuple((serial, token(), gens::option(token()), gens::option(token()), gens::option(token()), gens::option(token())));
    property(gens::vec(row, 0..=5), |cx, rows| {
        let mut text = String::from("* daemon started successfully\nList of devices attached\n");
        for (s, st, model, product, device, tid) in &rows {
            text.push_str(&format!("{s:<22} {st}"));
            for (k, v) in [("product", product), ("model", model), ("device", device), ("transport_id", tid)] {
                if let Some(v) = v {
                    text.push_str(&format!(" {k}:{v}"));
                }
            }
            text.push('\n');
        }
        let got = parse_adb_devices(&text);
        prop_assert_eq!(got.len(), rows.len());
        for (d, (s, st, model, product, device, tid)) in got.iter().zip(&rows) {
            prop_assert_eq!((&d.serial, &d.state), (s, st));
            prop_assert_eq!(d.emulator, s.starts_with("emulator-"));
            cx.collect(if d.emulator {
                "emulator"
            } else if d.remote {
                "remote"
            } else {
                "usb"
            });
            prop_assert!(!(d.emulator && d.remote));
            prop_assert_eq!(d.model.as_str(), model.as_deref().unwrap_or(""));
            prop_assert_eq!(d.product.as_str(), product.as_deref().unwrap_or(""));
            prop_assert_eq!(d.device.as_str(), device.as_deref().unwrap_or(""));
            prop_assert_eq!(d.transport_id.as_str(), tid.as_deref().unwrap_or(""));
        }
    })
    .check();
}

#[tear_pbt::test]
fn console_port_round_trips() {
    property(gens::i64_range(i64::MIN..=i64::MAX), |_cx, n| {
        let got = emulator_console_port(&format!("emulator-{n}"));
        prop_assert_eq!(got, (n > 0).then_some(n));
    })
    .check();
    let junk = gens::string_of(gens::constant_from(['e', '-', '5', ' ', '+', 'x']), 0..=8);
    property(junk, |_cx, s| {
        if let Some(p) = emulator_console_port(&s) {
            prop_assert!(p > 0 && s.starts_with("emulator-"));
        }
    })
    .check();
}

/// The AVD name is the first non-blank line, unless that line is a console reply (OK, KO, error).
#[tear_pbt::test]
fn emu_avd_name_is_the_first_line_or_empty() {
    let line = gens::constant_from(vec!["Pixel_6", "  Pixel_7  ", "OK", "KO: unknown", "error: closed", "", "   "]);
    property(gens::vec(line, 0..=5), |_cx, lines| {
        let text = lines.join("\r\n");
        let want = lines
            .iter()
            .map(|l| l.trim())
            .find(|l| !l.is_empty())
            .filter(|l| !(*l == "OK" || l.starts_with("KO") || l.starts_with("error")))
            .unwrap_or("");
        prop_assert_eq!(parse_emu_avd_name(&text), want);
    })
    .check();
}

type RuntimeSims = (String, Vec<(String, String, bool)>);

fn sim_gen() -> Gen<RuntimeSims> {
    let runtime = gens::one_of(vec![
        gens::u32_range(14..=18).map(|v| format!("com.apple.CoreSimulator.SimRuntime.iOS-{v}-2")),
        gens::constant_from(vec!["watchOS-10-0", "tvOS", "plain-1"]).map(String::from),
    ]);
    gens::tuple((runtime, gens::vec(gens::tuple((token(), token(), gens::bool())), 0..=3)))
}

#[tear_pbt::test]
fn simctl_matches_serde_json_model() {
    property(gens::vec(sim_gen(), 0..=4), |cx, runtimes| {
        let mut devices: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
        for (rt, sims) in &runtimes {
            let list = devices.entry(rt.clone()).or_default();
            for (u, n, booted) in sims {
                list.push(serde_json::json!({"udid": u, "name": n, "state": if *booted { "Booted" } else { "Shutdown" }}));
            }
        }
        let doc = serde_json::json!({ "devices": devices });
        let bytes = serde_json::to_vec(&doc).expect("serializes");
        let all = parse_simctl(&bytes).expect("valid document");
        let mut want: Vec<(String, String, String, String)> = Vec::new();
        for (rt, list) in &devices {
            for d in list {
                let f = |k: &str| d[k].as_str().expect("string").to_string();
                want.push((f("udid"), f("name"), runtime_name(rt), f("state")));
            }
        }
        want.sort_by(|a, b| a.0.cmp(&b.0));
        cx.collect(if want.is_empty() { "empty" } else { "non-empty" });
        let got: Vec<_> = all.iter().map(|s| (s.udid.clone(), s.name.clone(), s.runtime.clone(), s.state.clone())).collect();
        prop_assert_eq!(got, want);
        prop_assert!(all.windows(2).all(|w| w[0].udid <= w[1].udid), "sorted by udid");
        let booted = parse_simctl_booted(&bytes).expect("valid document");
        let all_booted: Vec<_> = all.into_iter().filter(|s| s.state == "Booted").collect();
        prop_assert_eq!(booted, all_booted);
    })
    .check();
}

#[tear_pbt::test]
fn runtime_name_shapes() {
    property(gens::tuple((token(), gens::vec(gens::u32_range(0..=30), 1..=3), gens::bool())), |_cx, (platform, ver, prefixed)| {
        let platform = platform.replace('-', "_");
        let v: Vec<String> = ver.iter().map(u32::to_string).collect();
        let id = format!("{}{platform}-{}", if prefixed { "com.apple.CoreSimulator.SimRuntime." } else { "" }, v.join("-"));
        prop_assert_eq!(runtime_name(&id), format!("{platform} {}", v.join(".")));
        prop_assert_eq!(runtime_name(&platform), platform.clone());
    })
    .check();
}

#[tear_pbt::test]
fn device_parsers_never_panic() {
    const V: &[&str] = &[
        "{",
        "}",
        "[",
        "]",
        "\"devices\"",
        ":",
        ",",
        "\"udid\"",
        "\"state\"",
        "\"name\"",
        "null",
        "1",
        "\"x\"",
        "true",
        "\"a.b\"",
        "\\u00e9",
    ];
    let g = gens::vec(gens::constant_from(V.to_vec()), 0..=16).map(|v| v.concat());
    property(g, |_cx, s| {
        let _ = parse_simctl(s.as_bytes());
        let _ = parse_adb_devices(&s);
        let _ = parse_emu_avd_name(&s);
    })
    .check();
}
