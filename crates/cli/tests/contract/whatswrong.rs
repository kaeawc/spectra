//! - `whatswrong/`: `spectra whatswrong --no-daemon` over recorded load, power and process
//!   signals.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::hostos::Kind;
use spectra_cli::Ctx;

use super::{assert_case, run};

#[derive(Deserialize)]
struct WhatswrongLoad {
    memory_pressure: String,
    pressure_level: i64,
    swap_used_mb: f64,
    swap_total_mb: f64,
}

#[derive(Deserialize)]
struct WhatswrongHost {
    load: WhatswrongLoad,
    power: spectra_host::sysinfo::power::PowerState,
    procs: Option<Vec<spectra_host::process::Info>>,
    cpus: i64,
    self_pid: i64,
    xpc: Option<spectra_cli::whatswrong::FixedXpc>,
    watch: Option<spectra_cli::whatswrong::FixedWatch>,
}

#[derive(Deserialize)]
struct WhatswrongInput {
    args: Vec<String>,
    os: String,
    now: String,
    host: WhatswrongHost,
}

/// `spectra whatswrong`, JSON and text, over recorded load, power and process signals on Darwin
/// and Linux, its flag errors, the enrichment from a scripted daemon, and the XPC attribution
/// of a busy service from scripted `sample` and `lsmp` output.
#[test]
fn whatswrong_matches_go() {
    let cases = spectra_contract::cases("whatswrong");
    assert_eq!(cases.len(), 23, "whatswrong cases");
    for case in &cases {
        let input: WhatswrongInput = case.input();
        let h = input.host;
        let source = spectra_cli::whatswrong::FixedSource {
            load: spectra_host::sysload::Load {
                memory_pressure: h.load.memory_pressure,
                pressure_level: h.load.pressure_level,
                swap_used_mb: h.load.swap_used_mb,
                swap_total_mb: h.load.swap_total_mb,
            },
            power: h.power,
            procs: h.procs.unwrap_or_default(),
            cpus: h.cpus,
            self_pid: h.self_pid,
            xpc: h.xpc,
            watch: h.watch,
        };
        let os = if input.os == "darwin" { Kind::Darwin } else { Kind::Linux };
        let ctx = Ctx {
            os,
            clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
            whatswrong: Arc::new(source),
            ..Ctx::system("test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
    }
}
