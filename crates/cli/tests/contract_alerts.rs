//! `spectra alerts` against the Go build's recorded cases (`contract/cases/alerts/`,
//! `cmd/spectra/contract_alerts_test.go`): list, ack, health and watch, text and JSON, over a
//! scripted daemon, with the failures and flag errors. Each case runs on both host kinds, since
//! the command reads nothing of the host.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::hostos::Kind;
use spectra_cli::Ctx;
use spectra_cli::alerts::{FixedAlerts, FixedDaemon};
use spectra_contract::{Case, first_difference};

#[derive(Deserialize)]
struct Input {
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    now: String,
    version: String,
    daemon: Option<FixedDaemon>,
}

fn ctx(input: &Input, os: Kind) -> Ctx {
    Ctx {
        os,
        env: Arc::new(MapEnv::new(input.env.iter().map(|(k, v)| (k.clone(), v.clone())))),
        clock: Arc::new(FakeClock::new(input.now.parse().expect("now"))),
        alerts: Arc::new(FixedAlerts(input.daemon.clone())),
        interrupt: Arc::new(spectra_cli::api::NoInterrupt),
        ..Ctx::system(&input.version)
    }
}

#[test]
fn alerts_cases_match_go() {
    let cases = spectra_contract::cases("alerts");
    assert!(cases.len() >= 40, "{} cases", cases.len());
    for case in &cases {
        let input: Input = case.input();
        for os in [Kind::Linux, Kind::Darwin] {
            let ctx = ctx(&input, os);
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = spectra_cli::run(&input.args, &ctx, &mut out, &mut err);
            assert_case(case, code, &out, &err, os);
        }
    }
}

fn assert_case(case: &Case, code: i32, stdout: &[u8], stderr: &[u8], os: Kind) {
    case.assert_stdout(stdout);
    assert_eq!(code, case.expected_exit(), "{} on {os}: exit code", case.dir.display());
    let want = OsFs.read(&case.dir.join("expected.stderr")).expect("expected.stderr");
    assert!(want == stderr, "{} on {os}: stderr differs from the Go build\n{}", case.dir.display(), first_difference(&want, stderr));
}
