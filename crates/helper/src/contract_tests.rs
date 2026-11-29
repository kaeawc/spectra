//! Replays `contract/cases/helper`, recorded from the Go helper by
//! `internal/helper/helper_contract_test.go`: every request of every case through the
//! dispatcher over the recorded world, compared byte for byte with the Go build's responses and
//! audit log.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::hostos::Kind;
use spectra_contract::Case;

use crate::dispatcher::Dispatcher;
use crate::random::CountingRandom;
use crate::testworld::{Admin, FakeFs, FakeStarter, Node, Replay, Scratch, SharedBuf, admin_answers};
use crate::{launchd, methods, netcapture};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Starter {
    pub output: String,
    pub error: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Step {
    pub uid: u32,
    #[serde(rename = "self")]
    pub own: bool,
    pub now: String,
    pub hold: bool,
    pub request: String,
    pub fs: Option<Vec<Node>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Input {
    pub os: String,
    pub host: String,
    pub rate_limit: usize,
    pub net_capture: bool,
    pub fs: Option<Vec<Node>>,
    pub admin: Option<Vec<Admin>>,
    pub fs_usage: Starter,
    pub tcpdump: Starter,
    pub steps: Vec<Step>,
}

fn kind(os: &str) -> Kind {
    match os {
        "darwin" => Kind::Darwin,
        "linux" => Kind::Linux,
        _ => Kind::Unknown,
    }
}

/// A case's world, wired as the Go recorder wired it.
pub struct Built {
    pub d: Arc<Dispatcher>,
    pub svc: Arc<launchd::Service>,
    pub fs: Arc<FakeFs>,
    pub clock: Arc<FakeClock>,
    pub audit: SharedBuf,
    pub base: Option<Scratch>,
}

pub fn build(case: &Case, input: &Input) -> Built {
    let replay = Arc::new(Replay::load(&case.dir.join("calls.json")));
    let audit = SharedBuf::default();
    let clock = Arc::new(FakeClock::new(jiff::Timestamp::UNIX_EPOCH));
    let d = Arc::new(Dispatcher::new());
    d.set_audit_writer(Box::new(audit.clone()));
    d.set_clock(Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>);
    if input.rate_limit > 0 {
        d.set_rate_limit(input.rate_limit, Duration::from_secs(60));
    }
    let fs = Arc::new(FakeFs::new(input.fs.as_deref().unwrap_or_default()));
    let base = input.net_capture.then(|| {
        let s = Scratch::new("nc");
        std::fs::set_permissions(&s.0, std::os::unix::fs::PermissionsExt::from_mode(0o711)).expect("chmod base");
        s
    });
    let net_capture = base.as_ref().map(|b| {
        let starter = Arc::new(FakeStarter { output: input.tcpdump.output.clone(), error: input.tcpdump.error.clone() });
        let euid = u32::try_from(spectra_sys::euid()).expect("euid");
        netcapture::Manager::new(starter, &b.path(), euid, Arc::new(CountingRandom::default()))
    });
    let opts = methods::Options {
        run: Some(replay.cmd()),
        fs_usage: Some(Arc::new(FakeStarter { output: input.fs_usage.output.clone(), error: input.fs_usage.error.clone() })),
        net_capture,
        launchd: launchd::Options {
            os: kind(&input.os),
            host: kind(&input.host),
            runner: Some(Arc::clone(&replay) as Arc<dyn spectra_base::proc::Runner>),
            fs: Some(Arc::clone(&fs) as Arc<dyn launchd::LaunchdFs>),
            clock: Some(Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>),
            random: Some(Arc::new(CountingRandom::default())),
            is_admin: Some(admin_answers(input.admin.clone().unwrap_or_default())),
        },
    };
    let svc = methods::register_all_with(&d, opts);
    Built { d, svc, fs, clock, audit, base }
}

/// The Go recorder's normalization: the scratch capture directory and the recorder's own uid.
/// The uid is renamed only in cases with a self step, as the recorder does.
fn normalize(out: String, base: Option<&str>, has_self: bool) -> String {
    let Some(base) = base else { return out };
    let uid = spectra_sys::uid().to_string();
    let out = out.replace(&format!("{base}/{uid}/"), "/var/tmp/spectra-netcap/self/").replace(base, "/var/tmp/spectra-netcap");
    if !has_self {
        return out;
    }
    out.replace(&format!("\"uid\":{uid},"), "\"uid\":\"self\",").replace(&format!("\"uid\":{uid}}}"), "\"uid\":\"self\"}")
}

/// Runs one case's steps and returns what the helper wrote.
pub fn run_case(case: &Case) -> String {
    let input: Input = case.input();
    let w = build(case, &input);
    let own = u32::try_from(spectra_sys::uid()).expect("uid");
    let mut out = Vec::new();
    for step in &input.steps {
        w.clock.set(step.now.parse().unwrap_or_else(|e| panic!("{}: now: {e}", case.name)));
        if let Some(nodes) = &step.fs {
            w.fs.replace(nodes);
        }
        let uid = if step.own { own } else { step.uid };
        let resp = if step.hold {
            let _guard = w.svc.hold_change_lock();
            w.d.handle(uid, step.request.as_bytes())
        } else {
            w.d.handle(uid, step.request.as_bytes())
        };
        out.extend_from_slice(&resp);
        out.push(b'\n');
    }
    out.extend_from_slice(b"--- audit\n");
    out.extend_from_slice(&w.audit.bytes());
    normalize(String::from_utf8_lossy(&out).into_owned(), w.base.as_ref().map(Scratch::path).as_deref(), input.steps.iter().any(|s| s.own))
}

/// Every helper case: the dispatcher (framing-level ids, parse and invalid requests, method
/// names, the per-uid rate limit), powermetrics, ps, pfctl and TCC requests with every
/// validation refusal, fs_usage and tcpdump sessions (bounds, ownership, finalization), and the
/// launchd methods over the Go tests' world: the happy paths, every refusal reason, token
/// binding, expiry and eviction, target changes, execution edge cases and rate limits.
#[test]
fn helper_matches_go() {
    let cases = spectra_contract::cases("helper");
    assert_eq!(cases.len(), 187, "helper: a case was added or removed");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let got = run_case(case);
            let want = String::from_utf8_lossy(&case.expected_stdout()).into_owned();
            (got != want).then(|| format!("{}:\n{}", case.name, spectra_contract::first_difference(want.as_bytes(), got.as_bytes())))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} helper cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}
