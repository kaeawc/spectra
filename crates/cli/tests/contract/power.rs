//! - `thermal/`: `spectra thermal` on recorded `pmset -g therm` output and Linux `/sys` trees (a
//!   `--watch` window reads `before/`, then `root/`): verdicts, exit codes and flag errors.
//! - `power/`, `powerlog/` and `impact/`: `spectra power`, `spectra power log` and
//!   `spectra impact` on recorded `pmset`, `top` and `ps` answers, Linux `/sys` trees, rusage
//!   snapshots, an IOReport sample and a helper plist: every mode, fallback and flag error.

use std::sync::Arc;

use spectra_base::clock::FakeClock;
use spectra_base::fs::Fs;
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{HelperInput, PowerInput, ProcdiagFs, ProcdiagSleeper, SocInput, assert_case, ctx, kind_of, run};

/// The IOReport answer the Go recording gave, whatever the interval.
fn soc_source(soc: Option<&SocInput>) -> spectra_host::sysinfo::ioreport::FixedSoc {
    use spectra_host::sysinfo::ioreport::{FixedSoc, SocError, SocPower};
    let Some(soc) = soc else { return FixedSoc(Err(SocError::UnsupportedHardware)) };
    FixedSoc(match (soc.error.as_deref(), &soc.power) {
        (Some("unsupported"), _) => Err(SocError::UnsupportedHardware),
        (Some("failed"), _) => Err(SocError::Other("IOReport sampling failed (code=5)".to_string())),
        (Some(other), _) => panic!("unknown soc error {other}"),
        (None, Some(p)) => Ok(SocPower {
            interval: spectra_base::gojson::GoDuration(p.interval_ns),
            cpu_p_joules: p.cpu_p_joules,
            cpu_e_joules: p.cpu_e_joules,
            gpu_joules: p.gpu_joules,
            ane_joules: p.ane_joules,
            dram_joules: p.dram_joules,
            package_joules: p.package_joules,
        }),
        (None, None) => Err(SocError::UnsupportedHardware),
    })
}

/// The helper answer the Go recording gave, whatever the duration.
fn helper_source(h: Option<&HelperInput>) -> spectra_host::helperclient::FixedHelper {
    use spectra_host::helperclient::{FixedHelper, HelperError};
    let Some(h) = h else { return FixedHelper(Ok(Vec::new())) };
    FixedHelper(match h.error.as_deref() {
        Some("unavailable") => Err(HelperError::Unavailable),
        Some("rpc") => Err(HelperError::Rpc { code: -32001, message: "rate limited".to_string() }),
        Some("other") => Err(HelperError::Other("helper: read header: EOF".to_string())),
        Some(other) => panic!("unknown helper error {other}"),
        None => Ok(h.plist.clone().unwrap_or_default().into_bytes()),
    })
}

/// The case's OS, clock, local zone, recorded host facts and seams (`calls.json`, `root/`, and
/// for a watch `before/`), with sleeps that never wait.
fn power_ctx(case: &Case, input: &PowerInput) -> Ctx {
    use spectra_host::sysinfo::rusage::{FixedRusage, ProcRusage};
    let now: jiff::Timestamp = input.now.parse().expect("now");
    let clock = Arc::new(FakeClock::new(now));
    let (sleeper, fs): (Arc<dyn spectra_base::clock::Sleeper>, Arc<dyn Fs>) = if input.window {
        let slept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fs = ProcdiagFs {
            before: spectra_base::fs::RootedFs::new(case.dir.join("before")),
            after: spectra_base::fs::RootedFs::new(case.dir.join("root")),
            slept: Arc::clone(&slept),
        };
        (Arc::new(ProcdiagSleeper { slept, clock: Arc::clone(&clock) }), Arc::new(fs))
    } else {
        (Arc::new(spectra_base::clock::FakeSleeper::new()), Arc::new(case.fs()))
    };
    let snapshots = input
        .rusage
        .iter()
        .map(|(pid, snaps)| {
            let snaps = snaps
                .iter()
                .map(|s| ProcRusage {
                    billed_energy_nj: s.billed_energy_nj,
                    serviced_energy_nj: s.serviced_energy_nj,
                    energy_nj: s.energy_nj,
                    p_energy_nj: s.penergy_nj,
                    interrupt_wakeups: s.interrupt_wakeups,
                    pkg_idle_wakeups: s.pkg_idle_wakeups,
                    user_ns: s.user_ns,
                    system_ns: s.system_ns,
                    disk_bytes_read: s.disk_bytes_read,
                    disk_bytes_written: s.disk_bytes_written,
                    ..ProcRusage::default()
                })
                .collect();
            (pid.parse().expect("pid"), snaps)
        })
        .collect();
    let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
    Ctx {
        clock: Arc::clone(&clock) as Arc<dyn spectra_base::clock::Clock>,
        sleeper,
        fs,
        env: Arc::new(spectra_base::env::MapEnv::new(input.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))),
        tz: jiff::tz::TimeZone::fixed(offset),
        processes: Arc::new(spectra_host::process::FixedProcesses {
            details: input.details.iter().flatten().map(|(k, v)| (k.parse().expect("pid"), v.clone())).collect(),
            memory_bytes: input.memory_bytes,
            page_size: input.page_size,
            ..Default::default()
        }),
        rusage: Arc::new(FixedRusage::new(snapshots, input.rusage_unsupported)),
        soc: Arc::new(soc_source(input.soc.as_ref())),
        helper: Arc::new(helper_source(input.helper.as_ref())),
        stdin: Arc::new(spectra_cli::api::FixedStdin(input.stdin.clone().into_bytes())),
        interrupt: Arc::new(spectra_cli::api::NoInterrupt),
        ..ctx(case, kind_of(&input.os), "test")
    }
}

/// Replays every case of `kind` as `spectra <subcommand> <args>`, one report naming every
/// difference, and checks how many there are.
fn replay_power_kind(kind: &str, subcommand: &[&str], count: usize) {
    let cases = spectra_contract::cases(kind);
    assert_eq!(cases.len(), count, "{kind}: cases recorded");
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let input: PowerInput = case.input();
            assert!(case.expected_stderr().is_some(), "{}: no expected.stderr", case.name);
            let args: Vec<String> = subcommand.iter().map(|s| (*s).to_string()).chain(input.args.iter().cloned()).collect();
            let (code, out, err) = run(&power_ctx(case, &input), &args);
            std::panic::catch_unwind(|| assert_case(case, code, &out, &err))
                .err()
                .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| case.name.clone()))
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} {kind} cases differ from Go:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

/// `spectra thermal`: `pmset -g therm` and Linux `/sys` verdicts with their exit codes (0, 3, 4),
/// cooling devices, frequency caps, throttle counters, a `--watch` window, and every flag error.
#[test]
fn thermal_matches_go_through_dispatch() {
    replay_power_kind("thermal", &["thermal"], 33);
}

/// `spectra power`: baseline `pmset` and `top` on macOS and `/sys/class/power_supply` on Linux,
/// `--top` rusage deltas, `--joules`, `--deep` and its fallbacks, JSON and text, and every flag
/// error.
#[test]
fn power_matches_go_through_dispatch() {
    replay_power_kind("power", &["power"], 68);
}

/// `spectra power log`: sleep and wake events, blockers, the `-n` window, unparseable times,
/// command failures and flag errors.
#[test]
fn power_log_matches_go_through_dispatch() {
    replay_power_kind("powerlog", &["power", "log"], 19);
}

/// `spectra impact`: records from a file or stdin, weights from the environment, assertions, the
/// live rusage sample, the formula, and its input errors.
#[test]
fn impact_matches_go_through_dispatch() {
    replay_power_kind("impact", &["impact"], 53);
}
