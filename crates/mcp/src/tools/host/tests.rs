use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use serde_json::value::RawValue;
use spectra_base::clock::{FakeClock, FakeSleeper};
use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_base::proc::FakeRunner;
use spectra_cli::api::Ctx;
use spectra_host::sysinfo::rusage::FixedRusage;
use spectra_host::toolchain::{JdkInstall, Toolchains};

use super::*;
use crate::result::ToolResult;

fn deps(os: Kind, env: &[(&str, &str)]) -> Deps {
    let mut cli = Ctx::system("test");
    cli.os = os;
    cli.env = Arc::new(MapEnv::new(env.iter().copied()));
    cli.clock = Arc::new(FakeClock::new("2026-11-20T12:00:00Z".parse().expect("time")));
    cli.runner = Arc::new(FakeRunner::new());
    cli.fs = Arc::new(spectra_base::fs::RootedFs::new("/nonexistent/spectra-mcp-host-tests"));
    cli.sleeper = Arc::new(FakeSleeper::new());
    cli.rusage = Arc::new(FixedRusage::new(Default::default(), false));
    // No recorded macOS reading, whatever the machine running the tests is.
    cli.memory = Arc::new(spectra_host::memstate::FixedMemory::default());
    Deps::new(cli)
}

fn args(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("json")
}

fn call(d: &Deps, tool: &str, a: &str) -> ToolResult {
    let mut reg = Registry::new();
    register(&mut reg, d);
    (reg.handler(tool))(&CallCtx::default(), Some(&args(a)))
}

fn json(res: &ToolResult) -> Value {
    serde_json::from_str(&res.text()).expect("a JSON reply")
}

#[test]
fn registers_the_seven_host_tools() {
    let mut reg = Registry::new();
    register(&mut reg, &deps(Kind::Linux, &[]));
    for tool in ["power", "memory", "system", "storage", "cache", "core", "toolchain"] {
        assert!(reg.is_registered(tool), "{tool}");
    }
}

/// `os.UserCacheDir`'s errors, which Go's `toolCache` returns before it reads the operation.
#[test]
fn cache_without_a_home_fails_as_go_does_before_the_operation() {
    for (os, want) in [(Kind::Linux, "neither $XDG_CACHE_HOME nor $HOME are defined"), (Kind::Darwin, "$HOME is not defined")] {
        let d = deps(os, &[]);
        for a in [r#"{}"#, r#"{"operation":"clear"}"#, r#"{"operation":"bogus"}"#] {
            let res = call(&d, "cache", a);
            assert!(res.is_error, "{os} {a}");
            assert_eq!(res.text(), want, "{os} {a}");
        }
        // Arguments are decoded first.
        assert!(call(&d, "cache", "[1]").text().starts_with("invalid params: "));
    }
}

#[test]
fn power_impact_stops_when_the_call_is_cancelled() {
    let d = deps(Kind::Darwin, &[]);
    let mut reg = Registry::new();
    register(&mut reg, &d);
    let ctx = CallCtx::default();
    ctx.cancel.cancel();
    let res = (reg.handler("power"))(&ctx, Some(&args(r#"{"operation":"impact","pids":[1]}"#)));
    assert!(res.is_error);
    assert_eq!(res.text(), "context canceled", "Go's toolErrorFrom(ctx.Err())");
}

#[test]
fn power_impact_ranks_nothing_when_no_pid_can_be_read() {
    let d = deps(Kind::Darwin, &[]);
    let res = call(&d, "power", r#"{"operation":"impact","pids":[11,22],"limit":5,"duration_seconds":-4}"#);
    let v = json(&res);
    assert_eq!(v["summary"], "ranked 0 process(es) by energy impact over 1s", "a non-positive duration is 1s");
    assert_eq!(v["raw"], Value::Array(Vec::new()), "no rows is [] (make), not null");
}

#[test]
fn power_progress_text_rounds_like_go() {
    let ms = Duration::from_millis;
    assert_eq!(power::progress_message(ms(0), Duration::from_secs(3)), "sampling energy: 0s of 3s");
    assert_eq!(power::progress_message(ms(1449), Duration::from_secs(3)), "sampling energy: 1.4s of 3s");
    assert_eq!(power::progress_message(ms(1450), Duration::from_secs(3)), "sampling energy: 1.5s of 3s", "halves round up");
    assert_eq!(power::progress_message(ms(60_000), ms(90_000)), "sampling energy: 1m0s of 1m30s");
}

#[test]
fn memory_summary_names_the_reason_and_swap_in_gib() {
    let swap = spectra_cli::memory::SwapUsage { used_bytes: 3 << 29, total_bytes: 5 << 30, ..Default::default() };
    let mut m = spectra_cli::memory::Report { pressure_level: spectra_cli::memory::PressureLevel::Warning, swap, ..Default::default() };
    assert_eq!(memory::summary(&m), "memory pressure Warning; swap used 1.5 of 5.0 GiB");
    m.pressure_reason = "low".to_string();
    assert_eq!(memory::summary(&m), "memory pressure Warning (low); swap used 1.5 of 5.0 GiB");
}

#[test]
fn memory_not_supported_is_structured_and_other_errors_are_plain() {
    let res = call(&deps(Kind::Darwin, &[]), "memory", "{}");
    assert!(res.is_error);
    assert_eq!(
        res.text(),
        r#"{"error":"unsupported_platform","os":"darwin","message":"memory state collection not supported"}"#,
        "no recorded macOS reading is Go's non-cgo build"
    );
    let res = call(&deps(Kind::Linux, &[]), "memory", "{}");
    assert!(res.is_error && res.text().starts_with("read meminfo: "), "{}", res.text());
}

fn jdk(path: &str, major: i64) -> JdkInstall {
    JdkInstall { path: path.to_string(), version_major: major, ..JdkInstall::default() }
}

#[test]
fn drift_lists_repeated_majors_and_a_java_home_no_jdk_matches() {
    let mut tc = Toolchains {
        jdks: vec![jdk("/jdks/a", 17), jdk("/jdks/b", 21), jdk("/jdks/c", 21), jdk("/jdks/d", 17), jdk("/jdks/e", 8)],
        ..Toolchains::default()
    };
    assert_eq!(toolchain::drift_evidence(&tc), ["multiple JDK 17 installs: 2", "multiple JDK 21 installs: 2"]);
    tc.env.java_home = "/jdks/b/Contents/Home".to_string();
    assert_eq!(toolchain::drift_evidence(&tc).len(), 2, "JAVA_HOME inside a JDK matches it");
    tc.env.java_home = "/jdks".to_string();
    assert_eq!(toolchain::drift_evidence(&tc).len(), 2, "and so does a JDK inside JAVA_HOME");
    tc.env.java_home = "/elsewhere".to_string();
    assert_eq!(toolchain::drift_evidence(&tc).last().map(String::as_str), Some("JAVA_HOME does not match a discovered JDK: /elsewhere"));
    tc.jdks.clear();
    assert_eq!(toolchain::drift_evidence(&tc), ["JAVA_HOME does not match a discovered JDK: /elsewhere"]);
}

#[test]
fn core_needs_a_path_and_reads_nothing_without_one() {
    let d = deps(Kind::Darwin, &[]);
    for a in [r#"{}"#, r#"{"path":""}"#, r#"{"executable":"/x"}"#] {
        let res = call(&d, "core", a);
        assert!(res.is_error);
        assert_eq!(res.text(), "core inspect requires path");
    }
}

#[test]
fn unknown_operations_are_rejected_by_name() {
    let d = deps(Kind::Linux, &[("HOME", "/nonexistent")]);
    for tool in ["power", "system", "cache", "toolchain"] {
        let res = call(&d, tool, r#"{"operation":"bogus"}"#);
        assert!(res.is_error, "{tool}");
        assert_eq!(res.text(), format!("unknown {tool} operation: bogus"));
    }
}
