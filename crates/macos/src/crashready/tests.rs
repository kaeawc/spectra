use std::collections::BTreeMap;

use super::*;

/// A scripted host (Go's `fakeHost`).
#[derive(Default)]
struct FakeHost {
    sysctls: BTreeMap<&'static str, &'static str>,
    sysctl_err: BTreeMap<&'static str, &'static str>,
    soft: u64,
    hard: u64,
    limit_err: Option<&'static str>,
    cores_dir: bool,
    dialog_type: &'static str,
}

impl Host for FakeHost {
    fn sysctl(&self, key: &str) -> Result<String, String> {
        if let Some(e) = self.sysctl_err.get(key) {
            return Err((*e).into());
        }
        Ok(self.sysctls.get(key).copied().unwrap_or_default().into())
    }

    fn core_rlimit(&self) -> Result<(u64, u64), String> {
        match self.limit_err {
            Some(e) => Err(e.into()),
            None => Ok((self.soft, self.hard)),
        }
    }

    fn cores_dir(&self) -> bool {
        self.cores_dir
    }

    fn crash_reporter_dialog_type(&self) -> String {
        self.dialog_type.into()
    }
}

fn host(coredump: &'static str, soft: u64, cores_dir: bool) -> FakeHost {
    FakeHost { sysctls: [("kern.coredump", coredump)].into(), soft, hard: RLIM_INFINITY, cores_dir, ..FakeHost::default() }
}

fn status_of<'a>(r: &'a Report, name: &str) -> &'a str {
    r.checks.iter().find(|c| c.name == name).map_or("<missing>", |c| c.status)
}

// Go: TestCoredumpDisabledWarns.
#[test]
fn coredump_disabled_warns() {
    let r = evaluate(&host("0", RLIM_INFINITY, true), None);
    assert_eq!(status_of(&r, "kern.coredump"), STATUS_WARN);
    assert!(r.ready(), "disabled cores are advisory");
}

// Go: TestCoredumpEnabledOK.
#[test]
fn coredump_enabled_ok() {
    let mut h = host("1", RLIM_INFINITY, true);
    h.sysctls.insert("kern.corefile", "/cores/core.%P");
    let r = evaluate(&h, None);
    assert_eq!(status_of(&r, "kern.coredump"), STATUS_OK);
    assert_eq!(r.checks[0].detail, "full core dumps are enabled; core file pattern /cores/core.%P");
}

// Go: TestCoreLimitZeroWarns.
#[test]
fn core_limit_zero_warns() {
    assert_eq!(status_of(&evaluate(&host("1", 0, true), None), "core size limit"), STATUS_WARN);
}

// Go: TestCoresDirMissingWhileEnabledWarns and TestCoresDirMissingWhileDisabledOK.
#[test]
fn cores_dir_missing() {
    assert_eq!(status_of(&evaluate(&host("1", RLIM_INFINITY, false), None), "/cores"), STATUS_WARN);
    assert_eq!(status_of(&evaluate(&host("0", RLIM_INFINITY, false), None), "/cores"), STATUS_OK);
}

// Go: TestAppHardenedWithoutGetTaskAllowWarns and TestAppDebuggableOK.
#[test]
fn app_checks() {
    let h = host("1", RLIM_INFINITY, true);
    let locked = AppDebug { name: "Locked".into(), hardened_runtime: true, get_task_allow: false };
    let r = evaluate(&h, Some(&locked));
    assert_eq!((r.app.as_str(), status_of(&r, "app: Locked")), ("Locked", STATUS_WARN));
    let debuggable = AppDebug { name: "Debuggable".into(), hardened_runtime: true, get_task_allow: true };
    assert_eq!(status_of(&evaluate(&h, Some(&debuggable)), "app: Debuggable"), STATUS_OK);
}

// Go: TestReadyAndCounts.
#[test]
fn ready_and_counts() {
    let r = evaluate(&host("1", 0, false), None);
    let (warn, crit) = r.counts();
    assert_eq!(crit, 0);
    assert!(warn >= 2, "rlimit 0 and /cores absent");
    assert!(r.ready());
}

// Go: TestLimitString.
#[test]
fn limit_strings() {
    assert_eq!(limit_string(RLIM_INFINITY), "unlimited");
    assert_eq!(limit_string(0), "0");
    assert_eq!(limit_string(9_223_372_036_854_775_807), "9223372036854775807", "macOS's RLIM_INFINITY is not all bits");
}

#[test]
fn read_failures_warn_with_the_error() {
    let h = FakeHost {
        sysctl_err: [("kern.coredump", "exit status 1")].into(),
        limit_err: Some("operation not permitted"),
        dialog_type: "none",
        ..FakeHost::default()
    };
    let r = evaluate(&h, None);
    assert_eq!(r.checks[0].detail, "could not read sysctl kern.coredump: exit status 1");
    assert_eq!(r.checks[1].detail, "could not read RLIMIT_CORE: operation not permitted");
    assert_eq!(r.checks[3].detail, "DialogType=none — crash reports are written to ~/Library/Logs/DiagnosticReports regardless.");
    let json =
        String::from_utf8(gojson::to_vec(&Report { app: String::new(), checks: vec![r.checks[3].clone()] }).expect("json")).expect("utf8");
    assert!(json.starts_with(r#"{"checks":[{"name":"CrashReporter","status":"ok","detail":"#), "{json}");
}
