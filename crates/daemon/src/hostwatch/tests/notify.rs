use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_base::proc::{CancelToken, FakeRunner, Output, match_exact};

use crate::hostwatch::Alert;
use crate::hostwatch::notify::{DesktopNotifier, Notifier, RateLimitedNotifier, apple_escape};

#[derive(Default)]
struct Count(AtomicUsize);

impl Notifier for Count {
    fn notify(&self, _: &CancelToken, _: &Alert) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

// Go: TestAppleEscape.
#[test]
fn apple_escape_is_safe_and_capped() {
    let got = apple_escape("\" & do shell script \"rm -rf /\"\\\n\r");
    assert!(!got.contains(['\n', '\r']) && got.contains("\\\" & do shell script \\\""), "unsafe: {got:?}");
    assert!(apple_escape(&"a".repeat(1000)).len() <= 240, "not capped");
}

// Go: TestRateLimit.
#[test]
fn the_rate_limit_has_a_cooldown_an_escalation_and_an_hourly_cap() {
    let clock = Arc::new(FakeClock::new("2026-01-01T00:00:00Z".parse().expect("timestamp")));
    let inner = Arc::new(Count::default());
    let n = RateLimitedNotifier::new(inner.clone(), Some(clock.clone()));
    let cancel = CancelToken::new();
    let mut a = Alert { key: "a".into(), severity: "warn".into(), ..Alert::default() };
    n.notify(&cancel, &a).expect("notify");
    n.notify(&cancel, &a).expect("notify");
    assert_eq!(inner.0.load(Ordering::SeqCst), 1, "cooldown");
    a.severity = "critical".into();
    n.notify(&cancel, &a).expect("notify");
    assert_eq!(inner.0.load(Ordering::SeqCst), 2, "escalation suppressed");
    for i in 0..10u8 {
        a.key = char::from(b'b' + i).to_string();
        n.notify(&cancel, &a).expect("notify");
    }
    assert_eq!(inner.0.load(Ordering::SeqCst), 6, "global limit");
    clock.advance(Duration::from_secs(3600));
    n.notify(&cancel, &a).expect("notify");
    assert_eq!(inner.0.load(Ordering::SeqCst), 7, "hourly reset");
}

#[test]
fn desktop_notifications_use_the_hosts_tool() {
    let runner = Arc::new(FakeRunner::new());
    runner.on(
        match_exact("osascript", &["-e", "display notification \"1 GB \\\"free\\\"\" with title \"Spectra: Disk low\""]),
        Output::default(),
    );
    let alert = Alert { title: "Disk low".into(), detail: "1 GB \"free\"".into(), ..Alert::default() };
    let tmp = crate::testutil::ShortDir::new();
    let mk = |os| DesktopNotifier {
        os,
        runner: runner.clone(),
        fs: Arc::new(spectra_base::fs::RootedFs::new(tmp.str())),
        env: Arc::new(MapEnv::new([("PATH", "/usr/bin")])),
    };
    mk(Kind::Darwin).notify(&CancelToken::new(), &alert).expect("osascript");
    // No notify-send on the path: Linux notifies nobody, without an error.
    mk(Kind::Linux).notify(&CancelToken::new(), &alert).expect("a missing notify-send is not an error");
    assert_eq!(runner.calls().len(), 1, "only osascript ran");
}
