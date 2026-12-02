use super::*;

/// Smoke test of the AppKit call: CI runners and SSH sessions have no GUI session, so `None` is
/// a pass; when an app is focused it has a pid.
#[test]
fn frontmost_app_answers_or_reports_none() {
    if let Some(app) = frontmost_app() {
        assert!(app.pid > 0, "{app:?}");
    }
}

#[test]
fn watch_activations_returns_when_told_to_stop() {
    let mut turns = 0;
    watch_activations(
        |_| {},
        Duration::from_millis(10),
        || {
            turns += 1;
            turns < 3
        },
    );
    assert_eq!(turns, 3);
}
