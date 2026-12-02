use super::*;

fn at(secs: i64) -> GoTime {
    GoTime::utc(jiff::Timestamp::from_second(secs).expect("ts"))
}

fn now() -> jiff::Timestamp {
    jiff::Timestamp::from_second(100).expect("ts")
}

fn proc(pid: i64, start: i64) -> Info {
    Info { pid, command: format!("p{pid}"), start_time: at(start), started_at: at(start), ..Info::default() }
}

fn app(pid: i64) -> FocusedApp {
    FocusedApp { pid, bundle_id: format!("com.example.{pid}"), name: format!("App{pid}"), path: String::new() }
}

fn stamp(pid: i64, start: i64, focused: i64) -> Stamp {
    Stamp { pid, start_time: at(start), last_focused_at: at(focused) }
}

#[test]
fn linux_reads_nothing_even_when_a_source_answers() {
    let src = FixedFocus { frontmost: Some(app(1)), recorded: Some(Recorded { focused: None, processes: vec![stamp(2, 0, 5)] }) };
    assert!(read(Kind::Linux, &src, now(), &jiff::tz::TimeZone::UTC).is_empty());
    let mut procs = vec![proc(1, 0), proc(2, 0)];
    annotate(&mut procs, &read(Kind::Linux, &src, now(), &jiff::tz::TimeZone::UTC));
    assert_eq!(procs, vec![proc(1, 0), proc(2, 0)]);
}

#[test]
fn no_daemon_marks_only_the_focused_app_and_stamps_it_now() {
    let src = FixedFocus { frontmost: Some(app(2)), recorded: None };
    let mut procs = vec![proc(1, 0), proc(2, 0), proc(3, 0)];
    annotate(&mut procs, &read(Kind::Darwin, &src, now(), &jiff::tz::TimeZone::UTC));
    assert!(!procs[0].focused && procs[1].focused && !procs[2].focused);
    assert_eq!(procs[1].last_focused_at, Some(at(100)));
    assert_eq!(procs[0].last_focused_at, None);
}

#[test]
fn daemon_stamps_match_by_pid_and_start_time() {
    let recorded = Recorded { focused: Some(app(1)), processes: vec![stamp(1, 10, 50), stamp(2, 10, 40), stamp(3, 10, 30)] };
    let src = FixedFocus { frontmost: None, recorded: Some(recorded) };
    // pid 3 was reused: its start is far from the stamp's.
    let mut procs = vec![proc(1, 10), proc(2, 11), proc(3, 500), proc(4, 10)];
    annotate(&mut procs, &read(Kind::Darwin, &src, now(), &jiff::tz::TimeZone::UTC));
    assert!(procs[0].focused);
    assert_eq!(procs.iter().map(|p| p.last_focused_at).collect::<Vec<_>>(), vec![Some(at(100)), Some(at(40)), None, None]);
}

#[test]
fn a_process_without_a_start_time_never_takes_a_daemon_stamp() {
    let src = FixedFocus { frontmost: None, recorded: Some(Recorded { focused: None, processes: vec![stamp(7, 10, 50)] }) };
    let mut procs = vec![Info { pid: 7, ..Info::default() }];
    annotate(&mut procs, &read(Kind::Darwin, &src, now(), &jiff::tz::TimeZone::UTC));
    assert_eq!(procs[0].last_focused_at, None);
}

#[test]
fn this_process_view_of_the_front_app_wins_over_the_daemon() {
    let recorded = Recorded { focused: Some(app(1)), processes: vec![stamp(1, 0, 90)] };
    let src = FixedFocus { frontmost: Some(app(2)), recorded: Some(recorded) };
    let mut procs = vec![proc(1, 0), proc(2, 0)];
    annotate(&mut procs, &read(Kind::Darwin, &src, now(), &jiff::tz::TimeZone::UTC));
    assert!(!procs[0].focused && procs[1].focused);
    assert_eq!(procs[0].last_focused_at, Some(at(90)));
    assert_eq!(procs[1].last_focused_at, Some(at(100)));
}

#[test]
fn sort_puts_the_newest_first_and_the_never_focused_last_in_order() {
    let mut procs = vec![proc(1, 0), proc(2, 0), proc(3, 0), proc(4, 0)];
    procs[1].last_focused_at = Some(at(10));
    procs[3].last_focused_at = Some(at(20));
    sort_by_last_focused(&mut procs);
    assert_eq!(procs.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![4, 2, 1, 3]);
}

#[test]
fn families_carry_their_newest_member_stamp_and_focus() {
    let mut procs = vec![proc(10, 0), proc(11, 0), proc(12, 0)];
    procs[0].focused = true;
    procs[0].last_focused_at = Some(at(30));
    procs[1].ppid = 10;
    procs[1].last_focused_at = Some(at(50));
    let fams = crate::process::group_families(&procs, jiff::Timestamp::from_second(100).expect("ts"), 10);
    for f in &fams {
        let members: Vec<&Info> = procs.iter().filter(|p| f.heaviest.iter().any(|m| m.pid == p.pid)).collect();
        assert_eq!(f.focused, members.iter().any(|p| p.focused), "{f:?}");
        let newest = members.iter().filter_map(|p| p.last_focused_at).max_by_key(|t| t.instant);
        assert_eq!(f.last_focused_at, newest, "{f:?}");
    }
    assert!(fams.iter().any(|f| f.focused));
}

#[test]
fn the_new_fields_are_absent_from_json_until_set() {
    let json = serde_json::to_string(&proc(1, 0)).expect("json");
    assert!(!json.contains("focused"), "{json}");
    let mut p = proc(1, 0);
    p.focused = true;
    p.last_focused_at = Some(at(0));
    let json = serde_json::to_string(&p).expect("json");
    assert!(json.ends_with(r#","focused":true,"last_focused_at":"1970-01-01T00:00:00Z"}"#), "{json}");
}

/// A long-lived process reads no front app of its own: the daemon's focused app and stamps stand.
#[test]
fn without_a_local_reading_the_daemons_focused_app_is_used() {
    let recorded = Recorded { focused: Some(app(1)), processes: vec![stamp(1, 0, 90), stamp(2, 0, 80)] };
    let src = FixedFocus { frontmost: None, recorded: Some(recorded) };
    let mut procs = vec![proc(1, 0), proc(2, 0)];
    annotate(&mut procs, &read(Kind::Darwin, &src, now(), &jiff::tz::TimeZone::UTC));
    assert!(procs[0].focused && !procs[1].focused);
    assert_eq!(procs[0].last_focused_at, Some(at(100)));
    assert_eq!(procs[1].last_focused_at, Some(at(80)));
}
