use std::sync::Arc;

use spectra_base::idgen::Sequence;

use super::at;
use crate::hostwatch::{Condition, Engine};

fn engine(prefix: &str) -> Engine {
    Engine::new(Some(Arc::new(Sequence::new(prefix))))
}

// Go: TestEngineEpisodes.
#[test]
fn episodes_fire_update_and_resolve() {
    let mut e = engine("a");
    let mut t = 0;
    let warn = Condition::new("load.high", "warn", "High", "detail");
    let critical = Condition::new("load.high", "critical", "Critical", "detail");
    let mut check = |cs: &[Condition], want: &str| {
        let ev = e.evaluate(&at(t), cs);
        t += 1;
        if want.is_empty() && ev.is_empty() {
            return;
        }
        assert!(ev.len() == 1 && ev[0].kind == want, "events={ev:?} want {want}");
    };
    check(std::slice::from_ref(&warn), "fired");
    check(std::slice::from_ref(&warn), "");
    check(&[critical], "updated");
    check(&[], "");
    check(&[], "resolved");
    check(&[warn], "fired");
}

// Go: TestEngineSpawnParentRotationAndDetailRefresh.
#[test]
fn spawn_parent_rotation_and_detail_refresh() {
    let mut e = engine("s");
    let mut c = Condition::new("procs.uid", "warn", "Processes", "pid 10");
    let got = e.evaluate(&at(0), std::slice::from_ref(&c));
    assert!(got.len() == 1 && got[0].kind == "fired", "initial: {got:?}");
    c.detail = "pid 10, new count".into();
    let got = e.evaluate_spawn(&at(1), std::slice::from_ref(&c), Some(10));
    assert!(got.is_empty(), "first known top parent: {got:?}");
    c.detail = "pid 10, another count".into();
    let got = e.evaluate_spawn(&at(2), std::slice::from_ref(&c), Some(10));
    assert!(got.is_empty(), "detail-only event: {got:?}");
    assert_eq!(e.active()[0].detail, c.detail, "active detail did not refresh");
    c.detail = "pid 20".into();
    let got = e.evaluate_spawn(&at(3), std::slice::from_ref(&c), Some(20));
    assert!(got.len() == 1 && got[0].kind == "updated" && got[0].alert.detail == c.detail, "rotation: {got:?}");
    for i in 0..2 {
        let got = e.evaluate(&at(4 + i), &[]);
        assert!(got.is_empty(), "cleared too early: {got:?}");
    }
    let got = e.evaluate(&at(6), &[]);
    assert!(got.len() == 1 && got[0].kind == "resolved", "spawn clear threshold: {got:?}");
}

#[test]
fn ack_and_set_detail_touch_only_active_alerts() {
    let mut e = engine("k");
    e.evaluate(&at(0), &[Condition::new("disk.free", "warn", "Disk", "20 GB")]);
    let id = e.active()[0].id.clone();
    assert_eq!(id, "k-1");
    let acked = e.ack(&id, &at(5)).expect("active alert");
    assert_eq!(acked.acked_at, Some(at(5)));
    assert!(e.ack("nope", &at(5)).is_none());
    assert!(e.set_detail("disk.free", "20 GB").is_none(), "an unchanged detail is no update");
    assert_eq!(e.set_detail("disk.free", "19 GB").expect("updated").detail, "19 GB");
    assert!(e.set_detail("gone", "x").is_none());
}

#[test]
fn restore_loads_only_firing_alerts() {
    let mut e = engine("r");
    let firing = crate::hostwatch::Alert { key: "a".into(), state: "firing".into(), ..Default::default() };
    let resolved = crate::hostwatch::Alert { key: "b".into(), state: "resolved".into(), ..Default::default() };
    e.restore(&[firing, resolved]);
    assert_eq!(e.active().iter().map(|a| a.key.as_str()).collect::<Vec<_>>(), ["a"]);
}
