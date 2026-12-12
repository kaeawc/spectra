//! Snapshot save, list, delete and prune against an in-memory SQLite database, checked with a
//! plain Vec model.

use std::path::Path;

use jiff::Timestamp;
use spectra_base::gojson::GoTime;
use spectra_store::store::{Db, Error, SnapshotInput};
use tear_pbt::prelude::*;

#[derive(Clone, Debug)]
enum Op {
    Save { machine: u8, kind: u8, slot: i64 },
    Prune { machine: u8, kind: u8, keep: u32, pin: Option<usize> },
    Delete(usize),
}

const KINDS: [&str; 2] = ["live", "baseline"];

fn ops() -> Gen<Vec<Op>> {
    let save = gens::tuple((gens::u8_range(0..=1), gens::u8_range(0..=1), gens::i64_range(0..=12))).map(|(machine, kind, slot)| Op::Save {
        machine,
        kind,
        slot,
    });
    let prune = gens::tuple((gens::u8_range(0..=1), gens::u8_range(0..=1), gens::u64_range(0..=4), gens::option(gens::usize_range(0..=8))))
        .map(|(machine, kind, keep, pin)| Op::Prune { machine, kind, keep: keep as u32, pin });
    gens::vec(gens::frequency([(6, save), (2, prune), (1, gens::usize_range(0..=8).map(Op::Delete))]), 0..=14)
}

#[derive(Clone, Debug)]
struct Row {
    id: String,
    machine: String,
    kind: &'static str,
    taken: i64,
}

fn open() -> Db {
    Db::open(Path::new(":memory:")).expect("in-memory db")
}

fn input(r: &Row) -> SnapshotInput {
    SnapshotInput {
        id: r.id.clone(),
        machine_uuid: r.machine.clone(),
        taken_at: GoTime::utc(Timestamp::new(1_800_000_000 + r.taken, 0).expect("ts")),
        kind: r.kind.into(),
        hostname: "h".into(),
        os_name: "macOS".into(),
        os_version: "15".into(),
        snapshot_json: format!("{{\"id\":\"{}\"}}", r.id).into_bytes(),
        ..SnapshotInput::default()
    }
}

fn newest_first(rows: &[Row]) -> Vec<&Row> {
    let mut v: Vec<&Row> = rows.iter().collect();
    v.sort_by(|a, b| b.taken.cmp(&a.taken).then_with(|| b.id.cmp(&a.id)));
    v
}

fn model_prune(model: &mut Vec<Row>, machine: &str, kind: &str, keep: u32, pin: Option<&str>) -> i64 {
    let pinned = pin.is_some_and(|p| model.iter().any(|r| r.id == p && r.machine == machine && r.kind == kind));
    let keep = if pinned { keep.saturating_sub(1) } else { keep } as usize;
    let others: Vec<&Row> =
        newest_first(model).into_iter().filter(|r| r.machine == machine && r.kind == kind && Some(r.id.as_str()) != pin).collect();
    let doomed: Vec<String> = others.into_iter().skip(keep).map(|r| r.id.clone()).collect();
    model.retain(|r| !doomed.contains(&r.id));
    doomed.len() as i64
}

fn apply(db: &Db, model: &mut Vec<Row>, op: &Op, n: &mut i64) -> Result<(), String> {
    match op {
        Op::Save { machine, kind, slot } => {
            *n += 1;
            // Distinct times keep "newest first" unambiguous: slot picks the minute, n the second.
            let row = Row { id: format!("s{n}"), machine: format!("m{machine}"), kind: KINDS[usize::from(*kind)], taken: slot * 100 + *n };
            db.save_snapshot(&input(&row)).map_err(|e| e.to_string())?;
            model.push(row);
        }
        Op::Prune { machine, kind, keep, pin } => {
            let (m, k) = (format!("m{machine}"), KINDS[usize::from(*kind)]);
            let pin = pin.and_then(|i| model.get(i).map(|r| r.id.clone()));
            let want = model_prune(model, &m, k, *keep, pin.as_deref());
            let got = db.prune_snapshots_of_kind(&m, k, *keep, pin.as_deref()).map_err(|e| e.to_string())?;
            if got != want {
                return Err(format!("prune removed {got}, model {want}"));
            }
        }
        Op::Delete(i) => {
            let Some(id) = model.get(*i).map(|r| r.id.clone()) else {
                return db
                    .delete_snapshot("absent")
                    .err()
                    .filter(Error::is_not_found)
                    .map(|_| ())
                    .ok_or("deleting an absent id must be NotFound".to_string());
            };
            db.delete_snapshot(&id).map_err(|e| e.to_string())?;
            model.retain(|r| r.id != id);
            if !db.delete_snapshot(&id).err().is_some_and(|e| e.is_not_found()) {
                return Err("second delete must be NotFound".into());
            }
        }
    }
    Ok(())
}

fn check(db: &Db, model: &[Row]) -> Result<(), String> {
    let listed: Vec<String> = db.list_snapshots("").map_err(|e| e.to_string())?.into_iter().map(|r| r.id).collect();
    let want: Vec<String> = newest_first(model).into_iter().map(|r| r.id.clone()).take(100).collect();
    if listed != want {
        return Err(format!("list {listed:?} != model {want:?}"));
    }
    for machine in ["m0", "m1"] {
        for kind in KINDS {
            let got = db.list_snapshot_ids_of_kind(machine, kind).map_err(|e| e.to_string())?;
            let mut rows: Vec<&Row> = model.iter().filter(|r| r.machine == machine && r.kind == kind).collect();
            rows.sort_by(|a, b| a.taken.cmp(&b.taken).then_with(|| a.id.cmp(&b.id)));
            let want: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
            if got.iter().map(String::as_str).collect::<Vec<_>>() != want {
                return Err(format!("{machine}/{kind}: {got:?} != {want:?}"));
            }
        }
    }
    for r in model {
        let row = db.get_snapshot(&r.id).map_err(|e| e.to_string())?;
        if row.kind != r.kind || row.machine_uuid != r.machine {
            return Err(format!("{}: stored row differs: {row:?}", r.id));
        }
        let blob = db.get_snapshot_json(&r.id).map_err(|e| e.to_string())?;
        if blob != Some(format!("{{\"id\":\"{}\"}}", r.id).into_bytes()) {
            return Err(format!("{}: blob {blob:?}", r.id));
        }
    }
    Ok(())
}

#[tear_pbt::test]
fn snapshot_store_matches_the_vec_model() {
    property(ops(), |cx, ops| {
        let db = open();
        let (mut model, mut n) = (Vec::new(), 0);
        for op in &ops {
            if let Err(e) = apply(&db, &mut model, op, &mut n) {
                prop_assert!(false, "{op:?}: {e}");
            }
            if let Err(e) = check(&db, &model) {
                prop_assert!(false, "after {op:?}: {e}");
            }
        }
        cx.collect(format!("{} rows left", model.len().min(4)));
    })
    .check();
}

#[tear_pbt::test]
fn most_recent_older_than_picks_the_newest_at_or_before_the_cutoff() {
    property(gens::tuple((gens::vec(gens::i64_range(0..=30), 0..=6), gens::i64_range(-2..=32))), |cx, (times, cutoff)| {
        let db = open();
        let mut rows = Vec::new();
        for (i, t) in times.iter().enumerate() {
            let r = Row { id: format!("s{i}"), machine: "m0".into(), kind: "live", taken: t * 10 + i as i64 };
            db.save_snapshot(&input(&r)).expect("save");
            rows.push(r);
        }
        let cut = 1_800_000_000 + cutoff * 10;
        let want = rows
            .iter()
            .filter(|r| 1_800_000_000 + r.taken <= cut)
            .max_by_key(|r| r.taken)
            .map(|r| format!("{{\"id\":\"{}\"}}", r.id).into_bytes());
        let got = db.most_recent_snapshot_older_than(GoTime::utc(Timestamp::new(cut, 0).expect("ts")));
        cx.collect(if want.is_some() { "found" } else { "none" });
        match (got, want) {
            (Ok(g), Some(w)) => prop_assert_eq!(g, w),
            (Err(Error::NotFound), None) => {}
            (g, w) => prop_assert!(false, "got {g:?}, want {w:?}"),
        }
    })
    .check();
}
