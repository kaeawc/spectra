//! Sample data for the Compare page's headless scenes and tests, from fixtures captured on a Mac
//! (tests/fixtures/compare) with the home folder written as `/Users/me`: the stored snapshots,
//! a diff between an old one and a newer one, a Mac with no snapshots, and reads that failed.

use serde_json::Value;
use spectra_base::gojson::GoTime;

use crate::app::App;
use crate::compare::{Change, Diff, Going, Kind, Section, Shown, Stored, Taken};
use crate::groups::Nav;
use crate::sample::sample_scene;

pub const LIST: &str = include_str!("../tests/fixtures/compare/list.json");
pub const DIFF: &str = include_str!("../tests/fixtures/compare/diff.json");
#[cfg(test)]
pub const DIFF_EMPTY: &str = include_str!("../tests/fixtures/compare/diff-empty.json");

fn st(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn items<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// A captured `spectra snapshot list --json` as the command layer's rows, as the page lists them.
pub fn rows(json: &str) -> Vec<Stored> {
    let v: Value = serde_json::from_str(json).expect("the list fixture is JSON");
    let rows = v
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .map(|r| Stored {
            id: st(r, "ID"),
            machine_uuid: st(r, "MachineUUID"),
            taken_at: GoTime::parse_rfc3339(&st(r, "TakenAt")).unwrap_or_default(),
            kind: st(r, "Kind"),
            tag: st(r, "Tag"),
            name: st(r, "Name"),
            spectra_ver: st(r, "SpectraVer"),
            app_count: r.get("AppCount").and_then(Value::as_i64).unwrap_or(0),
        });
    crate::compare::listed(rows.collect())
}

/// A captured `spectra snapshot diff --json` as the command layer's diff.
pub fn diff(json: &str) -> Diff {
    let v: Value = serde_json::from_str(json).expect("the diff fixture is JSON");
    let kind = |c: &Value| match st(c, "Kind").as_str() {
        "added" => Kind::Added,
        "removed" => Kind::Removed,
        _ => Kind::Changed,
    };
    Diff {
        a_id: st(&v, "AID"),
        b_id: st(&v, "BID"),
        sections: items(&v, "Sections")
            .iter()
            .map(|s| Section {
                name: st(s, "Name"),
                changes: items(s, "Changes")
                    .iter()
                    .map(|c| Change {
                        kind: kind(c),
                        key: st(c, "Key"),
                        before: st(c, "Before"),
                        after: st(c, "After"),
                    })
                    .collect(),
            })
            .collect(),
    }
}

fn compare_page(s: &mut App) {
    sample_scene(s);
    s.select(None);
    s.nav = Nav::Compare;
}

fn listed(s: &mut App) {
    s.compare.list = Some(rows(LIST));
}

/// The stored snapshots, and one just taken here.
pub fn compare_list_scene(s: &mut App) {
    compare_page(s);
    listed(s);
    s.compare.taken = Some(Ok(Taken {
        id: "snap-20261122T121540Z-1001".into(),
        baseline: false,
    }));
}

/// The oldest snapshot compared with now.
pub fn compare_scene(s: &mut App) {
    compare_page(s);
    listed(s);
    let from = s
        .compare
        .list
        .as_ref()
        .and_then(|l| l.last())
        .map(|o| o.id.clone());
    s.compare.from = from.clone();
    s.compare.shown = Some(Shown {
        from: from.unwrap_or_default(),
        to: None,
        diff: diff(DIFF),
        at: s.now - 20.0,
    });
    // The two biggest areas are open all the way.
    s.compare.expanded.insert("brew_formulae".into());
}

/// A comparison on its way, a minute in.
pub fn compare_diffing_scene(s: &mut App) {
    compare_page(s);
    listed(s);
    s.compare.from = s
        .compare
        .list
        .as_ref()
        .and_then(|l| l.get(3))
        .map(|o| o.id.clone());
    s.compare.diffing = Some(Going::shown(s.now - 62.0));
}

/// No snapshot stored yet.
pub fn compare_empty_scene(s: &mut App) {
    compare_page(s);
    s.compare.list = Some(Vec::new());
}

/// The list read, a diff and a snapshot all failed.
pub fn compare_failed_scene(s: &mut App) {
    compare_page(s);
    listed(s);
    s.compare.from = s
        .compare
        .list
        .as_ref()
        .and_then(|l| l.get(1))
        .map(|o| o.id.clone());
    s.compare.diff_error = Some("snapshot \"snap-20260515T011539Z-1007\": not found".into());
    s.compare.taken = Some(Err(
        "Spectra took the snapshot but couldn't save it (could not persist snapshot: unable to open database file)."
            .into(),
    ));
}

/// Spectra couldn't be asked at all.
pub fn compare_no_list_scene(s: &mut App) {
    compare_page(s);
    s.compare.list_error =
        Some("This Spectra has no `spectra snapshot list`. Update Spectra to use it.".into());
}
