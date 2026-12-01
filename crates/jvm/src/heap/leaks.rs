//! Automatic leak suspects (Go's `leaks.go`): the dominator tree's top-level subtrees ranked by
//! retained size, each attributed to its accumulation point and its shortest path from a GC
//! root.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use spectra_base::gojson;

use super::dominators::RetainedSnapshot;
use super::paths::RootPath;
use crate::goio::null_if_empty;

/// The share of the reachable heap a subtree (or a class's top-level instances together) must
/// retain to be a suspect.
pub const DEFAULT_LEAK_THRESHOLD_PERCENT: f64 = 10.0;
const DEFAULT_MAX_LEAK_SUSPECTS: i64 = 10;
/// Descend while one child retains at least this share of its parent; where none does, memory
/// fans out (typically a collection's backing array).
const ACCUMULATION_RATIO: f64 = 0.8;

pub const LEAK_SUSPECT_OBJECT: &str = "object";
pub const LEAK_SUSPECT_CLASS: &str = "class";

/// Go's `LeakOptions`; zero values select the defaults.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LeakOptions {
    pub threshold_percent: f64,
    pub max_suspects: i64,
}

/// Where retained memory stops flowing through a single child (Go's `AccumulationPoint`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccumulationPoint {
    pub id: u64,
    pub class_name: String,
    pub retained_bytes: i64,
    pub percent_of_heap: f64,
    /// The objects it immediately dominates, not its whole subtree.
    pub direct_children: i64,
    pub depth: i64,
}

/// One leak suspect (Go's `LeakSuspect`): a single dominator subtree (`object`) or many
/// top-level instances of one class that only together reach the threshold (`class`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LeakSuspect {
    pub kind: String,
    pub class_name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub id: u64,
    pub instances: i64,
    pub retained_bytes: i64,
    pub percent_of_heap: f64,
    #[serde(rename = "accumulation_point", skip_serializing_if = "Option::is_none")]
    pub accumulation: Option<AccumulationPoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_to_root: Option<RootPath>,
    pub description: String,
}

/// The leak-suspects report for one dump (Go's `LeakReport`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LeakReport {
    pub total_shallow_bytes: i64,
    pub reachable_objects: i64,
    pub reachable_bytes: i64,
    pub threshold_percent: f64,
    #[serde(serialize_with = "null_if_empty")]
    pub suspects: Vec<LeakSuspect>,
}

#[derive(Clone, Copy)]
struct ClassGroup {
    count: i64,
    retained: i64,
    /// The preorder number of the largest instance.
    largest: i32,
}

/// Go's `LeakSuspects`.
pub fn leak_suspects(s: &RetainedSnapshot, mut opts: LeakOptions) -> LeakReport {
    if opts.threshold_percent <= 0.0 {
        opts.threshold_percent = DEFAULT_LEAK_THRESHOLD_PERCENT;
    }
    if opts.max_suspects <= 0 {
        opts.max_suspects = DEFAULT_MAX_LEAK_SUSPECTS;
    }
    let mut rep = LeakReport {
        total_shallow_bytes: s.total_shallow_bytes,
        reachable_objects: s.reachable_objects,
        reachable_bytes: s.reachable_bytes,
        threshold_percent: opts.threshold_percent,
        suspects: Vec::new(),
    };
    if s.reachable_bytes <= 0 {
        return rep;
    }
    let threshold = ((s.reachable_bytes as f64 * opts.threshold_percent / 100.0) as i64).max(1);
    let mut groups: BTreeMap<u32, ClassGroup> = BTreeMap::new();
    for &d in &s.children[s.child_start[0] as usize..s.child_start[1] as usize] {
        if s.retained[d as usize] >= threshold {
            rep.suspects.push(s.object_suspect(d));
            continue;
        }
        let obj = s.vertex[d as usize] as u32;
        // Class objects are all java.lang.Class; grouping them would report a meaningless
        // "java.lang.Class" suspect for every sticky root.
        if s.graph.class_obj_of.contains_key(&obj) {
            continue;
        }
        let grp = groups.entry(s.graph.class[obj as usize]).or_insert(ClassGroup { count: 0, retained: 0, largest: d });
        grp.count += 1;
        grp.retained = grp.retained.wrapping_add(s.retained[d as usize]);
        if s.retained[d as usize] > s.retained[grp.largest as usize] {
            grp.largest = d;
        }
    }
    for grp in groups.values() {
        if grp.count > 1 && grp.retained >= threshold {
            rep.suspects.push(s.class_suspect(grp));
        }
    }
    rep.suspects
        .sort_by(|x, y| y.retained_bytes.cmp(&x.retained_bytes).then_with(|| x.class_name.cmp(&y.class_name)).then(x.id.cmp(&y.id)));
    rep.suspects.truncate(usize::try_from(opts.max_suspects).unwrap_or(usize::MAX));
    rep
}

impl RetainedSnapshot {
    /// Go's `accumulationPoint`: descend from `d` while one dominator child retains at least
    /// [`ACCUMULATION_RATIO`] of its parent.
    fn accumulation_point(&self, mut d: i32) -> (AccumulationPoint, i32) {
        let mut depth = 0;
        loop {
            let kids = &self.children[self.child_start[d as usize] as usize..self.child_start[d as usize + 1] as usize];
            let mut best = -1i32;
            for &c in kids {
                if best == -1 || self.retained[c as usize] > self.retained[best as usize] {
                    best = c;
                }
            }
            if best == -1 || (self.retained[best as usize] as f64) < ACCUMULATION_RATIO * self.retained[d as usize] as f64 {
                break;
            }
            d = best;
            depth += 1;
        }
        let obj = self.vertex[d as usize] as u32;
        let r = self.retained[d as usize];
        let point = AccumulationPoint {
            id: self.graph.id(obj),
            class_name: self.graph.display_name(obj),
            retained_bytes: r,
            percent_of_heap: self.percent_of(r),
            direct_children: i64::from(self.child_start[d as usize + 1] - self.child_start[d as usize]),
            depth,
        };
        (point, d)
    }

    fn shortest_path(&self, d: i32) -> Option<RootPath> {
        self.graph.paths_to_gc_roots(&[self.vertex[d as usize] as u32], 1).into_iter().next()
    }

    fn object_suspect(&self, d: i32) -> LeakSuspect {
        let obj = self.vertex[d as usize] as u32;
        let (acc, acc_d) = self.accumulation_point(d);
        let r = self.retained[d as usize];
        let mut ls = LeakSuspect {
            kind: LEAK_SUSPECT_OBJECT.into(),
            class_name: self.graph.display_name(obj),
            id: self.graph.id(obj),
            instances: 1,
            retained_bytes: r,
            percent_of_heap: self.percent_of(r),
            accumulation: Some(acc),
            path_to_root: self.shortest_path(acc_d),
            description: String::new(),
        };
        ls.description = describe_object_suspect(&ls);
        ls
    }

    fn class_suspect(&self, grp: &ClassGroup) -> LeakSuspect {
        let obj = self.vertex[grp.largest as usize] as u32;
        let mut ls = LeakSuspect {
            kind: LEAK_SUSPECT_CLASS.into(),
            class_name: self.graph.class_name(obj).to_string(),
            instances: grp.count,
            retained_bytes: grp.retained,
            percent_of_heap: self.percent_of(grp.retained),
            path_to_root: self.shortest_path(grp.largest),
            ..LeakSuspect::default()
        };
        ls.description = format!(
            "{} instances of {} together retain {} ({:.1}% of the reachable heap); none is dominated by another object, so each is held directly by GC roots or shared referrers.",
            ls.instances,
            ls.class_name,
            format_bytes(ls.retained_bytes),
            ls.percent_of_heap
        );
        if let Some(p) = &ls.path_to_root {
            ls.description.push_str(&format!(" Largest instance path: {p}."));
        }
        ls
    }
}

fn describe_object_suspect(ls: &LeakSuspect) -> String {
    let mut b = format!(
        "{} (0x{:x}) retains {} ({:.1}% of the reachable heap).",
        ls.class_name,
        ls.id,
        format_bytes(ls.retained_bytes),
        ls.percent_of_heap
    );
    match &ls.accumulation {
        Some(acc) if acc.depth > 0 => {
            b.push_str(&format!(
                " Memory accumulates in {} (0x{:x}), which retains {}",
                acc.class_name,
                acc.id,
                format_bytes(acc.retained_bytes)
            ));
            if acc.direct_children > 0 {
                b.push_str(&format!(" across {} directly dominated objects", acc.direct_children));
            }
            b.push('.');
        }
        Some(acc) if acc.direct_children > 1 => b.push_str(&format!(" It directly dominates {} objects.", acc.direct_children)),
        _ => {}
    }
    if let Some(p) = &ls.path_to_root {
        b.push_str(&format!(" Shortest path from a GC root: {p}."));
    }
    b
}

/// Go's `formatBytes`: `512 B`, `1.5 KiB`, `2.0 MiB`.
pub fn format_bytes(n: i64) -> String {
    const UNIT: i64 = 1024;
    if n < UNIT {
        return format!("{n} B");
    }
    let (mut div, mut exp) = (UNIT, 0usize);
    let mut m = n / UNIT;
    while m >= UNIT {
        div *= UNIT;
        exp += 1;
        m /= UNIT;
    }
    format!("{:.1} {}iB", n as f64 / div as f64, char::from(b"KMGTPE"[exp]))
}
