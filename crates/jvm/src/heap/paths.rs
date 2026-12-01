//! Shortest reference paths from GC roots to target objects (Go's `paths.go`).

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::graph::{GcRoot, ObjectGraph};

/// One object on a reference path (Go's `PathStep`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathStep {
    pub id: u64,
    pub class_name: String,
}

/// A reference chain from a GC root to a target (Go's `RootPath`): `steps[0]` is the rooted
/// object (`roots` says why it is one) and the last step the target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RootPath {
    pub roots: Vec<GcRoot>,
    pub steps: Vec<PathStep>,
}

impl std::fmt::Display for RootPath {
    /// `[root kinds] A (0x1) → B (0x2)`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut seen = HashSet::new();
        let kinds: Vec<&str> = self.roots.iter().filter(|r| seen.insert(r.kind)).map(|r| r.kind.as_str()).collect();
        let steps: Vec<String> = self.steps.iter().map(|s| format!("{} (0x{:x})", s.class_name, s.id)).collect();
        write!(f, "[{}] {}", kinds.join(", "), steps.join(" → "))
    }
}

/// Unvisited, and the mark on a target, in the BFS's next-hop table.
const UNVISITED: i64 = -2;
const TARGET: i64 = -1;

impl ObjectGraph {
    /// The whole-graph reverse adjacency (CSR), built once, for path queries.
    fn predecessors(&self) -> &(Vec<usize>, Vec<u32>) {
        self.preds.get_or_init(|| {
            let n = self.len();
            let mut start = vec![0usize; n + 1];
            for &w in &self.out {
                start[w as usize + 1] += 1;
            }
            for i in 1..=n {
                start[i] += start[i - 1];
            }
            let mut preds = vec![0u32; self.out.len()];
            let mut fill = start[..n].to_vec();
            for v in 0..n as u32 {
                for &w in self.out(v) {
                    preds[fill[w as usize]] = v;
                    fill[w as usize] += 1;
                }
            }
            (start, preds)
        })
    }

    /// Go's `PathsToGCRoots`: up to `max_paths` shortest paths from distinct GC roots to any of
    /// `targets`, shortest first, by a breadth-first search backwards over references that stops
    /// at `max_paths` rooted objects. Unreachable targets yield none.
    pub fn paths_to_gc_roots(&self, targets: &[u32], max_paths: i64) -> Vec<RootPath> {
        if max_paths <= 0 || targets.is_empty() {
            return Vec::new();
        }
        let max = usize::try_from(max_paths).unwrap_or(usize::MAX);
        let (pred_start, preds) = self.predecessors();
        let mut next = vec![UNVISITED; self.len()];
        let mut queue: Vec<u32> = Vec::with_capacity(targets.len());
        for &t in targets {
            if next[t as usize] == UNVISITED {
                next[t as usize] = TARGET;
                queue.push(t);
            }
        }
        let mut paths = Vec::new();
        let mut head = 0;
        while head < queue.len() && paths.len() < max {
            let v = queue[head];
            head += 1;
            let roots = self.roots_of(v);
            if !roots.is_empty() {
                paths.push(self.path_from(v, &next, roots));
                continue;
            }
            for &u in &preds[pred_start[v as usize]..pred_start[v as usize + 1]] {
                if next[u as usize] == UNVISITED {
                    next[u as usize] = i64::from(v);
                    queue.push(u);
                }
            }
        }
        paths
    }

    fn path_from(&self, v: u32, next: &[i64], roots: &[GcRoot]) -> RootPath {
        let mut p = RootPath { roots: roots.to_vec(), steps: Vec::new() };
        let mut cur = i64::from(v);
        while cur >= 0 {
            let i = cur as u32;
            p.steps.push(PathStep { id: self.id(i), class_name: self.display_name(i) });
            cur = next[i as usize];
        }
        p
    }

    /// Go's `InstancesOf`: the objects whose class is named `class_name`.
    pub fn instances_of(&self, class_name: &str) -> Vec<u32> {
        let matches: Vec<bool> = self.class_names.iter().map(|n| n == class_name).collect();
        if !matches.contains(&true) {
            return Vec::new();
        }
        (0..self.len() as u32).filter(|&i| matches[self.class[i as usize] as usize]).collect()
    }
}
