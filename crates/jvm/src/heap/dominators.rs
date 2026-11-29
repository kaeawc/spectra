//! Retained sizes (Go's `dominators.go`): the dominator tree of an [`ObjectGraph`] by
//! Lengauer-Tarjan (simple version with path compression), rooted at a virtual super-root whose
//! children are the GC roots. Nodes are numbered by DFS preorder from the super-root (0), which
//! guarantees `idom(v) < v`; all working state is flat `i32` arrays in that numbering.

use serde::{Deserialize, Serialize};
use spectra_base::fs::Fs;
use spectra_host::gosort;

use super::graph::{Limits, ObjectGraph};
use crate::goio::null_if_empty;

/// One object ranked by retained size: what collecting it would free (Go's `RetainedSuspect`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RetainedSuspect {
    pub id: u64,
    pub class_name: String,
    pub shallow_bytes: i64,
    pub retained_bytes: i64,
    pub percent_of_heap: f64,
}

/// A class's reachable instances (Go's `ClassRetained`). `retained_bytes` counts only instances
/// not dominated by another instance of the class, so nested ones are not counted twice.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassRetained {
    pub class_name: String,
    pub instances: i64,
    pub shallow_bytes: i64,
    pub retained_bytes: i64,
    pub percent_of_heap: f64,
}

/// The ranked retained-size analysis (Go's `DominatorResult`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DominatorResult {
    pub total_shallow_bytes: i64,
    pub reachable_objects: i64,
    pub reachable_bytes: i64,
    #[serde(serialize_with = "null_if_empty")]
    pub suspects: Vec<RetainedSuspect>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<ClassRetained>,
}

/// A graph with its dominator tree and retained sizes (Go's `RetainedSnapshot`).
#[derive(Debug)]
pub struct RetainedSnapshot {
    pub graph: ObjectGraph,
    pub total_shallow_bytes: i64,
    pub reachable_objects: i64,
    pub reachable_bytes: i64,
    /// Object index → preorder number; -1 when unreachable.
    pub(crate) dfnum: Vec<i32>,
    /// Preorder number → object index; `vertex[0]` is the super-root (-1).
    pub(crate) vertex: Vec<i32>,
    /// Preorder number → its immediate dominator's preorder number.
    pub(crate) idom: Vec<i32>,
    pub(crate) retained: Vec<i64>,
    /// The dominator tree's children (CSR, preorder space).
    pub(crate) child_start: Vec<i32>,
    pub(crate) children: Vec<i32>,
    /// Class index → aggregate.
    classes: Vec<ClassRetained>,
}

/// Go's `ComputeRetained`.
pub fn compute_retained(g: ObjectGraph) -> RetainedSnapshot {
    let total_shallow_bytes = g.shallow.iter().fold(0i64, |a, &b| a.wrapping_add(b));
    let (dfnum, vertex, parent) = dfs_preorder(&g);
    let m = vertex.len();
    let mut s = RetainedSnapshot {
        graph: g,
        total_shallow_bytes,
        reachable_objects: m as i64 - 1,
        reachable_bytes: 0,
        dfnum,
        vertex,
        idom: Vec::new(),
        retained: Vec::new(),
        child_start: Vec::new(),
        children: Vec::new(),
        classes: Vec::new(),
    };
    let (pred_start, preds) = s.predecessors();
    s.idom = lengauer_tarjan(m, &parent, &pred_start, &preds);
    s.retained = vec![0; m];
    for d in 1..m {
        s.retained[d] = s.graph.shallow[s.vertex[d] as usize];
    }
    for d in (1..m).rev() {
        let p = s.idom[d] as usize;
        s.retained[p] = s.retained[p].wrapping_add(s.retained[d]);
    }
    s.reachable_bytes = s.retained[0];
    (s.child_start, s.children) = dominator_children(&s.idom);
    s.classes = s.aggregate_classes();
    s
}

/// Go's `dfsPreorder`: the objects reachable from the GC roots numbered in DFS preorder from
/// the super-root (0), iteratively: object → number, number → object, and each number's DFS
/// parent.
fn dfs_preorder(g: &ObjectGraph) -> (Vec<i32>, Vec<i32>, Vec<i32>) {
    let mut dfnum = vec![-1i32; g.len()];
    let mut vertex = Vec::with_capacity(g.len() + 1);
    let mut parent = Vec::with_capacity(g.len() + 1);
    vertex.push(-1);
    parent.push(-1);
    let mut stack: Vec<(u32, usize)> = Vec::new();
    let mut visit = |v: u32, from: i32, dfnum: &mut Vec<i32>, stack: &mut Vec<(u32, usize)>| {
        dfnum[v as usize] = vertex.len() as i32;
        vertex.push(v as i32);
        parent.push(from);
        stack.push((v, g.out_start[v as usize]));
    };
    for &r in &g.roots {
        if dfnum[r as usize] >= 0 {
            continue;
        }
        visit(r, 0, &mut dfnum, &mut stack);
        while let Some(top) = stack.last_mut() {
            let (v, next) = *top;
            if next == g.out_start[v as usize + 1] {
                stack.pop();
                continue;
            }
            top.1 += 1;
            let w = g.out[next];
            if dfnum[w as usize] < 0 {
                let from = dfnum[v as usize];
                visit(w, from, &mut dfnum, &mut stack);
            }
        }
    }
    (dfnum, vertex, parent)
}

impl RetainedSnapshot {
    /// The reverse reachable graph in preorder space (CSR); the super-root precedes every root.
    fn predecessors(&self) -> (Vec<usize>, Vec<i32>) {
        let g = &self.graph;
        let m = self.vertex.len();
        let mut start = vec![0usize; m + 1];
        for d in 1..m {
            for &w in g.out(self.vertex[d] as u32) {
                start[self.dfnum[w as usize] as usize + 1] += 1;
            }
        }
        for &r in &g.roots {
            start[self.dfnum[r as usize] as usize + 1] += 1;
        }
        for i in 1..=m {
            start[i] += start[i - 1];
        }
        let mut preds = vec![0i32; start[m]];
        let mut fill = start[..m].to_vec();
        let mut add = |to: usize, from: i32| {
            preds[fill[to]] = from;
            fill[to] += 1;
        };
        for d in 1..m {
            for &w in g.out(self.vertex[d] as u32) {
                add(self.dfnum[w as usize] as usize, d as i32);
            }
        }
        for &r in &g.roots {
            add(self.dfnum[r as usize] as usize, 0);
        }
        (start, preds)
    }

    /// Go's `aggregateClasses`: a walk of the dominator tree crediting a class with an
    /// instance's retained size only when no dominator ancestor is of the same class.
    fn aggregate_classes(&self) -> Vec<ClassRetained> {
        let g = &self.graph;
        let mut classes: Vec<ClassRetained> =
            g.class_names.iter().map(|n| ClassRetained { class_name: n.clone(), ..ClassRetained::default() }).collect();
        let mut on_path = vec![0i32; g.class_names.len()];
        let mut stack: Vec<(i32, i32)> = vec![(0, self.child_start[0])];
        while let Some(top) = stack.last_mut() {
            let (d, next) = *top;
            if next == self.child_start[d as usize + 1] {
                if d != 0 {
                    on_path[g.class[self.vertex[d as usize] as usize] as usize] -= 1;
                }
                stack.pop();
                continue;
            }
            top.1 += 1;
            let c = self.children[next as usize];
            let obj = self.vertex[c as usize] as usize;
            let cls = g.class[obj] as usize;
            classes[cls].instances += 1;
            classes[cls].shallow_bytes = classes[cls].shallow_bytes.wrapping_add(g.shallow[obj]);
            if on_path[cls] == 0 {
                classes[cls].retained_bytes = classes[cls].retained_bytes.wrapping_add(self.retained[c as usize]);
            }
            on_path[cls] += 1;
            stack.push((c, self.child_start[c as usize]));
        }
        classes
    }

    /// Object `i`'s retained size, or 0 when it is unreachable.
    pub fn retained(&self, i: u32) -> i64 {
        match self.dfnum[i as usize] {
            d if d > 0 => self.retained[d as usize],
            _ => 0,
        }
    }

    /// Whether object `i` is reachable from a GC root.
    pub fn reachable(&self, i: u32) -> bool {
        self.dfnum[i as usize] > 0
    }

    /// Object `i`'s immediate dominator; `None` when it is unreachable or dominated only by the
    /// super-root.
    pub fn immediate_dominator(&self, i: u32) -> Option<u32> {
        let d = self.dfnum[i as usize];
        if d <= 0 || self.idom[d as usize] == 0 {
            return None;
        }
        Some(self.vertex[self.idom[d as usize] as usize] as u32)
    }

    /// `b` as a percentage of the reachable heap.
    pub(crate) fn percent_of(&self, b: i64) -> f64 {
        if self.reachable_bytes <= 0 {
            return 0.0;
        }
        100.0 * b as f64 / self.reachable_bytes as f64
    }

    fn suspect(&self, d: i32) -> RetainedSuspect {
        let obj = self.vertex[d as usize] as u32;
        let r = self.retained[d as usize];
        RetainedSuspect {
            id: self.graph.id(obj),
            class_name: self.graph.display_name(obj),
            shallow_bytes: self.graph.shallow_size(obj),
            retained_bytes: r,
            percent_of_heap: self.percent_of(r),
        }
    }

    /// Go's `less` on the bounded heap: `a` ranks below `b` (smaller retained, then larger id).
    fn ranks_below(&self, a: i32, b: i32) -> bool {
        let (ra, rb) = (self.retained[a as usize], self.retained[b as usize]);
        if ra != rb {
            return ra < rb;
        }
        self.graph.ids[self.vertex[a as usize] as usize] > self.graph.ids[self.vertex[b as usize] as usize]
    }

    /// Go's `topRetained`: the `limit` largest retained objects through a bounded min-heap
    /// (`container/heap`, ported for its tie order), largest first.
    fn top_retained(&self, limit: i64) -> Vec<i32> {
        let n = self.vertex.len() - 1;
        let limit = match usize::try_from(limit) {
            Ok(l) if l > 0 && l <= n => l,
            _ => n,
        };
        let mut h: Vec<i32> = Vec::new();
        for d in 1..=n as i32 {
            if h.len() < limit {
                h.push(d);
                let last = h.len() - 1;
                self.heap_up(&mut h, last);
            } else if limit > 0 && self.ranks_below(h[0], d) {
                h[0] = d;
                if !self.heap_down(&mut h, 0) {
                    self.heap_up(&mut h, 0);
                }
            }
        }
        gosort::slice(&mut h, |&a, &b| self.ranks_below(b, a));
        h
    }

    fn heap_up(&self, h: &mut [i32], mut j: usize) {
        while j > 0 {
            let i = (j - 1) / 2;
            if !self.ranks_below(h[j], h[i]) {
                break;
            }
            h.swap(i, j);
            j = i;
        }
    }

    fn heap_down(&self, h: &mut [i32], i0: usize) -> bool {
        let n = h.len();
        let mut i = i0;
        loop {
            let j1 = 2 * i + 1;
            if j1 >= n {
                break;
            }
            let mut j = j1;
            if j1 + 1 < n && self.ranks_below(h[j1 + 1], h[j1]) {
                j = j1 + 1;
            }
            if !self.ranks_below(h[j], h[i]) {
                break;
            }
            h.swap(i, j);
            i = j;
        }
        i > i0
    }

    fn rank_classes(&self, limit: i64) -> Vec<ClassRetained> {
        let mut out: Vec<ClassRetained> = self
            .classes
            .iter()
            .filter(|c| c.instances != 0)
            .map(|c| ClassRetained { percent_of_heap: self.percent_of(c.retained_bytes), ..c.clone() })
            .collect();
        gosort::slice(&mut out, |a, b| {
            if a.retained_bytes != b.retained_bytes {
                return a.retained_bytes > b.retained_bytes;
            }
            a.class_name < b.class_name
        });
        if let Ok(l) = usize::try_from(limit)
            && l > 0
        {
            out.truncate(l);
        }
        out
    }
}

/// Go's `ltState`: the Lengauer-Tarjan forest with semidominators.
struct Lt {
    semi: Vec<i32>,
    ancestor: Vec<i32>,
    label: Vec<i32>,
    path: Vec<i32>,
}

impl Lt {
    fn eval(&mut self, v: i32) -> i32 {
        if self.ancestor[v as usize] == -1 {
            return v;
        }
        self.compress(v);
        self.label[v as usize]
    }

    /// The iterative form of the textbook recursive path compression.
    fn compress(&mut self, v: i32) {
        self.path.clear();
        let mut x = v;
        while self.ancestor[self.ancestor[x as usize] as usize] != -1 {
            self.path.push(x);
            x = self.ancestor[x as usize];
        }
        for k in (0..self.path.len()).rev() {
            let y = self.path[k] as usize;
            let a = self.ancestor[y] as usize;
            if self.semi[self.label[a] as usize] < self.semi[self.label[y] as usize] {
                self.label[y] = self.label[a];
            }
            self.ancestor[y] = self.ancestor[a];
        }
    }
}

/// Go's `lengauerTarjan`: idom (preorder space) of `m` nodes numbered in DFS preorder from 0.
fn lengauer_tarjan(m: usize, parent: &[i32], pred_start: &[usize], preds: &[i32]) -> Vec<i32> {
    let mut lt = Lt { semi: (0..m as i32).collect(), ancestor: vec![-1; m], label: (0..m as i32).collect(), path: Vec::new() };
    let mut idom = vec![0i32; m];
    let mut bucket_head = vec![-1i32; m];
    let mut bucket_next = vec![0i32; m];
    for w in (1..m).rev() {
        for &v in &preds[pred_start[w]..pred_start[w + 1]] {
            let u = lt.eval(v);
            if lt.semi[u as usize] < lt.semi[w] {
                lt.semi[w] = lt.semi[u as usize];
            }
        }
        let sw = lt.semi[w] as usize;
        bucket_next[w] = bucket_head[sw];
        bucket_head[sw] = w as i32;
        let p = parent[w];
        lt.ancestor[w] = p;
        let mut v = bucket_head[p as usize];
        while v != -1 {
            let u = lt.eval(v);
            idom[v as usize] = if lt.semi[u as usize] < lt.semi[v as usize] { u } else { p };
            v = bucket_next[v as usize];
        }
        bucket_head[p as usize] = -1;
    }
    for w in 1..m {
        if idom[w] != lt.semi[w] {
            idom[w] = idom[idom[w] as usize];
        }
    }
    idom
}

/// Go's `dominatorChildren`: the dominator tree's child lists (CSR).
fn dominator_children(idom: &[i32]) -> (Vec<i32>, Vec<i32>) {
    let m = idom.len();
    let mut start = vec![0i32; m + 1];
    for &p in &idom[1..] {
        start[p as usize + 1] += 1;
    }
    for i in 1..=m {
        start[i] += start[i - 1];
    }
    let mut children = vec![0i32; start[m] as usize];
    let mut fill = start[..m].to_vec();
    for (d, &p) in idom.iter().enumerate().skip(1) {
        children[fill[p as usize] as usize] = d as i32;
        fill[p as usize] += 1;
    }
    (start, children)
}

/// Go's `RankRetained`: the `limit` largest objects and classes by retained size (all for
/// `limit <= 0`); ties break by object id and class name.
pub fn rank_retained(s: &RetainedSnapshot, limit: i64) -> DominatorResult {
    DominatorResult {
        total_shallow_bytes: s.total_shallow_bytes,
        reachable_objects: s.reachable_objects,
        reachable_bytes: s.reachable_bytes,
        suspects: s.top_retained(limit).into_iter().map(|d| s.suspect(d)).collect(),
        classes: s.rank_classes(limit),
    }
}

/// Go's `Dominators`: retained sizes of `g`, ranked.
pub fn dominators(g: ObjectGraph, top_n: i64) -> DominatorResult {
    rank_retained(&compute_retained(g), top_n)
}

/// [`super::graph::parse_object_graph_file`] with the default limits.
pub fn load(fs: &dyn Fs, path: &str) -> Result<ObjectGraph, String> {
    super::graph::parse_object_graph_file(fs, path, Limits::default())
}
