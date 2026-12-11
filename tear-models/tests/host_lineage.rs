//! lineage: ancestor chain and descendant tree from a pid -> ppid snapshot, including cycles,
//! self-parents, pid 0/1 and missing parents.
use std::collections::HashSet;

use spectra_base::hostos::Kind;
use spectra_host::lineage::{build_on, Node};
use spectra_host::process::Info;
use tear_pbt::prelude::*;

fn info(pid: i64, ppid: i64, rss: i64) -> Info {
    Info { pid, ppid, rss_kib: rss, cpu_pct: rss as f64 / 4.0, command: format!("p{pid}"), ..Info::default() }
}

/// Unique pids in 0..=9 with arbitrary ppids in -1..=11 (missing parents, cycles, self-parents).
fn unique_procs() -> Gen<Vec<Info>> {
    gen::btree_map(gen::i64_range(0..=9), gen::tuple((gen::i64_range(-1..=11), gen::i64_range(0..=100))), 0..=10)
        .map(|m| m.into_iter().map(|(pid, (ppid, rss))| info(pid, ppid, rss)).collect())
}

fn walk<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
    out.push(n);
    for c in &n.children {
        walk(c, out);
    }
}

fn check_node(n: &Node) -> Result<(), String> {
    let count: i64 = 1 + n.children.iter().map(|c| c.count).sum::<i64>();
    let rss: i64 = n.rss_kib + n.children.iter().map(|c| c.subtree_rss_kib).sum::<i64>();
    if n.count != count || n.subtree_rss_kib != rss {
        return Err(format!("node {} totals {}/{} vs {count}/{rss}", n.pid, n.count, n.subtree_rss_kib));
    }
    for c in &n.children {
        if c.ppid != n.pid {
            return Err(format!("child {} of {} has ppid {}", c.pid, n.pid, c.ppid));
        }
        check_node(c)?;
    }
    if n.children.windows(2).any(|w| w[0].pid >= w[1].pid) {
        return Err(format!("children of {} not in pid order", n.pid));
    }
    Ok(())
}

#[tear_pbt::test]
fn lineage_terminates_and_never_duplicates() {
    property((unique_procs(), gen::i64_range(-1..=10), gen::constant_from([Kind::Darwin, Kind::Linux])), |cx, (procs, pid, os)| {
        let present = procs.iter().any(|p| p.pid == pid);
        let r = build_on(os, &procs, pid);
        prop_assert_eq!(r.is_ok(), present);
        let Ok(l) = r else { return };
        cx.collect(if l.ancestors.len() > 2 { "deep chain" } else { "shallow" });
        // Ancestors: starts at the target, each the previous one's parent, no pid twice.
        prop_assert_eq!(l.ancestors[0].pid, pid);
        for w in l.ancestors.windows(2) {
            prop_assert_eq!(w[1].pid, w[0].ppid);
        }
        let mut seen = HashSet::new();
        prop_assert!(l.ancestors.iter().all(|a| seen.insert(a.pid)), "ancestor repeated: {:?}", l.ancestors);
        // The chain ends at pid 1, a non-positive ppid, a missing parent or a cycle.
        let last = l.ancestors.last().unwrap();
        let ends = last.pid == 1 || last.ppid <= 0 || seen.contains(&last.ppid) || !procs.iter().any(|p| p.pid == last.ppid);
        prop_assert!(ends, "chain stopped early at {last:?}");
        // Tree: rooted at the target, each pid once, totals consistent.
        prop_assert_eq!(l.tree.pid, pid);
        let mut nodes = Vec::new();
        walk(&l.tree, &mut nodes);
        let mut ids = HashSet::new();
        prop_assert!(nodes.iter().all(|n| ids.insert(n.pid)), "tree repeats a pid");
        prop_assert_eq!(l.tree.count as usize, nodes.len());
        if let Err(e) = check_node(&l.tree) {
            prop_assert!(false, "{e}");
        }
    })
    .runs(4000)
    .check();
}

/// The tree holds exactly the processes reachable from the target through ppid links
/// (self-parents excluded).
#[tear_pbt::test]
fn tree_is_the_reachable_set() {
    property((unique_procs(), gen::i64_range(0..=9)), |_cx, (procs, pid)| {
        let Ok(l) = build_on(Kind::Darwin, &procs, pid) else { return };
        let mut want = HashSet::from([pid]);
        loop {
            let before = want.len();
            for p in &procs {
                if p.pid != p.ppid && want.contains(&p.ppid) {
                    want.insert(p.pid);
                }
            }
            if want.len() == before {
                break;
            }
        }
        let mut nodes = Vec::new();
        walk(&l.tree, &mut nodes);
        let got: HashSet<i64> = nodes.iter().map(|n| n.pid).collect();
        prop_assert_eq!(got, want);
    })
    .runs(4000)
    .check();
}

/// Duplicate pids (a racy snapshot) must still terminate without panicking.
#[tear_pbt::test]
fn duplicate_pids_terminate() {
    let procs = gen::vec(gen::tuple((gen::i64_range(0..=4), gen::i64_range(0..=4))), 0..=10)
        .map(|v| v.into_iter().map(|(a, b)| info(a, b, 1)).collect::<Vec<_>>());
    property((procs, gen::i64_range(0..=4)), |_cx, (procs, pid)| {
        if let Ok(l) = build_on(Kind::Linux, &procs, pid) {
            let mut nodes = Vec::new();
            walk(&l.tree, &mut nodes);
            let ids: HashSet<i64> = nodes.iter().map(|n| n.pid).collect();
            prop_assert_eq!(ids.len(), nodes.len());
        }
    })
    .runs(3000)
    .check();
}
