//! diff: compare(a, a) is empty, and compare(b, a) mirrors compare(a, b).
use std::collections::BTreeMap;

use spectra_host::netstate::ListeningPort;
use spectra_host::toolchain::{BrewFormula, RuntimeInstall};
use spectra_store::diff::{compare, Change, ChangeKind};
use spectra_store::snapshot::Snapshot;
use tear_pbt::prelude::*;

#[derive(Clone, Debug)]
struct Parts {
    sysctls: BTreeMap<String, String>,
    formulae: BTreeMap<String, String>,
    ports: Vec<(String, i64)>,
    path: Vec<String>,
    vpn: bool,
    node: Option<String>,
    host: String,
}

fn small() -> Gen<String> {
    gen::string_of(gen::constant_from(['a', 'b', '/', '.']), 0..=2)
}

fn parts() -> Gen<Parts> {
    gen::tuple((
        gen::btree_map(small(), small(), 0..=4),
        gen::btree_map(small(), small(), 0..=4),
        gen::vec(gen::tuple((gen::constant_from(["tcp", "udp"]).map(String::from), gen::i64_range(0..=3))), 0..=4),
        gen::vec(small(), 0..=4),
        gen::bool(),
        gen::option(small()),
        small(),
    ))
    .map(|(sysctls, formulae, ports, path, vpn, node, host)| Parts { sysctls, formulae, ports, path, vpn, node, host })
}

fn snapshot(id: &str, p: &Parts, dedup_path: bool) -> Snapshot {
    let mut s = Snapshot { id: id.into(), ..Snapshot::default() };
    s.sysctls = p.sysctls.clone();
    s.toolchains.brew.formulae =
        p.formulae.iter().map(|(n, v)| BrewFormula { name: n.clone(), version: v.clone(), ..BrewFormula::default() }).collect();
    s.network.listening_ports =
        p.ports.iter().map(|(proto, port)| ListeningPort { proto: proto.clone(), port: *port, ..ListeningPort::default() }).collect();
    let mut path = p.path.clone();
    if dedup_path {
        let mut seen = std::collections::HashSet::new();
        path.retain(|d| seen.insert(d.clone()));
    }
    s.toolchains.env.path_dirs = path;
    s.network.vpn_active = p.vpn;
    s.toolchains.node = p.node.iter().map(|v| RuntimeInstall { version: v.clone(), active: true, ..RuntimeInstall::default() }).collect();
    s.host.hostname = p.host.clone();
    s
}

fn mirror(c: &Change) -> (ChangeKind, String, String, String) {
    let kind = match c.kind {
        ChangeKind::Added => ChangeKind::Removed,
        ChangeKind::Removed => ChangeKind::Added,
        ChangeKind::Changed => ChangeKind::Changed,
    };
    (kind, c.key.clone(), c.after.clone(), c.before.clone())
}

fn as_tuple(c: &Change) -> (ChangeKind, String, String, String) {
    (c.kind, c.key.clone(), c.before.clone(), c.after.clone())
}

#[tear_pbt::test]
fn self_diff_is_empty() {
    property((parts(), gen::bool()), |_cx, (p, dedup)| {
        let a = snapshot("a", &p, dedup);
        let r = compare(&a, &a);
        prop_assert!(!r.has_changes(), "{r:?}");
        prop_assert_eq!(r.sections.len(), 11);
    })
    .runs(2000)
    .check();
}

/// Swapping the snapshots swaps added and removed and before and after, section by section
/// (install history only reports additions, so it is left out). PATH entries are distinct.
#[tear_pbt::test]
fn diff_is_antisymmetric() {
    property((parts(), parts()), |cx, (pa, pb)| {
        let (a, b) = (snapshot("a", &pa, true), snapshot("b", &pb, true));
        let (ab, ba) = (compare(&a, &b), compare(&b, &a));
        prop_assert_eq!(ab.has_changes(), ba.has_changes());
        cx.collect(if ab.has_changes() { "changes" } else { "none" });
        for (sa, sb) in ab.sections.iter().zip(&ba.sections) {
            prop_assert_eq!(&sa.name, &sb.name);
            if sa.name == "install_history" {
                continue;
            }
            let mut x: Vec<_> = sa.changes.iter().map(mirror).collect();
            let mut y: Vec<_> = sb.changes.iter().map(as_tuple).collect();
            x.sort_by(|l, r| format!("{l:?}").cmp(&format!("{r:?}")));
            y.sort_by(|l, r| format!("{l:?}").cmp(&format!("{r:?}")));
            prop_assert_eq!(x, y, "section {}", sa.name);
        }
    })
    .runs(3000)
    .check();
}

/// Keyed sets report each key at most once per kind, and an added key is absent from a.
#[tear_pbt::test]
fn keyed_sections_report_each_key_once() {
    property((parts(), parts()), |_cx, (pa, pb)| {
        let r = compare(&snapshot("a", &pa, false), &snapshot("b", &pb, false));
        for sec in r.sections.iter().filter(|s| ["sysctls", "brew_formulae", "listening_ports"].contains(&s.name.as_str())) {
            let mut seen = std::collections::HashSet::new();
            for c in &sec.changes {
                prop_assert!(seen.insert(c.key.clone()), "{} repeats {}", sec.name, c.key);
            }
        }
        let sys = r.sections.iter().find(|s| s.name == "sysctls").unwrap();
        for c in &sys.changes {
            match c.kind {
                ChangeKind::Added => prop_assert!(!pa.sysctls.contains_key(&c.key) && pb.sysctls.contains_key(&c.key)),
                ChangeKind::Removed => prop_assert!(pa.sysctls.contains_key(&c.key) && !pb.sysctls.contains_key(&c.key)),
                ChangeKind::Changed => prop_assert!(pa.sysctls[&c.key] != pb.sysctls[&c.key]),
            }
        }
    })
    .runs(2000)
    .check();
}
