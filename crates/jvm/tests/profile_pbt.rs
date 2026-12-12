//! profile: collapsed stacks round-trip; hot-method and call-tree totals are consistent with the
//! samples; session normalization is idempotent.

use std::collections::BTreeMap;

use spectra_base::gojson::GoDuration;
use spectra_jvm::profile::{self, CallTreeNode, SessionSpec, StackSample, Target};
use tear_pbt::prelude::*;

fn frame() -> Gen<String> {
    gens::constant_from(["main", "run", "java.lang.Thread.run", "a.b.C.m()", "x", "y", "z"]).map(String::from)
}

fn sample() -> Gen<StackSample> {
    gens::tuple((gens::vec(frame(), 1..=5), gens::i64_range(0..=1000))).map(|(frames, value)| StackSample { frames, value })
}

fn render(ss: &[StackSample]) -> String {
    ss.iter().map(|s| format!("{} {}", s.frames.join(";"), s.value)).collect::<Vec<_>>().join("\n")
}

#[tear_pbt::test]
fn collapsed_text_round_trips() {
    property((gens::vec(sample(), 0..=6), gens::bool()), |cx, (ss, comments)| {
        let mut text = render(&ss);
        if comments {
            text = format!("# header\n\n{text}\n   \n# tail");
        }
        cx.collect(if ss.is_empty() { "empty" } else { "samples" });
        prop_assert_eq!(profile::parse_collapsed_stacks(&text), Ok(ss));
    })
    .check();
}

#[tear_pbt::test]
fn bad_lines_are_reported_with_their_number() {
    property(
        (gens::vec(sample(), 0..=3), gens::constant_from(["x", "a;b -1", "a;b nope", "a;b 99999999999999999999"])),
        |_cx, (ss, bad)| {
            let n = ss.len();
            let text = format!("{}\n{bad}", render(&ss));
            let text = if n == 0 { bad.to_string() } else { text };
            let line = if n == 0 { 1 } else { n + 1 };
            let err = profile::parse_collapsed_stacks(&text).expect_err("bad line");
            prop_assert!(err.starts_with(&format!("collapsed stack line {line} ")), "{err}");
        },
    )
    .check();
}

#[tear_pbt::test]
fn hot_methods_account_for_every_sample() {
    property(gens::vec(sample(), 0..=7), |_cx, ss| {
        let total: i64 = ss.iter().map(|s| s.value).sum();
        let hot = profile::hot_methods(&ss);
        prop_assert_eq!(hot.iter().map(|m| m.exclusive).sum::<i64>(), total, "exclusive time is the leaf's");
        let mut want_incl: BTreeMap<&str, i64> = BTreeMap::new();
        for s in &ss {
            let mut uniq: Vec<&str> = s.frames.iter().map(String::as_str).collect();
            uniq.sort_unstable();
            uniq.dedup();
            for f in uniq {
                *want_incl.entry(f).or_default() += s.value;
            }
        }
        prop_assert_eq!(hot.iter().map(|m| (m.name.as_str(), m.inclusive)).collect::<BTreeMap<_, _>>(), want_incl);
        prop_assert!(hot.iter().all(|m| m.inclusive >= m.exclusive && m.inclusive <= total));
        prop_assert!(
            hot.windows(2).all(|w| w[0].inclusive > w[1].inclusive || (w[0].inclusive == w[1].inclusive && w[0].name < w[1].name))
        );
    })
    .check();
}

fn check_node(n: &CallTreeNode) -> Result<(), String> {
    let kids: i64 = n.children.iter().map(|c| c.value).sum();
    if n.value != n.self_value + kids {
        return Err(format!("{}: value {} != self {} + children {kids}", n.name, n.value, n.self_value));
    }
    if n.children.windows(2).any(|w| w[0].name >= w[1].name) {
        return Err(format!("{}: children not strictly ordered", n.name));
    }
    n.children.iter().try_for_each(check_node)
}

#[tear_pbt::test]
fn call_tree_values_add_up() {
    property(gens::vec(sample(), 0..=7), |_cx, ss| {
        let root = profile::build_call_tree(&ss);
        prop_assert_eq!(root.name.as_str(), "root");
        prop_assert_eq!(root.value, ss.iter().map(|s| s.value).sum::<i64>());
        prop_assert_eq!(root.self_value, 0);
        if let Err(e) = check_node(&root) {
            prop_assert!(false, "{e}");
        }
    })
    .check();
}

fn spec() -> Gen<SessionSpec> {
    let target = gens::tuple((
        gens::i64_range(-1..=3),
        gens::constant_from(["", "jvm", "native", "node", "python", "browser", "other"]),
        gens::constant_from(["", "com.x"]),
        gens::constant_from(["", "/bin/x"]),
    ))
    .map(|(pid, architecture, bundle_id, executable)| Target {
        pid,
        architecture: architecture.into(),
        bundle_id: bundle_id.into(),
        executable: executable.into(),
        ..Target::default()
    });
    gens::tuple((
        target,
        gens::i64_range(-1..=2),
        gens::constant_from(["", " ", "jfr", "async-profiler", " sample "]),
        gens::constant_from(["", "cpu", "Alloc", "LOCK", "jdk.JavaMonitorEnter", " wall "]),
        gens::constant_from(["", "sampling", "instrumentation", "bogus"]),
        gens::i64_range(-2..=3),
        gens::vec(gens::constant_from(["call_tree", "hot_methods"]).map(String::from), 0..=2),
    ))
    .map(|(target, target_pid, collector, event, workflow, d, views)| SessionSpec {
        target,
        target_pid,
        collector: collector.into(),
        event: event.into(),
        workflow: workflow.into(),
        duration: GoDuration(d * 1_000_000_000),
        views,
    })
}

#[tear_pbt::test]
fn normalizing_a_session_is_idempotent_and_fills_defaults() {
    property(spec(), |cx, s| {
        let first = profile::normalize_session(s.clone());
        cx.collect(if first.is_ok() { "accepted" } else { "rejected" });
        let Ok(n) = first else { return };
        prop_assert_eq!(profile::normalize_session(n.clone()), Ok(n.clone()));
        prop_assert!(n.target.pid > 0 || !n.target.bundle_id.is_empty() || !n.target.executable.is_empty());
        prop_assert!(!n.collector.is_empty() && !n.event.is_empty() && !n.views.is_empty() && n.duration.0 > 0);
        prop_assert!(matches!(n.workflow.as_str(), "sampling" | "instrumentation"));
        prop_assert_eq!(n.target_pid, n.target.pid);
        prop_assert_eq!(n.collector.as_str(), n.collector.trim());
    })
    .check();
}

#[tear_pbt::test]
fn normalization_rejects_exactly_the_documented_cases() {
    property(spec(), |_cx, s| {
        let pid = if s.target.pid == 0 && s.target_pid != 0 { s.target_pid } else { s.target.pid };
        let has_target = pid > 0 || !s.target.bundle_id.is_empty() || !s.target.executable.is_empty() || !s.target.runtime_id.is_empty();
        let bad_workflow = !matches!(s.workflow.as_str(), "" | "sampling" | "instrumentation");
        let r = profile::normalize_session(s.clone());
        prop_assert_eq!(r.is_ok(), has_target && !bad_workflow && s.duration.0 >= 0, "{s:?} -> {r:?}");
    })
    .check();
}
