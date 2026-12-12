//! playbook: validation and catalog ordering from a model, OS filtering, and the fseventsd leak
//! analysis over generated memory, process and service signals.

use spectra_base::gojson::GoDuration;
use spectra_base::hostos::Kind;
use spectra_host::process::Info as Proc;
use spectra_macos::logquery::LogResult;
use spectra_rules::playbook::{self, Catalog, Command, Playbook, StaticCatalog, Step};
use spectra_store::snapshot::Snapshot;
use tear_pbt::prelude::*;

fn text() -> Gen<String> {
    gens::constant_from(["", " ", "\t", "x", "title", "a b"]).map(String::from)
}

fn step() -> Gen<Step> {
    let command = gens::tuple((gens::option(gens::vec(gens::constant_from(["memory", "--json"]).map(String::from), 0..=2)), gens::bool()))
        .map(|(args, destructive)| Command { args, description: String::new(), destructive });
    gens::tuple((gens::constant_from(["", "s1", "s2", " "]).map(String::from), text(), gens::option(gens::vec(command, 0..=2))))
        .map(|(id, title, commands)| Step { id, title, commands, ..Step::default() })
}

fn book() -> Gen<Playbook> {
    gens::tuple((
        gens::constant_from(["", "p1", "p2", "fseventsd-leak", " "]).map(String::from),
        text(),
        text(),
        gens::option(gens::vec(step(), 0..=3)),
    ))
    .map(|(id, title, symptom, steps)| Playbook { id, title, symptom, steps, ..Playbook::default() })
}

/// The first complaint `validate` should make, in its stated order.
fn model(pb: &Playbook) -> Option<&'static str> {
    let blank = |s: &str| s.trim().is_empty();
    if blank(&pb.id) {
        return Some("id");
    }
    if blank(&pb.title) {
        return Some("title");
    }
    if blank(&pb.symptom) {
        return Some("symptom");
    }
    if pb.steps().is_empty() {
        return Some("steps");
    }
    let mut seen = Vec::new();
    for s in pb.steps() {
        if blank(&s.id) {
            return Some("step id");
        }
        if seen.contains(&s.id.as_str()) {
            return Some("duplicate step");
        }
        seen.push(s.id.as_str());
        if blank(&s.title) {
            return Some("step title");
        }
        if s.commands().iter().any(|c| c.args().is_empty()) {
            return Some("empty command");
        }
    }
    None
}

#[tear_pbt::test]
fn validate_reports_the_first_problem_in_order() {
    property(book(), |cx, pb| {
        let want = model(&pb);
        cx.collect(want.unwrap_or("valid"));
        let got = playbook::validate(&pb);
        prop_assert_eq!(got.is_ok(), want.is_none(), "{got:?} vs {want:?}");
        if let (Err(e), Some(w)) = (got, want) {
            let needle = match w {
                "id" => "playbook id is required",
                "title" => "title is required",
                "symptom" => "symptom is required",
                "steps" => "must have at least one step",
                "step id" => "has a step without an id",
                "duplicate step" => "duplicate step id",
                "step title" => "title is required",
                _ => "has an empty command",
            };
            prop_assert!(e.contains(needle), "{e:?} lacks {needle:?}");
        }
    })
    .check();
}

#[tear_pbt::test]
fn catalogs_list_by_id_and_refuse_duplicates() {
    property(gens::vec(book(), 0..=4), |cx, books| {
        let ok = books.iter().all(|b| model(b).is_none());
        let mut ids: Vec<&str> = books.iter().map(|b| b.id.as_str()).collect();
        ids.sort_unstable();
        let dup = ids.windows(2).any(|w| w[0] == w[1]);
        let r = StaticCatalog::new(books.clone());
        cx.collect(match (ok, dup) {
            (false, _) => "invalid",
            (true, true) => "duplicate",
            (true, false) => "valid",
        });
        prop_assert_eq!(r.is_ok(), ok && !dup);
        if let Ok(c) = r {
            let listed: Vec<String> = c.list().into_iter().map(|p| p.id).collect();
            prop_assert!(listed.windows(2).all(|w| w[0] < w[1]), "{listed:?}");
            prop_assert_eq!(listed.len(), books.len());
            for b in &books {
                prop_assert_eq!(c.get(&b.id).as_ref(), Some(b));
            }
            prop_assert!(c.get("no-such-playbook").is_none());
        }
    })
    .check();
}

#[tear_pbt::test]
fn for_os_only_drops_macos_playbooks_off_darwin() {
    property((gens::vec(book(), 0..=4), gens::constant_from([Kind::Darwin, Kind::Linux])), |_cx, (books, os)| {
        let kept = playbook::for_os(books.clone(), os);
        if os == Kind::Darwin {
            prop_assert_eq!(kept, books);
        } else {
            let want: Vec<_> = books.into_iter().filter(|b| !playbook::MACOS_ONLY.contains(&b.id.as_str())).collect();
            prop_assert_eq!(kept, want);
        }
    })
    .check();
}

#[test]
fn the_embedded_catalog_is_valid_and_sorted() {
    let list = playbook::default_catalog().list();
    assert!(!list.is_empty() && list.windows(2).all(|w| w[0].id < w[1].id));
    assert!(list.iter().all(|p| playbook::validate(p).is_ok()));
}

fn procs() -> Gen<Vec<Proc>> {
    gens::vec(gens::tuple((gens::constant_from(["fseventsd", "kernel_task", "Safari", "other"]), gens::i64_range(-5..=2_000_000))), 0..=6)
        .map(|v| v.into_iter().map(|(command, rss_kib)| Proc { command: command.into(), rss_kib, ..Proc::default() }).collect())
}

#[tear_pbt::test]
fn leak_analysis_matches_only_when_every_signal_agrees() {
    property(
        (procs(), gens::u64_range(0..=1 << 40), gens::u64_range(0..=1 << 40), gens::u64_range(0..=1 << 40)),
        |cx, (processes, phys, compressor, swap)| {
            let mut s = Snapshot { processes: processes.clone(), ..Snapshot::default() };
            s.host.memory.physical_bytes = phys;
            s.host.memory.compressor_occupied = compressor;
            s.host.memory.swap.used_bytes = swap;
            let r = playbook::analyze_fseventsd_leak(&s, &LogResult::default());
            let sig = &r.signals;
            let ratio = |n: u64| if phys == 0 { 0.0 } else { n as f64 / phys as f64 };
            prop_assert_eq!(sig.memory_pressure, ratio(compressor) > 0.25 || ratio(swap) > 0.10);
            prop_assert_eq!(
                r.steps.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
                ["memory", "process", "timemachine", "storage", "services", "logs"]
            );
            prop_assert_eq!(r.steps[0].passed, sig.memory_pressure);
            // No services, volumes or Time Machine data here, so the leak can never match, and the
            // explanation says why when pressure is absent.
            prop_assert!(!r.matched && r.finding.is_empty() && r.remediation.is_empty());
            prop_assert_eq!(r.exit_reason.is_empty(), sig.memory_pressure);
            let fs =
                processes.iter().filter(|p| p.command == "fseventsd").map(|p| p.rss_kib.max(0).saturating_mul(1024)).max().unwrap_or(0);
            prop_assert_eq!(sig.fseventsd_rss_bytes, fs);
            cx.collect(if sig.memory_pressure { "pressure" } else { "calm" });
        },
    )
    .check();
}

#[tear_pbt::test]
fn format_bytes_picks_the_unit_by_size() {
    property(
        gens::frequency([
            (3, gens::i64_range(-5..=(1 << 32))),
            (1, gens::constant_from([i64::MIN, i64::MAX, 1 << 20, (1 << 20) - 1, 1 << 30, (1 << 30) - 1])),
        ]),
        |_cx, b| {
            let s = playbook::format_bytes(b);
            let unit = if b >= 1 << 30 {
                "GiB"
            } else if b >= 1 << 20 {
                "MiB"
            } else {
                "B"
            };
            prop_assert!(s.ends_with(unit), "{b} -> {s}");
            if unit == "B" {
                prop_assert_eq!(s, format!("{b} B"));
            }
        },
    )
    .check();
}

#[tear_pbt::test]
fn error_rate_never_panics_and_names_the_count() {
    property(
        (
            gens::i64_range(0..=10_000),
            gens::frequency([(2, gens::i64_range(-5..=1 << 50)), (1, gens::constant_from([i64::MAX, i64::MIN, 0, 1]))]),
        ),
        |_cx, (n, w)| {
            let s = playbook::format_backupd_error_rate(n, GoDuration(w));
            prop_assert!(s.starts_with(&format!("{n} errors")), "{s}");
            prop_assert_eq!(w <= 0, s == format!("{n} errors"));
        },
    )
    .check();
}
