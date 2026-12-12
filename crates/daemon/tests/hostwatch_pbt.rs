//! hostwatch: alert evaluation thresholds, the alert engine's fire/update/resolve state machine,
//! process classification and `watch.yml` loading.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use spectra_base::fs::{DirEntry, FileInfo, Fs};
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;
use spectra_base::idgen::Sequence;
use spectra_daemon::hostwatch::{Alert, Condition, Config, Engine, KindStat, LimitUsage, Sample, classify, evaluate, load_config, usage};
use tear_pbt::prelude::*;

fn at(secs: i64) -> GoTime {
    let base: jiff::Timestamp = "2026-01-01T00:00:00Z".parse().expect("timestamp");
    GoTime::utc(base.checked_add(jiff::SignedDuration::from_secs(secs)).expect("in range"))
}

// ---------- evaluate ----------

fn pct() -> Gen<f64> {
    gens::frequency([(4, gens::f64_range(0.0..=150.0)), (1, gens::constant_from([0.0, 70.0, 90.0, 100.0]))])
}

fn sample() -> Gen<Sample> {
    let kinds = gens::btree_map(
        gens::constant_from(["java", "gradle", "node", "other", "codex", "claude", "qemu"]).map(String::from),
        gens::tuple((gens::i64_range(0..=10), gens::f64_range(0.0..=1000.0))).map(|(count, cpu_pct)| KindStat {
            count,
            cpu_pct,
            rss_mb: 0.0,
        }),
        0..=4,
    );
    let limits = gens::btree_map(
        gens::constant_from(["files", "procs", "procs_per_uid", "ptys"]).map(String::from),
        gens::tuple((gens::i64_range(-1..=100), pct())).map(|(limit, pct)| LimitUsage { current: 0, limit, pct }),
        0..=3,
    );
    let host = gens::tuple((
        gens::i64_range(-1..=16),
        gens::f64_range(0.0..=80.0),
        gens::constant_from(["", "normal", "warn", "critical"]),
        gens::f64_range(0.0..=8000.0),
    ));
    let disk = gens::tuple((gens::f64_range(-1.0..=500.0), gens::option(pct()), gens::bool()));
    gens::tuple((host, gens::option(limits), disk, gens::option(kinds))).map(
        |((ncpu, load1, memory_pressure, swap_used_mb), limits, (data_free_gb, data_free_pct, thermal_throttled), kinds)| Sample {
            at: at(0),
            ncpu,
            load1,
            memory_pressure: memory_pressure.into(),
            swap_used_mb,
            limits,
            data_free_gb,
            data_free_pct,
            thermal_throttled,
            kinds,
            ..Sample::default()
        },
    )
}

fn window() -> Gen<Vec<Sample>> {
    gens::vec(gens::tuple((gens::i64_range(0..=1), sample())), 0..=6).map(|items| {
        let mut t = 0;
        items
            .into_iter()
            .map(|(step, mut s)| {
                t += 30 + step * 400;
                s.at = at(t);
                s
            })
            .collect()
    })
}

#[tear_pbt::test]
fn conditions_are_sorted_unique_and_empty_for_an_empty_window() {
    property(gens::tuple((window(), gens::constant_from([Kind::Darwin, Kind::Linux]))), |cx, (w, os)| {
        let out = evaluate(&Config::default(), &w, os);
        cx.collect(if out.is_empty() { "quiet" } else { "alerting" });
        if w.is_empty() {
            prop_assert!(out.is_empty());
        }
        prop_assert!(out.windows(2).all(|p| p[0].key <= p[1].key), "unsorted: {out:?}");
        let mut keys: Vec<&str> = out.iter().map(|c| c.key.as_str()).collect();
        keys.dedup();
        prop_assert_eq!(keys.len(), out.len(), "duplicate key in {out:?}");
        prop_assert!(out.iter().all(|c| matches!(c.severity.as_str(), "warn" | "critical") && !c.title.is_empty()));
        // Deterministic.
        prop_assert_eq!(evaluate(&Config::default(), &w, os), out);
    })
    .check();
}

#[tear_pbt::test]
fn resource_limit_conditions_follow_the_percent_thresholds() {
    property(sample(), |cx, s| {
        let out = evaluate(&Config::default(), std::slice::from_ref(&s), Kind::Linux);
        let cfg = Config::default();
        for (key, v) in s.limits.iter().flatten() {
            let found = out.iter().find(|c| c.key == format!("limit:{key}"));
            let skipped = key == "procs" || key == "procs_per_uid" || v.limit <= 0;
            let want = if skipped {
                None
            } else if v.pct > cfg.limits.critical_pct {
                Some("critical")
            } else if v.pct > cfg.limits.warn_pct {
                Some("warn")
            } else {
                None
            };
            cx.collect(want.unwrap_or("none"));
            prop_assert_eq!(found.map(|c| c.severity.as_str()), want, "{key}: {v:?}");
        }
        prop_assert!(
            out.iter().filter(|c| c.key.starts_with("limit:")).all(|c| s
                .limits
                .iter()
                .flatten()
                .any(|(k, _)| c.key == format!("limit:{k}")))
        );
    })
    .check();
}

#[tear_pbt::test]
fn a_fuller_load_never_clears_a_load_alert() {
    property(gens::tuple((window(), gens::f64_range(0.0..=40.0))), |_cx, (mut w, extra)| {
        if w.is_empty() {
            return;
        }
        let before = evaluate(&Config::default(), &w, Kind::Linux);
        if let Some(last) = w.last_mut() {
            last.load1 += extra;
        }
        let after = evaluate(&Config::default(), &w, Kind::Linux);
        let rank = |v: &[Condition], key: &str| v.iter().find(|c| c.key == key).map(|c| if c.severity == "critical" { 2 } else { 1 });
        // Raising only the newest load can raise or keep load.high; it cannot lower it.
        prop_assert!(rank(&after, "load.high") >= rank(&before, "load.high"), "{before:?} -> {after:?}");
    })
    .check();
}

#[tear_pbt::test]
fn disk_alerts_follow_the_free_space_thresholds() {
    property(gens::tuple((gens::f64_range(-1.0..=60.0), gens::option(pct()))), |_cx, (free, free_pct)| {
        let s = Sample { at: at(0), data_free_gb: free, data_free_pct: free_pct, ..Sample::default() };
        let out = evaluate(&Config::default(), &[s], Kind::Linux);
        let found = out.iter().find(|c| c.key == "disk.free").map(|c| c.severity.as_str());
        // Default thresholds are gated on the percent free when it is known (a small disk with
        // plenty of room does not alert).
        let pct_ok = |limit: f64| free_pct.is_none_or(|p| p < limit);
        let want = if (0.0..5.0).contains(&free) && pct_ok(10.0) {
            Some("critical")
        } else if (0.0..20.0).contains(&free) && pct_ok(20.0) {
            Some("warn")
        } else {
            None
        };
        prop_assert_eq!(found, want, "free {free} pct {free_pct:?}");
    })
    .check();
}

#[tear_pbt::test]
fn usage_percent_is_zero_without_a_limit() {
    property(gens::tuple((gens::i64_range(0..=1_000_000), gens::i64_range(-2..=1_000_000))), |_cx, (cur, limit)| {
        let u = usage(cur, limit);
        prop_assert_eq!((u.current, u.limit), (cur, limit));
        if limit <= 0 {
            prop_assert_eq!(u.pct, 0.0);
        } else {
            prop_assert!((u.pct - 100.0 * cur as f64 / limit as f64).abs() < 1e-9);
        }
    })
    .check();
}

// ---------- engine ----------

#[derive(Clone, Debug)]
struct Step {
    keys: Vec<(u8, u8)>,
}

fn steps() -> Gen<Vec<Step>> {
    // Keys a..c, severities warn or critical; empty steps are the "condition went away" case.
    gens::vec(gens::vec(gens::tuple((gens::u8_range(0..=2), gens::u8_range(0..=1))), 0..=3).map(|keys| Step { keys }), 0..=12)
}

fn conditions(step: &Step) -> Vec<Condition> {
    step.keys
        .iter()
        .map(|(k, s)| Condition::new(format!("k{k}"), if *s == 0 { "warn" } else { "critical" }, format!("t{k}"), format!("d{s}")))
        .collect()
}

#[derive(Default)]
struct Model {
    active: BTreeMap<String, (String, String, String)>,
    clears: BTreeMap<String, i64>,
}

impl Model {
    /// Returns (key, kind) for each event, as the engine sorts them (stable, by key).
    fn step(&mut self, conds: &[Condition]) -> Vec<(String, &'static str)> {
        let mut out = Vec::new();
        let mut seen = Vec::new();
        for c in conds {
            seen.push(c.key.clone());
            self.clears.insert(c.key.clone(), 0);
            match self.active.get_mut(&c.key) {
                None => {
                    self.active.insert(c.key.clone(), (c.severity.clone(), c.title.clone(), c.detail.clone()));
                    out.push((c.key.clone(), "fired"));
                }
                Some(a) => {
                    let changed = a.0 != c.severity;
                    *a = (c.severity.clone(), c.title.clone(), c.detail.clone());
                    if changed {
                        out.push((c.key.clone(), "updated"));
                    }
                }
            }
        }
        let missing: Vec<String> = self.active.keys().filter(|k| !seen.contains(k)).cloned().collect();
        for k in missing {
            let n = self.clears.entry(k.clone()).or_insert(0);
            *n += 1;
            if *n >= 2 {
                self.active.remove(&k);
                self.clears.remove(&k);
                out.push((k, "resolved"));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

#[tear_pbt::test]
fn engine_matches_the_fire_update_resolve_model() {
    property(steps(), |cx, steps| {
        let mut engine = Engine::new(Some(Arc::new(Sequence::new("a"))));
        let mut model = Model::default();
        let mut ids: BTreeMap<String, String> = BTreeMap::new();
        for (i, st) in steps.iter().enumerate() {
            let conds = conditions(st);
            let now = at(i as i64);
            let events = engine.evaluate_slow(&now, &conds);
            let want = model.step(&conds);
            let got: Vec<(String, String)> = events.iter().map(|e| (e.alert.key.clone(), e.kind.clone())).collect();
            let want: Vec<(String, String)> = want.into_iter().map(|(k, e)| (k, e.to_string())).collect();
            prop_assert_eq!(&got, &want, "step {i}: {conds:?}");
            for e in &events {
                match e.kind.as_str() {
                    "fired" => {
                        prop_assert_eq!(e.alert.state.as_str(), "firing");
                        prop_assert_eq!(e.alert.fired_at, now);
                        ids.insert(e.alert.key.clone(), e.alert.id.clone());
                    }
                    "resolved" => {
                        prop_assert_eq!(e.alert.state.as_str(), "resolved");
                        prop_assert_eq!(e.alert.resolved_at, Some(now));
                        prop_assert_eq!(ids.get(&e.alert.key), Some(&e.alert.id), "resolved a different alert than fired");
                    }
                    _ => prop_assert_eq!(ids.get(&e.alert.key), Some(&e.alert.id)),
                }
            }
            let active: Vec<(String, String)> = engine.active().into_iter().map(|a: Alert| (a.key, a.severity)).collect();
            let want_active: Vec<(String, String)> = model.active.iter().map(|(k, v)| (k.clone(), v.0.clone())).collect();
            prop_assert_eq!(active, want_active);
        }
        cx.collect(format!("{} left", model.active.len()));
    })
    .check();
}

#[tear_pbt::test]
fn set_detail_only_reports_a_real_change() {
    property(gens::tuple((gens::option(gens::constant_from(["x", "y"])), gens::constant_from(["", "d", "e"]))), |_cx, (fire, detail)| {
        let mut e = Engine::new(Some(Arc::new(Sequence::new("a"))));
        e.evaluate_slow(&at(0), &[Condition::new("x", "warn", "t", "d")]);
        let key = fire.unwrap_or("absent");
        let got = e.set_detail(key, detail);
        let want = key == "x" && detail != "d";
        prop_assert_eq!(got.is_some(), want);
        if let Some(a) = got {
            prop_assert_eq!(a.detail.as_str(), detail);
            prop_assert_eq!(a.severity.as_str(), "warn");
            prop_assert_eq!(e.set_detail(key, detail), None);
        }
    })
    .check();
}

// ---------- classify ----------

#[tear_pbt::test]
fn classify_is_total_and_case_and_directory_insensitive() {
    let comm = gens::constant_from([
        "",
        "java",
        "JAVA",
        "/usr/bin/java",
        "node",
        "/opt/Codex",
        "qemu-system-aarch64",
        "mdworker_shared",
        "git",
        "xx",
        "Clang++",
    ]);
    let args =
        gens::constant_from(["", "GradleDaemon", "org.jetbrains.kotlin.daemon.KotlinCompileDaemon", "-jar app.jar", "gradle-launcher"]);
    property(gens::tuple((comm, args)), |_cx, (comm, args)| {
        let k = classify(comm, args);
        prop_assert!(!k.is_empty());
        prop_assert_eq!(classify(&comm.to_uppercase(), args), classify(&comm.to_lowercase(), args), "case: {comm}");
        let base = comm.rsplit('/').next().unwrap_or(comm);
        if !comm.is_empty() && !base.is_empty() {
            prop_assert_eq!(classify(&format!("/some/dir/{base}"), args), classify(base, args));
        }
        if comm.is_empty() {
            prop_assert_eq!(k, "other");
        }
    })
    .check();
}

// ---------- config ----------

struct OneFile(Option<Vec<u8>>);

impl Fs for OneFile {
    fn read(&self, _: &Path) -> io::Result<Vec<u8>> {
        self.0.clone().ok_or_else(|| io::ErrorKind::NotFound.into())
    }
    fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
        Err(io::ErrorKind::NotFound.into())
    }
    fn metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(io::ErrorKind::NotFound.into())
    }
    fn symlink_metadata(&self, _: &Path) -> io::Result<FileInfo> {
        Err(io::ErrorKind::NotFound.into())
    }
    fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
        Err(io::ErrorKind::NotFound.into())
    }
}

fn yaml_doc() -> Gen<String> {
    let field = gens::constant_from([
        ("load", "warn_multiple"),
        ("load", "sustain"),
        ("load", "trend_minutes"),
        ("memory", "swap_growth_mb"),
        ("limits", "warn_pct"),
        ("disk", "critical_gb"),
        ("kinds", "agents"),
        ("spawn", "rate_warn"),
        ("spawn", "rate_critical"),
        ("spawn", "interval"),
        ("sustained", "min_fraction"),
        ("sustained", "window"),
        ("jvm_history", "interval"),
        ("jvm_history", "timeout"),
    ]);
    let value = gens::constant_from(["0", "-1", "1", "2.5", "100", "1s", "30s", "5m", "2h", "100ms", ".nan", "x", "''", "~"]);
    gens::vec(gens::tuple((field, value)), 0..=6).map(|pairs| {
        let mut by_group: BTreeMap<&str, BTreeMap<&str, &str>> = BTreeMap::new();
        for ((g, f), v) in pairs {
            by_group.entry(g).or_default().insert(f, v);
        }
        by_group.iter().map(|(g, fs)| format!("{g}:\n{}", fs.iter().map(|(f, v)| format!("  {f}: {v}\n")).collect::<String>())).collect()
    })
}

#[tear_pbt::test]
fn loaded_configs_always_satisfy_the_validated_invariants() {
    property(yaml_doc(), |cx, doc| {
        let (c, err) = load_config(&OneFile(Some(doc.clone().into_bytes())), "/watch.yml");
        cx.collect(if err.is_some() { "reported" } else { "clean" });
        let d = Config::default();
        prop_assert!(c.load.warn_multiple > 0.0 && c.load.sustain > 0 && c.load.trend_minutes > 0, "{doc}\n{c:?}");
        prop_assert!(c.memory.swap_growth_mb > 0.0 && c.limits.warn_pct > 0.0 && c.disk.critical_gb > 0.0 && c.kinds.agents > 0);
        prop_assert!(c.spawn.interval.0 >= 1_000_000_000);
        prop_assert!(c.spawn.rate_critical >= c.spawn.rate_warn, "{doc}\n{:?}", c.spawn);
        prop_assert!(c.sustained.window.0 >= 60_000_000_000 && c.sustained.min_fraction > 0.5 && c.sustained.min_fraction <= 1.0);
        prop_assert!((60_000_000_000..=3_600_000_000_000).contains(&c.jvm_history.interval.0), "{:?}", c.jvm_history);
        prop_assert!(
            c.jvm_history.timeout.0 >= 1_000_000_000 && c.jvm_history.timeout.0 <= c.jvm_history.interval.0,
            "{:?}",
            c.jvm_history
        );
        // An empty file has no document: the defaults, and Go's `EOF` from the decoder.
        if doc.is_empty() {
            prop_assert_eq!(c, d);
            prop_assert_eq!(err.as_deref(), Some("watch config: EOF"));
        }
    })
    .check();
    property(gens::option(gens::bytes().max_len(30)), |_cx, bytes| {
        let (_c, _e) = load_config(&OneFile(bytes), "/watch.yml");
    })
    .check();
}
