//! The Linux process table from `/proc` (issue #746): the sampler and the sustained probe read it
//! instead of running `ps`, while macOS keeps `ps`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use spectra_base::clock::FakeClock;
use spectra_base::hostos::Kind;
use spectra_base::logger::{Capture, Level};
use spectra_base::proc::{CancelToken, FakeRunner, Output, match_exact};

use super::common::{ProcFnFs, SequenceCollector, TestStore, script_host, stat_line, test_db};
use crate::hostwatch::proctable::{ProcRow, cmdline, lifetime_pct, walk};
use crate::hostwatch::{Collector, FixedSys, Overrides, Sampler, Service, ServiceOptions};
use crate::metrics;

fn now() -> Timestamp {
    "2026-01-01T12:00:00Z".parse().expect("timestamp")
}

/// Boot 10,000s before [`now`].
fn btime() -> i64 {
    now().as_second() - 10_000
}

/// A `/proc` of fixed files; the listing is every `/proc/<pid>` that has a file plus `extra`.
fn proc_fs(files: &[(&str, String)], extra: &[i64]) -> Arc<ProcFnFs> {
    let mut map: BTreeMap<String, Vec<u8>> = files.iter().map(|(p, t)| ((*p).to_string(), t.clone().into_bytes())).collect();
    map.entry("/proc/stat".to_string()).or_insert_with(|| format!("cpu  1 2 3\nbtime {}\nprocesses 9\n", btime()).into_bytes());
    let mut pids: Vec<i64> =
        map.keys().filter_map(|k| k.strip_prefix("/proc/")?.split('/').next()?.parse::<i64>().ok()).chain(extra.iter().copied()).collect();
    pids.sort_unstable();
    pids.dedup();
    // The real listing is sorted by name.
    pids.sort_by_key(ToString::to_string);
    let map = Arc::new(map);
    Arc::new(ProcFnFs {
        read: Box::new(move |p| map.get(p).cloned().ok_or_else(|| std::io::ErrorKind::NotFound.into())),
        pids: Box::new(move || pids.clone()),
    })
}

/// A process started `age` seconds before [`now`] that has used `cpu_ticks` of CPU.
fn stat(pid: i64, comm: &str, ppid: i64, age: i64, cpu_ticks: i64, rss_pages: i64) -> (String, String) {
    let starttime = (10_000 - age) * 100;
    (format!("/proc/{pid}/stat"), stat_line(pid, comm, "S", ppid, (cpu_ticks, 0), starttime, rss_pages))
}

fn files(rows: &[(String, String)]) -> Vec<(&str, String)> {
    rows.iter().map(|(p, t)| (p.as_str(), t.clone())).collect()
}

#[test]
fn a_walk_reads_rows_in_pid_order_with_ps_units() {
    let rows = [stat(10, "node", 1, 100, 2500, 256), stat(9, "init", 0, 10_000, 100, 512)];
    let w = walk(proc_fs(&files(&rows), &[]).as_ref(), now(), 4096).expect("walk");
    let started = |age: i64| Timestamp::from_second(now().as_second() - age).ok();
    assert_eq!(
        w.rows,
        vec![
            ProcRow { pid: 9, ppid: 0, comm: "init".into(), rss_kib: 2048, cpu_ticks: 100, cpu_pct: 0.0, started: started(10_000) },
            ProcRow { pid: 10, ppid: 1, comm: "node".into(), rss_kib: 1024, cpu_ticks: 2500, cpu_pct: 25.0, started: started(100) },
        ]
    );
    assert!(w.unreadable.is_empty());
    // A 16 KiB page scales rss.
    assert_eq!(walk(proc_fs(&files(&rows), &[]).as_ref(), now(), 16384).expect("walk").rows[0].rss_kib, 8192);
}

#[test]
fn proc_uptime_keeps_a_young_process_age_fractional() {
    // Started 9,999.5s after boot; uptime 10,000.0s: half a second old, with 0.5s of CPU.
    let young = ("/proc/3/stat", stat_line(3, "cc", "R", 1, (50, 0), 999_950, 1));
    let with_uptime = [young.clone(), ("/proc/uptime", "10000.00 1.00\n".to_string())];
    assert_eq!(walk(proc_fs(&with_uptime, &[]).as_ref(), now(), 4096).expect("walk").rows[0].cpu_pct, 100.0);
    // Without /proc/uptime the age falls back to whole seconds since btime.
    assert_eq!(walk(proc_fs(&[young], &[]).as_ref(), now(), 4096).expect("walk").rows[0].cpu_pct, 100.0);
}

#[test]
fn a_comm_with_spaces_and_parentheses_is_taken_up_to_the_last_paren() {
    let rows = [stat(42, "Web (Content) x)", 1, 50, 0, 1)];
    let w = walk(proc_fs(&files(&rows), &[]).as_ref(), now(), 4096).expect("walk");
    assert_eq!((w.rows[0].comm.as_str(), w.rows[0].ppid), ("Web (Content) x)", 1));
    // A zombie reads as ps prints it.
    let z = [("/proc/7/stat", stat_line(7, "java", "Z", 1, (0, 0), 100, 0))];
    assert_eq!(walk(proc_fs(&z, &[]).as_ref(), now(), 4096).expect("walk").rows[0].comm, "java <defunct>");
}

#[test]
fn a_pid_that_vanishes_between_listing_and_read_is_left_out() {
    let rows = [stat(5, "sh", 1, 10, 0, 1)];
    let w = walk(proc_fs(&files(&rows), &[6]).as_ref(), now(), 4096).expect("walk");
    assert_eq!(w.rows.iter().map(|r| r.pid).collect::<Vec<_>>(), vec![5]);
    assert_eq!(w.unreadable, vec![6]);
    // A truncated stat is unreadable too.
    let short = [("/proc/8/stat", "8 (x) S 1 0 0".to_string())];
    assert_eq!(walk(proc_fs(&short, &[]).as_ref(), now(), 4096).expect("walk").unreadable, vec![8]);
}

#[test]
fn lifetime_cpu_matches_procps_pcpu() {
    // (utime+stime)/CLK_TCK over whole elapsed seconds, in tenths of a percent, truncated.
    assert_eq!(lifetime_pct(2500, 10_000.0), 25.0);
    assert_eq!(lifetime_pct(125, 1_000.0), 12.5);
    assert_eq!(lifetime_pct(1, 100_000.0), 0.0); // 0.01% truncates to 0.0
    assert_eq!(lifetime_pct(999, 10_000.0), 9.9);
    assert_eq!(lifetime_pct(35_049, 10_000.0), 350.0); // past 99.9% ps prints whole percents
    assert_eq!(lifetime_pct(100, 0.0), 0.0);
    assert_eq!(lifetime_pct(100, -500.0), 0.0);
    // procps 4 keeps the age fractional: half a second old with half a second of CPU is 100%.
    assert_eq!(lifetime_pct(50, 50.0), 100.0);
    // Without a boot time there is no elapsed time, so no CPU and no start.
    let fs = Arc::new(ProcFnFs {
        read: Box::new(|p| match p {
            "/proc/3/stat" => Ok(stat_line(3, "x", "R", 1, (500, 500), 100, 1).into_bytes()),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        }),
        pids: Box::new(|| vec![3]),
    });
    let r = &walk(fs.as_ref(), now(), 4096).expect("walk").rows[0];
    assert_eq!((r.cpu_pct, r.started, r.cpu_ticks), (0.0, None, 1000));
}

#[test]
fn cmdline_joins_nul_separated_arguments() {
    let fs = proc_fs(&[("/proc/4/cmdline", "java\0-jar\0app.jar\0".into()), ("/proc/5/cmdline", String::new())], &[]);
    assert_eq!(cmdline(fs.as_ref(), 4).as_deref(), Some("java -jar app.jar"));
    assert_eq!(cmdline(fs.as_ref(), 5), None, "a kernel thread has no arguments");
    assert_eq!(cmdline(fs.as_ref(), 6), None);
}

fn collector(kind: Kind, runner: Arc<FakeRunner>, fs: Arc<ProcFnFs>) -> Collector {
    let sys = FixedSys { ncpu: 8, avail_gb: Some(100.0), ..FixedSys::default() };
    Collector::new(kind, runner, Arc::new(FakeClock::new(now())), fs, Arc::new(sys), Arc::new(Capture::new(Level::Debug))).with_overrides(
        Overrides {
            load: Some(Arc::new(|| Ok([1.0, 2.0, 3.0]))),
            memory: Some(Arc::new(|| Ok(("normal".to_string(), 0.0, 50.0)))),
            limits: Some(Arc::new(|_| Some(BTreeMap::new()))),
            disk: Some(Arc::new(|| Ok(100.0))),
            thermal: Some(Arc::new(|_| Ok(false))),
            cpu_time: Some(Arc::new(|| Ok(0))),
            ncpu: Some(Arc::new(|| 8)),
        },
    )
}

#[test]
fn the_linux_sampler_reads_proc_and_java_cmdlines_without_ps() {
    let java = "java";
    let mut rows = vec![
        stat(42, java, 1, 100, 9500, 256),
        stat(43, java, 1, 100, 500, 256),
        stat(44, java, 1, 100, 300, 256),
        stat(45, java, 1, 100, 100, 256),
        stat(50, "node", 1, 100, 50, 512),
    ];
    rows.push(("/proc/42/cmdline".into(), "/usr/bin/java\0org.gradle.launcher.daemon.bootstrap.GradleDaemon\09.7.1\0".into()));
    rows.push(("/proc/43/cmdline".into(), "/usr/bin/java\0org.jetbrains.kotlin.daemon.KotlinCompileDaemon\0".into()));
    rows.push(("/proc/44/cmdline".into(), "/usr/bin/java\0org.gradle.wrapper.GradleWrapperMain\0".into()));
    // pid 45's cmdline is unreadable: it stays plain java.
    let runner = Arc::new(FakeRunner::new());
    let m = Arc::new(metrics::Collector::new());
    let c = collector(Kind::Linux, runner.clone(), proc_fs(&files(&rows), &[46])).with_metrics(Arc::clone(&m));
    let s = c.collect(&CancelToken::new()).expect("collect");
    assert!(runner.calls().is_empty(), "the Linux sampler ran {:?}", runner.calls());
    let kinds = s.kinds.as_ref().expect("kinds");
    assert_eq!((kinds["gradle"].count, kinds["kotlin-daemon"].count, kinds["java"].count), (2, 1, 1), "{kinds:?}");
    let top = s.top_cpu.as_ref().expect("top");
    assert_eq!((top[0].pid, top[0].name.as_str(), top[0].cpu_pct, top[0].rss_mb), (42, "java", 95.0, 1.0));
    assert_eq!(top.len(), 5);
    assert_eq!(s.limits.as_ref().map(BTreeMap::len), Some(0));
    assert_eq!(m.recent(50, 10).expect("pid 50")[0].rss_kib, 2048);
}

#[test]
fn the_darwin_sampler_still_runs_the_same_ps_commands() {
    let runner = Arc::new(FakeRunner::new());
    runner.on(
        match_exact("ps", &["-Ao", "pid=,ppid=,rss=,%cpu=,comm="]),
        Output { stdout: b"42 1 1024 5.0 /usr/bin/java\n43 1 1024 1.0 node\n".to_vec(), ..Output::default() },
    );
    runner
        .on(match_exact("ps", &["-o", "pid=,args=", "-p", "42"]), Output { stdout: b"42 java -jar a.jar\n".to_vec(), ..Output::default() });
    let c = collector(Kind::Darwin, runner.clone(), proc_fs(&[], &[]));
    let s = c.collect(&CancelToken::new()).expect("collect");
    let calls: Vec<Vec<String>> = runner.calls().into_iter().filter(|c| c.name == "ps").map(|c| c.args).collect();
    assert_eq!(
        calls,
        vec![
            vec!["-Ao".to_string(), "pid=,ppid=,rss=,%cpu=,comm=".into()],
            vec!["-o".into(), "pid=,args=".into(), "-p".into(), "42".into()]
        ]
    );
    assert_eq!(s.kinds.expect("kinds")["java"].count, 1);
}

#[test]
fn the_darwin_sampler_reads_host_cpu_from_the_sys_seam() {
    let runner = Arc::new(FakeRunner::new());
    runner.on(match_exact("ps", &["-Ao", "pid=,ppid=,rss=,%cpu=,comm="]), Output::default());
    // user, system, idle, nice: 30 + 10 busy ticks out of 100 over the window.
    let ticks = [[100, 50, 800, 0], [120, 60, 860, 10]];
    let sys = FixedSys { ncpu: 8, darwin_cpu_ticks: Arc::new(std::sync::Mutex::new(ticks.into())), ..FixedSys::default() };
    let c = Collector::new(
        Kind::Darwin,
        runner,
        Arc::new(FakeClock::new(now())),
        proc_fs(&[], &[]),
        Arc::new(sys),
        Arc::new(Capture::new(Level::Debug)),
    );
    assert_eq!(c.collect(&CancelToken::new()).expect("collect").host_cpu_pct, None, "the first sample has no window");
    assert_eq!(c.collect(&CancelToken::new()).expect("collect").host_cpu_pct, Some(40.0));
    assert_eq!(c.collect(&CancelToken::new()).expect("collect").host_cpu_pct, None, "no ticks passed");
    let none = collector(Kind::Darwin, Arc::new(FakeRunner::new()), proc_fs(&[], &[]));
    none.collect(&CancelToken::new()).expect("collect");
    assert_eq!(none.collect(&CancelToken::new()).expect("collect").host_cpu_pct, None, "a recorded host without ticks has none");
}

fn probe_service(kind: Kind, runner: Arc<FakeRunner>, fs: Arc<ProcFnFs>) -> (Arc<Service>, super::common::KeepAlive) {
    let (db, dir) = test_db();
    let svc = Service::new(ServiceOptions {
        store: Some(TestStore::new(db)),
        host: Some(script_host(kind, runner, fs)),
        collector: Some(Arc::new(SequenceCollector::new(Vec::new()))),
        ..ServiceOptions::default()
    });
    (svc, super::common::KeepAlive(Box::new(dir)))
}

#[test]
fn the_linux_sustained_probe_reads_proc_without_ps() {
    let shared = Arc::new(Mutex::new(0_i64));
    let ticks = Arc::clone(&shared);
    let fs = Arc::new(ProcFnFs {
        read: Box::new(move |p| match p {
            "/proc/stat" => Ok(format!("btime {}\n", btime()).into_bytes()),
            "/proc/412/stat" => Ok(stat_line(412, "diagnosticd", "R", 1, (*ticks.lock().expect("lock"), 0), 100, 1).into_bytes()),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        }),
        pids: Box::new(|| vec![412]),
    });
    let runner = Arc::new(FakeRunner::new());
    let (svc, _keep) = probe_service(Kind::Linux, runner.clone(), fs);
    for m in 0..=25 {
        *shared.lock().expect("lock") += 100 * 60 * 90 / 100; // 90% of a CPU each minute
        svc.tick_sustained(&CancelToken::new(), now().checked_add(jiff::SignedDuration::from_mins(m)).expect("in range"));
    }
    let firing = svc.alerts("firing", 10).expect("alerts");
    assert!(firing.len() == 1 && firing[0].detail.contains("averaged 90% CPU"), "{firing:?}");
    // Only the one-shot thread look may run ps, and it is unscripted here.
    let ps: Vec<Vec<String>> = runner.calls().into_iter().filter(|c| c.name == "ps").map(|c| c.args).collect();
    assert!(ps.iter().all(|a| a.first().is_some_and(|f| f == "-L")), "{ps:?}");
}

#[test]
fn the_darwin_sustained_probe_still_runs_ps() {
    let runner = Arc::new(FakeRunner::new());
    runner.on(
        match_exact("ps", &["-Ao", "pid=,ppid=,%cpu=,etime=,comm="]),
        Output { stdout: b"412 1 99.0 01:00:00 diagnosticd\n".to_vec(), ..Output::default() },
    );
    let (svc, _keep) = probe_service(Kind::Darwin, runner.clone(), proc_fs(&[], &[]));
    svc.tick_sustained(&CancelToken::new(), now());
    let calls = runner.calls();
    assert_eq!(
        calls.first().map(|c| (c.name.as_str(), c.args.clone())),
        Some(("ps", vec!["-Ao".into(), "pid=,ppid=,%cpu=,etime=,comm=".into()]))
    );
}

#[test]
fn an_unlistable_proc_is_a_failed_linux_probe() {
    let fs = Arc::new(ProcFnFs { read: Box::new(|_| Err(std::io::ErrorKind::NotFound.into())), pids: Box::new(Vec::new) });
    let w = walk(fs.as_ref(), now(), 4096).expect("an empty listing is a walk");
    assert!(w.rows.is_empty());
    let none = super::common::FnFs(Box::new(|_| Err(std::io::ErrorKind::NotFound.into())));
    assert!(walk(&none, now(), 4096).is_err(), "a listing failure is an error");
}
