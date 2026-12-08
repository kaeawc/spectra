//! What the daemon's JVM methods collect (Go's `daemonjvm` defaults and read methods): the CLI's
//! own `spectra jvm` functions over a clone of the command context, with every command and sleep
//! tied to the call's cancel token.

use std::sync::Arc;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::gojson::GoDuration;
use spectra_daemon::cache::CollectFn;
use spectra_daemon::daemonjvm::{self, Collectors, ExplainFn, HistogramFn, NmtFn, PidFn};
use spectra_daemon::jsonrpc::to_raw;
use spectra_jvm::jvm::codesource::Resolver;

use super::collectors::bound;
use crate::api::Ctx;

fn encode<T: Serialize>(v: &T) -> Result<Box<RawValue>, String> {
    to_raw(v).map_err(|e| format!("json: {e}"))
}

/// What `jvm.findings` answers (Go's `FindingsResult`).
#[cfg(feature = "rules")]
#[derive(Serialize)]
struct FindingsResult {
    pid: i64,
    findings: Vec<spectra_rules::rules::Finding>,
    /// The snapshot's degraded-collection notes, if any.
    #[serde(skip_serializing_if = "spectra_base::gojson::is_empty")]
    warnings: Vec<String>,
}

/// Builds a snapshot, evaluates the built-in catalog against it and keeps the findings about
/// `pid` (Go's `Service.Findings`).
#[cfg(feature = "rules")]
fn findings_fn(ctx: &Ctx) -> daemonjvm::FindingsFn {
    let c = ctx.clone();
    let seams = spectra_rules::rules::Seams {
        fs: Arc::clone(&ctx.fs),
        home: ctx.env.var("HOME").unwrap_or_default(),
        clock: Arc::clone(&ctx.clock),
    };
    let catalog = Arc::new(spectra_rules::rules::builtins(&seams));
    Arc::new(move |pid, token| {
        let ctx = bound(&c, token);
        let snap = crate::snapshot::collect::for_jvm_findings(&ctx);
        if !snap.jvms.iter().any(|j| j.pid == pid) {
            return Err(if snap.warnings.is_empty() {
                format!("pid {pid} is not a running JVM")
            } else {
                format!("pid {pid} is not a running JVM ({})", snap.warnings.join("; "))
            });
        }
        let findings = spectra_rules::rules::evaluate(&snap, &catalog)
            .into_iter()
            .filter(|f| daemonjvm::finding_is_pid(&f.rule_id, &f.subject, pid))
            .collect();
        encode(&FindingsResult { pid, findings, warnings: snap.warnings })
    })
}

/// `jvm.findings` in a build without the rule catalog.
#[cfg(not(feature = "rules"))]
fn findings_fn(_: &Ctx) -> daemonjvm::FindingsFn {
    Arc::new(|_, _| Err("jvm.findings: spectra was built without rules".into()))
}

pub fn jvm_collectors(ctx: &Ctx) -> Collectors {
    jvm_collectors_with(ctx, Arc::new(Resolver::new()))
}

/// [`jvm_collectors`] over the jar index cache the daemon keeps for its lifetime, as Go's
/// `DefaultCodeSourceFinder` does: every thread dump reuses what earlier ones indexed.
pub fn jvm_collectors_with(ctx: &Ctx, resolver: Arc<Resolver>) -> Collectors {
    let c = ctx.clone();
    let list: CollectFn = Arc::new(move |token| {
        let ctx = bound(&c, token);
        let (infos, jps_available) = crate::jvm::collect_status(&ctx);
        if !jps_available {
            return Err(daemonjvm::JPS_UNAVAILABLE.to_string());
        }
        encode(&infos)
    });
    let c = ctx.clone();
    let gc_stats: PidFn = Arc::new(move |pid, token| encode(&crate::jvm::diag::gc_stats(&bound(&c, token), pid)?));
    let c = ctx.clone();
    let vm_memory: PidFn = Arc::new(move |pid, token| encode(&crate::jvm::diag::vm_memory(&bound(&c, token), pid)));
    let c = ctx.clone();
    let thread_dump: PidFn = Arc::new(move |pid, token| {
        let opts = crate::jvm::ThreadDumpOptions { pid, mode: crate::jvm::DumpMode::Json };
        let dump = crate::jvm::thread_dump_with(&bound(&c, token), &opts, &resolver)?;
        encode(&dump.report)
    });
    let c = ctx.clone();
    let heap_histogram: HistogramFn = Arc::new(move |pid, suspects, token| {
        let opts = crate::jvm::heap::HistogramOptions { pid, suspects };
        encode(&crate::jvm::heap::histogram(&bound(&c, token), opts)?)
    });
    let c = ctx.clone();
    let nmt: NmtFn = Arc::new(move |pid, mode, token| {
        let mode = match mode {
            "detail" => crate::jvm::nmt::Mode::Detail,
            "diff" => crate::jvm::nmt::Mode::Diff,
            _ => crate::jvm::nmt::Mode::Summary,
        };
        encode(&crate::jvm::nmt::read(&bound(&c, token), crate::jvm::nmt::Options { pid, mode })?)
    });
    let c = ctx.clone();
    let explain: ExplainFn = Arc::new(move |req, token| {
        let opts = crate::jvm::diag::ExplainOptions {
            pid: req.pid,
            samples: req.samples,
            interval: GoDuration::from_std(req.interval),
            soft_refs: req.soft_refs,
        };
        encode(&crate::jvm::diag::explain(&bound(&c, token), &opts)?)
    });
    Collectors {
        list: Some(list),
        explain: Some(explain),
        gc_stats: Some(gc_stats),
        heap_histogram: Some(heap_histogram),
        thread_dump: Some(thread_dump),
        vm_memory: Some(vm_memory),
        nmt: Some(nmt),
        findings: Some(findings_fn(ctx)),
    }
}

#[cfg(test)]
mod tests {
    use spectra_base::env::MapEnv;
    use spectra_base::hostos::Kind;
    use spectra_base::proc::{CancelToken, FakeRunner, Output, match_prefix};

    use super::*;
    use crate::jvm::heap::tests::Files;

    /// A context that touches nothing on the machine: the runner is a fake, so no JDK tool runs,
    /// the files and environment are empty, and no daemon is reachable.
    fn ctx_with(runner: &Arc<FakeRunner>) -> Ctx {
        Ctx {
            os: Kind::Linux,
            runner: runner.clone(),
            fs: Arc::new(Files::new(&[])),
            env: Arc::new(MapEnv::default()),
            reports: Arc::new(crate::reports::NoDaemon),
            ..Ctx::system("test")
        }
    }

    fn jcmd(runner: &FakeRunner, stdout: &str) {
        runner.on(match_prefix("jcmd", &[]), Output { stdout: stdout.as_bytes().to_vec(), ..Output::default() });
    }

    #[test]
    fn a_list_without_jps_is_the_unavailable_error() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(match_prefix("jps", &[]), Output { exit_code: 127, ..Output::default() });
        let list = jvm_collectors(&ctx_with(&runner)).list.expect("list");
        assert_eq!(list(&CancelToken::new()).expect_err("no jps"), daemonjvm::JPS_UNAVAILABLE);
    }

    #[test]
    fn an_empty_jps_answers_an_empty_array() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(match_prefix("jps", &[]), Output::default());
        let list = jvm_collectors(&ctx_with(&runner)).list.expect("list");
        assert_eq!(list(&CancelToken::new()).expect("empty").get(), "[]");
    }

    #[test]
    fn the_per_pid_reads_run_their_jdk_tool_for_that_pid_only() {
        let runner = Arc::new(FakeRunner::new());
        jcmd(&runner, "garbage-first heap\n");
        let c = jvm_collectors(&ctx_with(&runner));
        let vm_memory = c.vm_memory.expect("vm_memory");
        let out = vm_memory(42, &CancelToken::new()).expect("vm memory");
        assert!(out.get().contains("garbage-first heap"), "{}", out.get());
        let calls = runner.calls();
        assert!(!calls.is_empty());
        assert!(calls.iter().all(|c| c.name == "jcmd" && c.args.first().is_some_and(|a| a == "42")), "{calls:?}");
    }

    #[test]
    fn nmt_modes_reach_the_jdk_tool() {
        for (mode, want) in [("summary", "summary"), ("detail", "detail"), ("diff", "diff"), ("other", "summary")] {
            let runner = Arc::new(FakeRunner::new());
            jcmd(&runner, "Native Memory Tracking:\n\nTotal: reserved=1KB, committed=1KB\n");
            let nmt = jvm_collectors(&ctx_with(&runner)).nmt.expect("nmt");
            let _ = nmt(7, mode, &CancelToken::new());
            let calls = runner.calls();
            assert!(calls.iter().any(|c| c.args.iter().any(|a| a.contains(want))), "{mode}: {calls:?}");
        }
    }

    #[test]
    fn a_thread_dump_reads_one_jvm_and_nothing_else() {
        let runner = Arc::new(FakeRunner::new());
        jcmd(&runner, "2026-11-29 10:00:00\nFull thread dump OpenJDK 64-Bit Server VM (21+35 mixed mode):\n\n");
        let thread_dump = jvm_collectors(&ctx_with(&runner)).thread_dump.expect("thread_dump");
        let out = thread_dump(9, &CancelToken::new()).expect("dump");
        assert!(out.get().contains("\"captured_at\""), "{}", out.get());
        assert!(runner.calls().iter().all(|c| c.name == "jcmd" && c.args.first().is_some_and(|a| a == "9")), "{:?}", runner.calls());
    }

    #[test]
    fn the_jar_index_cache_is_kept_for_the_daemons_lifetime() {
        let runner = Arc::new(FakeRunner::new());
        let resolver = Arc::new(Resolver::new());
        let collectors = jvm_collectors_with(&ctx_with(&runner), Arc::clone(&resolver));
        assert_eq!(Arc::strong_count(&resolver), 2, "the thread dump collector does not hold the resolver it was given");
        drop(collectors);
        assert_eq!(Arc::strong_count(&resolver), 1);
    }

    // Go: TestFindingsUnknownPIDCarriesJPSWarning.
    #[test]
    fn findings_for_a_pid_that_is_not_a_jvm_says_why_discovery_failed() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(match_prefix("jps", &[]), Output { exit_code: 127, ..Output::default() });
        let err = findings_fn(&ctx_with(&runner))(12, &CancelToken::new()).expect_err("no JVMs without jps");
        assert!(err.starts_with("pid 12 is not a running JVM ("), "{err}");
        assert!(err.contains("jps not found"), "{err}");
    }

    /// Two JVMs as the JDK tools print them: only the one asked about, and only the findings whose
    /// subject is that pid, come back.
    fn two_jvms() -> Arc<FakeRunner> {
        let runner = Arc::new(FakeRunner::new());
        runner.on(
            match_prefix("jps", &[]),
            Output { stdout: b"4242 com.example.Main\n4343 com.example.Other\n".to_vec(), ..Output::default() },
        );
        runner.on(
            match_prefix("jcmd", &["4242", "VM.system_properties"]),
            Output { stdout: b"java.version=1.7.0_80\njava.vendor=Oracle Corporation\n".to_vec(), ..Output::default() },
        );
        runner.on(
            match_prefix("jcmd", &["4343", "VM.system_properties"]),
            Output { stdout: b"java.version=9.0.4\njava.vendor=Oracle Corporation\n".to_vec(), ..Output::default() },
        );
        runner
    }

    #[test]
    fn findings_for_a_pid_are_the_findings_about_that_pid() {
        let runner = two_jvms();
        let ctx = ctx_with(&runner);
        let answer = findings_fn(&ctx)(4242, &CancelToken::new()).expect("findings");
        let v: serde_json::Value = serde_json::from_str(answer.get()).expect("json");
        assert_eq!(v["pid"], 4242);
        let subjects: Vec<&str> =
            v["findings"].as_array().expect("findings").iter().map(|f| f["subject"].as_str().expect("subject")).collect();
        assert!(!subjects.is_empty(), "no finding for the JDK 7 JVM: {v}");
        assert!(subjects.iter().all(|s| s.starts_with("PID 4242 ")), "{subjects:?}");
        let other: serde_json::Value =
            serde_json::from_str(findings_fn(&ctx)(4343, &CancelToken::new()).expect("findings").get()).expect("json");
        assert!(
            other["findings"]
                .as_array()
                .expect("findings")
                .iter()
                .all(|f| f["subject"].as_str().is_some_and(|s| s.starts_with("PID 4343 ")))
        );
    }
}
