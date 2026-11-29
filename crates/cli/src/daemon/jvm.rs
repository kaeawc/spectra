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

use super::collectors::bound;
use crate::api::Ctx;

fn encode<T: Serialize>(v: &T) -> Result<Box<RawValue>, String> {
    to_raw(v).map_err(|e| format!("json: {e}"))
}

pub fn jvm_collectors(ctx: &Ctx) -> Collectors {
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
    let gc_stats: PidFn = Arc::new(move |pid, token| encode(&crate::api::jvm_gc_stats(&bound(&c, token), pid)?));
    let c = ctx.clone();
    let vm_memory: PidFn = Arc::new(move |pid, token| encode(&crate::api::jvm_vm_memory(&bound(&c, token), pid)));
    let c = ctx.clone();
    let thread_dump: PidFn = Arc::new(move |pid, token| {
        let opts = crate::jvm::ThreadDumpOptions { pid, mode: crate::jvm::DumpMode::Json };
        let dump = crate::api::jvm_thread_dump(&bound(&c, token), opts)?;
        encode(&dump.report)
    });
    let c = ctx.clone();
    let heap_histogram: HistogramFn = Arc::new(move |pid, suspects, token| {
        let opts = crate::jvm::heap::HistogramOptions { pid, suspects };
        encode(&crate::api::jvm_heap_histogram(&bound(&c, token), opts)?)
    });
    let c = ctx.clone();
    let nmt: NmtFn = Arc::new(move |pid, mode, token| {
        let mode = match mode {
            "detail" => crate::jvm::nmt::Mode::Detail,
            "diff" => crate::jvm::nmt::Mode::Diff,
            _ => crate::jvm::nmt::Mode::Summary,
        };
        encode(&crate::api::jvm_nmt(&bound(&c, token), crate::jvm::nmt::Options { pid, mode })?)
    });
    let c = ctx.clone();
    let explain: ExplainFn = Arc::new(move |req, token| {
        let opts = crate::jvm::diag::ExplainOptions {
            pid: req.pid,
            samples: req.samples,
            interval: GoDuration::from_std(req.interval),
            soft_refs: req.soft_refs,
        };
        encode(&crate::api::jvm_explain(&bound(&c, token), opts)?)
    });
    Collectors {
        list: Some(list),
        explain: Some(explain),
        gc_stats: Some(gc_stats),
        heap_histogram: Some(heap_histogram),
        thread_dump: Some(thread_dump),
        vm_memory: Some(vm_memory),
        nmt: Some(nmt),
    }
}
