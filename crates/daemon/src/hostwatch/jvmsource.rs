//! The real [`JvmSource`](super::JvmSource) (Go's `NewJVMSource`): JVMs from `jps`, `jcmd` and
//! `jstat`, native-memory readings for the JVMs that opted into NMT, and the process table whose
//! start times identify each lifetime.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use spectra_base::clock::Clock;
use spectra_base::gojson::GoTime;
use spectra_base::proc::{self, CancelToken, Cmd, Runner};
use spectra_jvm::jvm::collect::{CollectOptions, Seams, collect_all_status_tools};
use spectra_jvm::jvm::nmt;
use spectra_jvm::jvm::procscan::{ToolPaths, ToolRunner};
use spectra_store::snapshot::Snapshot;

use super::jvmsampler::{JvmSource, SourceError};
use super::service::Host;

/// Bounds the `jcmd VM.native_memory summary` call: a hung attach must not stall the whole
/// collection (Go's `DefaultNMTSampleTimeout`).
const NMT_SAMPLE_TIMEOUT: Duration = Duration::from_secs(5);

/// The production source. It reuses the collection path of `spectra rules`; every child process
/// goes through the host's runner, which kills it when the pass is cancelled.
pub fn new_jvm_source(host: Host, clock: Arc<dyn Clock>) -> JvmSource {
    Arc::new(move |cancel: &CancelToken| {
        let seams = Seams { os: host.os, runner: host.runner.as_ref(), fs: host.fs.as_ref(), env: host.env.as_ref() };
        let (mut jvms, jps_ok, tools) = collect_all_status_tools(&seams, &CollectOptions::default());
        for info in &mut jvms {
            if nmt_enabled_in_args(&info.vm_args) {
                let none = ToolPaths::default();
                let runner = ToolRunner { inner: host.runner.as_ref(), tools: tools.get(&info.pid).unwrap_or(&none) };
                if let Some(cats) = collect_nmt_committed(&runner, cancel, info.pid) {
                    info.nmt_committed_kib = cats;
                }
            }
        }
        let mut snap = Snapshot { taken_at: GoTime::utc(clock.now()), jvms, ..Snapshot::default() };
        if !jps_ok {
            return Err(SourceError::JpsUnavailable);
        }
        if !snap.jvms.is_empty() {
            let tz = spectra_host::localtz::local(host.env.as_ref(), host.fs.as_ref());
            let proc_seams = spectra_host::process::Seams {
                os: host.os,
                runner: host.runner.as_ref(),
                env: host.env.as_ref(),
                fs: host.fs.as_ref(),
                clock: clock.as_ref(),
                source: host.processes.as_ref(),
                tz: &tz,
                proc_fs: "",
            };
            snap.processes = spectra_host::process::collect_all(&proc_seams, &spectra_host::process::CollectOptions::default());
        }
        Ok(snap)
    })
}

/// Whether the JVM was started with `-XX:NativeMemoryTracking=summary|detail`; the last
/// occurrence wins, matching HotSpot flag processing. Sampling is gated on this so NMT is never
/// enabled (or probed) implicitly on JVMs that did not opt in (Go's `NMTEnabledInArgs`).
pub fn nmt_enabled_in_args(vm_args: &str) -> bool {
    nmt::enabled_in_args(vm_args)
}

/// One bounded `jcmd <pid> VM.native_memory summary`: committed KiB per category, `None` when the
/// call fails or the target reports NMT off (Go's `CollectNMTCommitted`).
fn collect_nmt_committed(runner: &dyn Runner, cancel: &CancelToken, pid: i64) -> Option<BTreeMap<String, i64>> {
    let cmd = Cmd::new("jcmd", [pid.to_string(), "VM.native_memory".to_string(), "summary".to_string()])
        .timeout(NMT_SAMPLE_TIMEOUT)
        .cancel(cancel.clone());
    let out = proc::output(runner, &cmd).ok()?;
    let b = nmt::parse_summary(&String::from_utf8_lossy(&out));
    if !b.enabled || b.categories.is_empty() {
        return None;
    }
    Some(b.categories.into_iter().map(|c| (c.name, c.committed_kib)).collect())
}
