//! Spectra's JVM inspection (Go's `internal/jvm`, `runtimeattach`, `threadinspect`, `recording`,
//! `profile` and `diag`).
//!
//! - [`jvm`] discovers running JVMs with `jps -l` and reads each one with `jcmd` and `jstat`
//!   (system properties, command line, thread dump, GC and class counters), attributes it to an
//!   installed JDK, and parses `Thread.print` dumps, deadlock sections and the launch class path
//!   behind a dump's frames. Every JDK tool runs through [`spectra_base::proc::Runner`], so
//!   recorded cases replay offline.
//! - [`attach`] identifies a live process's language runtime and the diagnostics available for
//!   it (Go's `runtimeattach`); it never signals or attaches.
//! - [`threadinspect`], [`recording`] and [`profile`] are the runtime-neutral thread, recording
//!   and profiler models the JVM adapters fill in; [`diag`] is the capability matrix.
//!
//! [`jvm::agent::AGENT_JAR`] embeds `agent/spectra-agent.jar`, the in-process Java agent.

pub mod attach;
pub mod diag;
pub mod jvm;
pub mod profile;
pub mod recording;
#[cfg(test)]
mod testfs;
pub mod threadinspect;
// w6.2: GC logs, heap histograms, HPROF (object graph, dominators, leak suspects, paths to GC
// roots), OOM classification and heap-dump discovery; Go's file-reading semantics they share.
pub mod gclog;
pub mod goio;
pub mod heap;
pub mod heapdump;
pub mod oom;
// w6.1b: the runtime-neutral telemetry model the JVM fills in; a scripted runner for the tests.
pub mod telemetry;
#[cfg(test)]
mod testrun;
