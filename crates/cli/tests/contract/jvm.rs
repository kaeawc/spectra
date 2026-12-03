//! - `jvm/`, `jvm-thread-dump/` and `runtime/`: `spectra jvm` (the list and one pid),
//!   `spectra jvm thread-dump` (raw, summary and JSON with code sources over fixture jars) and
//!   `spectra runtime` on recorded `jps`, `jcmd`, `jstat`, `ps` and `lsof` answers, macOS argv,
//!   Linux `/proc` trees and JDK, Go-binary and .NET-socket fixtures, and their flag errors.
//! - `jvm-gc-log/`, `jvm-heap-histogram/`, `jvm-heap-hprof/`, `jvm-dominators/` and `jvm-nmt/`:
//!   the JVM memory commands on GC logs, saved histograms, synthetic `.hprof` dumps and NMT
//!   captures under `root/` (the working directory, so arguments are relative paths) and
//!   recorded `jcmd GC.class_histogram` and `VM.native_memory` answers.

use super::{jvm_case_ctx, replay_cases};

/// `spectra jvm`, JSON and text: the JVM list and one pid on macOS and Linux (attributed, vanished
/// and deleted JDKs, failing jcmd and jstat, no JVMs, no jps) and its flag errors.
#[test]
fn jvm_matches_go_through_dispatch() {
    replay_cases("jvm", 21, &jvm_case_ctx);
}

/// `spectra jvm thread-dump`: raw, `--summary` and `--json` with code sources from macOS argv and
/// `lsof` and Linux `/proc`, a dump without threads, a failing jcmd, and its flag errors.
#[test]
fn jvm_thread_dump_matches_go_through_dispatch() {
    replay_cases("jvm-thread-dump", 17, &jvm_case_ctx);
}

/// `spectra runtime`, JSON and text: JVM, Node, Electron, Python, .NET (executable and socket), Go
/// (build info) and native processes on macOS and Linux tables, the attach verb, a missing pid and
/// its flag errors.
#[test]
fn runtime_matches_go_through_dispatch() {
    replay_cases("runtime", 33, &jvm_case_ctx);
}

/// `spectra jvm gc-log`, JSON and text: G1 pause kinds, causes, units, CRLF, a missing final
/// newline, odd lines, a directory and a missing file, on macOS and Linux, and its flag errors.
#[test]
fn jvm_gc_log_matches_go_through_dispatch() {
    replay_cases("jvm-gc-log", 22, &jvm_case_ctx);
}

/// `spectra jvm heap-histogram`: the raw capture, JSON, ranked suspects, failing and missing jcmd,
/// an unparsable row, `compare` over saved text and `.hprof` captures, and its flag errors.
#[test]
fn jvm_heap_histogram_matches_go_through_dispatch() {
    replay_cases("jvm-heap-histogram", 31, &jvm_case_ctx);
}

/// `spectra jvm heap-hprof`: histograms and compares of saved dumps, `--retained`,
/// `--leak-suspects` (object and class suspects, thresholds), `--paths` by id and class, the
/// unresolved-instance note, parse errors and every flag rule.
#[test]
fn jvm_heap_hprof_matches_go_through_dispatch() {
    replay_cases("jvm-heap-hprof", 63, &jvm_case_ctx);
}

/// `spectra jvm dominators`: retained sizes, `--top` limits, an empty dump, parse and flag errors.
#[test]
fn jvm_dominators_matches_go_through_dispatch() {
    replay_cases("jvm-dominators", 20, &jvm_case_ctx);
}

/// `spectra jvm nmt`: summary, detail, baseline and diff on recorded jcmd answers (NMT off, no
/// baseline, failing jcmd), `compare` over saved captures, and its usage errors.
#[test]
fn jvm_nmt_matches_go_through_dispatch() {
    replay_cases("jvm-nmt", 48, &jvm_case_ctx);
}
