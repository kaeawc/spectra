//! Heap analysis (Go's `internal/heap`): class histograms from `jcmd GC.class_histogram` text or
//! a binary `.hprof` dump, their diffs and ranked suspects, and the HPROF object reference graph
//! behind retained sizes (dominator tree), automatic leak suspects and shortest paths to GC
//! roots.
//!
//! - [`analysis`]: the runtime-neutral record, snapshot and shallow-size analyzer.
//! - [`histogram`]: the class histogram, its diff and its suspects.
//! - [`hprof`]: the streaming `.hprof` histogram parser and the format's constants.
//! - [`graph`]: the object graph and its GC roots, parsed from an `.hprof` stream.
//! - [`dominators`], [`leaks`] and [`paths`]: retained sizes, leak suspects and paths to GC roots
//!   over that graph.

pub mod analysis;
pub mod dominators;
pub mod graph;
pub mod histogram;
pub mod hprof;
pub mod leaks;
pub mod paths;

pub use analysis::{AnalysisSuspect, Delta, Record, Snapshot};
pub use dominators::{ClassRetained, DominatorResult, RetainedSnapshot, RetainedSuspect, compute_retained, dominators, rank_retained};
pub use graph::{GcRoot, Limits, ObjectGraph, RootKind, parse_object_graph, parse_object_graph_file};
pub use histogram::{
    ClassEntry, Histogram, HistogramDelta, Suspect, compare_histograms, parse_histogram, rank_growth_suspects, rank_histogram_suspects,
};
pub use hprof::{parse_hprof, parse_hprof_file};
pub use leaks::{AccumulationPoint, LeakOptions, LeakReport, LeakSuspect, leak_suspects};
pub use paths::{PathStep, RootPath};

#[cfg(test)]
mod tests;
