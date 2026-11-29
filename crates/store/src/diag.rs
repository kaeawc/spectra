//! Runtime-neutral diagnostic capability metadata (Go's `internal/diag`). The types live in
//! `spectra_jvm::diag`, where the JVM provider that fills them was ported first; this module is
//! their home in the store crate's layout, as Go's package is.

pub use spectra_jvm::diag::*;
