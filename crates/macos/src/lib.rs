//! Spectra's macOS app inspection (Go's `internal/detect`, `appinspect`, `bundleid`,
//! `buildversion` and `codesignout`).
//!
//! [`detect`] classifies a `.app` bundle's UI framework and runtime in three layers (bundle
//! markers, linked dylibs, binary strings) and reads its metadata, signature, Gatekeeper
//! prediction and sub-bundles. Everything it reads goes through the seams in `spectra-base`:
//! files through [`spectra_base::fs::Fs`], `plutil`, `otool`, `file`, `codesign`, `spctl`, `ps`
//! and `sqlite3` through [`spectra_base::proc::Runner`]. App inspection is macOS-only; elsewhere
//! [`detect::detect_with`] returns [`spectra_base::hostos::Unsupported`].

pub mod appinspect;
pub mod buildversion;
pub mod bundleid;
pub mod codesignout;
pub mod detect;
// Electron archives and fuses, LevelDB health, extended attributes, XPC attribution and source
// maps (w5.2): Go's asar, electronfuse, leveldbcheck, xattrinspect, xpcattr and sourcemap.
pub mod asar;
pub mod electronfuse;
pub use spectra_base::gojsondecode;
pub mod goregexp;
pub mod gostrings;
pub mod leveldbcheck;
pub mod logquery;
pub mod plistany;
pub mod services;
pub mod sourcemap;
pub mod startup;
#[cfg(test)]
mod testfs;
pub mod timemachine;
pub mod updates;
pub mod xattrinspect;
pub mod xpcattr;
// Uninstall planning and apply, and launchd snapshot scheduling (w5.4): Go's internal/uninstall
// and cmd/spectra's schedule.
pub mod mutlog;
pub mod schedule;
pub mod uninstall;
// Crash reports, readiness, core files, symbolication and binary-image mapping (w6.3): Go's
// internal/crashreport, crashquery, crashready, corefile, symbolicate and binaryimages.
pub mod binaryimages;
pub mod corefile;
pub mod crashquery;
pub mod crashready;
pub mod crashreport;
pub mod symbolicate;
// Memory composition, region aggregation, Mach ports and malloc history (w6.5): Go's
// internal/vmmap, vmregions, lsmp and mallochistory.
pub mod lsmp;
pub mod mallochistory;
pub mod vmmap;
pub mod vmregions;
// Native CPU sampling and its analyses (w6.4): Go's internal/nativeprofile, flamegraph,
// hangcapture and spindump.
pub mod flamegraph;
pub mod hangcapture;
pub mod nativeprofile;
pub mod spindump;
