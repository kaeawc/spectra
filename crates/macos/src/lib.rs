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
