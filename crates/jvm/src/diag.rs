//! Runtime-neutral diagnostic capability metadata (Go's `internal/diag`).

use serde::{Deserialize, Serialize};
use spectra_base::gojson;

/// Whether a diagnostic capability is available for a target (Go's `CapabilityStatus`).
pub const CAPABILITY_AVAILABLE: &str = "available";
pub const CAPABILITY_UNAVAILABLE: &str = "unavailable";
pub const CAPABILITY_LIMITED: &str = "limited";
pub const CAPABILITY_UNKNOWN: &str = "unknown";

/// One diagnostic action or signal Spectra can collect (Go's `Capability`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Capability {
    pub id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub category: String,
    pub status: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub since: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: Vec<String>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub description: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub limitations: String,
}

/// The capabilities of one runtime family and version (Go's `Matrix`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Matrix {
    pub architecture: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub runtime: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub capabilities: Vec<Capability>,
}

/// Implemented by runtime-specific diagnostic collectors (Go's `Provider`).
pub trait Provider {
    fn diagnostics_matrix(&self) -> Matrix;
}
