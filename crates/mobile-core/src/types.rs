//! The plain records that cross the boundary: owned fields, no lifetimes or generics, so each
//! maps onto a UniFFI record or enum (#1174) as written.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The distribution channel this build was compiled for. Each tier is a superset of the one
/// before it; [`Tier::compiled`] is the highest one enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
pub enum Tier {
    /// App Store and Play Store builds: flow metadata, trackers and reports only.
    Store,
    /// Builds distributed outside the stores. No extra surface yet.
    Direct,
    /// Developer builds: also the payload-bearing packet capture ([`crate::Engine::export_pcap`]).
    Developer,
}

impl Tier {
    /// The tier the crate's features selected (`tier-developer` over `tier-direct` over
    /// `tier-store`; none enabled is `Store`).
    pub const fn compiled() -> Tier {
        if cfg!(feature = "tier-developer") {
            Tier::Developer
        } else if cfg!(feature = "tier-direct") {
            Tier::Direct
        } else {
            Tier::Store
        }
    }
}

/// What this build compiled in, so a shell can hide what it cannot ask for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct Capabilities {
    pub tier: Tier,
    /// Tracker attribution and findings (the `intel` feature).
    pub trackers: bool,
    /// [`EngineConfig::store_path`] is honoured (the `persist` feature).
    pub persistence: bool,
    /// [`EngineConfig::capture_max_bytes`] and pcap export (`tier-developer`).
    pub packet_capture: bool,
}

impl Capabilities {
    pub const fn compiled() -> Capabilities {
        Capabilities {
            tier: Tier::compiled(),
            trackers: cfg!(feature = "intel"),
            persistence: cfg!(feature = "persist"),
            packet_capture: cfg!(feature = "tier-developer"),
        }
    }

    /// What this build offers now: [`Capabilities::compiled`], less tracker attribution when
    /// the embedded dataset failed to load (its error is in [`IntelInfo::load_error`]).
    pub fn current() -> Capabilities {
        Capabilities::with_intel(crate::engine::intel_info().as_ref())
    }

    pub(crate) fn with_intel(intel: Option<&IntelInfo>) -> Capabilities {
        let c = Capabilities::compiled();
        Capabilities { trackers: c.trackers && intel.is_some_and(|i| i.load_error.is_none()), ..c }
    }
}

/// How an [`crate::Engine`] is set up. Sizes are `u32` (UniFFI has no `usize`).
/// The bindings' defaults (`uniffi(default)`) repeat [`EngineConfig::default`]; a test holds them
/// equal.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct EngineConfig {
    /// Flows held at once; a new flow past this evicts the one idle longest.
    #[cfg_attr(feature = "ffi", uniffi(default = 4096))]
    pub max_flows: u32,
    /// Addresses held in the DNS name cache.
    #[cfg_attr(feature = "ffi", uniffi(default = 4096))]
    pub max_names: u32,
    /// Bytes buffered per flow to reassemble a ClientHello.
    #[cfg_attr(feature = "ffi", uniffi(default = 8192))]
    pub max_hello_bytes: u32,
    /// [`crate::Engine::expire`] finishes flows idle at least this long.
    #[cfg_attr(feature = "ffi", uniffi(default = 120_000_000))]
    pub idle_timeout_micros: u64,
    /// The SQLite file [`crate::Engine::persist`] writes, inside the app's own container. `None`
    /// keeps everything in memory. Needs the `persist` feature.
    #[cfg_attr(feature = "ffi", uniffi(default = None))]
    pub store_path: Option<String>,
    /// The store's machine id for this device (the shell's install id), so issues from one
    /// device reconcile across runs.
    #[cfg_attr(feature = "ffi", uniffi(default = "mobile-device"))]
    pub device_id: String,
    /// Bytes of raw packets the capture ring keeps; 0 is off. Anything else needs
    /// `tier-developer`.
    #[cfg_attr(feature = "ffi", uniffi(default = 0))]
    pub capture_max_bytes: u64,
    /// After each successful [`crate::Engine::persist`], delete this device's `mobile` snapshots
    /// beyond the newest N. `None` keeps all; `Some(0)` is refused (the snapshot just written
    /// is the one the issues point at).
    #[cfg_attr(feature = "ffi", uniffi(default = None))]
    pub keep_snapshots: Option<u32>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            max_flows: 4096,
            max_names: 4096,
            max_hello_bytes: 8192,
            idle_timeout_micros: 120_000_000,
            store_path: None,
            device_id: "mobile-device".to_string(),
            capture_max_bytes: 0,
            keep_snapshots: None,
        }
    }
}

/// What the shell knows about one app. `uid` is the attribution key packets carry: Android's
/// app uid, or on iOS any number the shell assigns per signing identifier.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct AppMetadata {
    pub uid: u32,
    /// Android package name or iOS bundle id.
    pub app_id: String,
    /// The name to show.
    pub label: String,
    /// Every permission the app declares: Android manifest permission names
    /// (`android.permission.ACCESS_FINE_LOCATION`), iOS `Info.plist` usage-description keys
    /// (`NSLocationWhenInUseUsageDescription`). Empty means it declares none. The engine keeps
    /// them sorted and deduplicated.
    pub declared_permissions: Vec<String>,
    /// The hosts the app's network policy names: Android network security config `<domain>`
    /// entries, iOS App Transport Security exception domains. Kept sorted and deduplicated.
    pub declared_hosts: Vec<DeclaredHost>,
}

/// One host an app's network policy names.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct DeclaredHost {
    pub host: String,
    /// The entry covers subdomains (Android `includeSubdomains`, iOS
    /// `NSIncludesSubdomains`).
    pub include_subdomains: bool,
    /// Plain HTTP is allowed to it (Android `cleartextTrafficPermitted`, iOS
    /// `NSExceptionAllowsInsecureHTTPLoads`).
    pub cleartext_allowed: bool,
}

/// Permissions that grant location: any one of them counts as declaring location access.
pub const LOCATION_PERMISSIONS: [&str; 5] = [
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "NSLocationWhenInUseUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    // Deprecated since iOS 11, still read by older apps.
    "NSLocationAlwaysUsageDescription",
];

/// A connection as the shell names it (Android's `getConnectionOwnerUid` arguments). Direction
/// does not matter: the engine's keys are direction-independent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct FlowKeyRecord {
    /// IP protocol number (6 TCP, 17 UDP).
    pub protocol: u8,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
}

/// Where a flow's name came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
pub enum NameSource {
    /// Address only.
    Unknown,
    /// The name the client resolved to this address.
    Dns,
    /// The TLS or QUIC SNI.
    Sni,
    /// Encrypted Client Hello hides the real name; the display name is the DNS name or the
    /// outer SNI, if either was seen.
    EchIpOnly,
}

/// A tracker from the Exodus list.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct TrackerRef {
    /// The Exodus tracker id.
    pub id: u32,
    pub name: String,
    /// Exodus categories (`Advertisement`, `Analytics`, ...).
    pub categories: Vec<String>,
}

/// One flow, owned. "Sent" is from the initiator (the app, for outbound connections).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct FlowRecord {
    pub protocol: u8,
    pub initiator_addr: String,
    pub initiator_port: u16,
    pub responder_addr: String,
    pub responder_port: u16,
    pub packets_sent: u64,
    pub bytes_sent: u64,
    pub packets_received: u64,
    pub bytes_received: u64,
    /// The shell's timestamps, microseconds.
    pub first_seen_micros: u64,
    pub last_seen_micros: u64,
    /// The text to show for the responder.
    pub display_name: Option<String>,
    pub name_source: NameSource,
    pub dns_name: Option<String>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ja4: Option<String>,
    /// The ClientHello carried Encrypted Client Hello.
    pub ech: bool,
    pub app_uid: Option<u32>,
    pub app_id: Option<String>,
    /// Trackers whose network signature matches the display name; always empty without the
    /// `intel` feature.
    pub trackers: Vec<TrackerRef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
pub enum Severity {
    Info,
    Warning,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
        }
    }
}

/// One app's contact with one tracker, over every flow the engine has seen (live and finished).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct Finding {
    /// [`TRACKER_CONTACT_RULE`], or [`TRACKER_WITHOUT_PERMISSION_RULE`] for the same contact
    /// when it is a Location tracker and the app declares no location permission.
    pub rule_id: String,
    pub severity: Severity,
    /// `None`: flows the shell did not attribute.
    pub app_uid: Option<u32>,
    pub app_id: Option<String>,
    pub tracker: TrackerRef,
    /// The tracker's hostnames contacted, sorted, at most [`MAX_FINDING_HOSTS`].
    pub hosts: Vec<String>,
    pub flows: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub first_seen_micros: u64,
    pub last_seen_micros: u64,
    pub message: String,
}

/// The rule id tracker-contact findings carry (and the store's issues).
pub const TRACKER_CONTACT_RULE: &str = "mobile-tracker-contact";
/// The rule id of a Location tracker contact from an app with metadata that declares none of
/// [`LOCATION_PERMISSIONS`]. Always a warning; never raised for an app without metadata.
pub const TRACKER_WITHOUT_PERMISSION_RULE: &str = "mobile-tracker-without-permission";
/// Hostnames kept per finding.
pub const MAX_FINDING_HOSTS: usize = 16;

/// Distinct trackers in one category.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct CategoryCount {
    pub category: String,
    pub trackers: u64,
}

/// One app's traffic, live and finished.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct AppSummary {
    pub app_uid: Option<u32>,
    pub app_id: Option<String>,
    pub label: Option<String>,
    pub flows: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    /// Distinct trackers contacted.
    pub trackers: u64,
    /// Sorted by category.
    pub categories: Vec<CategoryCount>,
    /// From the app's [`AppMetadata`]; empty without it.
    pub declared_permissions: Vec<String>,
    /// From the app's [`AppMetadata`]; empty without it.
    pub declared_hosts: Vec<DeclaredHost>,
}

/// Engine totals since it was created.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct Stats {
    pub packets: u64,
    pub decode_errors: u64,
    pub fragments: u64,
    pub flows_active: u64,
    pub flows_created: u64,
    pub flows_evicted: u64,
    pub flows_expired: u64,
    pub dns_responses: u64,
    pub tls_client_hellos: u64,
    pub quic_client_hellos: u64,
}

/// The tracker dataset behind the findings, with the attribution its licence (ODbL) requires
/// wherever its results are shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct IntelInfo {
    pub dataset_version: String,
    pub attribution: String,
    /// Why the embedded dataset did not load (a build defect); `None` when it did. Then no
    /// tracker is attributed and [`Capabilities::trackers`] is false. Omitted from the report
    /// JSON when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_error: Option<String>,
}

/// A serializable summary ([`crate::Engine::report_json`] is its JSON text).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct Report {
    pub generated_at_micros: u64,
    pub capabilities: Capabilities,
    pub stats: Stats,
    /// Sorted by uid; unattributed traffic last.
    pub apps: Vec<AppSummary>,
    pub findings: Vec<Finding>,
    /// `None` without the `intel` feature.
    pub intel: Option<IntelInfo>,
}

/// A tracker finding the store kept as an issue ([`crate::Engine::stored_issues`]): one app's
/// contact with one tracker, across every persist that found it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct StoredIssue {
    /// The store's issue id ([`crate::Engine::persist`] returns these).
    pub id: String,
    /// [`TRACKER_CONTACT_RULE`] or [`TRACKER_WITHOUT_PERMISSION_RULE`].
    pub rule_id: String,
    pub severity: Severity,
    /// `None`: traffic the shell did not attribute.
    pub app_uid: Option<u32>,
    /// The tracker's name, as [`TrackerRef::name`].
    pub tracker: String,
    /// The message from the persist that opened the issue, refreshed once the app's metadata
    /// names it.
    pub message: String,
    /// `true` once the issue was acknowledged; both open and acknowledged issues are listed.
    pub acknowledged: bool,
    /// The `now_micros` of the first and the latest persist that found it. Persists at a clock
    /// that went backwards can leave the latest one earlier than the first.
    pub first_seen_micros: u64,
    pub last_seen_micros: u64,
}

/// A failed call. One flat enum so it maps onto one UniFFI error type.
#[derive(Clone, Debug, PartialEq, Eq)]
// A flat error in the bindings: each variant arrives as its own exception class carrying this
// type's `Display` text (`MobileException.InvalidConfig` in Kotlin, `MobileError.InvalidConfig`
// in Swift).
#[cfg_attr(feature = "ffi", derive(uniffi::Error), uniffi(flat_error))]
pub enum MobileError {
    /// An address in a [`FlowKeyRecord`] did not parse.
    InvalidAddress(String),
    /// A configuration value is out of range.
    InvalidConfig(String),
    /// A timestamp the call needs does not fit: a captured packet past what pcap's 32-bit
    /// seconds hold, or a persist not later than the last one.
    InvalidTimestamp(String),
    /// The call needs a feature this build left out (`persist`, `tier-developer`).
    NotCompiled(String),
    /// The store failed.
    Store(String),
    /// The report did not serialize.
    Serialize(String),
}

impl fmt::Display for MobileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MobileError::InvalidAddress(a) => write!(f, "mobile-core: invalid address {a:?}"),
            MobileError::InvalidConfig(m) => write!(f, "mobile-core: invalid config: {m}"),
            MobileError::InvalidTimestamp(m) => write!(f, "mobile-core: invalid timestamp: {m}"),
            MobileError::NotCompiled(m) => write!(f, "mobile-core: not in this build: {m}"),
            MobileError::Store(m) => write!(f, "mobile-core: store: {m}"),
            MobileError::Serialize(m) => write!(f, "mobile-core: report: {m}"),
        }
    }
}

impl std::error::Error for MobileError {}
