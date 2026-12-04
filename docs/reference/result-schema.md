# Result schema

The `detect.Result` struct is the canonical output of one inspection.
JSON output via `--json` serializes this struct directly.

Source of truth: `internal/detect/detect.go`.

The [capabilities manifest](capabilities.md) advertises the inspect result
schema version and the other machine-readable CLI interfaces. Consumers should
check `result_schema` before decoding JSON.

## Top-level fields

| Field | Type | Description |
|---|---|---|
| `Path` | string | Absolute path to the `.app` bundle |
| `UI` | string | Framework verdict (Electron, SwiftUI, AppKit, Tauri, …) |
| `Runtime` | string | Runtime classification (Node+Chromium, Swift, Rust, JVM, Go, …) |
| `Language` | string | Best-guess source language |
| `Packaging` | string | Auto-updater / packaging hint (Sparkle, Squirrel, …) |
| `Confidence` | string | high / medium / low |
| `Signals` | []string | Human-readable evidence trail |
| `NativeModules` | []NativeModule | Per-Electron-app native add-on classifications |
| `ObjC` | *ObjCInspection | Per-AppKit Objective-C bundle profile |
| `Rust` | *RustInspection | Rust-specific architecture attribution when Rust is present |

## Metadata fields

| Field | Type | Source |
|---|---|---|
| `BundleID` | string | `Info.plist` `CFBundleIdentifier` |
| `AppVersion` | string | `Info.plist` `CFBundleShortVersionString` |
| `BuildNumber` | string | `Info.plist` `CFBundleVersion` |
| `ElectronVersion` | string | Electron framework's own Info.plist |
| `FrameworkVersions` | map[string]string | Best-effort framework version map, such as Electron, Flutter, Qt, Tauri |
| `Architectures` | []string | `arm64`, `x86_64`, or both |
| `BundleSizeBytes` | int64 | Sparse-file-correct on-disk allocation |
| `TeamID` | string | `codesign -dv` TeamIdentifier |
| `SparkleFeedURL` | string | `Info.plist` `SUFeedURL` |
| `MASReceipt` | bool | `Contents/_MASReceipt/` exists |

## Security fields

| Field | Type | Source |
|---|---|---|
| `HardenedRuntime` | bool | `codesign -dv --verbose=4` reports a `flags=0x...(...)` line whose comma-separated flag list contains `runtime`, so single-flag `(runtime)` and multi-flag lists such as `(kill,restrict,library-validation,runtime)` both match; false when the list has no `runtime` entry or the app is unsigned |
| `Sandboxed` | bool | `com.apple.security.app-sandbox` true |
| `Entitlements` | []string | Curated boolean entitlements set true |
| `PrivacyDescriptions` | map[string]string | `NS*UsageDescription` keys + values |
| `GrantedPermissions` | []string | TCC.db `auth_value >= 2` services |
| `GatekeeperStatus` | string | Real `spctl --assess -v --type exec` verdict: `accepted`, `rejected`, or empty when not assessed (the default; opt in with `--assess-gatekeeper`), unavailable, or timed out |
| `GatekeeperSource` | string | `source=` line from the same assessment (e.g. `Apple System`, `Mac App Store`, `Notarized Developer ID`); empty when spctl reports none |
| `GatekeeperLikely` | string | Verdict predicted from the `codesign -dv --verbose=4` authority chain and stapled ticket, confirmed by a cached `codesign --verify` seal check: `accepted` or empty, never `rejected`; omitted when empty. Not an assessment |
| `GatekeeperLikelySource` | string | Policy source the signature implies (`Notarized Developer ID`, `Mac App Store`, `Apple System`); omitted when empty |
| `GatekeeperLikelyReason` | string | Why a chain that would be likely accepted is not: `resource seal invalid`, `signature invalid: <reason>`, or `seal not checked: <why>` (unknown, not negative); omitted when empty |
| `GatekeeperMethod` | string | `spctl` when `GatekeeperStatus` is a real verdict, `signature` when only `GatekeeperLikely` / `GatekeeperLikelyReason` is known; omitted when neither |
| `GatekeeperError` | string | Why a requested assessment gave no verdict: `timeout`, `canceled`, `spctl unavailable`, or `no verdict: <reason>`; omitted when empty |
| `CDHash` | string | Main executable's code-directory hash from `codesign`; with the bundle path, keys the Gatekeeper verdict and seal caches (the seal cache also keys on a stat fingerprint of the bundle's files, so an edited resource is checked again); omitted when unsigned |

!!! note "Change in #657"
    Snapshots taken before #657 recorded `HardenedRuntime=false` for apps whose
    codesign flags are a multi-flag list (Chrome, for example). Diffs against
    those snapshots show a one-time `hardened-runtime` change for those whose
    list contains `runtime`; apps whose list has no `runtime` stay false and
    show no change.

## Live + structural fields

| Field | Type | Source |
|---|---|---|
| `Helpers` | *Helpers | Helper apps, XPC services, plugins |
| `LoginItems` | []LoginItem | Attributed launchd plists |
| `RunningProcesses` | []ProcessInfo | Currently-running processes for this bundle |
| `AppStartedAt` | *time.Time | Oldest matching process start time |
| `AppUptimeSeconds` | int64 | Seconds between inspection time and `AppStartedAt` |
| `Storage` | *StorageFootprint | Per-`~/Library`-location size sweep |
| `Dependencies` | *Dependencies | Third-party frameworks, npm packages, jar count |
| `Swift` | *SwiftInspection | Swift runtime libraries, Apple frameworks, app-group signals |
| `PythonApp` | *PythonApp | Python runtime, packaging, package, and native-extension inspection |
| `NetworkEndpoints` | []string | URL hosts (only when `--network` set) |

## Nested types

### NativeModule

```go
type NativeModule struct {
    Name           string   // e.g. "computer_use.node"
    Path           string   // bundle-relative
    PackageName    string   // npm package name when package.json is present
    PackageVersion string   // npm package version when package.json is present
    Language       string   // Rust, Swift, C++, unknown
    Hints          []string // additional context (linked frameworks, etc.)
    RiskHints      []string // security-sensitive capability patterns to review
}
```

### ObjCInspection

```go
type ObjCInspection struct {
    LinkedFrameworks       []string
    PrincipalClass         string
    MainNibFile            string
    MainStoryboardFile     string
    DocumentTypes          []ObjCDocumentType
    URLSchemes             []string
    Services               []string
    AutomationEntitlements []string
    UpdateMechanism        string
}

type ObjCDocumentType struct {
    Name       string
    Role       string
    Extensions []string
}
```

### RustInspection

```go
type RustInspection struct {
    Kind            string   // native, tauri, electron-native-module, embedded, none
    PrimaryBinary   string   // bundle-relative executable inspected for top-level Rust
    PanicStringHits int      // combined Rust panic-site marker hits
    LinkedFrameworks []string // notable Apple/UI frameworks linked by the primary binary
    NativeModules   []string // bundle-relative Rust Electron native modules
    Sidecars        []string // bundle-relative Rust sidecar dylibs
    FollowUps       []string // suggested next diagnostic surfaces
}
```

### Helpers

```go
type Helpers struct {
    HelperApps  []string // basenames without .app
    XPCServices []string // basenames without .xpc
    Plugins     []string // PlugIns/ contents (full filename)
}
```

### LoginItem

```go
type LoginItem struct {
    Path   string // full plist path
    Label  string // launchd Label
    Scope  string // user | system
    Daemon bool   // /Library/LaunchDaemons
}
```

### ProcessInfo

```go
type ProcessInfo struct {
    PID     int
    RSSKiB  int    // resident set size in kibibytes
    Command string // bundle-relative path
}
```

### StorageFootprint

```go
type StorageFootprint struct {
    ApplicationSupport int64
    Caches             int64
    Containers         int64
    GroupContainers    int64
    HTTPStorages       int64
    WebKit             int64
    Logs               int64
    Preferences        int64
    Total              int64
    Paths              []string // locations actually found
}
```

### Dependencies

```go
type Dependencies struct {
    ThirdPartyFrameworks []string // framework basenames, Apple-filtered
    NPMPackages          []string // top-level dirs in app.asar.unpacked
    JavaJars             int      // count of .jar files anywhere in bundle
}
```

## System limits

`spectra system limits --json` and snapshot `system_limits` fields use this
shape:

```go
type SystemLimits struct {
    PTY             ResourceUsage
    Files           ResourceUsage
    FilesPerProc    int
    Procs           ResourceUsage
    ProcsPerUID     ResourceUsage
    CollectedAt     time.Time
    PartialFailures []string
}

type ResourceUsage struct {
    Limit    int
    Current  int
    Pct      float64
    Warn     bool
    Critical bool
}
```

JSON field names are `pty`, `files`, `max_files_per_proc`, `procs`,
`procs_per_uid`, `collected_at`, and `partial_failures`. `Warn` is true above
80%; `Critical` is true above 95%.

### SwiftInspection

```go
type SwiftInspection struct {
    RuntimeLibraries []string // libswift*.dylib basenames
    AppleFrameworks  []string // normalized linked Apple frameworks
    UsesSwiftUI      bool
    UsesAppIntents   bool
    UsesScreenCapture bool
    AppGroups        []string
}
```

### PythonApp

Nested field for Python-backed `.app` bundles. See
[../inspection/python-apps.md](../inspection/python-apps.md).

```go
type PythonApp struct {
    Packaging        string
    RuntimeSource    string
    RuntimePath      string
    Version          string
    ModuleRoots      []string
    Packages         []PythonPackage
    NativeExtensions []PythonNativeExtension
    RiskHints        []string
}
```

## Process classification

`spectra process -json --classify` adds `role`, `runtime`, `app`,
`signing` and `evidence` to each process; see
[../inspection/running-processes.md](../inspection/running-processes.md)
for the values and rules. `signing` (macOS only) is:

```go
type Signing struct {
    Status          string // apple, developer_id, adhoc, unsigned, invalid, unknown
    TeamID          string `json:"team_id,omitempty"`
    HardenedRuntime bool   `json:"hardened_runtime"`
    Validated       bool   `json:"validated"` // a codesign --verify step passed
}
```

`validated` is always present. It is true only for `apple` (passed
`codesign --verify --ignore-resources -R="anchor apple"`) and for
`developer_id` that passed `codesign --verify --strict` (or a plain
`codesign --verify` when `--strict` rejected only Finder metadata); every other
status, and a `developer_id` whose verify could not settle it, is what
`codesign -dv` displays and is false. Clients should draw a signature as
trusted only when `validated` is true.

## Stability

Field names and JSON tag shape are intended to be stable. Adding new
fields is non-breaking; renaming fields should go through a deprecation
window in the implemented local CLI schema.

## See also

- [../detection/overview.md](../detection/overview.md) — how the verdict
  fields are computed
- [../inspection/node-based-apps.md](../inspection/node-based-apps.md) —
  Node/Electron package, native add-on, and URL-host inspection
- [../inspection/metadata.md](../inspection/metadata.md) —
  per-field deep-dives start with bundle metadata
