# Mobile core API

`crates/mobile-core` (package `kae-spectra-mobile-core`, library `spectra_mobile_core`) is the
single boundary the Spectra Mobile shells call: the Android app and its `VpnService`, the iOS app
and its packet tunnel network extension. Packets and app metadata go in; classified flows,
tracker findings and reports come out.

This page is the API the UniFFI Kotlin and Swift bindings are generated from
([Bindings](#bindings)); the owner's decisions on it are under
[Decisions (2026-12-06)](#decisions-2026-12-06). The export is behind the crate's `ffi`
feature, so the Rust API and every other build are unchanged without it.

## Boundaries

- **No subprocesses, no clock, no environment.** Every timestamp is the shell's, in
  microseconds since the Unix epoch. The crate never reads the time itself; with `persist`, the
  store crate (opened with its default options) uses its own system clock and UUID generator for
  its row bookkeeping.
- **Filesystem only at the store path.** With the `persist` feature, the SQLite store opens at
  `EngineConfig.store_path`, through `kae-spectra-store` (which creates the parent directory,
  mode 0700). Nothing else touches the filesystem. Without `persist`, a store path is refused.
- **No `unsafe` written here.** The workspace forbids it outside `kae-spectra-sys`, which this
  crate does not use directly, and the lint stays on with `ffi`. The `extern "C"` scaffolding
  the bindings call is expanded from UniFFI's macros (`uniffi::setup_scaffolding!`,
  `#[uniffi::export]` and the derives) and its runtime (`uniffi_core`); the `unsafe_code` lint
  does not fire on code an external macro generates, so no allowance is needed.
- **Bounded memory.** The flow table, the DNS name cache, the ClientHello reassembly buffers, the
  tracker lookup cache (4096 hostnames) and the developer capture ring are all bounded.
  Aggregates of finished flows are not: they keep one entry per distinct app uid (plus one for
  unattributed traffic), each holding at most one contact per tracker, so their retention grows
  with the number of distinct uids the shell attributes over the engine's life.

## UniFFI shape

- One object: `Engine`. Every method takes `&self`; state sits behind one mutex, so a binding
  can share one handle across threads. `persist` also holds a second mutex from building the
  report through the save, so saves commit in order; the state mutex is released before the
  database write, so ingest never waits on the disk.
- Owned records and flat enums only: no lifetimes, generics, `usize`, `IpAddr` or maps at the
  boundary. Addresses are strings; sizes are `u32`/`u64`; per-category counts are a list of
  records.
- One error enum, `MobileError`.
- `Engine::with_store_options` takes the store crate's clock and id seams for Rust tests; it is
  not for the binding.
- With `ffi`, `Engine` is a `uniffi::Object` (the bindings hold it in an `Arc`), the records
  and enums derive `uniffi::Record` and `uniffi::Enum`, and `MobileError` is a flat
  `uniffi::Error`: each variant is its own exception case carrying the `Display` text
  (`MobileException.InvalidConfig` in Kotlin, `MobileError.InvalidConfig` in Swift).
  `EngineConfig`'s fields carry its defaults (`uniffi(default)`, held equal to
  `EngineConfig::default` by a test), so `EngineConfig()` works in both languages.
- `persist`, `stored_issues` and `stored_reports` are exported only by builds with `persist`, and
  `export_pcap` only by builds with `tier-developer`: the flow-only Swift module has no store calls.

## Types

| Type | Kind | Fields / variants |
| --- | --- | --- |
| `EngineConfig` | record | `max_flows: u32` (4096), `max_names: u32` (4096), `max_hello_bytes: u32` (8192), `idle_timeout_micros: u64` (120 s), `store_path: Option<String>` (none), `device_id: String`, `capture_max_bytes: u64` (0, off), `keep_snapshots: Option<u32>` (none, keep all) |
| `AppMetadata` | record | `uid: u32`, `app_id: String` (package name or bundle id), `label: String`, `declared_permissions: Vec<String>`, `declared_hosts: Vec<DeclaredHost>` |
| `DeclaredHost` | record | `host: String`, `include_subdomains: bool`, `cleartext_allowed: bool` |
| `FlowKeyRecord` | record | `protocol: u8`, `local_addr: String`, `local_port: u16`, `remote_addr: String`, `remote_port: u16` |
| `FlowRecord` | record | `protocol`, `initiator_addr`, `initiator_port`, `responder_addr`, `responder_port`, `packets_sent`, `bytes_sent`, `packets_received`, `bytes_received`, `first_seen_micros`, `last_seen_micros`, `display_name: Option<String>`, `name_source: NameSource`, `dns_name`, `sni`, `alpn: Vec<String>`, `ja4: Option<String>`, `ech: bool`, `app_uid: Option<u32>`, `app_id: Option<String>`, `trackers: Vec<TrackerRef>` |
| `NameSource` | enum | `Unknown`, `Dns`, `Sni`, `EchIpOnly` |
| `TrackerRef` | record | `id: u32` (Exodus id), `name`, `categories: Vec<String>` |
| `Finding` | record | `rule_id` (`mobile-tracker-contact` or `mobile-tracker-without-permission`), `severity: Severity`, `app_uid`, `app_id`, `tracker: TrackerRef`, `hosts: Vec<String>` (at most 16), `flows`, `bytes_sent`, `bytes_received`, `first_seen_micros`, `last_seen_micros`, `message` |
| `Severity` | enum | `Info`, `Warning` |
| `AppSummary` | record | `app_uid`, `app_id`, `label`, `flows`, `bytes_sent`, `bytes_received`, `trackers` (distinct), `categories: Vec<CategoryCount>`, `declared_permissions: Vec<String>`, `declared_hosts: Vec<DeclaredHost>` |
| `CategoryCount` | record | `category`, `trackers` |
| `Stats` | record | `packets`, `decode_errors`, `fragments`, `flows_active`, `flows_created`, `flows_evicted`, `flows_expired`, `dns_responses`, `tls_client_hellos`, `quic_client_hellos` |
| `IntelInfo` | record | `dataset_version`, `attribution` (the ODbL attribution to show with tracker results), `load_error: Option<String>` (why the embedded dataset did not load, a build defect; `None` when it did. Then no tracker is attributed and `Capabilities.trackers` is `false`) |
| `Report` | record | `generated_at_micros`, `capabilities: Capabilities`, `stats: Stats`, `apps: Vec<AppSummary>`, `findings: Vec<Finding>`, `intel: Option<IntelInfo>` |
| `StoredIssue` | record | `id` (the store's issue id), `rule_id`, `severity: Severity`, `app_uid: Option<u32>` (`None`: unattributed), `tracker` (the tracker's name), `message`, `acknowledged: bool`, `first_seen_micros`, `last_seen_micros` (the `now_micros` of the first and the latest persist that found it) |
| `Capabilities` | record | `tier: Tier`, `trackers: bool`, `persistence: bool`, `packet_capture: bool` |
| `Tier` | enum | `Store`, `Direct`, `Developer` |
| `MobileError` | error enum | `InvalidAddress(String)`, `InvalidConfig(String)`, `InvalidTimestamp(String)`, `NotCompiled(String)`, `Store(String)`, `Serialize(String)` |

"Sent" is from the flow's initiator (the app, for an outbound connection); "received" is from
the responder. `display_name` is the SNI, else the name DNS answered for the address; under
Encrypted Client Hello the flow is `EchIpOnly` and the display name falls back to the DNS name
or the outer SNI.

### Declared permissions and hosts

`AppMetadata.declared_permissions` is every permission the app declares: Android manifest
permission names (`android.permission.ACCESS_FINE_LOCATION`) or iOS `Info.plist`
usage-description keys (`NSLocationWhenInUseUsageDescription`). An empty list means the app
declares none. `AppMetadata.declared_hosts` is what the app's network policy names: Android
network security config `<domain>` entries (`includeSubdomains`, `cleartextTrafficPermitted`) or
iOS App Transport Security exception domains (`NSIncludesSubdomains`,
`NSExceptionAllowsInsecureHTTPLoads`). The engine keeps both sorted and deduplicated (hosts compare as whole entries: the same host with different flags stays as two entries) and copies
them into the app's `AppSummary` (empty for an app without metadata and for unattributed
traffic).

The permissions feed one finding. A contact with a tracker in the Exodus `Location` category,
from an app whose metadata declares none of `android.permission.ACCESS_FINE_LOCATION`,
`android.permission.ACCESS_COARSE_LOCATION`, `NSLocationWhenInUseUsageDescription`,
`NSLocationAlwaysAndWhenInUseUsageDescription` or the deprecated `NSLocationAlwaysUsageDescription` (`LOCATION_PERMISSIONS`), adds a
`mobile-tracker-without-permission` finding, always a warning, right after that contact's
`mobile-tracker-contact` finding and with the same tracker, hosts and totals. An app without
metadata gets none: its permissions are unknown, not undeclared. In the store it is its own
issue (same subject, its own rule id). The declared hosts are carried, not yet judged.

## Functions

| Call | Returns | Notes |
| --- | --- | --- |
| `Engine::new(config)` | `Result<Engine, MobileError>` | Refuses a store path without `persist`, a capture without `tier-developer`, `max_flows == 0`, `keep_snapshots == Some(0)`; opens the store when a path is given. |
| `engine.capabilities()` | `Capabilities` | What this build compiled in, so the UI can hide what it cannot ask for. |
| `engine.ingest_packet(packet: Vec<u8>, timestamp_micros: u64, app_uid: Option<u32>)` | `bool` | One raw IP packet. `false`: it did not decode (counted in `Stats.decode_errors`). The first packet carrying a uid attributes the flow. |
| `engine.set_app_metadata(meta)` | — | Adds or replaces an app; applies to flows already seen. Sorts and deduplicates its declared permissions and hosts. |
| `engine.attribute_flow(key, app_uid)` | `Result<bool, MobileError>` | Attributes a live flow after the fact, in either direction; replaces an earlier attribution. `false`: no such live flow. |
| `engine.flows()` | `Vec<FlowRecord>` | Live flows, oldest first. |
| `engine.expire(now_micros)` | `Vec<FlowRecord>` | Finishes flows idle at least `idle_timeout_micros`; their totals stay in findings and reports. |
| `engine.findings()` | `Vec<Finding>` | Tracker contacts per app over every flow seen (live and finished): attributed apps by uid, then unattributed traffic; by tracker id within an app, each contact followed by its `mobile-tracker-without-permission` finding when it has one. Empty without `intel`. |
| `engine.report(now_micros)` | `Report` | The summary; `now_micros` only stamps it. |
| `engine.report_json(now_micros)` | `Result<String, MobileError>` | The report as JSON, fields in the order above. |
| `engine.persist(now_micros)` | `Result<Vec<String>, MobileError>` | `persist` only. Writes the report as a `mobile` snapshot for `device_id` (registered apps as its apps) and reconciles the findings with the store's issues (subject `uid:<uid>/<tracker>` or `unattributed/<tracker>`, stable once the app's metadata arrives; the message of an open or acknowledged issue is refreshed on each persist, so one opened before the metadata arrived takes the app id once it is known), in one transaction, with the store's clock set to `now_micros` (issue timestamps agree with the report's; the store keeps whole seconds); returns the touched issue ids. Snapshot app rows are keyed `mobile:uid:<uid>`. Calls are serialized; a `now_micros` not after the last successful persist, or one at which this device's `mobile` snapshot is already stored (for example after a reopen), is refused with `InvalidTimestamp` before any write. With `keep_snapshots: Some(n)`, it then deletes this device's `mobile` snapshots beyond the newest `n` (other kinds and devices untouched); a failure there returns `Store` after the snapshot was saved, and the next persist prunes again. |
| `engine.stored_issues()` | `Result<Vec<StoredIssue>, MobileError>` | `persist` only. This device's open and acknowledged issues from every earlier persist, this engine's or one before a restart, newest-updated first (at most 500 of each status). Dismissed, fixed and closed issues, and issues of other rules sharing the store, are left out. `InvalidConfig` without a store path. |
| `engine.stored_reports(since_micros, until_micros)` | `Result<Vec<Report>, MobileError>` | `persist` only. This device's persisted reports whose `generated_at_micros` is in `since_micros..=until_micros`, oldest first; snapshots pruned by `keep_snapshots` are gone. The range is read from the snapshot ids, so only the reports in it are loaded. `Serialize` when a stored report no longer reads; `InvalidConfig` without a store path. |
| `engine.export_pcap()` | `Result<Vec<u8>, MobileError>` | `tier-developer` only. The capture ring as a pcap (LINKTYPE_RAW, microseconds). `InvalidTimestamp` when a held packet is past pcap's 32-bit seconds (2106). |

## Features and tiers

Tier features are named by distribution channel. Each is a superset of the one before it; with
none enabled the engine behaves as `tier-store`. `Tier::compiled()` is the highest enabled.

| Feature | Adds |
| --- | --- |
| `tier-store` | Flow metadata, names, ALPN/JA4/ECH, attribution, findings, reports. No payload is kept. |
| `tier-direct` | Nothing yet (decision 1). |
| `tier-developer` | `EngineConfig.capture_max_bytes` and `Engine::export_pcap`: a ring of raw packets, payload included. A store or direct build compiles this code out; a config asking for it is refused with `NotCompiled`. |
| `intel` | Tracker attribution from the embedded Exodus list (`kae-spectra-intel`), findings, `Report.intel`. |
| `persist` | `EngineConfig.store_path` and `Engine::persist` (`kae-spectra-store` without its `db` connectors). |
| `full` | `intel` + `persist`. |

| Build | Features | Used by |
| --- | --- | --- |
| Shipping app (default) | `tier-store`, `full` | Play Store / App Store app |
| Direct | `--no-default-features --features tier-direct,full` | Sideloaded APK, alternative marketplaces |
| Developer | `--no-default-features --features tier-developer,full` | Internal and debug builds |
| Flow-only | `--no-default-features --features tier-store` | iOS network extension library |

The flow-only surface is the absence of `full`, not a feature of its own: Cargo features are
additive, so a `flow-only` feature could not remove `intel` once anything else enabled it.

The store-mobile job in `.github/workflows/rust.yml` checks the four builds for
`aarch64-linux-android`, and the `store-mobile (aarch64-apple-ios)` step of `ci.yml`'s macOS
`test` job checks them for `aarch64-apple-ios`.

### Flow-only memory

The iOS packet tunnel extension is held to a small memory limit (about 50 MB). The tracker
dataset is the largest piece the flow-only build leaves out:

- The embedded Exodus list (`crates/intel/data/exodus-trackers.json`) is about 99 KB of JSON in
  the binary.
- Loading it (parsed trackers plus the compiled signature regex sets, built on first lookup)
  raised peak memory footprint by about 9.3 MB on an Apple silicon Mac (a release binary: 1.3 MB
  baseline, 10.6 MB after loading and four lookups; `/usr/bin/time -l`).
- The store pulls in SQLite and the snapshot model; the flow-only build has neither.

The flow table itself is bounded by `max_flows`, `max_names` and `max_hello_bytes`.

## What each shell calls, when

**Start.** Create one `Engine` with the config for the build (`store_path` inside the app's own
container, `device_id` the install id). Call `capabilities()` to decide which screens to show.

**Apps.** Android: on start and on package changes, `set_app_metadata` for each installed app
(`uid` from `ApplicationInfo.uid`). iOS: the shell assigns a number per signing identifier and
registers it the same way.

**Packets.** For every packet read from the tun interface, `ingest_packet(bytes, now, uid)`.
Android: when the uid is known up front, pass it; otherwise pass `None` and, once
`ConnectivityManager.getConnectionOwnerUid` answers for the connection, call
`attribute_flow(key, uid)`. iOS packet tunnel: no per-packet owner, so `None`; an app proxy
provider can call `attribute_flow` from its flow metadata.

**Housekeeping.** On a timer (every few seconds), `expire(now)`; the returned records are the
finished flows, for a history list.

**UI.** `flows()` for the live list, `findings()` for the tracker view, `report(now)` (or
`report_json`) for the summary and for export.

**Saving.** In the full app, `persist(now)` when the app goes to the background and on a slow
timer, with `keep_snapshots` set so the store does not grow without bound.

**Launch.** A new engine starts with no traffic, so `findings()` is empty until packets arrive.
The app shows `stored_issues()` for what earlier runs found and `stored_reports(since, until)`
for history, then the live `findings()` as they come.

## Persistence and pruning

`persist` reuses the desktop tables: one `snapshots` row of kind `mobile` per call (id
`mobile-<device_id>-<generated_at_micros>`, the report JSON as its `snapshot_json`), one
`snapshot_apps` row per registered app, and the `issues` table. `EngineConfig.keep_snapshots`
bounds the snapshots: after each successful save, `Db::prune_snapshots_of_kind(device_id,
"mobile", n)` deletes this device's `mobile` snapshots beyond the newest `n` (by `taken_at`, then
id) with their child rows, in one transaction, never deleting the snapshot `persist` just saved
(passed as the kept id, which counts as one of the `n`). A clock that went backwards, then an
engine restart (which forgets the last timestamp), can save a snapshot older than `n` stored
ones: it stays, with the newest `n - 1` others, so the total is still `n`. `None` keeps every
snapshot.

Issues are not pruned. Their `first_seen_snapshot_id` and `last_seen_snapshot_id` are plain text
with no foreign key, and listing issues does not join snapshots, so an issue whose snapshots were
pruned still reads; its ids simply name snapshots that are gone. Every issue the latest report
found points at the snapshot just saved, which pruning always keeps.

**Developer builds.** `export_pcap()` from a debug menu, shared through the platform share sheet.

## Rules engine

`kae-spectra-rules` checks for `aarch64-apple-ios`. Its Android check fails locally only because
this machine's NDK is incomplete (`ring`'s C build). It was not used: the rules crate evaluates the
desktop snapshot model (CEL, YAML rule files, `kae-spectra-host`, `-jvm` and `-macos` collectors),
and its only mobile-relevant piece, `tracker_facts`, is a thin wrapper over
`spectra_intel::Dataset::summarize`. The mobile core computes the same tracker facts from
`kae-spectra-intel` directly, as the `mobile-tracker-contact` finding, and leaves CEL and the YAML
parser out of the phone binary.

## Bindings

`make mobile-bindings` (`scripts/mobile-bindings.sh`) builds both platforms into
`target/mobile/`; `make mobile-bindings-ios` and `make mobile-bindings-android` build one. The
bindings come from UniFFI's library mode: the script builds the host library with `ffi`, and
`crates/mobile-bindgen` (UniFFI's `uniffi-bindgen` CLI at the workspace's `uniffi` version, build
tooling that is never shipped) reads the metadata the export macros compiled in. The library
itself depends only on UniFFI's runtime and macros. Binding names are in
`crates/mobile-core/uniffi.toml`; `scripts/mobile/uniffi-flow.toml` renames the flow-only Swift
module.

The script resolves cargo's target directory from `cargo metadata`, so `CARGO_TARGET_DIR` and
`build.target-dir` apply to the build outputs; the bindings still land in the repository's
`target/mobile/`.

`persist` (and the pruning that follows it), `stored_issues` and `stored_reports` run SQLite
synchronously on the calling thread, so the apps must call them off the main thread (a
background queue on iOS, a non-main dispatcher on Android).

| Artifact | Built from | For |
| --- | --- | --- |
| `ios/SpectraMobileCore.xcframework` | default features + `ffi` | The iOS app |
| `ios/swift/SpectraMobileCore.swift` | the same | Compiled into the app target |
| `ios/SpectraMobileFlow.xcframework` | `--no-default-features --features tier-store,ffi`, `--profile mobile` | The packet tunnel network extension |
| `ios/swift/SpectraMobileFlow.swift` | the same | Compiled into the extension target |
| `android/SpectraMobileCore.aar` | default features + `ffi` | The Android app |
| `android/kotlin/uniffi/spectra_mobile_core/spectra_mobile_core.kt` | the same | Compiled into the app module |

**iOS.** `SpectraMobileFlow` is built with the workspace's `mobile` profile (`lto = true`,
`codegen-units = 1`, `opt-level = "z"`, `strip`): it goes into the network extension, whose
memory limit is about 50 MiB. `SpectraMobileCore` stays on `--release`. Each XCFramework holds a
static library with two slices: device (`aarch64-apple-ios`)
and simulator (`aarch64-apple-ios-sim` and `x86_64-apple-ios` in one fat library), and the C
header and module map of its FFI module (`SpectraMobileCoreFFI`, `SpectraMobileFlowFFI`) under
`Headers/<module>/`. Add the XCFramework to the target and the matching Swift file to its
sources; the Swift file imports the FFI module. The app links `SpectraMobileCore` and the
extension `SpectraMobileFlow`, never both in one target (they export the same C symbols). Needs
macOS with Xcode and the three Rust targets (`rustup target add aarch64-apple-ios
aarch64-apple-ios-sim x86_64-apple-ios`). The script typechecks each Swift file for the
simulator, and compiles `scripts/mobile/smoke.swift` with the full core's Swift against a macOS
host build and runs it, so the generated code crosses the real FFI on every build.

**Android.** The `.aar` holds `jni/<abi>/libspectra_mobile_core.so` for `arm64-v8a`,
`armeabi-v7a`, `x86_64` and `x86` (built by [cargo-ndk](https://github.com/bbqsrc/cargo-ndk),
minimum API level 24, `ANDROID_PLATFORM` to change it), an `AndroidManifest.xml` and an empty
`classes.jar`: it is assembled with `zip`, not Gradle, and carries no compiled classes. The app
module compiles the Kotlin file (package `uniffi.spectra_mobile_core`) itself and adds UniFFI's
Kotlin runtime dependency, JNA, as its Android artifact:

```kotlin
dependencies {
    implementation(files("libs/SpectraMobileCore.aar"))
    implementation("net.java.dev.jna:jna:5.17.0@aar")
}
```

Needs `cargo install cargo-ndk --locked`, `ANDROID_NDK_HOME` pointing at a complete NDK and the
four Rust targets (`aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
i686-linux-android`). R8/ProGuard must keep JNA and the bindings' classes
(`-keep class com.sun.jna.** { *; }`, `-keep class uniffi.spectra_mobile_core.** { *; }`).

**CI.** On every pull request the mobile scope covers, the script runs as `ios` in a step of
`ci.yml`'s macOS `test` job and as `android` in the `mobile-bindings` job of
`.github/workflows/rust.yml` (Linux, with the runner image's NDK); they upload `target/mobile/<platform>` as the `spectra-mobile-ios` and `spectra-mobile-android`
workflow artifacts, kept for 14 days. The app repositories pin a prerelease instead.

### Prereleases

`.github/workflows/mobile-prerelease.yml` publishes the bindings as a GitHub prerelease tagged
`mobile-core-v<X.Y.Z>-dev.<N>` at the dispatched commit. It runs only when dispatched by hand,
never on a push or a merge, and only its publish job can write to the repository. It is always a
prerelease and never marked latest; a stable `mobile-core` tag needs the owner's yes each time
and is not made by this workflow.

To publish one, run it from the Actions tab (Mobile prerelease, Run workflow, pick the branch,
normally `main`) or with `gh workflow run mobile-prerelease.yml --ref main`. `X.Y.Z` is the
workspace version of `kae-spectra-mobile-core`. `N` is the `n` input, or one past the highest
existing `dev.<N>` of that version when `n` is blank (`dev.1` for the first). A tag that already
exists fails the run before anything is built. The run builds iOS on one macOS runner and Android
on Linux with `scripts/mobile-bindings.sh`, then creates the tag and the prerelease with these
assets (`scripts/mobile-prerelease.sh` does each step; `scripts/test-mobile-prerelease.sh`
tests the tag choice, the sums and the notes):

| Asset | What it is |
| --- | --- |
| `SpectraMobileCore.xcframework.zip`, `SpectraMobileFlow.xcframework.zip` | Each XCFramework zipped with `ditto --keepParent`, the layout a SwiftPM `binaryTarget` reads |
| `SpectraMobileCore.xcframework.zip.checksum`, `SpectraMobileFlow.xcframework.zip.checksum` | Each zip's `swift package compute-checksum`, also listed in the release notes |
| `SpectraMobileCore.swift`, `SpectraMobileFlow.swift` | The Swift bindings |
| `SpectraMobileCore.aar`, `spectra_mobile_core.kt` | The Android library and its Kotlin bindings |
| `SHA256SUMS` | The SHA-256 of every other asset |

An app repository pins one tag and moves to a newer one on purpose. On iOS, the package declares
each XCFramework as a binary target with the release URL and the checksum from the release
notes, and adds the matching Swift file to a target that depends on it:

```swift
.binaryTarget(
    name: "SpectraMobileCore",
    url: "https://github.com/tinkworks/spectra/releases/download/mobile-core-v0.3.0-dev.1/SpectraMobileCore.xcframework.zip",
    checksum: "<SpectraMobileCore.xcframework.zip.checksum>"
),
```

On Android, the build downloads `SpectraMobileCore.aar` and `spectra_mobile_core.kt` for the
pinned tag (checking them against `SHA256SUMS`), puts the `.aar` in `libs/` and the Kotlin file
in the module's sources, and declares JNA as in [Android](#bindings) above:

```sh
tag=mobile-core-v0.3.0-dev.1
gh release download "$tag" --repo tinkworks/spectra \
  --pattern SpectraMobileCore.aar --pattern spectra_mobile_core.kt --pattern SHA256SUMS
grep -E ' (SpectraMobileCore\.aar|spectra_mobile_core\.kt)$' SHA256SUMS | sha256sum -c -
```

## Report JSON schema

`report_json` (and each `mobile` snapshot's stored JSON) is `Report` through plain `serde_json`
(decision 7): snake_case keys in struct field order, `null` for an absent `Option`, `[]` for an
empty list, integers as JSON numbers, enums as snake_case strings.

| Path | Type | Notes |
| --- | --- | --- |
| `generated_at_micros` | integer | The shell's `now_micros`. |
| `capabilities.tier` | string | `store`, `direct` or `developer`. |
| `capabilities.trackers`, `.persistence`, `.packet_capture` | boolean | `trackers` is `false` when the embedded dataset failed to load. |
| `intel.load_error` | string | Present only when the dataset failed to load; omitted otherwise. |
| `stats.packets`, `.decode_errors`, `.fragments`, `.flows_active`, `.flows_created`, `.flows_evicted`, `.flows_expired`, `.dns_responses`, `.tls_client_hellos`, `.quic_client_hellos` | integer | Since the engine was created. |
| `apps[]` | array of object | Attributed apps by uid, then unattributed traffic. |
| `apps[].app_uid` | integer or null | `null`: unattributed traffic. |
| `apps[].app_id`, `apps[].label` | string or null | `null` without metadata. |
| `apps[].flows`, `.bytes_sent`, `.bytes_received`, `.trackers` | integer | |
| `apps[].categories[]` | array of object | `{"category": string, "trackers": integer}`, by category. |
| `apps[].declared_permissions` | array of string | Sorted; `[]` without metadata. |
| `apps[].declared_hosts[]` | array of object | `{"host": string, "include_subdomains": boolean, "cleartext_allowed": boolean}`, sorted; `[]` without metadata. |
| `findings[]` | array of object | In `findings()` order. |
| `findings[].rule_id` | string | `mobile-tracker-contact` or `mobile-tracker-without-permission`. |
| `findings[].severity` | string | `info` or `warning`. |
| `findings[].app_uid` | integer or null | |
| `findings[].app_id` | string or null | |
| `findings[].tracker` | object | `{"id": integer, "name": string, "categories": [string]}`. |
| `findings[].hosts` | array of string | Sorted, at most 16. |
| `findings[].flows`, `.bytes_sent`, `.bytes_received`, `.first_seen_micros`, `.last_seen_micros` | integer | |
| `findings[].message` | string | |
| `intel` | object or null | `{"dataset_version": string, "attribution": string}`; `null` without `intel`. |

## Decisions (2026-12-06)

The owner's answers to the open questions this page used to list (recorded on #1172):

1. **Tier contents.** `tier-direct` adds nothing yet. What it adds is decided when the
   Shizuku/ADB bridge is built.
2. **Payload in developer builds.** The developer capture keeps whole packets. It stays in
   developer builds only, and off unless a capture size (`capture_max_bytes`) is set.
3. **App metadata.** `AppMetadata` has declared permissions and declared hosts
   ([above](#declared-permissions-and-hosts)), added before the bindings are generated.
4. **Severity.** Tracker contacts in Advertisement, Identification, Location or Profiling are
   warnings; Analytics, Crash reporting and uncategorised trackers are information.
5. **Persistence model.** `persist` reuses the desktop snapshot and issues tables, with a
   keep-last-N snapshot pruning option (`keep_snapshots`,
   [above](#persistence-and-pruning)).
6. **Flow-only packaging.** One crate with features; the flow-only build is
   `--no-default-features --features tier-store`.
7. **Report format.** The report is plain `serde_json` JSON
   ([schema above](#report-json-schema)), not the Go-compatible `gojson` shape.
