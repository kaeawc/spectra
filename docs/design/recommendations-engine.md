# Recommendations engine

Spectra has an implemented recommendations engine backed by a built-in Go
rule catalog, CEL/YAML rule files, project-local override files, persisted
issues, and applied-fix history. The built-in catalog is still compiled Go
code; CEL/YAML is the external catalog format for local team rules.

The recommendations engine is what turns Spectra from "DataDog Agent for
Macs" into something genuinely new: **a persistent issue catalog where
declarative rules fire against structured snapshots and produce ranked,
actionable findings with remediation steps.**

Entry points:

```bash
spectra rules
spectra rules --json
spectra rules --snapshot <snapshot-id>
spectra rules --rules rules/*.yml
spectra rules --rules-config spectra.yml
spectra rules --thread-dump-pid <pid>[,<pid>...]
spectra rules validate --rules rules/*.yml
spectra rules list --rules rules/*.yml
spectra rules explain --rules rules/*.yml <rule-id>
spectra issues check
spectra issues check --rules-config spectra.yml
spectra issues check --rules rules/*.yml
spectra issues list [--status open]
spectra issues acknowledge <issue-id>
spectra issues dismiss <issue-id>
spectra issues update --status fixed <issue-id>
```

Daemon methods:

- `rules.check`
- `issues.list`
- `issues.record`
- `issues.update`
- `issues.acknowledge`
- `issues.dismiss`
- `issues.fix.record`
- `issues.fix.list`

## Current shape

Rules are Go values in `internal/rules/`:

```go
type Rule struct {
    ID       string
    Severity Severity
    MatchFn  func(snapshot.Snapshot) []Finding
}
```

`rules.Evaluate(snapshot, rules.V1Catalog())` runs the catalog and returns
sorted findings. CEL/YAML files compile into the same `Rule` shape, so the
engine has one evaluation path regardless of rule source. `spectra rules`
prints findings without persisting them; `spectra issues check` evaluates
rules, persists the snapshot when needed, and upserts findings into the
issue catalog. Both commands load project-local rule overrides from
`./spectra.yml` when present, or from an explicit `--rules-config` path.
Catalog loading goes through a source abstraction: built-in Go rules and
filesystem YAML files are implemented sources, with remote catalogs planned
behind the same interface.

Rules can also be declarative YAML with
[CEL](https://github.com/google/cel-spec) expressions for the matching
predicate:

```yaml
# rules/jvm.yml
- id: jvm-eol-version
  for_each: jvms
  match: item.version_major <= 11
  severity: medium
  subject: "jvm:{{ .item.pid }}"
  message: "JDK {{ .item.jdk_version }} is past public support."
  fix: |
    Recommend upgrading to JDK 21 LTS. Spectra can list installed candidates:
        spectra jdk list

- id: jvm-heap-vs-system
  for_each: jvms
  match: item.max_heap_mb / host.ram_mb > 0.6
  severity: high
  message: "Max heap is more than 60% of system RAM."
  fix: "Reduce -Xmx, or expect OS-level swap thrashing under memory pressure."
```

Supported YAML fields are `id`, `severity`, `for_each`, `match`,
`subject`, `message`, `fix`, and `tags`. `for_each` is optional; host-level
rules omit it. Supported collections today are `apps`, `processes`, `jvms`,
and `toolchains.jdks`. Message, fix, and subject use Go `text/template`
against the CEL activation (`host`, `apps`, `processes`, `jvms`,
`toolchains`, and `item` for per-row rules). The CEL environment includes
helper functions for common rule math: `percent(value, total)`,
`bytesGB(bytes)`, and `semverCompare(a, b)`.

## Why CEL

CEL is the external rule expression language because:

- Declarative — rules can be added without touching Go code.
- Sandboxed — evaluation has no side effects.
- Has a Go implementation maintained by Google.
- Operates on structured data (proto-message-like) — exactly the model
  for `detect.Result`.
- Used in production by Kubernetes admission controllers, GCP IAM,
  Envoy — proven at scale for exactly this pattern.

Alternatives considered:

- **Rules as Go code** — still the built-in catalog path, but every new
  external rule would otherwise be a code change + binary release. Wrong
  incentives for the catalog's growth.
- **A custom DSL** — too much yak-shaving for v1. CEL is good enough.

## Issue lifecycle

```
discovered ─→ open ─→ acknowledged ─→ fixed ─→ closed
                ↘────────────────────────────↗
                           dismissed
```

Issues persist across snapshots. The same finding (e.g. "JDK 11 detected
on host X") seen on Monday and Tuesday is one issue with two
observations, not two separate issues. This is what makes Spectra useful
beyond a single point-in-time check — you can see when something
appeared, when it got fixed, and what was tried.

Schema lives in [storage.md](storage.md) and is implemented in
`internal/store`:

- `issues` — id, rule_id, host_id, first_seen_snapshot_id, last_seen_snapshot_id, status
- `applied_fixes` — id, issue_id, applied_at, applied_by, command, output, exit_code

Findings are matched by `(rule_id, machine_uuid, subject)` while the issue
is `open` or `acknowledged`. Dismissed issues are not reopened by a later
matching finding.

Findings can also come from artifact analysis outside the snapshot engine.
`spectra jvm heap-hprof --leak-suspects --file-issues` files each heap-dump
leak suspect as a `jvm-heap-leak-suspect` issue. The subject is the suspect
class, so the same leak found in a later dump updates the existing issue.
See [JVM inspection](../inspection/jvm.md).

## Rule sources

The V1 catalog ships with the binary. Local CEL/YAML files are loaded with
`--rules`. Project-local `spectra.yml` overrides are implemented for the
merged catalog:

```yaml
rules:
  disabled:
    - app-unsigned
  severity:
    jvm-eol-version: high
    library-storage-footprint: low
```

The supported subset is intentionally small: disable built-in rule IDs and
override emitted severity (`high`, `medium`, `low`, `info`). Unknown rule
IDs produce warnings so team configs do not silently drift.

Future:

- **Remote catalogs** — pull from a URL or git repo (e.g.
  `kaeawc/spectra-rules-jvm`).
- **AI-generated rules** — at the edge: feed the LLM a structured
  snapshot and let it propose new rules to add to the catalog.

## What the engine fires against

Every snapshot run dispatches over enabled rules. Inputs available to a
rule's `match` expression:

```
host.os_version, host.arch, host.ram_mb, host.cpu_cores
app.bundle_id, app.version, app.runtime, app.architectures, app.entitlements,
  app.granted_perms, app.storage.total_bytes, app.helpers, app.frameworks, ...
process.pid, process.rss_kib, process.cpu_pct, process.command
jvm.version, jvm.vendor, jvm.max_heap_mb, jvm.gc_count, jvm.thread_count
jvm.gc.{oc,ou,mc,mu,ec,eu,s0c,s1c,s0u,s1u,ccsc,ccsu,ygc,ygct,fgc,fgct,gct},
  jvm.gc.{old_gen_used_pct, metaspace_used_pct, full_gc_count, full_gc_time_s,
  young_gc_count}
jvm.classes.{loaded, unloaded, loaded_kib, unloaded_kib, class_load_time}
jvm.history.{sample_count, has_trend, rising_old_gen, old_gen_pct_first,
  old_gen_pct_last, fgc_first, fgc_last, heap_mb_first, heap_mb_last}
toolchain.brew_formulae[], toolchain.jdks[], toolchain.node_versions[]
```

`jvm.gc` and `jvm.classes` are `null` when the corresponding `jstat` reading
was not collected; guard with e.g. `jvm.gc != null`. `jvm.history` is always
present (zero-valued when there are no samples), so `jvm.history.rising_old_gen`
is null-safe; require real trend data with `jvm.history.sample_count > 0`.

Baseline-diff inputs (`diff.added_apps[]`, `diff.removed_apps[]`,
`diff.changed_versions[]`) are **not** part of the single-snapshot projection
`SnapshotActivation` produces — a single snapshot carries no baseline to diff
against. Change-based rules require the diff-aware evaluation path, which is
future work; they are intentionally absent from the projection today.

The current Go catalog can inspect the complete `snapshot.Snapshot`
structure. The data model in [storage.md](storage.md) is the source of
truth for what is persisted.

## V1 catalog

Implemented rules:

- `jvm-eol-version`
- `jvm-heap-vs-system`
- `jvm-gc-pressure`
- `jvm-gc-log-pressure`
- `jvm-metaspace-pressure`
- `jvm-oom-dump-disabled`
- `jvm-gc-logging-disabled`
- `jvm-rss-exceeds-heap`
- `jvm-native-memory-growth` (history-based: one finding per Native Memory
  Tracking category whose committed size grows monotonically; see below)
- `jvm-gc-algorithm`
- `jvm-oom-detected`
- `jvm-heap-dump-found`
- `jvm-deadlock` (targeted: only JVMs named via `--thread-dump-pid`, MCP
  `diagnose thread_dump_pids`, or MCP `triage pid=<jvm>` are thread-dumped)
- `build-daemon-jdk-gone` (a running Gradle or Kotlin daemon whose `java.home`
  or executable no longer exists; fix is to let it idle out or stop that PID,
  never `gradle --stop`)
- `build-daemon-jdk-mismatch` (a running Gradle or Kotlin daemon whose JDK
  differs from the project's configuration, read from the daemon's working
  directory up to the first `settings.gradle(.kts)`: medium when
  `org.gradle.java.home` (user then project `gradle.properties`),
  `.java-version`, `.tool-versions` or `.sdkmanrc` pins another JDK, in that
  precedence order; low ("usually fine") when only a `build.gradle(.kts)`,
  settings or `buildSrc`/`build-logic` toolchain block
  (`JavaLanguageVersion.of(N)`, `jvmToolchain(N)`, `JavaVersion.VERSION_N`
  inside `toolchain {}`) names another major. Evidence cites file and line;
  scans are bounded in depth and file size; fix is to stop that PID, never
  `gradle --stop`)
- `jdk-major-version-drift`
- `java-home-mismatch`
- `library-storage-footprint` (low: regenerable `~/Library` areas over
  threshold — Xcode DerivedData ≥ 10 GiB, CoreSimulator ≥ 20 GiB, iOS
  DeviceSupport ≥ 10 GiB, `~/Library/Caches` ≥ 10 GiB. Names each offender
  with its size and when the footprint was measured, since `spectra rules`
  accepts a cached footprint up to 24 h old; fix points to
  `spectra storage cache-triage` and the per-area safe cleanup. A large
  `~/Library` alone no longer fires)
- `app-no-hardened-runtime`
- `app-unsigned`
- `app-debuggable-posture`
- `electron-chromium-eol`
- `login-item-dangling`
- `brew-deprecated-formula`
- `brew-stale-pinned`
- `path-shadows-active-runtime`
- `permission-mismatch`
- `sparse-file-inflation`
- `app-gatekeeper-rejected` (needs a real assessment: `spectra rules --assess-gatekeeper`; the default signature inference never fires it)
- `app-many-trackers`
- `fd-pressure`
- `process-memory-hog`
- `network.proxy_configured`
- `network.hosts_override`

### `jvm-native-memory-growth`

Fires per JVM and per NMT category when committed memory keeps climbing across
the stored JVM sample history. It only has data for JVMs started with
`-XX:NativeMemoryTracking=summary|detail`; Spectra never enables NMT itself,
and a JVM with NMT off simply has no samples, so the rule stays quiet.

When history is sampled (`spectra rules`, MCP rules evaluation, or the opt-in daemon JVM history sampler), one cost-bounded (5 s, child killed on timeout) `jcmd <pid> VM.native_memory
summary` call is made per NMT-enabled JVM; ordinary inspect and snapshot collection never makes it. The per-category committed KiB are stored with the sample
(`jvm_nmt_samples`, keyed like `jvm_samples`, so a reused PID never inherits an
earlier process's history). Default thresholds, all of which must hold for the
category's series:

- at least 4 samples spanning at least 15 minutes;
- committed growth (first to last sample) of at least 64 MiB and at least 25%;
- monotonic within noise: no single step may drop by more than 10% of the
  total growth;
- `Java Heap` is never evaluated (heap sizing is the GC rules' job);
- `Class`, `Code`, and `Compiler` grow legitimately during warmup, so they are
  only evaluated on samples taken after the process is 30 minutes old (using
  the sample's process start time; an unknown start time suppresses them).

The finding names the category, growth, and duration, and points at
`spectra jvm nmt baseline <pid>` followed by `spectra jvm nmt diff <pid>` to
attribute the growth to call sites. Thresholds live in `NMTGrowthConfig`
(`DefaultNMTGrowthConfig`) in `internal/rules/nmt_growth.go`.

The rule needs history spanning at least the minimum window; a single run, or
runs that are too close together, will not fire it. History accrues from
repeated `spectra rules` or MCP `evaluateRules` runs, or in the background when
the daemon's JVM history sampler is enabled (`jvm_history.enabled` in
`watch.yml`, off by default; see [local daemon](../operations/daemon.md)).
Heap trend rules read the same stored samples.

## Out of scope for v1

- **Auto-fix application.** The engine recommends; the user applies.
  Auto-fixing system state from a diagnostic tool is a trust ask we're
  not ready to make.
- **Rule conflict resolution / priority systems.** Rules fire
  independently; we'll deal with conflicts when we see them.
- **Multi-host rules** that fire on tailnet-wide patterns (e.g. "this
  team has version drift across machines"). V2.
- **Remote CEL/YAML catalogs.** Filesystem CEL/YAML catalogs are implemented;
  URL/git-backed catalogs remain future work.
