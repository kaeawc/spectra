# Cutover gate audit

!!! note "Go removed"
    Step 4 is done: [#818](https://github.com/tinkworks/spectra/issues/818) deleted the Go implementation after the Rust release v0.3.1 was
    smoke-tested on macOS arm64 and Linux amd64. By owner decision there is no frozen Go binary
    and no live Go oracle; `contract/cases` and `contract/known-divergences.json` are the only
    parity record. The Go commands on this page (recording, the shape diff, the cross-wire
    tests) no longer run.

**Status:** measured 2026-11-30 on `work/rust-port` at `5e9c7445`. This is step 1 of the cutover
plan in #818. It measures and reports; it deletes nothing and fixes no parity gap.

Deleting Go removes the oracle: the recorded cases stay, but nothing can record a new one, and
every check that runs a Go binary or Go test code stops. This page says where each of the four
parity layers stands, which open issues still need a recording from the Go build, how the harness
should track the differences that remain, and what the gate looks like once Go is gone. The port
itself is described in [Rust port](rust-port.md).

## Verdict

- **Layer 1, recorded cases:** every one of the 3836 cases is current against the Go build and
  replayed by Rust. One case fails on a Linux box where the tests run as root, in both builds, for
  the same reason; it passes as a normal user.
- **Layer 2, live shape diff:** green on Linux amd64 (here and in CI) and on macOS arm64 (CI). The
  JVM steps never run in CI (the runners have no JDK with `jcmd`); they pass here on JDK 21.
- **Layer 3, outside consumers:** MCP parity is green (Go's full stdio end-to-end test, 17 subtests,
  passes against the Rust server). The "waaagh 64 rows" are not in this repository; waaagh's current contract has 50
  rows, and no workflow here runs them against Rust.
- **Layer 4, cross-wire:** the daemon (6 of 6) and the helper cross-wire are green on Linux and
  macOS. The helper VM suite is Go-only and has never run.
- **Not ready to delete Go:** 25 open issues need a recording from the Go build first, 6 of them
  need a change in Go before they can be recorded, and layers 2 and 4 and the helper VM suite have
  no plan for life without a Go binary. The top blockers are at the end.

## Method

| | |
| --- | --- |
| Linux amd64 | The lane VM: Ubuntu 22.04 container, 4 CPUs, 3 GB RAM, running as root. Go 1.26.6, Rust 1.99.1 (the pinned toolchain), nextest 0.9.152, OpenJDK 21 for the JVM steps. |
| Go and Rust builds | Both from the `5e9c7445` tree. Rust with `--profile ci --locked`. |
| macOS arm64 | Not run here. Taken from the Actions runs of `rust.yml` and `ci.yml` on the same head: the `workflow_dispatch` run `46467501197` (all jobs green) and the Go `ci.yml` run `46467517811`. |
| Issue inventory | `gh issue list --label rust-port --state open`, minus those labelled `on-rust-port` (58 issues besides #818 itself). Each issue's text was read, and each recorder named below was found in the tree. Recorders and inputs come from reading Go and Rust sources; none was run. |

## 1. The four layers

### Layer 1: recorded cases

`contract/cases` holds 3836 cases in 117 kinds (plus `db-sqlite-fixture`, a fixture tree, not a
case).

**Go side** (the staleness check: a recorder fails when its checked-in case no longer matches Go):

| Command | Result |
| --- | --- |
| `go test ./... -run Contract -count=1` | 119 packages `ok`, 1 `FAIL`: `internal/helper` `TestContractHelperCases/net-capture-handles-after-refusals`. In the `-v` run: 854 `PASS` lines (tests and subtests), 2 `FAIL` (the case and its parent), 2 `SKIP`. |
| Same test as an unprivileged user | `ok`. The recorder renames the recording user's uid to `self` in the audit log; as uid 0 it also renames the literal `uid: 0` of a root peer in that case. It is an environment artifact, not drift. Rust has the same artifact (below). |
| `go test -contract-update` over the 13 recorder packages, with every case file's mtime set to 2000-01-01 first | Every one of the 3836 `case.json` files was rewritten, so no case lacks a Go recorder. `git diff` afterwards showed two changed files: the case above and `helper/launchd-unsupported-off-darwin`, which only records on macOS (its test skips on Linux). Both were reverted. |
| Skipped on Linux | `TestInspectJSONContract` (builds a real `.app` bundle, macOS only), `launchd-unsupported-off-darwin`, `TestHostwatchLive`, `TestDarwinSpawnLive`, `TestRunInspectExitsNonZeroOnBadPath`. The macOS `test` job of `ci.yml` is what checks the darwin-only ones. |

**Rust replay** (`cargo nextest run --locked --cargo-profile ci --profile ci --retries 0 --no-fail-fast`):

| Result | Detail |
| --- | --- |
| 3546 tests, 3545 passed, 1 failed | The failure is `kae-spectra-helper contract_tests::helper_matches_go`: `net-capture-handles-after-refusals`, the same case and the same cause as the Go failure (uid 0). Run as `nobody` it passes. |
| Run as `nobody` | `kae-spectra::contract db::*` and `kae-spectra-mcp tools_db` fail because SQLite cannot open the fixture databases in a root-owned checkout. All pass as root. Between the two runs every test passes; each failure traces to the user. |
| Coverage of the cases | The test binaries were run under `strace` and every `expected.stdout` open was collected: all 3836 cases are read by a Rust replay. Every kind directory is named in Rust test code. |
| CI, same head | Linux: 3546 passed, 0 skipped. macOS arm64: 3564 passed, 1 skipped (macOS has 18 more tests; the skipped test's name is not in the log). |

### Layer 2: live CLI shape diff

`spectra-shape-diff` runs both builds on the live host and compares key paths, JSON types and
`null` versus absent; some steps also `cmp` the bytes. The job is `shape-diff` in
`.github/workflows/rust.yml`.

| Where | Result |
| --- | --- |
| Linux amd64, here | I generated a script from the job's `run:` steps and ran it with the Go and Rust binaries: 39 of 39 steps pass (the macOS-only steps and the cross-wire steps excluded; the latter are layer 4). 67 comparisons print `shapes match`. The three JVM steps (`jvm`, JVM memory, JVM agent) pass with OpenJDK 21: 22 comparisons plus the `cmp` loops. With JDK 11 the agent step fails for both builds, because `agent/spectra-agent.jar` is class version 65 (Java 21). |
| Linux amd64, CI (`ubuntu-latest`) | Job green; 67 `shapes match` lines. **The three JVM steps print "no JDK with jcmd on this runner; skipping" and pass without comparing anything.** |
| macOS arm64, CI (`macos-26`) | Job green; 88 `shapes match` lines, including `inspect` of Calculator and TextEdit, `xattr-inspect`, `web`, `services`, `startup`, `updates`, `timemachine`, `logs`. **The same three JVM steps are skipped.** |
| macOS-only step coverage | `crash readiness`, `symbolicate`, `power log`, `vmmap`, `vmregions`, `lsmp`, `malloc-history`, `flamegraph`, `hang`, `spindump` and `uninstall plan` run only on macOS, only in CI. |

### Layer 3: outside consumers

**MCP parity.**

| Check | Result |
| --- | --- |
| Rust replay of the 268 `mcp` cases and the other `crates/mcp` tests | In the 3546 above. |
| Go's `TestStdioEndToEnd` (`cmd/spectra-mcp`) against the Rust `spectra-mcp`, here | All 17 subtests pass. CI runs a filtered subset of 16 (`-run` leaves out the daemon-tools subtest, which the workflow comment says is not ported yet); the full test passes now, so the filter is stale. |
| Same Go test against the Go `spectra-mcp` | All 17 pass. |
| `mcpcheck --live` against Rust | Exit 0; one warning (`file-tool-no-path-confinement` on the `core` tool's `path`). |
| CI | `mcp-stdio-linux` green on `ubuntu-24.04` and `ubuntu-24.04-arm`. **There is no macOS MCP end-to-end run.** |

**"waaagh 64 rows".** I could not find a source for 64. What exists is waaagh's
`skills/orchestrate/spectra-contract.tsv` (waaagh's `dev/spectra-contract.sh` checks it against a
spectra binary): 50 rows over 7 commands, last changed 2026-11-23. Nothing in this repository
(workflows, scripts, docs) runs it; `rust-port.md` only names it as layer 3. I ran the script
against both builds (JDK 21 on `PATH`, since the `jvm` rows start a JVM):

| Build | Result |
| --- | --- |
| Go | 50 rows, 47 pass, 3 fail |
| Rust | 50 rows, 47 pass, 3 fail |

The three failures are identical: `triage-tick.sh .groups[]…` of `orphans --json --root {root}
--min-age 0s` ("`.groups[]` is empty"). The script's idle process is not an orphan in this
container, so this is the environment, not a difference between the builds. If the owner meant a
different 64, I could not find it.

**Desktop fixtures.** The desktop workspace tests ran green in CI on both OSes (`desktop-linux`,
`desktop-macos`); I did not run them here.

### Layer 4: cross-wire and helper VM

| Suite | Result |
| --- | --- |
| Daemon cross-wire, `crates/daemon/tests/crosswire.rs` with `SPECTRA_GO_BIN` and `SPECTRA_RUST_BIN`, `--test-threads=1`, here | 6 of 6 pass (also 6 of 6 in CI on both OSes). `whatswrong.current` was skipped on macOS until #954: `SPECTRA_SAMPLE_BIN` and `SPECTRA_LSMP_BIN` now point both builds at stubs, so only the macOS runner's first run remains to confirm. |
| Helper cross-wire (`go test ./internal/helperclient -run TestCrossWire` against the Rust helper example), here | Pass (also in CI on both OSes). |
| Helper VM suite (`scripts/helper-vm-test.sh`, `internal/helper/launchd_vm_test.go`) | **Not runnable here.** It needs Tart on an Apple silicon Mac and the owner's Developer ID certificate, and the design doc says "scripted, awaiting its first run" (#650 is open). It tests the Go helper; there is no Rust version of it. |

### What macOS arm64 coverage exists

Exists, on one runner image (`macos-26`, a VM):

- the Rust unit and replay tests (3564 pass), clippy and the desktop tests;
- the live shape diff for the macOS commands listed above, and both cross-wire suites;
- the Go `test` job (`ci.yml`, run `46467517811` green), which checks the darwin-only recordings and
  `TestInspectJSONContract` against real macOS tools.

Does not exist:

- the JVM shape diffs on macOS (no JDK on the runner);
- an MCP stdio end-to-end run on macOS;
- anything that needs hardware: IOReport and `power --joules` (traps on a VM, #858), the host-watch
  macOS syscalls (#894), thermal and power sources, Full Disk Access prompts;
- `whatswrong.current` in the cross-wire on the macOS runner (#954's stubs are untested there);
- any macOS other than the runner's, and any Intel Mac;
- the helper VM suite.

One caveat on the CI signal: the `pull_request` run for #832 on this head (`46467517770`) is red in
every Rust job with `failed to parse lock file … package base64 is specified twice`. That run builds
the merge of the branch into `main`, which #832's base is. The `workflow_dispatch` run on the same
head is green, so it is the signal used above.

## 2. Open issues labelled `rust-port` and not `on-rust-port`

58 issues. Classes:

- **NEEDS-GO-ORACLE:** fixing or verifying it needs a case recorded from the Go build, or a change
  to Go first.
- **RUST-ONLY:** can be fixed and tested after Go is gone.
- **RELEASE/OWNER:** publishing and owner decisions.
- **PERF-AFTER-PARITY:** the #843–#852 backend swaps (#862 joins them: it benchmarks against Go).

| Class | Count | Issues |
| --- | --- | --- |
| NEEDS-GO-ORACLE | 25 | #821 #838 #853 #858 #860 #863 #868 #871 #878 #881 #882 #884 #885 #891 #894 #900 #908 #911 #913 #915 #917 #954 #958 #959 #960 |
| RUST-ONLY | 17 | #835 #839 #861 #864 #865 #869 #870 #873 #879 #892 #895 #905 #927 #945 #946 #949 #950 |
| RELEASE/OWNER | 5 | #817 #819 #859 #867 #962 |
| PERF-AFTER-PARITY | 11 | #843 #844 #845 #846 #847 #848 #849 #850 #851 #852 #862 |

### Not NEEDS-GO-ORACLE

| Issue | Class | Note |
| --- | --- | --- |
| #835 shape-diff reports omitempty drift in merged array elements | RUST-ONLY | The tool compares live Go and Rust, so it is moot once Go is gone; do it before step 4 or drop it. |
| #839 `plist::resolve_domain` cleaning; lint for raw `File::open` | RUST-ONLY | Go's `filepath.Join` is the documented target. |
| #861 consolidate Go-compat helpers | RUST-ONLY | Refactor. |
| #864, #865 focused app, window highlight | RUST-ONLY | New features, not parity. |
| #869 bound the desktop classifier cache | RUST-ONLY | |
| #870 one deadline across `whois` tools; 10 s BTM budget | RUST-ONLY | Timing; read the Go source, test with a fake clock. |
| #873 rules templates beyond the subset | RUST-ONLY | The issue says to decide after cutover. |
| #879 helper `.dirty` flag can go stale | RUST-ONLY | Release builds are unaffected. |
| #892 one Go-compatible duration parse | RUST-ONLY | Refactor. |
| #895 port the JVM-history trend-rules test | RUST-ONLY | Port of a Go unit test; the recorder is the source. |
| #905 daemon `timeline.report` and `snapshot.diff` | RUST-ONLY | **Already fixed on this head**: `daemoninventory.rs` registers both, the CLI supplies the collectors, and `daemon-inventory/timeline-*` and `diff-*` cases replay. Ready to close. |
| #927 `Deserialize` on report types | RUST-ONLY | Existing cases are the spec. |
| #945 panicking whatswrong probe prints a Rust panic message | RUST-ONLY | |
| #946 `gojsondecode::time` parses the unescaped string | RUST-ONLY | **Already fixed** by #957 (`gojsondecode.rs` parses the raw text; `daemon-watch/origins-invalid-params` covers it). Optional extra: an uninstall-plan case with an escape (`apply-bad-time-escape`). Ready to close. |
| #949 Go hostwatch drops the newest sample; Rust keeps it | RUST-ONLY | Go's behaviour is the bug. Leave Go alone; if a recorded case pins Go's drop, it goes on the known-divergence list. |
| #950 flaky daemonjvm test on Linux | RUST-ONLY | |
| #817 crates.io publish job, #819 first release | RELEASE/OWNER | Owner's yes on names and version. |
| #859 desktop `cargo deny` and duplicates | RELEASE/OWNER | Duplicates go to the owner before any `bans.skip`. |
| #867 `kae-spectra-jvm` embeds the jar from outside its crate | RELEASE/OWNER | Must land before #819. |
| #962 release tests for the desktop bundle | RELEASE/OWNER | Includes an owner call on stapling. |
| #843–#852 backend swaps, #862 storage walk | PERF-AFTER-PARITY | Each is gated by an owner decision to swap only after byte parity, with the Go build as oracle. After deletion the recorded cases still gate them. #862 asks for a release-build measurement against Go, so take it before step 4. |

### NEEDS-GO-ORACLE: recorder and inputs

"Record" means the case records Go's current behaviour with no Go change. "Go first" means Go has to
change before it can be recorded. Recorders live in `cmd/spectra/contract_*_test.go` and
`internal/*/contract_*_test.go`; add a case with `contracttest.New`, record it with
`-contract-update`, and bump the case-count assertion in the Rust replay (the replays assert exact
counts, e.g. `crates/cli/tests/contract.rs`).

**Go first (6).** Fix Go, re-record, then port. The alternative is to fix only Rust after cutover and
list the case as a known divergence (section 3).

| Issue | Go change | Recorder and inputs |
| --- | --- | --- |
| #838 `--verbose` | A seam to pin `enableVerbose()`'s `time.Now` (`dispatch` overwrites `cliLogger`). | `cmd/spectra/contract_rules_test.go` `TestContractRulesCases`, new `rules/verbose-history-no-home` (template `stored-no-home`, has `expected.stderr`): args `rules --verbose`, `home: ""`, a live blob with one JVM (`attachCLIHistory` returns early without one). Go logs `rules: history unavailable, cannot resolve store path error="$HOME is not defined"`. A second case with `SPECTRA_DEBUG=1`. Rust must route `debug_logger` to the passed `stderr`, print local time with milliseconds, quote like `strconv.Quote` (`\x01`, not `\^A`). |
| #858 power on a VM | Read `kern.hv_vmm_present` before subscribing in `internal/sysinfo/power_ioreport_darwin_arm64.go` and report unsupported. | No contract case: the sampler is injected above the guard, and a VM cannot be recorded. Unit tests only, in both builds, with the sysctl read behind a function variable. The recorded `power/*-darwin-joules-unsupported` cases stay as they are. |
| #871 macOS 26 `malloc_history` text | Match `no stack logs` outside the `stack logging` gate in `internal/mallochistory/mallochistory.go:38`. | `cmd/spectra/contract_nativevm_test.go` `TestContractMallocHistoryCases`: re-record `no-stack-logs-macos26` (stderr becomes the MallocStackLogging hint, as in `logging-disabled`) and add a `-json` variant. Add the phrase to `TestStackLoggingDisabled` in both builds. |
| #881 timeline passes `--end 0001-01-01` | Give `LogSource` an end time of `now` (`internal/timeline/sources.go`, built in `cmd/spectra/timeline.go` and the daemon). | Re-record the eight `timeline/darwin-*` cases (`darwin-text`, `-json`, `-default-window`, `-short-window-text`, `-empty-window-json`, `-empty-window-text`, `-log-fails`, `-history-fails`) with `TestContractTimelineCases` in `contract_history_test.go`; the `log show` arguments change to `--end 2026-11-23 10:00:00`. Rust sets the end the same way (`crates/store/src/timeline.rs:220`). |
| #954 crosswire skips `whatswrong.current` on macOS | Resolve `sample` and `lsmp` through `PATH` first, or honour an env override (`internal/xpcattr/xpcattr.go:264,280`). | Not a case. Change both builds the same way, drop the `cfg!(target_os = "macos")` skip at `crosswire.rs:487`, and run it on the macOS runner with stubs on `PATH`. |
| #958 native MySQL DSN password unredacted | Mask `user:password@` before `tcp(`, `unix(` or `/` in `internal/dbinspect/redact.go:20-26`, and the raw `default:` branch of `discover.go:129-136`. | `cmd/spectra/contract_db_test.go` `TestContractDbCases`, new `{json,text}-discover-env-mysql-dsn` (template `{json,text}-discover-env-query-secrets`): `DATABASE_URL=app:s3cret@tcp(db)/o?parseTime=maybe`, `POSTGRES_URL=app:s3cret@unix(/var/run/mysqld.sock)/o`, `POSTGRES_DSN=app:s3cret@/o`. Plus `mysql-dsn-parse-error`: `db overview --dsn 'app:s3cret@tcp(db)/o?parseTime=maybe'` with no `conn`. Extend `TestRedactDSN` in both builds. Also see #909 and #952 (`on-rust-port`), the same family. |

**Record as-is (15).**

| Issue | Recorder and inputs |
| --- | --- |
| #821 protocol wire decoding | Nothing in this repo's Go decodes `Request` and `Response` (the external `spectra-protocol` v0.3.0 does), so a new recorder: `internal/protocolvectors/wire_test.go` writing `contract/cases/protocol-wire/<name>` (nearest sibling `mcp/fatal-invalid-json`; do not touch the five vendored conformance files). Inputs, one case per bullet: `{"protocol_version":"1","request_id":"a","OPERATION":"inspect","PARAMS":{}}` and a response with `"DATA"`; duplicate `request_id` and duplicate `params` keys; `"params":[1]`, `"error":[]`, an array for the capabilities schema; `"params":{"\ud800":1}` and a lone surrogate in a string field; `json.MarshalIndent` of a request with a nested raw `params`. Rust replay: new `crates/protocol/tests/wire_cases.rs`. |
| #853 Linux CI-runner `load` | The layout the issue asks for is recorded (`load/{json,text}-linux-admit`: `Runner.Worker` with a child under `actions-runner/_work/app/app`). The gap is the hosted-runner layout. `cmd/spectra/contract_load_test.go` `contractLoadLinuxCases`: extend `linuxTree` to write an `exe` link, add `linux-ci-runner-hosted` (json, text): `--sample 0 --root /home/runner/work`, a `Runner.Listener` and a `Runner.Worker` (uid 1001, `exe` under `/home/runner/actions-runner/cached/bin/`), a child with cwd `/home/runner/work/app/app` and a `.git`; one variant where `comm` differs so only the `exe` basename identifies it, one where the child's cwd link is missing. |
| #860 case-insensitive JSON keys | `cmd/spectra/contract_impact_test.go` `TestContractImpactCases`: `data/mixed.json` `[{"PID":1,"Command":"x","Billed_Energy_J":2.0,"INTERRUPT_WAKEUPS":10},{"pid":2,"PID":3,"command":"a","Command":"b"}]`, a duplicate `interrupt_wakeups` pair, and two error files with `pid:"x"` and `command:5` in both orders. `contract_storage_sub_test.go` `TestContractStorageGrowthCases` (`growthFiles`): `snap/dup-case.json` (`user_library_bytes` and `USER_LIBRARY_BYTES`), `snap/err-order.json` in both orders, `snap/type-mounts.json` (`"mounts":5`, which Go rejects). Reuse `crates/base/src/gojsondecode.rs`, not the path the bot comment names. |
| #863 wave-4 edge cases | One case per bullet that Go can produce. `contract_memory_test.go`: `pressure/linux-hex-psi` (`avg10=0x1p-2`, plus `inf` and `nan`), `memory/linux-long-line` (a line over 64 KiB), a partial-sample sibling of `memory/linux-no-memtotal`, and rewriting temp paths before recording so error cases keep stderr. `contract_inspect_test.go`: truncated and bad-magic ELF files next to `json-failures`. `contract_process_test.go`: a non-UTF-8 byte in `comm`. `contract_network_test.go`: a non-UTF-8 process name. `contract_owner_test.go`: `owner/*-lsof-killed`. `contract_du_test.go`: hard links in non-sorted directory order. `contract_devices_test.go`: simctl JSON with wrong types. `contract_power_cases_test.go`: `power --deep` plist, impact decode, thermal spawn error. Not recordable, so document as accepted: `--classify` cancellation, the per-call codesign timeout, the `zoneinfo.zip` fallback. Needs a Go change first: `power --watch` (the loop only ends on SIGINT; it needs a `cancel_at` seam like `fswatch`). The second Ctrl-C of `fswatch` needs a process-level test, not a case. |
| #868 RE2 `--grep` | `cmd/spectra/contract_macos_logs_test.go` `TestContractLogsCases` (template `json-grep`): a local `show(contractLogOutput(extra…), "", 0)` with one extra line `digit ٣ and café`; rows `json-grep-ascii-digit` (`\d`), `-ascii-word` (`caf\w`), `-ascii-space` (U+00A0 with `\s`), `-ascii-boundary` (`\bcaf\b`), `json-grep-quote` (`\Qfault %d\E`, `\Q.\E`). `contract_macos_updates_test.go` `TestContractUpdatesCases` (template `history-grep`): `history-grep-ascii` and `json-grep-quote` with a Unicode digit in an install-log line. The daemon `logs.query` cases cannot take a valid grep (the harness would run a real `log`). The jvm filters already avoid the problem. |
| #878 launchd helper decode errors | `cmd/spectra/contract_startup_system_test.go` `TestContractStartupSystemCases` (template `prepare-null`, `ctHelperRaw`): `prepare-bad-type` (`{"label":7}` expects `helperclient: parse prepare result: json: cannot unmarshal number into Go struct field LaunchdPrepareResult.label of type string`), `change-bad-type` (`{"commands":"x"}`), `change-commands-null` in text and `--json` (Go prints `"commands": null`). Bump the count at `crates/cli/tests/contract.rs:2293`. |
| #882 history gaps | Mostly done: the unmarshal-text cases (`diff/wrong-type-*`, `bisect/wrong-type-skipped-*`) and cancellation (`collect_until`) exist; anomaly order and aggregate order are unspecified in Go and cannot be pinned; empty `Merge` is unreachable from a command. Still open: live operands. New `diff/live-real-capture-text` and `-json` in `TestContractDiffCases` with `collectLiveSnapshot` un-stubbed, reusing the `snapshot create` harness (`ctSnapshotCreateDarwin`, `snapshotBuildHook`); args `diff snap-hist-a live` and `diff --json baseline before-upgrade live`. Replay in `crates/cli/tests/contract_history.rs`. |
| #891 MCP handler gaps | `internal/mcp/contract_apps_test.go`: `snapshot get include_raw` on a blob with no `Services` (`"jobs": null`; every recorded blob sets `[]`), via `ctAppsSnapshotStore`. `contract_state_test.go`: `timemachine-denied-prefs` (the prefs plist as `Denied`; Go says `<path>: needs full disk access`, Rust prints `Permission denied (os error 13)`). The `SPECTRA_IMPACT_WEIGHTS` item is stale: both MCP handlers use the default weights. Timeouts, shared CPU tracker and `O_NOFOLLOW` are not case material. **Recorded:** `mcp/tool-apps-snapshot-nil-jobs` and `mcp/tool-state-timemachine-denied-prefs`; the denial text carries the read's own error, as `plistread.ReadTimeMachinePrefs` returns it. |
| #900 Go regexp syntax errors | `internal/daemonprocinfo/contract_scenarios_test.go` `TestContractDaemonProcinfoHostCases`, case `logs-grep-errors`: append `logs` requests that fail in Go, one per error code: `[[:foo:]]`, `\8`, `\C`, `\Z`, `\xZ`, `\p{Foo}`, `[a-\d]`, `(?i`, `(?z)`, `(?=a)`, `(?<=a)`, `(?!a)`, `(?P<n>a)(?P<n>b)`, 1000+ nested `(`, `((a{100}){100}){100}`. The literal-brace acceptances (`{,5}`, `a{`, `a{x}`) need CLI `logs` cases with a scripted `log`, as in #868. Replay: `crates/daemon/tests/contract_procinfo.rs`. |
| #911 NMT sampling in live rules | Two recorders. (1) A jvm collector case with `-XX:NativeMemoryTracking=summary` in the VM args and a scripted `jcmd VM.native_memory summary` (`internal/jvm/nmt_sample_test.go` is the closest test; it needs a new `contracttest` recorder). (2) `cmd/spectra/contract_rules_test.go`: `rules/live-nmt-growth`, seeding JVM and NMT history through `ctRulesWriteSeed` (extend `ctSnapshotSeed` to write `jvm_nmt_samples`) and a live blob whose JVM carries `nmt_committed_kib`. Seal and TTL caches change speed, not output. **Recorded:** `jvm-collect/{nmt-sampled,nmt-not-requested}` (`internal/jvm/contract_collect_test.go`, replayed by `crates/cli/tests/contract_jvm_collect.rs`) and `rules/live-nmt-growth{,-json}`, `rules/live-nmt-no-history`; the history seed is `ctRulesSeed.JVMSamples`. The Rust build has no seal, toolchain or storage-volume TTL cache; that is speed only and tracked apart. |
| #913 issues DB seeded from Go | Part 1 (post-state dumps, `state.json`) is done. Part 2: `TestContractIssuesCases` in `cmd/spectra/contract_rules_test.go` (via `ctRulesRun`): after `ctRulesWriteSeed` closes the DB, copy the Go-written `~/.spectra/spectra.db` into `c.Dir/seed.db` (checkpoint the WAL first so it is one file; `db-sqlite-fixture` is the precedent). Cases `go-db-update`, `go-db-record-fix`, `go-db-list-json`; Rust copies `seed.db` into scratch instead of calling `snapshot_write_seed`. **Recorded.** |
| #959, #960 `time.Time` decode paths | `contract_storage_sub_test.go` `TestContractStorageGrowthCases`: `snap/esc-z.json` (`"taken_at":"2026-01-01T00:00:00Z"`), `snap/lower-z.json` (`…00z`, Go: `cannot parse "z" as "Z07:00"`), a positive `…T1:00:00,5Z`. `internal/mcp/contract_proto_cases_test.go` `ctProtoArtifactFiles` (template `resources-artifacts`): `heap-24` (`Z`), `heap-25` (`8:30:00,5Z`, Go re-marshals `.5Z`), `heap-26` (lowercase `z`); this re-records `completion-artifacts`. `contract_snapshot_test.go`: a separate seed (not the shared one) with `taken_at":"2026-11-24T9:30:00,5Z"` and a 10-digit fraction, for `snapshot show` and `diff`. `internal/hostwatch/contract_scenarios_test.go` `empty-and-errors`: `watch.samples` with `since` `2026-11-20t09:00:00Z` and `2026-11-20 09:00:00Z` (Go: `invalid params: since must be RFC3339`). `contract_storage_test.go`: `{json,text}-darwin-snapshots-date-strings` with a lowercase `t` and a space in `SnapshotCreationDate`. |
| #885 x509 edge cases | `cmd/spectra/contract_network_diagnose_test.go`: add hosts to `ctNetDiagTLSHosts()` and certificates to `ctNetDiagCerts` (mint once with Go's `crypto/x509`, paste the PEM, never regenerate; fixed clock `contractProcNow`; names under `*.example.test`): an expired root, the issuing CA presented as the leaf, a same-subject different-key intermediate (Go's `possibly because of …` text), name-constraint, pathLen and EKU-nesting intermediates, self-signed P-521, P-224 and ECDSA-SHA512 leaves. `json-sweep` and `text-sweep` pick them up. Certificate parser strictness and the `Z`-only time rules cannot be recorded here (`ctNetDiagParse` fails on a parse error); they need a new kind, `contract/cases/x509-parse/<name>` with DER hex and Go's accept or reject, replayed in `crates/host`, or an accepted divergence. |
| #917 MCP issues, diagnose, db | Items 1–3 are done (SQLite wording is recorded in `mcp/tool-db-sqlite` and `db/sqlite-open-missing`). Item 4 is #911. Close with #911. |

**Not recordable by the harness, or needs a Mac or live servers (4).**

| Issue | What is needed |
| --- | --- |
| #884 dial and handshake error texts | The recorded cases use scripted probers, so the texts were typed by test authors, not produced by Go's `net` and `tls`. A loopback test pair (closed port; a listener that sends a TLS alert; one that closes at once; one that speaks plaintext), written beside `TestProbeTLSCapturesUntrustedChain` in `internal/netdiag/chain_test.go` and `crates/host/src/netdiag/tests.rs`, with the expected strings hard-coded. The macOS `systemVerify` text cannot be reproduced on Linux. Recommend accepting the dial wording, the macOS text and the read timeout as documented differences. |
| #894 macOS host-watch paths | A Mac and the Go build side by side: `list_processes` against `ps`, `vm.loadavg`, `kern.*` limits, `memstate`, `daemon run`, `alerts watch`, `daemon stop`, `watch.current` keys compared with Go's. Part can move into CI on `macos-26` (a `list_processes` versus `ps` test in `crates/sys`, and a key comparison in `crosswire.rs`). |
| #908 db gaps | Postgres uuid, interval and inet values need a live Postgres (Go's fake cannot express pgx's `[16]byte`) or a new cell kind in both fakes. Add `{json,text}-errors` to `TestContractStorageDbCheckCases` for a non-database file (`file is not a database (26)`). TLS, timeout scope and the `sslmode=allow` retry are unit-test material. SQLite date columns are mirrored by unit tests; a case would churn every sqlite case. |
| #915 db wire clients | None recordable with the fakes. Parse-time errors can be added to the `errs` table of `TestContractDbCases` (`mongo-uri-parse-*`: unsupported auth mechanism, bad `tls=`); the `+srv` lookup, SASLprep, server selection, MySQL DSN `SET`s and driver wrappers need live servers or a design decision. |

### Premise check

Of the 58, these no longer match the head: #905 and #946 (fixed, ready to close), #917 (only item 4
left, which is #911), #882 (two of six bullets done, three unrecordable), #853 (the layout in its
"done when" is recorded; the gap is the hosted-runner layout), #908 (SQLite dates and the open-file
wording are done). #891's `SPECTRA_IMPACT_WEIGHTS` bullet is stale.

## 3. Proposal: the known-divergence mechanism (step 3)

Implemented in step 3a (items 1 to 4 below: the list, `Case::check`, the guard test); item 5,
the scheduled issue-state check, is not yet. The rule to enforce: after Go is deleted, a Rust replay that still differs
from its frozen Go recording must be listed with its issue, and the harness must fail when a listed
divergence starts passing.

### Where the comparison happens today

There is no central registry. Each Rust test loops over `spectra_contract::cases("<kind>")` and
asserts an exact count (`crates/cli/tests/contract.rs` has about 250 tests; others live in
`crates/cli/tests/contract_*.rs`, `crates/daemon/tests/contract_*.rs`, `crates/mcp/tests`,
`crates/helper/src/contract_tests.rs`). The comparisons funnel through three places in
`crates/contract/src/lib.rs`:

- `Case::assert_stdout` (about 20 call sites);
- `Case::expected_exit` / `expected_stdout` read directly by `assert_case` in
  `crates/cli/tests/contract.rs`, `contract_alerts.rs`, `contract_history.rs`, the MCP tests
  (`common/mod.rs`, `contract.rs`, `proto.rs`, `session.rs`, `tools_report.rs`) and
  `crates/helper/src/contract_tests.rs`;
- `expected.stderr` through `expected_stderr()` in `crates/cli/tests/contract.rs`.

### Design

1. **The list:** `contract/known-divergences.json` (JSON because `spectra-contract` already depends
   on `serde_json`; TOML would be a new dependency). Each entry:
   `{"case": "<kind>/<name>", "layers": ["stdout", "stderr", "exit"], "issue": 881, "reason": "…"}`.
   One entry per case; `layers` says which of the three comparisons may differ.
2. **Load once:** `spectra_contract::divergences()` reads it through a `OnceLock`, next to
   `cases_dir()`, and `Case::key()` returns `<kind>/<name>` from its directory.
3. **One comparison function:** replace the direct reads with
   `Case::check(Layer::{Stdout,Stderr,Exit}, got)`; `assert_stdout` becomes
   `check(Layer::Stdout, got)`, and add `assert_exit` and `assert_stderr`. The rule inside:

   | Listed for this layer? | Equal to Go's recording? | Result |
   | --- | --- | --- |
   | no | yes | pass |
   | no | no | fail (today's behaviour, with `first_difference`) |
   | yes | no | pass, and print `known divergence #N` |
   | yes | yes | **fail**: "case X now matches Go: delete it from known-divergences.json (#N)" |

   Because every replay goes through `Case`, the rule applies in every crate that replays a case,
   including a case two crates replay (the `daemon-procinfo` pair). Tests that gather failures with
   `catch_unwind` (e.g. `crates/cli/tests/contract.rs:3571`) already collect the panic text, so the
   "now matches" failure reaches them unchanged.
4. **Guard test:** `crates/contract/tests/known_divergences.rs`. Fails if the file does not parse
   (`deny_unknown_fields`), an entry names a case directory that does not exist, `issue` is 0,
   `reason` is empty, two entries share a case, or the entries are not sorted. It also checks the
   list against a checked-in ceiling (a constant in the test) so the list can shrink but cannot grow
   without editing a line a reviewer sees; the owner accepts a growth by approving that edit.
5. **Issue state:** a scheduled workflow (`gh issue view` for each entry) fails when an entry's issue
   is closed, so a "fixed" issue cannot leave its entry behind. This is the only part that needs the
   network, so it stays out of `cargo test`.
6. **What it does not cover:** differences no recording can show (timeouts, cancellation, live-only
   error text, #884, #863's unrecordable bullets, #915) stay in prose, in an "Accepted differences"
   section of the rewritten `rust-port.md`, each with its issue. A case that exists and differs goes
   in the JSON; a difference with no case goes in the prose.

An optional second stage pins the divergent output too: keep Rust's current output beside the
frozen recording (for example `contract/divergences/<kind>/<name>.stdout`, not inside the frozen case
directory) and assert it, so a listed case that changes in a new way also fails. I would add that only
if the list grows.

### First entries

Nothing is listed yet, because every case passes today. The candidates are the cases that Go
recorded and Rust will not match after the Go-first issues are decided: if #871, #881 or #958 is
fixed in Rust only, its recorded cases (`malloc-history/no-stack-logs-macos26`, the eight
`timeline/darwin-*`, the `db/*discover*` DSN cases) become the first entries. #949 is a candidate if
a recorded case pins Go's drop-newest behaviour.

## 4. Life without Go

Deleting `cmd/` and `internal/` also deletes what these need:

| Check | Needs Go | What to do |
| --- | --- | --- |
| Layer 1 staleness check | the recorders | Becomes the frozen record. `-contract-update` and the `contracttest` helpers go. Add `contract/README.md` saying cases are frozen and new Rust-only behaviour either gets a hand-written case in a separate directory or a divergence entry. |
| Layer 2 shape diff | `go build ./cmd/spectra` in the job; `scripts/rust-ci-scope.sh` `shape` | Gone unless a Go binary is kept. |
| Layer 4 daemon cross-wire | `SPECTRA_GO_BIN` | Same. |
| Layer 4 helper cross-wire | `go test ./internal/helperclient` | Same, and the test is Go code. |
| `mcp-stdio-linux` | Go's `stdio_e2e_test.go`, `go run mcpcheck@…` | `crates/mcp/tests/stdio_e2e.rs` already ports the test. The CI filter is stale (see above). `mcpcheck` needs only a Go toolchain, not the repo's Go. |
| Helper VM suite (#650) | `internal/helper/launchd_vm_test.go` | Retarget at the Rust helper or retire it; owner-run on a Mac with the owner's certificate either way. |
| waaagh rows | a pinned spectra binary | Independent of Go; it has to be wired into CI, and it is not today. |

**Recommendation (owner's call):** cut a last Go release tag before step 4 (the existing releases
ship `linux_amd64`, `linux_arm64`, `darwin_amd64` and `darwin_arm64` archives; the newest, v0.1.3, is
older than this head, so the tag has to be a new one) and let layers 2 and 4 download that frozen
binary. The shape diff and the daemon cross-wire then keep running, as a scheduled job instead of a
per-PR one, with no Go source in the tree. The alternative is to retire layers 2 and 4 at cutover and
rely on the frozen cases; that loses the live comparison on whatever the recordings do not cover (the
live macOS commands).

## 5. Top blockers

1. **25 issues need the Go build** (section 2). Six need a change in Go first (#838, #858, #871,
   #881, #954, #958). #958 leaks a password in the shipped Go build and is worth fixing in Go
   regardless of cutover. For each Go-first issue the choice is fix Go and re-record, or fix Rust only
   and list a divergence.
2. **No plan for layers 2 and 4 without Go** (section 4): shape diff, both cross-wire suites and
   the helper VM suite die with the Go source. Decide on the frozen Go binary.
3. **The helper VM suite has never run** (#650), exercises the Go helper, and needs the owner's Mac
   and certificate.
4. **JVM live shape diffs never run in CI** (no JDK with `jcmd` on either runner), and the macOS side
   has never run them. They pass on Linux with JDK 21; add a JDK 21 setup step to the job.
5. **macOS-only verification owed:** #894 (host-watch syscalls), #954 (`whatswrong.current`
   cross-wire), #858 (IOReport on a VM), and no macOS MCP end-to-end run.
6. **The waaagh rows are not in this repo's CI** and the "64" could not be found (the contract has
   50 rows). Both builds give the same 47 of 50 here.
7. **The `pull_request` run for #832 is red** (duplicate `base64` in the merged lockfile); the
   `workflow_dispatch` run is the only green signal on this head.

Smaller items found on the way: the MCP CI filter excludes a subtest that passes (17 of 17 against
Rust); the Go recorder and the Rust replay of `net-capture-handles-after-refusals` both break when
run as uid 0; #905 and #946 can be closed.

## Reproducing

```bash
# Layer 1, Go (as an unprivileged user; as root one helper case differs)
go test ./... -run Contract -count=1
# Layer 1, Rust
cargo nextest run --locked --cargo-profile ci --retries 0 --no-fail-fast
# Layer 2: build both, then run each `run:` step of the shape-diff job
go build -o spectra-go ./cmd/spectra
cargo build --locked --profile ci -p kae-spectra -p spectra-contract
# Layer 3
SPECTRA_MCP_BIN=target/ci/spectra-mcp go test ./cmd/spectra-mcp -count=1 -v
# Layer 4
SPECTRA_GO_BIN=$PWD/spectra-go SPECTRA_RUST_BIN=$PWD/target/ci/spectra \
  cargo test --locked --profile ci -p kae-spectra-daemon --test crosswire -- --test-threads=1
```
