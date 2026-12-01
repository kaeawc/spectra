# Testing

## Test layout

All tests live alongside the code they exercise:

- `internal/detect/detect_test.go` — unit tests for every collector and
  classifier. Builds synthetic `.app` bundles in `t.TempDir()` and
  drives `Detect()` against them.

## Running

```bash
make test                                    # Rust suite (nextest, else cargo test)
make go-test                                 # Go suite, race detector off
go test ./... -count=1 -race                 # race detector on (CI)
go test -v ./internal/detect/                # verbose, single package
go test -v ./internal/detect/ -run TestDetectElectron
```

## Synthetic bundles

`internal/detect/detect_test.go` exposes `makeBundle(t, name)` which
builds a minimal `.app` skeleton at `t.TempDir()/<name>.app` with:

- `Contents/` directory tree
- A minimal XML `Info.plist` setting `CFBundleExecutable` to `main`
- A placeholder binary at `Contents/MacOS/main`

Tests then add the markers they care about:

```go
app := makeBundle(t, "FakeElectron")
os.MkdirAll(filepath.Join(app, "Contents/Frameworks/Electron Framework.framework"), 0o755)
touch(t, filepath.Join(app, "Contents/Resources/app.asar"))

r, _ := Detect(app)
if r.UI != "Electron" { t.Errorf(...) }
```

This style lets every Layer 1 marker get a fast unit test with no
filesystem dependencies on `/Applications`.

## What we test today

- Layer 1 markers: Electron, Flutter, Qt, Compose Desktop, Eclipse RCP
- Layer 3: Rust binary detection from synthetic panic strings
- Metadata extraction (Info.plist parsing)
- npm package enumeration (with scoped packages)
- Network endpoint extraction (regex correctness)
- Helper / XPC / plugin enumeration
- Privacy description parsing
- Bundle ID prefix and SQL safety (`internal/bundleid.Valid`)
- Wrapper following on small main executables
- Error path: rejecting non-`.app` paths

## Contract cases and known divergences

The Rust port replays the Go build's recordings in `contract/cases/<kind>/<name>/`
([parity proof](../design/rust-port.md#parity-proof)). Every replay compares through one
function, `spectra_contract::Case::check(layer, got)` (or `assert_stdout`, `assert_stderr`,
`assert_exit`), for the three layers a case records: stdout, stderr and the exit code.

`contract/known-divergences.json` lists the cases whose Rust replay may still differ from the
frozen Go recording. It starts empty. One entry per case, sorted by `case`:

```json
[
  {"case": "timeline/darwin-example", "layers": ["stdout"], "issue": 881, "reason": "Rust drops the stale row Go keeps"}
]
```

`case` is the path under `contract/cases`, `layers` the comparisons that may differ (`stdout`,
`stderr`, `exit`), `issue` the GitHub issue tracking the difference and `reason` one line.

| Listed for this layer? | Equal to Go's recording? | Result |
| --- | --- | --- |
| no | yes | pass |
| no | no | fail, with the first differing line |
| yes | no | pass, printing `known divergence #N` on stderr |
| yes | yes | **fail**: remove the entry, the divergence is fixed |

`crates/contract/tests/known_divergences.rs` fails when the file doesn't parse (unknown fields
are refused), an entry names a case that doesn't exist, `issue` is 0, `reason` is empty or more
than one line, a case or layer is listed twice, the entries aren't sorted, or the list holds more
entries than the `CEILING` constant in that test. Raising `CEILING` is how a growth of the list
is reviewed: the owner accepts it by approving that line.

An entry's key is the case alone, with no OS or replayer, so it covers every replay of that case:
the alerts replay runs each case on Linux and Darwin, and `daemon-procinfo` is replayed by the
daemon and CLI crates. A case that differs in only one of its replays can't be listed (the other
replay would fail as "now matches"); split it into two recordings first. One test compares Rust
with a value derived from a recording rather than through `Case::check`, and the list doesn't
excuse it: `a_job_answers_what_go_answered_a_direct_call` in `crates/mcp/tests/tools_report.rs`
(`mcp/tool-report-orphans-darwin`). Listing that case means changing that test in the same PR.
"Now matches" fires only when some test replays the listed case and layer.

A difference no case can show (timeouts, cancellation, live-only error text) is not listed here;
it goes in prose with its issue in [the Rust port design](../design/rust-port.md).

## What we deliberately do not test

- **Real `/Applications` apps** — too much install-state-dependent.
  CI smoke-tests against `/System/Applications/Calculator.app` and
  `/System/Applications/Chess.app` which exist on every macOS runner.
- **TCC.db reads** — requires a real SQLite database with an
  applicable `client` row. The validation gate (`internal/bundleid.Valid`)
  is unit-tested; the integration is smoke-tested end-to-end.

## Running tests in CI

The GitHub Actions workflow runs:

```bash
go vet ./...
go build -o spectra ./cmd/spectra/
go test ./... -count=1 -race
./spectra /System/Applications/Calculator.app
./spectra --json /System/Applications/Chess.app | python3 -m json.tool
```

See `.github/workflows/ci.yml`.

CI steps that only fetch from the network (`go install` of tools,
`go mod download`) run through `scripts/retry.sh`, which retries up to 3
attempts with 5s/15s backoff so a transient module-proxy error does not fail
a required check. Scan, test, and lint steps are never wrapped, so a real
failure still fails the job immediately.

### Required checks on main

The `green-main` ruleset blocks a merge to `main` until these checks pass:
`test`, `JUnit Test Report`, `test-linux`, `linux-distros (ubuntu:24.04)`,
`linux-distros (debian:12)`, `linux-distros (fedora:41)`,
`linux-distros (alpine:3.20)`, `linux-systemd`, `complexity`,
`static-analysis`, `security`, `check-licenses`, `codeql-analysis`,
`CodeQL`, and `docs`.

GitHub matches a required check by its exact name, and a matrix job's name
includes its matrix value. Renaming a job or changing a `linux-distros`
image renames the check, and the old name never reports again, so every PR
blocks on it. Update the ruleset in the same change:

```bash
gh api repos/kaeawc/spectra/rulesets            # find the green-main id
gh api repos/kaeawc/spectra/rulesets/<id> > ruleset.json
# edit required_status_checks, then PUT back only name/target/enforcement/
# conditions/rules/bypass_actors:
gh api --method PUT repos/kaeawc/spectra/rulesets/<id> --input ruleset.json
```

`ci.yml` has no `paths` filters and no job-level `if:` on required jobs, so
every PR, including docs-only ones, reports every required check. Keep it
that way: a filtered or skipped workflow leaves its required checks pending
forever.

## Adding a test for a new framework

When you add detection for a new framework, the test pattern:

1. Build a synthetic bundle.
2. Add the minimal markers your detector looks for.
3. Call `Detect(app)`, assert UI/Runtime/Language/Confidence.

```go
func TestDetectFooBar(t *testing.T) {
    app := makeBundle(t, "FakeFoo")
    touch(t, filepath.Join(app, "Contents/Frameworks/FooBar.framework/FooBar"))

    r, _ := Detect(app)
    if r.UI != "FooBar" {
        t.Errorf("UI = %q, want FooBar", r.UI)
    }
}
```
