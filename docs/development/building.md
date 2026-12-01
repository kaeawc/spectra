# Building

## Prerequisites

- Rust, at the toolchain pinned in `rust-toolchain.toml` (rustup installs it)
- Go 1.26+, for the Go build under the `go-*` targets until the cutover
  removes it ([#818](https://github.com/kaeawc/spectra/issues/818))
- macOS (the detection internals shell out to `plutil`, `otool`,
  `codesign`, `file`, and `sqlite3` — all macOS preinstalled)

## From source

```bash
git clone https://github.com/kaeawc/spectra.git
cd spectra
make build
./spectra /Applications/Slack.app
```

`make build` builds the release `spectra`, `spectra-helper` and
`spectra-mcp` binaries from the Rust workspace and copies them to the
repository root. `make build-all` is the same target.

## Make targets

| Target | What it does |
|---|---|
| `make build` | Build `spectra`, `spectra-helper` and `spectra-mcp` with cargo (`build-all`, `build-helper` and `build-mcp` are aliases) |
| `make test` | Run the Rust tests (`cargo nextest run`, else `cargo test`) |
| `make ci` | `rust-ci` (clippy + cargo-deny + tests + `cargo fmt --check`) + `core-boundary` + docs |
| `make all` | build + clippy + test + docs |
| `make core-boundary` | `scripts/check_no_remote_rust.sh`: no Tailscale, Nebula or spectra-proxy crate in the shipped binaries |
| `make clean` | Remove build artifacts |

The Go build stays available until the cutover deletes it:

| Target | What it does |
|---|---|
| `make go-build` | Build the Go `spectra` binary |
| `make go-build-helper` / `make go-build-mcp` | Build the Go `spectra-helper` / `spectra-mcp` binary |
| `make go-build-all` | Build all three Go binaries |
| `make go-test` | `go test ./... -count=1` |
| `make vet` | `go vet ./...` |
| `make fmt` | `gofmt -s -w .` |
| `make lint` | `golangci-lint run` |
| `make complexity` | `gocyclo -over 15` |
| `make tidy` | `go mod tidy` |
| `make go-core-boundary` | `scripts/check_no_remote.sh` (Go modules and imports) |
| `make go-ci` | vet + go-test + complexity + lint + security + licenses + docs + go-core-boundary |
| `make go-all` | go-build + vet + go-test + docs |

## Cross-compiling and Linux

Spectra builds and runs on Linux as well as macOS. The Linux build is
pure Go (`CGO_ENABLED=0`); the one cgo dependency —
`internal/process/thread_darwin.go`, which links `libproc` for per-process
thread counts — is **darwin-only**, so macOS builds keep `CGO_ENABLED=1`
while Linux disables it and reads thread counts from `/proc` instead.

```bash
# Linux (static, pure Go)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...
```

On Linux, the host-aware collectors use native sources — `/etc/os-release`
and `/proc` for host facts, `/proc` for processes, `ip`/`ss`/`/proc/net`
for network state, `df`/`/proc/mounts` for storage, `/sys` for power — and
the optional helper install via systemd. App-bundle inspection
(`.app`/Mach-O/`codesign`/TCC) has no Linux equivalent and is refused with
a clear message. The `internal/hostos` package is the OS-selection layer
every collector consults.

## Build version stamping

The Makefile stamps the version from `git describe --tags --always --dirty`:
`make build` passes it as `SPECTRA_VERSION` to cargo, and `make go-build`
sets `main.version` via `-ldflags`:

```
$ spectra --version
v0.0.4-3-g9a8b7c6
```

Override:

```bash
make build VERSION=1.0.0-rc1
```

## Running with race detection

```bash
go test ./... -race
```

All tests pass under `-race`. Worth running before releases.

## Profiling

The CLI is fast enough that profiling is rarely needed, but for
investigating regressions:

```bash
go test -cpuprofile cpu.prof ./internal/detect/
go tool pprof cpu.prof
```
