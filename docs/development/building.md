# Building

## Prerequisites

- Rust, at the toolchain pinned in `rust-toolchain.toml` (rustup installs it)
- macOS or Linux; on macOS (the detection internals shell out to `plutil`, `otool`,
  `codesign`, `file`, and `sqlite3` — all macOS preinstalled)

## From source

```bash
git clone https://github.com/tinkworks/spectra.git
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
| `make dep-order` | `scripts/check-dep-order.py`: every `Cargo.toml`'s dependency tables in the expected order (see [Dependencies and lockfiles](#dependencies-and-lockfiles)) |
| `make fmt` / `make lint` | `cargo fmt --all` / `cargo clippy --all-targets -D warnings` |
| `make complexity` | clippy's `cognitive_complexity` at the threshold in `clippy.toml` (15) |
| `make security` / `make licenses` | `cargo deny check advisories bans sources` / `cargo deny check licenses` |
| `make desktop-deny` | `cargo deny --locked check` in `desktop/` against `desktop/deny.toml`: the root's licence, advisory, ban and source rules, Rune's git source allowed, and duplicate versions (forced by Rune's GPU and Wayland stack) reported as warnings |
| `make mcp-smoke` | The `spectra-mcp` stdio end-to-end test |
| `make clean` | Remove build artifacts |

Spectra was first written in Go; that build was removed in
[#818](https://github.com/tinkworks/spectra/issues/818) and the Rust workspace under `crates/`
is the only one.

## Dependencies and lockfiles

`Cargo.toml`, `Cargo.lock` and `desktop/Cargo.lock` change in more PRs than any other files,
so both are kept in a shape that merges cleanly.

**Dependency tables are sorted.** Every `[dependencies]`, `[dev-dependencies]`,
`[build-dependencies]`, `[workspace.dependencies]` and `[target.'...'.*dependencies]` table, in
the root manifest, each `crates/*/Cargo.toml` and `desktop/Cargo.toml`, lists:

- one entry per line (no inline table or array spanning lines);
- internal crates first (`spectra-*`, `kae-spectra*`), then third-party, alphabetical within each
  group, one blank line between the groups;
- a comment directly above the entry it describes, so it moves with that entry.

A new dependency goes in its sorted place, so two PRs that each add one touch different lines
instead of both appending at the tail. `python3 scripts/check-dep-order.py` (`make dep-order`)
checks every tracked manifest and prints the diff; `--fix` rewrites them. Rust's `dep-order` job
runs it on every PR that can reach the workspace or the desktop. `[features]` and
`[patch.crates-io]` are not checked.

**A lockfile conflict is regenerated, never hand-merged.** Take the base branch's lockfiles and
let cargo re-resolve what your branch's manifests add. With the conflict in front of you (a merge
of `main` or a rebase onto it):

```bash
git checkout origin/main -- Cargo.lock desktop/Cargo.lock && cargo metadata --format-version 1 >/dev/null && (cd desktop && cargo metadata --format-version 1 >/dev/null) && git add Cargo.lock desktop/Cargo.lock
```

Naming `origin/main` instead of `--ours`/`--theirs` avoids the trap that the two swap meaning
between a merge and a rebase. `cargo metadata` keeps every version the base pinned and resolves
only what is new, so the result is the base's lock plus your branch's additions. If your branch
deliberately moved a pinned version (`cargo update -p <crate>`), run that command again
afterwards. The desktop step fetches Rune's git source the first time.

## Cross-compiling and Linux

Spectra builds and runs on Linux as well as macOS. The release builds the Linux binaries as
static musl executables (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`); the C in
bundled SQLite and ring compiles with `musl-gcc`:

```bash
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --locked --profile dist --target x86_64-unknown-linux-musl --bin spectra
```

`scripts/dist.sh` builds every release archive this way.

On Linux, the host-aware collectors use native sources — `/etc/os-release`
and `/proc` for host facts, `/proc` for processes, `/proc/net/route` and
netlink `sock_diag` for network state (`ss` only where netlink is blocked),
`/proc/mounts` and `statvfs` for storage (`df` as the fallback), `/sys` for
power — and
the optional helper install via systemd. App-bundle inspection
(`.app`/Mach-O/`codesign`/TCC) has no Linux equivalent and is refused with
a clear message. `spectra_base::hostos::Kind` is the OS-selection layer
every collector consults.

## Build version stamping

The Makefile stamps the version from `git describe --tags --always --dirty`:
`make build` passes it to cargo as `SPECTRA_VERSION`:

```
$ spectra --version
v0.0.4-3-g9a8b7c6
```

Override:

```bash
make build VERSION=1.0.0-rc1
```

## Profiling

The CLI is fast enough that profiling is rarely needed. For investigating regressions, build
with `cargo build --profile release` and use the platform profiler, for example
`samply record target/release/spectra <args>` or Instruments on macOS and `perf` on Linux.

## Corrupt Cargo cache

Lanes killed mid-build (gate timeout, OOM, orchestrator stop) can leave a broken
`target/`. The errors look like code bugs but are not: rustc "unstable fingerprints" or
"failed to load dep-graph", `E0460` / `E0463` / `E0786` for a crate that exists, or
"No space left on device" followed by linker or metadata errors. Lanes and agents run
this before treating such an error as a code bug:

```bash
bash scripts/cargo-heal.sh classify build.log   # incremental | crate:<name> | profile | disk | none
make rust-heal LOG=build.log                    # classify, then repair (DRY=1 prints the plan only)
```

`repair` walks the ladder cheapest-first, one rung per class: `incremental` removes
`target/<profile>/incremental`, `crate:<name>` runs `cargo clean -p <name>`, `profile` runs
`cargo clean --profile <p>`, and `full` runs `cargo clean`. If the build still fails, rerun
with the next rung. It prints free disk first and stops on `disk` (free space, then
rebuild). `none` means an ordinary compile error: fix the code.

It only deletes inside the workspace's target directory (`CARGO_TARGET_DIR`, else
`cargo metadata`), refuses a target directory outside the workspace, and never touches
`~/.cargo`. A stale binary despite edited sources (mtimes moved backwards by `cp -p`,
`rsync -a`, `tar` or clock skew) has no log signature; use `repair full`.
Tests: `bats scripts/cargo-heal.bats`.

### In CI

CI restores each job's target directory with `Swatinem/rust-cache`, so a corrupt entry
fails every run that restores it. The cached cargo steps run through
`scripts/cargo-cold-retry.sh <command>`: when the command fails with one of the signatures
`cargo-heal.sh classify` knows, it prints a `Cold retry` notice, runs `cargo clean`, runs
the command once more, and sets `CARGO_COLD_RETRY=true` for the job. Every `save-if` reads
`github.ref == 'refs/heads/main' && env.CARGO_COLD_RETRY != 'true'`, and rust-cache
evaluates it again in its post step, so a run that needed the retry saves nothing.
Tests: `bats scripts/cargo-cold-retry.bats`.

Cache access is least privilege (`cache-mode`): `ci.yml` and `rust.yml` declare `read`
for the workflow, the one job that owns a rust-cache key declares `write`, and
`app-broker.yml`, `security`, `codeql-analysis` and the release signing and publishing jobs
declare `none`. `scripts/check-cache-save.sh`, run by the `validate-workflows` job, fails
when a `Swatinem/rust-cache` step has no `save-if` limited to main or tags, when an
`actions/cache/save` step has no `if:` limited the same way, or when a step uses the
combined `actions/cache`.
