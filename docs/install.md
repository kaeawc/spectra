# Install

Spectra ships prebuilt archives for macOS (arm64, amd64) and Linux (amd64,
arm64) on each tagged GitHub release, a Homebrew formula, and a source build.

## Release binaries

```bash
curl -fsSL https://raw.githubusercontent.com/tinkworks/spectra/main/scripts/install.sh | sh
```

The script downloads the archive for this OS and architecture, verifies its
SHA-256 against the release's `checksums.txt`, and installs `spectra`,
`spectra-mcp` and `spectra-helper` into `~/.local/bin` (change it with
`--prefix`). Pin a release with `--version vX.Y.Z`. See
[Install release binaries](operations/install-binaries.md) for CI usage and
all options.

## From source

Requires Rust (rustup installs the toolchain pinned in `rust-toolchain.toml`)
on macOS or Linux. App-bundle inspection is macOS-only
(it shells out to `plutil`, `otool`, `codesign`, `file`, and `sqlite3`, which
are all macOS preinstalled). Source builds report `dev+<commit>` from
`spectra version`.

```bash
git clone https://github.com/tinkworks/spectra.git
cd spectra
make build
./spectra /Applications/Slack.app
```

To build both the CLI and optional privileged helper:

```bash
make build-all
./spectra version
./spectra-helper --version
```

`spectra install-helper` expects the `spectra-helper` binary to live next
to the `spectra` binary that is running, which `make build-all` does in
the repo root.

## Homebrew

```bash
brew install kaeawc/tap/spectra
spectra /Applications/Slack.app
```

The formula installs the release archive for the platform, with
`spectra`, `spectra-mcp`, and `spectra-helper`, and does not install the
privileged helper automatically. Its template lives at
`packaging/homebrew/spectra.rb`; each release attaches a rendered copy
(`spectra.rb`) that a maintainer copies into the tap.

## Desktop app

Each release also has the desktop app for macOS, `spectra-desktop_<tag>_darwin_<arch>.tar.gz`
(`arm64` or `amd64`), listed in `SHA256SUMS` and attested like the CLI archives. It unpacks to
`Spectra.app`, signed with the same Developer ID as the CLI binaries and notarized when the
release was cut with the signing secrets:

```bash
tar xzf spectra-desktop_vX.Y.Z_darwin_arm64.tar.gz
open spectra-desktop_vX.Y.Z_darwin_arm64/Spectra.app
```

Its version equals the Spectra version. `scripts/dist-desktop.sh` builds the archive locally on
a Mac (`VERSION=vX.Y.Z bash scripts/dist-desktop.sh`, ad-hoc signed unless `CODESIGN_ID` is
set); `scripts/notarize-archives.sh` submits the desktop archives with the CLI ones.

## Building archives locally

Release owners can build unsigned local archives with:

```bash
VERSION=vX.Y.Z make dist
```

This writes the archive for the machine's own target, `dist/spectra_<version>_<os>_<arch>.tar.gz`
(the release workflow builds all four), and
`dist/SHA256SUMS` (also written as `dist/checksums.txt`), plus a CycloneDX
SBOM per archive. `scripts/dist.sh` builds with
`cargo build --profile dist` (set `TARGETS` for another target of the same OS
and architecture family); the release workflow builds each target on a native
runner, and the Linux archives are static musl builds. Without `cargo
cyclonedx` installed, set `SKIP_SBOM=1`.
To sign the darwin binaries inside the archives:

```bash
CODESIGN_ID="Developer ID Application: Example Corp (TEAMID)" make dist
```

To submit built archives to Apple's notary service:

```bash
NOTARY_PROFILE=spectra-notary make notarize
```

The notary profile must already exist in the local keychain via
`xcrun notarytool store-credentials`.

## Privileged helper

For telemetry that requires root (system TCC.db, `fs_usage`, `powermetrics`),
Spectra has an optional helper installable from a source build:

```bash
make build-all
sudo spectra install-helper
spectra install-helper --status
```

The current installer provisions the `_spectra` group, adds the invoking
user to it, copies `spectra-helper` to `/Library/PrivilegedHelperTools/`,
writes a LaunchDaemon plist, and starts it with `launchctl`. The helper
exposes root-only data over `/var/run/spectra-helper.sock` as
`0660 root:_spectra`. On first install, log out and back in so the user's
new group membership is visible to shells and long-running processes. The
unprivileged tier still works without the helper for everything that does
not require root.

See [design/distribution.md](design/distribution.md) for the full
capability-vs-channel matrix.
