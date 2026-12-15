# Distribution

Each macOS distribution channel imposes a different ceiling on what
Spectra can do. This page captures the analysis behind the current
**source build + optional LaunchDaemon helper** distribution path, the
release packaging now present in-tree, and why the Mac App Store is out
of scope for the full product.

Spectra also ships Linux archives. The release workflow builds
`linux_amd64` and `linux_arm64` tarballs (static musl, on native runners)
alongside the macOS ones, and each Linux archive includes the systemd unit
templates in `packaging/systemd/`. On Linux the daemon installs as a
`systemctl --user` unit and the privileged helper as a systemd system unit
(`spectra install-daemon` / `spectra install-helper`); there is no launchd,
notarization, or Mac App Store consideration.

Today the supported path is:

```bash
git clone https://github.com/tinkworks/spectra.git
cd spectra
make build-all
./spectra version
./spectra-helper --version
```

The helper is optional. Users who want root-only telemetry install it
explicitly:

```bash
sudo ./spectra install-helper
./spectra install-helper --status
```

## Capability vs channel matrix

| Capability | MAS | Source build | Homebrew CLI | Prebuilt archive/cask |
|---|---|---|---|---|
| Static inspection of `/Applications` | partial | ✓ | ✓ | ✓ |
| Read other users' app data | ✗ (sandbox) | ✓ | ✓ | ✓ |
| Per-user TCC.db | ✗ | ✓ | ✓ | ✓ |
| System TCC.db | ✗ | ✓ via helper | ✓ via helper | ✓ via helper |
| `lsof -i`, `nettop` | ✗ | ✓ | ✓ | ✓ |
| `powermetrics`, system TCC, pf rules | ✗ | ✓ via helper | ✓ via helper | ✓ via helper |
| bounded `fs_usage` traces | ✗ | ✓ via helper | ✓ via helper | ✓ via helper |
| Listen on TCP / Unix socket | ✗ | ✓ | ✓ | ✓ |
| Embed `tsnet` (Tailscale) | ✗ | ✓ | ✓ | ✓ |
| Install LaunchDaemon | ✗ | ✓ via `sudo spectra install-helper` | ✓ via opt-in command | planned signed helper |
| System Extension (kernel-grade) | ✗ | ✗ | requires Apple entitlement | requires Apple entitlement |

## Why Mac App Store is out

MAS apps **must** be sandboxed (`com.apple.security.app-sandbox`). The
sandbox disqualifies almost everything that makes Spectra interesting:

- File access is restricted; reading `~/Library/Application Support/com.apple.TCC/TCC.db` is impossible.
- Full Disk Access is not a sandbox-compatible entitlement.
- `lsof`, `nettop`, `fs_usage`, `powermetrics`, `pmset -g assertions` cannot run.
- Listening on sockets (the daemon RPC) is blocked.
- `tsnet` cannot be embedded because outbound network from a sandboxed app is gated.
- Privileged helpers (`SMJobBless`, `SMAppService`) are not allowed.

Real precedent: Stats, BetterTouchTool, Bartender, MenuMeters — every
serious AM-adjacent tool ships outside MAS. The few MAS-distributed
"system monitor" apps are toy-grade.

We could ship a stripped MAS variant that does single-app static
inspection of bundles already in `/Applications`. That loses the entire
live-state and remote-debugging story. Two distribution targets isn't
worth the engineering for that capability slice.

## Current source-build channel

Source build is the only supported channel today. It keeps distribution
honest while the product surface is still changing quickly:

- `make build` (or its alias `make build-all`) produces `spectra`,
  `spectra-helper` and `spectra-mcp` from the Rust workspace.
- `spectra install-helper` copies the helper to
  `/Library/PrivilegedHelperTools/spectra-helper`, writes
  `/Library/LaunchDaemons/dev.spectra.helper.plist`, and loads it with
  `launchctl`.
- Signed releases can require Developer ID helper verification with
  `sudo spectra install-helper --require-signed` or
  `SPECTRA_REQUIRE_SIGNED_HELPER=1`.
- `spectra install-helper uninstall` unloads the LaunchDaemon and removes
  the installed helper files.

This is intentionally less polished than a signed release package, but it
matches the implemented code path and keeps root installation explicit.

## Signed release path

Tag-driven archive publication and manifest verification are documented in
[Releasing Spectra](../operations/releasing.md).

The release workflow's `codesign` job (`.github/workflows/release.yml`) is the
signing and notarization path for tagged releases; see "Prebuilt archives"
below. `make release-check` remains the local readiness check and is usable for
source-build readiness without Apple credentials. When `SPECTRA_SIGN_IDENTITY` is set, it signs `spectra` and
`spectra-helper` with hardened runtime and verifies the helper's Developer ID
chain. When notary credentials are also present, it submits the signed binaries
to Apple notarization:

```bash
SPECTRA_SIGN_IDENTITY="Developer ID Application: Example, Inc. (TEAMID)" \
SPECTRA_NOTARY_KEYCHAIN_PROFILE=spectra-notary \
make release-check
```

The notary step can also use `SPECTRA_NOTARY_APPLE_ID`,
`SPECTRA_NOTARY_TEAM_ID`, and `SPECTRA_NOTARY_PASSWORD`. This does not replace
the current shell installer with `SMAppService.daemon` yet, but it gives the
release process the signed helper identity that `SMAppService` or
`SMJobBless` registration will require.

## Homebrew channel

- Developer-shaped tools live there. Krit, Tailscale CLI, Datadog Agent,
  1Password CLI all use it.
- Brew installs as the user, so no privilege escalation at install time.
  Users who want root-grade visibility opt in separately.
- The same formula installs to every Mac in a tailnet — important for the
  cross-host remote portal.
- Notarization is required only for cask artifacts; the CLI formula
  installs the release tarballs, which Homebrew does not quarantine.

```bash
brew install kaeawc/tap/spectra
```

The formula template lives at `packaging/homebrew/spectra.rb`. It installs
the release archive's CLI, MCP server, and helper binary, but does not install
or start the helper automatically. User-daemon lifecycle is available
after install through:

```bash
spectra install-daemon
```

Root visibility stays behind the same explicit command:

```bash
sudo spectra install-helper
```

Each release renders the formula with the archive checksums and attaches it
as `spectra.rb`. For stable tags the release workflow then publishes it to the
tap itself; nothing is copied by hand:

1. `homebrew-verify` runs `scripts/release-brew-check.sh` against the
   published archives: `brew audit --strict --online`, `brew install` and
   `brew test`. When the darwin binaries were signed, it also checks that the
   installed binaries carry a Developer ID signature.
2. `homebrew-tap` then runs `scripts/release-tap.sh`, which pushes
   `Formula/spectra.rb` to `kaeawc/homebrew-tap` using the
   `HOMEBREW_TAP_DEPLOY_KEY` deploy key from the `release` environment.

Prerelease tags (`vX.Y.Z-<pre>`) are not verified or pushed. The tap job runs
after the GitHub release is published, so a revoked key fails that job without
holding back the release. When the deploy key is not set, the `codesign`
job's secrets preflight warns and the tap job is skipped. See
`packaging/release/README.md` for the operator steps.

## Prebuilt archives

Release archives are built by:

```bash
make dist
```

This produces arm64 and amd64 macOS and Linux tarballs plus SHA-256 checksums under
`dist/`. The archives contain:

- `bin/spectra`
- `bin/spectra-mcp`
- `bin/spectra-helper`
- the JVM attach agent jar when present
- the install and distribution docs needed by offline users

Set `CODESIGN_ID` to sign binaries before they are archived:

```bash
CODESIGN_ID="Developer ID Application: Example Corp (TEAMID)" make dist
```

Signed archives can be submitted with:

```bash
NOTARY_PROFILE=spectra-notary make notarize
```

`make notarize` unpacks the darwin archives in `dist/`, zips the signed
binaries (notarytool accepts zip, dmg and pkg, not `.tar.gz`), submits the zip,
and fails unless Apple returns `Accepted`. Credentials are either
`NOTARY_PROFILE` or an App Store Connect API key given as `NOTARY_KEY_PATH`,
`NOTARY_KEY_ID` and, for team keys, `NOTARY_ISSUER`.

In the release workflow, the `codesign` job (tag pushes only, in the `release`
environment) does this in CI. When the owner has created the signing secrets
(`MACOS_SIGNING_P12_BASE64`, `MACOS_SIGNING_P12_PASSWORD`,
`APPSTORE_CONNECT_API_KEY_P8`, `APPSTORE_CONNECT_API_KEY_ID`, plus
`APPSTORE_CONNECT_API_ISSUER_ID` for a team key), it imports the identity into
a temporary keychain, signs `spectra`, `spectra-mcp` and `spectra-helper` and
the desktop `Spectra.app` with a Developer ID identity, the hardened runtime
and a secure timestamp, repacks the archives, rewrites the checksums, and
notarizes the result. Bare binaries cannot be stapled, so Gatekeeper checks the
notarization ticket online; a final `spctl` check only warns, because that
lookup can lag the notary's verdict.

Without any of those secrets the job passes the archives through with only the
linker's ad-hoc signature and a warning, unless the repository variable
`SPECTRA_REQUIRE_MACOS_SIGNING` is `true`, which makes it fail. Setting only
some of the secrets is always an error. The job runs before anything is
published, so a failure there publishes nothing.

The desktop app (`desktop/`) ships in the same release as
`spectra-desktop_<tag>_darwin_<arch>.tar.gz`, holding a `Spectra.app` bundle rather than bare
binaries. `scripts/dist-desktop.sh` builds it, and the release workflow signs and notarizes it
with the same identity and the same notary submission as the CLI binaries
(`scripts/release-darwin-targets.sh` says what is signed in each archive kind). Its checksums,
attestations and SBOM sit beside the CLI archives'; it is not in the signed release manifest,
which lists one CLI artifact per platform.

The repo cannot provide Developer ID credentials or a notary keychain
profile. Those remain release-owner inputs, so a release is Developer ID signed
and notarized only once the owner has created them. A future cask can either
point at these signed archives or wrap the same binaries in a pkg/app
container if helper identity verification moves to
`SMAppService.daemon` or `SMJobBless`.

## Why an optional sudo helper

The capabilities that need root (`powermetrics`, system TCC.db, pf
firewall rules, and bounded `fs_usage` traces) require a separately
installed privileged helper. The user grants this once, explicitly:

```bash
sudo spectra install-helper
```

The current installer uses a LaunchDaemon plist and root-owned helper
binary. Future signed packaging can move this to `SMAppService.daemon`
or `SMJobBless` once Spectra has release signing, notarization, and
helper identity verification in place. Signed release installs should pass
`--require-signed` so unsigned or locally ad-hoc helpers are rejected before
root-owned files are touched. The unprivileged CLI/daemon talks to the helper
over a local Unix socket when it needs root-only data.
Users who don't install the helper still get every capability that
doesn't strictly require root, which is the overwhelming majority of what
Spectra extracts today.

This split is the same pattern Tailscale uses: unprivileged CLI for most
operations, privileged daemon for the kernel-touching parts.

## What we are deliberately not building

- **Kernel extension / System Extension.** Network-filter and
  Endpoint-Security frameworks unlock packet-level visibility and
  exec/open events but require an Apple-issued entitlement granted on a
  case-by-case basis. Months-long process. Not v1.
- **Single binary that auto-elevates.** Setuid binaries on macOS are a
  trust nightmare and Apple discourages them strongly. The two-tier
  unprivileged-daemon + privileged-helper model is the right shape.
