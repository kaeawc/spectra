# Releasing Spectra

## One-time setup

Generate the signing key pair with the release tool, `spectra-release`
(`crates/release`; `scripts/spectra-release.sh` builds it from the checkout with
the pinned Rust toolchain, or runs the binary `SPECTRA_RELEASE_BIN` names):

```bash
scripts/spectra-release.sh keygen \
  --private-out ~/spectra-release.key \
  --public-out packaging/release/spectra-release.pub
```

The tool is a port of the Go `spectra-release` command in
`github.com/kaeawc/spectra-protocol` v0.3.0: the same flags, key files (a
base64 Ed25519 seed; `ed25519:<base64>` public key), manifest bytes and
signatures, so manifests signed by either verify with the other. Its tests
verify the manifests attached to the published releases and replay recorded
runs of the Go tool (`crates/release/testdata`). Release CI needs no Go
toolchain.

Review and commit `packaging/release/spectra-release.pub`. Create a GitHub
environment named `release` with a deployment rule that allows only `v*` tags
(no required reviewers), then store the private key file's contents as the
environment secret `SPECTRA_RELEASE_ED25519_KEY` (not a repository secret).
Keep an offline backup of the private key. Also protect `v*` tags with a tag
ruleset that lets only repository admins create, update, or delete them:
pushing a matching tag signs and publishes a release with no further approval,
so that ruleset is the gate on who can release.

## Cutting a release

Run the CI checks, then push a version tag:

```bash
make ci
git tag vX.Y.Z
git push origin vX.Y.Z
```

The release workflow builds macOS and Linux archives without access to the
signing key. A separate `sign` job, which runs only for tag pushes inside the
`release` environment, creates and verifies the signed manifest, and the
`publish` job creates the GitHub release. The whole run is automatic once the
tag is pushed, except the crates.io publish, which waits for approval
([crates.io](#cratesio)). A `workflow_dispatch` run builds
unsigned archives only and uploads them as a workflow artifact.

For tag pushes, a `codesign` job on macOS, inside the `release` environment,
Developer ID signs `spectra`, `spectra-mcp` and `spectra-helper` in both
darwin archives (and `Spectra.app` in the desktop ones) with the hardened runtime and a secure timestamp
(`scripts/sign-darwin-archives.sh`), and notarizes them with an App Store
Connect API key (`scripts/notarize-archives.sh`). notarytool accepts only zip,
dmg and pkg files, so the binaries go up in one zip; Apple records each
binary's hash, so the tarballs that ship them are covered. Once Apple accepts,
the script staples the ticket to `Spectra.app` (`xcrun stapler staple`, then
`xcrun stapler validate`), repacks the desktop archives with the stapled app and
rewrites `SHA256SUMS`; a stapler failure fails the job. Bare binaries
cannot be stapled, so Gatekeeper checks the ticket online the first time a
quarantined copy runs. Each signed binary must pass what `spectra
install-helper --require-signed` checks: a `Developer ID Application`
authority and strict `codesign --verify`. The job then repacks the darwin
archives and rewrites `SHA256SUMS` and `checksums.txt` before the manifest is signed. Without
the signing secrets it warns and passes the archives through unsigned, unless
the repository variable `SPECTRA_REQUIRE_MACOS_SIGNING` is `true`; the secrets
are listed in `packaging/release/README.md`.

The `build` matrix runs `scripts/dist.sh` for each target on its own native
runner, with `cargo build --locked --profile dist` and the tag stamped through
`SPECTRA_VERSION`: `aarch64-apple-darwin` (`macos-26`), `x86_64-apple-darwin`
(`macos-26-intel`), `x86_64-unknown-linux-musl` (`ubuntu-24.04`) and
`aarch64-unknown-linux-musl` (`ubuntu-24.04-arm`); there is no cross toolchain.
Each job fails if a Linux binary is not statically linked or if `spectra
version`, `spectra-mcp --version`, `spectra-helper --version` or `spectra
capabilities --json` do not report the tag, and writes a CycloneDX SBOM for its
archive. The `package` job then collects the four archives, writes `SHA256SUMS`
and `checksums.txt`, renders and audits the Homebrew formula, and signs a
manifest over the real archives with a throwaway key as a dry run. A manual
`workflow_dispatch` run stops there. After `codesign` and `sign`, the `attest`
job attaches SLSA build provenance and the SBOM to each final archive as GitHub
artifact attestations; check one with
`gh attestation verify spectra_<tag>_<os>_<arch>.tar.gz --repo tinkworks/spectra`
(`spectra-desktop_<tag>_darwin_<arch>.tar.gz` the same way). Releases up to v0.3.2
were built before the move to tinkworks/spectra and attest as `kaeawc/spectra`;
`scripts/release-verify.sh` checks those against the old repository.

The desktop app (`desktop/`, its own cargo workspace and lockfile) ships on the same
release. The `desktop` matrix runs `scripts/dist-desktop.sh` on the same two native darwin
runners with `cargo build --locked --profile dist` (desktop's own `[profile.dist]`, matching the
root one), bundles `Spectra.app` with `desktop/scripts/desktop-app.sh`, and writes
`spectra-desktop_<tag>_darwin_<arch>.tar.gz` and its SBOM. Each job checks the bundle's version,
then launches it and waits for Rune's ready receipt
(`scripts/release-desktop-launch.sh`). The `codesign` job signs and notarizes the bundles with
the same identity, options and notarytool submission as the CLI binaries (the list of what is
signed in each archive is `scripts/release-darwin-targets.sh`), assesses them with `spctl`, and
launches the signed `arm64` bundle to the ready receipt again, where a hardened runtime the app
cannot run under would show. `SHA256SUMS`, the attestations and the SBOMs cover the desktop
archives; the signed manifest does not, because the manifest format lists one `spectra_<tag>_<os>_<arch>`
artifact per platform. The desktop's version must equal the workspace version
(`scripts/release-desktop-version.sh`, run by the `ci.yml` `validate-workflows` job and by the
desktop build): after bumping the root `[workspace.package]` version, set `desktop/Cargo.toml`'s
`[package]` version to it and run `cargo update --workspace` in `desktop/`.

Published release assets are the four platform archives
(`spectra_<tag>_{darwin,linux}_{arm64,amd64}.tar.gz`, each with `spectra`,
`spectra-mcp` and `spectra-helper`), the two desktop archives
(`spectra-desktop_<tag>_darwin_{arm64,amd64}.tar.gz`, each with `Spectra.app`), the
per-archive `.cdx.json` SBOMs, `SHA256SUMS`, `checksums.txt` (the same file under the name the install
script and formula render read), `spectra-release.json`,
`spectra-release.json.sig`, and the rendered Homebrew formula `spectra.rb`.
The formula is kept outside the signed manifest, which covers the archives.

For stable tags, the `homebrew-verify` job then installs and tests the
rendered formula against the published archives, and the `homebrew-tap` job
pushes it to `kaeawc/homebrew-tap` with a write deploy key stored as the
`release` environment secret `HOMEBREW_TAP_DEPLOY_KEY`. Prerelease tags are
never pushed to the tap.

The per-release checklist is in `packaging/release/README.md`.

## crates.io

For stable tags, the `publish-crates` job publishes `kae-spectra` (the CLI
crate, which installs `spectra`) and every workspace crate it depends on, so
`cargo install kae-spectra` resolves from crates.io alone:

`kae-spectra`, `kae-spectra-base`, `kae-spectra-daemon`, `kae-spectra-helper`,
`kae-spectra-host`, `kae-spectra-intel`, `kae-spectra-jvm`,
`kae-spectra-macos`, `kae-spectra-netcore`, `kae-spectra-protocol`,
`kae-spectra-rules`, `kae-spectra-store` and `kae-spectra-sys`.

Everything else keeps the workspace default `publish = false`:
`spectra-contract` (test-only), `kae-spectra-release` (release tooling),
`kae-spectra-mcp`, `kae-spectra-flow`, `kae-spectra-mobile-core` and the
desktop workspace. A crate that joins the CLI's dependency closure must drop
its `publish.workspace = true` line, or the dry run fails.

The job runs after `sign` and `publish` succeed, inside the `crates-io`
environment, whose required reviewer approves each run and whose secret
`CARGO_REGISTRY_TOKEN` is a crates.io token limited to `publish-new` and
`publish-update` on the `kae-spectra` and `kae-spectra-*` names (setup in
`packaging/release/README.md`). It checks that the tag is `v` plus the
workspace version, then runs `cargo publish --workspace --locked` through
`scripts/publish-crates.sh`, which:

- skips a crate whose version is already on crates.io (`--exclude`) and goes
  on, so a failed run can be re-run, and a crate that kept its own version
  (`kae-spectra-protocol`) is not published twice;
- waits out crates.io's rate limit on new crates (HTTP 429) until the time
  the response names, or with a doubling backoff, and tries again.

A `workflow_dispatch` run of the release workflow rehearses this in the
`publish-crates-dry-run` job: the same version check, then
`cargo publish --workspace --dry-run --locked`, with no environment and no
token. The crates' version is the workspace version, so a release bumps
`[workspace.package]` and the `spectra-*` entries in
`[workspace.dependencies]` together.

## Verifying a release

Download the manifest, signature, archives, and the trusted public key. Run
the release tool's verifier with the archive directory so it also checks
artifact hashes:

```bash
scripts/spectra-release.sh verify \
  --manifest dist/spectra-release.json \
  --signature dist/spectra-release.json.sig \
  --trusted-key "$(cat packaging/release/spectra-release.pub)" \
  --artifacts-dir dist
```

Successful verification prints `ok <version> <keyid>`.

Once a tag's Release run succeeds, the Release verify workflow
(`.github/workflows/release-verify.yml`) checks the published release on a clean
`macos-26`, `macos-26-intel`, `ubuntu-24.04` and `ubuntu-24.04-arm` runner with
`scripts/release-verify.sh`: the published `install.sh` into a temp prefix with
its Ed25519-signed manifest verified, `SHA256SUMS`, the build attestation,
`spectra version` against the tag, `capabilities`, `memory`, `process`,
`system limits`, `inspect` on a system app (macOS), and a `spectra-mcp` stdio
handshake with `tools/list`. On macOS it also reports the codesign and
Gatekeeper result for the binaries and `Spectra.app`; that fails the run only
when `SPECTRA_REQUIRE_MACOS_SIGNING` is `true`. It publishes nothing. To re-check
a release by hand, run it from the Actions tab with the tag (empty: the latest
release), or locally:
`scripts/release-verify.sh <tag>` (attestation needs `gh` signed in).

## Key rotation

Generate a new key pair and ship its public key in Spectra Proxy's trusted
keys list first, so installed proxies accept signatures from either key during
the transition. Then, in one change before the next tag, commit the new public
key to `packaging/release/spectra-release.pub` (the release script embeds its
key id in the manifest and verifies against it) and replace the `release`
environment's `SPECTRA_RELEASE_ED25519_KEY` secret. Each key has a distinct
key id.

## Homebrew formula

`packaging/homebrew/spectra.rb` is a template for a binary formula that
installs the release archives. `scripts/release-formula.sh <tag> dist out.rb`
fills in the tag and the per-platform SHA-256 values from `checksums.txt` and
fails if any is missing. It drops the template's header comment and, for a
plain `vX.Y.Z` tag, the explicit `version` line (a prerelease tag keeps it,
since Homebrew cannot scan one from the URL), so the result passes `brew
audit --strict` and can be copied into the tap verbatim.
The workflow attaches it to the release, and for stable tags
`scripts/release-tap.sh` commits it to `Formula/spectra.rb` in
`kaeawc/homebrew-tap`. The script skips prereleases, never replaces a newer
formula with an older one, and does nothing when the tap is already current.
`scripts/release-brew-check.sh` runs the tap CI's checks (`brew style`,
`brew audit --strict`, and with the archives published `--online`,
`brew install` and `brew test`) before the push.

## Version strings

Release builds stamp the tag at compile time through `SPECTRA_VERSION=<tag>`
(`scripts/dist.sh` sets it), which `spectra version`, `spectra-mcp --version`,
`spectra-helper --version` and `spectra capabilities --json` (`spectra_version`)
report. Source builds without it report a development version
(`spectra-helper`'s build script adds the checkout's commit).
