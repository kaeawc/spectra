# Release checklist

`spectra-release.pub` in this directory is the committed Ed25519 public key
that consumers use to verify Spectra release manifests. The matching private
seed signs each manifest and must never be committed to this repository.

The release workflow (`.github/workflows/release.yml`) is fully wired; it
refuses to sign until the one-time gates below are in place. Full context is
in [docs/operations/releasing.md](../../docs/operations/releasing.md).

## One-time gates (repository owner)

1. **Generate the signing key** on a trusted machine, outside the repo, with
   the release tool (`crates/release`, which `scripts/spectra-release.sh`
   builds and runs with the pinned Rust toolchain):

   ```bash
   scripts/spectra-release.sh keygen \
     --private-out ~/spectra-release.key \
     --public-out packaging/release/spectra-release.pub
   ```

   The command prints the key id. Keep an offline backup of
   `~/spectra-release.key`.

2. **Commit the public key** at exactly `packaging/release/spectra-release.pub`
   (one line, base64) through a reviewed PR to `main`.
   `scripts/release-manifest.sh` fails if the file is missing or empty, and it
   embeds this key's id in every manifest.

3. **Create the `release` environment** (Settings, Environments, New
   environment, name `release`):
   - No required reviewers: a tag push releases with no approval step.
   - Deployment branches and tags: "Selected branches and tags", add a tag
     rule `v*`.
   - Environment secret `SPECTRA_RELEASE_ED25519_KEY` = the full contents of
     `~/spectra-release.key`. It must be an environment secret, not a
     repository secret, so only the `sign` job can read it.

   With `gh`:

   ```bash
   gh api -X PUT repos/tinkworks/spectra/environments/release \
     -F 'deployment_branch_policy[protected_branches]=false' \
     -F 'deployment_branch_policy[custom_branch_policies]=true'
   gh api -X POST repos/tinkworks/spectra/environments/release/deployment-branch-policies \
     -f name='v*' -f type=tag
   gh secret set SPECTRA_RELEASE_ED25519_KEY --env release \
     -R tinkworks/spectra < ~/spectra-release.key
   ```

4. **Protect `v*` tags with a ruleset** (Settings, Rules, Rulesets, New tag
   ruleset): target `refs/tags/v*`, restrict creations, updates and
   deletions, and block force pushes, with a bypass only for release
   maintainers. A matching tag push signs and publishes a release with no
   further approval, so this ruleset is the gate on who can release.

5. **Homebrew tap deploy key**: the `homebrew-tap` job pushes each stable
   release's formula to `kaeawc/homebrew-tap` with an SSH deploy key that can
   write to that one repository only. Generate it on a trusted machine,
   outside any repo, with no passphrase:

   ```bash
   ssh-keygen -t ed25519 -N '' -C 'spectra release -> homebrew-tap' \
     -f ~/spectra-tap-deploy-key
   gh repo deploy-key add ~/spectra-tap-deploy-key.pub -R kaeawc/homebrew-tap \
     --allow-write --title 'spectra release workflow'
   gh secret set HOMEBREW_TAP_DEPLOY_KEY --env release \
     -R tinkworks/spectra < ~/spectra-tap-deploy-key
   rm ~/spectra-tap-deploy-key ~/spectra-tap-deploy-key.pub
   ```

   Like the signing key, it must be a `release` environment secret. Without
   it the `codesign` job's preflight (`scripts/release-secrets-check.sh`)
   warns before anything is published, the GitHub release still publishes,
   and the `homebrew-tap` job skips; revoke the deploy key on the tap to cut
   off the workflow.

6. **macOS signing and notarization**: the `codesign` job signs `spectra`,
   `spectra-mcp` and `spectra-helper` in both darwin archives with a
   Developer ID Application identity and the hardened runtime, then submits
   them to Apple's notary service. Create these `release` environment
   secrets:

   | Secret | Value |
   | --- | --- |
   | `MACOS_SIGNING_P12_BASE64` | `base64 -i DeveloperID.p12` of a .p12 holding exactly one Developer ID Application certificate and its private key |
   | `MACOS_SIGNING_P12_PASSWORD` | the .p12 export password |
   | `APPSTORE_CONNECT_API_KEY_P8` | the full text of the App Store Connect API key file `AuthKey_<KEYID>.p8` |
   | `APPSTORE_CONNECT_API_KEY_ID` | that key's Key ID |
   | `APPSTORE_CONNECT_API_ISSUER_ID` | the Issuer ID, for a Team key only; leave it unset for an Individual key |

   Export the .p12 from Keychain Access (the "Developer ID Application: …"
   identity, with its private key). Create the API key in App Store Connect
   under Users and Access, Integrations; the Developer role is enough for
   notarization.

   ```bash
   base64 -i DeveloperID.p12 | gh secret set MACOS_SIGNING_P12_BASE64 --env release -R tinkworks/spectra
   gh secret set MACOS_SIGNING_P12_PASSWORD --env release -R tinkworks/spectra
   gh secret set APPSTORE_CONNECT_API_KEY_P8 --env release -R tinkworks/spectra < AuthKey_KEYID.p8
   gh secret set APPSTORE_CONNECT_API_KEY_ID --env release -R tinkworks/spectra
   gh secret set APPSTORE_CONNECT_API_ISSUER_ID --env release -R tinkworks/spectra
   gh variable set SPECTRA_REQUIRE_MACOS_SIGNING --body true -R tinkworks/spectra
   ```

   With none of the secrets set, releases still publish, with a warning, and
   the darwin binaries carry only the linker's ad-hoc signature (enough
   for the tarball, the install script and the Homebrew formula, but not for
   `spectra install-helper --require-signed`). A partial set fails the
   release. Once the secrets exist, set the repository variable
   `SPECTRA_REQUIRE_MACOS_SIGNING` to `true` so a deleted or renamed secret
   fails the release instead of silently shipping unsigned binaries.

7. **crates.io publishing**: the `publish-crates` job publishes `kae-spectra`
   and its dependency closure (listed in
   [docs/operations/releasing.md](../../docs/operations/releasing.md#cratesio))
   from the protected `crates-io`
   environment, and waits for a reviewer's approval on every run.
   - On crates.io (Account Settings, API Tokens), create a token with the
     endpoint scopes `publish-new` and `publish-update` only, and the crate
     scopes `kae-spectra` and `kae-spectra-*` (a pattern's `*` matches only a
     suffix, so `kae-spectra-*` alone would leave out the CLI crate).
   - Create the `crates-io` environment (Settings, Environments): required
     reviewer the repository owner, deployment rule "Selected branches and
     tags" with a tag rule `v*`, and the environment secret
     `CARGO_REGISTRY_TOKEN` = that token. Like the signing key it must be an
     environment secret, so only the `publish-crates` job can read it.

   ```bash
   gh api -X PUT repos/tinkworks/spectra/environments/crates-io --input - <<EOF
   {"reviewers":[{"type":"User","id":$(gh api users/kaeawc -q .id)}],
    "deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
   EOF
   gh api -X POST repos/tinkworks/spectra/environments/crates-io/deployment-branch-policies \
     -f name='v*' -f type=tag
   gh secret set CARGO_REGISTRY_TOKEN --env crates-io -R tinkworks/spectra
   ```

   Before the first publish, check that every crate name in the closure is
   still free on crates.io.

## Per-release steps

1. Run the local checks on a clean `main`:

   ```bash
   make ci
   make release-check     # build, fmt, clippy, test, deny, docs, clean tree
   VERSION=vX.Y.Z make dist   # optional dry run of this machine's archive
   ```

   If this release changes the helper (`crates/helper`), the owner runs the
   launchd VM suite on their Mac first and posts `summary.txt` on the
   release's tracking issue:

   ```bash
   scripts/helper-vm-test.sh    # Tart VM, self-signed identity made inside it, VM deleted on exit
   ```

   It needs no certificate and does not run in CI. See
   [docs/design/helper-vm-test.md](../../docs/design/helper-vm-test.md).

2. Tag and push (the ruleset decides who may):

   ```bash
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```

3. The tag push starts the release workflow, which runs without approval:
   - `build` (matrix, one native runner per target): builds `spectra`,
     `spectra-mcp` and `spectra-helper` with `cargo build --locked --profile
     dist` for `aarch64-apple-darwin`, `x86_64-apple-darwin` and the static
     `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, checks the
     binaries print the tag, and writes a CycloneDX SBOM per archive.
   - `package` (macOS): collects the archives, writes `SHA256SUMS` and
     `checksums.txt`, renders the Homebrew formula and dry-runs the signed
     manifest with a throwaway key. A manual dispatch stops here.
   - `codesign` (macOS, `release` environment): imports the Developer ID
     identity into a temporary keychain, signs the darwin binaries with the
     hardened runtime and a secure timestamp, checks each passes what
     `install-helper --require-signed` checks, notarizes them (one zip
     submission; the release must come back `Accepted`), asks Gatekeeper
     for the ticket, repacks the darwin archives, rewrites `SHA256SUMS`
     and `checksums.txt` and re-renders the Homebrew formula. Without signing secrets it passes
     the archives through unchanged.
   - `sign` (`release` environment): writes and verifies
     `spectra-release.json` and `spectra-release.json.sig`, after checking the
     native archive's `capabilities --json` reports the tag.
   - `attest`: attaches SLSA build provenance and the SBOM to each final
     archive as GitHub artifact attestations (OIDC; no secret involved).
   - `publish`: creates the GitHub release (`--prerelease` for `-` tags) with
     the four `spectra_<tag>_<os>_<arch>.tar.gz` archives, their `.cdx.json`
     SBOMs, `SHA256SUMS`, `checksums.txt`,
     `spectra-release.json`, `spectra-release.json.sig` and `spectra.rb`.
   - `homebrew-verify` (macOS, stable tags only): runs `brew style`,
     `brew audit --strict --online`, `brew install` and `brew test` on the
     rendered formula against the just-published archives, and for a signed
     release checks the installed binaries are still Developer ID signed.
   - `homebrew-tap` (`release` environment, stable tags only): commits the
     formula to `Formula/spectra.rb` in `kaeawc/homebrew-tap` as
     `spectra vX.Y.Z` (`scripts/release-tap.sh`). It never downgrades the
     tap and is a no-op when the tap is already current. The tap's own
     `Formula audit` workflow then audits, installs and tests it again.
   - `publish-crates` (`crates-io` environment, stable tags only, after
     `sign` and `publish`): waits for a reviewer to approve the deployment,
     checks the tag is `v` plus the workspace version, and runs
     `cargo publish --workspace --locked` (`scripts/publish-crates.sh`).

   The crates' version is the workspace version, so bump it before tagging:
   `[workspace.package]`'s `version`, the `version` of every `spectra-*` entry
   in `[workspace.dependencies]`, the crates that state their own version
   (`crates/protocol`, `crates/flow`) when they should move with it, and
   `desktop/Cargo.toml` (`scripts/release-desktop-version.sh`).

4. Check that the tap's `Formula audit` run for the `spectra vX.Y.Z` commit
   passed. If the `homebrew-tap` job failed after the release was published,
   fix the cause and re-run that job; to publish by hand instead:

   ```bash
   gh release download vX.Y.Z -R tinkworks/spectra -p spectra.rb -D /tmp/spectra-formula
   # in a kaeawc/homebrew-tap checkout:
   cp /tmp/spectra-formula/spectra.rb Formula/spectra.rb
   git commit -am "spectra vX.Y.Z" && git push
   ```

5. Smoke the install script against the new release:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/tinkworks/spectra/vX.Y.Z/scripts/install.sh \
     | sh -s -- --version vX.Y.Z --prefix "$(mktemp -d)"
   ```

6. Approve the `crates-io` deployment when the run asks for it, then check the
   crates on crates.io. If `publish-crates` fails part way (a crate that does
   not verify, or crates.io's rate limit on new crates outlasting the job),
   fix the cause and re-run the job: crates already on crates.io are
   skipped, and the rest are published in dependency order.

A `workflow_dispatch` run builds the unsigned archives and the formula only,
audits the formula offline, uploads them as workflow artifacts, and never
signs, publishes or touches the tap. Its `publish-crates-dry-run` job checks
the dispatched version against the workspace version and runs
`cargo publish --workspace --dry-run --locked`; it has no environment and no
token, so it cannot publish.
