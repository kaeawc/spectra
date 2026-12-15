# Helper VM integration test

!!! note "Status: scripted, awaiting its first run"
    Decided by the owner (2026-12-01, issues [#650](https://github.com/tinkworks/spectra/issues/650)
    and [#1007](https://github.com/tinkworks/spectra/issues/1007)): the VM suite runs in a disposable
    **Tart** VM on the owner's Mac, with a **self-signed identity created inside the VM**. There is
    no real Developer ID. Run it before each release that changes the helper
    (`crates/helper`) and post `summary.txt` on the release's tracking issue. It is not part of CI.
    The script and test were written without a Mac, so the first real run may need fixes.

The helper's launchd `disable`/`enable` methods change system launch daemons as root. Their unit
tests use fakes. This suite runs the real helper code against the real `launchctl`, `codesign` and
filesystem. It can only run in a throwaway VM: it installs a fixture app in `/Applications` and
plists in `/Library/LaunchDaemons`, and disables and re-enables a daemon.

This is the Rust port of the Go suite removed in
[#818](https://github.com/tinkworks/spectra/issues/818).

## The one command

On an Apple silicon Mac with [Tart](https://tart.run/) and Rust (with the `aarch64-apple-darwin`
target), from a checkout of the commit under test:

```bash
scripts/helper-vm-test.sh
```

`--image` picks the Tart image (default `ghcr.io/cirruslabs/macos-sequoia-base:latest`; it needs the
guest agent, so a `-base` image), `--vm-name` names the VM, `--results` the output directory,
`--keep-vm` keeps the VM for debugging. `--dry-run` prints every step and changes nothing; `--help`
lists the options. The first run pulls the image (tens of GB).

## What the script does

1. Checks the host (macOS arm64, `tart exec`, `cargo`, the Rust target).
2. Builds, in the debug profile with `RUSTFLAGS="--cfg spectra_vm_test"`: the test binary
   (`crates/helper/tests/launchd_vm.rs`), `spectra-helper`, and the fixture daemon
   (`crates/helper/examples/vmfixture.rs`), for `aarch64-apple-darwin` in `target/helper-vm`.
3. `tart clone`s the image into a throwaway VM, boots it headless, waits for `tart exec`.
4. Copies the binaries and `scripts/helper-vm/guest.sh` into `/private/var/tmp/spectra-vm`.
5. `guest.sh make-identity`: `security create-keychain`, an `openssl`-generated self-signed
   certificate with the code-signing extended key usage, imported into that keychain and trusted
   for code signing in the VM's system keychain. Only its SHA-1 is recorded.
6. `guest.sh sign-helper` and `build-fixture`: sign `spectra-helper`, and build and sign
   `SpectraVMFixture.app` (nested daemon first, then the bundle) with that identity.
7. `guest.sh run-tests`: runs the suite as root with `SPECTRA_VM_TEST=1`.
8. Copies `results/` out, writes `summary.txt`, exits 0 only if all eight scenarios passed.
9. An `EXIT` trap stops and deletes the VM on success, failure and Ctrl-C.

## The test-only signer allowance

Check 7 of the [launchd mutation design](helper-launchd-mutation.md) needs a verified, non-Apple
team id under Apple's anchor. A self-signed certificate has neither. Under
`--cfg spectra_vm_test`, `launchd::Options` gains `test_signer_sha1`; when set, check 7 is replaced
by `launchd/vmtest.rs`: the bundle must pass `codesign --verify --strict`, the bundle and the
program must satisfy `certificate leaf = H"<sha1>"` (that one certificate), and Apple-signed code is
still refused. The target's team id reads `VMTESTSIGN`.

It cannot reach a shipped build:

- The code exists only under `#[cfg(spectra_vm_test)]`, a plain `rustc` cfg, not a Cargo feature,
  so `--all-features` and `cargo build --release` never compile it.
- `crates/helper/build.rs` fails the build if the cfg is set with `PROFILE=release`.
- Only `scripts/helper-vm-test.sh` sets it, in a debug build.
- With the cfg on but `test_signer_sha1` unset (the default), behaviour is unchanged.

## What the suite checks

`launchd_vm.rs` (`cfg(all(target_os = "macos", spectra_vm_test))`) serves a fresh helper dispatcher
with the real commands on a private socket under `/tmp`, and calls it through
`spectra_host::helperclient::Client`. It never touches an installed helper. The scenarios share one
launchd label, so one test runs them in order and prints `VM-SCENARIO PASS|FAIL <name>`; each
installs its fixture and removes it afterwards.

| Scenario | Proves |
|---|---|
| `DisableThenEnable` | A loaded fixture is disabled (`disable` + `bootout`), then enabled and bootstrapped. `launchctl print` and `print-disabled` agree. The audit log pairs prepare and disable by `token_hash` and never holds the token. |
| `ReplayedTokenActsOnce` | A used token is refused `token_invalid`, with no commands run. |
| `EnableBootstrapsUnloadedDaemon` | `enable` on a disabled, never-loaded daemon runs `bootstrap`, and the job loads. |
| `TargetChangedAfterPrepare` | Rewriting the plist between prepare and execute refuses `target_changed`. |
| `RefusesAppleLabel` | `com.apple.*` refuses `apple_label`. |
| `RefusesSymlinkedPlist` | A symlinked plist refuses `symlink`. |
| `RefusesNonRootPlist` | A plist owned by `admin` refuses `plist_permissions`. |
| `RefusesServiceManagementRule` | A `com.apple.servicemanagement` label rule refuses `managed`. |

Guards: without `SPECTRA_VM_TEST=1` the test returns at once. With it set, the test fails unless it
runs as root and `sysctl kern.hv_vmm_present` is 1, so a stray opt-in on a real Mac changes nothing.
`guest.sh` refuses to run outside a VM for the same reason.

Not covered: the admin-group gate for non-root callers, the installed helper's socket permissions,
and the CLI's confirmation prompt (unit tests cover these).

## Results

`helper-vm-results/<UTC time>/` (git-ignored): `summary.txt` (verdict, commit, image, Tart version,
guest macOS, signer, counts), `test.log`, `audit.jsonl` (token hashes only), `sw_vers.txt`,
`uname.txt`, `identity.txt`, `tart-run.log`. Post `summary.txt` on the release's tracking issue; on a
failure attach `test.log` and `audit.jsonl`. None holds a key or token. The identity exists only in
the VM and is deleted with it.

## Choosing Tart and `tart exec`

Commands run in the guest through `tart exec` and the Tart guest agent, which the Cirrus Labs
`-base` images ship with passwordless `sudo` for `admin`. It needs no network, SSH key or password,
passes the exit code through and streams stdin. See the
[Tart quick start](https://tart.run/quick-start/) and the
[guest agent announcement](https://tart.run/blog/2025/06/01/bridging-the-gaps-with-the-tart-guest-agent/).

## Checking without a Mac

```bash
shellcheck scripts/helper-vm-test.sh scripts/helper-vm/guest.sh
scripts/helper-vm-test.sh --dry-run
RUSTFLAGS="--cfg spectra_vm_test" cargo clippy -p kae-spectra-helper --lib -- -D warnings
```
