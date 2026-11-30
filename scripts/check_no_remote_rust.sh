#!/usr/bin/env bash
# Core/remote boundary for the Rust workspace: the Rust side of scripts/check_no_remote.sh.
# Cross-machine access (Tailscale, Nebula, the Spectra proxy) belongs to Spectra Remote, so the
# shipped binaries (spectra, spectra-helper, spectra-mcp) must not reach those crates, and the
# protocol crate stays as small as its Go module (no dependencies beyond serde and serde_json).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Crate names: tailscale*, tsnet*, *nebula*, (kae-)spectra-proxy / spectra_proxy.
crate_pattern='tailscale|tsnet|nebula|spectra[-_]proxy'
# Lockfile sources: the same projects fetched by git or under another crate name.
source_pattern='tailscale|slackhq/nebula|kaeawc/spectra-proxy'
shipped=(kae-spectra kae-spectra-helper kae-spectra-mcp)
fail=0

for lock in Cargo.lock desktop/Cargo.lock; do
    [[ -f $lock ]] || continue
    if grep -Eiq "^name = \"[^\"]*($crate_pattern)[^\"]*\"" "$lock" \
        || grep -Eiq "^source = \"[^\"]*($source_pattern)" "$lock"; then
        echo "core boundary: remote crate found in $lock" >&2
        fail=1
    fi
done

for dir in crates/serve crates/rpc; do
    if [[ -d $dir ]]; then
        echo "core boundary: forbidden directory $dir exists" >&2
        fail=1
    fi
done

# `use tailscale::...`, `extern crate nebula`, `spectra_proxy::x(...)`: a path into a remote
# crate, however it got into scope. Interface names like "tailscale0" are not paths.
if hits="$(grep -rnEi --include='*.rs' "(^|[^A-Za-z0-9_])(extern crate +)?[a-z0-9_]*($crate_pattern)[a-z0-9_]*(::| *;)" crates desktop/src 2>/dev/null)"; then
    echo 'core boundary: remote crate path in Rust source:' >&2
    printf '%s\n' "$hits" >&2
    fail=1
fi

# Normal and build edges on every target, as the release builds see them; dev-dependencies
# don't ship (go list -deps ./cmd/... leaves test imports out the same way).
args=()
for p in "${shipped[@]}"; do args+=(-p "$p"); done
if ! tree="$(cargo tree --locked --offline -e normal,build --target all --prefix none --format '{p}' "${args[@]}" 2>/dev/null)" \
    && ! tree="$(cargo tree --locked -e normal,build --target all --prefix none --format '{p}' "${args[@]}")"; then
    echo 'core boundary: could not inspect the cargo dependency tree' >&2
    exit 1
fi
if hits="$(awk '{print $1}' <<< "$tree" | sort -u | grep -Ei "$crate_pattern")"; then
    echo 'core boundary: remote crate in the shipped binaries'"'"' dependencies:' >&2
    printf '%s\n' "$hits" >&2
    fail=1
fi

if ! direct="$(cargo tree --locked --offline -e normal --target all --depth 1 --prefix none --format '{p}' -p kae-spectra-protocol 2>/dev/null)" \
    && ! direct="$(cargo tree --locked -e normal --target all --depth 1 --prefix none --format '{p}' -p kae-spectra-protocol)"; then
    echo 'core boundary: could not inspect kae-spectra-protocol dependencies' >&2
    exit 1
fi
if extra="$(awk 'NR > 1 {print $1}' <<< "$direct" | sort -u | grep -Ev '^(serde|serde_json)$')"; then
    echo 'core boundary: kae-spectra-protocol may depend only on serde and serde_json, found:' >&2
    printf '%s\n' "$extra" >&2
    fail=1
fi

exit "$fail"
