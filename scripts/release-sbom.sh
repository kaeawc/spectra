#!/usr/bin/env bash
set -euo pipefail

# Write the CycloneDX SBOM for one release archive.
#
# Usage: scripts/release-sbom.sh <tag> <target-triple> <out.cdx.json>
#
# The archive ships three binaries (spectra, spectra-mcp, spectra-helper), each
# from its own crate. cargo-cyclonedx writes one SBOM per binary for the given
# target, with the dependencies that target compiles; this merges them into one
# CycloneDX 1.5 document whose root component is the release, so the archive
# has one SBOM. Needs cargo-cyclonedx on PATH (taiki-e/install-action installs
# it in the release workflow) and the same Cargo.lock the build used.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_CRATES="cli mcp helper"
BIN_FILES="spectra_bin spectra-mcp_bin spectra-helper_bin"

if [[ $# -ne 3 ]]; then
    echo "Usage: $0 <tag> <target-triple> <out.cdx.json>" >&2
    exit 2
fi
TAG="$1"
TARGET="$2"
OUT="$3"

if ! command -v cargo-cyclonedx >/dev/null 2>&1; then
    echo "error: cargo-cyclonedx is not on PATH; install it (cargo install --locked cargo-cyclonedx) or set SKIP_SBOM=1 for a local build" >&2
    exit 1
fi

# cargo-cyclonedx writes next to each workspace member's Cargo.toml and always
# covers the whole workspace, so collect the three files and remove them all.
cleanup() {
    rm -f "$ROOT"/crates/*/*_bin.cdx.json
}
trap cleanup EXIT
cleanup
(cd "$ROOT" && cargo cyclonedx --manifest-path crates/cli/Cargo.toml --format json \
    --spec-version 1.5 --describe binaries --target "$TARGET")

files=()
read -r -a crates <<<"$BIN_CRATES"
read -r -a names <<<"$BIN_FILES"
for i in "${!crates[@]}"; do
    f="$ROOT/crates/${crates[$i]}/${names[$i]}.cdx.json"
    if [[ ! -s "$f" ]]; then
        echo "error: cargo cyclonedx did not write $f" >&2
        exit 1
    fi
    files+=("$f")
done

# Component bom-refs embed the checkout path for workspace crates
# (path+file:///<runner path>#...); strip it so the SBOM names no build host.
python3 -I - "$TAG" "$ROOT" "$OUT" "${files[@]}" <<'PY'
import json
import sys

tag, root, out, *paths = sys.argv[1:]
prefix = "path+file://" + root


def clean(text):
    return text.replace(prefix, "path+file://.")


boms = [json.loads(clean(open(p, encoding="utf-8").read())) for p in paths]

root_ref = "spectra@" + tag
components = {}
dependencies = {}
roots = []
for bom in boms:
    top = bom["metadata"]["component"]
    roots.append(top["bom-ref"])
    top = dict(top, type="application")
    components.setdefault(top["bom-ref"], top)
    for comp in bom.get("components", []):
        components.setdefault(comp["bom-ref"], comp)
    for dep in bom.get("dependencies", []):
        merged = dependencies.setdefault(dep["ref"], set())
        merged.update(dep.get("dependsOn", []))

dependencies[root_ref] = set(roots)
first = boms[0]
doc = {
    "bomFormat": "CycloneDX",
    "specVersion": first["specVersion"],
    "version": 1,
    "metadata": {
        "timestamp": first["metadata"]["timestamp"],
        "tools": first["metadata"]["tools"],
        "component": {
            "type": "application",
            "bom-ref": root_ref,
            "name": "spectra",
            "version": tag,
            "licenses": [{"license": {"id": "MIT"}}],
        },
    },
    "components": [components[k] for k in sorted(components)],
    "dependencies": [{"ref": k, "dependsOn": sorted(v)} for k, v in sorted(dependencies.items())],
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
echo "Wrote $OUT"
