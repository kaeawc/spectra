#!/usr/bin/env bash
set -euo pipefail

# Write the CycloneDX SBOM for one release archive.
#
# Usage: scripts/release-sbom.sh [--desktop] <tag> <target-triple> <out.cdx.json>
#
# The archive ships three binaries (spectra, spectra-mcp, spectra-helper), each
# from its own crate. cargo-cyclonedx writes one SBOM per binary for the given
# target, with the dependencies that target compiles; this merges them into one
# CycloneDX 1.5 document whose root component is the release, so the archive
# has one SBOM. Needs cargo-cyclonedx on PATH (taiki-e/install-action installs
# it in the release workflow) and the same Cargo.lock the build used.
#
# With --desktop it covers the desktop app instead (desktop/, its own cargo
# workspace and lockfile): one binary, spectra-desktop, and a document whose
# root component is spectra-desktop at the tag.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PRODUCT=spectra
MANIFEST_DIR=crates/cli
# The SBOM files cargo-cyclonedx writes, relative to the repository root.
BIN_FILES="crates/cli/spectra_bin.cdx.json crates/mcp/spectra-mcp_bin.cdx.json crates/helper/spectra-helper_bin.cdx.json"
CLEAN_GLOB="crates/*/*_bin.cdx.json"
if [[ "${1:-}" == "--desktop" ]]; then
    shift
    PRODUCT=spectra-desktop
    MANIFEST_DIR=desktop
    BIN_FILES="desktop/spectra-desktop_bin.cdx.json"
    CLEAN_GLOB="desktop/*_bin.cdx.json"
fi

if [[ $# -ne 3 ]]; then
    echo "Usage: $0 [--desktop] <tag> <target-triple> <out.cdx.json>" >&2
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
# covers the whole workspace, so collect the files and remove them all.
cleanup() {
    # shellcheck disable=SC2086 # the glob is meant to expand
    rm -f "$ROOT"/$CLEAN_GLOB
}
trap cleanup EXIT
cleanup
(cd "$ROOT" && cargo cyclonedx --manifest-path "$MANIFEST_DIR/Cargo.toml" --format json \
    --spec-version 1.5 --describe binaries --target "$TARGET")

files=()
for rel in $BIN_FILES; do
    f="$ROOT/$rel"
    if [[ ! -s "$f" ]]; then
        echo "error: cargo cyclonedx did not write $f" >&2
        exit 1
    fi
    files+=("$f")
done

# Component bom-refs embed the checkout path for workspace crates
# (path+file:///<runner path>#...), and so do the purls of path dependencies
# outside the SBOM's own workspace (the desktop's); strip it so the SBOM names
# no build host.
python3 -I - "$PRODUCT" "$TAG" "$ROOT" "$OUT" "${files[@]}" <<'PY'
import json
import os
import sys
import uuid

product, tag, root, out, *paths = sys.argv[1:]
prefix = "file://" + root


def clean(text):
    return text.replace(prefix, "file://.")


boms = [json.loads(clean(open(p, encoding="utf-8").read())) for p in paths]

root_ref = product + "@" + tag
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
# actions/attest accepts a CycloneDX SBOM only with a serialNumber, which
# cargo-cyclonedx leaves out. Derive it from the product, tag and archive name
# so a rebuild of the same archive gets the same one.
serial = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "spectra-sbom:" + root_ref + ":" + os.path.basename(out)))
doc = {
    "bomFormat": "CycloneDX",
    "specVersion": first["specVersion"],
    "serialNumber": serial,
    "version": 1,
    "metadata": {
        "timestamp": first["metadata"]["timestamp"],
        "tools": first["metadata"]["tools"],
        "component": {
            "type": "application",
            "bom-ref": root_ref,
            "name": product,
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
