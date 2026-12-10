#!/usr/bin/env bash
# The steps of .github/workflows/mobile-prerelease.yml (#1175), which publishes the Spectra Mobile
# bindings (scripts/mobile-bindings.sh) as a GitHub prerelease tagged mobile-core-v<X.Y.Z>-dev.<N>.
#
#   mobile-prerelease.sh version                  the workspace version of kae-spectra-mobile-core
#   mobile-prerelease.sh tag VERSION [N]          the tag to publish, given the existing tag names
#                                                 on stdin: N, or one past the highest dev.<N> of
#                                                 VERSION (1 when there is none); fails if taken
#   mobile-prerelease.sh remote-tags VERSION      the repository's mobile-core-v<VERSION>-dev.*
#                                                 tag names (gh api; GH_REPO, GH_TOKEN)
#   mobile-prerelease.sh package-ios OUT          target/mobile/ios -> OUT: each XCFramework as a
#                                                 zip (SwiftPM binaryTarget layout), its SwiftPM
#                                                 checksum in <zip>.checksum, the Swift files
#                                                 (macOS: ditto, swift)
#   mobile-prerelease.sh package-android OUT      target/mobile/android -> OUT: the .aar and the
#                                                 Kotlin file
#   mobile-prerelease.sh finish DIR TAG SHA REPO NOTES
#                                                 checks DIR holds every asset, writes
#                                                 DIR/SHA256SUMS and the release notes to NOTES
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG=kae-spectra-mobile-core
PREFIX=mobile-core-v
IOS_FRAMEWORKS=(SpectraMobileCore SpectraMobileFlow)
KOTLIN=spectra_mobile_core.kt
AAR=SpectraMobileCore.aar

die() {
  printf 'mobile-prerelease: %s\n' "$*" >&2
  exit 1
}

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 64
}

# Every asset the release carries, SHA256SUMS aside, sorted.
assets() {
  local name
  {
    for name in "${IOS_FRAMEWORKS[@]}"; do
      echo "$name.xcframework.zip"
      echo "$name.xcframework.zip.checksum"
      echo "$name.swift"
    done
    echo "$AAR"
    echo "$KOTLIN"
  } | LC_ALL=C sort
}

cmd_version() {
  cd "$ROOT"
  "${CARGO:-cargo}" metadata --no-deps --format-version 1 |
    python3 -c 'import json, sys
pkg = sys.argv[1]
for p in json.load(sys.stdin)["packages"]:
    if p["name"] == pkg:
        print(p["version"])
        break
else:
    sys.exit(pkg + " is not in the workspace")' "$PKG"
}

cmd_tag() {
  [[ $# -ge 1 && $# -le 2 ]] || usage
  local version=$1 n=${2:-}
  [[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
    die "version must be X.Y.Z, got '$version'"
  [[ -z $n || $n =~ ^[1-9][0-9]{0,8}$ ]] || die "N must be a positive integer, got '$n'"
  local existing
  existing=$(cat)
  if [[ -z $n ]]; then
    local base="$PREFIX$version-dev."
    n=$(printf '%s\n' "$existing" | awk -v base="$base" '
      index($0, base) == 1 {
        rest = substr($0, length(base) + 1)
        if (rest ~ /^[0-9]+$/ && rest + 0 > max) max = rest + 0
      }
      END { print max + 1 }')
  fi
  local tag="$PREFIX$version-dev.$n"
  if grep -Fxq -- "$tag" <<<"$existing"; then
    die "tag $tag already exists"
  fi
  echo "$tag"
}

cmd_remote_tags() {
  [[ $# -eq 1 ]] || usage
  : "${GH_REPO:?set GH_REPO to owner/repo}"
  gh api --paginate "repos/$GH_REPO/git/matching-refs/tags/$PREFIX$1-dev." --jq '.[].ref' |
    sed 's|^refs/tags/||'
}

cmd_package_ios() {
  [[ $# -eq 1 ]] || usage
  [[ $(uname -s) == Darwin ]] || die "package-ios needs macOS (ditto, swift)"
  local out=$1 src="$ROOT/target/mobile/ios" name
  mkdir -p "$out"
  out=$(cd "$out" && pwd)
  for name in "${IOS_FRAMEWORKS[@]}"; do
    [[ -d $src/$name.xcframework ]] || die "$src/$name.xcframework is missing"
    [[ -f $src/swift/$name.swift ]] || die "$src/swift/$name.swift is missing"
    rm -f "$out/$name.xcframework.zip"
    # --keepParent: SwiftPM wants the .xcframework directory at the zip's root.
    (cd "$src" && ditto -c -k --sequesterRsrc --keepParent "$name.xcframework" "$out/$name.xcframework.zip")
    swift package compute-checksum "$out/$name.xcframework.zip" >"$out/$name.xcframework.zip.checksum"
    cp "$src/swift/$name.swift" "$out/"
  done
}

cmd_package_android() {
  [[ $# -eq 1 ]] || usage
  local out=$1 src="$ROOT/target/mobile/android"
  [[ -f $src/$AAR ]] || die "$src/$AAR is missing"
  local kt="$src/kotlin/uniffi/spectra_mobile_core/$KOTLIN"
  [[ -f $kt ]] || die "$kt is missing"
  mkdir -p "$out"
  cp "$src/$AAR" "$kt" "$out/"
}

sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

# The release notes: what the prerelease is and how the app repositories consume it.
notes() {
  local dir=$1 tag=$2 sha=$3 repo=$4
  local url="https://github.com/$repo/releases/download/$tag"
  local core flow
  core=$(<"$dir/SpectraMobileCore.xcframework.zip.checksum")
  flow=$(<"$dir/SpectraMobileFlow.xcframework.zip.checksum")
  cat <<EOF
Spectra Mobile bindings prerelease, built from $sha by \`scripts/mobile-bindings.sh\`. A development build for the app repositories to pin; not a stable release.

## SwiftPM

| Asset | SwiftPM checksum |
| --- | --- |
| \`SpectraMobileCore.xcframework.zip\` | \`$core\` |
| \`SpectraMobileFlow.xcframework.zip\` | \`$flow\` |

\`\`\`swift
.binaryTarget(
    name: "SpectraMobileCore",
    url: "$url/SpectraMobileCore.xcframework.zip",
    checksum: "$core"
),
.binaryTarget(
    name: "SpectraMobileFlow",
    url: "$url/SpectraMobileFlow.xcframework.zip",
    checksum: "$flow"
),
\`\`\`

Compile \`SpectraMobileCore.swift\` into the app target and \`SpectraMobileFlow.swift\` into the packet tunnel extension; never link both frameworks into one target.

## Android

Download \`$AAR\` and \`$KOTLIN\` from $url/. Compile the Kotlin file into the app module, with JNA:

\`\`\`kotlin
dependencies {
    implementation(files("libs/$AAR"))
    implementation("net.java.dev.jna:jna:5.17.0@aar")
}
\`\`\`

\`SHA256SUMS\` lists the SHA-256 of every asset.
EOF
}

cmd_finish() {
  [[ $# -eq 5 ]] || usage
  local dir=$1 tag=$2 sha=$3 repo=$4 notes_file=$5 name
  [[ $tag =~ ^${PREFIX}[0-9]+\.[0-9]+\.[0-9]+-dev\.[1-9][0-9]*$ ]] || die "not a prerelease tag: $tag"
  [[ $sha =~ ^[0-9a-f]{40}$ ]] || die "not a commit SHA: $sha"
  local want got
  want=$(assets)
  got=$(cd "$dir" && find . -maxdepth 1 -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort)
  [[ $got == "$want" ]] || die "$dir holds $(echo "$got" | tr '\n' ' '), want $(echo "$want" | tr '\n' ' ')"
  for name in "${IOS_FRAMEWORKS[@]}"; do
    grep -Eqx '[0-9a-f]{64}' "$dir/$name.xcframework.zip.checksum" ||
      die "$name.xcframework.zip.checksum is not a SwiftPM checksum"
  done
  # shellcheck disable=SC2046 # one asset name per word; the names have no spaces
  (cd "$dir" && sha256 $(assets) >SHA256SUMS)
  notes "$dir" "$tag" "$sha" "$repo" >"$notes_file"
}

main() {
  [[ $# -ge 1 ]] || usage
  local cmd=$1
  shift
  case $cmd in
    version) cmd_version "$@" ;;
    tag) cmd_tag "$@" ;;
    remote-tags) cmd_remote_tags "$@" ;;
    package-ios) cmd_package_ios "$@" ;;
    package-android) cmd_package_android "$@" ;;
    finish) cmd_finish "$@" ;;
    *) usage ;;
  esac
}

main "$@"
