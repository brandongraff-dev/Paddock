#!/usr/bin/env bash
# Fill version + sha256 placeholders in packaging templates.
# usage: render-manifests.sh <version> <sha256sums.txt> <outdir>
set -eu
ver=${1:?version}; sums=${2:?sha256sums.txt}; out=${3:?outdir}
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out/winget" "$out/homebrew" "$out/scoop"
sha() { awk -v f="$1" '$2==f || $2=="*"f {print $1}' "$sums"; }
render() { # src dst
  sed -e "s/@VERSION@/$ver/g" \
      -e "s/@SHA_DARWIN_AMD64@/$(sha "paddock_${ver}_darwin_amd64.tar.gz")/g" \
      -e "s/@SHA_DARWIN_ARM64@/$(sha "paddock_${ver}_darwin_arm64.tar.gz")/g" \
      -e "s/@SHA_LINUX_AMD64@/$(sha "paddock_${ver}_linux_amd64.tar.gz")/g" \
      -e "s/@SHA_LINUX_ARM64@/$(sha "paddock_${ver}_linux_arm64.tar.gz")/g" \
      -e "s/@SHA_WINDOWS_AMD64@/$(sha "paddock_${ver}_windows_amd64.zip")/g" \
      -e "s/@SHA_WINDOWS_ARM64@/$(sha "paddock_${ver}_windows_arm64.zip")/g" \
      -e "s/@SHA_SETUP@/$(sha "Paddock-Setup-${ver}.exe")/g" \
      -e "s/@DATE@/$(date -u +%Y-%m-%d)/g" "$1" > "$2"
}
render "$root/packaging/homebrew/paddock.rb" "$out/homebrew/paddock.rb"
render "$root/packaging/scoop/paddock.json" "$out/scoop/paddock.json"
for f in "$root"/packaging/winget/*.yaml; do render "$f" "$out/winget/$(basename "$f")"; done
echo "rendered manifests into $out"
