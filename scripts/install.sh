#!/bin/sh
# Paddock installer for Linux and macOS.
#   curl -fsSL https://raw.githubusercontent.com/brandongraff-dev/Paddock/main/scripts/install.sh | sh
# Optional: PADDOCK_VERSION=0.1.0  PADDOCK_INSTALL_DIR=/some/dir
# Testing: PADDOCK_BASE_URL=http://127.0.0.1:8000 serves <base>/download/v<ver>/<files> (needs PADDOCK_VERSION).
set -eu

REPO="brandongraff-dev/Paddock"
BASE=${PADDOCK_BASE_URL:-"https://github.com/$REPO/releases"}
BASE=${BASE%/}

say() { printf '%s\n' "$*"; }
die() { printf 'paddock install: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required"
if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "need sha256sum or shasum to verify the download"
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) die "unsupported OS $(uname -s) (Windows: use scripts/install.ps1)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) die "unsupported CPU $(uname -m)" ;;
esac

if [ -n "${PADDOCK_INSTALL_DIR:-}" ]; then
  dir=$PADDOCK_INSTALL_DIR
elif [ -w /usr/local/bin ]; then
  dir=/usr/local/bin
else
  dir=$HOME/.local/bin
fi

if [ -n "${PADDOCK_VERSION:-}" ]; then
  ver=${PADDOCK_VERSION#v}
else
  [ -z "${PADDOCK_BASE_URL:-}" ] || die "PADDOCK_BASE_URL needs PADDOCK_VERSION"
  # The /releases/latest URL redirects to .../tag/vX.Y.Z
  tag=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$BASE/latest") || die "could not find the latest release"
  ver=${tag##*/v}
fi
[ -n "$ver" ] || die "could not determine version"

name="paddock_${ver}_${os}_${arch}"
say "Paddock installer. This will:"
say "  1. download $name.tar.gz from github.com/$REPO (release v$ver)"
say "  2. verify its sha256 against sha256sums.txt from the same release"
say "  3. install one file, 'paddock', into $dir"
say "It changes nothing else. Nothing is sent anywhere."
say ""

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

curl -fsSL -o "$tmp/$name.tar.gz" "$BASE/download/v$ver/$name.tar.gz" || die "download failed"
curl -fsSL -o "$tmp/sha256sums.txt" "$BASE/download/v$ver/sha256sums.txt" || die "could not download sha256sums.txt"

want=$(awk -v f="$name.tar.gz" '$2==f || $2=="*"f {print $1}' "$tmp/sha256sums.txt")
[ -n "$want" ] || die "no checksum listed for $name.tar.gz"
got=$(sha "$tmp/$name.tar.gz")
[ "$want" = "$got" ] || die "checksum mismatch (wanted $want, got $got); not installing"
say "checksum ok"

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
mkdir -p "$dir"
cp "$tmp/$name/paddock" "$dir/paddock.new"
chmod 755 "$dir/paddock.new"
mv "$dir/paddock.new" "$dir/paddock"

say ""
say "Installed $dir/paddock (v$ver). The horse is in the stable."
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "Note: $dir is not on your PATH. Add it, e.g.  export PATH=\"$dir:\$PATH\"" ;;
esac
say ""
say "Next steps:"
say "  paddock arm      plant the decoys"
say "  paddock test     trip one on purpose and see a card"
say "  paddock disarm   remove every decoy again"
