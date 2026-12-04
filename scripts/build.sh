#!/bin/sh
# Build what gets installed, into a directory: Wormdrive.app on macOS, `worm` and
# `wormdrived` elsewhere. Used by install.sh and by the release workflow.
#
#   scripts/build.sh <dir> [rust target]
#
# WORMDRIVE_SIGN_ID  macOS code signing identity (default: the first one; "-" for none).
#                    With a real one, macOS remembers the permissions you gave across
#                    updates.
set -eu

[ $# -ge 1 ] || { echo "usage: scripts/build.sh <dir> [rust target]" >&2; exit 1; }
mkdir -p "$1"
dest=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
say() { printf '%s\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || { say "build: $1 is missing. $2" >&2; exit 1; }; }

need cargo "Get Rust from https://rustup.rs"
target=${2:-$(rustc -vV | sed -n 's/^host: //p')}
# Without debug info: it makes the Linux binaries ten times as big.
CARGO_PROFILE_RELEASE_DEBUG=false cargo build --release --locked --target "$target" -p worm -p wormdrived
out=$(cargo metadata --format-version 1 --no-deps | sed 's/.*"target_directory":"\([^"]*\)".*/\1/')/$target/release

case "$target" in
    *-apple-darwin) ;;
    *) install -m 755 "$out/worm" "$out/wormdrived" "$dest/"; exit 0 ;;
esac

need swiftc "Get it with: xcode-select --install"
arch=${target%%-*}
[ "$arch" != aarch64 ] || arch=arm64
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
app="$dest/Wormdrive.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
# macOS takes only numbers: 0.2.0 for 0.2.0-rc.1.
version=$(sed -n 's/^version = "\([0-9.]*\).*"/\1/p' Cargo.toml | head -1)
sed "s/@VERSION@/$version/" app/macos/Info.plist > "$app/Contents/Info.plist"
swiftc -O -swift-version 5 -parse-as-library -target "$arch-apple-macos14.0" \
    app/macos/Sources/*.swift -o "$app/Contents/MacOS/Wormdrive"
cp "$out/worm" "$out/wormdrived" "$app/Contents/MacOS/"
swiftc -swift-version 5 app/macos/Sources/Glyph.swift app/macos/icon/main.swift -o "$tmp/icon"
"$tmp/icon" "$tmp"
iconutil -c icns "$tmp/AppIcon.iconset" -o "$app/Contents/Resources/AppIcon.icns"

id="${WORMDRIVE_SIGN_ID:-$(security find-identity -v -p codesigning | awk '/^ *1\)/ {print $2}')}"
id="${id:--}"
sign() { codesign --force --sign "$id" "$@"; }
sign_all() {
    sign --identifier dev.wormdrive.worm "$app/Contents/MacOS/worm" &&
    sign --identifier dev.wormdrive.daemon "$app/Contents/MacOS/wormdrived" &&
    sign "$app"
}
sign_all || { say "Signing with $id failed; signing without an identity."; id=-; sign_all; }
