#!/bin/sh
# Build wormdrive from this checkout and install it. Run it again to update.
#
#   macOS: Wormdrive.app in /Applications (menu bar app, daemon and `worm`), opened at
#          the end. Needs Rust and the Xcode command line tools.
#   Linux: `worm` and `wormdrived` in ~/.local/bin, run by a systemd user service.
#
#   scripts/install.sh              install, or update
#   scripts/install.sh --uninstall  remove it again (folders, keys and settings stay)
#
# WORMDRIVE_APPS     where the app goes instead of /Applications
# WORMDRIVE_BIN      where `worm` goes instead of the first usable directory on PATH
# WORMDRIVE_SIGN_ID  code signing identity (default: the first one; "-" for none). With a
#                    real one, macOS remembers the permissions you gave across updates.
set -eu

cd "$(dirname "$0")/.."
say() { printf '%s\n' "$*"; }
die() { say "install: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is missing. $2"; }

mac=false
[ "$(uname)" = Darwin ] && mac=true

# Is this `worm` ours? On macOS, a link into the app.
ours() {
    if $mac; then
        case "$(readlink "$1" 2>/dev/null || true)" in */Wormdrive.app/Contents/MacOS/worm) return 0 ;; esac
        return 1
    fi
    [ -x "$1" ] && [ -x "${1}drived" ]
}

# Where `worm` is already, or a directory that's on PATH and ours to write to.
bin_dir() {
    if [ -n "${WORMDRIVE_BIN:-}" ]; then printf %s "$WORMDRIVE_BIN"; return; fi
    for d in "$HOME/.local/bin" /opt/homebrew/bin /usr/local/bin; do
        if ours "$d/worm"; then printf %s "$d"; return; fi
    done
    for d in "$HOME/.local/bin" /opt/homebrew/bin /usr/local/bin; do
        case ":$PATH:" in *":$d:"*) [ -w "$d" ] && { printf %s "$d"; return; } ;; esac
    done
    printf %s "$HOME/.local/bin"
}
bin=$(bin_dir)
app="${WORMDRIVE_APPS:-/Applications}/Wormdrive.app"

quit_app() {
    # By path: a copy somewhere else isn't ours to stop.
    pkill -f "^$app/Contents/MacOS/Wormdrive" 2>/dev/null || true
}

if [ "${1:-}" = --uninstall ]; then
    if $mac; then
        quit_app
        if [ -x "$app/Contents/MacOS/worm" ]; then "$app/Contents/MacOS/worm" stop --uninstall; fi
        rm -rf "$app"
        # Only if it's the link this script made.
        case "$(readlink "$bin/worm" 2>/dev/null || true)" in "$app"/*) rm -f "$bin/worm" ;; esac
    else
        ours "$bin/worm" || die "worm and wormdrived aren't in $bin. Set WORMDRIVE_BIN to where they are."
        "$bin/worm" stop --uninstall
        rm -f "$bin/worm" "$bin/wormdrived"
    fi
    say "Removed. Your folders, keys and settings are untouched."
    exit 0
fi
[ $# -eq 0 ] || die "unknown option $1 (only --uninstall)"

need cargo "Get Rust from https://rustup.rs"
say "Building…"
cargo build --release -p worm -p wormdrived
out=$(cargo metadata --format-version 1 --no-deps | sed 's/.*"target_directory":"\([^"]*\)".*/\1/')/release

if ! $mac; then
    mkdir -p "$bin"
    [ ! -e "$bin/worm" ] || ours "$bin/worm" || die "$bin/worm is something else. Set WORMDRIVE_BIN to another directory."
    install -m 755 "$out/worm" "$out/wormdrived" "$bin/"
    "$bin/worm" restart
    say "Installed in $bin. Next: worm folder create <dir>, or worm join <code>."
    exit 0
fi

need swiftc "Get it with: xcode-select --install"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
new="$tmp/Wormdrive.app"
mkdir -p "$new/Contents/MacOS" "$new/Contents/Resources"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
sed "s/@VERSION@/$version/" app/macos/Info.plist > "$new/Contents/Info.plist"
swiftc -O -swift-version 5 -parse-as-library -target "$(uname -m)-apple-macos14.0" \
    app/macos/Sources/*.swift -o "$new/Contents/MacOS/Wormdrive"
cp "$out/worm" "$out/wormdrived" "$new/Contents/MacOS/"
swiftc -swift-version 5 app/macos/Sources/Glyph.swift app/macos/icon/main.swift -o "$tmp/icon"
"$tmp/icon" "$tmp"
iconutil -c icns "$tmp/AppIcon.iconset" -o "$new/Contents/Resources/AppIcon.icns"

id="${WORMDRIVE_SIGN_ID:-$(security find-identity -v -p codesigning | awk '/^ *1\)/ {print $2}')}"
sign() { codesign --force --sign "${id:--}" "$@" 2>/dev/null; }
sign_all() {
    sign --identifier dev.wormdrive.worm "$new/Contents/MacOS/worm" &&
    sign --identifier dev.wormdrive.daemon "$new/Contents/MacOS/wormdrived" &&
    sign "$new"
}
sign_all || { say "Signing with $id failed; signing without an identity."; id=-; sign_all; }

mkdir -p "$(dirname "$app")"
# An update that was cut off between the two moves below.
[ -e "$app" ] || [ ! -e "$app.old" ] || mv "$app.old" "$app"
rm -rf "$app.new" "$app.old"
ditto "$new" "$app.new"
quit_app
[ ! -e "$app" ] || mv "$app" "$app.old"
mv "$app.new" "$app"
rm -rf "$app.old"
mkdir -p "$bin"
if { [ -e "$bin/worm" ] || [ -L "$bin/worm" ]; } && ! ours "$bin/worm"; then
    say "$bin/worm is something else; leaving it. The command is $app/Contents/MacOS/worm"
else
    ln -sf "$app/Contents/MacOS/worm" "$bin/worm"
fi
"$app/Contents/MacOS/worm" restart
open "$app"
say "Installed $app; look for the wormhole in the menu bar."
case ":$PATH:" in *":$bin:"*) ;; *) say "To use \`worm\` in a terminal, add $bin to your PATH." ;; esac
