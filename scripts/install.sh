#!/bin/sh
# Install wormdrive, or update it.
#
#   curl -fsSL https://github.com/jayson-clark/wormdrive/releases/latest/download/install.sh | sh
#   ... | sh -s -- --uninstall     remove it again (folders, keys and settings stay)
#
# From a checkout, scripts/install.sh builds and installs that instead (see build.sh).
#
#   macOS: Wormdrive.app in /Applications (menu bar app, daemon and `worm`), opened at
#          the end.
#   Linux: `worm` and `wormdrived` in ~/.local/bin, run by a systemd user service.
#
# WORMDRIVE_APPS  where the app goes instead of /Applications
# WORMDRIVE_BIN   where `worm` goes instead of the first usable directory on PATH
# WORMDRIVE_FROM  download from here instead of the latest release, e.g.
#                 https://github.com/jayson-clark/wormdrive/releases/download/v0.1.0
set -eu

say() { printf '%s\n' "$*"; }
die() { say "install: $*" >&2; exit 1; }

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

# What to install, into $tmp: built here in a checkout, otherwise downloaded.
fetch() {
    if [ -f "$0" ] && [ -f "$(dirname "$0")/build.sh" ]; then
        say "Building…"
        "$(dirname "$0")/build.sh" "$tmp"
        return
    fi
    case "$(uname -m)" in
        arm64 | aarch64) arch=aarch64 ;;
        x86_64 | amd64) arch=x86_64 ;;
        *) die "there's no download for $(uname -m). Build it from a checkout." ;;
    esac
    case "$(uname)" in
        Darwin) os=macos ;;
        Linux) os=linux ;;
        *) die "there's no download for $(uname)." ;;
    esac
    from="${WORMDRIVE_FROM:-https://github.com/jayson-clark/wormdrive/releases/latest/download}"
    say "Downloading…"
    curl -fsSL "$from/wormdrive-$os-$arch.tar.gz" -o "$tmp/wormdrive.tar.gz" || die "couldn't download $from/wormdrive-$os-$arch.tar.gz"
    tar -xzf "$tmp/wormdrive.tar.gz" -C "$tmp"
}

quit_app() {
    # By path: a copy somewhere else isn't ours to stop.
    pkill -f "^$app/Contents/MacOS/Wormdrive" 2>/dev/null || true
}

path_hint() {
    case ":$PATH:" in *":$bin:"*) ;; *) say "To use \`worm\` in a terminal, add $bin to your PATH." ;; esac
}

# In a function, so that a download cut off halfway does nothing.
main() {
    if [ "${1:-}" = --uninstall ]; then
        if $mac; then
            quit_app
            if [ -x "$app/Contents/MacOS/worm" ]; then "$app/Contents/MacOS/worm" stop --uninstall; fi
            rm -rf "$app"
            # Only if it's the link this script made.
            case "$(readlink "$bin/worm" 2>/dev/null || true)" in "$app"/*) rm -f "$bin/worm" ;; esac
        else
            ours "$bin/worm" || die "worm and wormdrived aren't in $bin. Set WORMDRIVE_BIN to where they are."
            # Without systemd there's no service to remove, only a daemon to stop.
            if command -v systemctl >/dev/null 2>&1; then "$bin/worm" stop --uninstall; else "$bin/worm" stop || true; fi
            rm -f "$bin/worm" "$bin/wormdrived"
        fi
        say "Removed. Your folders, keys and settings are untouched."
        exit 0
    fi
    [ $# -eq 0 ] || die "unknown option $1 (only --uninstall)"

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    fetch
    if ! $mac; then
        mkdir -p "$bin"
        [ ! -e "$bin/worm" ] || ours "$bin/worm" || die "$bin/worm is something else. Set WORMDRIVE_BIN to another directory."
        install -m 755 "$tmp/worm" "$tmp/wormdrived" "$bin/"
        "$bin/worm" restart || say "It isn't running in the background yet; see above."
        say "Installed in $bin. Next: worm folder create <dir>, or worm join <code>."
        path_hint
        exit 0
    fi

    mkdir -p "$(dirname "$app")"
    # An update that was cut off between the two moves below.
    [ -e "$app" ] || [ ! -e "$app.old" ] || mv "$app.old" "$app"
    rm -rf "$app.new" "$app.old"
    ditto "$tmp/Wormdrive.app" "$app.new"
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
    path_hint
}
main "$@"
