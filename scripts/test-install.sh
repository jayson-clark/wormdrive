#!/bin/sh
# Try install.sh with stand-ins for the programs, in a directory of its own. Touches
# nothing that's installed.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
t=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$t"' EXIT
fail() { echo "FAILED: $*" >&2; cat "$t/out" >&2; exit 1; }

mac=false
[ "$(uname)" = Darwin ] && mac=true
os=linux
if $mac; then os=macos; fi
arch=$(uname -m)
[ "$arch" != arm64 ] || arch=aarch64
mkdir -p "$t/home" "$t/bin" "$t/apps" "$t/stubs" "$t/cwd"
# The menu bar app isn't opened, nor the real one stopped.
for p in open pkill; do printf '#!/bin/sh\n' > "$t/stubs/$p"; chmod +x "$t/stubs/$p"; done

# A release whose `worm` is version $1; $2: `ok`, `no-start` or `no-run`.
release() {
    r="$t/release-$1"
    d="$r/files"
    if $mac; then d="$d/Wormdrive.app/Contents/MacOS"; fi
    mkdir -p "$d"
    cat > "$d/worm" <<END
#!/bin/sh
echo "$1 \$*" >> "$t/calls"
[ $2 != no-run ] || exit 1
case "\$1" in
    status) if [ -e "$t/running" ]; then echo '{"running":true}'; else echo '{"running":false}'; fi ;;
    restart) [ $2 = ok ] || { rm -f "$t/running"; exit 1; }; echo $1 > "$t/running" ;;
    stop) rm -f "$t/running" ;;
esac
END
    printf '#!/bin/sh\n' > "$d/wormdrived"
    chmod +x "$d/worm" "$d/wormdrived"
    tar -czf "$r/wormdrive-$os-$arch.tar.gz" -C "$r/files" .
}

# As through `curl | sh`, in a directory with traps for it.
install() {
    v=$1
    shift
    (cd "$t/cwd" && env HOME="$t/home" PATH="$t/stubs:$PATH" WORMDRIVE_BIN="$t/bin" WORMDRIVE_APPS="$t/apps" \
        WORMDRIVE_FROM="file://$t/release-$v" sh -s -- "$@" < "$here/install.sh") > "$t/out" 2>&1
}
version() { "$t/bin/worm" which; tail -1 "$t/calls" | cut -d' ' -f1; }
clean() {
    left=$(find "$t/bin" "$t/apps" -maxdepth 1 \( -name '*.old' -o -name '*.new' \))
    [ -z "$left" ] || fail "left behind: $left"
}

for p in sh build.sh; do printf '#!/bin/sh\ntouch "%s/trap"\n' "$t" > "$t/cwd/$p"; chmod +x "$t/cwd/$p"; done
release 1 ok
release 2 ok
release 3 no-start
release 4 no-run
release 5 no-start

install 1 || fail "installing"
[ "$(version)" = 1 ] && [ "$(cat "$t/running")" = 1 ] || fail "1 isn't running"
[ ! -e "$t/trap" ] || fail "ran what was in the current directory"
clean
install 2 || fail "updating"
[ "$(version)" = 2 ] && [ "$(cat "$t/running")" = 2 ] || fail "2 isn't running"
clean
if install 3; then fail "3 doesn't start, and that was fine"; fi
grep -q "is back" "$t/out" || fail "no word about going back"
[ "$(version)" = 2 ] && [ "$(cat "$t/running")" = 2 ] || fail "2 isn't back"
clean
: > "$t/calls"
if install 4; then fail "4 doesn't run, and that was fine"; fi
grep -q "Nothing was changed" "$t/out" || fail "no word about it"
[ "$(version)" = 2 ] && [ -e "$t/running" ] || fail "2 was touched"
if grep -q "^2 restart" "$t/calls"; then fail "restarted for nothing"; fi
clean
# It wasn't running before: being installed is enough.
rm "$t/running"
install 5 || fail "installing without starting"
[ "$(version)" = 5 ] || fail "5 isn't installed"
clean
install 1 --uninstall || fail "uninstalling"
[ ! -e "$t/bin/worm" ] && [ ! -e "$t/apps/Wormdrive.app" ] || fail "still there"
echo "install.sh: ok"
