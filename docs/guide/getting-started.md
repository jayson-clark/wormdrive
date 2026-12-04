# Getting started

Wormdrive runs on macOS 14 or later and on Linux.

## Install

```sh
curl -fsSL https://github.com/jayson-clark/wormdrive/releases/latest/download/install.sh | sh
```

On a Mac this installs Wormdrive.app, which lives in the menu bar, and the `worm` command. On Linux it installs `worm` and a background service.

Wormdrive tells you when there's a new version; `worm update` installs it. To uninstall (your folders, keys and settings stay):

```sh
curl -fsSL https://github.com/jayson-clark/wormdrive/releases/latest/download/install.sh | sh -s -- --uninstall
```

::: details Build it yourself
In a checkout, `scripts/install.sh` builds and installs that instead. It needs Rust and, on a Mac, the Xcode command line tools. Run it with `--uninstall` to remove it.
:::

## Sync a folder

On the first machine:

```sh
worm folder create ~/code
worm pair
```

`worm pair` shows a one-time code, good for 10 minutes. On the second machine, after installing:

```sh
worm join <code>
```

The folder goes to the same place as on the first machine. Add `--to <dir>` to put it somewhere else.

On a Mac, you can do all of this from the menu bar instead.

## See what it's doing

```sh
worm status       # each folder: what's waiting, conflicts, what's in the trash
worm peers        # your other devices: connected or not, and how fast
```

Wormdrive starts when you log in. `worm stop` stops it until `worm start` or the next login.

On a Linux machine you don't stay logged in to, run `loginctl enable-linger` once so it keeps running.

## Next

- [Make a recovery kit](./lost-devices.md#make-a-recovery-kit), so losing your devices doesn't mean losing your keys.
- [Choose what syncs](./ignoring-files.md).
- [Add an always-on machine](./blind-peers.md), so your devices don't have to be on at the same time.
