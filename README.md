<div align="center">

<img src="docs/public/icon.png" width="160" alt="The Wormdrive icon, a wormhole">

# Wormdrive

**Your code, on all your machines.**

Save a file on one and it's on the others in well under a second.<br>
Encrypted end to end, with no server in between.

[![CI](https://github.com/jayson-clark/wormdrive/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jayson-clark/wormdrive/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jayson-clark/wormdrive?color=0f766e)](https://github.com/jayson-clark/wormdrive/releases/latest)
![macOS and Linux](https://img.shields.io/badge/runs%20on-macOS%20%7C%20Linux-e8834f)

[Documentation](https://jayson-clark.github.io/wormdrive/) · [Getting started](https://jayson-clark.github.io/wormdrive/guide/getting-started) · [Roadmap](https://jayson-clark.github.io/wormdrive/development/roadmap)

</div>

## Install

On macOS 14+ or Linux:

```sh
curl -fsSL https://github.com/jayson-clark/wormdrive/releases/latest/download/install.sh | sh
```

On a Mac you get a menu bar app and the `worm` command. On Linux, `worm` and a background service. `worm update` installs new versions.

## Use it

On the first machine:

```sh
worm folder create ~/code
worm pair                     # shows a one-time code
```

On the second:

```sh
worm join <code>
```

That's it. `worm status` shows what's syncing.

## What it does

- **Skips the junk.** `node_modules`, `target` and other build output never sync. Your `.gitignore` is respected, but [`.env` files still come along](https://jayson-clark.github.io/wormdrive/guide/ignoring-files).
- **Syncs git safely.** Branches, stashes and uncommitted work move with you. If history diverges, [both sides are kept](https://jayson-clark.github.io/wormdrive/guide/git).
- **Connects directly.** Over your local network, [your tailnet](https://jayson-clark.github.io/wormdrive/guide/networks) or the internet, with no account.
- **Works while they're off.** An always-on [blind peer](https://jayson-clark.github.io/wormdrive/guide/blind-peers) passes changes along without being able to read them.
- **Keeps old versions.** What sync replaces or deletes [stays in the trash](https://jayson-clark.github.io/wormdrive/guide/conflicts-and-restore) for 30 days.
- **Post-quantum encryption.** [How it works](https://jayson-clark.github.io/wormdrive/internals/security).

> [!NOTE]
> Wormdrive is new. Keep backups. Its cryptography hasn't had an outside review yet.

## Development

```sh
cargo test --workspace        # run the tests
scripts/install.sh            # build this checkout and install it
cd docs && npm install && npm run dev    # the docs site
```

[Architecture](https://jayson-clark.github.io/wormdrive/internals/architecture) is the place to start reading.

## License

[MIT](LICENSE). Security problems: see [SECURITY.md](SECURITY.md).
