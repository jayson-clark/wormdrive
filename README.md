# wormdrive

Fast, end-to-end encrypted, peer-to-peer file sync built for developers.

Work in a synced directory on any of your machines and the changes show up on the others in well under a second. Build output, dependency folders and other regenerable junk never sync. Things git deliberately leaves out but you still want everywhere (`.env`, local config, uncommitted work, even your `.git` state) do.

> Status: milestones M0–M7 done: ignore engine, scanner, local index, live watching, sync over iroh, efficient transfer (local dedup and clones, parallel multi-peer fetching, small changes inline), security (records encrypted and signed, pairing with a one-time code, a recovery kit), and blind peers: an always-on machine that stores and forwards your folders without their keys. Network modes `default` / `tailnet-only` / `lan-only`, Tailscale integration, and device removal with key rotation. Git repositories sync as a unit: a repo's changes are published once git is done, applied in order under `index.lock`, and diverged history keeps both sides (`refs/wormdrive/conflicts/…`). See [`docs/`](docs/README.md) and the [roadmap](docs/08-roadmap.md).

## Install

```sh
scripts/install.sh               # from a checkout; run it again to update, --uninstall to remove
```

On a Mac this installs Wormdrive.app, which lives in the menu bar: add folders and devices there. If syncing is ever stopped, open the app again. On Linux it installs `worm` and a background service.

## Use it from a terminal

```sh
# machine A
worm folder create ~/code                    # a new folder with a fresh key
worm start                                   # sync in the background, now and at every login
worm pair                                    # shows a one-time code
# machine B
worm join <code>                             # same path as on A, or --to <dir>
worm start
worm status                                  # members, logs, pending, conflicts, held dirs, trash
worm peers                                   # connections: path and round-trip time
```

`worm stop` stops syncing until `worm start` or the next login. See [the app and the service](docs/09-app-and-service.md).

The code carries A's addresses, so B finds A on the same network or tailnet. Elsewhere, add `--from <A's host or IP>`. `worm pair --qr` also shows it as a QR code.

Day to day:

```sh
worm restore <path> [--at 2h] [--list]       # bring back what sync replaced or deleted (30 days)
worm ignore <path>                           # add to .wormignore
worm allow <dir>                             # sync a dir the big-directory guard held back
worm folder create <dir> --git ignore        # don't sync .git (each machine keeps its own)
worm recovery-kit                            # back up every folder key under a 24-word phrase
worm recover <kit>                           # set the kit's folders up on a new device
worm peer add <name> <id> --addr <host:port> # extra addresses for a paired device
worm device list                             # members of each folder
worm device remove <name>                    # lost or retired device: remove it, rotate the key
worm device remove <name> --keep <other>     # ...and keep a device it had added (asked otherwise)
worm device reset                            # on a removed device: a new identity, to pair it again
worm folder remove --purge <dir>             # stop syncing it here, and delete its keys and history (files stay)
```

A blind peer (a VPS, a NAS) keeps your devices in sync while they're off, without being able to read anything:

```sh
worm pair                                    # on a trusted device
worm join <code> --blind                     # on the blind peer
```

Settings are in `config.toml` (in `~/.config/wormdrive`), all optional. A misspelled one is an error:

```toml
[network]
mode = "tailnet-only"   # "default" (discovery + relays) | "tailnet-only" | "lan-only"
# relays = ["https://relay.example.com"]   # your own iroh-relay servers, in default mode

[device]
trash_days = 30         # how long replaced and deleted files are kept
mdns = true             # find other devices on the local network
blind_only = false      # on a blind peer: refuse to run if it ever holds a folder key

[guard]                 # hold back a directory that gains this much in `window_secs`
files = 5000
mb = 500
window_secs = 60
```

Rules for a single folder on this device are described in [docs/02](docs/02-ignore-rules.md).

Other tools:

```sh
./target/release/worm scan <dir>            # index a folder, print counts and timings
./target/release/worm watch <dir>           # keep the index live; logs each change with latency
./target/release/worm check-ignore <path>... # verdict + deciding rule
./target/release/worm ls-ignored             # pruned trees with sizes
./target/release/worm ls-rescued             # files synced only via the rescue list
```

## Goals

- **Near-instant sync.** Save on one machine and the file appears on the other within ~50 ms on a LAN, a few hundred ms over the internet.
- **Developer-aware ignoring.** Respects `.gitignore`, ships sensible defaults, and adds a `.wormignore` that can override both.
- **Peer-to-peer.** No central server required. Devices talk directly, on the LAN or across NATs.
- **End-to-end encrypted.** An optional always-on "blind peer" (VPS, NAS, Raspberry Pi) can store and forward your data without being able to read it.
- **Git-aware.** Syncs `.git` safely, without corrupting repos.
- **Efficient.** Only changed chunks cross the wire, ignored trees are never watched, restarts don't re-hash.

## Non-goals (for v1)

- Multi-user sharing. The architecture leaves room for it; see [roadmap](docs/08-roadmap.md).
- Windows (planned after v1; macOS and Linux first).
- Mobile clients or a web UI.
- Replacing git. wormdrive moves your working state between your machines; git is still how you publish work.
