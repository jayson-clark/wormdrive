# wormdrive

Fast, end-to-end encrypted, peer-to-peer file sync built for developers.

Work in a synced directory on any of your machines and the changes show up on the others in well under a second. Build output, dependency folders and other regenerable junk never sync. Things git deliberately leaves out but you still want everywhere (`.env`, local config, uncommitted work, even your `.git` state) do.

> Status: milestones M0–M3 done: ignore engine, scanner, local index, live watching, sync over iroh, and efficient transfer (local dedup and clones, parallel multi-peer fetching, small changes inline). Peers are still added by hand and records aren't signed or encrypted beyond the QUIC session (M4); `.git` syncs file by file until git-aware sync (M6). See [`docs/`](docs/README.md) and the [roadmap](docs/08-roadmap.md).

Sync a folder between two machines (M2: peers are added by hand; the folder token holds the folder key, so keep it private):

```sh
cargo build --release
# machine A
worm id                                      # prints A's device id
worm folder create ~/code                    # prints `worm folder join <dir> <token>`
worm peer add b <B's id> --addr <B's host>:7464
wormdrived                                   # runs in the foreground, logs every change
# machine B
worm folder join ~/code <token>
worm peer add a <A's id> --addr <A's host>:7464
wormdrived
worm status                                  # logs, pending, conflicts, held dirs, trash
```

Day to day:

```sh
worm restore <path> [--at 2h] [--list]       # bring back what sync replaced or deleted (30 days)
worm ignore <path>                           # add to .wormignore
worm allow <dir>                             # sync a dir the big-directory guard held back
worm folder create <dir> --git ignore        # don't sync .git (safer until M6)
```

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
