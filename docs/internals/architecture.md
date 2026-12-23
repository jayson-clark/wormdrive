# Overview & architecture

## Core concepts

| Term | Meaning |
| --- | --- |
| **Device** | One installation of wormdrive. Identified by an Ed25519 keypair (its `DeviceId` is the public key). |
| **Folder** | A directory tree synced between devices. Has a random `FolderId` and a 256-bit **folder key**. A device can sync many folders. |
| **Trusted device** | A device that holds the folder key. It can read and write the folder's plaintext. Your laptop, desktop, dev box. |
| **Blind peer** | A device that participates in a folder *without* the folder key. It stores and forwards encrypted records and chunks so trusted devices don't need to be online at the same time. |
| **Record** | One signed, encrypted entry describing a change to a path (new content, deletion, metadata). See [the sync model](./sync-model.md). |
| **Chunk** | A content-defined piece of a file's content, addressed by a keyed BLAKE3 hash. |
| **Log** | Each device's append-only sequence of records it authored. Sync is exchanging logs. |

## Topology

Every device is a full peer, and any two devices that can reach each other sync directly. There's no coordinator.

```
      laptop ◀────── LAN, direct ──────▶ desktop
         ▲                                  ▲
         │ internet, direct or relayed      │
         ▼                                  ▼
      blind peer (VPS, NAS) ◀────────▶ remote dev box
```

- **Both online:** devices sync directly, so latency is bounded by the network RTT.
- **Only one online:** changes go to the blind peer (if one is configured) and the other device picks them up when it comes online.
- **No blind peer:** works like Syncthing. Changes propagate when two devices are online at the same time.

Changes travel transitively. If the laptop and remote box never meet, they still converge through the desktop or blind peer, because every peer stores and forwards every device's log.

## Components

```
┌────────────────────────────── wormdrived (daemon) ──────────────────────────────┐
│                                                                                 │
│  ┌──────────┐   ┌────────────┐   ┌──────────┐   ┌───────────┐   ┌────────────┐  │
│  │ Watcher  │──▶│  Ignore    │──▶│ Scanner  │──▶│  Index    │──▶│ Sync       │  │
│  │ (OS      │   │  engine    │   │ (stat,   │   │ (SQLite)  │   │ engine     │  │
│  │ events)  │   └────────────┘   │ hash,    │   └───────────┘   │ (logs, VVs,│  │
│  └──────────┘                    │ chunk)   │         ▲         │ conflicts) │  │
│                                  └──────────┘         │         └─────┬──────┘  │
│  ┌──────────┐   ┌────────────┐                        │               │         │
│  │ Applier  │◀──│  Crypto    │◀───────────────────────┴───────────────┤         │
│  │ (temp +  │   │            │                                        ▼         │
│  │ rename,  │   └────────────┘                                 ┌────────────┐   │
│  │ trash)   │                                                  │ Net (iroh) │◀──┼──▶ peers
│  └──────────┘                                                  └────────────┘   │
│                                                                                 │
│  Control socket (Unix domain socket)              ◀──── `worm` CLI, tray app    │
└─────────────────────────────────────────────────────────────────────────────────┘
```

A single long-running daemon (`wormdrived`) per user owns all folders. The `worm` CLI and the menu bar app talk to it over a local control socket ([the background service](./service.md)): status, stopping, reloading. For the rest, such as pairing, removing a device or `worm status` per folder, `worm` uses the folder's SQLite index directly and tells the daemon to look again, so it works with the daemon off too.

## Crate layout (Cargo workspace)

```
crates/
  wormdrive-core/     # data model (paths, records, version vectors), config, control socket,
                      # update check, looking up paths on disk
  wormdrive-ignore/   # layered ignore engine (wraps the `ignore` crate)
  wormdrive-watch/    # platform watchers + debounce/settle pipeline
  wormdrive-index/    # SQLite-backed local index + log storage
  wormdrive-scan/     # ignore-pruned parallel walk; stat compare, hash + chunk, index commit
  wormdrive-chunk/    # FastCDC chunking + BLAKE3 hashing
  wormdrive-crypto/   # key hierarchy, AEAD, signing, membership, pairing, recovery kit
  wormdrive-net/      # iroh endpoint, wire protocol, peer sessions
  wormdrive-sync/     # sync engine: log exchange, reconciliation, conflict handling, applier
  wormdrive-git/      # git-aware .git handling
  wormdrived/         # daemon binary
  worm/               # CLI binary
```

Each crate should be testable on its own. In particular, `wormdrive-sync` must run against an in-memory transport and filesystem so the reconciliation logic can be fuzzed and simulation-tested (lots of devices, random partitions, random edits, then check that everything converges).

## Technology choices

| Concern | Choice | Why |
| --- | --- | --- |
| Language | Rust | Performance, memory safety, good OS integration |
| Async runtime | `tokio` | Ecosystem standard; required by iroh |
| Transport | `iroh` (QUIC) | Dial by public key, hole punching, relay fallback, local discovery |
| Hashing | `blake3` | Very fast, SIMD and multithreaded, has a built-in keyed mode |
| Chunking | `fastcdc` | Fast content-defined chunking |
| AEAD | XChaCha20-Poly1305 (`chacha20poly1305`) | Random nonces are safe, fast without AES-NI |
| Signatures | Ed25519 (`ed25519-dalek`) | Same keys iroh uses for node identity |
| Post-quantum | ML-KEM and ML-DSA (`aws-lc-rs`) | Combined with X25519 and Ed25519 ([security](./security.md#post-quantum-cryptography)) |
| Key derivation | HKDF-SHA256 (`hkdf`), Argon2id for passphrases | Standard |
| Ignore matching | `ignore` crate (from ripgrep) | Correct, fast gitignore semantics |
| Watching | `notify` on macOS and Windows, custom inotify backend on Linux | See [change detection](./change-detection.md) |
| Local DB | SQLite (`rusqlite`, WAL mode) | Battle-tested, easy to inspect when debugging |
| Serialization | `postcard` (serde) with explicit versioning | Compact, fast, pure Rust |

## Where state lives

- **Inside the synced folder:** only things the user owns: their files, `.wormignore`, `.gitignore`. wormdrive puts **no** hidden metadata directory in the tree, apart from short-lived temp files during writes (see [the sync model](./sync-model.md#applying-remote-changes)).
- **Per-device state:** `$XDG_DATA_HOME/wormdrive/` (Linux), `~/Library/Application Support/wormdrive/` (macOS):
  - `device.key`: device identity key (mode 0600; the OS keychain is planned, see [security](./security.md#keys))
  - `keys/<FolderId>`: the folder's keys, one per epoch (mode 0600)
  - `folders/<FolderId>/index.db`: index, logs and membership list
  - `folders/<FolderId>/trash/`: versions replaced or deleted by sync
- **Config:** `$XDG_CONFIG_HOME/wormdrive/config.toml`: folders (id, membership root, path, ignore settings), an address book of devices, and settings (see [configuration](../reference/configuration.md)). Global ignore rules are in `ignore` beside it. No secrets.
