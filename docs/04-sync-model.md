# 04 — Sync model

## Overview

- Every device writes its local changes as **records** into its own **append-only log**.
- Devices sync by exchanging the log entries the other side is missing. Each log is identified by `(origin device, sequence number)`, so "what am I missing" is a simple frontier comparison.
- Each device **folds** all logs into a current view of the folder, using **version vectors** to order changes and detect conflicts.
- File content travels separately as **chunks**, fetched on demand from any peer that has them.

This design works the same way for blind peers. They store and forward log entries and chunks without decrypting anything, because log sync needs only `(origin, seq)`, which is plaintext in the envelope.

## Records

```rust
struct Record {
    path: RelPath,              // normalized, NFC
    version: VersionVector,     // see below
    kind: Kind,                 // File | Dir | Symlink | Tombstone
    mode_exec: bool,
    mtime_ns: i64,              // preserved, also used as a conflict tiebreaker
    size: u64,
    content_hash: [u8; 32],     // plain BLAKE3 of full content
    chunks: Vec<(ChunkId, u32)>,// ids + lengths, in order
    symlink_target: Option<String>,
    batch: Option<BatchId>,     // groups records that must be applied together (bursts, .git, see 07)
}
```

On the wire and in storage, a record is wrapped in an **envelope**:

```rust
struct Envelope {
    folder: FolderId,
    origin: DeviceId,           // plaintext: needed for routing and log sync
    seq: u64,                   // plaintext: per-origin, strictly increasing
    ciphertext: Vec<u8>,        // AEAD(record_key, postcard(Record)), AAD = (folder, origin, seq)
    signature: [u8; 64],        // Ed25519 by origin over everything above
}
```

Blind peers can verify signatures (they know the devices' public keys) but can't read records. Details in [06](06-security.md).

## Version vectors

Each device in a folder has a short id (`u32`, assigned at pairing). A version vector maps short ids to counters: `{laptop: 7, desktop: 3}`.

- **Local change** to a path: `vv = current_vv(path); vv[me] += 1`, then write a record.
- **Received record `R`** for a path whose current version is `L`:
  - `R.vv > L` (dominates) → **apply** R.
  - `R.vv ≤ L` → already have it or something newer, so **ignore**.
  - concurrent (neither dominates) → **conflict**, see below.

With one person on several machines, true concurrency is rare. It happens mostly when two devices were edited while unable to reach each other.

## Log exchange

Each device keeps a **frontier**: `origin → highest contiguous seq held`.

```
A → B:  Frontier { laptop: 120, desktop: 88, devbox: 40 }
B → A:  entries from each origin with seq > A's frontier, oldest first
```

- When a device commits new records, it **pushes** them immediately to every connected peer (no polling). The frontier exchange only runs at connect time and as an occasional consistency check.
- Peers forward logs from *every* origin, not just their own, so changes travel transitively and through blind peers.
- Gaps are fine: a device stores out-of-order entries but advances its frontier only over contiguous ranges, and asks again for missing ones.

### Log compaction

Logs grow forever unless compacted. Periodically (e.g. every 10k records), a device writes a **checkpoint**: one record per path whose winning record it authored, plus a marker that says "my entries ≤ seq N are superseded by checkpoint at seq M". Peers holding the checkpoint can drop the superseded entries. Blind peers can do this too, because the checkpoint marker's covered range is in the plaintext envelope header.

## Chunks

- Chunk IDs are **keyed BLAKE3** of the plaintext chunk, so identical content dedupes within a folder without leaking equality to outsiders.
- After applying a record's metadata, the receiver needs the chunks it doesn't already have:
  1. **Local dedup first:** look up each `ChunkId` in the local `chunks` table. If it exists in any local file, copy it from there. This makes renames and moves of large files nearly free: the receiver sees delete + create and finds all the chunks locally.
  2. **Fetch the rest** from peers, in parallel, preferring the lowest-latency peer that has them. Trusted peers serve from their working tree. Blind peers serve encrypted chunks they stored.
- On a trusted device, chunks are encrypted only when sent to a **blind peer** (or fetched from one). Between trusted peers, the QUIC/TLS session already encrypts and authenticates, so chunks go as plaintext inside the session. That saves a layer of AEAD on the hot LAN path.

## Applying remote changes

For each record to apply (or each batch, atomically as far as possible):

1. **Check the local file still matches the index.** `lstat` the target. If it differs from what the index says (an unscanned local edit), stop: scan it first, and the result is either "remote wins" or a conflict.
2. **Assemble content** into a temp file in the **same directory**: `.~wd-<random>.tmp` (hard-excluded from sync, ignored by the watcher). Same directory means same filesystem, so the rename is atomic.
3. Verify the full `content_hash`.
4. Set mode (exec bit) and mtime.
5. **Move the current file to trash** (`folders/<id>/trash/<timestamp>/<path>`), by hard link where possible so it's free.
6. Record the expected stat in the index (echo suppression), then `rename(tmp, target)`.
7. fsync the directory on Linux. On macOS use `F_FULLFSYNC` only for `.git` batches, where durability matters more than latency.

**Deletions** go through trash as well. **Directories** are created as needed and removed only when empty and tombstoned.

### Batches

Records that share a `BatchId` (a burst from `git checkout`, or a `.git` update, see [07](07-git.md)) are applied together: stage every temp file first, then do all the renames in a tight loop, ordered by the batch's rules. It isn't a filesystem transaction, but the inconsistency window shrinks from "seconds of network" to microseconds.

### Trash and version history

- Every overwrite or delete caused by sync keeps the old version in trash for **30 days** (configurable, with a size cap).
- `worm restore <path> [--at <time>]` restores from trash.
- This is the main safety net against sync bugs and against "I deleted it on the other machine".

## Conflicts

When a received record is concurrent with the local version:

1. **Pick a winner deterministically**, so every device computes the same result without coordinating: the later `mtime_ns` wins, and ties go to the larger `DeviceId`.
2. The winner keeps the original path.
3. The loser's content is written to a **conflict copy**: `<name>.<ext>.conflict-<device-name>-<YYYYMMDD-HHMM>`, e.g. `main.rs.conflict-laptop-20261201-2204`. The extension is deliberately broken, so compilers, test runners and globs like `*.rs` don't pick the copy up and break the build. It's named after the loser's origin device and its mtime. Any device that resolves the conflict produces the **same path with the same content**, so duplicate resolutions converge rather than multiplying.
4. The resolving device writes a record with `vv = merge(L, R)` plus an increment of its own counter, and a record for the new conflict-copy file.
5. `worm status` lists outstanding conflict copies, and the user resolves them by deleting the copy.

Edit-vs-delete conflicts: **the edit wins**, and the file comes back. Losing an edit is worse than having to delete a file again.

### Case collisions

If `README.md` and `readme.md` both exist remotely and this device's filesystem is case-insensitive, the second one gets marked `conflict` in the index and isn't written. A notification asks the user to rename one of them. The other devices are unaffected.

## What's synced per entry

| Synced | Not synced |
| --- | --- |
| content, path, type (file/dir/symlink) | owner, group, ACLs |
| executable bit | other permission bits (fixed per device: 0644/0755) |
| mtime | atime, ctime, birth time |
| symlink target (as text; never followed) | extended attributes (v1), resource forks |
| empty directories | hard-link relationships (each is a separate file) |

Line endings are **never** touched.
