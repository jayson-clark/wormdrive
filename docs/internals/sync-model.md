# Sync model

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
    batch_end: Option<Frontier>,// on a batch's last record: the author's frontier then (what it may depend on)
}
```

On the wire and in storage, a record is wrapped in an **envelope**:

```rust
struct Envelope {
    folder: FolderId,
    origin: DeviceId,           // plaintext: the writing device (signs the envelope)
    replica: ShortId,           // plaintext: the log it belongs to (see below)
    seq: u64,                   // plaintext: per-replica, strictly increasing
    epoch: u32,                 // plaintext: which folder key encrypted it
    payload: Vec<u8>,           // nonce || AEAD(record_key, padded postcard(Record)),
                                //   AAD = (folder, origin, replica, seq, epoch)
    signature: Vec<u8>,         // Ed25519 (64 bytes) by origin over everything above
}
```

Blind peers can verify signatures (they know the devices' public keys) but can't read records. A trusted device accepts an entry only from a trusted member of the folder ([security](./security.md#membership)), with a valid signature, that decrypts. It stores the envelope (to forward as-is) and the decrypted record beside it, so local reads need no key. Details in [security](./security.md).

## Version vectors

Logs and version vectors are keyed by **replica**: a random `u32` short id that a device picks when it creates its index for a folder, and keeps in that index. A device has one replica per folder, unless it loses its index (reinstall, corruption, `rm -rf` of the data dir). It then comes back as a **new replica** with the same `DeviceId`. Its old log stays valid history under the old id, and it doesn't reuse a seq that peers have already seen (see [A restored index](#a-restored-index)). (Keying by `DeviceId` instead would make a reset device restart at seq 1, and peers would drop its new entries as duplicates.) A replica belongs to exactly one device: an entry whose replica is already known for a different device is rejected, and the signature proves which device wrote it. Names shown to the user come from the device, so `{laptop: 7, desktop: 3}` stands for two replica ids.

- **Local change** to a path: `vv = current_vv(path)`, then `vv[my replica] = max(vv[my replica] + 1, seq)`, where `seq` is the new log entry's seq. The counter is the entry's seq (a *dot*), so it's unique per replica and always grows.
- **Received record `R`** for a path whose current version is `L`:
  - `R.vv > L` (dominates) → **apply** R.
  - `R.vv ≤ L` → already have it or something newer, so **ignore**.
  - concurrent (neither dominates) → **conflict**, see below.

With one person on several machines, true concurrency is rare. It happens mostly when two devices were edited while unable to reach each other.

### A restored index

If an index goes back to an earlier state after its entries went out, the device would give their seqs to other changes. Peers would drop those as duplicates, and the folders would stay different without a word. So:

- **Power cuts.** The index runs with `synchronous=NORMAL`: a power cut can undo the last commits. A commit that adds entries to the device's own log is on the disk before they're sent (`Index::durable_tx`, about 3 ms on an Apple SSD, once per batch).
- **A restored backup, or a copy of the data directory.** The index remembers which file it is (inode and creation time). If it's another one, its log ends there, and the device starts a new one before it writes anything. What peers have of the old log arrives like any other.
- **A snapshot of the whole disk or virtual machine.** The file is the same one, so peers have to notice. With its frontier, each says which entries of the other's logs it holds (`yours`: the last one, with the start of its signature). If one is missing here or is another one, the device asks for everything since they last agreed. The first entry that differs, with this device's own signature, is proof: a peer can't make a device start over by lying. The device ends its log before that entry and goes on with a new one.
  - What it wrote since is published again in the new log, because the peer has other entries in its place. So is what comes back of the lost part, because other peers may have the newer entries with those numbers.
  - Until a peer has said what it holds, it gets nothing of the device's own log.
  - A peer that gets an entry it already has with another signature, or from another device ([security](./security.md#revocation-and-key-rotation)), tells the device that wrote it (`yours` again), also after a restart.

After a restore, a file changed on both sides of it can get a conflict copy: the index doesn't know that one version was made from the other.

Not covered: several snapshots or backups restored one after the other, on one device or more, before they've all met again. In simulations with three or more devices, a few files or empty directories stayed different in about 1 of 200 such runs, until they were changed again.

## Log exchange

Each device keeps a **frontier**: `origin → highest contiguous seq held`.

```
A → B:  Frontier { laptop: 120, desktop: 88, devbox: 40 }
B → A:  entries from each origin with seq > A's frontier, oldest first
```

- When a device commits new records, it **pushes** them immediately to every connected peer (no polling). The frontier exchange only runs at connect time and as an occasional consistency check.
- Peers forward logs from *every* origin, not just their own, so changes travel transitively and through blind peers.
- Gaps are fine: a device stores out-of-order entries but advances its frontier only over contiguous ranges, and asks again for missing ones.
- Per connection, each side tracks what the peer is known to hold, so nothing is sent twice. That too advances only over contiguous runs, including when replying to a frontier: a relay may itself have a gap and send what lies past it, and the gap's entries must still be pushed when they arrive.
- A record can point at content that no reachable device has any more (its author lost the file before anyone fetched it). It stays pending, with retries, rather than being dropped or turned into a deletion. `worm status` shows the count.

### Log compaction

Once a newer version of a path is in place everywhere, the older records only take up room: one for a big file holds its whole chunk list. So every hour, and a minute after starting, a trusted device goes through its log and drops the payloads of superseded entries.

- What's left is the signed header and the payload's hash, so logs keep their numbering without gaps and the author's signature still verifies. The device that dropped it signs that too; others accept the word of any trusted member.
- An entry is superseded if the version we hold descends from it and every trusted member has said it holds that version (devices tell each other what they hold when they connect, and every 5 minutes). If some member never does, 30 days are enough.
- Each device drops its own copies. Blind peers can't tell what's superseded, so trusted devices send them the stubs.
- A new device gets the stubs and the current records.
- Records inside `.git` stay: their batches are looked up later. But deleted git objects are forgotten (their rows in the index, not their log entries) once every trusted member has the deletion, since each `git gc` leaves thousands. Other deleted paths keep their row.

## Chunks

- Chunk IDs are **keyed BLAKE3** of the plaintext chunk, so identical content dedupes within a folder without leaking equality to outsiders.
- After applying a record's metadata, the receiver needs the chunks it doesn't already have:
  1. **Local dedup first:** look up each `ChunkId` in the local `chunks` table. If it exists in any local file, copy it from there. This makes renames and moves of large files nearly free: the receiver sees delete + create and finds all the chunks locally. The deleted side is in trash by then, so trash entries keep their chunk layout too, and deletions are applied before the jobs that need content. A file of ≥ 1 MiB whose whole content exists locally is cloned (copy-on-write where the filesystem supports it); an edit to a big file starts from a clone of the current version and writes only the chunks that changed.
  2. **Fetch the rest** from peers, in parallel, preferring the lowest-latency peer that has them. Trusted peers serve from their working tree. Blind peers serve encrypted chunks they stored.
- On a trusted device, chunks are encrypted only when sent to a **blind peer** (or fetched from one). Between trusted peers, the QUIC/TLS session already encrypts and authenticates, so chunks go as plaintext inside the session. That saves a layer of AEAD on the hot LAN path.

## Applying remote changes

For each record to apply (or each batch, atomically as far as possible):

1. **Check the local file still matches the index.** `lstat` the target. If it differs from what the index says (an unscanned local edit), stop: scan it first, and the result is either "remote wins" or a conflict.
2. **Assemble content** into a temp file in the **same directory**: `.~wd-<random>.tmp` (hard-excluded from sync, ignored by the watcher). Same directory means same filesystem, so the rename is atomic. Ones that a crash left are moved to trash, at the first scan or after a day: they can hold what was being replaced.
3. Verify the full `content_hash`.
4. Set mode (exec bit) and mtime. Where the filesystem doesn't keep the exec bit (exFAT; tried when the folder is opened), edits publish the one from the version before.
5. **Get the content onto the disk** before the rename, or a power cut could leave an empty file, which would then look like a local edit. On Linux that's `fdatasync` for each file. On macOS it's `fsync` for each, then one `F_BARRIERFSYNC` for all files staged so far: the disk may write later, but not in another order.
6. **Swap** the temp file with the current one in one step (`renameat2(RENAME_EXCHANGE)`, `renamex_np(RENAME_SWAP)`), then look at what came out. If it isn't what the index says, someone saved the file just now: it goes back, and step 1 starts over. If nothing was there, a rename that doesn't replace anything does the same.
7. **Move what came out to trash** (`folders/<id>/trash/<timestamp>/<path>`), a rename where possible.
8. Record the new file's stat in the index (echo suppression). If the file at the path isn't the one just put there, it was saved again, and the row is marked so that the next scan reads it.
9. Sync the directories before the index says the files are there. A `.git` batch on macOS ends with `F_FULLFSYNC`, which waits for the disk itself.

Filesystems without a swap (exFAT, some network mounts) copy the current file to trash first and check it again right before the rename. A save in the few microseconds between those two is lost.

A program that writes into a file it already had open, rather than saving a new one, can still be writing after the swap. What it writes then ends up in trash.

Nothing is written below a **symlink**: that's outside the folder. If a parent directory of the target is one on this device, the file waits.

**Deletions** go through trash as well. **Directories** are created as needed and removed only when empty and tombstoned. One that has another synced folder in it isn't removed: the device with that folder publishes the directory again.

### Batches

Records of one burst share a `BatchId`. Those of a `.git` update ([git](./git.md)) are applied together: every temp file is staged first, then all the renames happen in a tight loop, in an order that git can be read in throughout. It isn't a filesystem transaction, but the inconsistency window shrinks from "seconds of network" to microseconds. Other bursts (a `git checkout`) are applied file by file as their content arrives.

### Trash and version history

- Every overwrite or delete caused by sync keeps the old version in trash for **30 days** (`trash_days`). What's replaced inside a `.git` that's still there goes after a day: git keeps its own history, and each commit replaces files that would add up. There's no size cap: `worm status` shows how much it holds.
- `worm restore <path> [--at <time>]` restores from trash. A file that's in the way is swapped out and goes to trash, so that can be undone. Never inside a `.git`.
- This is the main safety net against sync bugs and against "I deleted it on the other machine".

## Conflicts

When a received record is concurrent with the local version:

1. **Pick a winner deterministically**, so every device computes the same result without coordinating: directories beat files and symlinks, which beat deletions (so an edit beats a delete, and a directory with content beats either). Within a kind, the later `mtime_ns` wins, then the larger author replica id, then the larger content hash.
2. The winner keeps the original path.
3. The loser's content is written to a **conflict copy**: `<name>.<ext>.conflict-<device-name>-<YYYYMMDD-HHMM>-<fingerprint>`, e.g. `main.rs.conflict-laptop-20261201-2204-3fa91c`. The extension is deliberately broken, so compilers, test runners and globs like `*.rs` don't pick the copy up and break the build. It's named after the loser's **author** (the device whose edit it is, which a record keeps when another device re-publishes it) and its mtime (UTC). The fingerprint is 6 hex digits of a hash of the loser's kind, exec bit and content: two different losing versions by the same device in the same minute get different copies instead of overwriting each other. Any device that resolves the conflict produces the **same path with the same content**, so duplicate resolutions converge rather than multiplying. A name that would be longer than 255 bytes is cut, with a hash of the path in it.
4. The resolving device writes a record with `vv = merge(L, R)` plus its own dot, keeping the winner's author, and a record for each new conflict-copy file. Deletions and directories lose without a copy.
5. `worm status` lists outstanding conflict copies, and the user resolves them by deleting the copy.

Edit-vs-delete conflicts: **the edit wins**, and the file comes back. Losing an edit is worse than having to delete a file again.

That can also happen without an edit: if a device deletes a file while another is just publishing how an earlier conflict about it was settled, that counts as the newer edit. Delete it again.

### Case collisions

If `README.md` and `readme.md` both exist remotely and this device's filesystem is case-insensitive, the second one gets marked `conflict` in the index and isn't written. The same goes for what's in `lib/` if this device has a `Lib/`. A notification asks the user to rename one of them. The other devices are unaffected.

*M3:* the path goes into the index's `collisions` table (not `files`, so a scan never mistakes it for a deletion) and its records stay pending. The daemon re-checks every 10 s and applies them once the other name is gone. `worm status` lists them.

## What's synced per entry

| Synced | Not synced |
| --- | --- |
| content, path, type (file/dir/symlink) | owner, group, ACLs |
| executable bit | other permission bits (new files: 0644/0755; a changed file keeps the ones it has on that device) |
| mtime | atime, ctime, birth time |
| symlink target (as text; never followed) | extended attributes (v1), resource forks |
| empty directories | hard-link relationships (each is a separate file) |

Line endings are **never** touched.
