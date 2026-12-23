# Change detection

How a file save becomes a committed change in the local index, fast.

## Pipeline

```
 OS events ──▶ normalize ──▶ ignore filter ──▶ dirty set ──▶ settle ──▶ scan ──▶ commit ──▶ announce
 (FSEvents,    (abs→rel,     (prune ignored)   (dedupe by    (quiet     (stat,     (index +   (to connected
  inotify,      NFC, case)                      path)         window)    hash,      log)       peers)
  RDCW)                                                                 chunk)
```

Latency budget for a typical source-file save on a LAN, end to end (details in [milestones](../development/roadmap.md#performance-targets)):

| Stage | Budget |
| --- | --- |
| OS event delivery | ≤ 10 ms |
| Settle window | 15–30 ms (adaptive) |
| Stat + hash + chunk (< 1 MB file) | ≤ 2 ms |
| Index commit | ≤ 2 ms |
| Network + remote apply | ≤ 10 ms |
| **Total** | **≈ 25–50 ms** |

## Platform watchers

| Platform | Mechanism | Notes |
| --- | --- | --- |
| macOS | FSEvents with `kFSEventStreamCreateFlagFileEvents` | One recursive stream per folder root, cheap. Set stream latency to ~5 ms (not the common 1 s default). Ignored paths still produce events, so they're filtered in user space. |
| Linux | inotify, **custom backend** | inotify isn't recursive: one watch per directory. We add watches only to *non-ignored* directories, which keeps us well below `max_user_watches` even in big monorepos. `notify`'s recursive mode would watch `node_modules` too, hence the custom backend. fanotify with `FAN_REPORT_DFID_NAME` can watch a whole filesystem but needs `CAP_SYS_ADMIN`, so it's opt-in only. |
| Windows | `ReadDirectoryChangesW` (via `notify`) | Recursive per root. Use a large buffer (≥ 1 MB) to reduce overflows. |

All backends emit one internal event type: `{ path, kind: Created | Modified | Removed | Renamed{from} | Overflow{subtree} }`. Treat events as **hints only**: the scanner always reads the true state from disk. That makes the pipeline tolerant of the platforms' quirks (merged, reordered or missing event flags).

### Overflow and lost events

- inotify `IN_Q_OVERFLOW`, FSEvents `MustScanSubDirs`/`UserDropped`/`KernelDropped`, or an RDCW buffer overflow → schedule a **rescan of the affected subtree** (or the whole folder if unknown).
- Linux: directories that couldn't be watched (unreadable, or over the limit on watches) are tried again every minute, and scanned once they can be. The status says when the limit is reached. A disk mounted or unmounted in the folder has its directories watched again and scanned (`/proc/self/mountinfo` tells).
- **Periodic safety-net scan** every 60 min (configurable). Thanks to the stat-based index this is cheap: a `lstat` per tracked file and no hashing unless something changed.
- **Startup scan:** a full stat walk against the index. A folder with 100k tracked files should finish in ~1 s on an SSD.

## Normalization

- Paths are stored and sent as **relative, `/`-separated, NFC-normalized UTF-8**.
- macOS finds a name in any form. Linux only finds the exact one: if there's nothing under the NFC name, wormdrive looks for the decomposed one, then for any name in that directory whose NFC form it is (`10 Ω` with the ohm sign).
- **Case-insensitive filesystems** (default macOS and Windows) are detected per folder at startup by probing. If two remote paths differ only in case, the second one becomes a conflict on that device and isn't written (see [the sync model](./sync-model.md#case-collisions)).
- Non-UTF-8 filenames (possible on Linux) aren't synced in v1. They're reported in `worm status`.

## Settling (debounce)

Goal: never sync a half-written file, and never add delay we don't need.

- **Per-path quiet window**, default **15 ms** after the last *write* to that path. The write time comes from the file's mtime (read by the `lstat` the ignore filter does anyway), not from when the event arrived: event delivery itself takes ~5–10 ms, and that time is already quiet. This cut in-place save latency from ~29 ms to ~16 ms p50.
- **Atomic-rename fast path:** many editors (Vim, JetBrains, VS Code in some modes) write a temp file and `rename()` it over the target. A rename *onto* a tracked path means the file is complete, so it skips the quiet window.
- **Busy mode:** at ≥ 20 events in 50 ms (faster than a person), hold everything until the folder is quiet for 50 ms, so the start of a burst isn't committed piecemeal before it's recognized as one. A steady single-file writer (a log) can't starve other paths: busy mode flushes after 300 ms regardless.
- **Burst detection:** if more than ~200 events arrive within 50 ms, or 100+ distinct paths are dirty in busy mode (a `git checkout`, `npm install` in a non-ignored dir, a codegen run), switch to *batch mode*. The batch waits for folder-wide quiet of a quarter of the burst's length (50–300 ms, at most 5 s overall), then the whole batch is scanned and committed as one index transaction and announced as one batch. Peers apply it as a unit, which avoids thousands of tiny network round trips.
- **Don't trust a quiet event stream during a burst.** Under load FSEvents delivers in clumps and can go silent for 50+ ms while files are still being written. Before committing a busy/burst batch, the pipeline `lstat`s its paths and their directories (creating, deleting or renaming a file updates the directory's mtime). If anything was written in the last 50 ms, the batch is put back and waits again. Normal batches check only directories (a new directory still being filled), so single-file saves pay nothing.
- **Stability check during scan:** `lstat` before and after hashing. If size, mtime or inode changed during the hash, the file is still being written. Push it back into the dirty set and retry with backoff (max ~2 s, then sync whatever is there and let the next event correct it).

## Scanning a dirty path

```
lstat(path)
├─ missing ─────────────▶ if tracked: commit deletion (tombstone)
├─ symlink ─────────────▶ read link target; commit if changed
├─ directory ───────────▶ ensure tracked; if new, walk its children (with ignore pruning)
└─ regular file
     ├─ (size, mtime_ns, ctime_ns, inode, mode) == index ─▶ no-op   ← the common case for echo events
     └─ else ─▶ hash + chunk (one pass, see below) ─▶ if content hash == index: metadata-only update
                                                    └▶ else: commit new content
```

### Hash + chunk in one pass

The file is read once: whole into memory up to 32 MiB, streamed in batches above that. (No mmap: a file truncated by another process while mapped raises SIGBUS, which would take down the daemon.) In that single pass:

- **FastCDC** finds chunk boundaries (min 16 KiB, avg 64 KiB, max 256 KiB).
- Each chunk gets a **keyed BLAKE3 hash** → `ChunkId` (key derived from the folder key, see [security](./security.md)).
- The whole file is hashed with plain BLAKE3 → `ContentHash` (stored only inside encrypted records).

Files smaller than the minimum chunk size are a single chunk. Hashing runs on a dedicated `rayon` pool so big files don't block the async runtime. Large files hash chunk ids in parallel and use `blake3`'s multithreaded hashing for the content hash.

### mtime granularity and "racy" writes

A file modified twice within the filesystem's timestamp resolution, with the same size, looks unchanged to a stat comparison. That's the same problem git calls "racy git". Mitigation: if a file's mtime is within 2 s of the time we last scanned it, the index marks it **racy**, and the next scan re-hashes it even if its stat matches.

mtime alone isn't enough, because it can be set: the applier sets each file's mtime to the author's, and tools like `touch -d` or `rsync -t` do the same. An edit that keeps the size and lands on the same mtime (e.g. clocks that happen to line up, or a coarse-timestamp filesystem) would look unchanged. So the index also records **ctime**, which only the kernel sets and which every write, chmod or rename moves, and a stat match requires it too (as git does by default). The cost: a chmod or an xattr change makes the next scan re-hash the file. The simulation found this case before it was added.

### What counts as deleted

A path is deleted only if looking for it says that nothing is there. Any other error (no permission, a disk that's failing) leaves the index as it is; the path is reported and looked at again later.

### A root that isn't the folder

An unmounted disk leaves its mount point behind, usually an empty directory. Scanned, it says that every file was deleted. So the index remembers which directory the root was: its inode, and when it was made (not the device number, which can change each time a disk is connected).

- Before a scan's changes are committed, and every 2 s, the root has to be that directory. If not, nothing is committed or written, and the daemon starts over.
- When a folder is opened and its root is another directory, most of the files in the index (up to 200 are looked for) have to be there, as in a restored backup. Even in the same directory, at least one has to be: a disk that was formatted again can have a root with the same inode, and not every filesystem says when that was made. If they aren't there, the folder isn't synced. It's looked at again every 15 s, and `worm allow <folder>` takes it as it is.

Some network mounts give the root another inode number again and again. After three such changes within an hour, with the files there each time, the number doesn't count any more: at least one known file has to be there, and nothing is written unless the root is on the same device.

### A disk mounted inside the folder

Scans remember the directories where another disk is mounted. If one of those is only an empty mount point later, what was in it isn't deleted: it's reported as a path that can't be read, and nothing is written there. Everything goes on once the disk is back. Deleting the empty directory says that the files are meant to go. A directory with something else in it is an ordinary one again.

This goes by the device number, so a second mount of the same disk isn't noticed.

## The local index

SQLite, one database per folder, WAL mode, `synchronous=NORMAL`.

```sql
-- Current view of every known path (local and remote state, folded)
CREATE TABLE files (
  path         TEXT PRIMARY KEY,   -- normalized relative path
  kind         INTEGER,            -- file / dir / symlink / tombstone
  size         INTEGER,
  mtime_ns     INTEGER,
  inode        INTEGER,
  mode         INTEGER,            -- only exec bit is synced
  content_hash BLOB,
  symlink_target BLOB,
  version      BLOB,               -- version vector (postcard)
  origin_dev   INTEGER,            -- short id of the device that authored the winning record
  origin_seq   INTEGER,
  local_state  INTEGER,            -- in_sync / local_newer / ignored
  racy         INTEGER,            -- changed so recently that its mtime can't tell
  ctime_ns     INTEGER,
  author       INTEGER             -- short id of the device that made this version
);

-- Chunk layout of files we have on disk, so we can serve chunks and dedupe
CREATE TABLE chunks (
  chunk_id  BLOB,                  -- keyed BLAKE3
  path      TEXT,
  offset    INTEGER,
  len       INTEGER,
  PRIMARY KEY (chunk_id, path, offset)
);
CREATE INDEX chunks_by_path ON chunks(path);

-- Append-only logs (ours and every peer's), see the sync model
CREATE TABLE log (
  origin_dev INTEGER,
  seq        INTEGER,
  envelope   BLOB,                 -- signed + encrypted record, exactly as received
  record     BLOB,                 -- the same, decrypted
  dropped    INTEGER,              -- when its payload was compacted away
  PRIMARY KEY (origin_dev, seq)
);
```

Changes that still have to be applied are in a table of their own (`pending`), and so are frontiers, members, grants, trash and git state: see `wormdrive-index/src/lib.rs`.

**The working tree is the chunk store** on trusted devices. We don't keep a second copy of file content. To serve chunk `X` to a peer, look up `(path, offset, len)`, read it, and **re-verify its hash** before sending (the file may have changed since). On a mismatch, mark the path dirty and try another location or peer.

## Echo suppression

When the applier writes a file received from a peer, the OS reports that write as a change. After the atomic rename, the applier records the file's `(size, mtime_ns, ctime_ns, inode)` in the index, in the same step that commits the record. When the event arrives, the scan sees a stat match and does nothing. No special "ignore next event" bookkeeping, which would be racy.
