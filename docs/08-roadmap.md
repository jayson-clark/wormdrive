# 08 — Roadmap

## Milestones

Each milestone ends with something runnable and measurable.

### M0 — Foundations
- Cargo workspace and crate skeletons ([01](01-architecture.md#crate-layout-cargo-workspace))
- `wormdrive-ignore`: the full layered rule engine, defaults, marker conditions, rescue list
- `worm check-ignore`, `worm ls-ignored`
- Scanner + SQLite index: initial walk, stat comparison, hash + chunk in one pass
- **Exit:** `worm scan <dir>` on a real monorepo prints tracked/ignored counts and timings. Rescan of an unchanged 100k-file tree in ≤ 1 s.
- **Status (2026-12-01): done.** Unchanged 100k-file rescan ≈ 145 ms (warm cache, Apple Silicon); initial scan of the same tree 1.7 s. A JS monorepo with 338k files on disk tracks 742 and rescans in 2 ms, `node_modules` pruned. Hash + chunk ≈ 1.1 GiB/s on a 1 GiB file. Placeholder until M4: chunk ids use a random per-folder key stored in the index. Until folders are registered by id, the index lives at `<data dir>/folders/path-<hash of canonical path>/index.db`.

### M1 — Watcher pipeline
- FSEvents backend, custom inotify backend (ignore-pruned). Windows backend deferred to post-v1.
- Settle/burst logic, overflow → subtree rescan, racy-file handling
- **Exit:** `worm watch <dir>` logs committed changes with per-stage latency. Save-to-commit ≤ 30 ms p50 for small files. `git checkout` of a big branch switch commits as one batch.
- **Status (2026-12-01): done on macOS and Linux.** Save→commit (`cargo run --release -p wormdrive-scan --example save_latency`): macOS/FSEvents in-place write 16 ms p50 / 19 ms p99, atomic rename 11 ms p50 / 18 ms p99, the same in a 100k-file folder. Linux/inotify (x86_64, kernel 6.18): 1.6 ms p50 / 4.6 ms p99, since `IN_CLOSE_WRITE` marks the write complete and skips the quiet window. On Linux a tree with 6,215 directories (6,000 in `node_modules`) needs only 214 inotify watches. A 2,000-file `git checkout` (~1,760 changes incl. `.git`) commits as one batch (end-to-end test, 25/25 runs). Live scans touch only the index rows in scope (`files_under` range query), so latency doesn't grow with folder size. The big-directory guard ([02](02-ignore-rules.md#big-directory-guard)) moves to M2, where there are uploads to pause.

### M2 — Two-device LAN sync (plaintext)
- `wormdrive-net` over iroh: Hello, frontier exchange, push, chunk streams
- Records/logs/version vectors, applier (temp + rename, trash, echo suppression)
- Conflicts and conflict copies
- Peers configured by NodeId by hand (no pairing yet)
- Simulation test harness: N in-memory devices, random edits and partitions → assert convergence
- **Exit:** save on machine A → file on machine B in ≤ 50 ms p50 on a LAN. 10k-file initial sync works. Convergence fuzzing stays green overnight.

### M3 — Efficient transfer
- Local chunk dedup (renames/moves free), parallel multi-peer fetching, prioritization, inline small changes
- **Exit:** renaming a 1 GB directory transfers ~0 bytes. 1-byte edit to a 100 MB file transfers ≈ one chunk.

### M4 — Security
- Key hierarchy, envelope encryption and signatures, membership log
- SPAKE2 pairing (`worm pair` / `worm join`), QR variant
- Recovery kit
- **Exit:** pair a fresh device with a code and it syncs. Tampered envelopes/chunks are rejected (tests + fuzzing).

### M5 — Internet and blind peers
- Global discovery, relays, self-hosted relay option
- Fixed listen port, static peer `addrs`, network modes (`default` / `tailnet-only` / `lan-only`)
- Tailscale integration: LocalAPI detection, tailnet address advertisement, `TailscaleDiscovery`, `worm pair --tailnet`
- `wormdrived --blind`: envelope storage, sealed chunk pack store, live-set GC, proactive push
- Key rotation on device removal
- **Exit:** laptop edits while desktop is off, desktop boots later and gets everything from the blind peer. Blind peer disk contains no plaintext (verified by grep test over its data dir).

### M6 — Git-aware sync
- Repo detection, quiescence-based publishing, ordered apply under `index.lock`, git conflict handling with `refs/wormdrive/conflicts/*`
- **Exit:** torture test: two machines running scripted commit/rebase/checkout/gc loops with random partitions. `git fsck` stays clean on both throughout.

### M7 — Daily-driver polish
- Status/tray app (macOS menu bar first), notifications (conflicts, big-dir guard)
- `worm status`, `worm restore`, `worm peers`, `worm device remove`
- launchd / systemd user service install

### Later
- **Windows** (ReadDirectoryChangesW, case-insensitive FS, symlink limits) and **WSL** (inotify doesn't see Windows-side changes under `/mnt/c`)
- **Sharing** with other people: per-folder membership already supports multiple identities. Needs user identities (a key over several devices), per-member access, invites.
- Selective sync / on-demand files (placeholders)
- S3-compatible "blind peer" adapter
- Git-native transfer of objects (pack negotiation) instead of syncing pack bytes
- Extended attributes, more metadata

## Performance targets

| Metric | Target |
| --- | --- |
| Save → visible on peer, small file, LAN | ≤ 50 ms p50, ≤ 150 ms p99 |
| Save → visible on peer, small file, internet (direct) | ≤ RTT + 50 ms |
| Save → visible on peer, via relay | ≤ 2·RTT + 50 ms |
| Startup rescan, 100k tracked files, unchanged | ≤ 1 s |
| Hash + chunk throughput | ≥ 1 GB/s per core-ish (BLAKE3 + FastCDC), disk-bound in practice |
| Idle CPU | ~0% (no polling, event-driven only) |
| Idle memory | ≤ 50 MB for 100k tracked files |
| inotify watches | one per *non-ignored* directory |

Latency is measured continuously: every record carries the commit timestamp in its (encrypted) payload, and the receiver logs apply latency. `worm stats` shows histograms.

## Decisions

| Topic | Decision |
| --- | --- |
| Rescue list (`.env*` etc.) | On by default, with a one-time notice listing rescued files ([02](02-ignore-rules.md#5-rescue-list)) |
| Conflict copy naming | `main.rs.conflict-laptop-20261201-2204`: extension broken on purpose so builds ignore it ([04](04-sync-model.md#conflicts)) |
| Generic build-dir defaults | Marker-conditioned (`target/` only next to `Cargo.toml`, etc.) ([02](02-ignore-rules.md#7-built-in-defaults)) |
| `.git` default | `git = "sync"` on by default ([07](07-git.md#modes)) |
| Default relays | iroh's public relays for the MVP. Self-hosted relays configurable. Revisit running our own later. |
| Hosted service | Self-hosted first, but keep the blind-peer protocol and storage clean enough that a hosted / S3-backed blind peer can be added later. No accounts or billing in v1. |
| v1 platforms | **macOS and Linux.** Windows and WSL are post-v1. |
| Folder paths across machines | Suggested, not required: `worm join` defaults to the same path as the inviting device, and warns if it differs and git worktrees are present. |
| Serialization | `postcard`, with a `worm debug decode` tool for inspection |
| `.git/index` stat churn | Don't optimize up front. Measure in M6 and add "skip stat-only index rewrites" only if the traffic matters. |

## Open questions

_None outstanding. Add new ones here as they come up._
