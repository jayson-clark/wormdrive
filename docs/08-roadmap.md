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
- **Status (2026-12-02): done.** Daemon (`wormdrived`) plus `worm id`, `worm folder create/join/list/remove`, `worm peer add/list/remove` and `worm status`; peers by `DeviceId` with static addresses, plaintext records inside the QUIC session.
  - Mac (Apple Silicon, Wi-Fi) ↔ Linux box (x86_64, Wi-Fi), same LAN, over the tailnet path, which runs directly over the LAN (raw ping 12–25 ms round trip): save → file on the other machine **19 ms p50 one way** (round trip through the synced folder: 38 ms p50, 110 ms p90 over 200 rounds; the tail is Wi-Fi). Watcher event → record committed: 5 ms p50.
  - 10,000 files / 82 MB: dropped into a live folder, on the other machine in 6.6 s. Cold initial sync onto an empty device (all 20,905 log entries, 78 MiB): 9.6 s from daemon start, content verified by checksum. Both are bounded by the Wi-Fi link (~100 Mbit/s). Two devices that already hold the same 10k files merge them in about 1 s, with no transfers and no conflict copies.
  - A device that loses its index (with or without its files) rejoins as a new replica ([04](04-sync-model.md#version-vectors)). A restarted peer reconnects at once: its `Hello` carries a per-process instance id, so the stale connection is replaced instead of blocking for the QUIC idle timeout.
  - Simulation (`wormdrive-sync/tests/sim.rs`, `--example fuzz`): 2–5 devices, random edits (write, rm, mkdir, rm -r, mv, chmod, symlink), partitions, concurrent jobs, and index resets with or without wiping files. Records whose content was wiped before anyone fetched it stay pending; the check excludes only those paths. Fuzzing found and fixed: a log-exchange gap that was never repaired, a merge that lost the version of an agreed deletion, conflict-copy name collisions, seq reuse after an index reset, an edit that kept size and mtime and went unseen (now caught by comparing ctime), and two concurrent deletions of a directory that still had a child here, which skipped the live-children check and retried forever. Each is replayed by `fuzz_regressions`. Overnight run on the Linux box (x86_64, 12 threads): 6.5 h, ~490k runs / 416M steps, 0 failures.
  - The LAN address itself wasn't used: the daemon's sends from the Mac to the Linux box's LAN address failed with `EHOSTUNREACH`, though plain UDP between the same hosts worked from other programs. Most likely macOS Local Network privacy, which a binary started from a terminal may not be granted; not confirmed. The Linux box's firewall also only admits the tailnet and a few TCP ports, so new UDP flows from the LAN would have been dropped there too (the test didn't change its config). The test used the tailnet addresses instead. To look at with the signed app (M7); mDNS discovery is wired up but untested for the same reason.
  - Not done in M2, done in M3: big-directory guard (from M1), recording case collisions in the index, `worm restore` from trash.

### M3 — Efficient transfer
- Local chunk dedup (renames/moves free), parallel multi-peer fetching, prioritization, inline small changes
- **Exit:** renaming a 1 GB directory transfers ~0 bytes. 1-byte edit to a 100 MB file transfers ≈ one chunk.
- **Status (2026-12-02): done.** Measured by `wormdrived/tests/e2e.rs` (two or three real daemons on localhost, bytes counted by the receiver; `WD_E2E_MB=1024 cargo test --release -p wormdrived --test e2e -- --nocapture`), on macOS/APFS and Linux/ext4:
  - Renaming a 1 GiB directory (16 files): **0 bytes fetched**, applied in 0.33 s (macOS) / 0.51 s (Linux). Deletions are applied before content jobs and moved to trash, which the index now tracks with chunk layouts; the new side clones the identical trashed file (`clonefile` on APFS, `copy_file_range` elsewhere) or copies its chunks.
  - 1-byte edit to a 1 GiB file: **85–124 KiB fetched** (one or two chunks), applied in 1.7 s (macOS) / 2.3 s (Linux), most of it the sender re-hashing 1 GiB. Big files are rebuilt from a clone of the current version, writing only chunks whose id or offset changed.
  - Small files (≤ 8 KiB) travel inline with their records (`FolderMsg::Inline`, protocol 2): 0 bytes fetched. Mac ↔ Linux over the tailnet, same link, A/B over 2×50 saves: save → apply p50 30–34 ms inline vs 49–50 ms without. (Absolute numbers are above M2's 19 ms; the link was noisier that day, ping 12–115 ms, and this wasn't separated further.)
  - Fetching (`wormdrived/src/fetch.rs`): one scheduler per folder, chunks of smaller files first, origin first then lowest RTT, ≤ 16 requests of ≤ 1 MiB in flight per peer, chunks wanted by several files fetched once, results streamed to disk. A third device joining fetched 1 GiB as 512/512 MiB from the two others. Found by the 3-device test: a connection replaced by a newer one (simultaneous dials) failed the requests in flight on it, which counted as "peer doesn't have it", so jobs restarted and re-fetched up to 30% extra. Stream errors now just requeue (a peer is ruled out on a `Missing` reply or after 3 errors), and losing a peer fails nothing for 5 s.
  - Leftovers from M1/M2: the big-directory guard (holds a directory gaining > 5,000 files or 500 MB in 60 s; `worm allow` / `worm ignore`; held directories show in `worm status`), case collisions recorded in the index and retried once the other name is gone, `worm restore [--at] [--list] [--to]`, trash expiry after `trash_days` (30), and a per-folder `git = "sync" | "ignore"` option (the daemon warns that `.git` syncs file by file until M6).
  - Convergence fuzzing still green (4k runs after the changes). The M1 test `burst_commits_as_one_batch` is timing-sensitive under a fully parallel `cargo test` and passes alone.

### M4 — Security
- Key hierarchy, envelope encryption and signatures, membership log
- SPAKE2 pairing (`worm pair` / `worm join`), QR variant
- Recovery kit
- **Exit:** pair a fresh device with a code and it syncs. Tampered envelopes/chunks are rejected (tests + fuzzing).
- **Status (2026-12-02): done.** New crate `wormdrive-crypto`; protocol 3, index schema 4.
  - Keys ([06](06-security.md#keys)): folder keys per epoch in `keys/<FolderId>` (0600, out of `config.toml`), HKDF-SHA256 subkeys, chunk ids keyed from the first epoch's key. Every record is padded, encrypted (XChaCha20-Poly1305) and signed by its device (Ed25519); receivers check membership, then the signature, then decrypt, and keep the decrypted record beside the envelope. Sealed chunks for blind peers are implemented and tested, used from M5.
  - Membership ([06](06-security.md#membership)): signed entries rooted at the folder's creator, exchanged at connect; the network accepts only members, and only for their folders. `[[peer]]` entries are now just an address book.
  - Pairing: `worm pair` (short code, or `--token` / `--qr`) and `worm join <code> --from <host>`, SPAKE2 over TCP, one guess per code, 10-minute expiry. The running daemon picks up the new member within ~2 s without a restart. `wormdrived/tests/pair.rs` runs the real binaries: pair a fresh device, files go both ways; a wrong code fails on both sides and burns the code.
  - Recovery kit: `worm recovery-kit` / `worm recover` (24-word BIP-39 phrase, Argon2id 64 MiB). The daemon nags until one exists.
  - Tampering: unit tests for every field of an envelope, sealed chunks, member entries, the pairing exchange and the kit; randomized mutation tests (`wormdrive-crypto/tests/tamper.rs`, in `cargo test`); cargo-fuzz targets in `fuzz/` (envelope, chunk, member, pair, wire): 10 min each on Apple Silicon, ~131M executions in all, no crashes or accepted forgeries. The fetcher and the inline cache already drop chunks whose content doesn't hash to their id.
  - The convergence simulation now runs with real keys: every device seals, signs, verifies and decrypts. Session tests cover refused entries (outsider, altered, wrong signer, wrong key) and entries that wait for their author's membership entry.
  - Cost (`cargo run --release -p wormdrive-crypto --example bench`, Apple Silicon): sealing a record 22 µs, verifying and decrypting one 25 µs on one core (bulk receives verify in parallel), decrypting a stored one 0.7 µs. A sealed record is ~414 bytes.
  - Mac ↔ Linux box (Wi-Fi, same LAN): `worm pair` on the Mac with its daemon running, `worm join … --from <Mac's tailnet IP>` on the Linux box. The Mac's daemon took on the new member within 2 s of pairing. A fresh device got 2,001 files / 48 MiB in 2.2 s from daemon start, checksums matching. The daemons connected over the LAN addresses this time (192.168.1.x), which failed in M2. Save → apply over 40 saves each way: Mac → Linux 72 ms p50, Linux → Mac 11 ms p50. The two directions depend on the clock-offset estimate; their mean, ~42 ms one way, matches the link that day (ping 10–109 ms, 42 ms average). Crypto adds about 50 µs per record.
  - Folders from before M4 must be set up again (their logs hold unsigned entries); the daemon skips them with instructions. Files stay; identical files merge without transfers.
  - Not done, moved: short codes without `--from` (done in M5, over the tailnet). OS keychain storage for keys (M7, with the signed app). Membership removal and key rotation (`worm device remove`, M5/M7).

### M5 — Internet and blind peers
- Global discovery, relays, self-hosted relay option
- Fixed listen port, static peer `addrs`, network modes (`default` / `tailnet-only` / `lan-only`)
- Tailscale integration: LocalAPI detection, tailnet address advertisement, `TailscaleDiscovery`, `worm pair --tailnet`
- `wormdrived --blind`: envelope storage, sealed chunk pack store, live-set GC, proactive push
- Key rotation on device removal
- **Exit:** laptop edits while desktop is off, desktop boots later and gets everything from the blind peer. Blind peer disk contains no plaintext (verified by grep test over its data dir).
- **Status (2026-12-02): done.** Protocol 4, pairing version 2, index schema 5.
  - Network ([05](05-networking.md#tailnet-only-mode)): `[network] mode = "default" | "tailnet-only" | "lan-only"` and `relays = [...]` (your own `iroh-relay` servers). `default` uses iroh's DNS/pkarr discovery and relays. `tailnet-only` binds only the tailnet addresses, with no relays, port mapper or mDNS. `lan-only` is what `internet = false` meant in M2–M4. The listen port is fixed (7464 by default); `[[peer]] addrs` work in every mode. `Hello` carries each device's addresses, remembered in `addrs.toml`.
  - Tailscale: detection via `tailscale status --json`, tailnet addresses and the MagicDNS name advertised, offline machines' addresses skipped, members with no known address looked for on online tailnet machines, `worm pair --tailnet`, and `worm join <code>` without `--from` searching the tailnet.
  - Blind peers ([05](05-networking.md#blind-peers)): `worm join --blind`, `wormdrived --blind` (refuses to run on a device holding keys), the sealed log, the pack store (64 MiB packs, rewritten at < 50 % live), signed live sets with `Missing` replies, GC of chunks outside the live set after 7 days, proactive sealed pushes after each publish, and no plaintext to blind peers (no inline content; Get answered with `Sealed`). `worm status` and `worm folder list` show blind folders, their sealed content and live set.
  - Removal and rotation ([06](06-security.md#revocation-and-key-rotation)): `worm device list`, `worm device remove <name> [--folder]`. The removal is signed, members it had added are re-signed, and a new epoch key is granted to each remaining trusted member (X25519 + HKDF + XChaCha20-Poly1305, signed). Removed devices are refused and disconnected; one that learns it was removed stops syncing. Concurrent rotations converge on the smallest key fingerprint.
  - Tests: `wormdrived/tests/blind.rs` runs real daemons on localhost. (1) The M5 exit: the desktop goes off, the laptop edits (a small file, a 3 MiB file, a delete), then goes off itself; the desktop boots and catches up from the blind peer alone in ~1 s. A grep over the blind peer's whole home (data dir, config, packs, SQLite and WAL) finds none of the file names or contents, while the same grep finds them on the desktop. (2) Removal: the laptop removes the tablet while the desktop and tablet are off and writes a file under the epoch-1 key. The desktop gets the removal, the key grant and the file from the blind peer; the tablet is refused by everyone and gets nothing. Unit and session tests cover removal ordering, re-rooting, grant forgery, two keys in one epoch, a blind peer storing and forwarding, and pack GC; the `member` fuzz target now mixes in removals and grants.
  - Mac ↔ Linux box, all `tailnet-only`: the Linux box joined as a blind peer with `worm join <code> --blind` and no `--from` (it found the Mac on the tailnet). Two isolated devices on the Mac played laptop and desktop. The desktop found the blind peer by tailnet discovery (it had no address for it). With the desktop off, the laptop changed 54 files (a 5.7 MiB new file, an edit, a delete, 50 small files) and pushed 129 sealed chunks; then the laptop went off. The desktop booted and applied all 54 changes from the blind peer in 1.2 s, and the folders came out identical. `grep -r` over the blind peer's 11 MiB data dir found none of the names or contents (including Rust source in the folder).
  - Over the internet, `default` mode (Mac ↔ a Linux box on another ISP, unreachable from outside; wormdrive's UDP port blocked on `tailscale0` for the test so nothing went over the tailnet): the first connection went through iroh's public relay in ~1 s and was hole-punched to a direct path (IPv4, then IPv6, ~60 ms) within seconds. Save → apply ~360 ms; 10 MB in 4.7 s. With the direct path blocked, the connection stayed up on the relay (edits 200–260 ms) and went back to direct within 2 minutes of unblocking. **Changing networks:** moving the Mac from home Wi-Fi to a phone hotspot (carrier NAT) and back kept the connection each time, with no reconnect. The path followed the new address directly, after a stall of ~7 s going to the hotspot and ~16 s coming back (iroh notices a dead path after 15 s idle). Edits afterwards: 50–110 ms; 3 MB in 2.5 s at home, 16.5 s over the hotspot. The folders ended identical.
  - Bugs this found, fixed: IPv6 listened on a random port instead of the fixed one. A stored address that reaches some other endpoint (ourselves, or another device with that LAN address on the network we moved to) failed every dial, and iroh never forgets an address it was given. With such an address on both sides, two devices never connected. Now we never dial our own address, and in `default` mode a private-range address is dialed only when we're on its /24 (/64) right now; discovery and relays cover the rest. Left: a device at exactly the same private address on a same-numbered network can still block the dial until restart.
  - Not done, moved: getting content back from a blind peer with only the recovery kit (needs a recovery member key; [06](06-security.md#recovery)), M7. A self-hosted relay (`relays = [...]`) is wired up but not tried; M7, with a VPS. Shortening the ~15 s stall when a path dies (e.g. telling iroh about network changes as they happen), M7.

### M6 — Git-aware sync
- Repo detection, quiescence-based publishing, ordered apply under `index.lock`, git conflict handling with `refs/wormdrive/conflicts/*`
- **Exit:** torture test: two machines running scripted commit/rebase/checkout/gc loops with random partitions. `git fsck` stays clean on both throughout.
- **Status (2026-12-03): done.** Protocol 5 (`Record::batch_end`); index schema unchanged.
  - Publishing ([07](07-git.md#publishing-changes-sending-side)): `.git` changes are scanned as they happen but published per repository, as one batch, once the repo is quiet: 150 ms since its last real change, no lock file where git takes them, and a stability scan (all of `.git`, then `objects/` again) that finds nothing new, so every ref in a batch names objects already published. Records are in apply order; the last carries the author's frontier. Stat-only index rewrites aren't published (a digest of the entries without stat data and rebuilt extensions; index v2–4, SHA-1 and SHA-256).
  - Applying: a repository's pending records apply together, only once every batch involved is complete here and everything its author held is held here too, and the repo has no unpublished changes. Content is staged at the folder root (32 at a time), then installed under `index.lock` in apply order: objects, packed-refs, refs, logs, HEAD, index; deletions last. Each path is checked against the index just before it's replaced; a failure leaves a prefix in apply order.
  - Conflicts ([07](07-git.md#conflicts)): a losing ref is kept as `refs/wormdrive/conflicts/<device>/<ref>`; packed-refs losers are kept when not an ancestor of the winner; reflogs are merged; a ref deletion by `pack-refs` keeps its packed value. Objects: a `gc`'s deletions lose when the repo has changes their device didn't hold, and the device that ran the `gc` fetches back what an incoming batch may need. A `multi-pack-index` or commit-graph chain naming files that are gone is dropped. Another device's `git branch -D` of the branch checked out here loses. `worm status` lists repositories, what's waiting, and conflict refs.
  - Tests: `wormdrived/tests/git.rs`. (1) A repo syncs as a unit: commits both ways, branch, checkout, `gc`, no index echo, history that diverged while the desktop was off kept as a conflict ref. (2) The M6 exit, `torture`: two daemons, random commit / checkout / rebase / merge / amend / reset / branch -D / pack-refs / repack / gc on both, a daemon stopped and started at random; `git fsck --strict` after every op on the side that did it; then heal and wait for the same refs. The test holds `index.lock` while fsck runs, with no retries: fsck lists objects first and reads reflogs after, so any writer beside it (a plain `git commit` too) makes it report objects that are there. Every line HEAD's reflog ever had must still be on both devices at the end. 16 of 16 runs × 200 steps clean (converged 0.3–3.2 s after healing), and 6 of 6 with git's background maintenance left on (`WD_GIT_DETACH=1`, fsck gets 5 s to come clean; 1.7–4.0 s). The simulation gained `.git` directories (`repositories_converge`, and in the fuzzer), so the batch gating is fuzzed for deadlocks: 9,428 runs, no failures.
  - Mac ↔ Linux box (tailnet), the same op mix driven over ssh on two real machines: 5 of 5 runs × 250 steps on the final code, `git fsck` clean after every op on the side that did it, converged 2.2–4.0 s after healing, 8–10 conflict refs each. (One of 4 runs on the build before it stopped at an `index.lock` left on the Mac, most likely by the test's `kill -9` of the daemon mid-apply; the daemon removes its lock at the next start.) Commit → applied on the other machine: 32 ms p50 to the Mac, 58 ms p50 to Linux (a batch applies 150–200 ms after the commit, the quiet window).
  - Bugs the torture runs found, fixed: a `gc` on one side deleting packs a concurrent `multi-pack-index` from the other side named (`failed to load pack`); objects dropped by a `repack -ad` that the other side's concurrent reflogs and refs still needed; our temp files under `refs/` read by git as refs; git's lockless temp files (`objects/pack/.tmp-*`, `tmp_obj_*`, `tmp_graph_*`) synced mid-write; a branch deleted on one side while checked out on the other, leaving `HEAD` naming nothing; pack files installed and deleted in an order git readers trip on (now git's own: `.idx` last in, first out). A repo waited 30 s after every heal for deleted objects nothing needed (now only if git's connectivity check says the incoming refs, reflogs or index need them). A commit-graph could list commits a `gc` from the other device deleted. SIGTERM (systemd, launchd) killed the daemon without letting an apply finish, which could leave `index.lock` behind. The fuzzer found that a batch needing log entries no device has (two resets) waits forever: by design, as for lost content; the sim counts it as lost.
  - Not done, moved: reftable repositories (Later). The LFS option (`lfs = false`), Later. Racing git commands that don't take `index.lock` (`git branch`, `git fetch`, background `git maintenance`) is narrowed to a per-file check, not closed.
  - Open, not explained or not tested:
    - One local torture run never converged (`WD_SEED=1796269764174008000`; seeds replay the ops, not the timing): the laptop received 12 records, then logged nothing for 90 s. That build also waited on `objects/maintenance.lock`, since removed, and a leftover one would look like this, but that wasn't confirmed. Not seen in the 22 local runs since. If it comes back, it's a separate bug.
    - Another run failed (about 80 s in) before logs were kept; cause unknown.
    - While a lock file holds back an apply, the daemon logs nothing, even with `-v`, which is why the first one can't be settled. Worth a log line in M7.
    - Only two devices were tortured. With three or more, the connectivity check can count on a pack that the same apply deletes (it looks at the repository before the deletions).
    - The commit → applied latencies above were measured on an earlier M6 build.

### M7 — Daily-driver polish
- Menu bar app (macOS), notifications (conflicts, big-dir guard), an installer
- launchd / systemd user service, `worm start` / `stop` / `restart`
- `worm peers` (connection paths)
- **Status (2026-12-03): done** ([09](09-app-and-service.md)).
  - Tests: `wormdrived/tests/control.rs` (reload on a new folder, alerts, a requested stop, a missing folder that comes back, exit status when killed), on macOS and Linux. By hand, with isolated instances: the service on launchd and systemd (killed → back within 7 s; stopped → stays stopped), install, update and uninstall, and the app's buttons.
  - A lock file that holds back changes to a repository for 10 s is now logged (open since M6).
  - Not tested: notifications being delivered (only that macOS asks for permission), starting at login (a real logout), `notify-send`, and the Files & Folders prompt for a folder in Documents.

### Post-quantum cryptography
- Hybrid key agreement and signatures ([06](06-security.md#post-quantum-cryptography)): protocol 6, pairing version 3, recovery kit v2
- One kind of pairing code, with a 128-bit secret. The three-word codes and SPAKE2 are gone
- No migrations from earlier formats: nothing used them yet
- Tests play an attacker who has broken Ed25519: in the membership list, in key grants, and on a real connection

### M8 — Networking follow-ups
- Recovery from a blind peer with only the kit, a VPS blind peer with a self-hosted relay, a shorter stall when the network changes
- Keys in the OS keychain
- LAN addresses and mDNS from the signed app (macOS Local Network privacy)
- A notarized download (needs a Developer ID)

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
| Conflict copy naming | `main.rs.conflict-laptop-20261201-2204-3fa91c`: extension broken on purpose so builds ignore it, named after the loser's author; the fingerprint keeps different losing versions apart ([04](04-sync-model.md#conflicts)) |
| Log and version-vector keys | Random replica id per index, not per device: a device that loses its index starts a new log instead of reusing seqs ([04](04-sync-model.md#version-vectors)). A version counter is the entry's seq. |
| Stat match | `(size, mtime, ctime, inode, mode)`: ctime because mtimes are set by the applier and by tools ([03](03-change-detection.md#mtime-granularity-and-racy-writes)) |
| Generic build-dir defaults | Marker-conditioned (`target/` only next to `Cargo.toml`, etc.) ([02](02-ignore-rules.md#7-built-in-defaults)) |
| `.git` default | `git = "sync"` on by default ([07](07-git.md#modes)) |
| Default relays | iroh's public relays for the MVP. Self-hosted relays configurable. Revisit running our own later. |
| Hosted service | Self-hosted first, but keep the blind-peer protocol and storage clean enough that a hosted / S3-backed blind peer can be added later. No accounts or billing in v1. |
| v1 platforms | **macOS and Linux.** Windows and WSL are post-v1. |
| Folder paths across machines | Suggested, not required: `worm join` defaults to the same path as the inviting device, and warns if it differs and git worktrees are present. |
| Serialization | `postcard`, with a `worm debug decode` tool for inspection |
| `.git/index` stat churn | Skip stat-only index rewrites (M6): two machines with editors running `git status` sent the index back and forth otherwise. A digest of the index without stat data and rebuilt extensions decides ([07](07-git.md#the-index-file-and-stat-data)). |

## Open questions

_None outstanding. Add new ones here as they come up._
