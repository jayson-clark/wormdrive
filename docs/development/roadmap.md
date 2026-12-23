# Roadmap

macOS and Linux work today. What got done, with measurements, is in the [milestone log](./milestones.md).

## Next
- Recovery from a blind peer with only the kit, a VPS blind peer with a self-hosted relay, a shorter stall when the network changes
- Keys in the OS keychain
- LAN addresses and mDNS from the signed app (macOS Local Network privacy)
- A notarized download (needs a Developer ID)

## Later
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
| Idle CPU | ~0% (a look around every 2 s per folder: is the disk still there, did `worm` change something) |
| Idle memory | ≤ 50 MB for 100k tracked files |
| inotify watches | one per *non-ignored* directory |

Latency is measured continuously: every record carries the commit timestamp in its (encrypted) payload, and the receiver logs apply latency. The daemon's log shows each.
