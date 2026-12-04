# Decisions

| Topic | Decision |
| --- | --- |
| Rescue list (`.env*` etc.) | On by default, with a one-time notice listing rescued files ([ignoring files](../guide/ignoring-files.md#rescue-list)) |
| Conflict copy naming | `main.rs.conflict-laptop-20261201-2204-3fa91c`: extension broken on purpose so builds ignore it, named after the loser's author; the fingerprint keeps different losing versions apart ([the sync model](../internals/sync-model.md#conflicts)) |
| Log and version-vector keys | Random replica id per index, not per device: a device that loses its index starts a new log instead of reusing seqs ([the sync model](../internals/sync-model.md#version-vectors)). A version counter is the entry's seq. |
| Stat match | `(size, mtime, ctime, inode, mode)`: ctime because mtimes are set by the applier and by tools ([change detection](../internals/change-detection.md#mtime-granularity-and-racy-writes)) |
| Generic build-dir defaults | Marker-conditioned (`target/` only next to `Cargo.toml`, etc.) ([ignoring files](../guide/ignoring-files.md#built-in-defaults)) |
| `.git` default | `git = "sync"` on by default ([git](../internals/git.md#modes)) |
| Default relays | iroh's public relays for the MVP. Self-hosted relays configurable. Revisit running our own later. |
| Hosted service | Self-hosted first, but keep the blind-peer protocol and storage clean enough that a hosted / S3-backed blind peer can be added later. No accounts or billing in v1. |
| v1 platforms | **macOS and Linux.** Windows and WSL are post-v1. |
| Folder paths across machines | Suggested, not required: `worm join` defaults to the same path as the inviting device, and warns if it differs and git worktrees are present. |
| Serialization | `postcard` |
| `.git/index` stat churn | Skip stat-only index rewrites (M6): two machines with editors running `git status` sent the index back and forth otherwise. A digest of the index without stat data and rebuilt extensions decides ([git](../internals/git.md#the-index-file-and-stat-data)). |
