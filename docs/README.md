# wormdrive design docs

| Doc | Covers |
| --- | --- |
| [01 — Overview & architecture](01-architecture.md) | Concepts, topology, components, crate layout, tech choices |
| [02 — Ignore rules](02-ignore-rules.md) | Layered ignore system: defaults, `.gitignore`, `.wormignore` |
| [03 — Change detection](03-change-detection.md) | Filesystem watching, debouncing, scanning, the local index |
| [04 — Sync model](04-sync-model.md) | Records, logs, version vectors, chunking, applying changes, conflicts |
| [05 — Networking](05-networking.md) | iroh/QUIC transport, discovery, Tailscale/overlay networks, wire protocol, blind peers |
| [06 — Security & cryptography](06-security.md) | Threat model, keys, encryption, pairing, recovery, revocation |
| [07 — Git handling](07-git.md) | Safely syncing `.git` directories |
| [08 — Roadmap](08-roadmap.md) | Milestones, performance targets, open questions |
| [09 — App and background service](09-app-and-service.md) | Installing, the menu bar app, launchd/systemd, the control socket, notifications |

## Guiding principles

1. **Latency is a feature.** Every stage of the pipeline has a time budget. We don't add fixed delays "to be safe".
2. **Never lose data.** Anything wormdrive overwrites or deletes goes to a local trash first. Conflicts keep both sides.
3. **Never corrupt a repo.** If we can't sync `.git` safely right now, we wait.
4. **Untrusted infrastructure.** Relays and blind peers see only ciphertext and coarse metadata.
5. **Boring, proven crypto.** Standard primitives, standard constructions, no novel schemes.
