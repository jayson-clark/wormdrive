# Networking

## Transport: iroh

[iroh](https://iroh.computer) gives us most of what a P2P sync tool needs:

- **Dial by public key.** A device's iroh `NodeId` *is* its Ed25519 public key, so there are no IP addresses in config and no separate identity layer.
- **QUIC.** Multiplexed streams, encrypted and mutually authenticated with TLS 1.3, connection migration when you switch from Wi-Fi to Ethernet, and no head-of-line blocking between streams.
- **NAT traversal.** Hole punching, with a fallback to **relay servers** when it fails. Relays only see QUIC ciphertext.
- **Discovery.** Local network discovery (mDNS-style) and global discovery (DNS/pkarr) that maps a NodeId to its current addresses and home relay.

We pin the iroh version and wrap it in `wormdrive-net`, so API changes stay in one crate.

### Relays

- Default: iroh's public relays (fine for an MVP; they only see ciphertext).
- Config option to use self-hosted `iroh-relay` servers. A blind peer on a VPS can also run a relay, so a user with one VPS covers both relaying and store-and-forward.

## Discovery and connection management

- On startup, the daemon tries to reach every known peer (from `config.toml`): LAN discovery first, then global discovery.
- **Connections stay open.** A connected peer gets changes pushed to it within the same event-loop tick. QUIC keepalives (~15 s) keep NAT mappings alive.
- Reconnect uses exponential backoff (1 s → 60 s max). Network-change events (interface up/down) reset the backoff.
- `worm peers` shows each peer's path type (direct LAN / direct hole-punched / relayed) and RTT. Relayed connections periodically try to upgrade to direct, which iroh handles.

## Tailscale and other overlay networks

Many developers already have their machines on a tailnet (Tailscale or Headscale), or on WireGuard, ZeroTier or Nebula. Those networks already solve reachability, so wormdrive should use them.

### Principle: the overlay is a path, not an identity

A tailnet address is just one more **candidate address** for a peer. Every connection is still QUIC/TLS, authenticated by the peer's `NodeId`. Being on the same tailnet grants **no** trust. Membership comes only from pairing. That means:

- A compromised or shared tailnet node can't impersonate one of your devices.
- Running wormdrive over the tailnet means double encryption (WireGuard + QUIC). The CPU cost is negligible next to the simplicity of having a single trust model.
- iroh measures every candidate path and uses the fastest. If Tailscale itself is relaying through DERP and iroh can hole-punch a direct path, iroh's path wins. If the tailnet path is direct, it's usually picked.

### Fixed listen port

By default the daemon binds a **fixed UDP port** (`7464` unless configured) on all interfaces, instead of a random one. Without IPv6 on the machine it still has the port for IPv4. If another program has the port, the daemon uses a random one, and `worm status` says so. Overlay addresses then stay stable and can be written into config by hand or allowed through ACLs.

### Static peer addresses (works with any overlay)

Any peer can be given extra addresses or hostnames to try:

```toml
[[peer]]
name = "desktop"
id   = "9d2e9ee8a0e4daf155f0..."         # as `worm id` shows it: 64 hex digits
addrs = ["desktop.tail1234.ts.net:7464",  # MagicDNS name
         "100.101.102.103:7464",          # tailnet IP
         "10.8.0.2:7464"]                 # plain WireGuard, etc.
```

These are fed to iroh as direct addresses for that `NodeId`, alongside whatever LAN and global discovery find. Hostnames are re-resolved on every reconnect attempt.

### Automatic Tailscale integration

If `tailscaled` is running, the daemon detects it through `tailscale status --json` (the CLI talks to the LocalAPI for us; on macOS the app's bundled CLI is found too, and `WORMDRIVE_TAILSCALE` overrides the path or, set to `off`, disables this). It refreshes that view every 30 s and:

1. **Advertises its own tailnet addresses** (100.x / fd7a:115c:a1e0::/48 and its MagicDNS name) to paired peers inside the `Hello` exchange. After pairing once, devices learn each other's tailnet addresses with no config.
2. **Finds members on the tailnet.** Addresses learned from `Hello` are kept in `<data dir>/addrs.toml`; ones on tailnet machines that `tailscale status` says are offline aren't dialed. A member with no address at all (say a blind peer that joined after this device paired) is tried on each online tailnet machine at the default port, up to 32: the QUIC handshake is with the member's key, so a wrong guess fails harmlessly.
3. **Pairing over the tailnet:** the code from `worm pair` includes the tailnet address. `worm pair --tailnet` waits on that address only.

If `tailscaled` isn't available or the LocalAPI isn't accessible, this layer stays inactive. Static `addrs` still work.

### Tailnet-only mode

For people who want **zero third-party infrastructure** in the path:

```toml
[network]
mode = "tailnet-only"     # "default" | "tailnet-only" | "lan-only"
```

| Mode | LAN discovery | Global discovery (DNS/pkarr) | iroh relays | Listens on |
| --- | --- | --- | --- | --- |
| `default` | ✓ | ✓ | ✓ | all interfaces |
| `tailnet-only` | ✗ | ✗ | ✗ | tailnet interface only |
| `lan-only` | ✓ | ✗ | ✗ | all interfaces |

In `tailnet-only` mode, nothing about the device (not even its `NodeId`) is published outside the tailnet: the endpoint binds the tailnet addresses only, with relays, the port mapper, DNS/pkarr discovery and mDNS off. The daemon refuses to start in this mode if Tailscale isn't running. `lan-only` keeps mDNS and binds every interface. In `default` mode, `[network] relays = ["https://…"]` replaces iroh's public relays with your own (an `iroh-relay` server). Tailscale's own DERP relays become the fallback path. A blind peer can sit on the tailnet as well (e.g. a home NAS), so you get store-and-forward with no public exposure at all.

### Notes

- **MTU:** tailnet interfaces use a 1280-byte MTU. QUIC (quinn) starts at 1200-byte datagrams and does path MTU discovery, so this needs no special handling.
- **ACLs:** document the one rule users need: allow UDP `7464` between their own devices (`autogroup:self` covers this in typical Tailscale ACLs).
- `worm peers` shows the path in use, e.g. `desktop  direct (tailnet 100.101.102.103)  2.1 ms`.

## Wire protocol

ALPN: `wormdrive/1`, protocol version 12. All messages are `postcard`-encoded, with a length prefix.

### Streams

| Stream | Direction | Purpose |
| --- | --- | --- |
| **Control** (one, bidirectional, opened by dialer) | both | Hello, frontier exchange, log entries (push), acks |
| **Chunk request** (one per request batch, bidirectional) | requester-initiated | `GetChunks` → stream of `ChunkData` |

Each chunk request batch gets its own QUIC stream, so a large file transfer can never delay a small metadata update on the control stream, and requests for small files can't queue behind a 2 GB file.

### Messages

```rust
// Control stream
enum Control {
    Hello { protocol: u16, device: DeviceId, name: String, instance: u64, folders: Vec<FolderHello>, addrs: Vec<String> },
    Folder { folder: FolderId, msg: FolderMsg },
    Ping { id: u64, sent_ns: i64 },
    Pong { id: u64, sent_ns: i64, remote_ns: i64 },
    Auth { keys: DeviceKeys, signature: Vec<u8> },   // each side's first message (security, "Post-quantum cryptography")
}

enum FolderMsg {
    Known([u8; 32]),                 // at connect: a hash of the members, removals and grants held
    Members(Vec<MemberEntry>),       // if `Known` differs, and when a member is added
    Removals(Vec<Removal>),          // the same, for removed devices
    Keys(Vec<KeyGrant>),             // the same, for folder keys of new epochs
    Frontier {                       // at connect, and as a periodic check
        held: BTreeMap<ShortId, u64>,
        seen: u64,                   // how many `Entries` arrived on this connection
        yours: Vec<(ShortId, u64, [u8; 16])>, // entries held of the receiver's own logs (sync-model, "A restored index")
    },
    Entries { envs: Vec<Envelope>, more: bool }, // push, or reply to `Frontier`
    More,                            // reply to `Entries` with `more`: go on
    Inline(Vec<(ChunkId, Vec<u8>)>), // small files' content, before their `Entries`
    LiveSet(LiveSet),                // to a blind peer: the chunks still needed
    Missing(Vec<ChunkId>),           // its reply: those it doesn't have
}

struct FolderHello {
    folder: FolderId,
    role: Role,                  // Trusted | Blind
}

// Chunk stream
enum ChunkReq { Get { folder: FolderId, ids: Vec<ChunkId> } }
enum ChunkResp {
    Data { id: ChunkId, bytes: Bytes },               // plaintext (trusted ↔ trusted)
    Sealed { id: ChunkId, bytes: Bytes },             // ciphertext (to/from blind peer)
    Missing { id: ChunkId },
}
```

- **Authorization.** A connecting device whose `DeviceId` (already authenticated by TLS) isn't a member of any of our folders is disconnected before `Hello`. Each side's `Hello` lists only the folders the other is a member of. After `Hello`, the folders shared on the connection are those both list where the remote is a member with the claimed role. Folder messages and chunk requests for other folders are dropped. Membership lists can grow while connections are up: a new member is dialed, and a member already connected for other folders is reconnected so its `Hello` is checked again.
- **Who to dial.** Every member of our folders. The config's `[[peer]]` entries only supply names and addresses (an address book); pairing fills them in.
- **Versioning.** Both sides must have the same `protocol`. If they don't, the connection ends, and the log says to update.
- **What a peer can cost.** Handshakes that others start are limited to 64 at a time, and when half of that is in use, an address must prove itself first (a QUIC retry). A folder counts once, however often a `Hello` names it. Names and addresses in it are cut to a length and can't put control characters into the log. Unhandled messages are limited per connection.
- **Requests that go wrong.** A chunk request ends with an error if a reply isn't one that was asked for, and whatever wasn't answered goes to another peer.

### Prioritization

The chunk fetcher keeps a priority queue:

1. Chunks for records in the most recent batch / most recently modified files.
2. Smaller files before larger ones.
3. `.git` batches are applied as a unit, so all their chunks are fetched before any of the batch is applied.

Concurrency per peer is capped (e.g. 16 in-flight streams). When several peers have the same chunk, the fetcher prefers the one with the lowest RTT and spreads requests across peers to use their combined bandwidth.

### Small-change fast path

Most saves are small source files. When the content of a record is ≤ 8 KiB, the sender includes the chunk inline with the `Entries` push to trusted peers (as a `FolderMsg::Inline` message just before it). That saves one round trip, which barely matters on a LAN but helps noticeably over a relay.

## Blind peers

A blind peer runs the same daemon in `--blind` mode:

- **Stores:** every envelope for its folders (it verifies signatures, can't decrypt), and every **sealed chunk** pushed to it.
- **Serves:** the frontier, entries and sealed chunks, like any peer.
- **Trusted devices push sealed chunks to it proactively** after committing changes. Otherwise a trusted device that goes offline right after a change leaves the blind peer with metadata but no content.

As built (M5): `worm join <code> --blind` sets a device up as a blind member of the inviter's folders. It gets the folder ids, members and removals, never keys; `worm join` refuses a grant that carries keys. `wormdrived --blind` runs only blind folders and refuses to start if the device holds any folder's keys. Per folder, the blind peer keeps the sealed log (it checks membership and signatures, and that a replica belongs to one device) and passes entries, members, removals and key grants on like any peer. Chunk requests: a trusted device asking a blind peer gets `Sealed` bytes back and opens them itself; a blind peer is never sent plaintext (no inline content, and `ChunkReq::Put` carries sealed chunks only, from trusted members only). A trusted device keeps one upload queue per connected blind peer, with each chunk in it once: what it just published goes to the front, what the blind peer is missing to the back. Up to 4 requests of ~1 MiB are under way at a time; chunks are read and sealed right before. If requests keep failing, the queue is dropped until the next live set. At connect and every 15 minutes it sends a signed live set (`FolderMsg::LiveSet`, 65,536 ids per part); once all parts are in, the blind peer answers with `FolderMsg::Missing` and the trusted device queues those (never more than the live set had).

### Garbage collection on blind peers

A blind peer can't tell which chunks are still referenced. A trusted device periodically sends a signed **live set**: the list of `ChunkId`s referenced by the current folder state plus the trash window (and records still being applied). It includes the synced version of files that are ignored on that device, or changed there and not published yet: the others still need it. The blind peer takes only live sets signed by a trusted member and sent by that member. It answers each with the chunks it lacks, and then deletes chunks that aren't in it and were last sent more than 7 days ago.

It deletes only by a live set whose sender knew every log entry the blind peer holds: the live set says which entries that was. A device that just joined, or comes back after a week, doesn't know yet what the others need, and would have their latest changes deleted before it could get them. (Entries of a removed device that its removal didn't keep don't count; nobody takes those.) It deletes only when a live set comes in, never later by an old one. Clocks don't matter, except the blind peer's own for the 7 days. An entry that trusted devices refuse (a broken or hostile member signed it; a blind peer can't check what's inside) counts as unknown to all of them, so nothing more is deleted until that member is removed. `wormdrived --blind -v` says so.

 This reveals the number of live chunks, which is roughly the size of the folder. That leak is accepted; see [security](./security.md#threat-model).

### Storage format

Sealed chunks are packed into append-only pack files (~64 MiB, `<data dir>/folders/<id>/packs/pack-NNNNNNNN.pack`, each entry `id || len || sealed bytes`) indexed in the folder's SQLite database, rather than stored one file per chunk. That avoids millions of tiny files on the blind peer's disk. Compaction rewrites packs once more than 50% of their content is garbage.

### Future: object-storage backend

The blind peer protocol is narrow (store/serve envelopes and sealed chunks), so a later "blind peer" could be a stateless adapter over S3-compatible storage. That would mean store-and-forward with no server to run.
