# 06 — Security & cryptography

## Threat model

**Trusted:** your own devices that hold folder keys. A compromised trusted device can read everything it has a key for. That's inherent and out of scope.

**Untrusted:** blind peers, relays, the network, discovery services, and anyone who steals a blind peer's disk.

| An untrusted party … | can learn | cannot |
| --- | --- | --- |
| Network observer / relay | that two `DeviceId`s are talking, timing, traffic volume | read or modify anything (QUIC/TLS 1.3, mutually authenticated) |
| Discovery (DNS/pkarr) | a `DeviceId`'s current addresses | anything about folders |
| Blind peer | number and size of chunks, number of records per device, timing of changes, which devices are in a folder, rough total folder size | file names, paths, directory structure, contents, which chunks belong to which file, content equality with anything outside the folder |
| Blind peer (malicious) | the above | forge or alter records (Ed25519 signatures), alter chunks (AEAD + keyed ID verification). **Can** withhold or delay data (availability isn't guaranteed by crypto). |

Local data on trusted devices (working tree, index DB, trash) is **plaintext**. Full-disk encryption (FileVault, LUKS, BitLocker) is assumed and recommended in the docs.

## Keys

```
Device identity key   (Ed25519, per device, never leaves the device)
  ├─ NodeId for iroh / TLS authentication
  ├─ signs this device's log envelopes
  └─ X25519 conversion → receives wrapped folder keys

Folder key FK         (256-bit random, per folder, per epoch)
  └─ HKDF-SHA256(FK, info=…) →
       chunk_id_key     "wormdrive/v1/chunk-id"     keyed BLAKE3 for ChunkId
       chunk_enc_key    "wormdrive/v1/chunk-enc"    seals chunks for blind peers
       record_enc_key   "wormdrive/v1/record-enc"   encrypts records
       liveset_key      "wormdrive/v1/liveset"      (MAC for live-set messages, if needed)
```

- The chunk-id key comes from the folder's **first** epoch and stays for the folder's life. Rotating it would change every chunk id, which means re-hashing every file and losing dedup across epochs. The other keys follow the current epoch.
- The device identity key is meant to live in the OS keychain (macOS Keychain, Windows DPAPI, Secret Service on Linux), with folder keys wrapped by a device-local key from the same keychain. *M4 ships the file fallback only:* `device.key` and `keys/<FolderId>` (one `<epoch> <key>` line each) in the data dir, mode `0600`, outside `config.toml`. Keychain storage moves to M7 with the signed app, where macOS can tie keychain access to the app's identity.

## Constructions

**Chunk ID:** `ChunkId = BLAKE3_keyed(chunk_id_key, plaintext)`. Keying prevents "confirmation of file" attacks: a blind peer can't check whether you hold a known file by hashing it.

**Sealed chunk (for blind peers):**
```
nonce   = random 24 bytes
sealed  = epoch (u32 LE) || nonce || XChaCha20-Poly1305(chunk_enc_key[epoch], nonce, plaintext,
                                                        aad = "wormdrive/v1/chunk" || FolderId || ChunkId)
```
After decrypting, a trusted device recomputes `ChunkId` from the plaintext and compares. That binds content to ID even against a blind peer that swaps chunks around.

**Record envelope:**
```
header     = FolderId || origin || replica (u32 BE) || seq (u64 BE) || key_epoch (u32 BE)
nonce      = random 24 bytes
ciphertext = nonce || XChaCha20-Poly1305(record_enc_key[key_epoch], nonce, pad(len || postcard(Record)),
                                         aad = header)
signature  = Ed25519_sign(origin_key, "wormdrive/v1/envelope" || header || ciphertext)
```
The replica id is in the header because logs are keyed by it ([04](04-sync-model.md#version-vectors)). Signatures are checked with `verify_strict` (no small-order keys, no malleable signatures). A receiver checks, in order: the origin is a trusted member, the signature, decryption. Entries refused because their origin isn't known to be a member yet are asked for again once the membership list grows.
Signatures matter even though all trusted devices share FK. Without them, any member (or a stolen FK) could forge records under another device's log, and blind peers couldn't reject garbage. They also prepare the design for multi-user sharing.

**Padding:** record plaintext (a length prefix, then the record) is padded with zeros to a multiple of 256 bytes, so path lengths don't leak through ciphertext sizes. Chunk sizes already vary by content, and padding them is a possible future hardening.

## Pairing a new device

Goal: add a device with a short code, no copy-pasting keys around. This uses the same approach as magic-wormhole: a PAKE over a short code.

```
Existing device A                                   New device B
  $ worm pair                                        $ worm join 7-sugar-oven-glimpse --from laptop
  → code "7-sugar-oven-glimpse",
    waits on TCP <device port> (7464)
    (7 = nameplate; words = 3 × 11 bits)
              ──────── B connects over TCP (LAN, tailnet, any path) ────────
  ◀── Hello { version, nameplate, SPAKE2 msg B }
      Reply { SPAKE2 msg A } ──────────────────────────▶
  shared key K, only if both typed the same code
  per-direction keys = HKDF(K, salt = transcript hash); ChaCha20-Poly1305, counter nonces
  ◀── sealed: Join { B's DeviceId, name, port, Sign_B(proof) }
  A adds B to each folder's membership (signed), stores it, notes B's address
      sealed: Grant { A's DeviceId, name, Sign_A(proof), folders, peers } ──▶
        folders: id, membership root, path (as ~/…), git mode, keys (all epochs), member list
        peers:   DeviceIds, names, addresses of the folders' other members
  ◀── sealed: Done                        B stores keys, membership and config
```

- The connection is plain TCP and untrusted: the PAKE is what authenticates both ends. Each side signs `"wormdrive/v1/pair-proof/<role>" || HKDF(K, "…/exporter") || its DeviceId` with its device key, so each learns the other's real `DeviceId` bound to this session.
- The code is single-use and expires after 10 minutes. Any attempt with the right nameplate that fails (wrong words, garbage, a dropped connection after the PAKE) ends the session, so an attacker gets **one** online guess per code: 1 in 2³³. The cost is that someone on the network can burn a code (a denial of service, not a compromise). Attempts with another nameplate are turned away without using the code up.
- Words come from the BIP-39 English list; they can be typed with spaces instead of dashes, in any case, or shortened to their first four letters.
- **Finding A.** The joiner gives A's address with `--from <host[:port]>` (a LAN name or IP, a tailnet name, …). On a tailnet, `worm join <code>` alone finds A: it tries the pairing port of each online tailnet machine, and only the one with the code's nameplate goes on (see [05](05-networking.md#automatic-tailscale-integration)). There's deliberately no public rendezvous for short codes: a lookup keyed by the code would let anyone watching it guess the 33-bit secret offline. Off the tailnet, use `--from` or a token.
- **Token / QR variant:** `worm pair --token` (or `--qr`, which also prints it as a QR code) shows `wd1:<nameplate>:<128-bit secret>@<A's addresses>`. Same protocol, but the secret is full strength, and the token carries A's addresses, so no `--from` is needed on the same network.
- `worm pair` runs on its own, next to the daemon: it writes the new member into each folder's index, and the running daemon picks it up within about 2 s, dials the new device and accepts it. On the new device, `worm join` sets everything up and `wormdrived` is (re)started.
- Adding a **blind peer** (`worm join <code> --blind`) uses the same flow but sends no keys. The blind peer only gets the folder ID, the member list and removals. Pairing is version 2 from M5 (`Join.blind`, `FolderGrant.removals`).

### Membership

The folder's member list (`DeviceId`, name, role) is a set of signed entries kept in each device's index and exchanged on connect (`FolderMsg::Members`, before the frontier) and whenever it grows.

- The list starts at the folder's **root**: the device that created the folder, which signs an entry adding itself. The root's `DeviceId` is pinned in each device's config at pairing.
- Any other entry counts only if it's signed by a device that's already a trusted member, so the valid entries form a tree from the root whatever order they arrive in. Entries whose signer isn't known yet wait (up to 1024). Blind members can't add anyone.
- One entry per device, picked the same way everywhere (earliest, then smallest signature), so device names agree on every device. Conflict copies are named from them.
- Removals are signed entries too (`Removal`: folder, device, by, time, and `keep`, see below). The valid list is computed in two steps: the tree of every entry ever made, then removals in order (the root's first, then by time and signature), each counted only if its signer is still a trusted member at that point. Removed devices drop out of the tree along with the entries they signed; if the root itself is removed, its remover becomes the root. `worm device remove` re-signs the members the removed device had vouched for, so they stay in.
- `keep` lists, per replica of the removed device, the last log entry the remover had. Those stay valid (the folder's history doesn't change); anything later from that device is refused.

## Recovery

If every trusted device is lost, the data on blind peers is unrecoverable without a key. Offer at setup, and nag until it's done:

- **Recovery kit:** all folder keys (current and past epochs) wrapped with a key derived via **Argon2id** from a generated **recovery phrase** (24 words, 256 bits). Printed or saved by the user. Users don't pick their own phrase, which avoids weak passphrases.
- A new device plus the recovery phrase plus a reachable blind peer can restore everything.
- Without a blind peer, recovery is just "pair from any surviving device".
- *M4/M5:* `worm recovery-kit [--out <file>]` writes the kit (mode 0600) and shows the phrase once. Argon2id runs with 64 MiB, 3 passes. The daemon reminds the user at startup until a kit has been made. `worm recover <kit>` asks for the phrase and sets the kit's folders up with their keys. A device that isn't in a folder's member list (the usual case: a new device) starts a new list for it with itself as root, since the devices in the kit's list are presumed lost; any that survive must pair with it again. **Not done yet:** getting content back from a blind peer this way. The recovered device starts a new member list, which the blind peer doesn't know, so it refuses the device. The plan: the kit also holds a "recovery member" key that is a trusted member of each folder, so a recovered device can be vouched for within the existing list. After a key rotation the kit is out of date; `worm device remove` says to make a new one.

## Revocation and key rotation

`worm device remove <name>`:

1. Mark the device removed in the membership log. Peers refuse its connections from then on.
2. **Rotate the folder key:** generate FK′ (epoch + 1) and distribute it to remaining trusted devices, wrapped to each device.
3. New records and chunks use FK′. Old chunks aren't re-encrypted (that would mean rewriting everything).

As built (M5): the new key goes to each remaining trusted member, this device included, in a signed **key grant**: an ephemeral X25519 key agreement with the recipient's device key (its Ed25519 key in Montgomery form), HKDF-SHA256 (`"wormdrive/v1/key-wrap"`, salt = ephemeral || recipient), XChaCha20-Poly1305 bound to folder, epoch, recipient and granter. Grants travel like membership (`FolderMsg::Keys`), including through blind peers, and a device takes one only from a currently trusted member. If two devices rotate at once, both keys of the epoch are kept and the one with the smallest SHA-256 fingerprint is used for writing, so everyone converges. A device that finds itself removed stops syncing the folder (its files stay). A removed blind peer needs no rotation, since it never had a key. Chunk ids stay keyed from the first epoch's key, so identical content still dedups across epochs.

Limitation, documented plainly: a removed device keeps whatever plaintext it already had, and can still decrypt **old** sealed chunks if it gets them from a blind peer. Re-encrypting historical data is a possible later "deep rotate" operation. For a lost laptop, the real protection is full-disk encryption.

## Implementation rules

- Only audited, widely used RustCrypto / dalek / BLAKE3 crates. No hand-rolled primitives.
- All key material in `zeroize`-on-drop types.
- Constant-time comparison for MACs and IDs (`subtle`).
- Domain-separation strings on every hash, KDF and signature (`"wormdrive/v1/…"`).
- Parsers for untrusted input are fuzzed: randomized tampering in `wormdrive-crypto/tests/tamper.rs` (part of `cargo test`) and coverage-guided targets in `fuzz/` (`cargo +nightly fuzz run <envelope|chunk|member|pair|wire>`).
- An external review of `wormdrive-crypto` and the pairing protocol before 1.0.
