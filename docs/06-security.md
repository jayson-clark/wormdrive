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

- The device identity key is stored in the OS keychain where available (macOS Keychain, Windows DPAPI, Secret Service on Linux), with a file fallback (`0600`).
- Folder keys are stored wrapped by a device-local key from the same keychain.

## Constructions

**Chunk ID:** `ChunkId = BLAKE3_keyed(chunk_id_key, plaintext)`. Keying prevents "confirmation of file" attacks: a blind peer can't check whether you hold a known file by hashing it.

**Sealed chunk (for blind peers):**
```
nonce   = random 24 bytes
sealed  = nonce || XChaCha20-Poly1305(chunk_enc_key, nonce, plaintext, aad = FolderId || ChunkId)
```
After decrypting, a trusted device recomputes `ChunkId` from the plaintext and compares. That binds content to ID even against a blind peer that swaps chunks around.

**Record envelope:**
```
nonce      = random 24 bytes
ciphertext = nonce || XChaCha20-Poly1305(record_enc_key, nonce, postcard(Record),
                                         aad = FolderId || origin || seq || key_epoch)
signature  = Ed25519_sign(origin_key, "wormdrive/v1/envelope" || FolderId || origin || seq || key_epoch || ciphertext)
```
Signatures matter even though all trusted devices share FK. Without them, any member (or a stolen FK) could forge records under another device's log, and blind peers couldn't reject garbage. They also prepare the design for multi-user sharing.

**Padding:** record plaintext is padded to a multiple of 256 bytes, so path lengths don't leak through ciphertext sizes. Chunk sizes already vary by content, and padding them is a possible future hardening.

## Pairing a new device

Goal: add a device with a short code, no copy-pasting keys around. This uses the same approach as magic-wormhole: a PAKE over a short code.

```
Existing device A                                   New device B
  $ worm pair                                        $ worm join 7-cobalt-walrus-ladder
  → shows code "7-cobalt-walrus-ladder"
    (7 = A's rendezvous slot; words = PAKE password)
              ─────── both connect via A's NodeId (embedded in a QR code,
                      or looked up through a short-lived rendezvous record) ───────
  SPAKE2(password) ◀──────────────────────────────────▶ SPAKE2(password)
  shared key K (only matches if codes matched)
  confirm: MAC_K(A.NodeId || B.NodeId) ◀────────────▶ verify
  send: Encrypt_K(folder list, wrapped FKs, peer list) ─▶
  record B's DeviceId as trusted member, broadcast "member added" (signed) to peers
```

- The code is single-use and expires after 10 minutes. A wrong guess aborts the session, so an attacker gets **one** online guess per code. With ~3 words from a 2048-word list that's 1 in 2³³.
- A QR code / copy-paste variant encodes A's full NodeId and a 128-bit random secret directly. It needs no rendezvous lookup, and with a full-strength secret, a PAKE isn't needed for security.
- Adding a **blind peer** uses the same flow but sends no FK. The blind peer only gets the folder ID and member list.

### Membership

The folder's member list (`DeviceId`, short id, role, name) is itself a signed, append-only log stream within the folder, signed by the trusted device that added each member. Every device checks membership against this list on `Hello`.

## Recovery

If every trusted device is lost, the data on blind peers is unrecoverable without a key. Offer at setup, and nag until it's done:

- **Recovery kit:** all folder keys (current and past epochs) wrapped with a key derived via **Argon2id** from a generated **recovery phrase** (24 words, 256 bits). Printed or saved by the user. Users don't pick their own phrase, which avoids weak passphrases.
- A new device plus the recovery phrase plus a reachable blind peer can restore everything.
- Without a blind peer, recovery is just "pair from any surviving device".

## Revocation and key rotation

`worm device remove <name>`:

1. Mark the device removed in the membership log. Peers refuse its connections from then on.
2. **Rotate the folder key:** generate FK′ (epoch + 1) and distribute it to remaining trusted devices, wrapped to each device.
3. New records and chunks use FK′. Old chunks aren't re-encrypted (that would mean rewriting everything).

Limitation, documented plainly: a removed device keeps whatever plaintext it already had, and can still decrypt **old** sealed chunks if it gets them from a blind peer. Re-encrypting historical data is a possible later "deep rotate" operation. For a lost laptop, the real protection is full-disk encryption.

## Implementation rules

- Only audited, widely used RustCrypto / dalek / BLAKE3 crates. No hand-rolled primitives.
- All key material in `zeroize`-on-drop types.
- Constant-time comparison for MACs and IDs (`subtle`).
- Domain-separation strings on every hash, KDF and signature (`"wormdrive/v1/…"`).
- Parsers for untrusted input (envelopes, chunk responses) are fuzzed with `cargo-fuzz`.
- An external review of `wormdrive-crypto` and the pairing protocol before 1.0.
