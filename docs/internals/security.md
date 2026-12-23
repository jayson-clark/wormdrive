# Security & cryptography

## Threat model

**Trusted:** your own devices that hold folder keys. A compromised trusted device can read everything it has a key for. That's inherent and out of scope.

**Untrusted:** blind peers, relays, the network, discovery services, and anyone who steals a blind peer's disk.

| An untrusted party … | can learn | cannot |
| --- | --- | --- |
| Network observer / relay | that two `DeviceId`s are talking, timing, traffic volume | read or modify anything (QUIC/TLS 1.3, mutually authenticated, post-quantum) |
| Discovery (DNS/pkarr) | a `DeviceId`'s current addresses | anything about folders |
| Blind peer | number and size of chunks, number of records per device, timing of changes, which devices are in a folder, rough total folder size | file names, paths, directory structure, contents, which chunks belong to which file, content equality with anything outside the folder |
| Blind peer (malicious) | the above | forge or alter records (Ed25519 signatures), alter chunks (AEAD + keyed ID verification). **Can** withhold or delay data (availability isn't guaranteed by crypto). |

Local data on trusted devices (working tree, index DB, trash) is **plaintext**. Full-disk encryption (FileVault, LUKS, BitLocker) is assumed and recommended in the docs.

## Keys

```
Device secret         (32 random bytes, per device, never leaves the device)
  ├─ Ed25519 key: NodeId for iroh / TLS authentication, signs everything below
  ├─ X25519 conversion → receives wrapped folder keys
  └─ HKDF-SHA256(secret, info=…) →
       ML-DSA-87 key    "wormdrive/v2/device/ml-dsa-87"    signs with Ed25519 (see below)
       ML-KEM-1024 key  "wormdrive/v2/device/ml-kem-1024"  receives wrapped folder keys with X25519

Folder key FK         (256-bit random, per folder, per epoch)
  └─ HKDF-SHA256(FK, info=…) →
       chunk_id_key     "wormdrive/v1/chunk-id"     keyed BLAKE3 for ChunkId
       chunk_enc_key    "wormdrive/v1/chunk-enc"    seals chunks for blind peers
       record_enc_key   "wormdrive/v1/record-enc"   encrypts records
```

- The chunk-id key comes from the folder's **first** epoch and stays for the folder's life. Rotating it would change every chunk id, which means re-hashing every file and losing dedup across epochs. The other keys follow the current epoch.
- The device identity key is meant to live in the OS keychain (macOS Keychain, Windows DPAPI, Secret Service on Linux), with folder keys wrapped by a device-local key from the same keychain. *M4 ships the file fallback only:* `device.key` and `keys/<FolderId>` (one line per key: `<epoch> <key>`, then `+<id>` for each device that made it or handed it on, and `-<id>` for each it [shuts out](#revocation-and-key-rotation)) in the data dir, mode `0600`, outside `config.toml`. The data dir itself is `0700`: the indexes in it have the names of all files. Keychain storage moves to M8, where macOS can tie keychain access to the app's identity.

## Post-quantum cryptography

A large quantum computer would break X25519 and Ed25519; symmetric encryption and hashes with 256-bit keys hold. Traffic recorded today could be decrypted then, so key agreement is hybrid everywhere: an attacker has to break the elliptic curve **and** the lattice scheme.

| Where | Classical | Post-quantum |
| --- | --- | --- |
| Connections between devices | X25519 | ML-KEM-768 (`X25519MLKEM768`; anything else is refused) |
| Who's at the other end | Ed25519 (TLS) | ML-DSA-87 |
| Membership entries, removals, key grants, live sets | Ed25519 | ML-DSA-87 (both must verify) |
| Folder keys wrapped for a device | X25519 | ML-KEM-1024 |
| Pairing channel (also needs the code's 128-bit secret) | X25519 (one-time key) | ML-KEM-1024 (one-time key) |
| Records and chunks | XChaCha20-Poly1305, 256-bit keys | the same |

- **Device keys** come from the device secret. The Ed25519 scalar is a hash of that secret, so getting the scalar from the public key doesn't give the secret. Their public halves travel in the device's membership entry. The root's are pinned by fingerprint in each device's config, next to its `DeviceId`. A device's keys never change: an entry that gives a known device other keys is refused.
- **Connections:** after the TLS handshake, each side's first message (`Control::Auth`) is its post-quantum public keys and a hybrid signature over a secret exported from that TLS session and both `DeviceId`s. Someone in between has two sessions with different secrets, so a signature can't be passed on. Nothing else is sent until the peer's checks out.
- **Library:** AWS-LC (`aws-lc-rs`), for TLS too. Its deterministic ML-KEM key generation has no safe wrapper, so `pq.rs` calls it directly.

Not covered:

- **Record signatures are Ed25519 only** (ML-DSA would add 4.6 KB to every record). Forging a record also takes the folder key. That leaves a removed device that still has an old key, can break Ed25519, and gets a malicious blind peer to deliver what it forged under another member's name.
- **A device removed right after it removed another:** if the others missed the first removal, they never get the key it made for that, and can't read what it wrote with it. Those files stay different on the devices that miss the key until someone changes them. Handing the key on would mean trusting one from a removed device.
- **Relays and discovery** use whatever TLS their servers offer. They only see ciphertext, `DeviceId`s and addresses.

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
signature  = Ed25519_sign(origin_key, "wormdrive/v2/envelope" || header || SHA-256(ciphertext))
```
The replica id is in the header because logs are keyed by it ([the sync model](./sync-model.md#version-vectors)). Signatures are checked with `verify_strict` (no small-order keys, no malleable signatures). A receiver checks, in order: the origin is a trusted member, the signature, decryption. Entries refused because their origin isn't known to be a member yet are asked for again once the membership list grows.
Signatures matter even though all trusted devices share FK. Without them, any member (or a stolen FK) could forge records under another device's log, and blind peers couldn't reject garbage. They also prepare the design for multi-user sharing.

**Padding:** record plaintext (a length prefix, then the record) is padded with zeros to a multiple of 256 bytes, so path lengths don't leak through ciphertext sizes. Chunk sizes already vary by content, and padding them is a possible future hardening.

## Pairing a new device

Goal: add a device with one code, no copying keys around.

```
Existing device A                                   New device B
  $ worm pair                                        $ worm join 3f9c…@192.168.1.20:7464,100.64.0.2:7464
  → a code: 128-bit secret @ A's addresses,
    waits on TCP <device port> (7464)
              ──────── B connects over TCP (LAN, tailnet, any path) ────────
  ◀── Hello { version, one-time X25519 and ML-KEM keys }
      Reply { one-time X25519 key, ML-KEM ciphertext } ─▶
  shared key K = code's secret || X25519 secret || ML-KEM secret
  per-direction keys = HKDF(K, salt = transcript hash); ChaCha20-Poly1305, counter nonces
  ◀── sealed: Join { B's DeviceId and keys, name, port, Sign_B(proof) }
  A adds B to each folder's membership (signed), stores it, notes B's address
      sealed: Grant { A's DeviceId and keys, name, Sign_A(proof), folders, peers } ──▶
        folders: id, membership root, path (as ~/…), git mode, keys (all epochs), member list
        peers:   DeviceIds, names, addresses of the folders' other members
  ◀── sealed: Done                        B stores keys, membership and config
```

- The connection is plain TCP and untrusted: the code's secret is what authenticates both ends. Each side signs `"wormdrive/v1/pair-proof/<role>" || HKDF(K, "…/exporter") || its DeviceId` with its device key, so each learns the other's real `DeviceId` bound to this session.
- The code works once and expires after 10 minutes. With 128 random bits it can't be guessed, live or from a recording, so a wrong attempt doesn't use it up. The one-time keys keep a recording closed even if the code leaks later (say, from shell history).
- There are no short codes to type by hand: those need a PAKE, and there's no standard post-quantum one.
- **Finding A.** The code carries A's LAN and tailnet addresses; B tries them all at once. `--from <host[:port]>` overrides them.
- `worm pair` runs on its own, next to the daemon: it writes the new member into each folder's index, and the running daemon picks it up within about 2 s, dials the new device and accepts it. On the new device, `worm join` sets everything up and `wormdrived` is (re)started.
- **A stores the new member before it sends the keys.** One that takes them and hangs up is on the list, so it can be removed, which also makes a new key. `worm pair` then says so, with the command.
- **Pairing again** for a folder that B already has adds what B lacks: members, removals and keys. That repairs a lost index. If the folder was recovered on another device since, it has a new member list, and B is told to run `worm folder remove --purge` (its files stay) and to pair again. Then it joins the new list as if it were new.
- Adding a **blind peer** (`worm join <code> --blind`) uses the same flow but sends no keys. The blind peer only gets the folder ID, the member list and removals.

### Membership

The folder's member list (`DeviceId`, name, role) is a set of signed entries kept in each device's index and exchanged on connect (`FolderMsg::Members`, before the frontier) and whenever it grows.

- The list starts at the folder's **root**: the device that created the folder, which signs an entry adding itself. The root's `DeviceId` and the fingerprint of its post-quantum keys are pinned in each device's config at pairing.
- Entries, removals and key grants are signed for one list: the folder and its pinned root. Recovering a folder on a new device starts a new list (see Recovery), and a device of the old one may join it with the identity it had. Without the root in there, everything it ever signed would count again, and bring back the devices that were lost.
- Any other entry counts only if it's signed by a device that's already a trusted member, so the valid entries form a tree from the root whatever order they arrive in. Entries whose signer isn't known yet wait (up to 1024). Blind members can't add anyone.
- One entry per device, picked the same way everywhere (trusted before blind, then earliest, then smallest signature), so device names agree on every device. Trusted comes first because the signer picks the time: otherwise a removed device could backdate an entry making its remover a blind member, which would void its own removal. Conflict copies are named from them.
- Removals are signed entries too (`Removal`: folder, device, by, time, and `keep`, see below). Every removal signed by a device that was ever a trusted member counts, always. Removed devices drop out of the tree along with the entries they signed; if the root itself is removed, its remover becomes the root. `worm device remove` asks about each member that only the removed device had vouched for (a thief may have added it), and signs new entries for those that stay.
- **A removal can't be undone**, not even by another removal: a rule based on times or order could be gamed by the removed device, which picks them. So two devices that remove each other are both out, and **someone who extracts a stolen device's keys can take your other devices out of the folder too**, including the one that removed theirs. No files are lost, and they don't get back in, but the devices have to be paired again in a new folder. A device that was removed needs a new identity to pair again (`worm device reset`).
- `keep` lists, per replica of the removed device, how far the remover had its log without a gap. That much stays valid (the folder's history doesn't change); anything later from that device is refused. So nothing will ever fill a gap past that, and what a device already has from beyond one is forgotten: otherwise a repository would wait for the gap forever. A device that had already applied more than that publishes those changes again as its own, since nobody else can get them any more. Otherwise the devices would stay different.
- Names aren't unique: anyone can give a device the name of another. So `worm device remove`, and its `--keep`, refuse a name that several devices have, in one folder or in different ones, and ask for an id. In a terminal it shows which device it's about to remove, and asks.

## Recovery

If every trusted device is lost, the data on blind peers is unrecoverable without a key. Offer at setup, and nag until it's done:

- **Recovery kit:** all folder keys (current and past epochs), and the member list with its removals, wrapped with a key derived via **Argon2id** from a generated **recovery phrase** (24 words, 256 bits). Printed or saved by the user. Users don't pick their own phrase, which avoids weak passphrases.
- A new device plus the recovery phrase plus a reachable blind peer can restore everything.
- Without a blind peer, recovery is just "pair from any surviving device".
- *M4/M5:* `worm recovery-kit [--out <file>]` writes the kit (mode 0600) and shows the phrase once. Argon2id runs with 64 MiB, 3 passes. The daemon reminds the user at startup until a kit has been made, and when a folder has a key that the last one lacks (`recovery-kit-made` in the data directory lists folders and their number of keys). `worm recover <kit>` asks for the phrase and sets the kit's folders up with their keys. A device that isn't in a folder's member list (the usual case: a new device) starts a new list for it with itself as root, since the devices in the kit's list are presumed lost; any that survive must pair with it again. It also makes a new key: whoever has one of the lost devices has the old ones. A device that is still in the list goes on with it, removals included. **Not done yet:** getting content back from a blind peer this way. The recovered device starts a new member list, which the blind peer doesn't know, so it refuses the device. The plan: the kit also holds a "recovery member" key that is a trusted member of each folder, so a recovered device can be vouched for within the existing list. After a key rotation the kit is out of date; `worm device remove` says to make a new one.

## Revocation and key rotation

`worm device remove <name>`, on a device that the removed one didn't add:

1. Mark the device removed in the membership log. Peers refuse its connections from then on.
2. **Rotate the folder key:** generate FK′ (epoch + 1) and distribute it to remaining trusted devices, wrapped to each device.
3. New records and chunks use FK′. Old chunks aren't re-encrypted (that would mean rewriting everything).

As built (M5): the new key goes to each remaining trusted member, this device included, in a signed **key grant**: an ephemeral X25519 key agreement with the recipient's device key (its Ed25519 key in Montgomery form) combined with ML-KEM-1024 to its KEM key, HKDF-SHA256 (`"wormdrive/v2/key-wrap"`, salt = ephemeral || recipient || ciphertext || KEM key), XChaCha20-Poly1305 bound to folder, epoch, recipient and granter. Grants travel like membership (`FolderMsg::Keys`), including through blind peers, and only those by and to currently trusted members count. A device that finds itself removed stops syncing the folder (its files stay). A removed blind peer needs no rotation, since it never had a key. Chunk ids stay keyed from the first epoch's key, so identical content still dedups across epochs.

What a removed device leaves behind doesn't keep anyone else out:

- **Made-up keys.** It could have added a device that others didn't know yet, with keys that aren't that device's. An entry by a member replaces that. Between two members, the entry that came first counts.
- **Somebody else's log.** It could have written entries under another device's replica id, so that the real ones are refused where its own came first. If its removal kept none of them, the log goes back to its owner. Otherwise the owner is told, and publishes its files again in a new log. This also settles two devices that picked the same id by chance.
- **Endless entries.** Of what a removed device signs for the list, 1,000 entries and 1,000 removals are kept.

### Which key to write with

Two devices can each remove another one before they hear of each other. Then each has handed its new key to the device that the other removed, so neither key is safe. A device can also be removed while a key it was given is still spreading. So each key says how it came about, and that goes wherever the key goes (grants, the key file, pairing, the recovery kit):

- **`without`**: the devices that had been removed when it was made, so weren't given it.
- **`by`**: who made it or handed it on. A grant names the key by its SHA-256 fingerprint, so what several grants say about one key adds up.

A key **shuts out** the removed devices if none of them was a trusted member back when only those in its `without` had been removed. What only removed devices say about a key doesn't count.

- **Writing** uses the key with the highest epoch that shuts out every removed device, and of several in an epoch the one with the smallest fingerprint. Every device that knows the same members, removals and keys picks the same.
- **If there's none**, a member makes a new key. They take turns (10 s apart, in the order of the list), so usually only one does, and only with another device connected: that one may have it already. Until then the newest key stays in use.
- **Handing on:** a member that lacks a key gets it from any other that has it (it may have been paired while another device rotated). But only from one that knows everyone in the key's `without` as removed. To any other, one of those may still look like a member. It doesn't write with such a key either.
- Epoch 0 is the folder's first key, and is never granted: chunk ids depend on it. An epoch can have several keys, so a removed device that grants one for the highest epoch there is can't block the next.

Limitation, documented plainly: a removed device keeps whatever plaintext it already had, and can still decrypt **old** sealed chunks if it gets them from a blind peer. Re-encrypting historical data is a possible later "deep rotate" operation. For a lost laptop, the real protection is full-disk encryption.

## Implementation rules

- Only widely used, reviewed libraries: RustCrypto, dalek, BLAKE3, AWS-LC. No hand-rolled primitives.
- All key material in `zeroize`-on-drop types, and never in a buffer that grows (that leaves copies).
- Constant-time comparison for MACs and IDs (`subtle`).
- Domain-separation strings on every KDF and signature (`"wormdrive/v1/…"`, `v2` where the format changed), and on hashes that are used by themselves. The SHA-256 of an envelope's payload has none: it only ever appears inside the signed message.
- Parsers for untrusted input are fuzzed: randomized tampering in `wormdrive-crypto/tests/tamper.rs` (part of `cargo test`) and coverage-guided targets in `fuzz/` (`cargo +nightly fuzz run <envelope|chunk|member|pair|wire>`).
- An external review of `wormdrive-crypto` and the pairing protocol before 1.0.
