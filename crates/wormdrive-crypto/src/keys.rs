//! Device keys, folder keys, and what's derived from them (docs/internals/security.md, "Keys" and
//! "Constructions").

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use wormdrive_chunk::{ChunkId, ChunkKey};
use wormdrive_core::{DeviceId, DeviceKeys, Dropped, Envelope, FolderId, Identity, Record, RootId, ShortId};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::pq::{self, PqSecret};
use crate::{CryptoError, random};

const ENVELOPE_SIG: &[u8] = b"wormdrive/v2/envelope";
const NONCE: usize = 24;
const TAG: usize = 16;
/// Record plaintext is padded to a multiple of this (docs/internals/security.md, "Padding").
pub const PAD: usize = 256;

/// A device's identity key: Ed25519, whose public half is the [`DeviceId`] and the
/// iroh endpoint id, and the post-quantum keys derived from the same secret.
#[derive(Clone)]
pub struct DeviceKey {
    ed: SigningKey,
    pq: Arc<PqSecret>,
}

impl DeviceKey {
    pub fn from_secret(secret: &[u8; 32]) -> DeviceKey {
        DeviceKey { ed: SigningKey::from_bytes(secret), pq: Arc::new(PqSecret::derive(secret)) }
    }

    pub fn generate() -> DeviceKey {
        let mut s = Zeroizing::new([0u8; 32]);
        random(&mut *s);
        DeviceKey::from_secret(&s)
    }

    pub fn id(&self) -> DeviceId {
        DeviceId(self.ed.verifying_key().to_bytes())
    }

    /// What someone who broke this device's Ed25519 key could build: its id, with
    /// post-quantum keys of their own.
    #[cfg(test)]
    pub(crate) fn quantum_forger(&self) -> DeviceKey {
        DeviceKey { ed: self.ed.clone(), pq: DeviceKey::generate().pq }
    }

    /// The public half of everything.
    pub fn identity(&self) -> Identity {
        Identity { device: self.id(), keys: self.pq.public.clone() }
    }

    /// This device as a folder's membership root.
    pub fn root_id(&self) -> RootId {
        self.identity().root_id()
    }

    /// Ed25519 only: log entries. Those are also encrypted under the folder key,
    /// which keeps anyone without it from forging one (docs/internals/security.md).
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.ed.sign(msg).to_bytes()
    }

    /// Ed25519 and ML-DSA-87: everything that decides who is trusted.
    pub fn sign_hybrid(&self, msg: &[u8]) -> Vec<u8> {
        let mut sig = self.sign(msg).to_vec();
        sig.extend(self.pq.sign(msg));
        sig
    }

    pub(crate) fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.pq.decapsulate(ct)
    }

    /// The X25519 secret that goes with this key (the Ed25519 scalar), for
    /// unwrapping folder keys sent to this device.
    pub(crate) fn x25519_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.ed.to_scalar_bytes())
    }
}

/// Check `sig` is `device`'s signature over `msg`.
pub fn verify(device: &DeviceId, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(sig) = <[u8; 64]>::try_from(sig) else { return false };
    let Ok(vk) = VerifyingKey::from_bytes(&device.0) else { return false };
    // Strict: rejects small-order keys and non-canonical signatures, so a signature
    // can't be malleated into a second valid one.
    vk.verify_strict(msg, &Signature::from_bytes(&sig)).is_ok()
}

/// Check a hybrid signature: both halves must be `device`'s, whose post-quantum keys
/// are `keys`.
pub fn verify_hybrid(device: &DeviceId, keys: &DeviceKeys, msg: &[u8], sig: &[u8]) -> bool {
    verify_classical_half(device, msg, sig) && pq::verify(&keys.sign, msg, &sig[64..])
}

/// The Ed25519 half of a hybrid signature: what can be checked before the signer's
/// post-quantum keys are known. Never enough to trust anything.
pub(crate) fn verify_classical_half(device: &DeviceId, msg: &[u8], sig: &[u8]) -> bool {
    sig.len() == 64 + pq::SIG && verify(device, msg, &sig[..64])
}

/// A 256-bit folder key for one epoch.
#[derive(Clone, Zeroize, ZeroizeOnDrop, serde::Serialize, serde::Deserialize)]
pub struct FolderKey {
    key: [u8; 32],
    /// Goes wherever the key goes: without it, there's no telling who may have the key.
    #[zeroize(skip)]
    pub made: Made,
}

/// How a key came about (docs/internals/security.md, "Revocation and key rotation"). Empty
/// for a folder's first key.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Made {
    /// The members who made it or handed it on.
    pub by: BTreeSet<DeviceId>,
    /// Who had been removed when it was made: it wasn't given to them.
    pub without: BTreeSet<DeviceId>,
}

impl std::fmt::Debug for FolderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FolderKey(…)")
    }
}

impl PartialEq for FolderKey {
    fn eq(&self, other: &FolderKey) -> bool {
        crate::ct_eq(&self.key, &other.key)
    }
}

impl Eq for FolderKey {}

impl From<[u8; 32]> for FolderKey {
    fn from(key: [u8; 32]) -> FolderKey {
        FolderKey { key, made: Made::default() }
    }
}

impl FolderKey {
    pub fn generate() -> FolderKey {
        let mut k = FolderKey::from([0u8; 32]);
        random(&mut k.key);
        k
    }

    pub fn from_bytes(mut b: [u8; 32]) -> FolderKey {
        let k = b.into();
        b.zeroize();
        k
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// HKDF-SHA256(FK, info) (docs/internals/security.md, "Keys").
    fn derive(&self, info: &str) -> Zeroizing<[u8; 32]> {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, &self.key);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(info.as_bytes(), &mut *out).expect("32 bytes is a valid HKDF output length");
        out
    }
}

/// Keys derived from one epoch's folder key.
#[derive(Clone)]
struct EpochKeys {
    record: Zeroizing<[u8; 32]>,
    chunk_enc: Zeroizing<[u8; 32]>,
}

/// Everything a trusted device needs to read and write one folder: the folder keys
/// of every epoch it holds, and the chunk-id key.
///
/// The chunk-id key comes from the folder's first epoch and stays for the folder's
/// life: changing it would change every chunk id, so a rotation would mean
/// re-hashing every file and losing dedup across epochs.
///
/// Two devices removing members at the same time may each make a key for the same
/// new epoch. Both are kept, and decryption tries each. New records and chunks use the
/// newest key that no removed device has ([`FolderKeys::write_with`]).
#[derive(Clone)]
pub struct FolderKeys {
    folder: FolderId,
    chunk_id: Zeroizing<[u8; 32]>,
    /// Per epoch, preferred first.
    epochs: BTreeMap<u32, Vec<EpochKeys>>,
    raw: BTreeMap<u32, Vec<FolderKey>>,
    /// The key to write with: its epoch, and which one of that.
    writer: (u32, usize),
}

impl FolderKey {
    /// Names the key without giving it away (it's 256 random bits). Also orders an
    /// epoch's keys.
    pub fn fingerprint(&self) -> [u8; 32] {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(b"wormdrive/v1/key-fingerprint");
        h.update(self.bytes());
        h.finalize().into()
    }
}

impl FolderKeys {
    /// `keys`: `(epoch, key)`; must not be empty.
    pub fn new(folder: FolderId, keys: &[(u32, FolderKey)]) -> Result<FolderKeys, CryptoError> {
        let mut raw: BTreeMap<u32, Vec<FolderKey>> = BTreeMap::new();
        for (e, k) in keys {
            let v = raw.entry(*e).or_default();
            if !v.contains(k) {
                v.push(k.clone());
            }
        }
        for v in raw.values_mut() {
            v.sort_by_key(FolderKey::fingerprint);
        }
        let (_, first) = raw.iter().next().ok_or(CryptoError::NoKey)?;
        let chunk_id = first[0].derive("wormdrive/v1/chunk-id");
        let epochs = raw
            .iter()
            .map(|(e, ks)| {
                let derived = ks
                    .iter()
                    .map(|k| EpochKeys {
                        record: k.derive("wormdrive/v1/record-enc"),
                        chunk_enc: k.derive("wormdrive/v1/chunk-enc"),
                    })
                    .collect();
                (*e, derived)
            })
            .collect();
        let last = *raw.keys().next_back().expect("not empty");
        Ok(FolderKeys { folder, chunk_id, epochs, raw, writer: (last, 0) })
    }

    /// Write with the newest key that `fits`, the one with the
    /// smallest fingerprint if its epoch has several: every device that has the same keys
    /// picks the same. If none does, the newest of all. Returns whether one did.
    pub fn write_with(&mut self, fits: impl Fn(&FolderKey) -> bool) -> bool {
        let all = self.raw.iter().rev().flat_map(|(e, ks)| ks.iter().enumerate().map(|(i, k)| (*e, i, k)));
        let found = all.into_iter().find(|(_, _, k)| fits(k)).map(|(e, i, _)| (e, i));
        self.writer = found.unwrap_or((*self.raw.keys().next_back().expect("not empty"), 0));
        found.is_some()
    }

    /// The key new records and chunks are sealed with.
    pub fn writer(&self) -> (u32, &FolderKey) {
        (self.writer.0, &self.raw[&self.writer.0][self.writer.1])
    }

    /// The epoch for a new key. (It doesn't have to be new itself: an epoch can have
    /// several keys.)
    pub fn next_epoch(&self) -> u32 {
        self.raw.keys().next_back().expect("not empty").saturating_add(1)
    }

    /// These keys plus `key` for `epoch` (a rotation, or a key granted to us).
    pub fn with_key(&self, epoch: u32, key: FolderKey) -> FolderKeys {
        let mut all = self.export();
        all.push((epoch, key));
        FolderKeys::new(self.folder, &all).expect("not empty")
    }

    /// Do we hold this key already?
    pub fn has_key(&self, epoch: u32, key: &FolderKey) -> bool {
        self.has(epoch, &key.fingerprint())
    }

    /// The same, by its fingerprint.
    pub fn has(&self, epoch: u32, fingerprint: &[u8; 32]) -> bool {
        self.raw.get(&epoch).is_some_and(|v| v.iter().any(|k| k.fingerprint() == *fingerprint))
    }

    /// A new folder: one random key at epoch 0.
    pub fn generate(folder: FolderId) -> FolderKeys {
        FolderKeys::new(folder, &[(0, FolderKey::generate())]).expect("one key")
    }

    pub fn folder(&self) -> FolderId {
        self.folder
    }

    /// The epoch new records and chunks use.
    pub fn current_epoch(&self) -> u32 {
        self.writer.0
    }

    /// `(epoch, key)` for every key of every epoch, for storing or handing to a
    /// paired device.
    pub fn export(&self) -> Vec<(u32, FolderKey)> {
        self.raw.iter().flat_map(|(e, ks)| ks.iter().map(|k| (*e, k.clone()))).collect()
    }

    pub fn chunk_key(&self) -> ChunkKey {
        ChunkKey::from_bytes(*self.chunk_id)
    }

    /// An epoch's keys, preferred first.
    fn epoch(&self, e: u32) -> Result<&[EpochKeys], CryptoError> {
        self.epochs.get(&e).map(Vec::as_slice).ok_or(CryptoError::UnknownEpoch(e))
    }

    /// The key new records and chunks are sealed with.
    fn writing(&self) -> (u32, &EpochKeys) {
        let (e, i) = self.writer;
        (e, &self.epochs[&e][i])
    }

    /// Encrypt and sign a record of ours (docs/internals/security.md, "Record envelope").
    pub fn seal_record(&self, signer: &DeviceKey, replica: ShortId, seq: u64, record: &Record) -> Envelope {
        let (epoch, keys) = self.writing();
        let origin = signer.id();
        let body = record.to_bytes();
        // Length prefix, then zeros up to a multiple of PAD.
        let mut plain = Zeroizing::new(Vec::with_capacity(4 + body.len() + PAD));
        plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
        plain.extend_from_slice(&body);
        let padded = plain.len().div_ceil(PAD) * PAD;
        plain.resize(padded, 0);
        let aad = envelope_aad(&self.folder, &origin, replica, seq, epoch);
        let payload = seal(&keys.record, &plain, &aad);
        let hash = payload_hash(&payload);
        let signature = signer.sign(&envelope_signed(&self.folder, &origin, replica, seq, epoch, &hash)).to_vec();
        Envelope { folder: self.folder, origin, replica, seq, epoch, payload, signature, dropped: None }
    }

    /// Check an envelope's signature (no key needed beyond the origin's public key:
    /// blind peers can do this too).
    pub fn verify_envelope(env: &Envelope) -> Result<(), CryptoError> {
        let (hash, dropped) = match &env.dropped {
            None => (payload_hash(&env.payload), true),
            Some(d) => (d.hash, env.payload.is_empty() && verify(&d.by, &dropped_signed(env), &d.signature)),
        };
        let msg = envelope_signed(&env.folder, &env.origin, env.replica, env.seq, env.epoch, &hash);
        if dropped && verify(&env.origin, &msg, &env.signature) { Ok(()) } else { Err(CryptoError::BadSignature) }
    }

    /// The envelope without its payload, which `signer` says was superseded.
    pub fn drop_payload(signer: &DeviceKey, env: &Envelope) -> Envelope {
        let hash = env.dropped.as_ref().map_or_else(|| payload_hash(&env.payload), |d| d.hash);
        let signature = signer.sign(&dropped_signed(env)).to_vec();
        Envelope { payload: Vec::new(), dropped: Some(Dropped { hash, by: signer.id(), signature }), ..env.clone() }
    }

    /// Verify and decrypt a received envelope.
    pub fn open_record(&self, env: &Envelope) -> Result<Record, CryptoError> {
        if env.folder != self.folder {
            return Err(CryptoError::WrongFolder);
        }
        FolderKeys::verify_envelope(env)?;
        self.decrypt_record(env)
    }

    /// Decrypt an envelope whose signature was already checked (or that we wrote).
    pub fn decrypt_record(&self, env: &Envelope) -> Result<Record, CryptoError> {
        let aad = envelope_aad(&env.folder, &env.origin, env.replica, env.seq, env.epoch);
        let plain = Zeroizing::new(first_open(self.epoch(env.epoch)?, |k| open(&k.record, &env.payload, &aad))?);
        if plain.len() < 4 || plain.len() % PAD != 0 {
            return Err(CryptoError::Malformed);
        }
        let len = u32::from_le_bytes(plain[..4].try_into().expect("4 bytes")) as usize;
        let body = plain.get(4..4 + len).ok_or(CryptoError::Malformed)?;
        Record::from_bytes(body).map_err(|_| CryptoError::Malformed)
    }

    /// Seal a chunk for a blind peer (docs/internals/security.md, "Sealed chunk").
    pub fn seal_chunk(&self, id: &ChunkId, plain: &[u8]) -> Vec<u8> {
        let (epoch, keys) = self.writing();
        let mut out = epoch.to_le_bytes().to_vec();
        out.extend(seal(&keys.chunk_enc, plain, &chunk_aad(&self.folder, id)));
        out
    }

    /// Open a sealed chunk and check its content matches its id: a blind peer can't
    /// swap chunks around or alter them.
    pub fn open_chunk(&self, id: &ChunkId, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let epoch = u32::from_le_bytes(sealed.get(..4).ok_or(CryptoError::Malformed)?.try_into().expect("4 bytes"));
        let aad = chunk_aad(&self.folder, id);
        let plain = first_open(self.epoch(epoch)?, |k| open(&k.chunk_enc, &sealed[4..], &aad))?;
        if !crate::ct_eq(&self.chunk_key().id(&plain).0, &id.0) {
            return Err(CryptoError::ChunkMismatch);
        }
        Ok(plain)
    }
}

/// The first key of an epoch that opens it.
fn first_open(
    keys: &[EpochKeys],
    f: impl Fn(&EpochKeys) -> Result<Vec<u8>, CryptoError>,
) -> Result<Vec<u8>, CryptoError> {
    let mut err = CryptoError::NoKey;
    for k in keys {
        match f(k) {
            Ok(p) => return Ok(p),
            Err(e) => err = e,
        }
    }
    Err(err)
}

fn envelope_aad(folder: &FolderId, origin: &DeviceId, replica: ShortId, seq: u64, epoch: u32) -> Vec<u8> {
    let mut a = Vec::with_capacity(16 + 32 + 4 + 8 + 4);
    a.extend_from_slice(&folder.0);
    a.extend_from_slice(&origin.0);
    a.extend_from_slice(&replica.0.to_be_bytes());
    a.extend_from_slice(&seq.to_be_bytes());
    a.extend_from_slice(&epoch.to_be_bytes());
    a
}

fn envelope_signed(
    folder: &FolderId,
    origin: &DeviceId,
    replica: ShortId,
    seq: u64,
    epoch: u32,
    payload: &[u8; 32],
) -> Vec<u8> {
    let mut m = ENVELOPE_SIG.to_vec();
    m.extend(envelope_aad(folder, origin, replica, seq, epoch));
    m.extend_from_slice(payload);
    m
}

fn payload_hash(payload: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(payload).into()
}

/// The origin's signature stands for the whole envelope.
fn dropped_signed(env: &Envelope) -> Vec<u8> {
    [b"wormdrive/v1/superseded", &env.signature[..]].concat()
}

fn chunk_aad(folder: &FolderId, id: &ChunkId) -> Vec<u8> {
    let mut a = b"wormdrive/v1/chunk".to_vec();
    a.extend_from_slice(&folder.0);
    a.extend_from_slice(&id.0);
    a
}

/// `nonce || XChaCha20-Poly1305(key, nonce, plain, aad)` with a random nonce.
pub(crate) fn seal(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE];
    random(&mut nonce);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad }).expect("encryption can't fail");
    let mut out = Vec::with_capacity(NONCE + ct.len());
    out.extend_from_slice(&nonce);
    out.extend(ct);
    out
}

pub(crate) fn open(key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < NONCE + TAG {
        return Err(CryptoError::Malformed);
    }
    let (nonce, ct) = sealed.split_at(NONCE);
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wormdrive_core::{FileKind, VersionVector};

    pub(crate) fn record(path: &str) -> Record {
        Record {
            path: path.into(),
            version: [(ShortId(1), 2)].into_iter().collect::<VersionVector>(),
            kind: FileKind::File,
            exec: false,
            mtime_ns: 5,
            size: 3,
            content_hash: None,
            chunks: Vec::new(),
            symlink_target: None,
            author: ShortId(1),
            committed_ns: 6,
            batch: None,
            batch_end: None,
            batch_logs: Vec::new(),
        }
    }

    #[test]
    fn envelope_roundtrip_and_padding() {
        let keys = FolderKeys::generate(FolderId([1; 16]));
        let dev = DeviceKey::generate();
        let short = keys.seal_record(&dev, ShortId(7), 1, &record("a"));
        let long = keys.seal_record(&dev, ShortId(7), 2, &record("abcdefghijklmnopqrstuvwxyz/0123456789"));
        assert_eq!(short.payload.len(), long.payload.len(), "path length doesn't show");
        assert_eq!(short.payload.len(), NONCE + PAD + TAG);
        assert_eq!(keys.open_record(&short).unwrap(), record("a"));
        let back = Envelope::from_bytes(&long.to_bytes()).unwrap();
        assert_eq!(keys.open_record(&back).unwrap().path, "abcdefghijklmnopqrstuvwxyz/0123456789");
    }

    #[test]
    fn tampered_envelopes_are_rejected() {
        let keys = FolderKeys::generate(FolderId([1; 16]));
        let dev = DeviceKey::generate();
        let env = keys.seal_record(&dev, ShortId(7), 3, &record("x"));
        let mut e = env.clone();
        e.seq = 4;
        assert!(keys.open_record(&e).is_err(), "seq");
        let mut e = env.clone();
        e.replica = ShortId(8);
        assert!(keys.open_record(&e).is_err(), "replica");
        let mut e = env.clone();
        e.origin = DeviceKey::generate().id();
        assert!(keys.open_record(&e).is_err(), "origin");
        let mut e = env.clone();
        e.payload[30] ^= 1;
        assert!(keys.open_record(&e).is_err(), "payload");
        let mut e = env.clone();
        e.signature[0] ^= 1;
        assert!(keys.open_record(&e).is_err(), "signature");
        // Re-signed by another device under the original origin: still rejected.
        let mut e = env.clone();
        let other = DeviceKey::generate();
        e.signature = other
            .sign(&envelope_signed(&e.folder, &e.origin, e.replica, e.seq, e.epoch, &payload_hash(&e.payload)))
            .to_vec();
        assert!(keys.open_record(&e).is_err(), "forged signature");
        // Correctly signed, but by a device without the folder key.
        let outsider = FolderKeys::generate(FolderId([1; 16]));
        let e = outsider.seal_record(&dev, ShortId(7), 3, &record("x"));
        assert!(matches!(keys.open_record(&e), Err(CryptoError::Decrypt)));
        // Another folder.
        let mut e = env.clone();
        e.folder = FolderId([2; 16]);
        assert!(keys.open_record(&e).is_err());
        assert!(keys.open_record(&env).is_ok());
    }

    #[test]
    fn chunks_seal_and_bind_to_id() {
        let keys = FolderKeys::generate(FolderId([1; 16]));
        let a = b"hello world".to_vec();
        let b = b"other chunk".to_vec();
        let (ia, ib) = (keys.chunk_key().id(&a), keys.chunk_key().id(&b));
        let sa = keys.seal_chunk(&ia, &a);
        let sb = keys.seal_chunk(&ib, &b);
        assert_eq!(keys.open_chunk(&ia, &sa).unwrap(), a);
        // Swapped: rejected by the AAD.
        assert!(keys.open_chunk(&ia, &sb).is_err());
        let mut t = sa.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(keys.open_chunk(&ia, &t).is_err());
        assert!(keys.open_chunk(&ia, &sa[..10]).is_err());
    }

    #[test]
    fn derivation_is_stable_and_separated() {
        let f = FolderId([3; 16]);
        let k1 = FolderKeys::new(f, &[(0, [9; 32].into())]).unwrap();
        let k2 = FolderKeys::new(f, &[(0, [9; 32].into()), (1, [8; 32].into())]).unwrap();
        // The chunk-id key stays across epochs; new records use the newest.
        assert_eq!(k1.chunk_key().id(b"x"), k2.chunk_key().id(b"x"));
        assert_eq!(k2.current_epoch(), 1);
        assert_ne!(*k1.epochs[&0][0].record, *k1.epochs[&0][0].chunk_enc);
        assert_ne!(*k1.chunk_id, *k1.epochs[&0][0].record);
        // A device holding both epochs reads records of either.
        let dev = DeviceKey::generate();
        let old = k1.seal_record(&dev, ShortId(1), 1, &record("old"));
        assert_eq!(k2.open_record(&old).unwrap().path, "old");
        let new = k2.seal_record(&dev, ShortId(1), 2, &record("new"));
        assert_eq!(new.epoch, 1);
        assert!(matches!(k1.open_record(&new), Err(CryptoError::UnknownEpoch(1))));
    }

    /// Two keys for one epoch (concurrent rotations): both read, the same one
    /// writes whatever order they were learned in.
    #[test]
    fn two_keys_for_one_epoch() {
        let f = FolderId([3; 16]);
        let a = FolderKeys::new(f, &[(0, [9; 32].into()), (1, [1; 32].into())]).unwrap();
        let b = FolderKeys::new(f, &[(0, [9; 32].into()), (1, [2; 32].into())]).unwrap();
        let both = a.with_key(1, [2; 32].into());
        let both2 = b.with_key(1, [1; 32].into());
        let dev = DeviceKey::generate();
        let ea = a.seal_record(&dev, ShortId(1), 1, &record("a"));
        let eb = b.seal_record(&dev, ShortId(1), 2, &record("b"));
        assert_eq!(both.open_record(&ea).unwrap().path, "a");
        assert_eq!(both.open_record(&eb).unwrap().path, "b");
        let id = both.chunk_key().id(b"c");
        assert_eq!(both2.open_chunk(&id, &both.seal_chunk(&id, b"c")).unwrap(), b"c");
        assert_eq!(both.writing().1.record.as_slice(), both2.writing().1.record.as_slice());
        assert_eq!(both.export().len(), 3);
        assert!(both.has_key(1, &[1; 32].into()) && !a.has_key(1, &[2; 32].into()));
    }

    #[test]
    fn device_key_matches_iroh_encoding() {
        // An iroh secret key is the Ed25519 seed; the public key is the DeviceId.
        let d = DeviceKey::from_secret(&[5; 32]);
        let sig = d.sign(b"m");
        assert!(verify(&d.id(), b"m", &sig));
        assert!(!verify(&d.id(), b"n", &sig));
        assert!(!verify(&DeviceId([0; 32]), b"m", &sig));
    }
}
