//! wormdrive's cryptography (docs/internals/security.md): device and folder keys, sealed
//! and signed record envelopes, sealed chunks, the membership list (with removals),
//! key rotation, pairing with a one-time code, and the recovery kit.
//!
//! Only standard constructions from established libraries: Ed25519 (ed25519-dalek),
//! XChaCha20-Poly1305, HKDF-SHA256, keyed BLAKE3 and Argon2id (RustCrypto),
//! ML-KEM-1024 and ML-DSA-87 (AWS-LC).
//! Every signature, KDF and AEAD input carries a `wormdrive/v1/…` domain string.

mod keys;
pub mod keystore;
pub mod members;
pub mod pair;
mod pq;
pub mod recovery;
pub mod rotate;

pub use keys::{DeviceKey, FolderKey, FolderKeys, Made, PAD, verify, verify_hybrid};
pub use members::{Membership, sign_member, sign_removal, verify_member, verify_removal};
pub use rotate::{grant_key, new_key, open_grant, sign_liveset, verify_grant, verify_liveset};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("bad signature")]
    BadSignature,
    #[error("decryption failed (wrong key, or the data was altered)")]
    Decrypt,
    #[error("malformed data")]
    Malformed,
    #[error("no key for epoch {0}")]
    UnknownEpoch(u32),
    #[error("no folder key")]
    NoKey,
    #[error("envelope belongs to another folder")]
    WrongFolder,
    #[error("chunk content doesn't match its id")]
    ChunkMismatch,
}

/// Random bytes from the OS.
pub(crate) fn random(b: &mut [u8]) {
    wormdrive_core::ids::getrandom_fill(b);
}

/// Constant-time equality for MACs and ids.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
