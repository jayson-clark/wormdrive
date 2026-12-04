//! Post-quantum keys (docs/internals/security.md, "Post-quantum cryptography"): ML-DSA-87 signatures and
//! ML-KEM-1024 key encapsulation, both from AWS-LC, always used together with their
//! elliptic-curve counterparts: breaking one of the two isn't enough.
//!
//! A device's post-quantum keys are derived from its 32-byte secret with HKDF. The
//! Ed25519 scalar is a hash of that secret, so a quantum computer that gets the
//! scalar from the public key still can't get the secret, or these keys.

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey};
use wormdrive_core::ids::DeviceKeys;
use zeroize::Zeroizing;

use crate::CryptoError;

pub const SIGN_PK: usize = 2592;
pub const KEM_PK: usize = 1568;
const KEM_SK: usize = 3168;
pub const SIG: usize = 4627;

/// A device's post-quantum secret keys.
pub(crate) struct PqSecret {
    sign: PqdsaKeyPair,
    kem: Zeroizing<Vec<u8>>,
    pub public: DeviceKeys,
}

impl PqSecret {
    pub fn derive(secret: &[u8; 32]) -> PqSecret {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, secret);
        let mut dsa_seed = Zeroizing::new([0u8; 32]);
        hk.expand(b"wormdrive/v2/device/ml-dsa-87", &mut *dsa_seed).expect("valid length");
        let mut kem_seed = Zeroizing::new([0u8; 64]);
        hk.expand(b"wormdrive/v2/device/ml-kem-1024", &mut *kem_seed).expect("valid length");
        let sign = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &*dsa_seed).expect("any 32 bytes are a seed");
        let (kem, kem_pk) = kem_keygen(&kem_seed);
        let public = DeviceKeys { sign: sign.public_key().as_ref().to_vec(), kem: kem_pk };
        PqSecret { sign, kem, public }
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let n = self.sign.sign(msg, &mut sig).expect("signing can't fail");
        sig.truncate(n);
        sig
    }

    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let dk = DecapsulationKey::new(&ML_KEM_1024, &self.kem).map_err(|_| CryptoError::Malformed)?;
        decapsulate(&dk, ct)
    }
}

/// Right sizes for our algorithms? (What's in them is checked when they're used.)
pub fn well_formed(k: &DeviceKeys) -> bool {
    k.sign.len() == SIGN_PK && k.kem.len() == KEM_PK
}

pub(crate) fn verify(sign_pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    sign_pk.len() == SIGN_PK && UnparsedPublicKey::new(&ML_DSA_87, sign_pk).verify(msg, sig).is_ok()
}

/// A fresh shared secret for the holder of `kem_pk`: `(ciphertext, secret)`.
pub(crate) fn encapsulate(kem_pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    let ek = EncapsulationKey::new(&ML_KEM_1024, kem_pk).map_err(|_| CryptoError::Malformed)?;
    let (ct, ss) = ek.encapsulate().map_err(|_| CryptoError::Malformed)?;
    Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
}

fn decapsulate(dk: &DecapsulationKey, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let ss = dk.decapsulate(Ciphertext::from(ct)).map_err(|_| CryptoError::Malformed)?;
    Ok(Zeroizing::new(ss.as_ref().to_vec()))
}

/// A one-time KEM key (pairing).
pub(crate) struct EphemeralKem {
    dk: DecapsulationKey,
    pub public: Vec<u8>,
}

impl EphemeralKem {
    pub fn generate() -> EphemeralKem {
        let dk = DecapsulationKey::generate(&ML_KEM_1024).expect("key generation can't fail");
        let ek = dk.encapsulation_key().expect("a generated key has its public half");
        let public = ek.key_bytes().expect("a generated key serializes").as_ref().to_vec();
        EphemeralKem { dk, public }
    }

    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        decapsulate(&self.dk, ct)
    }
}

/// FIPS 203 key generation from its 64-byte seed (`d || z`): `(secret, public)`.
/// aws-lc-rs has no safe wrapper for it.
fn kem_keygen(seed: &[u8; 64]) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    use aws_lc_sys as lc;
    let mut sk = Zeroizing::new(vec![0u8; KEM_SK]);
    let mut pk = vec![0u8; KEM_PK];
    // SAFETY: every pointer is either checked non-null or points to a live buffer
    // whose length is passed along with it; ctx and key are freed once, here.
    unsafe {
        let ctx = lc::EVP_PKEY_CTX_new_id(lc::EVP_PKEY_KEM, std::ptr::null_mut());
        assert!(!ctx.is_null(), "out of memory");
        let mut key = std::ptr::null_mut();
        let mut seed_len = seed.len();
        let (mut sk_len, mut pk_len) = (sk.len(), pk.len());
        let ok = lc::EVP_PKEY_CTX_kem_set_params(ctx, lc::NID_MLKEM1024) == 1
            && lc::EVP_PKEY_keygen_init(ctx) == 1
            && lc::EVP_PKEY_keygen_deterministic(ctx, &mut key, seed.as_ptr(), &mut seed_len) == 1
            && lc::EVP_PKEY_get_raw_private_key(key, sk.as_mut_ptr(), &mut sk_len) == 1
            && lc::EVP_PKEY_get_raw_public_key(key, pk.as_mut_ptr(), &mut pk_len) == 1;
        lc::EVP_PKEY_free(key);
        lc::EVP_PKEY_CTX_free(ctx);
        assert!(ok && sk_len == KEM_SK && pk_len == KEM_PK, "ML-KEM key generation failed");
    }
    (sk, pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_deterministic_and_work() {
        let a = PqSecret::derive(&[1; 32]);
        assert_eq!(a.public, PqSecret::derive(&[1; 32]).public);
        assert_ne!(a.public, PqSecret::derive(&[2; 32]).public);
        assert!(well_formed(&a.public));
        let (ct, ss) = encapsulate(&a.public.kem).unwrap();
        assert_eq!(*a.decapsulate(&ct).unwrap(), *ss);
        // ML-KEM rejects implicitly: a wrong ciphertext gives another secret.
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_ne!(*a.decapsulate(&bad).unwrap(), *ss);
        assert!(a.decapsulate(&ct[1..]).is_err());
        let sig = a.sign(b"m");
        assert!(verify(&a.public.sign, b"m", &sig));
        assert!(!verify(&a.public.sign, b"n", &sig));
        assert!(!verify(&[], b"m", &sig));
    }

    /// Key generation must never change: it would change every device's identity.
    #[test]
    fn derivation_is_pinned() {
        let fp = PqSecret::derive(&[1; 32]).public.fingerprint();
        assert_eq!(wormdrive_core::ids::hex(&fp), "38b54f0f09a107feb0d828ed5d3ad1cd8e41388345a563e3d04d598148c9c50d");
    }
}
