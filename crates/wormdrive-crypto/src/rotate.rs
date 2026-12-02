//! Handing a new folder key to each remaining member (docs/06, "Revocation and key
//! rotation").
//!
//! ```text
//! e        = random 32 bytes,  E = X25519(e, basepoint)
//! P_to     = the recipient's Ed25519 key as an X25519 (Montgomery) point
//! shared   = X25519(e, P_to)                       (the recipient: X25519(s_to, E))
//! wrap_key = HKDF-SHA256(shared, salt = E || P_to, info = "wormdrive/v1/key-wrap")
//! sealed   = XChaCha20-Poly1305(wrap_key, nonce, folder key,
//!                               aad = "wormdrive/v1/key-grant" || folder || epoch || to || by)
//! signature = Ed25519_sign(by, "wormdrive/v1/key-grant" || postcard(grant without signature))
//! ```
//!
//! The grant is signed so a blind peer (which stores and forwards grants) or anyone
//! else can't substitute a key of their own: a recipient only takes keys from
//! trusted members.

use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::VerifyingKey;
use wormdrive_core::wire::LiveSet;
use wormdrive_core::{DeviceId, FolderId, KeyGrant};
use zeroize::Zeroizing;

use crate::keys::{open, seal};
use crate::{CryptoError, DeviceKey, random};

const GRANT_SIG: &[u8] = b"wormdrive/v1/key-grant";

fn grant_bytes(g: &KeyGrant) -> Vec<u8> {
    let unsigned = KeyGrant { signature: Vec::new(), ..g.clone() };
    let mut m = GRANT_SIG.to_vec();
    m.extend(postcard::to_stdvec(&unsigned).expect("serializing can't fail"));
    m
}

fn aad(folder: &FolderId, epoch: u32, to: &DeviceId, by: &DeviceId) -> Vec<u8> {
    let mut a = GRANT_SIG.to_vec();
    a.extend_from_slice(&folder.0);
    a.extend_from_slice(&epoch.to_be_bytes());
    a.extend_from_slice(&to.0);
    a.extend_from_slice(&by.0);
    a
}

fn montgomery(device: &DeviceId) -> Result<MontgomeryPoint, CryptoError> {
    let vk = VerifyingKey::from_bytes(&device.0).map_err(|_| CryptoError::Malformed)?;
    if vk.is_weak() {
        return Err(CryptoError::Malformed);
    }
    Ok(vk.to_montgomery())
}

fn wrap_key(
    shared: &MontgomeryPoint,
    eph: &[u8; 32],
    to: &MontgomeryPoint,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    // A low-order point would give an all-zero secret.
    if shared.0 == [0u8; 32] {
        return Err(CryptoError::Malformed);
    }
    let mut salt = eph.to_vec();
    salt.extend_from_slice(&to.0);
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &shared.0);
    let mut k = Zeroizing::new([0u8; 32]);
    hk.expand(b"wormdrive/v1/key-wrap", &mut *k).expect("valid length");
    Ok(k)
}

/// `by` hands `to` the folder key of `epoch`.
pub fn grant_key(
    by: &DeviceKey,
    folder: FolderId,
    epoch: u32,
    key: &[u8; 32],
    to: &DeviceId,
    at_ns: i64,
) -> Result<KeyGrant, CryptoError> {
    let p_to = montgomery(to)?;
    let mut e = Zeroizing::new([0u8; 32]);
    random(&mut *e);
    let eph = MontgomeryPoint::mul_base_clamped(*e).0;
    let shared = p_to.mul_clamped(*e);
    let k = wrap_key(&shared, &eph, &p_to)?;
    let sealed = seal(&k, key, &aad(&folder, epoch, to, &by.id()));
    let mut g = KeyGrant { folder, epoch, to: *to, by: by.id(), at_ns, ephemeral: eph, sealed, signature: Vec::new() };
    g.signature = by.sign(&grant_bytes(&g)).to_vec();
    Ok(g)
}

/// Is the grant signed by the device it names as `by`?
pub fn verify_grant(g: &KeyGrant) -> bool {
    crate::verify(&g.by, &grant_bytes(g), &g.signature)
}

/// Open a grant made out to us. The caller checks `g.by` is a trusted member.
pub fn open_grant(me: &DeviceKey, g: &KeyGrant) -> Result<[u8; 32], CryptoError> {
    if g.to != me.id() {
        return Err(CryptoError::Malformed);
    }
    if !verify_grant(g) {
        return Err(CryptoError::BadSignature);
    }
    let p_me = montgomery(&me.id())?;
    let shared = MontgomeryPoint(g.ephemeral).mul_clamped(*me.x25519_secret());
    let k = wrap_key(&shared, &g.ephemeral, &p_me)?;
    let plain = Zeroizing::new(open(&k, &g.sealed, &aad(&g.folder, g.epoch, &g.to, &g.by))?);
    <[u8; 32]>::try_from(plain.as_slice()).map_err(|_| CryptoError::Malformed)
}

const LIVESET_SIG: &[u8] = b"wormdrive/v1/liveset";

fn liveset_bytes(l: &LiveSet) -> Vec<u8> {
    let unsigned = LiveSet { signature: Vec::new(), ..l.clone() };
    let mut m = LIVESET_SIG.to_vec();
    m.extend(postcard::to_stdvec(&unsigned).expect("serializing can't fail"));
    m
}

/// Sign one part of a live set (docs/05, "Garbage collection on blind peers").
pub fn sign_liveset(by: &DeviceKey, mut l: LiveSet) -> LiveSet {
    l.device = by.id();
    l.signature = by.sign(&liveset_bytes(&l)).to_vec();
    l
}

/// Is the live-set part signed by the device it names? The blind peer also checks
/// that device is a trusted member.
pub fn verify_liveset(l: &LiveSet) -> bool {
    crate::verify(&l.device, &liveset_bytes(l), &l.signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: FolderId = FolderId([4; 16]);

    #[test]
    fn liveset_signatures() {
        let a = DeviceKey::generate();
        let l = sign_liveset(
            &a,
            LiveSet {
                folder: F,
                device: DeviceId([0; 32]),
                at_ns: 5,
                part: 0,
                last: true,
                ids: vec![wormdrive_chunk::ChunkId([1; 32])],
                signature: Vec::new(),
            },
        );
        assert!(verify_liveset(&l));
        let mut t = l.clone();
        t.ids.clear();
        assert!(!verify_liveset(&t));
        let mut t = l;
        t.at_ns += 1;
        assert!(!verify_liveset(&t));
    }

    #[test]
    fn grant_roundtrip() {
        let (a, b) = (DeviceKey::generate(), DeviceKey::generate());
        let g = grant_key(&a, F, 3, &[7; 32], &b.id(), 1).unwrap();
        assert!(verify_grant(&g));
        assert_eq!(open_grant(&b, &g).unwrap(), [7; 32]);
        // Not for a: a can't open it, nor can anyone else.
        assert!(open_grant(&a, &g).is_err());
        let mut to_a = g.clone();
        to_a.to = a.id();
        assert!(open_grant(&a, &to_a).is_err());
    }

    #[test]
    fn tampered_grants_are_rejected() {
        let (a, b, x) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let g = grant_key(&a, F, 3, &[7; 32], &b.id(), 1).unwrap();
        let mut t = g.clone();
        t.epoch = 4;
        assert!(open_grant(&b, &t).is_err(), "epoch");
        let mut t = g.clone();
        *t.sealed.last_mut().unwrap() ^= 1;
        assert!(open_grant(&b, &t).is_err(), "ciphertext");
        let mut t = g.clone();
        t.ephemeral[0] ^= 1;
        assert!(open_grant(&b, &t).is_err(), "ephemeral");
        // Re-signed by x under a's name.
        let mut t = g.clone();
        t.signature = x.sign(&grant_bytes(&t)).to_vec();
        assert!(open_grant(&b, &t).is_err(), "signature");
        // x's own grant of x's own key verifies, but names x: the caller refuses
        // grants from non-members.
        let own = grant_key(&x, F, 3, &[9; 32], &b.id(), 1).unwrap();
        assert_eq!(own.by, x.id());
        // A low-order ephemeral key.
        let mut t = g.clone();
        t.ephemeral = [0; 32];
        t.signature = a.sign(&grant_bytes(&t)).to_vec();
        assert!(open_grant(&b, &t).is_err(), "low order");
    }
}
