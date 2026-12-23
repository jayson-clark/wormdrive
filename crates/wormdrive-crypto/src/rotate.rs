//! Handing a new folder key to each remaining member (docs/internals/security.md, "Revocation and key
//! rotation").
//!
//! ```text
//! e        = random 32 bytes,  E = X25519(e, basepoint)
//! P_to     = the recipient's Ed25519 key as an X25519 (Montgomery) point
//! x        = X25519(e, P_to)                       (the recipient: X25519(s_to, E))
//! ct, k    = ML-KEM-1024.Encaps(the recipient's KEM key K_to)
//! wrap_key = HKDF-SHA256(x || k, salt = E || P_to || ct || K_to, info = "wormdrive/v2/key-wrap")
//! sealed   = XChaCha20-Poly1305(wrap_key, nonce, folder key,
//!                               aad = "wormdrive/v2/key-grant" || folder || root || epoch || to || by)
//! signature = Ed25519+ML-DSA_sign(by, "wormdrive/v2/key-grant" || postcard(grant without signature))
//! ```
//!
//! The folder key stays secret unless both X25519 and ML-KEM are broken. That matters
//! most here: blind peers keep grants next to the data the keys open.
//!
//! The grant is signed so a blind peer (which stores and forwards grants) or anyone
//! else can't substitute a key of their own: a recipient only takes keys from
//! trusted members.

use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::VerifyingKey;
use wormdrive_core::wire::{LiveSet, Role};
use wormdrive_core::{DeviceId, DeviceKeys, Identity, KeyGrant, ListId};
use zeroize::Zeroizing;

use crate::keys::{open, seal};
use crate::{CryptoError, DeviceKey, FolderKey, Made, Membership, pq, random, verify_hybrid};

const GRANT_SIG: &[u8] = b"wormdrive/v2/key-grant";

fn grant_bytes(g: &KeyGrant) -> Vec<u8> {
    let unsigned = KeyGrant { signature: Vec::new(), ..g.clone() };
    let mut m = GRANT_SIG.to_vec();
    m.extend(postcard::to_stdvec(&unsigned).expect("serializing can't fail"));
    m
}

fn aad(list: &ListId, epoch: u32, to: &DeviceId, by: &DeviceId) -> Vec<u8> {
    let mut a = GRANT_SIG.to_vec();
    a.extend_from_slice(&list.folder.0);
    a.extend_from_slice(&list.root.device.0);
    a.extend_from_slice(&list.root.keys);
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
    kem_shared: &[u8],
    kem_ct: &[u8],
    kem_to: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    // A low-order point would give an all-zero secret.
    if shared.0 == [0u8; 32] {
        return Err(CryptoError::Malformed);
    }
    let mut salt = eph.to_vec();
    salt.extend_from_slice(&to.0);
    salt.extend_from_slice(kem_ct);
    salt.extend_from_slice(kem_to);
    let mut ikm = Zeroizing::new(shared.0.to_vec());
    ikm.extend_from_slice(kem_shared);
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &ikm);
    let mut k = Zeroizing::new([0u8; 32]);
    hk.expand(b"wormdrive/v2/key-wrap", &mut *k).expect("valid length");
    Ok(k)
}

/// A new folder key for the members there are now, granted to every trusted one (`by`
/// included).
pub fn new_key(
    by: &DeviceKey,
    members: &Membership,
    epoch: u32,
    at_ns: i64,
) -> Result<(FolderKey, Vec<KeyGrant>), CryptoError> {
    let mut key = FolderKey::generate();
    key.made = Made { by: [by.id()].into(), without: members.removed_devices().copied().collect() };
    let grants = members
        .entries()
        .filter(|m| m.role == Role::Trusted)
        .map(|m| grant_key(by, members.list(), epoch, &key, &m.identity(), at_ns))
        .collect::<Result<_, _>>()?;
    Ok((key, grants))
}

/// `by` hands `to` the folder key of `epoch`.
pub fn grant_key(
    by: &DeviceKey,
    list: ListId,
    epoch: u32,
    key: &FolderKey,
    to: &Identity,
    at_ns: i64,
) -> Result<KeyGrant, CryptoError> {
    let p_to = montgomery(&to.device)?;
    let mut e = Zeroizing::new([0u8; 32]);
    random(&mut *e);
    let eph = MontgomeryPoint::mul_base_clamped(*e).0;
    let shared = p_to.mul_clamped(*e);
    let (kem, kem_shared) = pq::encapsulate(&to.keys.kem)?;
    let k = wrap_key(&shared, &eph, &p_to, &kem_shared, &kem, &to.keys.kem)?;
    let to = to.device;
    let sealed = seal(&k, key.bytes(), &aad(&list, epoch, &to, &by.id()));
    let mut g = KeyGrant {
        list,
        epoch,
        to,
        by: by.id(),
        at_ns,
        key: key.fingerprint(),
        without: key.made.without.iter().copied().collect(),
        ephemeral: eph,
        kem,
        sealed,
        signature: Vec::new(),
    };
    g.signature = by.sign_hybrid(&grant_bytes(&g));
    Ok(g)
}

/// Is the grant signed by the device it names as `by`, whose keys are `keys`?
pub fn verify_grant(g: &KeyGrant, keys: &DeviceKeys) -> bool {
    verify_hybrid(&g.by, keys, &grant_bytes(g), &g.signature)
}

/// Open a grant made out to us. The caller checks `g.by` is a trusted member, whose
/// keys are `by`.
pub fn open_grant(me: &DeviceKey, g: &KeyGrant, by: &DeviceKeys) -> Result<FolderKey, CryptoError> {
    if g.to != me.id() {
        return Err(CryptoError::Malformed);
    }
    if !verify_grant(g, by) {
        return Err(CryptoError::BadSignature);
    }
    let p_me = montgomery(&me.id())?;
    let shared = MontgomeryPoint(g.ephemeral).mul_clamped(*me.x25519_secret());
    let kem_shared = me.decapsulate(&g.kem)?;
    let k = wrap_key(&shared, &g.ephemeral, &p_me, &kem_shared, &g.kem, &me.identity().keys.kem)?;
    let plain = Zeroizing::new(open(&k, &g.sealed, &aad(&g.list, g.epoch, &g.to, &g.by))?);
    let mut key =
        <[u8; 32]>::try_from(plain.as_slice()).map(FolderKey::from_bytes).map_err(|_| CryptoError::Malformed)?;
    key.made = Made { by: [g.by].into(), without: g.without.iter().copied().collect() };
    if crate::ct_eq(&key.fingerprint(), &g.key) { Ok(key) } else { Err(CryptoError::Malformed) }
}

const LIVESET_SIG: &[u8] = b"wormdrive/v1/liveset";

fn liveset_bytes(l: &LiveSet) -> Vec<u8> {
    let unsigned = LiveSet { signature: Vec::new(), ..l.clone() };
    let mut m = LIVESET_SIG.to_vec();
    m.extend(postcard::to_stdvec(&unsigned).expect("serializing can't fail"));
    m
}

/// Sign one part of a live set (docs/internals/networking.md, "Garbage collection on blind peers").
pub fn sign_liveset(by: &DeviceKey, mut l: LiveSet) -> LiveSet {
    l.device = by.id();
    l.signature = by.sign_hybrid(&liveset_bytes(&l));
    l
}

/// Is the live-set part signed by the device it names? The blind peer also checks
/// that device is a trusted member, whose keys are `keys`.
pub fn verify_liveset(l: &LiveSet, keys: &DeviceKeys) -> bool {
    verify_hybrid(&l.device, keys, &liveset_bytes(l), &l.signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wormdrive_core::FolderId;

    const F: FolderId = FolderId([4; 16]);

    fn list(root: &DeviceKey) -> ListId {
        ListId { folder: F, root: root.root_id() }
    }

    /// A grant that says it's of another key than it is would make that one look shared.
    #[test]
    fn a_grant_names_its_key() {
        let (a, b) = (DeviceKey::generate(), DeviceKey::generate());
        let mut g = grant_key(&a, list(&a), 1, &[1; 32].into(), &b.identity(), 5).unwrap();
        assert!(open_grant(&b, &g, &a.identity().keys).is_ok());
        g.key = FolderKey::from_bytes([2; 32]).fingerprint();
        g.signature = a.sign_hybrid(&grant_bytes(&g));
        assert_eq!(open_grant(&b, &g, &a.identity().keys).unwrap_err(), CryptoError::Malformed);
    }

    #[test]
    fn liveset_signatures() {
        let a = DeviceKey::generate();
        let l = sign_liveset(
            &a,
            LiveSet {
                folder: F,
                device: DeviceId([0; 32]),
                at_ns: 5,
                knows: Default::default(),
                part: 0,
                last: true,
                ids: vec![wormdrive_chunk::ChunkId([1; 32])],
                signature: Vec::new(),
            },
        );
        assert!(verify_liveset(&l, &a.identity().keys));
        let mut t = l.clone();
        t.ids.clear();
        assert!(!verify_liveset(&t, &a.identity().keys));
        let mut t = l.clone();
        t.knows.insert(wormdrive_core::ShortId(1), 9);
        assert!(!verify_liveset(&t, &a.identity().keys));
        let mut t = l;
        t.at_ns += 1;
        assert!(!verify_liveset(&t, &a.identity().keys));
    }

    #[test]
    fn grant_roundtrip() {
        let (a, b) = (DeviceKey::generate(), DeviceKey::generate());
        let g = grant_key(&a, list(&a), 3, &[7; 32].into(), &b.identity(), 1).unwrap();
        assert!(verify_grant(&g, &a.identity().keys));
        assert_eq!(open_grant(&b, &g, &a.identity().keys).unwrap(), [7; 32].into());
        // Not for a: a can't open it, nor can anyone else.
        assert!(open_grant(&a, &g, &a.identity().keys).is_err());
        let mut to_a = g.clone();
        to_a.to = a.id();
        assert!(open_grant(&a, &to_a, &a.identity().keys).is_err());
    }

    #[test]
    fn tampered_grants_are_rejected() {
        let (a, b, x) = (DeviceKey::generate(), DeviceKey::generate(), DeviceKey::generate());
        let g = grant_key(&a, list(&a), 3, &[7; 32].into(), &b.identity(), 1).unwrap();
        let mut t = g.clone();
        t.epoch = 4;
        assert!(open_grant(&b, &t, &a.identity().keys).is_err(), "epoch");
        let mut t = g.clone();
        *t.sealed.last_mut().unwrap() ^= 1;
        assert!(open_grant(&b, &t, &a.identity().keys).is_err(), "ciphertext");
        let mut t = g.clone();
        t.ephemeral[0] ^= 1;
        assert!(open_grant(&b, &t, &a.identity().keys).is_err(), "ephemeral");
        // Either half of the key agreement altered by the signer itself.
        let mut t = g.clone();
        t.kem[0] ^= 1;
        t.signature = a.sign_hybrid(&grant_bytes(&t));
        assert!(matches!(open_grant(&b, &t, &a.identity().keys), Err(CryptoError::Decrypt)), "kem");
        // Ed25519 broken: a forged classical half isn't enough.
        let mut t = g.clone();
        t.epoch = 9;
        t.signature = a.sign(&grant_bytes(&t)).to_vec();
        t.signature.extend_from_slice(&x.sign_hybrid(&grant_bytes(&t))[64..]);
        assert!(matches!(open_grant(&b, &t, &a.identity().keys), Err(CryptoError::BadSignature)));
        // Re-signed by x under a's name.
        let mut t = g.clone();
        t.signature = x.sign_hybrid(&grant_bytes(&t));
        assert!(open_grant(&b, &t, &a.identity().keys).is_err(), "signature");
        // x's own grant of x's own key verifies, but names x: the caller refuses
        // grants from non-members.
        let own = grant_key(&x, list(&a), 3, &[9; 32].into(), &b.identity(), 1).unwrap();
        assert_eq!(own.by, x.id());
        // A low-order ephemeral key.
        let mut t = g.clone();
        t.ephemeral = [0; 32];
        t.signature = a.sign_hybrid(&grant_bytes(&t));
        assert!(open_grant(&b, &t, &a.identity().keys).is_err(), "low order");
    }
}
