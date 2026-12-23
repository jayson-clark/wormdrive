//! Identities: devices, folders, and the short ids version vectors use.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A device's identity: its Ed25519 public key, which is also its iroh `EndpointId`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 32]);

/// A replica id: a random per-index id that keys a log, its frontier entry and its
/// counter in version vectors (docs/internals/sync-model.md, "Version vectors"). Signed envelopes tie
/// each one to the device that writes it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ShortId(pub u32);

/// A folder's random id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FolderId(pub [u8; 16]);

impl DeviceId {
    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }

    /// The first 10 hex characters, for logs.
    pub fn fmt_short(&self) -> String {
        hex(&self.0[..5])
    }
}

/// A device's post-quantum public keys (docs/internals/security.md, "Keys"). They go with its
/// [`DeviceId`], whose Ed25519 key a quantum computer could break.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeys {
    /// ML-DSA-87: checks its signatures.
    pub sign: Vec<u8>,
    /// ML-KEM-1024: wraps folder keys to it.
    pub kem: Vec<u8>,
}

impl DeviceKeys {
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("wormdrive 2026-12-03 device keys v1");
        h.update(&(self.sign.len() as u64).to_le_bytes());
        h.update(&self.sign);
        h.update(&self.kem);
        *h.finalize().as_bytes()
    }
}

impl fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceKeys({})", hex(&self.fingerprint()[..5]))
    }
}

/// Everything needed to check a device's signatures and wrap keys to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub device: DeviceId,
    pub keys: DeviceKeys,
}

impl Identity {
    pub fn root_id(&self) -> RootId {
        RootId { device: self.device, keys: self.keys.fingerprint() }
    }
}

/// Which membership list something was signed for: a folder's, starting at this root.
/// Recovering a folder on a new device starts a new list, and nothing signed for the old one
/// may count there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListId {
    pub folder: FolderId,
    pub root: RootId,
}

/// A folder's membership root, pinned at pairing: the device, and the fingerprint of
/// its post-quantum keys. Written `<device hex>:<fingerprint hex>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootId {
    pub device: DeviceId,
    pub keys: [u8; 32],
}

impl fmt::Display for RootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.device, hex(&self.keys))
    }
}

impl FromStr for RootId {
    type Err = ParseIdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (d, k) = s.split_once(':').ok_or(ParseIdError(128))?;
        Ok(RootId { device: d.parse()?, keys: parse_hex::<32>(k)? })
    }
}

impl FolderId {
    pub fn random() -> FolderId {
        let mut b = [0u8; 16];
        getrandom_fill(&mut b);
        FolderId(b)
    }

    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({})", self.fmt_short())
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for ShortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:08x}", self.0)
    }
}

impl fmt::Display for ShortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08x}", self.0)
    }
}

impl fmt::Debug for FolderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FolderId({})", &self.to_hex()[..8])
    }
}

impl fmt::Display for FolderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("expected {0} hex characters")]
pub struct ParseIdError(usize);

impl FromStr for DeviceId {
    type Err = ParseIdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_hex::<32>(s).map(DeviceId)
    }
}

impl FromStr for FolderId {
    type Err = ParseIdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_hex::<16>(s).map(FolderId)
    }
}

pub fn hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(DIGITS[(x >> 4) as usize] as char);
        s.push(DIGITS[(x & 15) as usize] as char);
    }
    s
}

pub fn parse_hex<const N: usize>(s: &str) -> Result<[u8; N], ParseIdError> {
    let s = s.trim();
    if s.len() != N * 2 || !s.is_ascii() {
        return Err(ParseIdError(N * 2));
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| ParseIdError(N * 2))?;
    }
    Ok(out)
}

/// Random bytes from the OS. Panics if the OS has no randomness to give, which
/// leaves nothing sensible to do anyway.
pub fn getrandom_fill(b: &mut [u8]) {
    getrandom::fill(b).expect("the OS random number generator failed");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let d = DeviceId([0xab; 32]);
        assert_eq!(d.to_hex().parse::<DeviceId>().unwrap(), d);
        assert!("zz".parse::<FolderId>().is_err());
    }
}
