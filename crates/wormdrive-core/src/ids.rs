//! Identities: devices, folders, and the short ids version vectors use.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A device's identity: its Ed25519 public key, which is also its iroh `EndpointId`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 32]);

/// A device's id within a folder, as used in version vectors and log keys.
///
/// M2 placeholder: derived from the first four bytes of the [`DeviceId`], so every
/// device computes the same mapping without coordination. M4 assigns short ids at
/// pairing and records them in the membership log.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ShortId(pub u32);

/// A folder's random id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FolderId(pub [u8; 16]);

impl DeviceId {
    pub fn short(&self) -> ShortId {
        ShortId(u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]))
    }

    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }

    /// The first 10 hex characters, for logs.
    pub fn fmt_short(&self) -> String {
        hex(&self.0[..5])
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
        assert_eq!(d.short(), ShortId(0xabababab));
        assert!("zz".parse::<FolderId>().is_err());
    }
}
