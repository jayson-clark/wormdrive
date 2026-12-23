//! The recovery kit (docs/internals/security.md, "Recovery"): every folder key (all epochs) and the
//! membership lists, encrypted under a key derived with Argon2id from a generated
//! 24-word recovery phrase (BIP-39, 256 bits). The user keeps the phrase on paper and
//! the kit file anywhere; neither is any use without the other.

use serde::{Deserialize, Serialize};
use wormdrive_core::config::{self, ConfigError};
use wormdrive_core::{FolderId, MemberEntry, Removal, RootId};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, FolderKey, keys, keystore, random};

const MAGIC: &str = "wormdrive recovery kit v4";
const AAD: &[u8] = b"wormdrive/v1/recovery-kit";

/// Argon2id cost. The phrase already has 256 bits, so this guards against a
/// weakened phrase (a photo with words cut off) more than against brute force.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams { m_kib: 64 * 1024, t: 3, p: 1 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KitFolder {
    #[zeroize(skip)]
    pub id: FolderId,
    #[zeroize(skip)]
    pub root: RootId,
    /// Where it was, with the home directory as `~`.
    #[zeroize(skip)]
    pub path: String,
    /// Whether `.git` is synced, as in the config.
    #[zeroize(skip)]
    pub git: Option<String>,
    pub keys: Vec<(u32, FolderKey)>,
    /// All entries and removals, as in pairing: without the removals, a removed device
    /// would be a member again.
    #[zeroize(skip)]
    pub members: Vec<MemberEntry>,
    #[zeroize(skip)]
    pub removals: Vec<Removal>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KitContents {
    pub created_ns: i64,
    /// The device that made the kit.
    pub device: String,
    pub folders: Vec<KitFolder>,
}

/// Remember what a kit has, for [`kit_lacks`].
pub fn kit_made(kit: &KitContents) -> Result<(), ConfigError> {
    let folders = kit.folders.iter().map(|f| format!("{} {}\n", f.id.to_hex(), f.keys.len()));
    keystore::write_private(&kit_file()?, folders.collect::<String>().as_bytes())
}

/// Which of these folders (and how many keys they have) the last kit made on this device
/// doesn't have, or not all keys of. `None` if there's no kit.
pub fn kit_lacks(folders: &[(FolderId, usize)]) -> Option<Vec<FolderId>> {
    let made = std::fs::read_to_string(kit_file().ok()?).ok()?;
    let has = |id: &FolderId| {
        let id = id.to_hex();
        made.lines().find_map(|l| l.strip_prefix(&id)?.trim().parse::<usize>().ok()).unwrap_or(0)
    };
    Some(folders.iter().filter(|(id, keys)| has(id) < *keys).map(|(id, _)| *id).collect())
}

fn kit_file() -> Result<std::path::PathBuf, ConfigError> {
    Ok(config::data_dir()?.join("recovery-kit-made"))
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    salt: [u8; 16],
    params: KdfParams,
    ciphertext: Vec<u8>,
}

/// A new 24-word phrase.
pub fn new_phrase() -> Zeroizing<String> {
    let mut e = Zeroizing::new([0u8; 32]);
    random(&mut *e);
    Zeroizing::new(bip39::Mnemonic::from_entropy(&*e).expect("32 bytes is valid entropy").to_string())
}

/// Check a typed phrase (word count, words, checksum) and normalize it.
pub fn parse_phrase(s: &str) -> Result<Zeroizing<String>, CryptoError> {
    // (With room for all of it: growing would leave copies behind.)
    let mut joined = Zeroizing::new(String::with_capacity(s.len() * 3 + 1));
    for w in s.split_whitespace() {
        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.extend(w.chars().flat_map(char::to_lowercase));
    }
    let m = bip39::Mnemonic::parse_normalized(&joined).map_err(|_| CryptoError::Malformed)?;
    if m.word_count() != 24 {
        return Err(CryptoError::Malformed);
    }
    Ok(Zeroizing::new(m.to_string()))
}

fn kit_key(phrase: &str, salt: &[u8; 16], p: KdfParams) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let entropy =
        Zeroizing::new(bip39::Mnemonic::parse_normalized(phrase).map_err(|_| CryptoError::Malformed)?.to_entropy());
    let params = argon2::Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|_| CryptoError::Malformed)?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(&entropy, salt, &mut *out).map_err(|_| CryptoError::Malformed)?;
    Ok(out)
}

/// Encrypt the kit under `phrase`. Returns the kit file's text.
pub fn seal_kit(phrase: &str, contents: &KitContents, params: KdfParams) -> Result<String, CryptoError> {
    let mut salt = [0u8; 16];
    random(&mut salt);
    let key = kit_key(phrase, &salt, params)?;
    let plain = Zeroizing::new(postcard::to_stdvec(contents).expect("serializing can't fail"));
    let ciphertext = keys::seal(&key, &plain, AAD);
    let body = postcard::to_stdvec(&Sealed { salt, params, ciphertext }).expect("serializing can't fail");
    let hex = wormdrive_core::ids::hex(&body);
    let mut s = format!(
        "{MAGIC}\n# Restore with `worm recover <this file>` and the 24-word recovery phrase.\n# The phrase isn't in this file; without it this file is useless.\n"
    );
    for line in hex.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).expect("hex is ascii"));
        s.push('\n');
    }
    Ok(s)
}

/// Decrypt a kit file's text with the phrase.
pub fn open_kit(phrase: &str, text: &str) -> Result<KitContents, CryptoError> {
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some(MAGIC) {
        return Err(CryptoError::Malformed);
    }
    let hex: String = lines.filter(|l| !l.starts_with('#')).flat_map(|l| l.trim().chars()).collect();
    if !hex.len().is_multiple_of(2) {
        return Err(CryptoError::Malformed);
    }
    let body: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2).unwrap_or("zz"), 16))
        .collect::<Result<_, _>>()
        .map_err(|_| CryptoError::Malformed)?;
    let sealed: Sealed = postcard::from_bytes(&body).map_err(|_| CryptoError::Malformed)?;
    // Refuse absurd costs from a crafted file.
    if sealed.params.m_kib > 4 * 1024 * 1024 || sealed.params.t > 100 || sealed.params.p > 16 {
        return Err(CryptoError::Malformed);
    }
    let phrase = parse_phrase(phrase)?;
    let key = kit_key(&phrase, &sealed.salt, sealed.params)?;
    let plain = Zeroizing::new(keys::open(&key, &sealed.ciphertext, AAD)?);
    postcard::from_bytes(&plain).map_err(|_| CryptoError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };

    fn contents() -> KitContents {
        KitContents {
            created_ns: 1,
            device: "mac".into(),
            folders: vec![KitFolder {
                id: FolderId([1; 16]),
                root: RootId { device: wormdrive_core::DeviceId([2; 32]), keys: [3; 32] },
                path: "~/code".into(),
                git: Some("ignore".into()),
                keys: vec![(0, [3; 32].into()), (1, [4; 32].into())],
                members: Vec::new(),
                removals: Vec::new(),
            }],
        }
    }

    #[test]
    fn roundtrip() {
        let phrase = new_phrase();
        assert_eq!(phrase.split(' ').count(), 24);
        let kit = seal_kit(&phrase, &contents(), FAST).unwrap();
        assert!(kit.starts_with(MAGIC));
        // Typed back in capitals with odd spacing.
        let typed = format!("  {}  ", phrase.to_uppercase().replace(' ', "   "));
        let back = open_kit(&typed, &kit).unwrap();
        assert_eq!(back.folders[0].keys, vec![(0, [3; 32].into()), (1, [4; 32].into())]);
    }

    #[test]
    fn wrong_phrase_or_tampered_kit_fails() {
        let phrase = new_phrase();
        let kit = seal_kit(&phrase, &contents(), FAST).unwrap();
        assert_eq!(open_kit(&new_phrase(), &kit).unwrap_err(), CryptoError::Decrypt);
        // A typo breaks the checksum (most of the time) or the key.
        let mut words: Vec<&str> = phrase.split(' ').collect();
        words.swap(0, 1);
        assert!(open_kit(&words.join(" "), &kit).is_err());
        assert!(open_kit("not a phrase", &kit).is_err());
        // Flip one hex digit in the body.
        let mut lines: Vec<String> = kit.lines().map(String::from).collect();
        let last = lines.len() - 1;
        let l = &mut lines[last];
        let c = if l.ends_with('0') { '1' } else { '0' };
        l.pop();
        l.push(c);
        assert!(open_kit(&phrase, &lines.join("\n")).is_err());
    }
}
