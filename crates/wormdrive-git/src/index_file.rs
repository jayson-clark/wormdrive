//! Reading `.git/index`.

use super::*;

/// Length of an object id in this git directory: 20 (SHA-1) or 32 (SHA-256).
pub fn oid_len(git_dir: &Path) -> usize {
    let config = fs::read_to_string(git_dir.join("config")).unwrap_or_default();
    let sha256 = config.lines().any(|l| {
        let l = l.trim().to_ascii_lowercase().replace(' ', "");
        l == "objectformat=sha256"
    });
    if sha256 { 32 } else { 20 }
}

/// A digest of what a `.git/index` says, leaving out what changes when the same
/// index is refreshed on another machine: each entry's stat data (times, device,
/// inode, uid, gid, size), and the extensions (cache tree, untracked cache,
/// fsmonitor, offsets), which git rebuilds. Two indexes with the same digest stage
/// the same content at the same paths. `None` if it doesn't parse, or is only what changed
/// since a shared index (`core.splitIndex`): then the entries don't say it all.
pub fn index_digest(data: &[u8], oid_len: usize) -> Option<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key("wormdrive 2026-12-02 git index digest v1");
    h.update(data.get(4..12)?);
    let end = read_index(data, oid_len, |e| {
        h.update(&e.mode.to_be_bytes());
        h.update(e.oid);
        // Stage and the assume-valid bit, not the name length; skip-worktree and
        // intent-to-add.
        h.update(&(e.flags & 0xb000).to_be_bytes());
        h.update(&(e.ext_flags & 0x6000).to_be_bytes());
        h.update(&(e.name.len() as u64).to_le_bytes());
        h.update(e.name);
    })?;
    // Then the extensions (a name, a length, the data), and a checksum.
    let mut rest = data.get(end..data.len().checked_sub(oid_len)?)?;
    while rest.len() >= 8 {
        if &rest[..4] == b"link" {
            return None;
        }
        let len = u32::from_be_bytes(rest[4..8].try_into().ok()?) as usize;
        rest = rest.get(8 + len..)?;
    }
    Some(*h.finalize().as_bytes())
}

/// An entry of a `.git/index`.
pub struct IndexEntry<'a> {
    pub mode: u32,
    pub oid: &'a [u8],
    pub flags: u16,
    pub ext_flags: u16,
    /// The path in the repository.
    pub name: &'a [u8],
}

/// Go through the entries of a `.git/index`, in path order. Returns where they end, or `None`
/// if it doesn't parse.
pub fn read_index(data: &[u8], oid_len: usize, mut each: impl FnMut(IndexEntry<'_>)) -> Option<usize> {
    let be32 = |b: &[u8], at: usize| -> Option<u32> { Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?)) };
    if data.get(..4)? != b"DIRC" {
        return None;
    }
    let version = be32(data, 4)?;
    if !(2..=4).contains(&version) {
        return None;
    }
    let mut at = 12usize;
    let mut name: Vec<u8> = Vec::new();
    for _ in 0..be32(data, 8)? {
        let start = at;
        let mode = be32(data, at + 24)?;
        let oid = data.get(at + 40..at + 40 + oid_len)?;
        at += 40 + oid_len;
        let flags = u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?);
        at += 2;
        let mut ext_flags = 0u16;
        if flags & 0x4000 != 0 {
            if version < 3 {
                return None;
            }
            ext_flags = u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?);
            at += 2;
        }
        if version == 4 {
            // Prefix-compressed: strip N bytes off the previous name, append.
            let mut b = *data.get(at)? as usize;
            at += 1;
            let mut strip = b & 0x7f;
            while b & 0x80 != 0 {
                b = *data.get(at)? as usize;
                at += 1;
                strip = (strip.checked_add(1)?.checked_mul(128)?) | (b & 0x7f);
            }
            let end = at + data.get(at..)?.iter().position(|&c| c == 0)?;
            name.truncate(name.len().checked_sub(strip)?);
            name.extend_from_slice(&data[at..end]);
            at = end + 1;
        } else {
            let end = at + data.get(at..)?.iter().position(|&c| c == 0)?;
            name.clear();
            name.extend_from_slice(&data[at..end]);
            // Entries are padded with 1–8 NULs to a multiple of 8 bytes.
            at = start + (end - start + 8) / 8 * 8;
        }
        each(IndexEntry { mode, oid, flags, ext_flags, name: &name });
    }
    (at <= data.len()).then_some(at)
}
