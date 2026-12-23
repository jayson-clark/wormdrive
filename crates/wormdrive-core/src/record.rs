//! Records and envelopes (docs/internals/sync-model.md, "Records").

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use wormdrive_chunk::{ChunkId, ContentHash};

use crate::{DeviceId, DeviceKeys, FileKind, FolderId, Identity, ListId, ShortId, VersionVector};

/// One change to one path: its new content and metadata, or its deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Normalized (NFC) folder-relative path.
    pub path: String,
    pub version: VersionVector,
    pub kind: FileKind,
    pub exec: bool,
    /// Preserved on apply, and the first conflict tiebreaker.
    pub mtime_ns: i64,
    pub size: u64,
    /// Plain BLAKE3 of the whole content (files only).
    pub content_hash: Option<ContentHash>,
    /// Chunk ids and lengths, in order (files only).
    pub chunks: Vec<(ChunkId, u32)>,
    /// Raw target bytes (symlinks only). Never followed.
    pub symlink_target: Option<Vec<u8>>,
    /// The device whose local edit produced this content. Usually the envelope's
    /// origin; a conflict resolution re-publishes content under its own origin but
    /// keeps the author, so every device picks the same winner and names conflict
    /// copies the same way.
    pub author: ShortId,
    /// When the author committed the change (wall clock, ns), for latency stats.
    pub committed_ns: i64,
    /// Records that belong to one burst share a batch id (docs/internals/sync-model.md, "Batches").
    pub batch: Option<u64>,
    /// Set on the last record of a batch (so a receiver knows it has all of it), to
    /// the author's frontier when it wrote the batch: everything the batch may
    /// depend on. A `.git` batch is applied only once the receiver holds all of that
    /// too (docs/internals/git.md, "Applying changes").
    pub batch_end: Option<crate::wire::Frontier>,
    /// The devices whose logs `batch_end` names. A receiver may never have heard of one
    /// that was removed, and must know not to wait for its log.
    pub batch_logs: Vec<(ShortId, DeviceId)>,
}

impl Record {
    /// Same content, as far as the working tree is concerned: kind, bytes, exec bit,
    /// symlink target. mtime doesn't count. Two concurrent records that agree here
    /// aren't a conflict.
    pub fn same_content(&self, other: &Record) -> bool {
        if self.kind != other.kind {
            return false;
        }
        match self.kind {
            FileKind::File => self.content_hash == other.content_hash && self.exec == other.exec,
            FileKind::Symlink => self.symlink_target == other.symlink_target,
            FileKind::Dir | FileKind::Tombstone => true,
        }
    }

    /// Deterministic order for picking the winner of a conflict
    /// (docs/internals/sync-model.md, "Conflicts"): anything beats a deletion (the edit
    /// wins), a directory beats a file (its children depend on it), then the later
    /// mtime, then the larger author, then the content itself. Every input is part
    /// of the record, so every device picks the same winner.
    pub fn conflict_order(&self, other: &Record) -> Ordering {
        fn kind_rank(k: FileKind) -> u8 {
            match k {
                FileKind::Tombstone => 0,
                FileKind::File | FileKind::Symlink => 1,
                FileKind::Dir => 2,
            }
        }
        kind_rank(self.kind)
            .cmp(&kind_rank(other.kind))
            .then(self.mtime_ns.cmp(&other.mtime_ns))
            .then(self.author.cmp(&other.author))
            .then(self.content_hash.cmp(&other.content_hash))
            .then(self.symlink_target.cmp(&other.symlink_target))
            .then(self.exec.cmp(&other.exec))
            .then((self.kind as u8).cmp(&(other.kind as u8)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializing a record can't fail")
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(b)
    }
}

/// A record as it travels and is stored (docs/internals/sync-model.md, "Records"; docs/internals/security.md, "Record
/// envelope"): the record encrypted with the folder's record key for `epoch`, signed
/// by `origin`. `wormdrive-crypto` seals and opens them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub folder: FolderId,
    /// The device that wrote it, and signed it.
    pub origin: DeviceId,
    /// The log it belongs to: the origin's replica id, random per index, so a
    /// device whose index was reset starts a new log instead of reusing seqs.
    /// Logs, frontiers and version vectors are keyed by it.
    pub replica: crate::ShortId,
    /// Per-replica, strictly increasing from 1.
    pub seq: u64,
    /// Which folder key encrypted it (docs/internals/security.md, "Revocation and key rotation").
    pub epoch: u32,
    /// `nonce || XChaCha20-Poly1305(record key, padded record)`.
    pub payload: Vec<u8>,
    /// Ed25519 by `origin` over all of the above (the payload by its hash).
    pub signature: Vec<u8>,
    /// Superseded, so the payload was dropped (docs/internals/sync-model.md, "Log compaction").
    pub dropped: Option<Dropped>,
}

/// What's left of a payload once a newer record replaced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dropped {
    /// SHA-256 of the payload, for the origin's signature.
    pub hash: [u8; 32],
    /// The trusted member that says so, and its signature.
    pub by: DeviceId,
    pub signature: Vec<u8>,
}

impl Envelope {
    /// About how much room it takes in a message.
    pub fn wire_size(&self) -> usize {
        self.payload.len() + self.signature.len() + 70 + if self.dropped.is_some() { 130 } else { 0 }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializing an envelope can't fail")
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(b)
    }
}

/// One entry of a folder's membership list (docs/internals/security.md, "Membership"): `device` is a
/// member with `role`, added by `added_by`, who signs the entry. The folder's first
/// entry is its creator adding itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEntry {
    pub list: ListId,
    pub device: DeviceId,
    /// The device's post-quantum keys: how everyone in the folder learns them.
    pub keys: DeviceKeys,
    pub name: String,
    pub role: crate::wire::Role,
    pub added_by: DeviceId,
    pub at_ns: i64,
    /// Ed25519 and ML-DSA-87 by `added_by`.
    pub signature: Vec<u8>,
}

impl MemberEntry {
    pub fn identity(&self) -> Identity {
        Identity { device: self.device, keys: self.keys.clone() }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializing a member entry can't fail")
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(b)
    }
}

/// Where the loser of a conflict is kept:
/// `<path>.conflict-<device>-<YYYYMMDD-HHMM>-<fingerprint>`, named after the loser's
/// author and mtime (UTC) plus a short fingerprint of its content, so every device
/// that resolves the same conflict writes the same copy, and two different losing
/// contents never share a copy path (which would lose one of them). The extension
/// is broken on purpose, so build tools and globs like `*.rs` skip it. A name that would
/// get too long is cut.
pub fn conflict_copy_path(path: &str, device_name: &str, loser: &Record) -> String {
    let name: String =
        device_name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    let name = if name.is_empty() { "device" } else { &name[..name.len().min(MAX_DEVICE)] };
    let end = format!(".conflict-{name}-{}-{}", utc_minute(loser.mtime_ns), fingerprint(loser));
    let file = path.rsplit('/').next().unwrap_or(path);
    if file.len() + end.len() <= MAX_NAME {
        return format!("{path}{end}");
    }
    // Two long names that start the same mustn't share a copy.
    let which = format!("~{}", crate::ids::hex(&blake3::hash(path.as_bytes()).as_bytes()[..3]));
    let keep = file.floor_char_boundary(MAX_NAME - end.len() - which.len());
    format!("{}{}{which}{end}", &path[..path.len() - file.len()], &file[..keep])
}

/// Longest file name in bytes (ext4, btrfs, XFS; APFS takes at least that).
const MAX_NAME: usize = 255;
/// Longest part of a device's name in a conflict copy's.
const MAX_DEVICE: usize = 40;

/// Short, for the content of a record that lost a conflict.
pub fn fingerprint(r: &Record) -> String {
    let mut h = blake3::Hasher::new_derive_key("wormdrive 2026-12-01 conflict-copy v1");
    h.update(&[r.kind as u8, r.exec as u8]);
    h.update(r.content_hash.as_ref().map(|c| &c.0[..]).unwrap_or(&[]));
    h.update(r.symlink_target.as_deref().unwrap_or(&[]));
    crate::ids::hex(&h.finalize().as_bytes()[..3])
}

/// Is this path a conflict copy?
pub fn is_conflict_copy(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.contains(".conflict-")
}

/// `YYYYMMDD-HHMM` in UTC.
pub fn utc_minute(ns: i64) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}", rem / 3600, (rem % 3600) / 60)
}

/// Days since 1970-01-01 → (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_names() {
        // 2026-12-01 22:04:30 UTC
        let ns = 1_796_162_670_000_000_000;
        assert_eq!(utc_minute(ns), "20261201-2204");
        let mut r = sample();
        r.mtime_ns = ns;
        let p = conflict_copy_path("src/main.rs", "laptop", &r);
        assert!(p.starts_with("src/main.rs.conflict-laptop-20261201-2204-"), "{p}");
        assert_eq!(p.len(), "src/main.rs.conflict-laptop-20261201-2204-".len() + 6);
        assert!(is_conflict_copy(&p));
        assert!(!is_conflict_copy("src/main.rs"));
        // Same author and minute, different content: different copy.
        let mut other = r.clone();
        other.content_hash = Some(ContentHash([9; 32]));
        assert_ne!(conflict_copy_path("src/main.rs", "laptop", &other), p);
        other.content_hash = r.content_hash;
        other.exec = !r.exec;
        assert_ne!(conflict_copy_path("src/main.rs", "laptop", &other), p);
        // Names the filesystem would refuse are cut, each to one of its own.
        let long = |end: &str| format!("d/{}{end}", "é".repeat(120));
        let (a, b) =
            (conflict_copy_path(&long("a.txt"), "laptop", &r), conflict_copy_path(&long("b.txt"), "laptop", &r));
        for p in [&a, &b, &conflict_copy_path("x", &"n".repeat(300), &r)] {
            assert!(p.rsplit('/').next().unwrap().len() <= 255 && is_conflict_copy(p), "{p}");
        }
        assert!(a != b && a.starts_with("d/éé"));
        r.mtime_ns = 0;
        assert!(conflict_copy_path("a", "my mac", &r).starts_with("a.conflict-my-mac-19700101-0000-"));
    }

    fn sample() -> Record {
        Record {
            path: "a/b".into(),
            version: [(ShortId(1), 2)].into_iter().collect(),
            kind: FileKind::File,
            exec: true,
            mtime_ns: 5,
            size: 3,
            content_hash: Some(ContentHash([1; 32])),
            chunks: vec![(ChunkId([2; 32]), 3)],
            symlink_target: None,
            author: ShortId(1),
            committed_ns: 6,
            batch: Some(9),
            batch_end: Some([(ShortId(1), 4)].into_iter().collect()),
            batch_logs: vec![(ShortId(1), DeviceId([3; 32]))],
        }
    }

    #[test]
    fn record_roundtrip() {
        let r = sample();
        assert_eq!(Record::from_bytes(&r.to_bytes()).unwrap(), r);
    }
}

/// `by` removes `device` from the folder (docs/internals/security.md, "Revocation and key rotation").
/// Entries `device` signed stop counting; of its log, only what `keep` covers (per
/// replica, up to that seq) is still accepted, since it may keep the old keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Removal {
    pub list: ListId,
    pub device: DeviceId,
    pub by: DeviceId,
    pub at_ns: i64,
    pub keep: Vec<(ShortId, u64)>,
    pub signature: Vec<u8>,
}

impl Removal {
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializing a removal can't fail")
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(b)
    }
}

/// The folder key of `epoch`, wrapped to `to` by `by` (docs/internals/security.md, "Revocation and key
/// rotation"): X25519 between `ephemeral` and `to`'s device key combined with
/// ML-KEM-1024 to its KEM key, then XChaCha20-Poly1305. Signed by `by`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyGrant {
    pub list: ListId,
    pub epoch: u32,
    pub to: DeviceId,
    pub by: DeviceId,
    pub at_ns: i64,
    /// The key's fingerprint: which one it is of those an epoch may have.
    pub key: [u8; 32],
    /// Who had been removed when the key was made. It wasn't given to them.
    pub without: Vec<DeviceId>,
    pub ephemeral: [u8; 32],
    /// ML-KEM-1024 ciphertext.
    pub kem: Vec<u8>,
    pub sealed: Vec<u8>,
    pub signature: Vec<u8>,
}

impl KeyGrant {
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializing a key grant can't fail")
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(b)
    }
}
