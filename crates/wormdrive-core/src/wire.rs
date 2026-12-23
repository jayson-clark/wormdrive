//! Wire protocol messages (docs/internals/networking.md, "Wire protocol").
//!
//! Every message is `postcard`-encoded behind a 4-byte little-endian length prefix.
//! The transport (`wormdrive-net`) frames them; the sync engine produces and consumes
//! them, so it runs the same over QUIC and in the in-memory simulation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wormdrive_chunk::ChunkId;

use crate::{DeviceId, DeviceKeys, Envelope, FolderId, KeyGrant, MemberEntry, Removal, ShortId};

pub const ALPN: &[u8] = b"wormdrive/1";
/// 2 (M3): `FolderMsg::Inline`. 3 (M4): sealed and signed envelopes, membership.
/// 4 (M5): advertised addresses, blind peers (live sets, sealed chunks), removals
/// and key rotation. 5 (M6): `Record::batch_end`, `.git` changes applied a
/// repository at a time. 6: post-quantum keys in the membership list, hybrid
/// signatures and key grants, `Control::Auth`. 9: `LiveSet::knows`.
/// 10: `KeyGrant::key` and `without`, `Record::batch_logs`. Peers must speak the same version until v1.0.
pub const PROTOCOL: u16 = 12;

/// Files up to this size travel inline with the change that announces them
/// (docs/internals/networking.md, "Small-change fast path").
pub const INLINE_MAX: u64 = 8 * 1024;

/// Largest frame either side accepts.
pub const MAX_FRAME: usize = 64 * 1024 * 1024;

/// For each origin, the highest sequence number held with no gaps below it.
pub type Frontier = BTreeMap<ShortId, u64>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Trusted,
    Blind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderHello {
    pub folder: FolderId,
    pub role: Role,
}

/// Messages on the control stream (one per connection, opened by the dialer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Control {
    Hello {
        protocol: u16,
        device: DeviceId,
        name: String,
        /// Random per process start. A connection from a new instance means the
        /// peer restarted, so it replaces whatever we still hold for it.
        instance: u64,
        folders: Vec<FolderHello>,
        /// `host:port` addresses the sender can be reached at besides what iroh
        /// finds (tailnet addresses and MagicDNS name, LAN addresses). Dial hints
        /// only: the connection is still authenticated by the device id.
        addrs: Vec<String>,
    },
    Folder {
        folder: FolderId,
        msg: FolderMsg,
    },
    /// RTT and clock-offset probe. `sent_ns` is the sender's wall clock.
    Ping {
        id: u64,
        sent_ns: i64,
    },
    Pong {
        id: u64,
        sent_ns: i64,
        remote_ns: i64,
    },
    /// Each side's first message: its post-quantum keys, and its signature over this
    /// TLS session (docs/internals/security.md, "Connections"). `Hello` follows once it checks out.
    Auth {
        keys: DeviceKeys,
        signature: Vec<u8>,
    },
}

/// Per-folder messages on the control stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FolderMsg {
    /// "This is what I hold": sent at connect and as a periodic consistency check.
    /// The receiver replies with the entries the sender is missing.
    Frontier {
        held: Frontier,
        /// How many `Entries` messages from the receiver the sender had handled by
        /// then, on this connection: later ones are still on their way, anything
        /// else missing from `held` was lost or refused.
        seen: u64,
        /// Entries of the receiver's own logs that the sender has, with how their signatures
        /// start: the last in `held` of each log, and those it got two versions of. If the
        /// receiver has another one there, its index was rolled back
        /// (docs/internals/sync-model.md, "A restored index").
        yours: Vec<(ShortId, u64, [u8; 16])>,
    },
    /// Log entries: a push of new changes, or a reply to `Frontier`. Oldest first
    /// per origin. `more`: there's more to send; say [`FolderMsg::More`] to get it.
    Entries { envs: Vec<Envelope>, more: bool },
    /// Go on sending entries: an `Entries` with `more` arrived and was handled.
    More,
    /// Identifies the membership entries, removals and key grants the sender knows.
    /// Sent at connect; if the receiver's are different, it sends all of its own.
    Known([u8; 32]),
    /// Content of small files, sent just before the `Entries` that reference it, so
    /// the receiver needn't ask for it (trusted peers only).
    Inline(#[serde(with = "chunk_list")] Vec<(ChunkId, Vec<u8>)>),
    /// The folder's membership list, or entries new to it (docs/internals/security.md, "Membership").
    /// Sent at connect, before `Frontier`, and whenever a member is added.
    Members(Vec<MemberEntry>),
    /// Devices removed from the folder (sent with `Members`, and when one is added).
    Removals(Vec<Removal>),
    /// Folder keys of new epochs, each wrapped to one trusted member (docs/internals/security.md,
    /// "Revocation and key rotation"). Everyone stores and forwards them, blind
    /// peers included, so a device that was offline still gets its key.
    Keys(Vec<KeyGrant>),
    /// Trusted → blind: one part of the chunks the folder still needs (docs/internals/networking.md,
    /// "Garbage collection on blind peers").
    LiveSet(LiveSet),
    /// Blind → trusted: the live set's chunks it doesn't hold. The trusted device
    /// pushes what it has.
    Missing(Vec<ChunkId>),
}

/// Part of a live set: every chunk id the sender's state still references (files,
/// pending records, trash), sorted, split into parts that fit a frame. Signed by
/// the sender's device key; a blind peer acts on a live set only once it has every
/// part, and deletes by it only if the sender knew every entry the blind peer holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSet {
    pub folder: FolderId,
    pub device: DeviceId,
    /// Identifies the live set: when it was made, by the sender's clock.
    pub at_ns: i64,
    /// The log entries the sender held then. What only later ones need isn't in `ids`.
    pub knows: Frontier,
    pub part: u32,
    pub last: bool,
    pub ids: Vec<ChunkId>,
    pub signature: Vec<u8>,
}

/// Chunk ids per live-set part (32 bytes each: 2 MiB a part).
pub const LIVESET_PART: usize = 65_536;

/// First message on a chunk stream (one per request batch, opened by the requester).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChunkReq {
    Get {
        folder: FolderId,
        ids: Vec<ChunkId>,
    },
    /// Trusted → blind: store these sealed chunks. Answered with `Stored`.
    Put {
        folder: FolderId,
        #[serde(with = "chunk_list")]
        chunks: Vec<(ChunkId, Vec<u8>)>,
    },
}

/// Replies on a chunk stream: one per requested id, in request order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChunkResp {
    /// Plaintext chunk (trusted ↔ trusted).
    Data {
        id: ChunkId,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
    Missing {
        id: ChunkId,
    },
    /// Sealed chunk (from a blind peer, or to one).
    Sealed {
        id: ChunkId,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
    /// Reply to `Put`: how many were stored.
    Stored {
        count: u32,
    },
}

pub fn encode<T: Serialize>(msg: &T) -> Vec<u8> {
    // The length goes in front once it's known.
    let mut out = postcard::to_extend(msg, vec![0u8; 4]).expect("serializing a message can't fail");
    let len = (out.len() - 4) as u32;
    out[..4].copy_from_slice(&len.to_le_bytes());
    out
}

/// Chunks with their ids, with each chunk's bytes copied as a whole. (Serde takes a `Vec<u8>`
/// for a list of numbers.)
mod chunk_list {
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_bytes::{ByteBuf, Bytes};
    use wormdrive_chunk::ChunkId;

    pub fn serialize<S: Serializer>(v: &[(ChunkId, Vec<u8>)], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|(id, b)| (id, Bytes::new(b))))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(ChunkId, Vec<u8>)>, D::Error> {
        let v = Vec::<(ChunkId, ByteBuf)>::deserialize(d)?;
        Ok(v.into_iter().map(|(id, b)| (id, b.into_vec())).collect())
    }
}

pub fn decode<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, postcard::Error> {
    postcard::from_bytes(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_there_and_back() {
        let list = vec![(ChunkId([1; 32]), vec![7; 300]), (ChunkId([2; 32]), Vec::new())];
        let folder = FolderId([3; 16]);
        let put = ChunkReq::Put { folder, chunks: list.clone() };
        let data = ChunkResp::Data { id: ChunkId([1; 32]), bytes: vec![9; 70_000] };
        let inline = FolderMsg::Inline(list);
        let (p, d, i) = (encode(&put), encode(&data), encode(&inline));
        for m in [&p, &d, &i] {
            assert_eq!(u32::from_le_bytes(m[..4].try_into().unwrap()) as usize, m.len() - 4);
        }
        assert_eq!(decode::<ChunkReq>(&p[4..]).unwrap(), put);
        assert_eq!(decode::<ChunkResp>(&d[4..]).unwrap(), data);
        assert_eq!(decode::<FolderMsg>(&i[4..]).unwrap(), inline);
        assert!(decode::<ChunkResp>(&d[4..d.len() - 1]).is_err());
    }
}
