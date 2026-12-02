//! Wire protocol messages (docs/05-networking.md, "Wire protocol").
//!
//! Every message is `postcard`-encoded behind a 4-byte little-endian length prefix.
//! The transport (`wormdrive-net`) frames them; the sync engine produces and consumes
//! them, so it runs the same over QUIC and in the in-memory simulation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wormdrive_chunk::ChunkId;

use crate::{DeviceId, Envelope, FolderId, MemberEntry, ShortId};

pub const ALPN: &[u8] = b"wormdrive/1";
/// 2 (M3): `FolderMsg::Inline`. 3 (M4): sealed and signed envelopes, membership.
/// Peers must speak the same version until v1.0.
pub const PROTOCOL: u16 = 3;

/// Files up to this size travel inline with the change that announces them
/// (docs/05, "Small-change fast path").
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
    /// The newest folder key epoch the sender holds.
    pub key_epoch: u32,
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
    Bye {
        reason: String,
    },
}

/// Per-folder messages on the control stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FolderMsg {
    /// "This is what I hold": sent at connect and as a periodic consistency check.
    /// The receiver replies with the entries the sender is missing.
    Frontier(Frontier),
    /// Log entries: a push of new changes, or a reply to `Frontier`. Oldest first
    /// per origin.
    Entries(Vec<Envelope>),
    /// Content of small files, sent just before the `Entries` that reference it, so
    /// the receiver needn't ask for it (trusted peers only).
    Inline(Vec<(ChunkId, Vec<u8>)>),
    /// The folder's membership list, or entries new to it (docs/06, "Membership").
    /// Sent at connect, before `Frontier`, and whenever a member is added.
    Members(Vec<MemberEntry>),
}

/// First message on a chunk stream (one per request batch, opened by the requester).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChunkReq {
    Get { folder: FolderId, ids: Vec<ChunkId> },
}

/// Replies on a chunk stream: one per requested id, in request order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChunkResp {
    /// Plaintext chunk (trusted ↔ trusted).
    Data {
        id: ChunkId,
        bytes: Vec<u8>,
    },
    Missing {
        id: ChunkId,
    },
}

pub fn encode<T: Serialize>(msg: &T) -> Vec<u8> {
    let body = postcard::to_stdvec(msg).expect("serializing a message can't fail");
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

pub fn decode<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, postcard::Error> {
    postcard::from_bytes(body)
}
