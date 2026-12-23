//! Pairing a new device (docs/internals/security.md, "Pairing a new device").
//!
//! The inviting device (A) shows a one-time code: a random 128-bit secret and its
//! addresses. The new device (B) connects to A over any byte stream. The channel's
//! keys come from that secret and from one-time X25519 and ML-KEM-1024 keys, so
//! nobody without the code gets in, and a recording stays closed even if the code
//! leaks later. Inside it, each side proves it holds its device key by signing the
//! session transcript.
//!
//! ```text
//! B → A   Hello { version, one-time X25519 and ML-KEM keys }              (clear)
//! A → B   Reply { one-time X25519 key, ML-KEM ciphertext }                (clear)
//! B → A   Join  { identity, name, port, blind, proof }                    (sealed b→a)
//! A → B   Grant { identity, name, proof, folders, peers }                 (sealed a→b)
//!         or Refuse { reason }
//! B → A   Done                                                            (sealed b→a)
//! ```
//!
//! A joiner that says it's `blind` (a blind peer, docs/internals/networking.md) is added as one and gets
//! no keys: only the folder ids and membership lists.

use std::io::{Read, Write};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wormdrive_core::{DeviceId, FolderId, Identity, MemberEntry, Removal, RootId};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::pq::{self, EphemeralKem};
use crate::{DeviceKey, FolderKey, random, verify_hybrid};

pub const PAIR_VERSION: u16 = 5;
/// A code is good for this long (docs/internals/security.md).
pub const CODE_TTL_SECS: u64 = 600;
const MAX_MSG: usize = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum PairError {
    #[error("{}", if .0.kind() == std::io::ErrorKind::UnexpectedEof { "it hung up".into() } else { format!("connection: {}", .0) })]
    Io(#[from] std::io::Error),
    /// The other side didn't prove it knows the code. The code stays good.
    #[error("the code didn't match")]
    WrongCode,
    #[error("the other device speaks pairing version {0}; update wormdrive on both")]
    Version(u16),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("refused: {0}")]
    Refused(String),
    #[error("not a pairing code: {0}")]
    BadCode(String),
}

/// What the joiner enters: `<secret>@<addr>,<addr>`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Code {
    secret: [u8; 16],
    /// Where to reach the inviter.
    #[zeroize(skip)]
    pub addrs: Vec<String>,
}

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Code(…@{})", self.addrs.join(","))
    }
}

impl Code {
    pub fn new(addrs: Vec<String>) -> Code {
        let mut secret = [0u8; 16];
        random(&mut secret);
        Code { secret, addrs }
    }

    /// The text to show.
    pub fn display(&self) -> String {
        let secret = wormdrive_core::ids::hex(&self.secret);
        if self.addrs.is_empty() { secret } else { format!("{secret}@{}", self.addrs.join(",")) }
    }

    /// Parse what the user entered. The addresses can be left out.
    pub fn parse(s: &str) -> Result<Code, PairError> {
        let (secret, addrs) = s.trim().split_once('@').unwrap_or((s.trim(), ""));
        let secret = wormdrive_core::ids::parse_hex(secret).map_err(|_| PairError::BadCode(s.to_string()))?;
        Ok(Code { secret, addrs: addrs.split(',').filter(|a| !a.is_empty()).map(String::from).collect() })
    }
}

/// One folder the inviter shares with the joiner.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FolderGrant {
    #[zeroize(skip)]
    pub id: FolderId,
    #[zeroize(skip)]
    pub root: RootId,
    /// The folder's path on the inviter, with the home directory as `~`.
    #[zeroize(skip)]
    pub path: String,
    #[zeroize(skip)]
    pub git: Option<String>,
    /// `(epoch, key)`. Empty for a blind joiner.
    pub keys: Vec<(u32, FolderKey)>,
    /// The membership entries (all of them, including the joiner's new one) and
    /// removals: the joiner works out the list from them.
    #[zeroize(skip)]
    pub members: Vec<MemberEntry>,
    #[zeroize(skip)]
    pub removals: Vec<Removal>,
}

/// A device the joiner should know how to reach.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerInfo {
    pub device: DeviceId,
    pub name: String,
    pub addrs: Vec<String>,
}

/// The joiner, as the inviter sees it once it proved it has the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joiner {
    pub device: DeviceId,
    /// Its id and post-quantum keys, for its membership entry.
    pub identity: Identity,
    pub name: String,
    /// Its wormdrive listen port.
    pub port: u16,
    /// It's a blind peer: add it as one, send no keys.
    pub blind: bool,
}

/// What the joiner gets.
#[derive(Debug, Clone)]
pub struct Grant {
    pub inviter: DeviceId,
    pub inviter_name: String,
    pub folders: Vec<FolderGrant>,
    pub peers: Vec<PeerInfo>,
}

#[derive(Serialize, Deserialize)]
struct Hello {
    version: u16,
    x25519: [u8; 32],
    kem: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Keys {
        x25519: [u8; 32],
        kem: Vec<u8>,
    },
    /// We speak another version: this one.
    Version(u16),
}

#[derive(Serialize, Deserialize)]
enum Msg {
    Join { identity: Identity, name: String, port: u16, blind: bool, proof: Vec<u8> },
    Grant { identity: Identity, name: String, proof: Vec<u8>, folders: Vec<FolderGrant>, peers: Vec<PeerInfo> },
    Refuse { reason: String },
    Done,
}

/// The encrypted channel: one key per direction, counter nonces.
struct Channel {
    send: Zeroizing<[u8; 32]>,
    recv: Zeroizing<[u8; 32]>,
    sent: u64,
    received: u64,
    /// Binds signatures to this session.
    exporter: Zeroizing<[u8; 32]>,
}

impl Channel {
    /// Keys that need the code's secret, and both one-time secrets.
    fn new(code: &Code, x25519: &[u8; 32], kem: &[u8], transcript: &[u8; 32], inviter: bool) -> Channel {
        let key = Zeroizing::new([&code.secret[..], x25519, kem].concat());
        let hk = hkdf::Hkdf::<Sha256>::new(Some(transcript), &key);
        let derive = |info: &str| {
            let mut k = Zeroizing::new([0u8; 32]);
            hk.expand(info.as_bytes(), &mut *k).expect("valid length");
            k
        };
        let a2b = derive("wormdrive/v1/pair/a2b");
        let b2a = derive("wormdrive/v1/pair/b2a");
        let exporter = derive("wormdrive/v1/pair/exporter");
        let (send, recv) = if inviter { (a2b, b2a) } else { (b2a, a2b) };
        Channel { send, recv, sent: 0, received: 0, exporter }
    }

    fn nonce(n: u64) -> Nonce {
        let mut b = [0u8; 12];
        b[4..].copy_from_slice(&n.to_be_bytes());
        *Nonce::from_slice(&b)
    }

    fn write(&mut self, s: &mut impl Write, msg: &Msg) -> Result<(), PairError> {
        let plain = Zeroizing::new(postcard::to_stdvec(msg).expect("serializing can't fail"));
        let ct = ChaCha20Poly1305::new((&*self.send).into())
            .encrypt(&Channel::nonce(self.sent), Payload { msg: &plain, aad: b"wormdrive/v1/pair" })
            .expect("encryption can't fail");
        self.sent += 1;
        write_frame(s, &ct)
    }

    fn read(&mut self, s: &mut impl Read) -> Result<Msg, PairError> {
        let ct = read_frame(s)?;
        let plain = Zeroizing::new(
            ChaCha20Poly1305::new((&*self.recv).into())
                .decrypt(&Channel::nonce(self.received), Payload { msg: &ct, aad: b"wormdrive/v1/pair" })
                .map_err(|_| PairError::WrongCode)?,
        );
        self.received += 1;
        postcard::from_bytes(&plain).map_err(|e| PairError::Protocol(e.to_string()))
    }

    fn proof_msg(&self, role: &str, id: &Identity) -> Zeroizing<Vec<u8>> {
        // (With room for all of it: growing would leave copies behind.)
        let mut m = Zeroizing::new(Vec::with_capacity(160));
        m.extend_from_slice(b"wormdrive/v1/pair-proof/");
        m.extend_from_slice(role.as_bytes());
        m.extend_from_slice(&*self.exporter);
        m.extend_from_slice(&id.device.0);
        m.extend_from_slice(&id.keys.fingerprint());
        m
    }
}

/// Everything sent in the clear.
fn transcript(b_x: &[u8; 32], b_kem: &[u8], a_x: &[u8; 32], kem_ct: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"wormdrive/v2/pair-transcript");
    for p in [b_x, b_kem, a_x, kem_ct] {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// A one-time X25519 key: `(secret, public)`.
fn x25519_keygen() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut sk = Zeroizing::new([0u8; 32]);
    random(&mut *sk);
    let pk = MontgomeryPoint::mul_base_clamped(*sk).0;
    (sk, pk)
}

fn x25519(sk: &[u8; 32], pk: [u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(MontgomeryPoint(pk).mul_clamped(*sk).0)
}

fn write_frame(s: &mut impl Write, body: &[u8]) -> Result<(), PairError> {
    s.write_all(&(body.len() as u32).to_le_bytes())?;
    s.write_all(body)?;
    s.flush()?;
    Ok(())
}

fn read_frame(s: &mut impl Read) -> Result<Vec<u8>, PairError> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_MSG {
        return Err(PairError::Protocol(format!("message of {len} bytes")));
    }
    let mut b = vec![0u8; len];
    s.read_exact(&mut b)?;
    Ok(b)
}

/// What the inviter decides once it knows who's joining: the grant, or a reason
/// to refuse.
pub struct Offer {
    pub name: String,
    pub folders: Vec<FolderGrant>,
    pub peers: Vec<PeerInfo>,
}

/// The inviter's side of one pairing attempt on `stream`.
///
/// `decide` runs after the joiner has proved it knows the code and holds its device
/// key; it commits the membership on our side and returns the offer. Returns the
/// joiner once it confirmed. [`PairError::WrongCode`] and [`PairError::Version`] mean
/// the other end never got that far, and the code can still be used.
pub fn invite<S: Read + Write>(
    stream: &mut S,
    code: &Code,
    me: &DeviceKey,
    decide: impl FnOnce(&Joiner) -> Result<Offer, String>,
) -> Result<Joiner, PairError> {
    let hello = read_frame(stream).map_err(|_| PairError::WrongCode)?;
    let hello: Hello = postcard::from_bytes(&hello).map_err(|_| PairError::WrongCode)?;
    if hello.version != PAIR_VERSION {
        let _ = write_frame(stream, &postcard::to_stdvec(&Reply::Version(PAIR_VERSION)).expect("ser"));
        return Err(PairError::Version(hello.version));
    }
    let (sk, pk) = x25519_keygen();
    let (kem_ct, kem_shared) = pq::encapsulate(&hello.kem).map_err(|_| PairError::WrongCode)?;
    let t = transcript(&hello.x25519, &hello.kem, &pk, &kem_ct);
    let reply = Reply::Keys { x25519: pk, kem: kem_ct };
    write_frame(stream, &postcard::to_stdvec(&reply).expect("ser")).map_err(|_| PairError::WrongCode)?;
    let mut ch = Channel::new(code, &x25519(&sk, hello.x25519), &kem_shared, &t, true);

    let Msg::Join { identity, name, port, blind, proof } = ch.read(stream).map_err(|_| PairError::WrongCode)? else {
        return Err(PairError::Protocol("expected Join".into()));
    };
    if !pq::well_formed(&identity.keys)
        || !verify_hybrid(&identity.device, &identity.keys, &ch.proof_msg("joiner", &identity), &proof)
    {
        return Err(PairError::Protocol("the joiner's proof didn't verify".into()));
    }
    let joiner = Joiner { device: identity.device, identity, name, port, blind };
    let offer = match decide(&joiner) {
        Ok(o) => o,
        Err(reason) => {
            ch.write(stream, &Msg::Refuse { reason: reason.clone() })?;
            return Err(PairError::Refused(reason));
        }
    };
    let identity = me.identity();
    let my_proof = me.sign_hybrid(&ch.proof_msg("inviter", &identity));
    ch.write(
        stream,
        &Msg::Grant { identity, name: offer.name, proof: my_proof, folders: offer.folders, peers: offer.peers },
    )?;
    match ch.read(stream)? {
        Msg::Done => Ok(joiner),
        _ => Err(PairError::Protocol("expected Done".into())),
    }
}

/// The joiner's side: returns what the inviter granted. `accept` sees the grant
/// before we confirm (to store it); an error from it is reported as a refusal.
pub fn join<S: Read + Write>(
    stream: &mut S,
    code: &Code,
    me: &DeviceKey,
    name: &str,
    port: u16,
    blind: bool,
    accept: impl FnOnce(&Grant) -> Result<(), String>,
) -> Result<Grant, PairError> {
    let (sk, pk) = x25519_keygen();
    let kem = EphemeralKem::generate();
    let hello = Hello { version: PAIR_VERSION, x25519: pk, kem: kem.public.clone() };
    write_frame(stream, &postcard::to_stdvec(&hello).expect("ser"))?;
    let reply: Reply = postcard::from_bytes(&read_frame(stream)?).map_err(|e| PairError::Protocol(e.to_string()))?;
    let (a_x, kem_ct) = match reply {
        Reply::Keys { x25519, kem } => (x25519, kem),
        Reply::Version(v) => return Err(PairError::Version(v)),
    };
    let kem_shared = kem.decapsulate(&kem_ct).map_err(|_| PairError::Protocol("bad ML-KEM ciphertext".into()))?;
    let t = transcript(&pk, &kem.public, &a_x, &kem_ct);
    let mut ch = Channel::new(code, &x25519(&sk, a_x), &kem_shared, &t, false);
    let identity = me.identity();
    let proof = me.sign_hybrid(&ch.proof_msg("joiner", &identity));
    ch.write(stream, &Msg::Join { identity, name: name.to_string(), port, blind, proof })?;
    // A wrong code shows up here: the inviter's reply doesn't decrypt (or the
    // inviter hung up).
    let msg = match ch.read(stream) {
        Err(PairError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(PairError::WrongCode),
        other => other?,
    };
    match msg {
        Msg::Grant { identity, name, proof, folders, peers } => {
            if !verify_hybrid(&identity.device, &identity.keys, &ch.proof_msg("inviter", &identity), &proof) {
                return Err(PairError::Protocol("the inviter's proof didn't verify".into()));
            }
            let grant = Grant { inviter: identity.device, inviter_name: name, folders, peers };
            accept(&grant).map_err(PairError::Refused)?;
            ch.write(stream, &Msg::Done)?;
            Ok(grant)
        }
        Msg::Refuse { reason } => Err(PairError::Refused(reason)),
        _ => Err(PairError::Protocol("expected Grant".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    fn offer(n: &str) -> Offer {
        Offer {
            name: n.into(),
            folders: vec![FolderGrant {
                id: FolderId([1; 16]),
                root: RootId { device: DeviceId([2; 32]), keys: [4; 32] },
                path: "~/code".into(),
                git: None,
                keys: vec![(0, [7; 32].into())],
                members: Vec::new(),
                removals: Vec::new(),
            }],
            peers: vec![PeerInfo { device: DeviceId([3; 32]), name: "c".into(), addrs: vec!["10.0.0.3:7464".into()] }],
        }
    }

    fn run(a_code: &Code, b_code: &Code) -> (Result<Joiner, PairError>, Result<Grant, PairError>) {
        let (mut sa, mut sb) = UnixStream::pair().unwrap();
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        let ac = a_code.clone();
        let t = std::thread::spawn(move || {
            let r = invite(&mut sa, &ac, &a, |_| Ok(offer("a")));
            drop(sa);
            r
        });
        let rb = join(&mut sb, b_code, &b, "b", 7464, false, |_| Ok(()));
        drop(sb);
        (t.join().unwrap(), rb)
    }

    #[test]
    fn pairs_with_the_right_code() {
        let code = Code::new(vec!["192.168.1.2:7464".into(), "100.64.0.2:7464".into()]);
        let entered = Code::parse(&code.display()).unwrap();
        assert_eq!(entered, code);
        let (ra, rb) = run(&code, &entered);
        let j = ra.unwrap();
        assert_eq!(j.name, "b");
        assert_eq!(j.port, 7464);
        let g = rb.unwrap();
        assert_eq!(g.inviter_name, "a");
        assert_eq!(g.folders[0].keys, vec![(0, [7; 32].into())]);
        assert_eq!(g.peers[0].name, "c");
    }

    #[test]
    fn wrong_code_fails_on_both_sides() {
        let (ra, rb) = run(&Code::new(Vec::new()), &Code::new(Vec::new()));
        assert!(matches!(ra, Err(PairError::WrongCode)), "{ra:?}");
        assert!(matches!(rb, Err(PairError::WrongCode)), "{rb:?}");
    }

    #[test]
    fn codes_parse() {
        let code = Code::new(Vec::new());
        assert_eq!(Code::parse(&format!(" {} ", code.display().to_uppercase())).unwrap(), code);
        for bad in ["", "7-sugar-oven-glimpse", "00ff", "@10.0.0.1:7464"] {
            assert!(Code::parse(bad).is_err(), "{bad}");
        }
    }
}
