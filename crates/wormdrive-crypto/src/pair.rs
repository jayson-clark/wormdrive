//! Pairing a new device (docs/06, "Pairing a new device").
//!
//! The inviting device (A) shows a short code: `7-cobalt-walrus-ladder`, a
//! nameplate (which pairing session at A) and three words from the 2048-word BIP-39
//! list (33 bits). The new device (B) connects to A over any byte stream, and both
//! run SPAKE2 with the code as the password. Only a device that typed the right code
//! ends up with the same key; anyone else gets exactly one guess, because A gives up
//! on the code after a failed attempt. Everything after the PAKE travels encrypted
//! under keys derived from it, and each side proves it holds its device key by
//! signing the session transcript.
//!
//! ```text
//! B → A   Hello { version, nameplate, SPAKE2 msg }          (clear)
//! A → B   Reply { SPAKE2 msg }                              (clear)
//! B → A   Join  { device, name, port, blind, proof }        (sealed b→a)
//! A → B   Grant { device, name, proof, folders, peers }     (sealed a→b)
//!         or Refuse { reason }
//! B → A   Done                                              (sealed b→a)
//! ```
//!
//! The copy-paste/QR variant uses a 128-bit random secret instead of the words, so
//! it doesn't depend on the one-guess rule for its strength.
//!
//! A joiner that says it's `blind` (a blind peer, docs/05) is added as one and gets
//! no keys: only the folder ids and membership lists.

use std::io::{Read, Write};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use wormdrive_core::{DeviceId, FolderId, MemberEntry, Removal};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{DeviceKey, random, verify};

/// 2 (M5): blind joiners, removals in grants.
pub const PAIR_VERSION: u16 = 2;
/// A code is good for this long (docs/06).
pub const CODE_TTL_SECS: u64 = 600;
const MAX_MSG: usize = 4 * 1024 * 1024;
const ID_A: &[u8] = b"wormdrive/v1/pair/inviter";
const ID_B: &[u8] = b"wormdrive/v1/pair/joiner";

#[derive(Debug, thiserror::Error)]
pub enum PairError {
    #[error("connection: {0}")]
    Io(#[from] std::io::Error),
    #[error("the code didn't match (wrong code, or someone else tried it first)")]
    WrongCode,
    #[error("that code is for another pairing session (nameplate {0})")]
    WrongNameplate(u16),
    #[error("the other device speaks pairing version {0}; update wormdrive on both")]
    Version(u16),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("refused: {0}")]
    Refused(String),
    #[error("not a pairing code: {0}")]
    BadCode(String),
    /// The connection closed or sent garbage before trying a code (a port scan, a
    /// health check): the code isn't used up.
    #[error("not a pairing attempt")]
    NoAttempt,
}

/// What the joiner types: `<nameplate>-<word>-<word>-<word>`, or a
/// `wd1:<secret>@<addr>,<addr>` token.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Code {
    pub nameplate: u16,
    secret: Vec<u8>,
    #[zeroize(skip)]
    words: bool,
    /// Where to reach the inviter (tokens carry them; short codes don't).
    #[zeroize(skip)]
    pub addrs: Vec<String>,
}

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Code({}-…)", self.nameplate)
    }
}

fn wordlist() -> &'static [&'static str; 2048] {
    bip39::Language::English.word_list()
}

impl Code {
    /// A new short code: three random words (33 bits) and `nameplate`.
    pub fn new_words(nameplate: u16) -> Code {
        let mut idx = Vec::new();
        for _ in 0..3 {
            let mut b = [0u8; 2];
            random(&mut b);
            let i = u16::from_le_bytes(b) & 0x7ff;
            idx.extend_from_slice(&i.to_le_bytes());
        }
        Code { nameplate, secret: idx, words: true, addrs: Vec::new() }
    }

    /// A new token: 128 random bits, plus where to reach us.
    pub fn new_token(nameplate: u16, addrs: Vec<String>) -> Code {
        let mut s = vec![0u8; 16];
        random(&mut s);
        Code { nameplate, secret: s, words: false, addrs }
    }

    pub fn is_token(&self) -> bool {
        !self.words
    }

    /// The text to show or type.
    pub fn display(&self) -> String {
        if self.words {
            let w: Vec<&str> =
                self.secret.chunks(2).map(|c| wordlist()[u16::from_le_bytes([c[0], c[1]]) as usize & 0x7ff]).collect();
            format!("{}-{}", self.nameplate, w.join("-"))
        } else {
            let mut s = format!("wd1:{}:{}", self.nameplate, wormdrive_core::ids::hex(&self.secret));
            if !self.addrs.is_empty() {
                s.push('@');
                s.push_str(&self.addrs.join(","));
            }
            s
        }
    }

    /// Parse what the user typed. Words may be separated by `-` or spaces, in any
    /// case, and abbreviated to their first four letters (unique in the list).
    pub fn parse(s: &str) -> Result<Code, PairError> {
        let s = s.trim();
        let bad = || PairError::BadCode(s.to_string());
        if let Some(rest) = s.strip_prefix("wd1:") {
            let (main, addrs) = match rest.split_once('@') {
                Some((m, a)) => (m, a.split(',').map(str::trim).filter(|a| !a.is_empty()).map(String::from).collect()),
                None => (rest, Vec::new()),
            };
            let (np, hex) = main.split_once(':').ok_or_else(bad)?;
            let nameplate = np.parse().map_err(|_| bad())?;
            let secret = wormdrive_core::ids::parse_hex::<16>(hex).map_err(|_| bad())?.to_vec();
            return Ok(Code { nameplate, secret, words: false, addrs });
        }
        let lower = s.to_lowercase();
        let parts: Vec<&str> = lower.split(|c: char| c == '-' || c.is_whitespace()).filter(|p| !p.is_empty()).collect();
        if parts.len() != 4 {
            return Err(bad());
        }
        let nameplate: u16 = parts[0].parse().map_err(|_| bad())?;
        let mut secret = Vec::new();
        for w in &parts[1..] {
            let i = find_word(w).ok_or_else(|| PairError::BadCode(format!("{s}: unknown word {w:?}")))?;
            secret.extend_from_slice(&i.to_le_bytes());
        }
        Ok(Code { nameplate, secret, words: true, addrs: Vec::new() })
    }

    fn password(&self) -> Zeroizing<Vec<u8>> {
        let mut p = Zeroizing::new(b"wormdrive/v1/pair-code".to_vec());
        p.extend_from_slice(&self.nameplate.to_be_bytes());
        p.push(self.words as u8);
        p.extend_from_slice(&self.secret);
        p
    }
}

fn find_word(w: &str) -> Option<u16> {
    let list = wordlist();
    if let Some(i) = list.iter().position(|x| *x == w) {
        return Some(i as u16);
    }
    if w.len() >= 4 {
        let m: Vec<usize> = (0..list.len()).filter(|i| list[*i].starts_with(w)).collect();
        if m.len() == 1 {
            return Some(m[0] as u16);
        }
    }
    None
}

/// One folder the inviter shares with the joiner.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FolderGrant {
    #[zeroize(skip)]
    pub id: FolderId,
    #[zeroize(skip)]
    pub root: DeviceId,
    /// The folder's path on the inviter, with the home directory as `~`.
    #[zeroize(skip)]
    pub path: String,
    #[zeroize(skip)]
    pub git: Option<String>,
    /// `(epoch, key)`. Empty for a blind joiner.
    pub keys: Vec<(u32, [u8; 32])>,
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

/// The joiner, as the inviter sees it after the PAKE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joiner {
    pub device: DeviceId,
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
    nameplate: u16,
    pake: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Pake(Vec<u8>),
    Error(String),
}

#[derive(Serialize, Deserialize)]
enum Msg {
    Join { device: DeviceId, name: String, port: u16, blind: bool, proof: Vec<u8> },
    Grant { device: DeviceId, name: String, proof: Vec<u8>, folders: Vec<FolderGrant>, peers: Vec<PeerInfo> },
    Refuse { reason: String },
    Done,
}

/// The encrypted channel after the PAKE: one key per direction, counter nonces.
struct Channel {
    send: Zeroizing<[u8; 32]>,
    recv: Zeroizing<[u8; 32]>,
    sent: u64,
    received: u64,
    /// Binds signatures to this session.
    exporter: [u8; 32],
}

impl Channel {
    fn new(key: &[u8], transcript: &[u8; 32], inviter: bool) -> Channel {
        let hk = hkdf::Hkdf::<Sha256>::new(Some(transcript), key);
        let derive = |info: &str| {
            let mut k = Zeroizing::new([0u8; 32]);
            hk.expand(info.as_bytes(), &mut *k).expect("valid length");
            k
        };
        let a2b = derive("wormdrive/v1/pair/a2b");
        let b2a = derive("wormdrive/v1/pair/b2a");
        let exporter = *derive("wormdrive/v1/pair/exporter");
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

    fn proof_msg(&self, role: &str, device: &DeviceId) -> Vec<u8> {
        let mut m = format!("wormdrive/v1/pair-proof/{role}").into_bytes();
        m.extend_from_slice(&self.exporter);
        m.extend_from_slice(&device.0);
        m
    }
}

fn transcript(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"wormdrive/v1/pair-transcript");
    h.update((a.len() as u32).to_be_bytes());
    h.update(a);
    h.update(b);
    h.finalize().into()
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
/// joiner once it confirmed. [`PairError::WrongNameplate`] means the connection was
/// for another session and didn't use up the code; any other error does.
pub fn invite<S: Read + Write>(
    stream: &mut S,
    code: &Code,
    me: &DeviceKey,
    decide: impl FnOnce(&Joiner) -> Result<Offer, String>,
) -> Result<Joiner, PairError> {
    let hello: Hello = match read_frame(stream) {
        Ok(b) => postcard::from_bytes(&b).map_err(|_| PairError::NoAttempt)?,
        Err(_) => return Err(PairError::NoAttempt),
    };
    if hello.version != PAIR_VERSION {
        let _ = write_frame(stream, &postcard::to_stdvec(&Reply::Error("version".into())).expect("ser"));
        return Err(PairError::Version(hello.version));
    }
    if hello.nameplate != code.nameplate {
        let _ = write_frame(stream, &postcard::to_stdvec(&Reply::Error("nameplate".into())).expect("ser"));
        return Err(PairError::WrongNameplate(hello.nameplate));
    }
    let (state, msg_a) =
        Spake2::<Ed25519Group>::start_a(&Password::new(&*code.password()), &Identity::new(ID_A), &Identity::new(ID_B));
    write_frame(stream, &postcard::to_stdvec(&Reply::Pake(msg_a.clone())).expect("ser"))?;
    let key = Zeroizing::new(state.finish(&hello.pake).map_err(|_| PairError::WrongCode)?);
    let mut ch = Channel::new(&key, &transcript(&msg_a, &hello.pake), true);

    let Msg::Join { device, name, port, blind, proof } = ch.read(stream)? else {
        return Err(PairError::Protocol("expected Join".into()));
    };
    if !verify(&device, &ch.proof_msg("joiner", &device), &proof) {
        return Err(PairError::Protocol("the joiner's proof didn't verify".into()));
    }
    let joiner = Joiner { device, name, port, blind };
    let offer = match decide(&joiner) {
        Ok(o) => o,
        Err(reason) => {
            ch.write(stream, &Msg::Refuse { reason: reason.clone() })?;
            return Err(PairError::Refused(reason));
        }
    };
    let my_proof = me.sign(&ch.proof_msg("inviter", &me.id())).to_vec();
    ch.write(
        stream,
        &Msg::Grant { device: me.id(), name: offer.name, proof: my_proof, folders: offer.folders, peers: offer.peers },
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
    let (state, msg_b) =
        Spake2::<Ed25519Group>::start_b(&Password::new(&*code.password()), &Identity::new(ID_A), &Identity::new(ID_B));
    let hello = Hello { version: PAIR_VERSION, nameplate: code.nameplate, pake: msg_b.clone() };
    write_frame(stream, &postcard::to_stdvec(&hello).expect("ser"))?;
    let reply: Reply = postcard::from_bytes(&read_frame(stream)?).map_err(|e| PairError::Protocol(e.to_string()))?;
    let msg_a = match reply {
        Reply::Pake(m) => m,
        Reply::Error(e) if e == "nameplate" => return Err(PairError::WrongNameplate(code.nameplate)),
        Reply::Error(e) => return Err(PairError::Protocol(e)),
    };
    let key = Zeroizing::new(state.finish(&msg_a).map_err(|_| PairError::WrongCode)?);
    let mut ch = Channel::new(&key, &transcript(&msg_a, &msg_b), false);
    let proof = me.sign(&ch.proof_msg("joiner", &me.id())).to_vec();
    ch.write(stream, &Msg::Join { device: me.id(), name: name.to_string(), port, blind, proof })?;
    // A wrong code shows up here: the inviter's reply doesn't decrypt (or the
    // inviter hung up).
    let msg = match ch.read(stream) {
        Err(PairError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(PairError::WrongCode),
        other => other?,
    };
    match msg {
        Msg::Grant { device, name, proof, folders, peers } => {
            if !verify(&device, &ch.proof_msg("inviter", &device), &proof) {
                return Err(PairError::Protocol("the inviter's proof didn't verify".into()));
            }
            let grant = Grant { inviter: device, inviter_name: name, folders, peers };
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
                root: DeviceId([2; 32]),
                path: "~/code".into(),
                git: None,
                keys: vec![(0, [7; 32])],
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
        let code = Code::new_words(7);
        let typed = Code::parse(&code.display().to_uppercase().replace('-', " ")).unwrap();
        let (ra, rb) = run(&code, &typed);
        let j = ra.unwrap();
        assert_eq!(j.name, "b");
        assert_eq!(j.port, 7464);
        let g = rb.unwrap();
        assert_eq!(g.inviter_name, "a");
        assert_eq!(g.folders[0].keys, vec![(0, [7; 32])]);
        assert_eq!(g.peers[0].name, "c");
    }

    #[test]
    fn token_pairs() {
        let code = Code::new_token(3, vec!["192.168.1.2:7464".into(), "host.ts.net:7464".into()]);
        let parsed = Code::parse(&code.display()).unwrap();
        assert_eq!(parsed.addrs, code.addrs);
        let (ra, rb) = run(&code, &parsed);
        assert!(ra.is_ok() && rb.is_ok());
    }

    #[test]
    fn wrong_code_fails_on_both_sides() {
        let code = Code::new_words(7);
        let mut wrong = Code::new_words(7);
        while wrong == code {
            wrong = Code::new_words(7);
        }
        let (ra, rb) = run(&code, &wrong);
        assert!(matches!(ra, Err(PairError::WrongCode)), "{ra:?}");
        assert!(matches!(rb, Err(PairError::WrongCode)), "{rb:?}");
        // Wrong nameplate: refused before any guess is used.
        let mut other = code.clone();
        other.nameplate = 8;
        let (ra, rb) = run(&code, &other);
        assert!(matches!(ra, Err(PairError::WrongNameplate(8))));
        assert!(matches!(rb, Err(PairError::WrongNameplate(8))));
    }

    #[test]
    fn codes_parse() {
        let c = Code::new_words(12);
        let shown = c.display();
        assert_eq!(shown.split('-').count(), 4);
        assert_eq!(Code::parse(&shown).unwrap(), c);
        // First four letters are enough.
        let abbrev: Vec<String> = shown
            .split('-')
            .enumerate()
            .map(|(i, w)| if i == 0 { w.into() } else { w.chars().take(4).collect() })
            .collect();
        assert_eq!(Code::parse(&abbrev.join("-")).unwrap(), c);
        assert!(Code::parse("7-cobalt-walrus").is_err());
        assert!(Code::parse("7-cobalt-walrus-notaword").is_err());
        assert!(Code::parse("x-cobalt-walrus-ladder").is_err());
        assert!(Code::parse("wd1:3:zz").is_err());
    }
}
