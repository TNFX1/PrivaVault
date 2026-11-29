//! Vault format v3 (PrivaVault 2.6).
//!
//! ```text
//! preamble   30  ("PRIVAVLT" ‖ 3 ‖ ecc_flag) × 3 — never error-coded; read by majority per byte
//! ---- the rest is Reed-Solomon coded on disk when ecc_flag = 1 (see `ecc`) ----
//! fixed      16  0 cipher = 1 (AES-256-GCM STREAM-BE32) | 1 log2(chunk size) 12..=24 |
//!                2..9 STREAM nonce prefix | 9 zero | 10 flags (bit 0: compression) | 11..16 zero
//! slots       …  1..=8 × (type u8 ‖ body length u16 BE ‖ body), then a 0 byte
//!                type 1 (password), 81 bytes: kdf id 1 ‖ log2 N ‖ r ‖ p ‖ keyfile flag ‖ salt 16 ‖
//!                nonce 12 ‖ AES-256-GCM(slot key, file key) 48           (aad = preamble[..10] ‖ fixed)
//!                type 2 (recipient, X25519 as in age), 92 bytes: ephemeral public key 32 ‖ nonce 12 ‖
//!                AES-256-GCM(HKDF(shared, salt = eph ‖ recipient, "PrivaVault v3 x25519"), file key) 48
//! check      16  HMAC-SHA256(K_check, preamble[..10] ‖ fixed)[..16]
//! chunks      …  AES-256-GCM STREAM over `file data ‖ manifest JSON ‖ manifest length u64 BE`,
//!                aad = preamble[..10] ‖ fixed
//! ```
//!
//! The file key is random. `K_payload` and `K_check` come from it by HKDF; each slot wraps it under a
//! key derived from the password (scrypt) and, if the slot says so, a keyfile digest (HKDF salt). The
//! slots are outside the chunks' AAD, so changing the password rewrites only the header.
//!
//! The plaintext length is not stored: it follows from the file length and the chunk size (every
//! chunk but the last is full), and STREAM's last-chunk flag catches truncation. The manifest comes
//! last so files can be compressed in one pass; each entry records its stored size and codec.

use crate::ecc::{EccReader, EccWriter};
use crate::error::{Error, IoContext, Result};
use crate::fsutil::AtomicFile;
use crate::kdf::{Key, ScryptParams, Strength};
use crate::keyfile::Credentials;
use crate::parts::VaultFile;
use crate::paths::sanitize_entry;
use crate::recipient::PublicKey;
use crate::v2::{EntryKind, ManifestEntry};
use crate::{EntryInfo, Job, Phase};
use aead::stream::{NewStream, StreamBE32, StreamPrimitive};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const VERSION: u8 = 3;
const PREAMBLE_LEN: u64 = 30;
const FIXED_LEN: usize = 16;
const CHECK_LEN: usize = 16;
const TAG_LEN: u64 = 16;
const CIPHER: u8 = 1;
const KDF_SCRYPT: u8 = 1;
const SLOT_PASSWORD: u8 = 1;
const SLOT_PASSWORD_LEN: usize = 81;
const SLOT_RECIPIENT: u8 = 2;
const SLOT_RECIPIENT_LEN: usize = 92;
const MAX_SLOTS: u8 = 8;
const MAX_SLOT_LEN: usize = 4096;
const FLAG_COMPRESS: u8 = 1;
const CHUNK_LOG2: u8 = 16;
const TRAILER: u64 = 8;
const MAX_MANIFEST_LEN: u64 = 64 * 1024 * 1024;
/// Files are compressed only if their first MiB shrinks by at least 3 %.
const SAMPLE: usize = 1 << 20;

/// Choices made when a vault is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockOptions {
    pub kdf: ScryptParams,
    pub compress: bool,
    pub ecc: bool,
    /// People (public keys) who can open the vault with their own key.
    pub recipients: Vec<PublicKey>,
}

impl Default for LockOptions {
    fn default() -> Self {
        LockOptions { kdf: Strength::Standard.params(), compress: true, ecc: false, recipients: Vec::new() }
    }
}

/// Which ways into a vault exist, readable without a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct SlotInfo {
    pub password: bool,
    pub keyfile: bool,
    pub recipients: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Codec {
    None,
    Deflate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry3 {
    #[serde(flatten)]
    base: ManifestEntry,
    stored_size: u64,
    codec: Codec,
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest3 {
    version: u32,
    entries: Vec<Entry3>,
    /// Public keys the vault was locked for, so editing it can lock it for them again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    recipients: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Preamble, keys, slots
// ---------------------------------------------------------------------------------------------

fn preamble(ecc: bool) -> [u8; PREAMBLE_LEN as usize] {
    let mut p = [0u8; PREAMBLE_LEN as usize];
    for copy in p.chunks_mut(10) {
        copy[..8].copy_from_slice(crate::v2::MAGIC);
        copy[8] = VERSION;
        copy[9] = ecc as u8;
    }
    p
}

/// The 10 preamble bytes by majority of the three copies, or `None` if this is not a v3 preamble.
pub(crate) fn parse_preamble(p: &[u8]) -> Option<[u8; 10]> {
    if p.len() < PREAMBLE_LEN as usize {
        return None;
    }
    let mut out = [0u8; 10];
    for (i, b) in out.iter_mut().enumerate() {
        let (a, x, c) = (p[i], p[10 + i], p[20 + i]);
        *b = if a == x || a == c { a } else { x };
    }
    (&out[..8] == crate::v2::MAGIC && out[8] == VERSION && out[9] <= 1).then_some(out)
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| Error::InvalidParams("OS random generator failed"))?;
    Ok(b)
}

fn hkdf32(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Key {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<Sha256>::new(salt, ikm).expand(info, out.as_mut()).expect("32 bytes is a valid HKDF length");
    out
}

fn check_tag(file_key: &Key, aad: &[u8]) -> [u8; CHECK_LEN] {
    let k = hkdf32(file_key.as_ref(), None, b"PrivaVault v3 key check");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(k.as_ref()).expect("HMAC accepts any key length");
    mac.update(aad);
    mac.finalize().into_bytes()[..CHECK_LEN].try_into().unwrap()
}

fn new_stream(file_key: &Key, nonce: &[u8; 7]) -> StreamBE32<Aes256Gcm> {
    let k = hkdf32(file_key.as_ref(), None, b"PrivaVault v3 payload");
    StreamBE32::from_aead(Aes256Gcm::new_from_slice(k.as_ref()).expect("32-byte key"), nonce.into())
}

#[derive(Debug, Clone)]
struct PasswordSlot {
    kdf: ScryptParams,
    keyfile: bool,
    salt: [u8; 16],
    nonce: [u8; 12],
    wrapped: [u8; 48],
}

impl PasswordSlot {
    fn encode(&self) -> [u8; SLOT_PASSWORD_LEN] {
        let mut b = [0u8; SLOT_PASSWORD_LEN];
        b[0] = KDF_SCRYPT;
        b[1] = self.kdf.log_n;
        b[2] = self.kdf.r as u8;
        b[3] = self.kdf.p as u8;
        b[4] = self.keyfile as u8;
        b[5..21].copy_from_slice(&self.salt);
        b[21..33].copy_from_slice(&self.nonce);
        b[33..81].copy_from_slice(&self.wrapped);
        b
    }

    fn parse(b: &[u8]) -> Result<PasswordSlot> {
        if b.len() != SLOT_PASSWORD_LEN || b[0] != KDF_SCRYPT || b[4] > 1 {
            return Err(Error::Unsupported("unknown password slot"));
        }
        let kdf = ScryptParams { log_n: b[1], r: b[2] as u32, p: b[3] as u32 };
        kdf.validate()?;
        Ok(PasswordSlot {
            kdf,
            keyfile: b[4] == 1,
            salt: b[5..21].try_into().unwrap(),
            nonce: b[21..33].try_into().unwrap(),
            wrapped: b[33..81].try_into().unwrap(),
        })
    }

    fn slot_key(kdf: ScryptParams, salt: &[u8; 16], creds: &Credentials, keyfile: bool) -> Result<Key> {
        let master = kdf.derive(&creds.password, salt)?;
        let kf = if keyfile { creds.keyfile.as_ref().map(|k| &k[..]) } else { None };
        Ok(hkdf32(master.as_ref(), kf, b"PrivaVault v3 slot"))
    }

    fn create(file_key: &Key, creds: &Credentials, kdf: ScryptParams, aad: &[u8]) -> Result<PasswordSlot> {
        if creds.password.is_empty() {
            return Err(Error::InvalidParams("empty password"));
        }
        kdf.validate()?;
        let keyfile = creds.keyfile.is_some();
        let salt = random()?;
        let nonce = random()?;
        let key = Self::slot_key(kdf, &salt, creds, keyfile)?;
        let ct = Aes256Gcm::new_from_slice(key.as_ref())
            .expect("32-byte key")
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: file_key.as_ref(), aad })
            .map_err(|_| Error::InvalidParams("encryption failed"))?;
        Ok(PasswordSlot { kdf, keyfile, salt, nonce, wrapped: ct.try_into().expect("32 + 16 bytes") })
    }

    fn unwrap(&self, creds: &Credentials, aad: &[u8]) -> Result<Key> {
        if self.keyfile && creds.keyfile.is_none() {
            return Err(Error::WrongPassword);
        }
        let key = Self::slot_key(self.kdf, &self.salt, creds, self.keyfile)?;
        let pt = Zeroizing::new(
            Aes256Gcm::new_from_slice(key.as_ref())
                .expect("32-byte key")
                .decrypt(Nonce::from_slice(&self.nonce), Payload { msg: &self.wrapped, aad })
                .map_err(|_| Error::WrongPassword)?,
        );
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&pt);
        Ok(k)
    }
}

fn recipient_slot(file_key: &Key, to: &PublicKey, aad: &[u8]) -> Result<Vec<u8>> {
    use x25519_dalek::{PublicKey as XPublic, StaticSecret};
    let eph = StaticSecret::from(random::<32>()?);
    let eph_pub = XPublic::from(&eph);
    let shared = eph.diffie_hellman(&XPublic::from(to.0));
    if !shared.was_contributory() {
        return Err(Error::InvalidParams("not a PrivaVault public key"));
    }
    let mut salt = eph_pub.to_bytes().to_vec();
    salt.extend_from_slice(&to.0);
    let wrap = hkdf32(shared.as_bytes(), Some(&salt), b"PrivaVault v3 x25519");
    let nonce: [u8; 12] = random()?;
    let ct = Aes256Gcm::new_from_slice(wrap.as_ref())
        .expect("32-byte key")
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: file_key.as_ref(), aad })
        .map_err(|_| Error::InvalidParams("encryption failed"))?;
    let mut b = eph_pub.to_bytes().to_vec();
    b.extend_from_slice(&nonce);
    b.extend_from_slice(&ct);
    Ok(b)
}

/// The file key from a recipient slot, if `identity` is the key it was made for.
fn open_recipient_slot(body: &[u8], identity: &Key, aad: &[u8]) -> Option<Key> {
    use x25519_dalek::{PublicKey as XPublic, StaticSecret};
    if body.len() != SLOT_RECIPIENT_LEN {
        return None;
    }
    let sk = StaticSecret::from(**identity);
    let eph: [u8; 32] = body[..32].try_into().unwrap();
    let shared = sk.diffie_hellman(&XPublic::from(eph));
    if !shared.was_contributory() {
        return None;
    }
    let mut salt = eph.to_vec();
    salt.extend_from_slice(XPublic::from(&sk).as_bytes());
    let wrap = hkdf32(shared.as_bytes(), Some(&salt), b"PrivaVault v3 x25519");
    let pt = Zeroizing::new(
        Aes256Gcm::new_from_slice(wrap.as_ref())
            .expect("32-byte key")
            .decrypt(Nonce::from_slice(&body[32..44]), Payload { msg: &body[44..], aad })
            .ok()?,
    );
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&pt);
    Some(k)
}

// ---------------------------------------------------------------------------------------------
// Body: the bytes after the preamble, error-decoded if needed
// ---------------------------------------------------------------------------------------------

/// `inner` seen from `base` onwards.
struct Sub<R> {
    inner: R,
    base: u64,
}

impl<R: Read> Read for Sub<R> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(b)
    }
}

impl<R: Seek> Seek for Sub<R> {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let p = match to {
            SeekFrom::Start(o) => self.inner.seek(SeekFrom::Start(self.base + o))?,
            other => self.inner.seek(other)?,
        };
        Ok(p.saturating_sub(self.base))
    }
}

enum Body {
    Plain { file: Sub<VaultFile>, len: u64, parts: usize },
    Ecc { file: EccReader<Sub<VaultFile>>, parts: usize },
}

impl Body {
    fn open(mut file: VaultFile) -> Result<(Body, [u8; 10])> {
        let parts = file.part_count();
        let total = file.len();
        let mut pre = [0u8; PREAMBLE_LEN as usize];
        file.seek(SeekFrom::Start(0)).ctx(|| "cannot read vault".into())?;
        file.read_exact(&mut pre).map_err(|_| Error::NotAVault)?;
        let pre10 = parse_preamble(&pre).ok_or(Error::NotAVault)?;
        let sub = Sub { inner: file, base: PREAMBLE_LEN };
        let len = total - PREAMBLE_LEN;
        let body = if pre10[9] == 1 {
            Body::Ecc { file: EccReader::new(sub, len)?, parts }
        } else {
            Body::Plain { file: sub, len, parts }
        };
        Ok((body, pre10))
    }

    fn len(&self) -> u64 {
        match self {
            Body::Plain { len, .. } => *len,
            Body::Ecc { file, .. } => file.logical_len(),
        }
    }

    fn repaired(&self) -> u64 {
        match self {
            Body::Plain { .. } => 0,
            Body::Ecc { file, .. } => file.repaired(),
        }
    }

    fn parts(&self) -> usize {
        match self {
            Body::Plain { parts, .. } | Body::Ecc { parts, .. } => *parts,
        }
    }

    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> Result<()> {
        let r: &mut dyn ReadSeek = match self {
            Body::Plain { file, .. } => file,
            Body::Ecc { file, .. } => file,
        };
        r.seek(SeekFrom::Start(pos)).ctx(|| "cannot read vault".into())?;
        r.read_exact(buf).map_err(|e| match e.into_inner().and_then(|i| i.downcast::<Error>().ok()) {
            Some(err) => *err,
            None => Error::Corrupted("unexpected end of file"),
        })
    }
}

trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// Where the body goes when writing: straight to the file or through the error-correction encoder.
#[allow(clippy::large_enum_variant)] // one per write, short-lived
enum BodyWriter<'a> {
    Plain(&'a mut BufWriter<File>),
    Ecc(EccWriter<&'a mut BufWriter<File>>),
}

impl Write for BodyWriter<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            BodyWriter::Plain(w) => w.write(b),
            BodyWriter::Ecc(w) => w.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            BodyWriter::Plain(w) => w.flush(),
            BodyWriter::Ecc(w) => w.flush(),
        }
    }
}

impl BodyWriter<'_> {
    fn finish(self) -> Result<()> {
        match self {
            BodyWriter::Plain(_) => Ok(()),
            BodyWriter::Ecc(w) => w.finish().map(|_| ()),
        }
    }
}

/// Write the preamble to `out` and return the body writer that follows it.
fn start_body(out: &mut AtomicFile, ecc: bool) -> Result<BodyWriter<'_>> {
    let w = out.writer();
    w.write_all(&preamble(ecc)).ctx(|| "cannot write vault".into())?;
    Ok(if ecc { BodyWriter::Ecc(EccWriter::new(w)) } else { BodyWriter::Plain(w) })
}

// ---------------------------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------------------------

struct Header {
    chunk_log2: u8,
    nonce: [u8; 7],
    flags: u8,
    slots: Vec<(u8, Vec<u8>)>,
    check: [u8; CHECK_LEN],
    /// preamble[..10] ‖ fixed
    aad: Vec<u8>,
    len: u64,
}

fn fixed(chunk_log2: u8, nonce: &[u8; 7], flags: u8) -> [u8; FIXED_LEN] {
    let mut f = [0u8; FIXED_LEN];
    f[0] = CIPHER;
    f[1] = chunk_log2;
    f[2..9].copy_from_slice(nonce);
    f[10] = flags;
    f
}

fn encode_slots(slots: &[(u8, Vec<u8>)], check: &[u8; CHECK_LEN]) -> Vec<u8> {
    let mut b = Vec::new();
    for (t, body) in slots {
        b.push(*t);
        b.extend_from_slice(&(body.len() as u16).to_be_bytes());
        b.extend_from_slice(body);
    }
    b.push(0);
    b.extend_from_slice(check);
    b
}

impl Header {
    fn read(body: &mut Body, pre10: &[u8; 10]) -> Result<Header> {
        let mut f = [0u8; FIXED_LEN];
        body.read_at(0, &mut f)?;
        if f[0] != CIPHER {
            return Err(Error::Unsupported("unknown cipher"));
        }
        if !(12..=24).contains(&f[1]) {
            return Err(Error::Unsupported("chunk size out of range"));
        }
        if f[9] != 0 || f[10] & !FLAG_COMPRESS != 0 || f[11..].iter().any(|&b| b != 0) {
            return Err(Error::Unsupported("reserved header bytes set"));
        }
        let mut pos = FIXED_LEN as u64;
        let mut slots = Vec::new();
        loop {
            let mut t = [0u8; 1];
            body.read_at(pos, &mut t)?;
            if t[0] == 0 {
                pos += 1;
                break;
            }
            if slots.len() == MAX_SLOTS as usize {
                return Err(Error::Corrupted("too many key slots"));
            }
            let mut th = [0u8; 3];
            body.read_at(pos, &mut th)?;
            let len = u16::from_be_bytes([th[1], th[2]]) as usize;
            if len > MAX_SLOT_LEN {
                return Err(Error::Corrupted("key slot too large"));
            }
            let mut b = vec![0u8; len];
            body.read_at(pos + 3, &mut b)?;
            pos += 3 + len as u64;
            slots.push((th[0], b));
        }
        if slots.is_empty() {
            return Err(Error::Corrupted("no key slots"));
        }
        let mut check = [0u8; CHECK_LEN];
        body.read_at(pos, &mut check)?;
        let mut aad = pre10.to_vec();
        aad.extend_from_slice(&f);
        Ok(Header {
            chunk_log2: f[1],
            nonce: f[2..9].try_into().unwrap(),
            flags: f[10],
            slots,
            check,
            aad,
            len: pos + CHECK_LEN as u64,
        })
    }

    fn password_slot(&self) -> Result<Option<PasswordSlot>> {
        self.slots.iter().find(|(t, _)| *t == SLOT_PASSWORD).map(|(_, b)| PasswordSlot::parse(b)).transpose()
    }

    fn recipient_slots(&self) -> impl Iterator<Item = &[u8]> {
        self.slots.iter().filter(|(t, _)| *t == SLOT_RECIPIENT).map(|(_, b)| b.as_slice())
    }

    fn info(&self) -> Result<SlotInfo> {
        let p = self.password_slot()?;
        Ok(SlotInfo {
            password: p.is_some(),
            keyfile: p.is_some_and(|p| p.keyfile),
            recipients: self.recipient_slots().count(),
        })
    }
}

/// Which ways into the v3 vault at `path` exist (password, keyfile, people's keys). No password needed.
pub fn peek_slots(path: &Path) -> Result<SlotInfo> {
    let (mut body, pre10) = Body::open(VaultFile::open(path)?)?;
    Header::read(&mut body, &pre10)?.info()
}

// ---------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------

/// Encrypts the plaintext stream in chunks. The total length is unknown, so one full chunk is
/// always held back until more data shows it was not the last.
struct Sink<'w, 'a> {
    stream: StreamBE32<Aes256Gcm>,
    aad: Vec<u8>,
    chunk: usize,
    index: u32,
    buf: Zeroizing<Vec<u8>>,
    pushed: u64,
    out: &'w mut BodyWriter<'a>,
}

impl Sink<'_, '_> {
    fn seal(&mut self, n: usize, last: bool) -> Result<()> {
        let mut c = Zeroizing::new(self.buf[..n].to_vec());
        self.stream
            .encrypt_in_place(self.index, last, &self.aad, &mut *c)
            .map_err(|_| Error::InvalidParams("encryption failed"))?;
        self.out.write_all(&c).ctx(|| "cannot write vault".into())?;
        self.buf.drain(..n);
        self.index = self.index.checked_add(1).ok_or(Error::Unsupported("vault too large"))?;
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        let n = self.buf.len();
        self.seal(n, true)
    }
}

impl Write for Sink<'_, '_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        self.pushed += data.len() as u64;
        while self.buf.len() > self.chunk {
            self.seal(self.chunk, false).map_err(std::io::Error::other)?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn deflate_all(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // Room for the worst case up front, so no reallocation leaves plaintext-derived copies behind.
    let mut e = flate2::write::DeflateEncoder::new(
        Vec::with_capacity(data.len() + data.len() / 64 + 64),
        flate2::Compression::default(),
    );
    e.write_all(data).ctx(|| "cannot compress".into())?;
    Ok(Zeroizing::new(e.finish().ctx(|| "cannot compress".into())?))
}

/// One file's bytes on their way into the sink: the first MiB decides whether it is compressed.
struct EntryWriter<'s, 'w, 'a> {
    sink: Option<&'s mut Sink<'w, 'a>>,
    enc: Option<flate2::write::DeflateEncoder<&'s mut Sink<'w, 'a>>>,
    compress: bool,
    sample: Option<Zeroizing<Vec<u8>>>,
    codec: Codec,
    raw: u64,
}

impl<'s, 'w, 'a> EntryWriter<'s, 'w, 'a> {
    fn new(sink: &'s mut Sink<'w, 'a>, compress: bool) -> Self {
        EntryWriter {
            sink: Some(sink),
            enc: None,
            compress,
            sample: Some(Zeroizing::new(Vec::new())),
            codec: Codec::None,
            raw: 0,
        }
    }

    fn decide(&mut self, complete: bool) -> std::io::Result<()> {
        let sample = self.sample.take().expect("decided once");
        let sink = self.sink.take().expect("sink present while sampling");
        if !self.compress || sample.is_empty() {
            sink.write_all(&sample)?;
            self.sink = Some(sink);
            return Ok(());
        }
        let packed = deflate_all(&sample).map_err(std::io::Error::other)?;
        if complete {
            if packed.len() < sample.len() {
                self.codec = Codec::Deflate;
                sink.write_all(&packed)?;
            } else {
                sink.write_all(&sample)?;
            }
            self.sink = Some(sink);
        } else if packed.len() * 100 < sample.len() * 97 {
            self.codec = Codec::Deflate;
            let mut e = flate2::write::DeflateEncoder::new(sink, flate2::Compression::default());
            e.write_all(&sample)?;
            self.enc = Some(e);
        } else {
            sink.write_all(&sample)?;
            self.sink = Some(sink);
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(u64, Codec)> {
        if self.sample.is_some() {
            self.decide(true).ctx(|| "cannot write vault".into())?;
        }
        if let Some(e) = self.enc.take() {
            e.finish().ctx(|| "cannot write vault".into())?;
        }
        Ok((self.raw, self.codec))
    }
}

impl Write for EntryWriter<'_, '_, '_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.raw += data.len() as u64;
        if let Some(s) = self.sample.as_mut() {
            s.extend_from_slice(data);
            if s.len() >= SAMPLE {
                self.decide(false)?;
            }
        } else if let Some(e) = self.enc.as_mut() {
            e.write_all(data)?;
        } else {
            self.sink.as_mut().expect("sink present").write_all(data)?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The key slots for a new vault: a password slot when there is a password, one per recipient.
fn make_slots(file_key: &Key, creds: &Credentials, opts: &LockOptions, aad: &[u8]) -> Result<Vec<(u8, Vec<u8>)>> {
    let mut slots = Vec::new();
    if !creds.password.is_empty() {
        slots.push((SLOT_PASSWORD, PasswordSlot::create(file_key, creds, opts.kdf, aad)?.encode().to_vec()));
    }
    for r in &opts.recipients {
        slots.push((SLOT_RECIPIENT, recipient_slot(file_key, r, aad)?));
    }
    if slots.is_empty() {
        return Err(Error::InvalidParams("no way to open the vault"));
    }
    if slots.len() > MAX_SLOTS as usize {
        return Err(Error::InvalidParams("too many people for one vault"));
    }
    Ok(slots)
}

/// Write a new v3 vault with `entries`, asking `emit(i, out, job)` for the raw bytes of each file
/// entry (exactly `entries[i].size` of them). Atomic: `output` is replaced only if all went well.
pub(crate) fn write_vault(
    entries: &[ManifestEntry],
    output: &Path,
    creds: &Credentials,
    opts: &LockOptions,
    job: &Job,
    mut emit: impl FnMut(usize, &mut dyn Write, &Job) -> Result<()>,
) -> Result<PathBuf> {
    let file_key: Key = Zeroizing::new(random()?);
    let nonce: [u8; 7] = random()?;
    let pre = preamble(opts.ecc);
    let fx = fixed(CHUNK_LOG2, &nonce, if opts.compress { FLAG_COMPRESS } else { 0 });
    let mut aad = pre[..10].to_vec();
    aad.extend_from_slice(&fx);
    job.report(Phase::DerivingKey, 0, 0);
    let slots = make_slots(&file_key, creds, opts, &aad)?;
    let check = check_tag(&file_key, &aad);

    let mut out = AtomicFile::create(output)?;
    let mut body = start_body(&mut out, opts.ecc)?;
    body.write_all(&fx).ctx(|| "cannot write vault".into())?;
    body.write_all(&encode_slots(&slots, &check)).ctx(|| "cannot write vault".into())?;

    let chunk = 1usize << CHUNK_LOG2;
    let mut sink = Sink {
        stream: new_stream(&file_key, &nonce),
        aad,
        chunk,
        index: 0,
        buf: Zeroizing::new(Vec::with_capacity(chunk * 2)),
        pushed: 0,
        out: &mut body,
    };
    let total: u64 = entries.iter().filter(|e| e.kind == EntryKind::File).map(|e| e.size).sum();
    job.report(Phase::Encrypting, 0, total);
    let mut manifest = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let (stored_size, codec) = if entry.kind == EntryKind::File {
            job.check_cancel()?;
            let before = sink.pushed;
            let mut w = EntryWriter::new(&mut sink, opts.compress);
            emit(i, &mut w, job)?;
            let (raw, codec) = w.finish()?;
            if raw != entry.size {
                return Err(Error::InvalidParams("entry size changed while writing"));
            }
            (sink.pushed - before, codec)
        } else {
            (0, Codec::None)
        };
        manifest.push(Entry3 { base: entry.clone(), stored_size, codec });
    }
    let json = Zeroizing::new(
        serde_json::to_vec(&Manifest3 {
            version: 2,
            entries: manifest,
            recipients: opts.recipients.iter().map(|r| r.to_string()).collect(),
        })
        .expect("manifest serialises"),
    );
    if json.len() as u64 > MAX_MANIFEST_LEN {
        return Err(Error::InvalidParams("too many files in one vault"));
    }
    sink.write_all(&json).ctx(|| "cannot write vault".into())?;
    sink.write_all(&(json.len() as u64).to_be_bytes()).ctx(|| "cannot write vault".into())?;
    sink.finish()?;
    body.finish()?;
    job.check_cancel()?;
    out.commit(true)
}

// ---------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------

pub struct V3Vault {
    body: Body,
    pre10: [u8; 10],
    header: Header,
    slot: Option<PasswordSlot>,
    recipients: Vec<PublicKey>,
    file_key: Key,
    stream: StreamBE32<Aes256Gcm>,
    total: u64,
    chunks: u64,
    entries: Vec<EntryInfo>,
    offsets: Vec<u64>,
    stored: Vec<u64>,
    codecs: Vec<Codec>,
    exec: Vec<bool>,
}

impl V3Vault {
    pub fn open(file: VaultFile, creds: &Credentials, job: &Job) -> Result<V3Vault> {
        let (mut body, pre10) = Body::open(file)?;
        let header = Header::read(&mut body, &pre10)?;
        let slot = header.password_slot()?;
        job.report(Phase::DerivingKey, 0, 0);
        let mut file_key = None;
        if let (Some(ps), false) = (&slot, creds.password.is_empty()) {
            file_key = Some(ps.unwrap(creds, &header.aad)?);
        } else if let Some(id) = &creds.identity {
            file_key = header.recipient_slots().find_map(|b| open_recipient_slot(b, id, &header.aad));
        }
        let file_key = file_key.ok_or_else(|| {
            if slot.is_none() && header.recipient_slots().next().is_none() {
                Error::Unsupported("made by a newer PrivaVault")
            } else {
                Error::WrongPassword
            }
        })?;
        if !bool::from(check_tag(&file_key, &header.aad).ct_eq(&header.check)) {
            return Err(Error::Corrupted("key check failed"));
        }

        let cs = 1u64 << header.chunk_log2;
        let region = body.len().checked_sub(header.len).ok_or(Error::Corrupted("unexpected end of file"))?;
        let (full, rem) = (region / (cs + TAG_LEN), region % (cs + TAG_LEN));
        let (total, chunks) = match rem {
            0 if full > 0 => (full * cs, full),
            r if r > TAG_LEN => (full * cs + r - TAG_LEN, full + 1),
            _ => return Err(Error::Corrupted("file is truncated or has extra data")),
        };
        if chunks > u32::MAX as u64 || total < TRAILER {
            return Err(Error::Corrupted("file is truncated or has extra data"));
        }
        let mut v = V3Vault {
            stream: new_stream(&file_key, &header.nonce),
            body,
            pre10,
            header,
            slot,
            recipients: Vec::new(),
            file_key,
            total,
            chunks,
            entries: Vec::new(),
            offsets: Vec::new(),
            stored: Vec::new(),
            codecs: Vec::new(),
            exec: Vec::new(),
        };
        let mut t = Vec::with_capacity(8);
        v.copy_range(total - TRAILER, TRAILER, &mut t, &Job::none(), 0, 0)?;
        let mlen = u64::from_be_bytes(t.try_into().unwrap());
        if mlen == 0 || mlen > MAX_MANIFEST_LEN || mlen > total - TRAILER {
            return Err(Error::Corrupted("invalid manifest length"));
        }
        let data_len = total - TRAILER - mlen;
        let mut json = Zeroizing::new(Vec::with_capacity(mlen as usize));
        v.copy_range(data_len, mlen, &mut *json, &Job::none(), 0, 0)?;
        let manifest: Manifest3 = serde_json::from_slice(&json).map_err(|_| Error::Corrupted("invalid manifest"))?;
        if manifest.version != 2 {
            return Err(Error::Unsupported("unknown manifest version"));
        }
        v.recipients = manifest
            .recipients
            .iter()
            .map(|r| PublicKey::parse(r).map_err(|_| Error::Corrupted("invalid manifest")))
            .collect::<Result<_>>()?;
        let mut offset = 0u64;
        for (index, e) in manifest.entries.into_iter().enumerate() {
            let is_dir = e.base.kind == EntryKind::Dir;
            let stored = if is_dir { 0 } else { e.stored_size };
            v.offsets.push(offset);
            offset = offset.checked_add(stored).ok_or(Error::Corrupted("entry sizes overflow"))?;
            v.stored.push(stored);
            v.codecs.push(e.codec);
            v.exec.push(e.base.exec);
            v.entries.push(EntryInfo {
                index,
                unsafe_path: sanitize_entry(&e.base.path).is_err(),
                is_dir,
                size: if is_dir { 0 } else { e.base.size },
                modified: e.base.mtime,
                path: e.base.path,
            });
        }
        if offset != data_len {
            return Err(Error::Corrupted("manifest sizes do not match vault length"));
        }
        Ok(v)
    }

    pub fn part_count(&self) -> usize {
        self.body.parts()
    }

    pub fn entries(&self) -> &[EntryInfo] {
        &self.entries
    }

    pub fn is_executable(&self, index: usize) -> bool {
        self.exec.get(index).copied().unwrap_or(false)
    }

    pub fn kdf(&self) -> ScryptParams {
        self.slot.as_ref().map_or(Strength::Standard.params(), |s| s.kdf)
    }

    pub fn options(&self) -> LockOptions {
        LockOptions {
            kdf: self.kdf(),
            compress: self.header.flags & FLAG_COMPRESS != 0,
            ecc: self.pre10[9] == 1,
            recipients: self.recipients.clone(),
        }
    }

    pub fn needs_keyfile(&self) -> bool {
        self.slot.as_ref().is_some_and(|s| s.keyfile)
    }

    pub fn slot_info(&self) -> SlotInfo {
        SlotInfo { password: self.slot.is_some(), keyfile: self.needs_keyfile(), recipients: self.recipients.len() }
    }

    /// Damaged bytes repaired by error correction while reading so far.
    pub fn repaired(&self) -> u64 {
        self.body.repaired()
    }

    pub fn copy_entry(&mut self, index: usize, out: &mut dyn Write, job: &Job, base: u64, total: u64) -> Result<u64> {
        let e = self.entries.get(index).ok_or(Error::EntryNotFound)?;
        if e.is_dir {
            return Ok(0);
        }
        let (start, stored, size) = (self.offsets[index], self.stored[index], e.size);
        match self.codecs[index] {
            Codec::None => {
                if stored != size {
                    return Err(Error::Corrupted("stored size does not match"));
                }
                self.copy_range(start, stored, out, job, base, total)?;
            }
            Codec::Deflate => {
                let mut lim = Limit { out, left: size };
                let mut dec = flate2::write::DeflateDecoder::new(&mut lim);
                self.copy_range(start, stored, &mut dec, job, base, total)?;
                dec.finish().map_err(|_| Error::Corrupted("compressed data is damaged"))?;
                if lim.left != 0 {
                    return Err(Error::Corrupted("compressed data is damaged"));
                }
            }
        }
        Ok(size)
    }

    /// Decrypt plaintext bytes `[start, start + len)` into `out`; every chunk is authenticated
    /// before any of its bytes are written.
    fn copy_range(
        &mut self,
        start: u64,
        len: u64,
        out: &mut dyn Write,
        job: &Job,
        base: u64,
        total: u64,
    ) -> Result<()> {
        let cs = 1u64 << self.header.chunk_log2;
        let end = start + len;
        let mut buf = Zeroizing::new(Vec::with_capacity((cs + TAG_LEN) as usize));
        let mut idx = start / cs;
        let mut written = 0u64;
        while idx * cs < end {
            job.check_cancel()?;
            let plain = if idx + 1 == self.chunks { self.total - idx * cs } else { cs };
            buf.clear();
            buf.resize((plain + TAG_LEN) as usize, 0);
            self.body.read_at(self.header.len + idx * (cs + TAG_LEN), &mut buf)?;
            self.stream
                .decrypt_in_place(idx as u32, idx + 1 == self.chunks, &self.header.aad, &mut *buf)
                .map_err(|_| Error::Corrupted("chunk authentication failed"))?;
            let from = start.saturating_sub(idx * cs) as usize;
            let to = (end - idx * cs).min(buf.len() as u64) as usize;
            out.write_all(&buf[from..to]).map_err(|e| {
                match e.into_inner().and_then(|i| i.downcast::<Error>().ok()) {
                    Some(err) => *err,
                    None => Error::Corrupted("compressed data is damaged"),
                }
            })?;
            written += (to - from) as u64;
            job.report(Phase::Decrypting, base + written, total);
            idx += 1;
        }
        Ok(())
    }

    /// Write this vault to `output` with a new password slot for `creds`; the encrypted contents
    /// are copied unchanged (same file key), repaired on the way if error correction found damage.
    pub fn change_password(
        &mut self,
        output: &Path,
        creds: &Credentials,
        kdf: ScryptParams,
        job: &Job,
    ) -> Result<PathBuf> {
        job.report(Phase::DerivingKey, 0, 0);
        let mut slots = vec![(
            SLOT_PASSWORD,
            PasswordSlot::create(&self.file_key, creds, kdf, &self.header.aad)?.encode().to_vec(),
        )];
        // People's keys stay: their slots wrap the same file key under the same header.
        slots.extend(self.header.slots.iter().filter(|(t, _)| *t == SLOT_RECIPIENT).cloned());
        let ecc = self.pre10[9] == 1;
        let mut out = AtomicFile::create(output)?;
        let mut w = start_body(&mut out, ecc)?;
        w.write_all(&self.header.aad[10..]).ctx(|| "cannot write vault".into())?;
        w.write_all(&encode_slots(&slots, &self.header.check)).ctx(|| "cannot write vault".into())?;
        let (from, to) = (self.header.len, self.body.len());
        let mut buf = vec![0u8; 1 << 20];
        let mut pos = from;
        while pos < to {
            job.check_cancel()?;
            let n = ((to - pos) as usize).min(buf.len());
            self.body.read_at(pos, &mut buf[..n])?;
            w.write_all(&buf[..n]).ctx(|| "cannot write vault".into())?;
            pos += n as u64;
            job.report(Phase::Encrypting, pos - from, to - from);
        }
        w.finish()?;
        out.commit(true)
    }
}

/// Passes through at most `left` bytes; more is an error (a decompression bomb or damage).
struct Limit<'o> {
    out: &'o mut dyn Write,
    left: u64,
}

impl Write for Limit<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if b.len() as u64 > self.left {
            return Err(std::io::Error::other(Error::Corrupted("compressed data is damaged")));
        }
        self.out.write_all(b)?;
        self.left -= b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// Copy a v3 vault with error correction to `output`, re-encoding it so all repairs are written
/// out. Needs no password. Returns the number of bytes that were repaired.
pub fn repair_copy(vault: &Path, output: &Path, job: &Job) -> Result<u64> {
    let (mut body, _) = Body::open(VaultFile::open(vault)?)?;
    if !matches!(body, Body::Ecc { .. }) {
        return Err(Error::InvalidParams("this vault has no error correction"));
    }
    let mut out = AtomicFile::create(output)?;
    let mut w = start_body(&mut out, true)?;
    let len = body.len();
    let mut buf = vec![0u8; 1 << 20];
    let mut pos = 0u64;
    while pos < len {
        job.check_cancel()?;
        let n = ((len - pos) as usize).min(buf.len());
        body.read_at(pos, &mut buf[..n])?;
        w.write_all(&buf[..n]).ctx(|| "cannot write vault".into())?;
        pos += n as u64;
        job.report(Phase::Verifying, pos, len);
    }
    w.finish()?;
    let repaired = body.repaired();
    out.commit(true)?;
    Ok(repaired)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quick() -> LockOptions {
        LockOptions { kdf: ScryptParams { log_n: 14, r: 1, p: 1 }, compress: true, ecc: false, recipients: Vec::new() }
    }

    fn creds(pw: &str) -> Credentials {
        Credentials::password_only(pw)
    }

    /// Write `files` (name, bytes) into a vault at `out`.
    fn make(out: &Path, files: &[(&str, Vec<u8>)], c: &Credentials, o: &LockOptions) -> Result<PathBuf> {
        let entries: Vec<ManifestEntry> = files
            .iter()
            .map(|(n, d)| ManifestEntry {
                path: n.to_string(),
                kind: EntryKind::File,
                size: d.len() as u64,
                mtime: None,
                exec: false,
            })
            .collect();
        write_vault(&entries, out, c, o, &Job::none(), |i, w, _| w.write_all(&files[i].1).ctx(|| "write".into()))
    }

    fn read_all(path: &Path, c: &Credentials) -> Result<(V3Vault, Vec<Vec<u8>>)> {
        let mut v = V3Vault::open(VaultFile::open(path)?, c, &Job::none())?;
        let mut all = Vec::new();
        for i in 0..v.entries().len() {
            let mut b = Vec::new();
            v.copy_entry(i, &mut b, &Job::none(), 0, 0)?;
            all.push(b);
        }
        Ok((v, all))
    }

    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn roundtrip_plain() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let o = LockOptions { compress: false, ..quick() };
        let files = [("a.txt", b"hello".to_vec()), ("empty", Vec::new()), ("big", noise(200_000, 3))];
        make(&p, &files, &creds("pw"), &o).unwrap();
        let (v, all) = read_all(&p, &creds("pw")).unwrap();
        assert_eq!(all, files.iter().map(|f| f.1.clone()).collect::<Vec<_>>());
        assert!(!v.options().compress);
    }

    #[test]
    fn roundtrip_compressed() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let text: Vec<u8> = b"PrivaVault keeps your files private. ".repeat(10_000_000 / 37);
        make(&p, &[("t.txt", text.clone())], &creds("pw"), &quick()).unwrap();
        assert!(std::fs::metadata(&p).unwrap().len() < 1_000_000);
        let (v, all) = read_all(&p, &creds("pw")).unwrap();
        assert_eq!(all[0], text);
        assert_eq!(v.codecs[0], Codec::Deflate);
    }

    #[test]
    fn incompressible_stored_raw() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let r = noise(1_500_000, 9);
        make(&p, &[("r.bin", r.clone()), ("small", noise(1000, 4))], &creds("pw"), &quick()).unwrap();
        let (v, all) = read_all(&p, &creds("pw")).unwrap();
        assert_eq!(all[0], r);
        assert_eq!(v.codecs, vec![Codec::None, Codec::None]);
    }

    #[test]
    fn roundtrip_ecc_split() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let files = [("x", noise(300_000, 5)), ("y", b"note".to_vec())];
        make(&p, &files, &creds("pw"), &LockOptions { ecc: true, ..quick() }).unwrap();
        let parts = crate::parts::split_vault(&p, 120_000, &Job::none()).unwrap();
        assert_eq!(parts.len(), 3);
        let mut b = std::fs::read(&parts[1]).unwrap();
        b[5000] ^= 0x40;
        std::fs::write(&parts[1], b).unwrap();
        let (v, all) = read_all(&parts[0], &creds("pw")).unwrap();
        assert_eq!(all[0], files[0].1);
        assert_eq!(v.repaired(), 1);
        assert!(v.options().ecc);
    }

    #[test]
    fn keyfile_required() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let mut c = creds("pw");
        c.keyfile = Some(Zeroizing::new([7u8; 32]));
        make(&p, &[("a", b"x".to_vec())], &c, &quick()).unwrap();
        assert!(peek_slots(&p).unwrap().keyfile);
        assert!(matches!(read_all(&p, &creds("pw")), Err(Error::WrongPassword)));
        let mut wrong = creds("pw");
        wrong.keyfile = Some(Zeroizing::new([8u8; 32]));
        assert!(matches!(read_all(&p, &wrong), Err(Error::WrongPassword)));
        assert_eq!(read_all(&p, &c).unwrap().1[0], b"x");
        assert!(matches!(read_all(&p, &creds("nope")).err(), Some(Error::WrongPassword)));
    }

    #[test]
    fn unknown_slot_type_rejected() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        make(&p, &[("a", b"x".to_vec())], &creds("pw"), &LockOptions { compress: false, ..quick() }).unwrap();
        let mut b = std::fs::read(&p).unwrap();
        b[PREAMBLE_LEN as usize + FIXED_LEN] = 9; // slot type
        std::fs::write(&p, b).unwrap();
        assert!(matches!(read_all(&p, &creds("pw")), Err(Error::Unsupported(_))));
    }

    #[test]
    fn file_grew_while_writing() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let entries = [ManifestEntry { path: "a".into(), kind: EntryKind::File, size: 3, mtime: None, exec: false }];
        let r = write_vault(&entries, &p, &creds("pw"), &quick(), &Job::none(), |_, w, _| {
            w.write_all(b"four").ctx(|| "write".into())
        });
        assert!(r.is_err());
        assert!(!p.exists());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0, "no leftover temp file");
    }

    #[test]
    fn preamble_majority() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        make(&p, &[("a", b"x".to_vec())], &creds("pw"), &quick()).unwrap();
        let mut b = std::fs::read(&p).unwrap();
        b[0] = b'X';
        b[8] = 9;
        std::fs::write(&p, b).unwrap();
        assert_eq!(read_all(&p, &creds("pw")).unwrap().1[0], b"x");
    }

    #[test]
    fn change_password_keeps_body() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let q = d.path().join("b.pvault");
        make(&p, &[("a", noise(100_000, 2))], &creds("old"), &LockOptions { ecc: true, ..quick() }).unwrap();
        let mut v = V3Vault::open(VaultFile::open(&p).unwrap(), &creds("old"), &Job::none()).unwrap();
        v.change_password(&q, &creds("new"), quick().kdf, &Job::none()).unwrap();
        let (a, b) = (std::fs::read(&p).unwrap(), std::fs::read(&q).unwrap());
        assert_eq!(a.len(), b.len());
        let tail = 4096;
        assert_eq!(a[a.len() - tail..], b[b.len() - tail..]);
        assert!(matches!(read_all(&q, &creds("old")), Err(Error::WrongPassword)));
        assert_eq!(read_all(&q, &creds("new")).unwrap().1[0], noise(100_000, 2));
    }

    #[test]
    fn repair_copy_clears_damage() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let q = d.path().join("b.pvault");
        make(&p, &[("a", noise(50_000, 6))], &creds("pw"), &LockOptions { ecc: true, ..quick() }).unwrap();
        let mut b = std::fs::read(&p).unwrap();
        b[20_000] ^= 1;
        std::fs::write(&p, b).unwrap();
        assert_eq!(repair_copy(&p, &q, &Job::none()).unwrap(), 1);
        let (v, all) = read_all(&q, &creds("pw")).unwrap();
        assert_eq!(all[0], noise(50_000, 6));
        assert_eq!(v.repaired(), 0);
    }

    #[test]
    fn open_with_identity() {
        use crate::recipient::generate_identity;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let (a, pa) = generate_identity().unwrap();
        let (b, pb) = generate_identity().unwrap();
        let (c, _) = generate_identity().unwrap();
        make(&p, &[("f", b"secret".to_vec())], &creds(""), &LockOptions { recipients: vec![pa, pb], ..quick() })
            .unwrap();
        let info = peek_slots(&p).unwrap();
        assert_eq!((info.password, info.recipients), (false, 2));
        assert_eq!(read_all(&p, &Credentials::identity(a)).unwrap().1[0], b"secret");
        let (v, _) = read_all(&p, &Credentials::identity(b)).unwrap();
        assert_eq!(v.options().recipients, vec![pa, pb]);
        assert!(matches!(read_all(&p, &Credentials::identity(c)), Err(Error::WrongPassword)));
        assert!(matches!(read_all(&p, &creds("pw")), Err(Error::WrongPassword)));
    }

    #[test]
    fn password_and_recipient() {
        use crate::recipient::generate_identity;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let (a, pa) = generate_identity().unwrap();
        make(&p, &[("f", b"x".to_vec())], &creds("pw"), &LockOptions { recipients: vec![pa], ..quick() }).unwrap();
        assert_eq!(read_all(&p, &creds("pw")).unwrap().1[0], b"x");
        assert_eq!(read_all(&p, &Credentials::identity(a)).unwrap().1[0], b"x");
    }

    #[test]
    fn no_way_in_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        assert!(matches!(make(&p, &[("f", b"x".to_vec())], &creds(""), &quick()), Err(Error::InvalidParams(_))));
    }

    #[test]
    fn change_password_keeps_recipients() {
        use crate::recipient::generate_identity;
        let d = tempfile::tempdir().unwrap();
        let (p, q) = (d.path().join("a.pvault"), d.path().join("b.pvault"));
        let (a, pa) = generate_identity().unwrap();
        make(&p, &[("f", b"x".to_vec())], &creds("old"), &LockOptions { recipients: vec![pa], ..quick() }).unwrap();
        let mut v = V3Vault::open(VaultFile::open(&p).unwrap(), &creds("old"), &Job::none()).unwrap();
        v.change_password(&q, &creds("new"), quick().kdf, &Job::none()).unwrap();
        assert_eq!(read_all(&q, &creds("new")).unwrap().1[0], b"x");
        assert_eq!(read_all(&q, &Credentials::identity(a)).unwrap().1[0], b"x");
    }

    /// `FUZZ_SEEDS=dir cargo test -p privavault-core -- --ignored fuzz_seeds` writes small v3 vaults
    /// (password "fuzz password", cheap scrypt) as a starting corpus for `fuzz/open_vault`.
    #[test]
    #[ignore]
    fn fuzz_seeds() {
        let dir = PathBuf::from(std::env::var("FUZZ_SEEDS").expect("FUZZ_SEEDS"));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [("a.txt", b"hello hello hello hello".to_vec()), ("b", noise(3000, 7))];
        for (name, ecc, compress) in [("v3-plain", false, false), ("v3-deflate", false, true), ("v3-ecc", true, true)] {
            let o = LockOptions { ecc, compress, ..quick() };
            make(&dir.join(name), &files, &creds("fuzz password"), &o).unwrap();
        }
    }

    #[test]
    fn chunk_boundaries() {
        // Plaintext totals of exactly one and two chunks, and one byte over.
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        let o = LockOptions { compress: false, ..quick() };
        for target in [65_536u64, 131_072, 131_073] {
            let probe = target - 300;
            make(&p, &[("f", noise(probe as usize, 1))], &creds("pw"), &o).unwrap();
            let overhead = read_all(&p, &creds("pw")).unwrap().0.total - probe;
            let size = (target - overhead) as usize;
            let data = noise(size, 2);
            make(&p, &[("f", data.clone())], &creds("pw"), &o).unwrap();
            let (v, all) = read_all(&p, &creds("pw")).unwrap();
            assert_eq!(v.total, target);
            assert_eq!(all[0], data);
        }
    }

    #[test]
    fn tampered_chunk_fails() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pvault");
        make(&p, &[("a", noise(10_000, 1))], &creds("pw"), &quick()).unwrap();
        let mut b = std::fs::read(&p).unwrap();
        let n = b.len();
        b[n - 100] ^= 1;
        std::fs::write(&p, b).unwrap();
        assert!(matches!(read_all(&p, &creds("pw")), Err(Error::Corrupted(_))));
    }
}
