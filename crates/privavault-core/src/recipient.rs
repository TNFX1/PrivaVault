//! Public keys for locking a vault for someone else, and the identity (secret key) that opens it.
//!
//! A public key is written as `pv1` + lowercase hex of `key ‖ SHA-256(key)[..4]`; the checksum
//! catches a mistyped or cut-off key pasted from a chat. The identity is kept in a small v3 vault
//! protected by its own password (see [`save_identity`]).

use crate::error::{Error, Result};
use crate::kdf::Key;
use crate::keyfile::Credentials;
use crate::v2::{EntryKind, ManifestEntry};
use crate::v3::{write_vault, LockOptions, V3Vault};
use crate::Job;
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

const PREFIX: &str = "pv1";
const IDENTITY_ENTRY: &str = "privavault-identity.txt";
const SECRET_PREFIX: &str = "PRIVAVAULT-SECRET-KEY-";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(pub [u8; 32]);

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

impl PublicKey {
    pub fn parse(text: &str) -> Result<PublicKey> {
        let bad = || Error::InvalidParams("not a PrivaVault public key");
        let t = text.trim().to_ascii_lowercase();
        let body = t.strip_prefix(PREFIX).ok_or_else(bad)?;
        let raw = unhex(body).filter(|r| r.len() == 36).ok_or_else(bad)?;
        let key: [u8; 32] = raw[..32].try_into().unwrap();
        if Sha256::digest(key)[..4] != raw[32..] {
            return Err(bad());
        }
        Ok(PublicKey(key))
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}{}", hex(&self.0), hex(&Sha256::digest(self.0)[..4]))
    }
}

/// The public key belonging to a secret key.
pub fn public_of(secret: &Key) -> PublicKey {
    PublicKey(XPublic::from(&StaticSecret::from(**secret)).to_bytes())
}

/// A new random secret key and its public key.
pub fn generate_identity() -> Result<(Key, PublicKey)> {
    let mut s = Zeroizing::new([0u8; 32]);
    getrandom::fill(s.as_mut()).map_err(|_| Error::InvalidParams("OS random generator failed"))?;
    let p = public_of(&s);
    Ok((s, p))
}

/// Store `secret` at `path` as a small vault protected by `creds`.
pub fn save_identity(path: &Path, secret: &Key, creds: &Credentials) -> Result<()> {
    let text = Zeroizing::new(format!("{SECRET_PREFIX}{}\n", hex(secret.as_ref())));
    let entries = [ManifestEntry {
        path: IDENTITY_ENTRY.into(),
        kind: EntryKind::File,
        size: text.len() as u64,
        mtime: None,
        exec: false,
    }];
    let opts = LockOptions { compress: false, ..LockOptions::default() };
    write_vault(&entries, path, creds, &opts, &Job::none(), |_, w, _| {
        w.write_all(text.as_bytes()).map_err(|e| Error::Io { context: "cannot write key".into(), source: e })
    })?;
    Ok(())
}

/// Read the secret key stored by [`save_identity`].
pub fn load_identity(path: &Path, creds: &Credentials) -> Result<Key> {
    let mut v = V3Vault::open(crate::parts::VaultFile::open(path)?, creds, &Job::none())?;
    let index = v
        .entries()
        .iter()
        .position(|e| e.path == IDENTITY_ENTRY)
        .ok_or(Error::InvalidParams("this file is not a PrivaVault key"))?;
    let mut text = Zeroizing::new(Vec::new());
    v.copy_entry(index, &mut *text, &Job::none(), 0, 0)?;
    let hexed = std::str::from_utf8(&text)
        .ok()
        .and_then(|t| t.trim().strip_prefix(SECRET_PREFIX))
        .and_then(unhex)
        .map(Zeroizing::new)
        .filter(|b| b.len() == 32)
        .ok_or(Error::InvalidParams("this file is not a PrivaVault key"))?;
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&hexed);
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_roundtrip_and_typo() {
        let (_, p) = generate_identity().unwrap();
        let s = p.to_string();
        assert_eq!(s.len(), 75);
        assert_eq!(PublicKey::parse(&format!("  {}\n", s.to_uppercase())).unwrap(), p);
        let mut t: Vec<char> = s.chars().collect();
        t[10] = if t[10] == '0' { '1' } else { '0' };
        assert!(PublicKey::parse(&t.into_iter().collect::<String>()).is_err());
        assert!(PublicKey::parse(&s[..74]).is_err());
        assert!(PublicKey::parse("hello").is_err());
    }

    #[test]
    fn identity_file_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("identity.pvault");
        let (s, pk) = generate_identity().unwrap();
        let c = Credentials::password_only("key password");
        save_identity(&p, &s, &c).unwrap();
        let back = load_identity(&p, &c).unwrap();
        assert_eq!(*back, *s);
        assert_eq!(public_of(&back), pk);
        assert!(matches!(load_identity(&p, &Credentials::password_only("x")), Err(Error::WrongPassword)));
    }
}
