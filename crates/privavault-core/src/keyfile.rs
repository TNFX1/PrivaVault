//! Keyfiles (an optional second factor) and the credentials that unlock a vault.

use crate::error::{Error, IoContext, Result};
use crate::kdf::Key;
use std::path::Path;
use zeroize::Zeroizing;

/// What unlocks a vault: a password, plus the SHA-256 digest of a keyfile if one is used, or the
/// user's own secret key for vaults locked for them by public key.
#[derive(Clone)]
pub struct Credentials {
    pub password: Zeroizing<String>,
    pub keyfile: Option<Key>,
    pub identity: Option<Key>,
}

impl Credentials {
    /// Unlock with the user's own secret key only.
    pub fn identity(secret: Key) -> Credentials {
        Credentials { password: Zeroizing::new(String::new()), keyfile: None, identity: Some(secret) }
    }

    pub fn password_only(password: &str) -> Credentials {
        Credentials { password: Zeroizing::new(password.to_owned()), keyfile: None, identity: None }
    }
}

/// SHA-256 of a keyfile's bytes, read in 1 MiB pieces so any size works.
pub fn keyfile_digest(path: &Path) -> Result<Key> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    if path.is_dir() {
        return Err(Error::InvalidParams("keyfile must be a file"));
    }
    let mut f = std::fs::File::open(path).ctx(|| format!("cannot open {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; 1 << 20]);
    loop {
        let n = f.read(&mut buf).ctx(|| format!("cannot read {}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(Zeroizing::new(h.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matches_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        std::fs::write(&p, b"abc").unwrap();
        let d = keyfile_digest(&p).unwrap();
        let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn empty_file_ok() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        std::fs::write(&p, b"").unwrap();
        assert!(keyfile_digest(&p).is_ok());
    }

    #[test]
    fn directory_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(keyfile_digest(dir.path()), Err(Error::InvalidParams(_))));
    }
}
