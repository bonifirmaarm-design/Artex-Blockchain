//! Key files: the 32-byte ML-DSA seed in hex, created with mode `0600`.
//!
//! The same format is used by `artex-node keygen`, the node's validator key
//! and the TypeScript SDK (`KeyPair.fromSeed`).

use crate::WalletError;
use artex_crypto::{Keypair, SEED_LEN, Seed};
use std::fs;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

const MAX_KEY_FILE_LEN: u64 = 1024;

fn key_error(path: &Path, reason: impl Into<String>) -> WalletError {
    WalletError::Key { path: path.to_path_buf(), reason: reason.into() }
}

/// Load a key from a hex seed file (an optional `0x` and whitespace are
/// accepted).
pub fn load(path: &Path) -> Result<Keypair, WalletError> {
    let meta = fs::metadata(path).map_err(|e| key_error(path, e.to_string()))?;
    if meta.len() > MAX_KEY_FILE_LEN {
        return Err(key_error(path, "file too large for a key"));
    }
    let text =
        Zeroizing::new(fs::read_to_string(path).map_err(|e| key_error(path, e.to_string()))?);
    let trimmed = text.trim();
    let hex_seed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let bytes = Zeroizing::new(hex::decode(hex_seed).map_err(|_| key_error(path, "not hex"))?);
    let seed: Seed = bytes
        .as_slice()
        .try_into()
        .map_err(|_| key_error(path, format!("must hold {SEED_LEN} bytes")))?;
    let seed = Zeroizing::new(seed);
    Ok(Keypair::from_seed(&seed))
}

/// Write `key` to a new file; never overwrites.
pub fn save(path: &Path, key: &Keypair) -> Result<(), WalletError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| key_error(path, format!("cannot create: {e}")))?;
    let hex_seed = Zeroizing::new(hex::encode(*key.seed()));
    f.write_all(hex_seed.as_bytes()).map_err(|e| key_error(path, e.to_string()))?;
    Ok(())
}

/// Generate a fresh key and save it to a new file.
pub fn create(path: &Path) -> Result<Keypair, WalletError> {
    let key = Keypair::generate().map_err(|e| WalletError::Sign(e.to_string()))?;
    save(path, &key)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_load_and_refuse_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        let key = create(&path).unwrap();
        assert_eq!(load(&path).unwrap().address(), key.address());
        assert!(save(&path, &key).is_err());
    }

    #[test]
    fn rejects_bad_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        for content in ["", "xyz", "abcd", &"0".repeat(2000)] {
            fs::write(&path, content).unwrap();
            assert!(load(&path).is_err(), "{content:?}");
        }
        assert!(load(&dir.path().join("missing")).is_err());
    }
}
