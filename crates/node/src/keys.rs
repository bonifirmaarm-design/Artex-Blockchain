//! Key files: a 32-byte ML-DSA seed in hex, the format of `artex-wallet new`.
//!
//! Files are created with mode `0600` and never overwritten.

use crate::NodeError;
use artex_crypto::{Keypair, SEED_LEN, Seed};
use std::fs;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

/// Largest key file accepted (a seed is 64 hex characters plus whitespace).
const MAX_KEY_FILE_LEN: u64 = 1024;

fn key_error(path: &Path, reason: impl Into<String>) -> NodeError {
    NodeError::Key { path: path.to_path_buf(), reason: reason.into() }
}

/// Load a key pair from a hex seed file.
pub fn load_key(path: &Path) -> Result<Keypair, NodeError> {
    let meta = fs::metadata(path).map_err(|e| NodeError::io(path, e))?;
    if meta.len() > MAX_KEY_FILE_LEN {
        return Err(key_error(path, "file too large for a key"));
    }
    let text = Zeroizing::new(fs::read_to_string(path).map_err(|e| NodeError::io(path, e))?);
    let hex_seed = text.trim();
    let hex_seed = hex_seed.strip_prefix("0x").unwrap_or(hex_seed);
    let bytes = Zeroizing::new(hex::decode(hex_seed).map_err(|_| key_error(path, "not hex"))?);
    let seed: Seed = bytes
        .as_slice()
        .try_into()
        .map_err(|_| key_error(path, format!("must hold {SEED_LEN} bytes")))?;
    let seed = Zeroizing::new(seed);
    Ok(Keypair::from_seed(&seed))
}

/// Write `key` to a new file (fails if the file exists).
pub fn write_key(path: &Path, key: &Keypair) -> Result<(), NodeError> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|e| NodeError::io(dir, e))?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| NodeError::io(path, e))?;
    let hex_seed = Zeroizing::new(hex::encode(*key.seed()));
    file.write_all(hex_seed.as_bytes()).map_err(|e| NodeError::io(path, e))?;
    file.write_all(b"\n").map_err(|e| NodeError::io(path, e))?;
    Ok(())
}

/// Generate a fresh key and write it to a new file.
pub fn generate_key(path: &Path) -> Result<Keypair, NodeError> {
    let key = Keypair::generate()?;
    write_key(path, &key)?;
    Ok(key)
}

/// Load the key at `path`, or generate and save one if the file is missing.
pub fn load_or_generate(path: &Path) -> Result<Keypair, NodeError> {
    if path.exists() { load_key(path) } else { generate_key(path) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_no_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/k.key");
        let key = generate_key(&path).unwrap();
        assert_eq!(load_key(&path).unwrap().address(), key.address());
        assert!(write_key(&path, &key).is_err(), "must not overwrite");
        assert_eq!(load_or_generate(&path).unwrap().address(), key.address());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn rejects_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bad");
        for content in ["zz", "abcd", "", &"00".repeat(33), &"x".repeat(5000)] {
            fs::write(&p, content).unwrap();
            assert!(load_key(&p).is_err(), "{content:?}");
        }
        fs::write(&p, format!("0x{}\n", "11".repeat(32))).unwrap();
        assert_eq!(load_key(&p).unwrap().address(), Keypair::from_seed(&[0x11; 32]).address());
    }
}
