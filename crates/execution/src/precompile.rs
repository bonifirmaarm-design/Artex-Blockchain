//! Precompiled contracts: the Ethereum (Cancun) set plus ML-DSA verification.

use crate::gas;
use artex_crypto::{Domain, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, Signature};
use artex_primitives::ML_DSA_VERIFY_PRECOMPILE;
use revm::precompile::{
    Precompile, PrecompileHalt, PrecompileId, PrecompileOutput, PrecompileResult, Precompiles,
};
use revm::primitives::Bytes;
use std::sync::OnceLock;

/// Minimum input length of the ML-DSA precompile: a public key and a
/// signature (the message may be empty).
pub const ML_DSA_INPUT_MIN_LEN: usize = PUBLIC_KEY_LEN + SIGNATURE_LEN;

/// The precompiles available to Artex contracts: Ethereum's Cancun set
/// (ecrecover … KZG point evaluation, addresses `0x01`–`0x0a`) and
/// ML-DSA-65 verification at [`ML_DSA_VERIFY_PRECOMPILE`].
pub fn precompiles() -> &'static Precompiles {
    static SET: OnceLock<Precompiles> = OnceLock::new();
    SET.get_or_init(|| {
        let mut set = Precompiles::cancun().clone();
        set.extend([Precompile::new(
            PrecompileId::custom("ML_DSA_VERIFY"),
            ML_DSA_VERIFY_PRECOMPILE,
            ml_dsa_verify_precompile,
        )]);
        set
    })
}

/// Result of [`ml_dsa_verify`]: gas used and the 32-byte output word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlDsaVerifyOutput {
    /// Gas charged.
    pub gas_used: u64,
    /// `true` if the signature is valid.
    pub valid: bool,
}

/// Run the ML-DSA precompile on `input`, or `None` if `gas_limit` is too
/// low.
///
/// Input: `public_key (1952) || signature (3309) || message`; the signature
/// must be made in [`Domain::Message`]. Inputs shorter than
/// [`ML_DSA_INPUT_MIN_LEN`] are not an error: they simply do not verify.
pub fn ml_dsa_verify(input: &[u8], gas_limit: u64) -> Option<MlDsaVerifyOutput> {
    let message_len = input.len().saturating_sub(ML_DSA_INPUT_MIN_LEN);
    let gas_used = gas::ml_dsa_precompile_gas(message_len);
    if gas_used > gas_limit {
        return None;
    }
    Some(MlDsaVerifyOutput { gas_used, valid: verify(input) })
}

fn verify(input: &[u8]) -> bool {
    let Some((key, rest)) = input.split_at_checked(PUBLIC_KEY_LEN) else {
        return false;
    };
    let Some((signature, message)) = rest.split_at_checked(SIGNATURE_LEN) else {
        return false;
    };
    let (Ok(key), Ok(signature)) = (PublicKey::from_bytes(key), Signature::from_bytes(signature))
    else {
        return false;
    };
    key.verify(Domain::Message, message, &signature).is_ok()
}

/// Encode a boolean as a right-aligned 32-byte word.
fn word(value: bool) -> Bytes {
    let mut out = [0u8; 32];
    out[31] = u8::from(value);
    Bytes::copy_from_slice(&out)
}

fn ml_dsa_verify_precompile(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
    Ok(match ml_dsa_verify(input, gas_limit) {
        Some(out) => PrecompileOutput::new(out.gas_used, word(out.valid), reservoir),
        None => PrecompileOutput::halt(PrecompileHalt::OutOfGas, reservoir),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use artex_crypto::Keypair;

    fn signed_input(message: &[u8]) -> Vec<u8> {
        let k = Keypair::from_seed(&[7; 32]);
        let sig = k.sign(Domain::Message, message).unwrap();
        [k.public_key().as_bytes(), sig.as_bytes(), message].concat()
    }

    #[test]
    fn verifies_valid_signature() {
        let out = ml_dsa_verify(&signed_input(b"permit"), u64::MAX).unwrap();
        assert!(out.valid);
        assert_eq!(out.gas_used, 6_003);
    }

    #[test]
    fn rejects_tampered_and_wrong_domain() {
        let mut input = signed_input(b"permit");
        *input.last_mut().unwrap() ^= 1;
        assert!(!ml_dsa_verify(&input, u64::MAX).unwrap().valid);

        let k = Keypair::from_seed(&[7; 32]);
        let tx_sig = k.sign(Domain::Transaction, b"permit").unwrap();
        let input = [k.public_key().as_bytes(), tx_sig.as_bytes(), b"permit"].concat();
        assert!(!ml_dsa_verify(&input, u64::MAX).unwrap().valid);
    }

    #[test]
    fn short_and_garbage_inputs_return_false() {
        for len in [0, 1, PUBLIC_KEY_LEN, ML_DSA_INPUT_MIN_LEN - 1] {
            let out = ml_dsa_verify(&vec![0xab; len], u64::MAX).unwrap();
            assert!(!out.valid, "len {len}");
            assert_eq!(out.gas_used, 6_000);
        }
        assert!(!ml_dsa_verify(&[0xff; ML_DSA_INPUT_MIN_LEN + 5], u64::MAX).unwrap().valid);
    }

    #[test]
    fn out_of_gas() {
        let input = signed_input(&[1; 64]);
        assert_eq!(ml_dsa_verify(&input, 6_005), None);
        assert!(ml_dsa_verify(&input, 6_006).is_some());
        let out = ml_dsa_verify_precompile(&input, 100, 0).unwrap();
        assert!(out.is_halt());
    }

    #[test]
    fn registered_next_to_ethereum_precompiles() {
        let set = precompiles();
        assert!(set.contains(&ML_DSA_VERIFY_PRECOMPILE));
        for n in 1u8..=10 {
            assert!(set.contains(&revm::precompile::u64_to_address(n.into())), "0x{n:02x}");
        }
        assert!(!set.contains(&revm::precompile::u64_to_address(0x0b)), "no Prague BLS");
        let out = set.get(&ML_DSA_VERIFY_PRECOMPILE).unwrap().execute(&[], 10_000, 0).unwrap();
        assert!(out.is_success());
        assert_eq!(out.bytes, word(false));
    }
}
