//! Intrinsic gas: the Ethereum (Cancun) schedule plus post-quantum costs.
//!
//! Every transaction pays, before any EVM code runs:
//!
//! | Item | Gas |
//! |---|---|
//! | Base cost | [`TX_BASE`] |
//! | Contract creation | + [`TX_CREATE`] + [`INIT_CODE_WORD`] per 32-byte word of init code (EIP-3860) |
//! | Calldata byte: zero / non-zero | [`TX_DATA_ZERO_BYTE`] / [`TX_DATA_NON_ZERO_BYTE`] (EIP-2028) |
//! | ML-DSA signature verification | + [`PQ_SIGNATURE_VERIFY`] |
//! | Attached public key | + [`PUBLIC_KEY_BYTE`] per byte (1952 bytes) |

use artex_crypto::PUBLIC_KEY_LEN;
use artex_primitives::{SignedTransaction, TxKind};

/// Base cost of every transaction.
pub const TX_BASE: u64 = 21_000;
/// Extra cost of a contract-creating transaction.
pub const TX_CREATE: u64 = 32_000;
/// Cost of a zero byte of calldata or init code.
pub const TX_DATA_ZERO_BYTE: u64 = 4;
/// Cost of a non-zero byte of calldata or init code (EIP-2028).
pub const TX_DATA_NON_ZERO_BYTE: u64 = 16;
/// Cost per 32-byte word of init code (EIP-3860).
pub const INIT_CODE_WORD: u64 = 2;
/// Largest init code a creating transaction may carry (EIP-3860).
pub const MAX_INIT_CODE_SIZE: usize = 2 * 24_576;
/// Verifying the ML-DSA-65 transaction signature.
pub const PQ_SIGNATURE_VERIFY: u64 = 5_000;
/// Per byte of a public key attached to a transaction: the key is stored
/// on-chain forever, so it is priced like non-zero calldata.
pub const PUBLIC_KEY_BYTE: u64 = 16;
/// Cost of registering a key: [`PUBLIC_KEY_BYTE`] × 1952.
pub const PUBLIC_KEY_REGISTRATION: u64 = PUBLIC_KEY_BYTE * PUBLIC_KEY_LEN as u64;
/// Fixed cost of the ML-DSA verification precompile.
pub const ML_DSA_PRECOMPILE_BASE: u64 = 6_000;
/// Precompile cost per 32-byte word of the verified message (rounded up).
pub const ML_DSA_PRECOMPILE_WORD: u64 = 3;

/// Number of 32-byte words needed for `len` bytes, rounded up.
pub(crate) fn words(len: usize) -> u64 {
    u64::try_from(len.div_ceil(32)).unwrap_or(u64::MAX)
}

/// Intrinsic gas under Ethereum's Cancun rules (no access lists, no blobs).
pub fn ethereum_intrinsic_gas(kind: &TxKind, input: &[u8]) -> u64 {
    let zeros = u64::try_from(input.iter().filter(|b| **b == 0).count()).unwrap_or(u64::MAX);
    let len = u64::try_from(input.len()).unwrap_or(u64::MAX);
    let non_zeros = len.saturating_sub(zeros);
    let mut gas = TX_BASE
        .saturating_add(zeros.saturating_mul(TX_DATA_ZERO_BYTE))
        .saturating_add(non_zeros.saturating_mul(TX_DATA_NON_ZERO_BYTE));
    if kind.is_create() {
        gas = gas
            .saturating_add(TX_CREATE)
            .saturating_add(words(input.len()).saturating_mul(INIT_CODE_WORD));
    }
    gas
}

/// Post-quantum part of the intrinsic gas: signature verification, plus
/// key storage when the transaction registers (or carries) a public key.
pub const fn pq_intrinsic_gas(carries_public_key: bool) -> u64 {
    if carries_public_key {
        PQ_SIGNATURE_VERIFY + PUBLIC_KEY_REGISTRATION
    } else {
        PQ_SIGNATURE_VERIFY
    }
}

/// Full intrinsic gas of a signed transaction.
pub fn intrinsic_gas(tx: &SignedTransaction) -> u64 {
    ethereum_intrinsic_gas(&tx.tx.to, &tx.tx.input)
        .saturating_add(pq_intrinsic_gas(tx.public_key.is_some()))
}

/// Gas charged by the ML-DSA precompile for a message of `message_len` bytes.
pub fn ml_dsa_precompile_gas(message_len: usize) -> u64 {
    ML_DSA_PRECOMPILE_BASE.saturating_add(words(message_len).saturating_mul(ML_DSA_PRECOMPILE_WORD))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;
    use artex_primitives::Address;

    #[test]
    fn plain_transfer() {
        let to = TxKind::Call(Address::ZERO);
        assert_eq!(ethereum_intrinsic_gas(&to, &[]), 21_000);
        assert_eq!(ethereum_intrinsic_gas(&to, &[0, 1, 0, 2]), 21_000 + 2 * 4 + 2 * 16);
    }

    #[test]
    fn creation_pays_init_code_words() {
        let code = [1u8; 33]; // two words
        assert_eq!(
            ethereum_intrinsic_gas(&TxKind::Create, &code),
            21_000 + 32_000 + 33 * 16 + 2 * 2
        );
        assert_eq!(ethereum_intrinsic_gas(&TxKind::Create, &[]), 53_000);
    }

    /// Our Ethereum part must match revm's own Cancun schedule exactly.
    #[test]
    fn matches_revm_schedule() {
        let params = revm::context_interface::cfg::GasParams::new_spec(crate::evm::SPEC);
        let inputs: [&[u8]; 4] = [&[], &[0; 31], &[0, 7, 0, 0, 9], &[0x60; 1000]];
        for input in inputs {
            for kind in [TxKind::Create, TxKind::Call(Address::repeat_byte(1))] {
                let theirs = params
                    .initial_tx_gas(input, kind.is_create(), 0, 0, 0, None)
                    .initial_regular_gas();
                assert_eq!(ethereum_intrinsic_gas(&kind, input), theirs, "{kind:?} {input:?}");
            }
        }
    }

    #[test]
    fn post_quantum_costs() {
        assert_eq!(PUBLIC_KEY_REGISTRATION, 31_232);
        assert_eq!(pq_intrinsic_gas(false), 5_000);
        assert_eq!(pq_intrinsic_gas(true), 36_232);
    }

    #[test]
    fn precompile_gas_rounds_words_up() {
        assert_eq!(ml_dsa_precompile_gas(0), 6_000);
        assert_eq!(ml_dsa_precompile_gas(1), 6_003);
        assert_eq!(ml_dsa_precompile_gas(32), 6_003);
        assert_eq!(ml_dsa_precompile_gas(33), 6_006);
    }
}
