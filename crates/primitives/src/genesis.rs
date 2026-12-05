//! Genesis configuration: the initial state of a network.

use crate::{Header, Validator, ValidatorSet, ValidatorSetError};
use alloy_primitives::{Address, B256, Bloom, Bytes, U256, keccak256};
use std::collections::BTreeSet;

/// An account funded at genesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisAccount {
    /// Account address.
    pub address: Address,
    /// Initial balance in wei.
    pub balance: U256,
}

/// Everything needed to start a network from block 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    /// Network identifier, distinct from every other EVM chain.
    pub chain_id: u64,
    /// Genesis time, Unix milliseconds.
    pub timestamp_ms: u64,
    /// Block gas limit.
    pub gas_limit: u64,
    /// Initial EIP-1559 base fee, in wei.
    pub base_fee_per_gas: u64,
    /// Initial coin distribution.
    pub accounts: Vec<GenesisAccount>,
    /// Initial validators.
    pub validators: Vec<Validator>,
}

/// Reasons a genesis configuration is invalid.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum GenesisError {
    /// Chain id 0 is reserved.
    #[error("chain id must be non-zero")]
    ZeroChainId,
    /// The same address is funded twice.
    #[error("duplicate genesis account {0}")]
    DuplicateAccount(Address),
    /// Total supply exceeds `U256::MAX`.
    #[error("total supply overflows")]
    SupplyOverflow,
    /// The block gas limit is zero.
    #[error("gas limit must be non-zero")]
    ZeroGasLimit,
    /// Bad validator set.
    #[error(transparent)]
    Validators(#[from] ValidatorSetError),
}

impl Genesis {
    /// Validate the configuration and return the initial validator set.
    pub fn validate(&self) -> Result<ValidatorSet, GenesisError> {
        if self.chain_id == 0 {
            return Err(GenesisError::ZeroChainId);
        }
        if self.gas_limit == 0 {
            return Err(GenesisError::ZeroGasLimit);
        }
        let mut seen = BTreeSet::new();
        let mut supply = U256::ZERO;
        for a in &self.accounts {
            if !seen.insert(a.address) {
                return Err(GenesisError::DuplicateAccount(a.address));
            }
            supply = supply.checked_add(a.balance).ok_or(GenesisError::SupplyOverflow)?;
        }
        Ok(ValidatorSet::new(self.validators.clone())?)
    }

    /// Total coins created at genesis.
    pub fn total_supply(&self) -> U256 {
        self.accounts.iter().fold(U256::ZERO, |s, a| s.saturating_add(a.balance))
    }

    /// Build the genesis header once storage has computed the state root.
    pub fn header(&self, state_root: B256) -> Result<Header, GenesisError> {
        let set = self.validate()?;
        Ok(Header {
            chain_id: self.chain_id,
            parent_hash: B256::ZERO,
            number: 0,
            timestamp_ms: self.timestamp_ms,
            proposer: Address::ZERO,
            validators_hash: set.hash(),
            state_root,
            tx_root: keccak256([]),
            receipts_root: keccak256([]),
            logs_bloom: Bloom::ZERO,
            gas_used: 0,
            gas_limit: self.gas_limit,
            base_fee_per_gas: self.base_fee_per_gas,
            extra_data: Bytes::from_static(b"Artex genesis"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ONE_COIN;
    use artex_crypto::Keypair;

    fn genesis() -> Genesis {
        let v = Keypair::from_seed(&[1; 32]);
        Genesis {
            chain_id: 7777,
            timestamp_ms: 1_767_225_600_000,
            gas_limit: 30_000_000,
            base_fee_per_gas: 1_000_000_000,
            accounts: vec![
                GenesisAccount { address: Address::repeat_byte(1), balance: ONE_COIN },
                GenesisAccount { address: Address::repeat_byte(2), balance: ONE_COIN },
            ],
            validators: vec![Validator { public_key: v.public_key(), voting_power: 1 }],
        }
    }

    #[test]
    fn valid_genesis() {
        let g = genesis();
        let set = g.validate().unwrap();
        assert_eq!(g.total_supply(), ONE_COIN * U256::from(2u64));
        let h = g.header(B256::repeat_byte(7)).unwrap();
        assert_eq!(h.number, 0);
        assert_eq!(h.validators_hash, set.hash());
        assert!(h.extra_data.len() <= Header::MAX_EXTRA_DATA);
    }

    #[test]
    fn rejects_bad_configs() {
        let mut g = genesis();
        g.chain_id = 0;
        assert_eq!(g.validate(), Err(GenesisError::ZeroChainId));

        let mut g = genesis();
        g.accounts[1].address = g.accounts[0].address;
        assert!(matches!(g.validate(), Err(GenesisError::DuplicateAccount(_))));

        let mut g = genesis();
        g.accounts[0].balance = U256::MAX;
        assert_eq!(g.validate(), Err(GenesisError::SupplyOverflow));

        let mut g = genesis();
        g.validators.clear();
        assert!(matches!(g.validate(), Err(GenesisError::Validators(_))));

        let mut g = genesis();
        g.gas_limit = 0;
        assert_eq!(g.validate(), Err(GenesisError::ZeroGasLimit));
    }
}
