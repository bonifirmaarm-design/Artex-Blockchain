//! The database handle and the [`BlockStore`] / [`StateStore`] implementation.

use crate::codec::{
    db, decode, decode_location, encode_account, encode_location, storage_key, storage_range,
};
use crate::root::{self, RootOutcome};
use crate::snapshot::Snapshot;
use crate::tables::*;
use alloy_primitives::{B256, keccak256};
use alloy_trie::root::state_root_unhashed;
use alloy_trie::{EMPTY_ROOT_HASH, TrieAccount};
use artex_crypto::{SIGNATURE_LEN, Signature};
use artex_interfaces::{
    AccountChange, AccountInfo, BlockStore, StateChanges, StateStore, StateView, StorageError,
    TxLocation,
};
use artex_primitives::{
    Block, BlockHash, BlockNumber, CommitCertificate, Genesis, Header, KEY_REGISTRY_ADDRESS,
    Receipt, SignedTransaction, TxHash, merkle_root, receipts_root, rlp_encode,
};
use redb::{Database, ReadTransaction, ReadableTable, WriteTransaction};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Persistent store of blocks and state.
pub struct Store {
    pub(crate) db: Database,
    /// Serialises commits so the root computed before writing is still valid.
    commit_lock: Mutex<()>,
}

impl core::fmt::Debug for Store {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

impl Store {
    /// Open (or create) a database file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::from_db(Database::create(path).map_err(db)?)
    }

    /// A throw-away in-memory database, for tests and tooling.
    pub fn in_memory() -> Result<Self, StorageError> {
        let database = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(db)?;
        Self::from_db(database)
    }

    fn from_db(database: Database) -> Result<Self, StorageError> {
        let txn = database.begin_write().map_err(db_err)?;
        {
            // Opening a table in a write transaction creates it.
            let mut meta = txn.open_table(META).map_err(db)?;
            for t in [HEADERS, BLOCKS, CERTIFICATES, RECEIPTS] {
                txn.open_table(t).map_err(db)?;
            }
            txn.open_table(BLOCK_NUMBERS).map_err(db)?;
            for t in [TX_INDEX, ACCOUNTS, STORAGE, STORAGE_ROOTS, CODE, PUBLIC_KEYS] {
                txn.open_table(t).map_err(db)?;
            }
            let schema = meta.get(META_SCHEMA).map_err(db)?.map(|v| v.value());
            match schema {
                None => {
                    meta.insert(META_SCHEMA, SCHEMA_VERSION).map_err(db)?;
                }
                Some(SCHEMA_VERSION) => {}
                Some(v) => {
                    return Err(StorageError::InvalidData(format!(
                        "database schema {v}, this node supports {SCHEMA_VERSION}"
                    )));
                }
            }
        }
        txn.commit().map_err(db)?;
        Ok(Self { db: database, commit_lock: Mutex::new(()) })
    }

    /// Write the genesis block and initial state, or check that an existing
    /// database was created from the same genesis. Returns the genesis header.
    pub fn init_genesis(&self, genesis: &Genesis) -> Result<Header, StorageError> {
        genesis.validate().map_err(|e| StorageError::InvalidData(format!("genesis: {e}")))?;
        let _guard = self.lock();

        let mut changes = StateChanges::default();
        changes.accounts.insert(KEY_REGISTRY_ADDRESS, updated(1, Default::default()));
        for a in &genesis.accounts {
            if a.address == KEY_REGISTRY_ADDRESS {
                return Err(StorageError::InvalidData("genesis funds the key registry".into()));
            }
            let info = AccountInfo { balance: a.balance, ..Default::default() };
            changes.accounts.insert(a.address, updated(0, info));
        }

        // The genesis root depends only on the configuration, never on what
        // the database currently holds.
        let root = state_root_unhashed(changes.accounts.iter().filter_map(|(a, c)| match c {
            AccountChange::Updated { info, .. } => Some((
                *a,
                TrieAccount::new(info.nonce, info.balance, EMPTY_ROOT_HASH, info.code_hash),
            )),
            AccountChange::Deleted => None,
        }));
        let header =
            genesis.header(root).map_err(|e| StorageError::InvalidData(format!("genesis: {e}")))?;

        let rtxn = self.read()?;
        if let Some(head) = head_number(&rtxn)? {
            let existing = read_header(&rtxn, 0)?.ok_or(StorageError::Corrupted(format!(
                "head is {head} but genesis header is missing"
            )))?;
            if existing.hash() != header.hash() {
                return Err(StorageError::InvalidData(format!(
                    "database was created from a different genesis ({})",
                    existing.hash()
                )));
            }
            return Ok(existing);
        }
        drop(rtxn);

        let genesis_block = Block {
            header: header.clone(),
            // Genesis has no proposer; its signature field is all zeros.
            signature: Signature::from_bytes(&[0u8; SIGNATURE_LEN])
                .map_err(|e| StorageError::InvalidData(e.to_string()))?,
            transactions: vec![],
        };
        let wtxn = self.db.begin_write().map_err(db_err)?;
        write_block(&wtxn, &genesis_block, &[], None, &[])?;
        write_state(&wtxn, &changes, &BTreeMap::new())?;
        wtxn.open_table(META).map_err(db)?.insert(META_HEAD, 0).map_err(db)?;
        wtxn.commit().map_err(db)?;
        Ok(header)
    }

    /// Snapshot of the head state (concrete type; see also
    /// [`StateStore::latest_state`]).
    pub fn snapshot(&self) -> Result<Snapshot, StorageError> {
        let txn = self.read()?;
        let head = head_number(&txn)?.ok_or(StorageError::Uninitialised)?;
        let header = read_header(&txn, head)?
            .ok_or_else(|| StorageError::Corrupted(format!("missing head header {head}")))?;
        Ok(Snapshot::new(txn, header.state_root))
    }

    fn read(&self) -> Result<ReadTransaction, StorageError> {
        self.db.begin_read().map_err(db_err)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        // A panic while holding the lock cannot leave the database
        // half-written (redb transactions are atomic), so recover.
        self.commit_lock.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn db_err(e: redb::TransactionError) -> StorageError {
    db(e)
}

fn updated(nonce: u64, info: AccountInfo) -> AccountChange {
    AccountChange::Updated {
        info: AccountInfo { nonce, ..info },
        wipe_storage: false,
        storage: BTreeMap::new(),
        code: None,
        public_key: None,
    }
}

fn head_number(txn: &ReadTransaction) -> Result<Option<BlockNumber>, StorageError> {
    let meta = txn.open_table(META).map_err(db)?;
    Ok(meta.get(META_HEAD).map_err(db)?.map(|v| v.value()))
}

fn read_header(txn: &ReadTransaction, number: BlockNumber) -> Result<Option<Header>, StorageError> {
    let t = txn.open_table(HEADERS).map_err(db)?;
    t.get(number).map_err(db)?.map(|v| decode("header", v.value())).transpose()
}

fn read_block(txn: &ReadTransaction, number: BlockNumber) -> Result<Option<Block>, StorageError> {
    let t = txn.open_table(BLOCKS).map_err(db)?;
    t.get(number).map_err(db)?.map(|v| decode("block", v.value())).transpose()
}

fn read_location(txn: &ReadTransaction, hash: &TxHash) -> Result<Option<TxLocation>, StorageError> {
    let t = txn.open_table(TX_INDEX).map_err(db)?;
    let Some(v) = t.get(hash.as_slice()).map_err(db)? else {
        return Ok(None);
    };
    decode_location(v.value(), |n| {
        read_header(txn, n)?
            .map(|h| h.hash())
            .ok_or_else(|| StorageError::Corrupted(format!("tx index points to missing block {n}")))
    })
    .map(Some)
}

/// Write a block and index its transactions; `tx_hashes` are the hashes of
/// `block.transactions`, in order.
fn write_block(
    txn: &WriteTransaction,
    block: &Block,
    tx_hashes: &[TxHash],
    certificate: Option<&CommitCertificate>,
    receipts: &[Receipt],
) -> Result<(), StorageError> {
    let n = block.header.number;
    let hash = block.hash();
    txn.open_table(HEADERS)
        .map_err(db)?
        .insert(n, rlp_encode(&block.header).as_slice())
        .map_err(db)?;
    txn.open_table(BLOCKS).map_err(db)?.insert(n, block.encode_bytes().as_slice()).map_err(db)?;
    txn.open_table(BLOCK_NUMBERS).map_err(db)?.insert(hash.as_slice(), n).map_err(db)?;
    if let Some(c) = certificate {
        txn.open_table(CERTIFICATES)
            .map_err(db)?
            .insert(n, rlp_encode(c).as_slice())
            .map_err(db)?;
    }
    txn.open_table(RECEIPTS)
        .map_err(db)?
        .insert(n, rlp_encode(&receipts.to_vec()).as_slice())
        .map_err(db)?;
    let mut index = txn.open_table(TX_INDEX).map_err(db)?;
    for (i, hash) in tx_hashes.iter().enumerate() {
        let i = u32::try_from(i).map_err(|_| StorageError::InvalidData("too many txs".into()))?;
        // A hash already indexed (earlier block, or earlier in this one) is
        // a replay; overwriting would orphan the first inclusion.
        if index.insert(hash.as_slice(), encode_location(n, i).as_slice()).map_err(db)?.is_some() {
            return Err(StorageError::InvalidData(format!(
                "transaction {hash} is already in the chain"
            )));
        }
    }
    Ok(())
}

fn write_state(
    txn: &WriteTransaction,
    changes: &StateChanges,
    storage_roots: &BTreeMap<alloy_primitives::Address, B256>,
) -> Result<(), StorageError> {
    let mut accounts = txn.open_table(ACCOUNTS).map_err(db)?;
    let mut storage = txn.open_table(STORAGE).map_err(db)?;
    let mut roots = txn.open_table(STORAGE_ROOTS).map_err(db)?;
    let mut code_table = txn.open_table(CODE).map_err(db)?;
    let mut keys = txn.open_table(PUBLIC_KEYS).map_err(db)?;

    for (address, change) in &changes.accounts {
        let addr = address.as_slice();
        let wipe = match change {
            AccountChange::Deleted => {
                accounts.remove(addr).map_err(db)?;
                true
            }
            AccountChange::Updated { wipe_storage, .. } => *wipe_storage,
        };
        if wipe {
            let (start, end) = storage_range(address);
            storage.retain_in(start.as_slice()..=end.as_slice(), |_, _| false).map_err(db)?;
        }
        if let AccountChange::Updated { info, storage: slots, code, public_key, .. } = change {
            accounts.insert(addr, encode_account(info).as_slice()).map_err(db)?;
            for (slot, value) in slots {
                let key = storage_key(address, slot);
                if value.is_zero() {
                    storage.remove(key.as_slice()).map_err(db)?;
                } else {
                    storage
                        .insert(key.as_slice(), value.to_be_bytes::<32>().as_slice())
                        .map_err(db)?;
                }
            }
            if let Some(code) = code {
                code_table.insert(keccak256(code).as_slice(), code.as_ref()).map_err(db)?;
            }
            if let Some(pk) = public_key {
                let existing = keys.get(addr).map_err(db)?.map(|v| v.value().to_vec());
                match existing {
                    Some(old) if old != pk.as_bytes() => {
                        return Err(StorageError::InvalidData(format!(
                            "{address} already has a different public key"
                        )));
                    }
                    Some(_) => {}
                    None => {
                        keys.insert(addr, pk.as_bytes()).map_err(db)?;
                    }
                }
            }
        }
        match storage_roots.get(address) {
            Some(r) if *r != EMPTY_ROOT_HASH => {
                roots.insert(addr, r.as_slice()).map_err(db)?;
            }
            _ => {
                roots.remove(addr).map_err(db)?;
            }
        }
    }
    Ok(())
}

impl BlockStore for Store {
    fn head(&self) -> Result<Header, StorageError> {
        let txn = self.read()?;
        let head = head_number(&txn)?.ok_or(StorageError::Uninitialised)?;
        read_header(&txn, head)?
            .ok_or_else(|| StorageError::Corrupted(format!("missing head header {head}")))
    }

    fn header_by_number(&self, number: BlockNumber) -> Result<Option<Header>, StorageError> {
        read_header(&self.read()?, number)
    }

    fn block_by_hash(&self, hash: &BlockHash) -> Result<Option<Block>, StorageError> {
        let txn = self.read()?;
        let n = {
            let t = txn.open_table(BLOCK_NUMBERS).map_err(db)?;
            t.get(hash.as_slice()).map_err(db)?.map(|v| v.value())
        };
        match n {
            Some(n) => read_block(&txn, n),
            None => Ok(None),
        }
    }

    fn block_by_number(&self, number: BlockNumber) -> Result<Option<Block>, StorageError> {
        read_block(&self.read()?, number)
    }

    fn certificate(&self, number: BlockNumber) -> Result<Option<CommitCertificate>, StorageError> {
        let txn = self.read()?;
        let t = txn.open_table(CERTIFICATES).map_err(db)?;
        t.get(number).map_err(db)?.map(|v| decode("certificate", v.value())).transpose()
    }

    fn transaction(
        &self,
        hash: &TxHash,
    ) -> Result<Option<(SignedTransaction, TxLocation)>, StorageError> {
        let txn = self.read()?;
        let Some(loc) = read_location(&txn, hash)? else {
            return Ok(None);
        };
        let block = read_block(&txn, loc.block_number)?.ok_or_else(|| {
            StorageError::Corrupted(format!("missing block {}", loc.block_number))
        })?;
        let tx = block
            .transactions
            .get(usize::try_from(loc.index).unwrap_or(usize::MAX))
            .cloned()
            .ok_or_else(|| StorageError::Corrupted("tx index out of range".into()))?;
        Ok(Some((tx, loc)))
    }

    fn receipt(&self, hash: &TxHash) -> Result<Option<Receipt>, StorageError> {
        let txn = self.read()?;
        let Some(loc) = read_location(&txn, hash)? else {
            return Ok(None);
        };
        let t = txn.open_table(RECEIPTS).map_err(db)?;
        let receipts: Vec<Receipt> = match t.get(loc.block_number).map_err(db)? {
            Some(v) => decode("receipts", v.value())?,
            None => return Err(StorageError::Corrupted("missing receipts".into())),
        };
        receipts
            .get(usize::try_from(loc.index).unwrap_or(usize::MAX))
            .cloned()
            .map(Some)
            .ok_or_else(|| StorageError::Corrupted("receipt index out of range".into()))
    }

    fn block_receipts(&self, number: BlockNumber) -> Result<Option<Vec<Receipt>>, StorageError> {
        let txn = self.read()?;
        let t = txn.open_table(RECEIPTS).map_err(db)?;
        match t.get(number).map_err(db)? {
            Some(v) => decode("receipts", v.value()).map(Some),
            None => Ok(None),
        }
    }
}

impl StateStore for Store {
    fn latest_state(&self) -> Result<Arc<dyn StateView>, StorageError> {
        Ok(Arc::new(self.snapshot()?))
    }

    fn state_root_with(&self, changes: &StateChanges) -> Result<B256, StorageError> {
        let txn = self.read()?;
        let eff = root::effective_changes(&txn, changes)?;
        Ok(root::compute(&txn, &eff)?.root)
    }

    fn commit(
        &self,
        block: &Block,
        certificate: &CommitCertificate,
        receipts: &[Receipt],
        changes: &StateChanges,
    ) -> Result<(), StorageError> {
        let _guard = self.lock();
        let hash = block.hash();
        let number = block.header.number;

        let rtxn = self.read()?;
        let head = head_number(&rtxn)?.ok_or(StorageError::Uninitialised)?;
        if number == head {
            // Idempotent re-commit of the head block (e.g. after a restart).
            let existing = read_header(&rtxn, head)?;
            if existing.as_ref().map(Header::hash) == Some(hash) {
                return Ok(());
            }
        }
        let expected =
            head.checked_add(1).ok_or(StorageError::InvalidData("height overflow".into()))?;
        if number != expected {
            return Err(StorageError::NonSequential { expected, got: number });
        }
        let parent = read_header(&rtxn, head)?
            .ok_or_else(|| StorageError::Corrupted(format!("missing head header {head}")))?;
        if block.header.parent_hash != parent.hash() {
            return Err(StorageError::WrongParent);
        }
        if certificate.height != number || certificate.block_hash != hash {
            return Err(StorageError::InvalidData("certificate is for another block".into()));
        }
        if receipts.len() != block.transactions.len() {
            return Err(StorageError::InvalidData(format!(
                "{} receipts for {} transactions",
                receipts.len(),
                block.transactions.len()
            )));
        }
        // The block hash (and so the certificate) covers only the header:
        // the body and the receipts must be the ones it commits to.
        let tx_hashes: Vec<TxHash> =
            block.transactions.iter().map(SignedTransaction::hash).collect();
        if merkle_root(&tx_hashes) != block.header.tx_root {
            return Err(StorageError::InvalidData("transactions do not match tx_root".into()));
        }
        if receipts_root(receipts) != block.header.receipts_root {
            return Err(StorageError::InvalidData("receipts do not match receipts_root".into()));
        }

        let eff = root::effective_changes(&rtxn, changes)?;
        let RootOutcome { root, storage_roots } = root::compute(&rtxn, &eff)?;
        if root != block.header.state_root {
            return Err(StorageError::StateRootMismatch {
                expected: block.header.state_root,
                computed: root,
            });
        }
        drop(rtxn);

        // Any error below drops `wtxn` uncommitted: redb rolls it back.
        let wtxn = self.db.begin_write().map_err(db_err)?;
        write_block(&wtxn, block, &tx_hashes, Some(certificate), receipts)?;
        write_state(&wtxn, &eff, &storage_roots)?;
        wtxn.open_table(META).map_err(db)?.insert(META_HEAD, number).map_err(db)?;
        wtxn.commit().map_err(db)
    }
}
