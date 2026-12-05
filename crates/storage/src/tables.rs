//! Table definitions. Changing a name or layout requires a schema bump.

use redb::TableDefinition;

pub(crate) type Bytes<'a> = &'a [u8];

pub(crate) const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
pub(crate) const HEADERS: TableDefinition<u64, Bytes> = TableDefinition::new("headers");
pub(crate) const BLOCKS: TableDefinition<u64, Bytes> = TableDefinition::new("blocks");
pub(crate) const BLOCK_NUMBERS: TableDefinition<Bytes, u64> = TableDefinition::new("block_numbers");
pub(crate) const CERTIFICATES: TableDefinition<u64, Bytes> = TableDefinition::new("certificates");
pub(crate) const RECEIPTS: TableDefinition<u64, Bytes> = TableDefinition::new("receipts");
pub(crate) const TX_INDEX: TableDefinition<Bytes, Bytes> = TableDefinition::new("tx_index");
/// Address → account record (fields, storage root, storage trie id).
pub(crate) const ACCOUNTS: TableDefinition<Bytes, Bytes> = TableDefinition::new("accounts");
/// Storage trie id ‖ slot → value (never zero).
pub(crate) const STORAGE: TableDefinition<Bytes, Bytes> = TableDefinition::new("storage");
/// Trie id ‖ path length ‖ packed path → RLP of the trie node at that path.
pub(crate) const TRIE_NODES: TableDefinition<Bytes, Bytes> = TableDefinition::new("trie_nodes");
/// Storage trie ids no account refers to any more, awaiting collection.
pub(crate) const GARBAGE: TableDefinition<u64, ()> = TableDefinition::new("storage_garbage");
pub(crate) const CODE: TableDefinition<Bytes, Bytes> = TableDefinition::new("code");
pub(crate) const PUBLIC_KEYS: TableDefinition<Bytes, Bytes> = TableDefinition::new("public_keys");

/// Keys of the `META` table.
pub(crate) const META_HEAD: &str = "head";
pub(crate) const META_SCHEMA: &str = "schema_version";
/// Next unused storage trie id (ids are never reused).
pub(crate) const META_NEXT_STORAGE_ID: &str = "next_storage_id";

/// Bumped on any incompatible layout change.
///
/// 1: state root recomputed from all accounts. 2: persisted trie nodes.
pub(crate) const SCHEMA_VERSION: u64 = 2;

/// Trie id of the account trie; storage tries get ids from 1 up.
pub(crate) const ACCOUNT_TRIE: u64 = 0;
/// Storage trie id of an account without storage.
pub(crate) const NO_STORAGE: u64 = 0;
/// First storage trie id handed out.
pub(crate) const FIRST_STORAGE_ID: u64 = 1;
