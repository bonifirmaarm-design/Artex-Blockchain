//! Table definitions. Changing a name or layout requires a database migration.

use redb::TableDefinition;

pub(crate) type Bytes<'a> = &'a [u8];

pub(crate) const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
pub(crate) const HEADERS: TableDefinition<u64, Bytes> = TableDefinition::new("headers");
pub(crate) const BLOCKS: TableDefinition<u64, Bytes> = TableDefinition::new("blocks");
pub(crate) const BLOCK_NUMBERS: TableDefinition<Bytes, u64> = TableDefinition::new("block_numbers");
pub(crate) const CERTIFICATES: TableDefinition<u64, Bytes> = TableDefinition::new("certificates");
pub(crate) const RECEIPTS: TableDefinition<u64, Bytes> = TableDefinition::new("receipts");
pub(crate) const TX_INDEX: TableDefinition<Bytes, Bytes> = TableDefinition::new("tx_index");
pub(crate) const ACCOUNTS: TableDefinition<Bytes, Bytes> = TableDefinition::new("accounts");
pub(crate) const STORAGE: TableDefinition<Bytes, Bytes> = TableDefinition::new("storage");
pub(crate) const STORAGE_ROOTS: TableDefinition<Bytes, Bytes> =
    TableDefinition::new("storage_roots");
pub(crate) const CODE: TableDefinition<Bytes, Bytes> = TableDefinition::new("code");
pub(crate) const PUBLIC_KEYS: TableDefinition<Bytes, Bytes> = TableDefinition::new("public_keys");

/// Keys of the `META` table.
pub(crate) const META_HEAD: &str = "head";
pub(crate) const META_SCHEMA: &str = "schema_version";

/// Bumped on any incompatible layout change.
pub(crate) const SCHEMA_VERSION: u64 = 1;
