//! Ethereum JSON-RPC value encoding: hex quantities, hex data, block ids.
//!
//! Output follows the Ethereum conventions exactly (quantities without
//! leading zeros, lowercase `0x`-prefixed data). Input is parsed strictly
//! enough to reject garbage but tolerates what common tools send: leading
//! zeros in quantities and plain JSON integers.

use alloy_primitives::{Address, B256, Bytes, U256};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// A quantity: `0x`-prefixed hex without leading zeros (`0x0` for zero).
pub(crate) fn qty(value: impl Into<u128>) -> String {
    format!("0x{:x}", value.into())
}

/// A 256-bit quantity.
pub(crate) fn qty_u256(value: U256) -> String {
    format!("{value:#x}")
}

/// Unformatted data: `0x`-prefixed lowercase hex, two digits per byte.
pub(crate) fn data(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2).saturating_add(2));
    out.push_str("0x");
    out.push_str(&hex::encode(bytes));
    out
}

/// An address as lowercase data (as geth returns it).
pub(crate) fn address(a: &Address) -> String {
    data(a.as_slice())
}

/// A 32-byte hash.
pub(crate) fn hash(h: &B256) -> String {
    data(h.as_slice())
}

/// A `u64` index or count given as `usize`.
pub(crate) fn qty_usize(value: usize) -> String {
    qty(u64::try_from(value).unwrap_or(u64::MAX))
}

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

fn strip_0x(s: &str) -> Option<&str> {
    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
}

/// Significant hex digits of a quantity, without leading zeros.
fn quantity_digits(s: &str) -> Result<&str, String> {
    let digits = strip_0x(s).ok_or_else(|| format!("quantity {s:?} lacks the 0x prefix"))?;
    if digits.is_empty() {
        return Err("empty hex quantity".into());
    }
    // Checked explicitly: `from_str_radix` would also accept a leading '+'.
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid hex quantity {s:?}"));
    }
    Ok(digits.trim_start_matches('0'))
}

/// Parse a hex quantity into a `u64`.
pub(crate) fn parse_u64(s: &str) -> Result<u64, String> {
    let digits = quantity_digits(s)?;
    if digits.is_empty() {
        return Ok(0);
    }
    if digits.len() > 16 {
        return Err("quantity does not fit in 64 bits".into());
    }
    u64::from_str_radix(digits, 16).map_err(|e| e.to_string())
}

/// Parse a hex quantity into a `u128`.
pub(crate) fn parse_u128(s: &str) -> Result<u128, String> {
    let digits = quantity_digits(s)?;
    if digits.is_empty() {
        return Ok(0);
    }
    if digits.len() > 32 {
        return Err("quantity does not fit in 128 bits".into());
    }
    u128::from_str_radix(digits, 16).map_err(|e| e.to_string())
}

/// Parse a hex quantity into a `U256`.
pub(crate) fn parse_u256(s: &str) -> Result<U256, String> {
    let digits = quantity_digits(s)?;
    if digits.is_empty() {
        return Ok(U256::ZERO);
    }
    if digits.len() > 64 {
        return Err("quantity does not fit in 256 bits".into());
    }
    U256::from_str_radix(digits, 16).map_err(|e| e.to_string())
}

/// Parse `0x`-prefixed data of any (even) length.
pub(crate) fn parse_bytes(s: &str) -> Result<Bytes, String> {
    let digits = strip_0x(s).ok_or_else(|| "hex data lacks the 0x prefix".to_string())?;
    hex::decode(digits).map(Bytes::from).map_err(|e| format!("invalid hex data: {e}"))
}

/// Parse exactly `N` bytes of `0x`-prefixed data.
pub(crate) fn parse_fixed<const N: usize>(s: &str, what: &str) -> Result<[u8; N], String> {
    let digits = strip_0x(s).ok_or_else(|| format!("{what} lacks the 0x prefix"))?;
    if digits.len() != N.saturating_mul(2) {
        return Err(format!("{what} must be {N} bytes"));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(digits, &mut out).map_err(|e| format!("invalid {what}: {e}"))?;
    Ok(out)
}

fn integer<E: serde::de::Error>(n: &serde_json::Number) -> Result<u64, E> {
    n.as_u64().ok_or_else(|| E::custom("expected a non-negative integer"))
}

/// A `u64` quantity parameter (hex string or JSON integer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Qty(pub u64);

impl<'de> Deserialize<'de> for Qty {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::String(s) => parse_u64(&s).map(Self).map_err(D::Error::custom),
            Value::Number(n) => integer(&n).map(Self),
            _ => Err(D::Error::custom("expected a hex quantity")),
        }
    }
}

/// A `u128` quantity parameter (fees, gas prices).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Qty128(pub u128);

impl<'de> Deserialize<'de> for Qty128 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::String(s) => parse_u128(&s).map(Self).map_err(D::Error::custom),
            Value::Number(n) => integer(&n).map(|v| Self(u128::from(v))),
            _ => Err(D::Error::custom("expected a hex quantity")),
        }
    }
}

/// A `U256` quantity parameter (values, storage slots).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Qty256(pub U256);

impl<'de> Deserialize<'de> for Qty256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::String(s) => parse_u256(&s).map(Self).map_err(D::Error::custom),
            Value::Number(n) => integer(&n).map(|v| Self(U256::from(v))),
            _ => Err(D::Error::custom("expected a hex quantity")),
        }
    }
}

/// An address parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HexAddress(pub Address);

impl<'de> Deserialize<'de> for HexAddress {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_fixed::<20>(&s, "address").map(|b| Self(Address::from(b))).map_err(D::Error::custom)
    }
}

/// A 32-byte hash parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HexHash(pub B256);

impl<'de> Deserialize<'de> for HexHash {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_fixed::<32>(&s, "hash").map(|b| Self(B256::from(b))).map_err(D::Error::custom)
    }
}

/// A data parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HexBytes(pub Bytes);

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_bytes(&s).map(Self).map_err(D::Error::custom)
    }
}

/// A block selector: a tag, a height or a hash (EIP-1898).
///
/// Every committed block is final, so `safe` and `finalized` mean the same
/// as `latest`. There is no pending block: `pending` is the head too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockId {
    /// The head block.
    Latest,
    /// The genesis block.
    Earliest,
    /// The head block (no pending block is built by the RPC).
    Pending,
    /// The head block (every committed block is final).
    Safe,
    /// The head block (every committed block is final).
    Finalized,
    /// A block by height.
    Number(u64),
    /// A block by hash.
    Hash(B256),
}

impl BlockId {
    /// Whether the selector follows the head (a tag other than `earliest`).
    pub(crate) fn follows_head(self) -> bool {
        matches!(self, Self::Latest | Self::Pending | Self::Safe | Self::Finalized)
    }

    fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s {
            "latest" => Self::Latest,
            "earliest" => Self::Earliest,
            "pending" => Self::Pending,
            "safe" => Self::Safe,
            "finalized" => Self::Finalized,
            // A 32-byte hex string is a block hash (as geth accepts it).
            _ if s.len() == 66 && strip_0x(s).is_some() => {
                Self::Hash(B256::from(parse_fixed::<32>(s, "block hash")?))
            }
            _ => Self::Number(parse_u64(s).map_err(|e| format!("invalid block id: {e}"))?),
        })
    }

    fn from_value(v: Value) -> Result<Self, String> {
        match v {
            Value::String(s) => Self::from_str(&s),
            Value::Number(n) => {
                n.as_u64().map(Self::Number).ok_or_else(|| "invalid block number".to_string())
            }
            Value::Object(mut map) => {
                if let Some(h) = map.remove("blockHash") {
                    let Value::String(s) = h else {
                        return Err("blockHash must be a string".into());
                    };
                    let id = Self::Hash(B256::from(parse_fixed::<32>(&s, "block hash")?));
                    match map.remove("requireCanonical") {
                        // Every committed block is canonical.
                        None | Some(Value::Bool(_)) | Some(Value::Null) => Ok(id),
                        Some(_) => Err("requireCanonical must be a boolean".into()),
                    }
                } else if let Some(n) = map.remove("blockNumber") {
                    match n {
                        Value::String(_) | Value::Number(_) => Self::from_value(n),
                        _ => Err("blockNumber must be a quantity or a tag".into()),
                    }
                } else {
                    Err("block object needs blockHash or blockNumber".into())
                }
            }
            _ => Err("expected a block number, tag or hash".into()),
        }
    }
}

impl<'de> Deserialize<'de> for BlockId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::from_value(Value::deserialize(d)?).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(json: &str) -> Result<BlockId, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn quantities_have_no_leading_zeros() {
        assert_eq!(qty(0u64), "0x0");
        assert_eq!(qty(255u64), "0xff");
        assert_eq!(qty(u128::MAX), format!("0x{}", "f".repeat(32)));
        assert_eq!(qty_u256(U256::ZERO), "0x0");
        assert_eq!(qty_u256(U256::from(4096u64)), "0x1000");
        assert_eq!(data(&[]), "0x");
        assert_eq!(data(&[0, 1, 0xab]), "0x0001ab");
        assert_eq!(address(&Address::repeat_byte(0xAB)), format!("0x{}", "ab".repeat(20)));
    }

    #[test]
    fn parses_quantities() {
        assert_eq!(parse_u64("0x0"), Ok(0));
        assert_eq!(parse_u64("0x00"), Ok(0));
        assert_eq!(parse_u64("0x1f"), Ok(31));
        assert_eq!(parse_u64("0X1F"), Ok(31));
        assert_eq!(parse_u64("0x0000000000000000000001"), Ok(1));
        assert_eq!(parse_u64("0xffffffffffffffff"), Ok(u64::MAX));
        for bad in ["", "0x", "12", "0x+1", "0x-1", "0xg", "0x1 ", "0x10000000000000000"] {
            assert!(parse_u64(bad).is_err(), "{bad:?} accepted");
        }
        assert_eq!(parse_u128("0xde0b6b3a7640000"), Ok(1_000_000_000_000_000_000));
        assert!(parse_u128(&format!("0x1{}", "0".repeat(32))).is_err());
        assert_eq!(parse_u256(&format!("0x{}", "f".repeat(64))), Ok(U256::MAX));
        assert!(parse_u256(&format!("0x1{}", "0".repeat(64))).is_err());
    }

    #[test]
    fn parses_data() {
        assert_eq!(parse_bytes("0x"), Ok(Bytes::new()));
        assert_eq!(parse_bytes("0xAbCd"), Ok(Bytes::from_static(&[0xab, 0xcd])));
        assert!(parse_bytes("0xabc").is_err(), "odd length");
        assert!(parse_bytes("abcd").is_err(), "no prefix");
        assert!(parse_bytes("0xzz").is_err());
        assert!(parse_fixed::<20>("0x00", "address").is_err());
        assert!(serde_json::from_str::<HexAddress>("\"0x1234\"").is_err());
        let a: HexAddress = serde_json::from_str(&format!("\"0x{}\"", "Aa".repeat(20))).unwrap();
        assert_eq!(a.0, Address::repeat_byte(0xaa));
    }

    #[test]
    fn parses_block_ids() {
        assert_eq!(block("\"latest\"").unwrap(), BlockId::Latest);
        assert_eq!(block("\"earliest\"").unwrap(), BlockId::Earliest);
        assert_eq!(block("\"pending\"").unwrap(), BlockId::Pending);
        assert_eq!(block("\"safe\"").unwrap(), BlockId::Safe);
        assert_eq!(block("\"finalized\"").unwrap(), BlockId::Finalized);
        assert_eq!(block("\"0x10\"").unwrap(), BlockId::Number(16));
        assert_eq!(block("16").unwrap(), BlockId::Number(16));
        let h = format!("0x{}", "11".repeat(32));
        assert_eq!(block(&format!("\"{h}\"")).unwrap(), BlockId::Hash(B256::repeat_byte(0x11)));
        assert_eq!(
            block(&format!(r#"{{"blockHash":"{h}","requireCanonical":true}}"#)).unwrap(),
            BlockId::Hash(B256::repeat_byte(0x11))
        );
        assert_eq!(block(r#"{"blockNumber":"0x2"}"#).unwrap(), BlockId::Number(2));
        assert_eq!(block(r#"{"blockNumber":"latest"}"#).unwrap(), BlockId::Latest);
        for bad in ["\"newest\"", "-1", "1.5", "null", "[]", "{}", r#"{"blockHash":1}"#] {
            assert!(block(bad).is_err(), "{bad} accepted");
        }
        assert!(BlockId::Safe.follows_head() && !BlockId::Earliest.follows_head());
    }
}
