//! Minimal Solidity ABI encoding for calls with static arguments.
//!
//! `encode_call("transfer(address,uint256)", ["0x…", "1000"])` gives the
//! 4-byte selector followed by one 32-byte word per argument. Supported
//! types: `address`, `bool`, `uint8` … `uint256` (`uint` = `uint256`) and
//! `bytes1` … `bytes32`. Dynamic types (`string`, `bytes`, arrays) and
//! signed integers are refused rather than encoded wrongly.

use crate::WalletError;
use artex_crypto::keccak256;
use artex_primitives::U256;

/// One ABI word.
pub type Word = [u8; 32];

/// Split `name(type,type)` into the name and canonical type names.
pub fn parse_signature(signature: &str) -> Result<(String, Vec<String>), WalletError> {
    let compact: String = signature.chars().filter(|c| !c.is_whitespace()).collect();
    let bad = || WalletError::input(format!("invalid function signature {signature:?}"));
    let (name, rest) = compact.split_once('(').ok_or_else(bad)?;
    let inner = rest.strip_suffix(')').ok_or_else(bad)?;
    if inner.contains('(') || inner.contains(')') {
        return Err(bad());
    }
    let types = if inner.is_empty() {
        Vec::new()
    } else {
        inner
            .split(',')
            .map(|t| match t {
                "uint" => "uint256".to_string(),
                other => other.to_string(),
            })
            .collect()
    };
    Ok((name.to_string(), types))
}

/// The canonical signature (`name(t1,t2)`) used for the selector.
fn canonical(name: &str, types: &[String]) -> String {
    format!("{name}({})", types.join(","))
}

/// First four bytes of `keccak256(signature)`.
pub fn selector(signature: &str) -> Result<[u8; 4], WalletError> {
    let (name, types) = parse_signature(signature)?;
    if name.is_empty() {
        return Err(WalletError::input("a function call needs a name"));
    }
    let hash = keccak256(canonical(&name, &types).as_bytes());
    let mut out = [0u8; 4];
    out.copy_from_slice(&hash[..4]);
    Ok(out)
}

fn parse_uint(value: &str) -> Result<U256, WalletError> {
    let v = value.trim();
    let parsed = match v.strip_prefix("0x") {
        Some(h) => U256::from_str_radix(h, 16),
        None => U256::from_str_radix(v, 10),
    };
    parsed.map_err(|_| WalletError::input(format!("invalid unsigned integer {value:?}")))
}

/// Encode one argument of type `ty`.
pub fn encode_arg(ty: &str, value: &str) -> Result<Word, WalletError> {
    let mut word = [0u8; 32];
    let unsupported = || WalletError::input(format!("unsupported ABI type {ty:?}"));
    if ty == "address" {
        let hex_part = value.trim().strip_prefix("0x").unwrap_or(value.trim());
        let bytes = hex::decode(hex_part)
            .ok()
            .filter(|b| b.len() == 20)
            .ok_or_else(|| WalletError::input(format!("invalid address {value:?}")))?;
        word[12..].copy_from_slice(&bytes);
    } else if ty == "bool" {
        word[31] = match value.trim() {
            "true" | "1" => 1,
            "false" | "0" => 0,
            _ => return Err(WalletError::input(format!("invalid bool {value:?}"))),
        };
    } else if let Some(bits) = ty.strip_prefix("uint") {
        let bits: usize = bits.parse().map_err(|_| unsupported())?;
        if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
            return Err(unsupported());
        }
        let v = parse_uint(value)?;
        if v.bit_len() > bits {
            return Err(WalletError::input(format!("{value} does not fit in {ty}")));
        }
        word = v.to_be_bytes::<32>();
    } else if let Some(len) = ty.strip_prefix("bytes") {
        let len: usize = len.parse().map_err(|_| unsupported())?;
        if len == 0 || len > 32 {
            return Err(unsupported());
        }
        let hex_part = value.trim().strip_prefix("0x").unwrap_or(value.trim());
        let bytes = hex::decode(hex_part)
            .ok()
            .filter(|b| b.len() == len)
            .ok_or_else(|| WalletError::input(format!("{ty} needs exactly {len} hex bytes")))?;
        word[..len].copy_from_slice(&bytes);
    } else {
        return Err(unsupported());
    }
    Ok(word)
}

/// Encode `args` as the static types `types` (no selector).
pub fn encode_args(types: &[String], args: &[String]) -> Result<Vec<u8>, WalletError> {
    if types.len() != args.len() {
        return Err(WalletError::input(format!(
            "{} arguments given for {} parameters",
            args.len(),
            types.len()
        )));
    }
    let mut out = Vec::with_capacity(types.len().saturating_mul(32));
    for (ty, arg) in types.iter().zip(args) {
        out.extend_from_slice(&encode_arg(ty, arg)?);
    }
    Ok(out)
}

/// Selector of `signature` followed by the encoded `args`.
pub fn encode_call(signature: &str, args: &[String]) -> Result<Vec<u8>, WalletError> {
    let (_, types) = parse_signature(signature)?;
    let mut out = selector(signature)?.to_vec();
    out.extend_from_slice(&encode_args(&types, args)?);
    Ok(out)
}

/// Constructor arguments: `signature` is `constructor(types…)` or just
/// `(types…)`; only the arguments are encoded (they follow the init code).
pub fn encode_constructor(signature: &str, args: &[String]) -> Result<Vec<u8>, WalletError> {
    let (_, types) = parse_signature(signature)?;
    encode_args(&types, args)
}

/// The first word of call output as an unsigned integer.
pub fn decode_uint(output: &[u8]) -> Option<U256> {
    output.get(..32).map(U256::from_be_slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_selectors() {
        assert_eq!(hex::encode(selector("transfer(address,uint256)").unwrap()), "a9059cbb");
        assert_eq!(hex::encode(selector("balanceOf(address)").unwrap()), "70a08231");
        assert_eq!(hex::encode(selector("totalSupply()").unwrap()), "18160ddd");
        // Whitespace and `uint` aliases are canonicalised.
        assert_eq!(
            selector("transfer( address , uint )").unwrap(),
            selector("transfer(address,uint256)").unwrap()
        );
    }

    #[test]
    fn encodes_static_arguments() {
        let addr = format!("0x{}", "ab".repeat(20));
        let data =
            encode_call("transfer(address,uint256)", &[addr.clone(), "0x10".into()]).unwrap();
        assert_eq!(data.len(), 4 + 64);
        assert_eq!(&data[4..16], &[0u8; 12]);
        assert_eq!(&data[16..36], &[0xab; 20]);
        assert_eq!(data[67], 16);
        let ctor = encode_constructor(
            "constructor(uint256,bool,bytes2)",
            &["1".into(), "true".into(), "0xbeef".into()],
        )
        .unwrap();
        assert_eq!(ctor.len(), 96);
        assert_eq!(ctor[31], 1);
        assert_eq!(ctor[63], 1);
        assert_eq!(&ctor[64..66], &[0xbe, 0xef]);
        assert_eq!(decode_uint(&ctor), Some(U256::from(1)));
        assert_eq!(decode_uint(&[1, 2]), None);
    }

    #[test]
    fn refuses_what_it_cannot_encode() {
        let cases: Vec<(&str, Vec<&str>)> = vec![
            ("f(string)", vec!["x"]),
            ("f(int256)", vec!["1"]),
            ("f(uint256[])", vec!["1"]),
            ("f(uint7)", vec!["1"]),
            ("f(uint8)", vec!["256"]),
            ("f(bytes33)", vec!["0x00"]),
            ("f(bytes2)", vec!["0x00"]),
            ("f(address)", vec!["0x1234"]),
            ("f(bool)", vec!["yes"]),
            ("f(uint256)", vec![]),
            ("f(uint256", vec!["1"]),
            ("(uint256)", vec!["1"]),
        ];
        for (sig, args) in cases {
            let args: Vec<String> = args.into_iter().map(String::from).collect();
            assert!(encode_call(sig, &args).is_err(), "{sig} {args:?}");
        }
    }
}
