//! Amounts: whole coins with decimals (18 places, like ETH), gwei, wei.

use crate::WalletError;
use artex_primitives::{NATIVE_DECIMALS, U256};

/// `10^9`: one gwei in wei.
pub const GWEI: u128 = 1_000_000_000;

fn pow10(exp: u8) -> U256 {
    U256::from(10u64).pow(U256::from(exp))
}

/// Parse a decimal amount with up to `decimals` fractional digits into
/// base units.
fn parse_decimal(s: &str, decimals: u8) -> Result<U256, WalletError> {
    let bad = || WalletError::input(format!("invalid amount {s:?}"));
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if int.is_empty() && frac.is_empty() {
        return Err(bad());
    }
    if !int.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let frac = frac.trim_end_matches('0');
    if frac.len() > usize::from(decimals) {
        return Err(WalletError::input(format!(
            "amount {s:?} has more than {decimals} decimal places"
        )));
    }
    let int_value = if int.is_empty() {
        U256::ZERO
    } else {
        U256::from_str_radix(int, 10).map_err(|_| bad())?
    };
    let frac_value = if frac.is_empty() {
        U256::ZERO
    } else {
        let digits = u8::try_from(frac.len()).map_err(|_| bad())?;
        let padding = decimals.checked_sub(digits).ok_or_else(bad)?;
        U256::from_str_radix(frac, 10)
            .map_err(|_| bad())?
            .checked_mul(pow10(padding))
            .ok_or_else(bad)?
    };
    int_value
        .checked_mul(pow10(decimals))
        .and_then(|v| v.checked_add(frac_value))
        .ok_or_else(|| WalletError::input(format!("amount {s:?} is too large")))
}

/// Parse an amount of native coin: `1.5` (coins), `2gwei`, `100wei`.
pub fn parse_coins(s: &str) -> Result<U256, WalletError> {
    let s = s.trim();
    if let Some(wei) = s.strip_suffix("wei").filter(|w| !w.ends_with('g')) {
        return parse_decimal(wei.trim(), 0);
    }
    if let Some(gwei) = s.strip_suffix("gwei") {
        return parse_decimal(gwei.trim(), 9);
    }
    parse_decimal(s, NATIVE_DECIMALS)
}

/// Parse a fee per gas given in gwei (`1.5` = 1.5 gwei).
pub fn parse_gwei(s: &str) -> Result<u128, WalletError> {
    let wei = parse_decimal(s.trim(), 9)?;
    u128::try_from(wei).map_err(|_| WalletError::input(format!("fee {s:?} is too large")))
}

/// Format wei as whole coins without trailing zeros (`1.5`, `0`, `0.000000000000000001`).
pub fn format_coins(wei: U256) -> String {
    let one = pow10(NATIVE_DECIMALS);
    let int = wei.checked_div(one).unwrap_or_default();
    let frac = wei.checked_rem(one).unwrap_or_default();
    if frac.is_zero() {
        return int.to_string();
    }
    let digits = format!("{frac:0>width$}", width = usize::from(NATIVE_DECIMALS));
    format!("{int}.{}", digits.trim_end_matches('0'))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;
    use artex_primitives::ONE_COIN;

    #[test]
    fn parses_coins() {
        assert_eq!(parse_coins("1").unwrap(), ONE_COIN);
        assert_eq!(parse_coins("1.5").unwrap(), ONE_COIN * U256::from(3) / U256::from(2));
        assert_eq!(parse_coins("0.000000000000000001").unwrap(), U256::from(1));
        assert_eq!(parse_coins(".5").unwrap(), ONE_COIN / U256::from(2));
        assert_eq!(parse_coins("2.").unwrap(), ONE_COIN * U256::from(2));
        assert_eq!(parse_coins("1.10000000000000000000").unwrap(), parse_coins("1.1").unwrap());
        assert_eq!(parse_coins("100wei").unwrap(), U256::from(100));
        assert_eq!(parse_coins("2gwei").unwrap(), U256::from(2_000_000_000u64));
        assert_eq!(parse_coins("1.5 gwei").unwrap(), U256::from(1_500_000_000u64));
        for bad in ["", ".", "-1", "1e18", "abc", "1.0000000000000000001", "1.5wei", "0x10"] {
            assert!(parse_coins(bad).is_err(), "{bad:?}");
        }
        assert!(parse_coins(&"9".repeat(80)).is_err(), "overflow");
    }

    #[test]
    fn parses_gwei() {
        assert_eq!(parse_gwei("1").unwrap(), GWEI);
        assert_eq!(parse_gwei("0.5").unwrap(), GWEI / 2);
        assert!(parse_gwei("0.0000000001").is_err());
    }

    #[test]
    fn formats_coins() {
        assert_eq!(format_coins(U256::ZERO), "0");
        assert_eq!(format_coins(ONE_COIN), "1");
        assert_eq!(format_coins(parse_coins("1234.5678").unwrap()), "1234.5678");
        assert_eq!(format_coins(U256::from(1)), "0.000000000000000001");
        for s in ["0.1", "10", "3.14159"] {
            assert_eq!(format_coins(parse_coins(s).unwrap()), s);
        }
    }
}
