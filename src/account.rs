use std::fmt;
use std::str::FromStr;

use num_bigint::BigUint;
use num_traits::Num;

use crate::error::CoreError;

/// How many bits an account index may occupy. Derivation encodes an index in a
/// 4-byte form below 2^32 and a 256-byte form above it; 2048 bits is the widest
/// value that form can still hold.
pub const MAX_INDEX_BITS: u32 = 2048;

/// The largest account index that [`AccountIndex::from_biguint`] accepts.
pub fn max_account_index() -> BigUint {
    (BigUint::from(1u8) << MAX_INDEX_BITS) - BigUint::from(1u8)
}

#[derive(Clone, PartialEq, Eq)]
pub struct AccountIndex {
    value: BigUint,
}

impl AccountIndex {
    pub fn new(value: u128) -> Result<Self, CoreError> {
        Self::from_biguint(BigUint::from(value))
    }

    pub fn from_u256_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != 32 {
            return Err(CoreError::InvalidAccountIndex(
                "u256 byte input must contain exactly 32 bytes".to_string(),
            ));
        }
        let mut little_endian = bytes.to_vec();
        little_endian.reverse();
        Self::from_biguint(BigUint::from_bytes_be(&little_endian))
    }

    pub fn parse(text: &str) -> Result<Self, CoreError> {
        let text = text.trim().replace('_', "");
        if text.is_empty() {
            return Err(CoreError::InvalidAccountIndex(
                "account index is empty".to_string(),
            ));
        }
        let value = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            BigUint::from_str_radix(hex, 16).map_err(|_| {
                CoreError::InvalidAccountIndex("invalid hexadecimal account index".to_string())
            })?
        } else {
            BigUint::from_str(&text).map_err(|_| {
                CoreError::InvalidAccountIndex("invalid decimal account index".to_string())
            })?
        };
        Self::from_biguint(value)
    }

    fn from_biguint(value: BigUint) -> Result<Self, CoreError> {
        if value > max_account_index() {
            return Err(CoreError::InvalidAccountIndex(format!(
                "account index exceeds 2^{MAX_INDEX_BITS} - 1"
            )));
        }
        Ok(AccountIndex { value })
    }

    pub fn value(&self) -> &BigUint {
        &self.value
    }

    pub fn encode_for_derivation(&self) -> Vec<u8> {
        if self.value < BigUint::from(1u32) << 32 {
            let mut out = vec![0u8; 4];
            let bytes = self.value.to_bytes_le();
            out[..bytes.len()].copy_from_slice(&bytes);
            out
        } else {
            let mut out = vec![0u8; 256];
            let bytes = self.value.to_bytes_le();
            out[..bytes.len()].copy_from_slice(&bytes);
            out
        }
    }

    pub fn as_decimal(&self) -> String {
        self.value.to_str_radix(10)
    }

    pub fn as_hex(&self) -> String {
        format!("0x{}", self.value.to_str_radix(16))
    }
}

impl From<u32> for AccountIndex {
    fn from(value: u32) -> Self {
        AccountIndex {
            value: BigUint::from(value),
        }
    }
}

impl FromStr for AccountIndex {
    type Err = CoreError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl fmt::Display for AccountIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.value.to_str_radix(10))
    }
}

impl fmt::Debug for AccountIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountIndex({:#x})", self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_encoding_preserves_short_and_extended_ranges() {
        assert_eq!(
            AccountIndex::new(0).unwrap().encode_for_derivation(),
            vec![0, 0, 0, 0]
        );
        assert_eq!(
            AccountIndex::new(101).unwrap().encode_for_derivation(),
            vec![101, 0, 0, 0]
        );
        let extended = AccountIndex::parse("0x1").unwrap();
        assert_eq!(extended.encode_for_derivation().len(), 4);
        let big = AccountIndex::parse("0x100000000").unwrap();
        let encoded = big.encode_for_derivation();
        assert_eq!(encoded.len(), 256);
        assert_eq!(&encoded[..5], &[0, 0, 0, 0, 1]);
    }

    #[test]
    fn index_rejects_above_2048_bit_limit() {
        let too_big = format!("0x1{}", "00".repeat(256));
        assert!(AccountIndex::parse(&too_big).is_err());
    }

    #[test]
    fn index_accepts_the_top_of_the_range_and_rejects_one_above() {
        let max = max_account_index();
        assert!(AccountIndex::from_biguint(max.clone()).is_ok());
        assert!(AccountIndex::from_biguint(max + BigUint::from(1u8)).is_err());
    }

    #[test]
    fn index_rejection_message_names_the_real_bound() {
        let error = AccountIndex::parse(&format!("0x1{}", "0".repeat(2049))).unwrap_err();
        assert!(
            error.to_string().contains("2^2048 - 1"),
            "the message must name the bound that is actually enforced, got: {error}"
        );
    }
}
