use std::fmt;

use zeroize::Zeroizing;

pub const ML_DSA_PUBLIC_KEY_BYTES: usize = 1952;
pub const ML_DSA_SECRET_KEY_BYTES: usize = 4032;
pub const ML_DSA_SIGNATURE_BYTES: usize = 3309;
pub const SLH_DSA_PUBLIC_KEY_BYTES: usize = 32;
pub const SLH_DSA_SECRET_KEY_BYTES: usize = 64;
pub const SLH_DSA_SEED_BYTES: usize = 48;

const XCOIN_CRYPTO_OK: i32 = 0;
const XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT: i32 = 1;
const XCOIN_CRYPTO_ERROR_INVALID_SEED_LENGTH: i32 = 2;
const XCOIN_CRYPTO_ERROR_INVALID_ACCOUNT_INDEX: i32 = 3;
const XCOIN_CRYPTO_ERROR_INVALID_PUBLIC_KEY_LENGTH: i32 = 4;
const XCOIN_CRYPTO_ERROR_INVALID_SECRET_KEY_LENGTH: i32 = 5;
const XCOIN_CRYPTO_ERROR_INVALID_SIGNATURE_LENGTH: i32 = 6;
const XCOIN_CRYPTO_ERROR_INVALID_MESSAGE: i32 = 7;
const XCOIN_CRYPTO_ERROR_KEYGEN_FAILED: i32 = 8;
const XCOIN_CRYPTO_ERROR_SIGNING_FAILED: i32 = 9;
const XCOIN_CRYPTO_ERROR_VERIFICATION_FAILED: i32 = 10;
const XCOIN_CRYPTO_ERROR_UNSUPPORTED_NETWORK: i32 = 11;
const XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL: i32 = 12;
const XCOIN_CRYPTO_ERROR_INVALID_ADDRESS: i32 = 13;
const XCOIN_CRYPTO_ERROR_INVALID_HEX: i32 = 14;
const XCOIN_CRYPTO_ERROR_RANDOM_FAILED: i32 = 15;
const XCOIN_CRYPTO_ERROR_INTERNAL: i32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hrp {
    Mainnet,
    TestnetA,
}

impl Hrp {
    pub fn as_str(self) -> &'static str {
        match self {
            Hrp::Mainnet => "xpa",
            Hrp::TestnetA => "txa",
        }
    }

    fn as_crypto_network(self) -> CNetwork {
        match self {
            Hrp::Mainnet => CNetwork::Mainnet,
            Hrp::TestnetA => CNetwork::TestnetA,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiError {
    InvalidArgument,
    InvalidSeedLength,
    InvalidAccountIndex,
    InvalidPublicKeyLength,
    InvalidSecretKeyLength,
    InvalidSignatureLength,
    InvalidMessage,
    NativeKeygenFailed(i32),
    NativeSigningFailed(i32),
    NativeVerificationFailed,
    UnsupportedHrp,
    OutputTooSmall,
    InvalidAddress,
    InvalidHex,
    RandomFailed,
    Internal,
    CryptoStatus(i32),
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FfiError::InvalidArgument => write!(f, "invalid cryptography argument"),
            FfiError::InvalidSeedLength => write!(f, "seed must contain 32 to 64 bytes"),
            FfiError::InvalidAccountIndex => {
                write!(f, "account index must use the 4-byte or 256-byte encoding")
            }
            FfiError::InvalidPublicKeyLength => {
                write!(f, "invalid ML-DSA public key length")
            }
            FfiError::InvalidSecretKeyLength => {
                write!(f, "invalid ML-DSA secret key length")
            }
            FfiError::InvalidSignatureLength => {
                write!(f, "invalid ML-DSA signature length")
            }
            FfiError::InvalidMessage => write!(f, "invalid message"),
            FfiError::NativeKeygenFailed(code) => {
                write!(f, "native key generation failed with code {code}")
            }
            FfiError::NativeSigningFailed(code) => {
                write!(f, "native signing failed with code {code}")
            }
            FfiError::NativeVerificationFailed => write!(f, "native verification failed"),
            FfiError::UnsupportedHrp => write!(f, "unsupported human-readable part"),
            FfiError::OutputTooSmall => write!(f, "cryptography output buffer is too small"),
            FfiError::InvalidAddress => write!(f, "invalid address"),
            FfiError::InvalidHex => write!(f, "invalid hexadecimal"),
            FfiError::RandomFailed => write!(f, "secure random generation failed"),
            FfiError::Internal => write!(f, "cryptography internal error"),
            FfiError::CryptoStatus(status) => {
                write!(f, "cryptography operation failed with status {status}")
            }
        }
    }
}

impl std::error::Error for FfiError {}

fn map_status(status: i32) -> FfiError {
    match status {
        XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT => FfiError::InvalidArgument,
        XCOIN_CRYPTO_ERROR_INVALID_SEED_LENGTH => FfiError::InvalidSeedLength,
        XCOIN_CRYPTO_ERROR_INVALID_ACCOUNT_INDEX => FfiError::InvalidAccountIndex,
        XCOIN_CRYPTO_ERROR_INVALID_PUBLIC_KEY_LENGTH => FfiError::InvalidPublicKeyLength,
        XCOIN_CRYPTO_ERROR_INVALID_SECRET_KEY_LENGTH => FfiError::InvalidSecretKeyLength,
        XCOIN_CRYPTO_ERROR_INVALID_SIGNATURE_LENGTH => FfiError::InvalidSignatureLength,
        XCOIN_CRYPTO_ERROR_INVALID_MESSAGE => FfiError::InvalidMessage,
        XCOIN_CRYPTO_ERROR_KEYGEN_FAILED => FfiError::NativeKeygenFailed(status),
        XCOIN_CRYPTO_ERROR_SIGNING_FAILED => FfiError::NativeSigningFailed(status),
        XCOIN_CRYPTO_ERROR_VERIFICATION_FAILED => FfiError::NativeVerificationFailed,
        XCOIN_CRYPTO_ERROR_UNSUPPORTED_NETWORK => FfiError::UnsupportedHrp,
        XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL => FfiError::OutputTooSmall,
        XCOIN_CRYPTO_ERROR_INVALID_ADDRESS => FfiError::InvalidAddress,
        XCOIN_CRYPTO_ERROR_INVALID_HEX => FfiError::InvalidHex,
        XCOIN_CRYPTO_ERROR_RANDOM_FAILED => FfiError::RandomFailed,
        XCOIN_CRYPTO_ERROR_INTERNAL => FfiError::Internal,
        _ => FfiError::CryptoStatus(status),
    }
}

fn status_result(status: i32) -> Result<(), FfiError> {
    if status == XCOIN_CRYPTO_OK {
        Ok(())
    } else {
        Err(map_status(status))
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
enum CNetwork {
    Mainnet = 0,
    TestnetA = 1,
}

#[repr(C)]
struct CKeyPair {
    public_key: [u8; ML_DSA_PUBLIC_KEY_BYTES],
    secret_key: [u8; ML_DSA_SECRET_KEY_BYTES],
}

#[repr(C)]
struct CAddresses {
    two_leaf_address: [u8; 128],
    carried_address: [u8; 128],
    identity: [u8; 128],
    two_leaf_program: [u8; 32],
    carried_program: [u8; 32],
    two_leaf_script_pubkey: [u8; 34],
    carried_script_pubkey: [u8; 34],
    two_leaf_script_pubkey_len: usize,
    carried_script_pubkey_len: usize,
    ml_dsa_public_key: [u8; ML_DSA_PUBLIC_KEY_BYTES],
    slh_dsa_public_key: [u8; SLH_DSA_PUBLIC_KEY_BYTES],
    public_key_hash: [u8; 32],
    leaf_pq: [u8; 32],
    leaf_slh: [u8; 32],
    no_key_hash: [u8; 32],
    control_pq1: [u8; 33],
    control_pq2: [u8; 65],
}

unsafe extern "C" {
    fn xcoin_crypto_seed_generate(seed: *mut u8) -> i32;
    fn xcoin_crypto_seed_validate(seed: *const u8, seed_len: usize) -> i32;
    fn xcoin_crypto_derive_slh_seed(
        seed: *const u8,
        seed_len: usize,
        index_bytes: *const u8,
        index_len: usize,
        slh_seed_out: *mut u8,
    ) -> i32;
    fn xcoin_crypto_mldsa_keypair_from_index(
        seed: *const u8,
        seed_len: usize,
        index_bytes: *const u8,
        index_len: usize,
        keypair_out: *mut CKeyPair,
    ) -> i32;
    fn xcoin_crypto_mldsa_keypair_from_u32(
        seed: *const u8,
        seed_len: usize,
        index: u32,
        keypair_out: *mut CKeyPair,
    ) -> i32;
    fn xcoin_crypto_derive_addresses(
        seed: *const u8,
        seed_len: usize,
        index_bytes: *const u8,
        index_len: usize,
        network: CNetwork,
        addresses_out: *mut CAddresses,
    ) -> i32;
    fn xcoin_crypto_mldsa_sign(
        secret_key: *const u8,
        secret_key_len: usize,
        message: *const u8,
        message_len: usize,
        signature_out: *mut u8,
        signature_out_capacity: usize,
        signature_out_len: *mut usize,
    ) -> i32;
    fn xcoin_crypto_mldsa_sign_challenge(
        secret_key: *const u8,
        secret_key_len: usize,
        message: *const u8,
        message_len: usize,
        signature_out: *mut u8,
        signature_out_capacity: usize,
        signature_out_len: *mut usize,
    ) -> i32;
    fn xcoin_crypto_mldsa_verify(
        public_key: *const u8,
        public_key_len: usize,
        message: *const u8,
        message_len: usize,
        signature: *const u8,
        signature_len: usize,
    ) -> i32;
    fn xcoin_crypto_hex_encode(
        bytes: *const u8,
        bytes_len: usize,
        hex_out: *mut u8,
        hex_out_capacity: usize,
        hex_out_len: *mut usize,
    ) -> i32;
    fn xcoin_crypto_hex_decode(
        hex: *const u8,
        hex_len: usize,
        bytes_out: *mut u8,
        bytes_out_capacity: usize,
        bytes_out_len: *mut usize,
    ) -> i32;
    fn xcoin_crypto_secure_zero(data: *mut u8, data_len: usize);
}

pub struct Seed {
    bytes: Zeroizing<Vec<u8>>,
}

impl Seed {
    pub fn generate() -> Result<Self, FfiError> {
        let mut bytes = [0u8; 32];
        status_result(unsafe { xcoin_crypto_seed_generate(bytes.as_mut_ptr()) })?;
        Ok(Seed {
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FfiError> {
        status_result(unsafe { xcoin_crypto_seed_validate(bytes.as_ptr(), bytes.len()) })?;
        Ok(Seed {
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone)]
pub struct MldsaPublicKey {
    bytes: [u8; ML_DSA_PUBLIC_KEY_BYTES],
}

impl MldsaPublicKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn verify(&self, message: &[u8], signature: &MldsaSignature) -> Result<(), FfiError> {
        verify_mldsa_signature(&self.bytes, message, signature.as_bytes())
    }
}

pub struct MldsaSecretKey {
    bytes: Zeroizing<Vec<u8>>,
}

impl MldsaSecretKey {
    fn from_bytes(bytes: Vec<u8>) -> Result<Self, FfiError> {
        if bytes.len() != ML_DSA_SECRET_KEY_BYTES {
            return Err(FfiError::InvalidSecretKeyLength);
        }
        Ok(MldsaSecretKey {
            bytes: Zeroizing::new(bytes),
        })
    }
}

pub struct MldsaKeyPair {
    pub public_key: MldsaPublicKey,
    secret_key: MldsaSecretKey,
}

impl MldsaKeyPair {
    pub fn public_key(&self) -> &MldsaPublicKey {
        &self.public_key
    }

    pub fn sign(&self, message: &[u8]) -> Result<MldsaSignature, FfiError> {
        let mut signature = vec![0u8; ML_DSA_SIGNATURE_BYTES];
        let mut signature_len = 0usize;
        let status = unsafe {
            xcoin_crypto_mldsa_sign(
                self.secret_key.bytes.as_ptr(),
                self.secret_key.bytes.len(),
                message.as_ptr(),
                message.len(),
                signature.as_mut_ptr(),
                signature.len(),
                &mut signature_len,
            )
        };
        status_result(status)?;
        if signature_len != ML_DSA_SIGNATURE_BYTES {
            return Err(FfiError::NativeSigningFailed(-1));
        }
        signature.truncate(signature_len);
        Ok(MldsaSignature { bytes: signature })
    }

    pub fn sign_challenge(&self, message: &[u8]) -> Result<MldsaSignature, FfiError> {
        let mut signature = vec![0u8; ML_DSA_SIGNATURE_BYTES];
        let mut signature_len = 0usize;
        let status = unsafe {
            xcoin_crypto_mldsa_sign_challenge(
                self.secret_key.bytes.as_ptr(),
                self.secret_key.bytes.len(),
                message.as_ptr(),
                message.len(),
                signature.as_mut_ptr(),
                signature.len(),
                &mut signature_len,
            )
        };
        status_result(status)?;
        if signature_len != ML_DSA_SIGNATURE_BYTES {
            return Err(FfiError::NativeSigningFailed(-1));
        }
        signature.truncate(signature_len);
        Ok(MldsaSignature { bytes: signature })
    }
}

pub struct MldsaSignature {
    bytes: Vec<u8>,
}

impl MldsaSignature {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub struct DerivedKeys {
    mldsa_public_key: MldsaPublicKey,
    pq_hash: [u8; 32],
    slh_public_key: [u8; SLH_DSA_PUBLIC_KEY_BYTES],
    seed: Zeroizing<Vec<u8>>,
    index_bytes: Vec<u8>,
}

impl DerivedKeys {
    pub fn mldsa_public_key(&self) -> &MldsaPublicKey {
        &self.mldsa_public_key
    }

    pub fn pq_hash(&self) -> &[u8; 32] {
        &self.pq_hash
    }

    pub fn slh_public_key(&self) -> &[u8; SLH_DSA_PUBLIC_KEY_BYTES] {
        &self.slh_public_key
    }

    pub fn addresses(&self, hrp: Hrp) -> Result<XcoinAddresses, FfiError> {
        derive_addresses_from_bytes(&self.seed, &self.index_bytes, hrp)
    }
}

pub struct XcoinAddresses {
    pub two_leaf_address: String,
    pub two_leaf_program: [u8; 32],
    pub two_leaf_script_pubkey: Vec<u8>,
    pub carried_address: String,
    pub carried_program: [u8; 32],
    pub carried_script_pubkey: Vec<u8>,
    pub identity: String,
    pub ml_dsa_public_key: Vec<u8>,
    pub slh_dsa_public_key: Vec<u8>,
    pub public_key_hash: [u8; 32],
    pub leaf_pq: [u8; 32],
    pub leaf_slh: [u8; 32],
    pub no_key_hash: [u8; 32],
    pub control_pq1: Vec<u8>,
    pub control_pq2: Vec<u8>,
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn map_addresses(addresses: CAddresses) -> XcoinAddresses {
    let two_leaf_script_pubkey =
        addresses.two_leaf_script_pubkey[..addresses.two_leaf_script_pubkey_len.min(34)].to_vec();
    let carried_script_pubkey =
        addresses.carried_script_pubkey[..addresses.carried_script_pubkey_len.min(34)].to_vec();

    XcoinAddresses {
        two_leaf_address: c_string(&addresses.two_leaf_address),
        two_leaf_program: addresses.two_leaf_program,
        two_leaf_script_pubkey,
        carried_address: c_string(&addresses.carried_address),
        carried_program: addresses.carried_program,
        carried_script_pubkey,
        identity: c_string(&addresses.identity),
        ml_dsa_public_key: addresses.ml_dsa_public_key.to_vec(),
        slh_dsa_public_key: addresses.slh_dsa_public_key.to_vec(),
        public_key_hash: addresses.public_key_hash,
        leaf_pq: addresses.leaf_pq,
        leaf_slh: addresses.leaf_slh,
        no_key_hash: addresses.no_key_hash,
        control_pq1: addresses.control_pq1.to_vec(),
        control_pq2: addresses.control_pq2.to_vec(),
    }
}

fn derive_addresses_from_bytes(
    seed: &[u8],
    index_bytes: &[u8],
    hrp: Hrp,
) -> Result<XcoinAddresses, FfiError> {
    let mut addresses = CAddresses {
        two_leaf_address: [0; 128],
        carried_address: [0; 128],
        identity: [0; 128],
        two_leaf_program: [0; 32],
        carried_program: [0; 32],
        two_leaf_script_pubkey: [0; 34],
        carried_script_pubkey: [0; 34],
        two_leaf_script_pubkey_len: 0,
        carried_script_pubkey_len: 0,
        ml_dsa_public_key: [0; ML_DSA_PUBLIC_KEY_BYTES],
        slh_dsa_public_key: [0; SLH_DSA_PUBLIC_KEY_BYTES],
        public_key_hash: [0; 32],
        leaf_pq: [0; 32],
        leaf_slh: [0; 32],
        no_key_hash: [0; 32],
        control_pq1: [0; 33],
        control_pq2: [0; 65],
    };
    let status = unsafe {
        xcoin_crypto_derive_addresses(
            seed.as_ptr(),
            seed.len(),
            index_bytes.as_ptr(),
            index_bytes.len(),
            hrp.as_crypto_network(),
            &mut addresses,
        )
    };
    status_result(status)?;
    Ok(map_addresses(addresses))
}

pub fn derive_keypair(seed: &Seed, index: u32) -> Result<MldsaKeyPair, FfiError> {
    let mut keypair = CKeyPair {
        public_key: [0; ML_DSA_PUBLIC_KEY_BYTES],
        secret_key: [0; ML_DSA_SECRET_KEY_BYTES],
    };
    let status = unsafe {
        xcoin_crypto_mldsa_keypair_from_u32(
            seed.as_slice().as_ptr(),
            seed.len(),
            index,
            &mut keypair,
        )
    };
    status_result(status)?;
    let result = MldsaKeyPair {
        public_key: MldsaPublicKey {
            bytes: keypair.public_key,
        },
        secret_key: MldsaSecretKey::from_bytes(keypair.secret_key.to_vec())?,
    };
    unsafe {
        xcoin_crypto_secure_zero(keypair.secret_key.as_mut_ptr(), keypair.secret_key.len());
    }
    Ok(result)
}

pub fn derive_keys(seed: &Seed, index: u32) -> Result<DerivedKeys, FfiError> {
    derive_keys_from_index_bytes(seed, &index.to_le_bytes())
}

pub fn derive_keypair_from_index_bytes(
    seed: &Seed,
    index_bytes: &[u8],
) -> Result<MldsaKeyPair, FfiError> {
    let mut keypair = CKeyPair {
        public_key: [0; ML_DSA_PUBLIC_KEY_BYTES],
        secret_key: [0; ML_DSA_SECRET_KEY_BYTES],
    };
    let status = unsafe {
        xcoin_crypto_mldsa_keypair_from_index(
            seed.as_slice().as_ptr(),
            seed.len(),
            index_bytes.as_ptr(),
            index_bytes.len(),
            &mut keypair,
        )
    };
    status_result(status)?;
    let result = MldsaKeyPair {
        public_key: MldsaPublicKey {
            bytes: keypair.public_key,
        },
        secret_key: MldsaSecretKey::from_bytes(keypair.secret_key.to_vec())?,
    };
    unsafe {
        xcoin_crypto_secure_zero(keypair.secret_key.as_mut_ptr(), keypair.secret_key.len());
    }
    Ok(result)
}

pub fn derive_keys_from_index_bytes(
    seed: &Seed,
    index_bytes: &[u8],
) -> Result<DerivedKeys, FfiError> {
    let addresses = derive_addresses_from_bytes(seed.as_slice(), index_bytes, Hrp::Mainnet)?;
    Ok(DerivedKeys {
        mldsa_public_key: MldsaPublicKey {
            bytes: addresses
                .ml_dsa_public_key
                .as_slice()
                .try_into()
                .map_err(|_| FfiError::InvalidPublicKeyLength)?,
        },
        pq_hash: addresses.public_key_hash,
        slh_public_key: addresses
            .slh_dsa_public_key
            .as_slice()
            .try_into()
            .map_err(|_| FfiError::InvalidPublicKeyLength)?,
        seed: Zeroizing::new(seed.as_slice().to_vec()),
        index_bytes: index_bytes.to_vec(),
    })
}

pub fn derive_slh_seed_from_index_bytes(
    seed: &Seed,
    index_bytes: &[u8],
) -> Result<Zeroizing<[u8; SLH_DSA_SEED_BYTES]>, FfiError> {
    let mut slh_seed = [0u8; SLH_DSA_SEED_BYTES];
    let status = unsafe {
        xcoin_crypto_derive_slh_seed(
            seed.as_slice().as_ptr(),
            seed.len(),
            index_bytes.as_ptr(),
            index_bytes.len(),
            slh_seed.as_mut_ptr(),
        )
    };
    status_result(status)?;
    Ok(Zeroizing::new(slh_seed))
}

pub fn verify_mldsa_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), FfiError> {
    if public_key.len() != ML_DSA_PUBLIC_KEY_BYTES {
        return Err(FfiError::InvalidPublicKeyLength);
    }
    if signature.len() != ML_DSA_SIGNATURE_BYTES {
        return Err(FfiError::InvalidSignatureLength);
    }
    let status = unsafe {
        xcoin_crypto_mldsa_verify(
            public_key.as_ptr(),
            public_key.len(),
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
        )
    };
    status_result(status)
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut hex_output = vec![0u8; bytes.len().saturating_mul(2).saturating_add(1)];
    let mut hex_len = 0usize;
    let status = unsafe {
        xcoin_crypto_hex_encode(
            bytes.as_ptr(),
            bytes.len(),
            hex_output.as_mut_ptr(),
            hex_output.len(),
            &mut hex_len,
        )
    };
    if status == XCOIN_CRYPTO_OK {
        hex_output.truncate(hex_len);
        String::from_utf8_lossy(&hex_output).into_owned()
    } else {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut fallback = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            fallback.push(HEX[(byte >> 4) as usize] as char);
            fallback.push(HEX[(byte & 15) as usize] as char);
        }
        fallback
    }
}

pub fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = vec![0u8; hex.len() / 2];
    let mut bytes_len = 0usize;
    let status = unsafe {
        xcoin_crypto_hex_decode(
            hex.as_ptr(),
            hex.len(),
            bytes.as_mut_ptr(),
            bytes.len(),
            &mut bytes_len,
        )
    };
    if status != XCOIN_CRYPTO_OK {
        return None;
    }
    bytes.truncate(bytes_len);
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ab_seed() -> Seed {
        Seed::from_bytes(&[0xab; 32]).unwrap()
    }

    #[test]
    fn reject_invalid_seed_lengths() {
        assert!(matches!(
            Seed::from_bytes(&[0u8; 31]),
            Err(FfiError::InvalidSeedLength)
        ));
        assert!(matches!(
            Seed::from_bytes(&[0u8; 65]),
            Err(FfiError::InvalidSeedLength)
        ));
    }

    #[test]
    fn ab_seed_addresses_match_crypto_vectors() {
        let seed = ab_seed();
        let keys = derive_keys(&seed, 0).unwrap();
        let addresses = keys.addresses(Hrp::Mainnet).unwrap();
        assert_eq!(
            addresses.two_leaf_address,
            "xpa1rtunzsrk42eld6whlleze353uq8g9eg4st88zl9n3p86ks7geq54sykmt2m"
        );
        assert_eq!(
            addresses.carried_address,
            "xpa1rd4h98usyqp6ezdpm5dnxn3ku3xe9asmagmhvwwp8faauhlquvmqqdzf205"
        );
        assert_eq!(
            addresses.identity,
            "xid1ln4z86w2dk5p2j5t026e6en3l9zf94v5cuagam4nhv5lq0s7gztszr7sfj"
        );
    }

    #[test]
    fn ml_dsa_sign_and_verify_round_trip() {
        let seed = ab_seed();
        let keypair = derive_keypair(&seed, 0).unwrap();
        let message = vec![0x41u8; 65];
        let signature = keypair.sign_challenge(&message).unwrap();
        assert_eq!(signature.as_bytes().len(), ML_DSA_SIGNATURE_BYTES);
        keypair.public_key.verify(&message, &signature).unwrap();
        assert!(
            keypair
                .public_key
                .verify(&[0x42u8; 65], &signature)
                .is_err()
        );
    }

    #[test]
    fn testnet_address_uses_txa_hrp() {
        let seed = ab_seed();
        let keys = derive_keys(&seed, 0).unwrap();
        let addresses = keys.addresses(Hrp::TestnetA).unwrap();
        assert!(addresses.two_leaf_address.starts_with("txa1r"));
        assert!(addresses.carried_address.starts_with("txa1r"));
    }

    #[test]
    fn verify_rejects_wrong_formats() {
        let public_key = vec![0u8; ML_DSA_PUBLIC_KEY_BYTES];
        assert_eq!(
            verify_mldsa_signature(
                &public_key[..ML_DSA_PUBLIC_KEY_BYTES - 1],
                b"message",
                &vec![0u8; ML_DSA_SIGNATURE_BYTES],
            ),
            Err(FfiError::InvalidPublicKeyLength)
        );
        assert_eq!(
            verify_mldsa_signature(
                &public_key,
                b"message",
                &vec![0u8; ML_DSA_SIGNATURE_BYTES - 1],
            ),
            Err(FfiError::InvalidSignatureLength)
        );
    }

    #[test]
    fn challenge_rejects_short_messages() {
        let seed = ab_seed();
        let keypair = derive_keypair(&seed, 0).unwrap();
        assert!(matches!(
            keypair.sign_challenge(&[0u8; 64]),
            Err(FfiError::InvalidMessage)
        ));
    }
}
