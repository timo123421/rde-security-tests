use aes::cipher::KeyInit;
use aes::Aes256;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use std::fmt::{self, Write};
use xts_mode::{get_tweak_default, Xts128};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Cryptographic validation errors returned by Module 1 and Module 6 validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidKeyLength {
        expected: usize,
        actual: usize,
    },
    WeakXtsKeyIdenticalHalves,
    WeakAllZeroKeyMaterial,
    InvalidSectorLength {
        min: usize,
        actual: usize,
    },
    KeyDerivationFailed,
    InvalidSignature,
    UnsupportedAlgorithm(String),
    DowngradeDetected {
        requested: String,
        minimum_required: String,
    },
    InvalidParameterSize {
        algorithm: String,
        field: String,
        expected: usize,
        actual: usize,
    },
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyLength { expected, actual } => {
                write!(f, "invalid key length: expected {expected} bytes, got {actual}")
            }
            Self::WeakXtsKeyIdenticalHalves => {
                write!(f, "invalid AES-256-XTS key: K1 and K2 halves must not be identical")
            }
            Self::WeakAllZeroKeyMaterial => {
                write!(f, "invalid key material: all-zero key or shared secret rejected")
            }
            Self::InvalidSectorLength { min, actual } => {
                write!(f, "invalid XTS sector length: minimum {min} bytes, got {actual}")
            }
            Self::KeyDerivationFailed => write!(f, "HKDF-SHA256 key expansion failed"),
            Self::InvalidSignature => write!(f, "cryptographic authentication tag or signature invalid"),
            Self::UnsupportedAlgorithm(alg) => write!(f, "unsupported cryptographic algorithm: {alg}"),
            Self::DowngradeDetected {
                requested,
                minimum_required,
            } => write!(
                f,
                "cryptographic downgrade rejected: requested '{requested}', minimum policy '{minimum_required}'"
            ),
            Self::InvalidParameterSize {
                algorithm,
                field,
                expected,
                actual,
            } => write!(
                f,
                "{algorithm} invalid {field} size: expected {expected} bytes, got {actual}"
            ),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Lowercase hexadecimal encoder without external dependencies.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Constant-time equality comparison for fixed/variable byte slices.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Returns true if every byte in the slice is zero.
pub fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc: u8 = 0;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

/// Wrapper for sensitive key or recovery material with automatic zeroization
/// and redacted Debug output to prevent accidental disclosure in logs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ProtectedSecret {
    bytes: Vec<u8>,
}

impl ProtectedSecret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Explicitly overwrites secret memory with zeroes for lifecycle verification.
    pub fn explicit_wipe(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for ProtectedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED]")
    }
}

/// Generates cryptographically secure random bytes using the OS CSPRNG.
pub fn generate_csprng_bytes(len: usize) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(vec![0u8; len]);
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Validates an AES-256-XTS key (IEEE 1619 / NIST SP 800-38E):
/// - Must be exactly 64 bytes (two 256-bit keys: K1 || K2).
/// - Neither half may be all-zero.
/// - K1 must not equal K2.
pub fn validate_aes256_xts_key(key: &[u8]) -> Result<(), CryptoError> {
    if key.len() != 64 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 64,
            actual: key.len(),
        });
    }
    let k1 = &key[..32];
    let k2 = &key[32..];
    if is_all_zero(k1) || is_all_zero(k2) {
        return Err(CryptoError::WeakAllZeroKeyMaterial);
    }
    if constant_time_eq(k1, k2) {
        return Err(CryptoError::WeakXtsKeyIdenticalHalves);
    }
    Ok(())
}

/// Encrypts a disk sector using AES-256-XTS with a 128-bit sector tweak.
pub fn aes256_xts_encrypt_sector(
    key: &[u8],
    sector_index: u128,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    validate_aes256_xts_key(key)?;
    if plaintext.len() < 16 {
        return Err(CryptoError::InvalidSectorLength {
            min: 16,
            actual: plaintext.len(),
        });
    }
    let cipher_1 = Aes256::new_from_slice(&key[..32]).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: 64,
            actual: key.len(),
        }
    })?;
    let cipher_2 = Aes256::new_from_slice(&key[32..]).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: 64,
            actual: key.len(),
        }
    })?;
    let xts = Xts128::<Aes256>::new(cipher_1, cipher_2);
    let mut buffer = plaintext.to_vec();
    xts.encrypt_sector(&mut buffer, get_tweak_default(sector_index));
    Ok(buffer)
}

/// Decrypts a disk sector using AES-256-XTS with a 128-bit sector tweak.
pub fn aes256_xts_decrypt_sector(
    key: &[u8],
    sector_index: u128,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    validate_aes256_xts_key(key)?;
    if ciphertext.len() < 16 {
        return Err(CryptoError::InvalidSectorLength {
            min: 16,
            actual: ciphertext.len(),
        });
    }
    let cipher_1 = Aes256::new_from_slice(&key[..32]).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: 64,
            actual: key.len(),
        }
    })?;
    let cipher_2 = Aes256::new_from_slice(&key[32..]).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: 64,
            actual: key.len(),
        }
    })?;
    let xts = Xts128::<Aes256>::new(cipher_1, cipher_2);
    let mut buffer = ciphertext.to_vec();
    xts.decrypt_sector(&mut buffer, get_tweak_default(sector_index));
    Ok(buffer)
}

/// Derives domain-separated key material using HKDF-SHA256.
pub fn derive_domain_separated_key(
    ikm: &[u8],
    salt: &[u8],
    domain_context: &str,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ikm.is_empty() || is_all_zero(ikm) {
        return Err(CryptoError::WeakAllZeroKeyMaterial);
    }
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new(vec![0u8; out_len]);
    hk.expand(domain_context.as_bytes(), &mut okm)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(okm)
}

/// Computes an HMAC-SHA256 authentication tag over payload.
pub fn sign_hmac_sha256(key: &[u8], payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if key.len() < 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: key.len(),
        });
    }
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength {
        expected: 32,
        actual: key.len(),
    })?;
    mac.update(payload);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Verifies an HMAC-SHA256 authentication tag in constant time.
pub fn verify_hmac_sha256(key: &[u8], payload: &[u8], tag: &[u8]) -> Result<(), CryptoError> {
    if key.len() < 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: key.len(),
        });
    }
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength {
        expected: 32,
        actual: key.len(),
    })?;
    mac.update(payload);
    mac.verify_slice(tag)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// NIST FIPS 203 ML-KEM parameter sets evaluated in Modules 1 and 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemParameterSet {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl MlKemParameterSet {
    pub fn name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    /// Standard FIPS 203 artifact sizes: (ek_len, dk_len, ct_len, ss_len).
    pub fn fips203_sizes(self) -> (usize, usize, usize, usize) {
        match self {
            Self::MlKem512 => (800, 1632, 768, 32),
            Self::MlKem768 => (1184, 2400, 1088, 32),
            Self::MlKem1024 => (1568, 3168, 1568, 32),
        }
    }

    pub fn is_approved_for_rde(self) -> bool {
        matches!(self, Self::MlKem768 | Self::MlKem1024)
    }
}

/// Validates NIST FIPS 203 ML-KEM parameter selection and wire artifact sizes.
pub fn validate_ml_kem_artifacts(
    param: MlKemParameterSet,
    encapsulation_key: &[u8],
    ciphertext: &[u8],
    shared_secret: &[u8],
) -> Result<(), CryptoError> {
    if !param.is_approved_for_rde() {
        return Err(CryptoError::DowngradeDetected {
            requested: param.name().to_string(),
            minimum_required: "ML-KEM-768".to_string(),
        });
    }
    let (ek_expected, _dk_expected, ct_expected, ss_expected) = param.fips203_sizes();
    if encapsulation_key.len() != ek_expected {
        return Err(CryptoError::InvalidParameterSize {
            algorithm: param.name().to_string(),
            field: "encapsulation_key".to_string(),
            expected: ek_expected,
            actual: encapsulation_key.len(),
        });
    }
    if ciphertext.len() != ct_expected {
        return Err(CryptoError::InvalidParameterSize {
            algorithm: param.name().to_string(),
            field: "ciphertext".to_string(),
            expected: ct_expected,
            actual: ciphertext.len(),
        });
    }
    if shared_secret.len() != ss_expected {
        return Err(CryptoError::InvalidParameterSize {
            algorithm: param.name().to_string(),
            field: "shared_secret".to_string(),
            expected: ss_expected,
            actual: shared_secret.len(),
        });
    }
    if is_all_zero(shared_secret) {
        return Err(CryptoError::WeakAllZeroKeyMaterial);
    }
    Ok(())
}

/// NIST FIPS 204 ML-DSA parameter sets evaluated in Modules 1 and 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaParameterSet {
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Standard FIPS 204 artifact sizes: (pk_len, sk_len, sig_len).
    pub fn fips204_sizes(self) -> (usize, usize, usize) {
        match self {
            Self::MlDsa44 => (1312, 2560, 2420),
            Self::MlDsa65 => (1952, 4032, 3309),
            Self::MlDsa87 => (2592, 4896, 4627),
        }
    }

    pub fn is_approved_for_rde(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::MlDsa87)
    }
}

/// Validates NIST FIPS 204 ML-DSA parameter selection and signature artifact sizes.
pub fn validate_ml_dsa_artifacts(
    param: MlDsaParameterSet,
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if !param.is_approved_for_rde() {
        return Err(CryptoError::DowngradeDetected {
            requested: param.name().to_string(),
            minimum_required: "ML-DSA-65".to_string(),
        });
    }
    let (pk_expected, _sk_expected, sig_expected) = param.fips204_sizes();
    if public_key.len() != pk_expected {
        return Err(CryptoError::InvalidParameterSize {
            algorithm: param.name().to_string(),
            field: "public_key".to_string(),
            expected: pk_expected,
            actual: public_key.len(),
        });
    }
    if signature.len() != sig_expected {
        return Err(CryptoError::InvalidParameterSize {
            algorithm: param.name().to_string(),
            field: "signature".to_string(),
            expected: sig_expected,
            actual: signature.len(),
        });
    }
    if is_all_zero(public_key) || is_all_zero(signature) {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(())
}

/// Hybrid classical + post-quantum key establishment suites (Module 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyExchangeSuite {
    HybridX25519MlKem1024,
    HybridX25519MlKem768,
    ClassicalX25519Only,
    LegacyRsa2048,
    Unsupported(String),
}

impl KeyExchangeSuite {
    pub fn as_str(&self) -> &str {
        match self {
            Self::HybridX25519MlKem1024 => "HYBRID-X25519-MLKEM1024-MLDSA87",
            Self::HybridX25519MlKem768 => "HYBRID-X25519-MLKEM768-MLDSA65",
            Self::ClassicalX25519Only => "CLASSICAL-X25519-ONLY",
            Self::LegacyRsa2048 => "LEGACY-RSA-2048",
            Self::Unsupported(name) => name.as_str(),
        }
    }

    pub fn security_rank(&self) -> Option<u8> {
        match self {
            Self::HybridX25519MlKem1024 => Some(3),
            Self::HybridX25519MlKem768 => Some(2),
            Self::ClassicalX25519Only => Some(1),
            Self::LegacyRsa2048 => Some(0),
            Self::Unsupported(_) => None,
        }
    }
}

/// Negotiates a hybrid key exchange suite while rejecting unsupported algorithms
/// and enforcing strict downgrade prevention against `minimum_policy`.
pub fn negotiate_hybrid_suite(
    client_offered: &[KeyExchangeSuite],
    minimum_policy: &KeyExchangeSuite,
) -> Result<KeyExchangeSuite, CryptoError> {
    let min_rank = minimum_policy
        .security_rank()
        .ok_or_else(|| CryptoError::UnsupportedAlgorithm(minimum_policy.as_str().to_string()))?;

    let mut best: Option<(u8, KeyExchangeSuite)> = None;
    let mut saw_unsupported: Option<String> = None;
    let mut saw_downgrade: Option<String> = None;

    for suite in client_offered {
        match suite.security_rank() {
            None => {
                saw_unsupported = Some(suite.as_str().to_string());
            }
            Some(rank) if rank < min_rank => {
                saw_downgrade = Some(suite.as_str().to_string());
            }
            Some(rank) => {
                let is_better = match &best {
                    None => true,
                    Some((b_rank, _)) => rank > *b_rank,
                };
                if is_better {
                    best = Some((rank, suite.clone()));
                }
            }
        }
    }

    if let Some((_, chosen)) = best {
        return Ok(chosen);
    }
    if let Some(req) = saw_downgrade {
        return Err(CryptoError::DowngradeDetected {
            requested: req,
            minimum_required: minimum_policy.as_str().to_string(),
        });
    }
    Err(CryptoError::UnsupportedAlgorithm(
        saw_unsupported.unwrap_or_else(|| "NONE".to_string()),
    ))
}

/// Combines a classical 32-byte shared secret and a 32-byte ML-KEM shared secret
/// with handshake transcript binding via HKDF-SHA256.
pub fn combine_hybrid_shared_secrets(
    classical_ss: &[u8],
    pq_ss: &[u8],
    transcript_hash: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if classical_ss.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: classical_ss.len(),
        });
    }
    if pq_ss.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: pq_ss.len(),
        });
    }
    if is_all_zero(classical_ss) || is_all_zero(pq_ss) {
        return Err(CryptoError::WeakAllZeroKeyMaterial);
    }

    let mut combined_ikm = Zeroizing::new(Vec::with_capacity(64));
    combined_ikm.extend_from_slice(classical_ss);
    combined_ikm.extend_from_slice(pq_ss);

    let mut context = String::from("RDE-HYBRID-KEM-v1|");
    context.push_str(&to_hex(transcript_hash));

    derive_domain_separated_key(&combined_ikm, transcript_hash, &context, 32)
}

/// Checks that sensitive recovery key representations do not leak into logs or telemetry.
pub fn verify_recovery_key_not_disclosed(log_blob: &str, recovery_key: &ProtectedSecret) -> bool {
    let hex_key = to_hex(recovery_key.as_slice());
    !log_blob.contains(&hex_key)
}
