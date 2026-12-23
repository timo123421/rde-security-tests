use rde_security_tests::crypto_validation::{
    aes256_xts_decrypt_sector, aes256_xts_encrypt_sector, derive_domain_separated_key,
    generate_csprng_bytes, validate_aes256_xts_key, verify_recovery_key_not_disclosed, CryptoError,
    ProtectedSecret,
};
use rde_security_tests::model::{SecurityDomain, SecurityTestRecord, Severity, TestStatus};

/// CRYPTO-001: Validate AES-256-XTS key length (64 bytes) and K1 != K2 requirement (IEEE 1619 / SP 800-38E).
pub fn test_aes256_xts_key_validation() -> SecurityTestRecord {
    let short_key = [0x11u8; 32];
    let identical_halves = [0x22u8; 64];
    let zero_key = [0u8; 64];

    let mut valid_key = [0u8; 64];
    for (i, b) in valid_key.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13).wrapping_add(5);
    }

    let r_short = validate_aes256_xts_key(&short_key);
    let r_ident = validate_aes256_xts_key(&identical_halves);
    let r_zero = validate_aes256_xts_key(&zero_key);
    let r_valid = validate_aes256_xts_key(&valid_key);

    let passed = matches!(
        r_short,
        Err(CryptoError::InvalidKeyLength {
            expected: 64,
            actual: 32
        })
    ) && matches!(r_ident, Err(CryptoError::WeakXtsKeyIdenticalHalves))
        && matches!(r_zero, Err(CryptoError::WeakAllZeroKeyMaterial))
        && r_valid.is_ok();

    SecurityTestRecord {
        test_id: "CRYPTO-001".to_string(),
        test_name: "AES-256-XTS key length and split-key K1 != K2 enforcement".to_string(),
        domain: SecurityDomain::Cryptography,
        security_objective: "Ensure AES-256-XTS rejects truncated keys, all-zero keys, and identical K1/K2 halves.".to_string(),
        threat_scenario: "Misconfigured or downgraded key provisioning supplies a weak or 256-bit-only XTS key.".to_string(),
        preconditions: "Isolated AES-256-XTS validator initialized.".to_string(),
        test_procedure: "Submit 32-byte key, identical-half 64-byte key, all-zero 64-byte key, and distinct 64-byte key to validate_aes256_xts_key.".to_string(),
        expected_result: "Invalid keys are rejected with typed CryptoError; distinct 64-byte key is accepted.".to_string(),
        actual_result: format!(
            "short={r_short:?}, identical={r_ident:?}, zero={r_zero:?}, valid={r_valid:?}"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "Validated against IEEE 1619 and NIST SP 800-38E XTS split-key constraints.".to_string(),
        recommended_remediation: "Enforce strict 64-byte key derivation with K1 != K2 validation before initializing XTS ciphers.".to_string(),
    }
}

/// CRYPTO-002: Verify AES-256-XTS sector tweak uniqueness and corrupted ciphertext behavior.
pub fn test_aes256_xts_tweak_and_corruption() -> SecurityTestRecord {
    let mut key = generate_csprng_bytes(64);
    if key[..32] == key[32..] {
        key[63] ^= 0xFF;
    }
    let plaintext = b"IDENTICAL-SECTOR-PAYLOAD-0123456789ABCDEF0123456789ABCDEF0123456";

    let ct_sector_0 = aes256_xts_encrypt_sector(&key, 0, plaintext);
    let ct_sector_1 = aes256_xts_encrypt_sector(&key, 1, plaintext);
    let short_sector = aes256_xts_encrypt_sector(&key, 0, b"too-short");

    let passed = match (ct_sector_0, ct_sector_1, short_sector) {
        (Ok(mut c0), Ok(c1), Err(CryptoError::InvalidSectorLength { .. })) => {
            let distinct_tweaks = c0 != c1;
            let exact_roundtrip = aes256_xts_decrypt_sector(&key, 0, &c0)
                .map(|pt| pt.as_slice() == plaintext)
                .unwrap_or(false);
            let wrong_tweak_differs = aes256_xts_decrypt_sector(&key, 1, &c0)
                .map(|pt| pt.as_slice() != plaintext)
                .unwrap_or(false);
            // Flip 1 bit in ciphertext and verify decrypted output no longer matches original plaintext
            c0[0] ^= 0x01;
            let corruption_changes_plaintext = aes256_xts_decrypt_sector(&key, 0, &c0)
                .map(|pt| pt.as_slice() != plaintext)
                .unwrap_or(false);
            distinct_tweaks && exact_roundtrip && wrong_tweak_differs && corruption_changes_plaintext
        }
        _ => false,
    };

    SecurityTestRecord {
        test_id: "CRYPTO-002".to_string(),
        test_name: "AES-256-XTS sector tweak isolation and corrupted ciphertext handling".to_string(),
        domain: SecurityDomain::Cryptography,
        security_objective: "Verify identical plaintexts encrypt differently across sectors, sub-block inputs fail safely, and bit flips do not silently reproduce valid plaintext.".to_string(),
        threat_scenario: "Adversary relocates or corrupts encrypted disk sectors or feeds truncated buffers to XTS decryption.".to_string(),
        preconditions: "Valid 64-byte CSPRNG XTS key.".to_string(),
        test_procedure: "Encrypt identical 64-byte plaintext under sector tweaks 0 and 1, test <16-byte rejection, decrypt with mismatched tweak, and flip a ciphertext bit.".to_string(),
        expected_result: "Distinct ciphertexts per tweak, short buffer rejected, mismatched tweak and corrupted ciphertext fail to recover plaintext.".to_string(),
        actual_result: if passed {
            "Distinct per-sector ciphertexts verified; sub-block rejected; corrupted and cross-sector decryption diverged from plaintext.".to_string()
        } else {
            "XTS tweak or corruption invariant failed.".to_string()
        },
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::High,
        cvss_v4: Some("CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "Executed real AES-256-XTS encryption/decryption over isolated in-memory buffers.".to_string(),
        recommended_remediation: "Bind sector indices strictly to XTS tweaks and pair storage metadata with authenticated integrity checks (XTS alone is unauthenticated).".to_string(),
    }
}

/// CRYPTO-003: Verify HKDF-SHA256 domain separation and rejection of all-zero IKM.
pub fn test_hkdf_domain_separation() -> SecurityTestRecord {
    let ikm = generate_csprng_bytes(32);
    let salt = generate_csprng_bytes(32);
    let k_session = derive_domain_separated_key(&ikm, &salt, "rde/v1/session-key", 32);
    let k_escrow = derive_domain_separated_key(&ikm, &salt, "rde/v1/escrow-wrap", 32);
    let k_zero_ikm = derive_domain_separated_key(&[0u8; 32], &salt, "rde/v1/session-key", 32);

    let passed = match (k_session, k_escrow, k_zero_ikm) {
        (Ok(s), Ok(e), Err(CryptoError::WeakAllZeroKeyMaterial)) => {
            s.len() == 32 && e.len() == 32 && s.as_slice() != e.as_slice()
        }
        _ => false,
    };

    SecurityTestRecord {
        test_id: "CRYPTO-003".to_string(),
        test_name: "HKDF-SHA256 key derivation domain separation".to_string(),
        domain: SecurityDomain::Cryptography,
        security_objective: "Ensure distinct protocol purposes derive independent keys and all-zero input key material is rejected.".to_string(),
        threat_scenario: "Cross-protocol key reuse enables session keys to decrypt recovery key material or vice versa.".to_string(),
        preconditions: "OS CSPRNG available for IKM and salt generation.".to_string(),
        test_procedure: "Derive two 32-byte keys with different domain info labels from identical IKM/salt, and attempt derivation with all-zero IKM.".to_string(),
        expected_result: "Derived keys differ across domain labels; all-zero IKM is rejected.".to_string(),
        actual_result: if passed {
            "Distinct keys derived per domain context and all-zero IKM rejected.".to_string()
        } else {
            "HKDF domain separation or weak IKM check failed.".to_string()
        },
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::High,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified HKDF-SHA256 output independence across domain contexts.".to_string(),
        recommended_remediation: "Require explicit versioned context strings in all KDF invocations per NIST SP 800-56C / SP 800-108.".to_string(),
    }
}

/// CRYPTO-004: Verify secure memory zeroization and recovery key redaction from logs.
pub fn test_secure_memory_and_recovery_confidentiality() -> SecurityTestRecord {
    let raw = generate_csprng_bytes(32);
    let mut secret = ProtectedSecret::new(raw.to_vec());
    let debug_repr = format!("{secret:?}");
    let simulated_log = format!("event=RECOVERY_KEY_CHECK secret={debug_repr}");

    let not_leaked = verify_recovery_key_not_disclosed(&simulated_log, &secret)
        && debug_repr == "[REDACTED]";

    secret.explicit_wipe();
    let wiped = secret.as_slice().iter().all(|&b| b == 0);
    let passed = not_leaked && wiped;

    SecurityTestRecord {
        test_id: "CRYPTO-004".to_string(),
        test_name: "Secure memory zeroization and recovery key log redaction".to_string(),
        domain: SecurityDomain::Cryptography,
        security_objective: "Verify sensitive key wrappers redact Debug formatting and zero memory upon explicit wipe/drop.".to_string(),
        threat_scenario: "Accidental Debug logging or post-use heap scraping discloses disk or recovery keys.".to_string(),
        preconditions: "ProtectedSecret wrapper constructed from CSPRNG bytes.".to_string(),
        test_procedure: "Format ProtectedSecret with Debug, verify raw hex does not appear in log string, invoke explicit_wipe(), and inspect underlying buffer.".to_string(),
        expected_result: "Debug output renders '[REDACTED]', log contains no key hex, and wiped buffer is all zeroes.".to_string(),
        actual_result: format!("debug_repr='{debug_repr}', not_leaked={not_leaked}, wiped={wiped}"),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::High,
        cvss_v4: Some("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified Zeroize buffer wipe and redacted Debug implementation.".to_string(),
        recommended_remediation: "Wrap all key material in Zeroizing/ZeroizeOnDrop newtypes with redacted Debug/Display implementations.".to_string(),
    }
}

pub fn run_suite() -> Vec<SecurityTestRecord> {
    vec![
        test_aes256_xts_key_validation(),
        test_aes256_xts_tweak_and_corruption(),
        test_hkdf_domain_separation(),
        test_secure_memory_and_recovery_confidentiality(),
    ]
}

#[test]
fn crypto_001_xts_key_validation() {
    assert_eq!(test_aes256_xts_key_validation().status, TestStatus::Pass);
}

#[test]
fn crypto_002_xts_tweak_and_corruption() {
    assert_eq!(
        test_aes256_xts_tweak_and_corruption().status,
        TestStatus::Pass
    );
}

#[test]
fn crypto_003_hkdf_domain_separation() {
    assert_eq!(test_hkdf_domain_separation().status, TestStatus::Pass);
}

#[test]
fn crypto_004_secure_memory_and_redaction() {
    assert_eq!(
        test_secure_memory_and_recovery_confidentiality().status,
        TestStatus::Pass
    );
}

#[test]
fn cryptography_suite_runner() {
    let records = run_suite();
    assert_eq!(records.len(), 4);
    assert!(records.iter().all(|r| r.status == TestStatus::Pass));
}
