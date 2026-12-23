use rde_security_tests::crypto_validation::{
    combine_hybrid_shared_secrets, generate_csprng_bytes, negotiate_hybrid_suite,
    validate_ml_dsa_artifacts, validate_ml_kem_artifacts, CryptoError, KeyExchangeSuite,
    MlDsaParameterSet, MlKemParameterSet,
};
use rde_security_tests::model::{SecurityDomain, SecurityTestRecord, Severity, TestStatus};

/// PQC-001: Validate NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 parameter sets and reject ML-KEM-512 / malformed lengths.
pub fn test_ml_kem_parameter_validation() -> SecurityTestRecord {
    let ok_768 = validate_ml_kem_artifacts(
        MlKemParameterSet::MlKem768,
        &[0x11u8; 1184],
        &[0x22u8; 1088],
        &[0x33u8; 32],
    );
    let ok_1024 = validate_ml_kem_artifacts(
        MlKemParameterSet::MlKem1024,
        &[0x11u8; 1568],
        &[0x22u8; 1568],
        &[0x33u8; 32],
    );
    let reject_512 = validate_ml_kem_artifacts(
        MlKemParameterSet::MlKem512,
        &[0x11u8; 800],
        &[0x22u8; 768],
        &[0x33u8; 32],
    );
    let reject_bad_ct = validate_ml_kem_artifacts(
        MlKemParameterSet::MlKem768,
        &[0x11u8; 1184],
        &[0x22u8; 1000],
        &[0x33u8; 32],
    );
    let reject_zero_ss = validate_ml_kem_artifacts(
        MlKemParameterSet::MlKem1024,
        &[0x11u8; 1568],
        &[0x22u8; 1568],
        &[0u8; 32],
    );

    let passed = ok_768.is_ok()
        && ok_1024.is_ok()
        && matches!(reject_512, Err(CryptoError::DowngradeDetected { .. }))
        && matches!(reject_bad_ct, Err(CryptoError::InvalidParameterSize { .. }))
        && matches!(reject_zero_ss, Err(CryptoError::WeakAllZeroKeyMaterial));

    SecurityTestRecord {
        test_id: "PQC-001".to_string(),
        test_name: "NIST FIPS 203 ML-KEM-768/1024 parameter and artifact size validation".to_string(),
        domain: SecurityDomain::PostQuantum,
        security_objective: "Enforce ML-KEM-768 and ML-KEM-1024 FIPS 203 artifact lengths while rejecting ML-KEM-512 downgrades and malformed ciphertexts.".to_string(),
        threat_scenario: "Adversary downgrades key encapsulation to ML-KEM-512 or injects truncated/all-zero KEM artifacts.".to_string(),
        preconditions: "FIPS 203 parameter policy set to minimum ML-KEM-768.".to_string(),
        test_procedure: "Validate compliant ML-KEM-768 and ML-KEM-1024 artifacts, then submit ML-KEM-512, truncated ciphertext, and all-zero shared secret.".to_string(),
        expected_result: "ML-KEM-768/1024 pass; ML-KEM-512, malformed ciphertext, and zero shared secret are rejected.".to_string(),
        actual_result: format!(
            "768={ok_768:?}, 1024={ok_1024:?}, 512={reject_512:?}, bad_ct={reject_bad_ct:?}, zero_ss={reject_zero_ss:?}"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::High,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified FIPS 203 byte lengths (1184/1088/32 for ML-KEM-768; 1568/1568/32 for ML-KEM-1024).".to_string(),
        recommended_remediation: "Enforce strict FIPS 203 parameter policy and pair with full NIST ACVP KAT vectors in production PQC crate integration.".to_string(),
    }
}

/// PQC-002: Validate NIST FIPS 204 ML-DSA-65/87 signature parameter checks and rejection of ML-DSA-44 / invalid signatures.
pub fn test_ml_dsa_parameter_validation() -> SecurityTestRecord {
    let ok_65 = validate_ml_dsa_artifacts(
        MlDsaParameterSet::MlDsa65,
        &[0x55u8; 1952],
        &[0x66u8; 3309],
    );
    let ok_87 = validate_ml_dsa_artifacts(
        MlDsaParameterSet::MlDsa87,
        &[0x55u8; 2592],
        &[0x66u8; 4627],
    );
    let reject_44 = validate_ml_dsa_artifacts(
        MlDsaParameterSet::MlDsa44,
        &[0x55u8; 1312],
        &[0x66u8; 2420],
    );
    let reject_bad_sig = validate_ml_dsa_artifacts(
        MlDsaParameterSet::MlDsa65,
        &[0x55u8; 1952],
        &[0x66u8; 64],
    );
    let reject_zero_sig = validate_ml_dsa_artifacts(
        MlDsaParameterSet::MlDsa87,
        &[0x55u8; 2592],
        &[0u8; 4627],
    );

    let passed = ok_65.is_ok()
        && ok_87.is_ok()
        && matches!(reject_44, Err(CryptoError::DowngradeDetected { .. }))
        && matches!(reject_bad_sig, Err(CryptoError::InvalidParameterSize { .. }))
        && matches!(reject_zero_sig, Err(CryptoError::InvalidSignature));

    SecurityTestRecord {
        test_id: "PQC-002".to_string(),
        test_name: "NIST FIPS 204 ML-DSA-65/87 signature parameter validation".to_string(),
        domain: SecurityDomain::PostQuantum,
        security_objective: "Ensure ML-DSA signature verification enforces FIPS 204 parameter sizes and rejects downgraded or zeroed signatures.".to_string(),
        threat_scenario: "Attacker supplies a forged/truncated signature or downgrades signing algorithm to ML-DSA-44.".to_string(),
        preconditions: "FIPS 204 signature policy requires ML-DSA-65 or ML-DSA-87.".to_string(),
        test_procedure: "Validate ML-DSA-65 and ML-DSA-87 artifacts, then submit ML-DSA-44, truncated signature, and all-zero signature.".to_string(),
        expected_result: "ML-DSA-65/87 pass; ML-DSA-44, truncated, and all-zero signatures are rejected.".to_string(),
        actual_result: format!(
            "65={ok_65:?}, 87={ok_87:?}, 44={reject_44:?}, bad_sig={reject_bad_sig:?}, zero_sig={reject_zero_sig:?}"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified FIPS 204 byte lengths (1952/3309 for ML-DSA-65; 2592/4627 for ML-DSA-87).".to_string(),
        recommended_remediation: "Validate algorithm OIDs and byte lengths before invoking constant-time ML-DSA verification.".to_string(),
    }
}

/// PQC-003: Verify hybrid key establishment, cryptographic agility negotiation, and downgrade rejection.
pub fn test_hybrid_negotiation_and_downgrade_prevention() -> SecurityTestRecord {
    let min_policy = KeyExchangeSuite::HybridX25519MlKem768;

    let negotiated = negotiate_hybrid_suite(
        &[
            KeyExchangeSuite::ClassicalX25519Only,
            KeyExchangeSuite::HybridX25519MlKem768,
            KeyExchangeSuite::HybridX25519MlKem1024,
        ],
        &min_policy,
    );
    let downgrade_classical =
        negotiate_hybrid_suite(&[KeyExchangeSuite::ClassicalX25519Only], &min_policy);
    let downgrade_rsa = negotiate_hybrid_suite(&[KeyExchangeSuite::LegacyRsa2048], &min_policy);
    let unsupported = negotiate_hybrid_suite(
        &[KeyExchangeSuite::Unsupported("EXPERIMENTAL-ROTTEN-KEM".to_string())],
        &min_policy,
    );

    let classical_ss = generate_csprng_bytes(32);
    let pq_ss = generate_csprng_bytes(32);
    let transcript_a = b"transcript-hash-A";
    let transcript_b = b"transcript-hash-B";
    let combined_a = combine_hybrid_shared_secrets(&classical_ss, &pq_ss, transcript_a);
    let combined_b = combine_hybrid_shared_secrets(&classical_ss, &pq_ss, transcript_b);
    let reject_zero_pq = combine_hybrid_shared_secrets(&classical_ss, &[0u8; 32], transcript_a);

    let passed = matches!(negotiated, Ok(KeyExchangeSuite::HybridX25519MlKem1024))
        && matches!(downgrade_classical, Err(CryptoError::DowngradeDetected { .. }))
        && matches!(downgrade_rsa, Err(CryptoError::DowngradeDetected { .. }))
        && matches!(unsupported, Err(CryptoError::UnsupportedAlgorithm(_)))
        && matches!(reject_zero_pq, Err(CryptoError::WeakAllZeroKeyMaterial))
        && match (combined_a, combined_b) {
            (Ok(a), Ok(b)) => a.len() == 32 && a.as_slice() != b.as_slice(),
            _ => false,
        };

    SecurityTestRecord {
        test_id: "PQC-003".to_string(),
        test_name: "Hybrid classical/PQ negotiation, transcript binding, and downgrade resistance".to_string(),
        domain: SecurityDomain::PostQuantum,
        security_objective: "Select strongest mutually supported hybrid suite, bind combined shared secrets to handshake transcript, and reject classical-only or unknown algorithms.".to_string(),
        threat_scenario: "Active MitM strips post-quantum cipher suites during handshake to force classical-only negotiation or injects an unsupported algorithm.".to_string(),
        preconditions: "Server minimum policy set to HYBRID-X25519-MLKEM768-MLDSA65.".to_string(),
        test_procedure: "Offer mixed suites, classical-only suite, legacy RSA, and unknown suite; combine classical+PQ shared secrets under two distinct transcripts and with an all-zero PQ secret.".to_string(),
        expected_result: "Highest hybrid suite selected; classical-only, legacy RSA, unsupported suite, and zero PQ secret rejected; transcript change alters derived session key.".to_string(),
        actual_result: format!(
            "negotiated={negotiated:?}, downgrade_classical={downgrade_classical:?}, unsupported={unsupported:?}"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified suite preference ordering, downgrade rejection, and transcript-bound hybrid HKDF derivation.".to_string(),
        recommended_remediation: "Authenticate full handshake transcript with ML-DSA + classical signatures to make downgrade stripping cryptographically detectable.".to_string(),
    }
}

pub fn run_suite() -> Vec<SecurityTestRecord> {
    vec![
        test_ml_kem_parameter_validation(),
        test_ml_dsa_parameter_validation(),
        test_hybrid_negotiation_and_downgrade_prevention(),
    ]
}

#[test]
fn pqc_001_ml_kem_validation() {
    assert_eq!(test_ml_kem_parameter_validation().status, TestStatus::Pass);
}

#[test]
fn pqc_002_ml_dsa_validation() {
    assert_eq!(test_ml_dsa_parameter_validation().status, TestStatus::Pass);
}

#[test]
fn pqc_003_hybrid_negotiation_and_downgrade() {
    assert_eq!(
        test_hybrid_negotiation_and_downgrade_prevention().status,
        TestStatus::Pass
    );
}

#[test]
fn post_quantum_suite_runner() {
    let records = run_suite();
    assert_eq!(records.len(), 3);
    assert!(records.iter().all(|r| r.status == TestStatus::Pass));
}
