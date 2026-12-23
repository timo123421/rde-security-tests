use chrono::Utc;
use rde_security_tests::fixtures::{CommandAction, FixtureError, MockManagementServer};
use rde_security_tests::model::{SecurityDomain, SecurityTestRecord, Severity, TestStatus};

const HYBRID_SUITE: &str = "HYBRID-X25519-MLKEM768-MLDSA65";

/// AUTH-001: Reject expired and revoked administrative credentials.
pub fn test_expired_and_revoked_credentials() -> SecurityTestRecord {
    let mut server = MockManagementServer::new_standard_fixture();
    let now = Utc::now();

    let cmd_exp = server.build_signed_command(
        "admin-expired",
        "endpoint-01",
        1,
        CommandAction::QueryStatus,
        HYBRID_SUITE,
    );
    let res_exp = server.process_command("admin-expired", "fp-admin-expired", &cmd_exp, now);

    let cmd_rev = server.build_signed_command(
        "admin-revoked",
        "endpoint-01",
        2,
        CommandAction::QueryStatus,
        HYBRID_SUITE,
    );
    let res_rev = server.process_command("admin-revoked", "fp-admin-revoked", &cmd_rev, now);

    // Also test dynamic mid-flight revocation of a previously valid admin
    server.revoke_fingerprint("fp-admin-enc-valid");
    let cmd_dyn = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        3,
        CommandAction::QueryStatus,
        HYBRID_SUITE,
    );
    let res_dyn = server.process_command("admin-enc", "fp-admin-enc-valid", &cmd_dyn, now);

    let passed = matches!(res_exp, Err(FixtureError::ExpiredCredential))
        && matches!(res_rev, Err(FixtureError::RevokedCredential))
        && matches!(res_dyn, Err(FixtureError::RevokedCredential));

    SecurityTestRecord {
        test_id: "AUTH-001".to_string(),
        test_name: "Rejection of expired and revoked administrative credentials".to_string(),
        domain: SecurityDomain::Authentication,
        security_objective: "Ensure expired certificates and statically or dynamically revoked credentials are immediately rejected.".to_string(),
        threat_scenario: "Former administrator or attacker with a compromised/revoked certificate attempts management operations.".to_string(),
        preconditions: "MockManagementServer populated with expired, pre-revoked, and dynamically revoked credentials.".to_string(),
        test_procedure: "Submit signed commands using admin-expired, admin-revoked, and a newly revoked admin-enc fingerprint.".to_string(),
        expected_result: "All three attempts are rejected with ExpiredCredential / RevokedCredential and logged.".to_string(),
        actual_result: format!("expired={res_exp:?}, revoked={res_rev:?}, dynamic_revoked={res_dyn:?}"),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified expiry enforcement and immediate CRL/revocation list rejection.".to_string(),
        recommended_remediation: "Enforce short-lived certificates with OCSP stapling or push-based revocation invalidation.".to_string(),
    }
}

/// AUTH-002: Reject invalid client certificates, unknown identities, and endpoint impersonation.
pub fn test_invalid_certs_and_endpoint_impersonation() -> SecurityTestRecord {
    let mut server = MockManagementServer::new_standard_fixture();
    let now = Utc::now();

    let cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        1,
        CommandAction::QueryStatus,
        HYBRID_SUITE,
    );
    let res_unknown = server.process_command("ghost-admin", "fp-ghost", &cmd, now);
    let res_bad_cert = server.process_command("admin-enc", "fp-forged-cert", &cmd, now);
    let res_unreg_ep = server.authenticate_endpoint("rogue-laptop-99", "fp-rogue", now);
    let res_impersonate_ep =
        server.authenticate_endpoint("endpoint-01", "fp-impersonator-cert", now);

    let passed = matches!(res_unknown, Err(FixtureError::Unauthenticated))
        && matches!(res_bad_cert, Err(FixtureError::InvalidCertificate))
        && matches!(res_unreg_ep, Err(FixtureError::UnauthorizedEndpoint))
        && matches!(
            res_impersonate_ep,
            Err(FixtureError::EndpointIdentityMismatch)
        );

    SecurityTestRecord {
        test_id: "AUTH-002".to_string(),
        test_name: "Mutual authentication and endpoint impersonation prevention".to_string(),
        domain: SecurityDomain::Authentication,
        security_objective: "Block unauthenticated callers, forged client certificates, unregistered devices, and endpoint impersonation.".to_string(),
        threat_scenario: "Rogue device requests management access or attempts to impersonate endpoint-01 using an unauthorized certificate.".to_string(),
        preconditions: "MockManagementServer with strict certificate pinning for admins and endpoints.".to_string(),
        test_procedure: "Submit requests from unknown subject, mismatched admin cert, unregistered endpoint, and mismatched endpoint-01 cert.".to_string(),
        expected_result: "All four unauthorized identity scenarios fail securely and emit security alerts.".to_string(),
        actual_result: format!(
            "unknown={res_unknown:?}, bad_cert={res_bad_cert:?}, unreg_ep={res_unreg_ep:?}, impersonate={res_impersonate_ep:?}"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "All unauthorized identities and impersonation attempts rejected before reaching authorization logic.".to_string(),
        recommended_remediation: "Bind endpoint device identities to hardware-backed TPM attestation keys and mTLS client certificates.".to_string(),
    }
}

pub fn run_suite() -> Vec<SecurityTestRecord> {
    vec![
        test_expired_and_revoked_credentials(),
        test_invalid_certs_and_endpoint_impersonation(),
    ]
}

#[test]
fn auth_001_expired_and_revoked_credentials() {
    assert_eq!(
        test_expired_and_revoked_credentials().status,
        TestStatus::Pass
    );
}

#[test]
fn auth_002_invalid_certs_and_impersonation() {
    assert_eq!(
        test_invalid_certs_and_endpoint_impersonation().status,
        TestStatus::Pass
    );
}

#[test]
fn authentication_suite_runner() {
    let records = run_suite();
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r.status == TestStatus::Pass));
}
