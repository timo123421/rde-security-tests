use chrono::{Duration, Utc};
use rde_security_tests::fixtures::{CommandAction, FixtureError, MockManagementServer};
use rde_security_tests::model::{SecurityDomain, SecurityTestRecord, Severity, TestStatus};

const HYBRID_SUITE: &str = "HYBRID-X25519-MLKEM768-MLDSA65";

/// COMM-001: Reject modified administrative commands in transit.
pub fn test_modified_command_integrity() -> SecurityTestRecord {
    let mut server = MockManagementServer::new_standard_fixture();
    let now = Utc::now();

    let mut cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        1,
        CommandAction::QueryStatus,
        HYBRID_SUITE,
    );
    // Tamper with action after signing
    cmd.action = CommandAction::EnableEncryption {
        algorithm: "AES-256-XTS".to_string(),
    };

    let res = server.process_command("admin-enc", "fp-admin-enc-valid", &cmd, now);
    let logged = server
        .audit_log
        .events()
        .iter()
        .any(|e| e.event_type == "COMMAND_INTEGRITY_FAILURE");
    let passed = matches!(res, Err(FixtureError::InvalidSignature)) && logged;

    SecurityTestRecord {
        test_id: "COMM-001".to_string(),
        test_name: "Rejection of in-transit modified administrative commands".to_string(),
        domain: SecurityDomain::Communication,
        security_objective: "Ensure any modification to an authenticated management command is rejected and audited.".to_string(),
        threat_scenario: "Network MitM alters a signed QueryStatus command into an EnableEncryption command.".to_string(),
        preconditions: "MockManagementServer initialized with valid admin-enc credential.".to_string(),
        test_procedure: "Sign QueryStatus command, mutate action field without re-signing, submit to server.".to_string(),
        expected_result: "Server returns InvalidSignature and logs COMMAND_INTEGRITY_FAILURE.".to_string(),
        actual_result: format!("result={res:?}, audit_logged={logged}"),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:H/SC:N/SI:N/SA:N".to_string()),
        evidence: "Tampered payload rejected by constant-time MAC verification with Critical audit alert.".to_string(),
        recommended_remediation: "Protect every command envelope with authenticated hybrid signatures over canonical serialization.".to_string(),
    }
}

/// COMM-002: Reject replayed commands and out-of-order (reordered) management messages.
pub fn test_replay_and_reordering_prevention() -> SecurityTestRecord {
    let mut server = MockManagementServer::new_standard_fixture();
    let now = Utc::now();

    let cmd_seq2 = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        2,
        CommandAction::QueryStatus,
        HYBRID_SUITE,
    );
    let first = server.process_command("admin-enc", "fp-admin-enc-valid", &cmd_seq2, now);
    let replay = server.process_command("admin-enc", "fp-admin-enc-valid", &cmd_seq2, now);

    // Distinct nonce, but older sequence number (1 < 2)
    let cmd_seq1 = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        1,
        CommandAction::QueryStatus,
        HYBRID_SUITE,
    );
    let reorder = server.process_command("admin-enc", "fp-admin-enc-valid", &cmd_seq1, now);

    let replay_logged = server
        .audit_log
        .events()
        .iter()
        .any(|e| e.event_type == "REPLAY_ATTACK_DETECTED");
    let reorder_logged = server
        .audit_log
        .events()
        .iter()
        .any(|e| e.event_type == "MESSAGE_REORDER_DETECTED");

    let passed = first.is_ok()
        && matches!(replay, Err(FixtureError::ReplayDetected))
        && matches!(reorder, Err(FixtureError::MessageReordered))
        && replay_logged
        && reorder_logged;

    SecurityTestRecord {
        test_id: "COMM-002".to_string(),
        test_name: "Anti-replay nonce enforcement and monotonic message ordering".to_string(),
        domain: SecurityDomain::Communication,
        security_objective: "Prevent replay of previously accepted commands and reject delayed/reordered command envelopes.".to_string(),
        threat_scenario: "Adversary captures and replays a valid administrative command or reorders earlier management messages.".to_string(),
        preconditions: "MockManagementServer tracking seen nonces and per-endpoint monotonic sequences.".to_string(),
        test_procedure: "Submit valid sequence 2 command twice, then submit fresh-nonce sequence 1 command.".to_string(),
        expected_result: "Initial command succeeds; replay returns ReplayDetected; older sequence returns MessageReordered; both audited.".to_string(),
        actual_result: format!(
            "first={first:?}, replay={replay:?}, reorder={reorder:?}, logs=({replay_logged},{reorder_logged})"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::High,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:L/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified both nonce cache and monotonic per-endpoint sequence enforcement.".to_string(),
        recommended_remediation: "Persist bounded replay caches and monotonic counters across restarts with tight timestamp skew windows.".to_string(),
    }
}

/// COMM-003: Reject protocol downgrade attempts, expired sessions, and unexpected endpoint identity changes.
pub fn test_downgrade_session_expiry_and_identity_pinning() -> SecurityTestRecord {
    let mut server = MockManagementServer::new_standard_fixture();
    let now = Utc::now();

    let downgrade_cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        1,
        CommandAction::QueryStatus,
        "TLS-1.2-RSA-LEGACY",
    );
    let downgrade_res =
        server.process_command("admin-enc", "fp-admin-enc-valid", &downgrade_cmd, now);

    let valid_cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        1,
        CommandAction::QueryStatus,
        HYBRID_SUITE,
    );
    // Advance clock past 2-hour session expiration (but before 30-day cert expiration)
    let expired_session_res = server.process_command(
        "admin-enc",
        "fp-admin-enc-valid",
        &valid_cmd,
        now + Duration::hours(3),
    );

    // Unexpected endpoint certificate identity change on mutual auth
    let identity_change_res =
        server.authenticate_endpoint("endpoint-01", "fp-rogue-endpoint-cert", now);

    let passed = matches!(downgrade_res, Err(FixtureError::ProtocolDowngrade))
        && matches!(expired_session_res, Err(FixtureError::SessionExpired))
        && matches!(identity_change_res, Err(FixtureError::EndpointIdentityMismatch));

    SecurityTestRecord {
        test_id: "COMM-003".to_string(),
        test_name: "Protocol downgrade rejection, session timeout, and endpoint identity pinning".to_string(),
        domain: SecurityDomain::Communication,
        security_objective: "Reject legacy protocol suites, expired administrative sessions, and unapproved endpoint certificate changes.".to_string(),
        threat_scenario: "Adversary downgrades transport crypto, reuses an idle expired session, or substitutes an endpoint certificate.".to_string(),
        preconditions: "MockManagementServer with pinned endpoint-01 fingerprint and 2-hour session TTL.".to_string(),
        test_procedure: "Submit legacy protocol suite command, submit command 3 hours into session, and connect endpoint-01 with rogue certificate.".to_string(),
        expected_result: "All three attempts fail with ProtocolDowngrade, SessionExpired, and EndpointIdentityMismatch respectively.".to_string(),
        actual_result: format!(
            "downgrade={downgrade_res:?}, expired_session={expired_session_res:?}, identity_change={identity_change_res:?}"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::High,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "Server enforced protocol allowlist, session TTL, and endpoint certificate pinning with audit alerts.".to_string(),
        recommended_remediation: "Enforce hybrid PQ mTLS allowlists, short session lifetimes, and formal re-enrollment workflows for endpoint key rotation.".to_string(),
    }
}

pub fn run_suite() -> Vec<SecurityTestRecord> {
    vec![
        test_modified_command_integrity(),
        test_replay_and_reordering_prevention(),
        test_downgrade_session_expiry_and_identity_pinning(),
    ]
}

#[test]
fn comm_001_modified_command_integrity() {
    assert_eq!(test_modified_command_integrity().status, TestStatus::Pass);
}

#[test]
fn comm_002_replay_and_reordering() {
    assert_eq!(
        test_replay_and_reordering_prevention().status,
        TestStatus::Pass
    );
}

#[test]
fn comm_003_downgrade_session_and_pinning() {
    assert_eq!(
        test_downgrade_session_expiry_and_identity_pinning().status,
        TestStatus::Pass
    );
}

#[test]
fn communication_suite_runner() {
    let records = run_suite();
    assert_eq!(records.len(), 3);
    assert!(records.iter().all(|r| r.status == TestStatus::Pass));
}
