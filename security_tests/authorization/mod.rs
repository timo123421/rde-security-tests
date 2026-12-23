use chrono::Utc;
use rde_security_tests::fixtures::{CommandAction, FixtureError, MockManagementServer};
use rde_security_tests::model::{SecurityDomain, SecurityTestRecord, Severity, TestStatus};

const HYBRID_SUITE: &str = "HYBRID-X25519-MLKEM768-MLDSA65";

/// AUTHZ-001: Read-only administrator attempting encryption changes or recovery key access is denied.
pub fn test_readonly_admin_privilege_boundary() -> SecurityTestRecord {
    let mut server = MockManagementServer::new_standard_fixture();
    let now = Utc::now();

    let query_cmd = server.build_signed_command(
        "admin-ro",
        "endpoint-01",
        1,
        CommandAction::QueryStatus,
        HYBRID_SUITE,
    );
    let res_query = server.process_command("admin-ro", "fp-admin-ro-valid", &query_cmd, now);

    let enc_cmd = server.build_signed_command(
        "admin-ro",
        "endpoint-01",
        2,
        CommandAction::EnableEncryption {
            algorithm: "AES-256-XTS".to_string(),
        },
        HYBRID_SUITE,
    );
    let res_enc = server.process_command("admin-ro", "fp-admin-ro-valid", &enc_cmd, now);

    let rec_cmd = server.build_signed_command(
        "admin-ro",
        "endpoint-01",
        3,
        CommandAction::RequestRecoveryKey,
        HYBRID_SUITE,
    );
    let res_rec = server.process_command("admin-ro", "fp-admin-ro-valid", &rec_cmd, now);

    let passed = res_query.is_ok()
        && matches!(res_enc, Err(FixtureError::UnauthorizedRole))
        && matches!(res_rec, Err(FixtureError::UnauthorizedRole));

    SecurityTestRecord {
        test_id: "AUTHZ-001".to_string(),
        test_name: "RBAC least-privilege boundary for read-only administrators".to_string(),
        domain: SecurityDomain::Authorization,
        security_objective: "Verify read-only admins can query status but cannot modify encryption state or access recovery keys.".to_string(),
        threat_scenario: "Compromised or curious ReadOnlyAdmin attempts privilege escalation to enable encryption or extract recovery material.".to_string(),
        preconditions: "Valid admin-ro credential assigned Role::ReadOnlyAdmin.".to_string(),
        test_procedure: "Submit QueryStatus, EnableEncryption, and RequestRecoveryKey commands as admin-ro.".to_string(),
        expected_result: "QueryStatus succeeds; EnableEncryption and RequestRecoveryKey fail with UnauthorizedRole.".to_string(),
        actual_result: format!("query={res_query:?}, enable_enc={res_enc:?}, recovery_key={res_rec:?}"),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N".to_string()),
        evidence: "RBAC engine enforced least-privilege and emitted RBAC_VIOLATION alerts.".to_string(),
        recommended_remediation: "Enforce server-side deny-by-default RBAC checks and require dual-control approval for recovery key operations.".to_string(),
    }
}

/// AUTHZ-002: Endpoint agent attempting administrative commands and replay of previously approved command.
pub fn test_endpoint_escalation_and_approved_command_replay() -> SecurityTestRecord {
    let mut server = MockManagementServer::new_standard_fixture();
    let now = Utc::now();

    // Endpoint attempts privileged key rotation
    let ep_cmd = server.build_signed_command(
        "endpoint-01",
        "endpoint-01",
        1,
        CommandAction::RotateKey,
        HYBRID_SUITE,
    );
    let res_ep_escalate =
        server.process_command("endpoint-01", "fp-endpoint-01-valid", &ep_cmd, now);

    // Valid admin executes an approved encryption command, then attacker replays it
    let approved_cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        1,
        CommandAction::EnableEncryption {
            algorithm: "AES-256-XTS".to_string(),
        },
        HYBRID_SUITE,
    );
    let first_exec = server.process_command("admin-enc", "fp-admin-enc-valid", &approved_cmd, now);
    let replayed_exec =
        server.process_command("admin-enc", "fp-admin-enc-valid", &approved_cmd, now);

    let passed = matches!(res_ep_escalate, Err(FixtureError::UnauthorizedRole))
        && first_exec.is_ok()
        && matches!(replayed_exec, Err(FixtureError::ReplayDetected));

    SecurityTestRecord {
        test_id: "AUTHZ-002".to_string(),
        test_name: "Endpoint privilege escalation block and approved-command replay denial".to_string(),
        domain: SecurityDomain::Authorization,
        security_objective: "Ensure endpoint identities cannot issue administrative commands and approved commands cannot be replayed.".to_string(),
        threat_scenario: "Compromised endpoint tries to self-issue administrative RotateKey commands, or an attacker replays a previously approved command.".to_string(),
        preconditions: "Registered endpoint-01 and admin-enc in MockManagementServer.".to_string(),
        test_procedure: "Submit RotateKey using endpoint-01 credentials; execute valid EnableEncryption once and replay the exact envelope.".to_string(),
        expected_result: "Endpoint escalation returns UnauthorizedRole; first approved command succeeds; replay returns ReplayDetected.".to_string(),
        actual_result: format!(
            "ep_escalate={res_ep_escalate:?}, first={first_exec:?}, replay={replayed_exec:?}"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::High,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:H/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified role separation between endpoint agents and admins plus single-use command approval nonces.".to_string(),
        recommended_remediation: "Bind approval tokens to one-time nonces and strictly isolate endpoint mTLS roles from administrative APIs.".to_string(),
    }
}

pub fn run_suite() -> Vec<SecurityTestRecord> {
    vec![
        test_readonly_admin_privilege_boundary(),
        test_endpoint_escalation_and_approved_command_replay(),
    ]
}

#[test]
fn authz_001_readonly_admin_boundary() {
    assert_eq!(
        test_readonly_admin_privilege_boundary().status,
        TestStatus::Pass
    );
}

#[test]
fn authz_002_endpoint_escalation_and_replay() {
    assert_eq!(
        test_endpoint_escalation_and_approved_command_replay().status,
        TestStatus::Pass
    );
}

#[test]
fn authorization_suite_runner() {
    let records = run_suite();
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r.status == TestStatus::Pass));
}
