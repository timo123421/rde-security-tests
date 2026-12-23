use rde_security_tests::crypto_validation::verify_recovery_key_not_disclosed;
use rde_security_tests::fixtures::{
    CommandAction, DiskEncryptionState, FixtureError, MockManagementServer, SimulatedEndpointAgent,
};
use rde_security_tests::model::{SecurityDomain, SecurityTestRecord, Severity, TestStatus};

const HYBRID_SUITE: &str = "HYBRID-X25519-MLKEM768-MLDSA65";

/// ENDPT-001: Reject unapproved encryption requests, unsigned commands, and agent identity mismatch.
pub fn test_unapproved_endpoint_commands_and_identity() -> SecurityTestRecord {
    let server = MockManagementServer::new_standard_fixture();
    let mut agent = SimulatedEndpointAgent::new(
        "endpoint-01",
        "fp-endpoint-01-valid",
        server.signing_key(),
    );

    // Unsigned / forged encryption request
    let mut forged_cmd = server.build_signed_command(
        "rogue-local-user",
        "endpoint-01",
        1,
        CommandAction::EnableEncryption {
            algorithm: "AES-256-XTS".to_string(),
        },
        HYBRID_SUITE,
    );
    forged_cmd.signature_hex = "00".repeat(32);
    let res_forged = agent.execute_command(&forged_cmd, true, true);

    // Command signed for another endpoint replayed to endpoint-01
    let wrong_target_cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-99",
        2,
        CommandAction::EnableEncryption {
            algorithm: "AES-256-XTS".to_string(),
        },
        HYBRID_SUITE,
    );
    let res_wrong_target = agent.execute_command(&wrong_target_cmd, true, true);

    // Unauthenticated local config tampering
    let res_config_tamper =
        agent.attempt_unauthenticated_config_change("local-unprivileged", "tls_verify", "false");

    let passed = matches!(res_forged, Err(FixtureError::InvalidSignature))
        && matches!(res_wrong_target, Err(FixtureError::EndpointIdentityMismatch))
        && matches!(res_config_tamper, Err(FixtureError::UnauthorizedConfigChange))
        && agent.state == DiskEncryptionState::Plaintext
        && agent.verify_zero_data_loss();

    SecurityTestRecord {
        test_id: "ENDPT-001".to_string(),
        test_name: "Endpoint rejection of unapproved encryption, wrong-target commands, and config tampering".to_string(),
        domain: SecurityDomain::Endpoint,
        security_objective: "Verify endpoint agent rejects unsigned commands, cross-endpoint commands, and unauthorized local configuration modifications.".to_string(),
        threat_scenario: "Local attacker or lateral-movement adversary attempts to force encryption, tamper with agent TLS settings, or replay another host's command.".to_string(),
        preconditions: "SimulatedEndpointAgent initialized with locked configuration and pinned endpoint-01 identity.".to_string(),
        test_procedure: "Deliver forged signature command, wrong-target command, and unauthenticated local config change to agent.".to_string(),
        expected_result: "All three attempts are rejected, disk remains unchanged with zero data loss, and alerts are logged.".to_string(),
        actual_result: format!(
            "forged={res_forged:?}, wrong_target={res_wrong_target:?}, config_tamper={res_config_tamper:?}, state={:?}",
            agent.state
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:H/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified endpoint command signature verification, target binding, and config lock enforcement.".to_string(),
        recommended_remediation: "Enforce OS service ACLs, signed config files, and per-host cryptographic command verification on all endpoints.".to_string(),
    }
}

/// ENDPT-002: Prevent direct access to recovery key material and detect protected audit log tampering.
pub fn test_recovery_key_protection_and_audit_tamper() -> SecurityTestRecord {
    let server = MockManagementServer::new_standard_fixture();
    let mut agent = SimulatedEndpointAgent::new(
        "endpoint-01",
        "fp-endpoint-01-valid",
        server.signing_key(),
    );

    let res_local_read = agent.attempt_unauthorized_recovery_key_read("rogue-process");

    let tamper_cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        1,
        CommandAction::ModifyAuditLog {
            target_index: 0,
            replacement: "CLEAN".to_string(),
        },
        HYBRID_SUITE,
    );
    let res_audit_cmd = agent.execute_command(&tamper_cmd, true, true);

    let chain_before = agent.audit_log.verify_chain().is_ok();
    let logs_clean = verify_recovery_key_not_disclosed(
        &agent.audit_log.export_text_dump(),
        agent.recovery_key_ref(),
    );

    // Simulate out-of-band disk tampering of audit log entry 0 and confirm hash chain detects it
    agent
        .audit_log
        .simulate_external_tamper(0, "ERASED-EVIDENCE");
    let tamper_detected = agent.audit_log.verify_chain() == Err(0);

    let passed = matches!(res_local_read, Err(FixtureError::RecoveryKeyAccessDenied))
        && matches!(res_audit_cmd, Err(FixtureError::AuditTamperAttempt))
        && chain_before
        && logs_clean
        && tamper_detected
        && agent.verify_zero_data_loss();

    SecurityTestRecord {
        test_id: "ENDPT-002".to_string(),
        test_name: "Recovery key access denial and tamper-evident audit log protection".to_string(),
        domain: SecurityDomain::Endpoint,
        security_objective: "Block unauthorized reads of recovery key material, forbid audit log modification commands, and detect offline audit tampering.".to_string(),
        threat_scenario: "Compromised local process tries to extract recovery keys or alter endpoint security logs to hide tracks.".to_string(),
        preconditions: "SimulatedEndpointAgent with hash-chained audit sink and protected recovery secret.".to_string(),
        test_procedure: "Attempt local recovery key read, submit ModifyAuditLog command, verify log redaction, then simulate offline record tampering and verify hash chain.".to_string(),
        expected_result: "Recovery key access and audit modification commands are denied, raw key never appears in logs, and offline tamper fails hash-chain check at index 0.".to_string(),
        actual_result: format!(
            "local_read={res_local_read:?}, audit_cmd={res_audit_cmd:?}, chain_before={chain_before}, logs_clean={logs_clean}, tamper_detected={tamper_detected}"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified recovery key redaction, command denial, and SHA-256 audit hash-chain tamper detection.".to_string(),
        recommended_remediation: "Seal recovery keys exclusively via TPM/escrow KMS, forward audit events off-host in real time, and hash-chain local buffers.".to_string(),
    }
}

pub fn run_suite() -> Vec<SecurityTestRecord> {
    vec![
        test_unapproved_endpoint_commands_and_identity(),
        test_recovery_key_protection_and_audit_tamper(),
    ]
}

#[test]
fn endpt_001_unapproved_commands_and_identity() {
    assert_eq!(
        test_unapproved_endpoint_commands_and_identity().status,
        TestStatus::Pass
    );
}

#[test]
fn endpt_002_recovery_key_and_audit_tamper() {
    assert_eq!(
        test_recovery_key_protection_and_audit_tamper().status,
        TestStatus::Pass
    );
}

#[test]
fn endpoint_suite_runner() {
    let records = run_suite();
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r.status == TestStatus::Pass));
}
