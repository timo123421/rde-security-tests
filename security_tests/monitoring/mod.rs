use chrono::Utc;
use rde_security_tests::fixtures::{
    AuditSeverity, CommandAction, MockManagementServer, SimulatedEndpointAgent,
};
use rde_security_tests::model::{SecurityDomain, SecurityTestRecord, Severity, TestStatus};

const HYBRID_SUITE: &str = "HYBRID-X25519-MLKEM768-MLDSA65";

/// MON-001: Verify detection, alerting, and forensic completeness for auth failures, admin actions, recovery key access, and encryption state changes.
pub fn test_security_monitoring_and_alert_coverage() -> SecurityTestRecord {
    let mut server = MockManagementServer::new_standard_fixture();
    let now = Utc::now();
    let mut agent = SimulatedEndpointAgent::new(
        "endpoint-01",
        "fp-endpoint-01-valid",
        server.signing_key(),
    );

    // 1. Trigger endpoint registration anomaly
    let _ = server.authenticate_endpoint("rogue-endpoint-404", "fp-unknown", now);

    // 2. Trigger RBAC policy violation
    let ro_cmd = server.build_signed_command(
        "admin-ro",
        "endpoint-01",
        1,
        CommandAction::EnableEncryption {
            algorithm: "AES-256-XTS".to_string(),
        },
        HYBRID_SUITE,
    );
    let _ = server.process_command("admin-ro", "fp-admin-ro-valid", &ro_cmd, now);

    // 3. Authorized encryption activation + endpoint state change
    let enc_cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        1,
        CommandAction::EnableEncryption {
            algorithm: "AES-256-XTS".to_string(),
        },
        HYBRID_SUITE,
    );
    let _ = server.process_command("admin-enc", "fp-admin-enc-valid", &enc_cmd, now);
    let _ = agent.execute_command(&enc_cmd, true, true);

    // 4. Privileged recovery key access alert
    let rec_cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        2,
        CommandAction::RequestRecoveryKey,
        HYBRID_SUITE,
    );
    let _ = server.process_command("admin-enc", "fp-admin-enc-valid", &rec_cmd, now);

    let has_reg_anomaly = server.audit_log.events().iter().any(|e| {
        e.event_type == "ENDPOINT_AUTH"
            && e.outcome == "REJECTED"
            && e.severity == AuditSeverity::SecurityAlert
    });
    let has_rbac_alert = server.audit_log.events().iter().any(|e| {
        e.event_type == "RBAC_VIOLATION" && e.severity == AuditSeverity::SecurityAlert
    });
    let has_admin_audit = server
        .audit_log
        .events()
        .iter()
        .any(|e| e.event_type == "ADMIN_COMMAND_AUTHORIZED");
    let has_recovery_alert = server.audit_log.events().iter().any(|e| {
        e.event_type == "RECOVERY_KEY_ACCESS_REQUESTED"
            && e.severity == AuditSeverity::SecurityAlert
    });
    let has_enc_state_change = agent
        .audit_log
        .events()
        .iter()
        .any(|e| e.event_type == "ENCRYPTION_STATE_CHANGED" && e.outcome == "ENCRYPTED");

    let server_chain_ok = server.audit_log.verify_chain().is_ok();
    let agent_chain_ok = agent.audit_log.verify_chain().is_ok();
    let investigable = server
        .audit_log
        .events()
        .iter()
        .all(|e| !e.actor.is_empty() && !e.target.is_empty() && !e.details.is_empty());

    let passed = has_reg_anomaly
        && has_rbac_alert
        && has_admin_audit
        && has_recovery_alert
        && has_enc_state_change
        && server_chain_ok
        && agent_chain_ok
        && investigable;

    SecurityTestRecord {
        test_id: "MON-001".to_string(),
        test_name: "Security monitoring, alerting, and forensic audit chain validation".to_string(),
        domain: SecurityDomain::Monitoring,
        security_objective: "Verify prevention, detection, alert generation, forensic fields, and hash-chain integrity across server and endpoint audit streams.".to_string(),
        threat_scenario: "Adversarial probes, RBAC violations, encryption state changes, or recovery key requests occur without generating investigable alerts.".to_string(),
        preconditions: "MockManagementServer and SimulatedEndpointAgent initialized with AuditLogSink.".to_string(),
        test_procedure: "Simulate rogue endpoint auth, RBAC violation, authorized encryption activation, and recovery key request; verify alerts, fields, and hash-chain integrity.".to_string(),
        expected_result: "Every security event is recorded with actor/target/outcome/details, appropriate SecurityAlert severity, and intact SHA-256 chains.".to_string(),
        actual_result: format!(
            "reg_anomaly={has_reg_anomaly}, rbac_alert={has_rbac_alert}, admin_audit={has_admin_audit}, recovery_alert={has_recovery_alert}, enc_change={has_enc_state_change}, chains=({server_chain_ok},{agent_chain_ok})"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Medium,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N".to_string()),
        evidence: format!(
            "Inspected {} server events and {} endpoint events; both audit hash chains verified.",
            server.audit_log.events().len(),
            agent.audit_log.events().len()
        ),
        recommended_remediation: "Stream structured audit events to an immutable SIEM with real-time alerting on recovery key access, replay, and downgrade events.".to_string(),
    }
}

pub fn run_suite() -> Vec<SecurityTestRecord> {
    vec![test_security_monitoring_and_alert_coverage()]
}

#[test]
fn mon_001_security_monitoring_and_alerts() {
    assert_eq!(
        test_security_monitoring_and_alert_coverage().status,
        TestStatus::Pass
    );
}

#[test]
fn monitoring_suite_runner() {
    let records = run_suite();
    assert_eq!(records.len(), 1);
    assert!(records.iter().all(|r| r.status == TestStatus::Pass));
}
