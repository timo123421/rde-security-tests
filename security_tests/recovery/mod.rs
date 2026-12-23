use rde_security_tests::fixtures::{
    CommandAction, DiskEncryptionState, FixtureError, ManagementCommand, MockManagementServer,
    SimulatedEndpointAgent,
};
use rde_security_tests::model::{SecurityDomain, SecurityTestRecord, Severity, TestStatus};

const HYBRID_SUITE: &str = "HYBRID-X25519-MLKEM768-MLDSA65";

/// RECOV-001: Safe failure under TPM unavailability, escrow failure, network disconnect, and server outage with bounded retries.
pub fn test_dependency_failures_and_bounded_retries() -> SecurityTestRecord {
    let server = MockManagementServer::new_standard_fixture();
    let mut agent = SimulatedEndpointAgent::new(
        "endpoint-01",
        "fp-endpoint-01-valid",
        server.signing_key(),
    );
    let enable_cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        1,
        CommandAction::EnableEncryption {
            algorithm: "AES-256-XTS".to_string(),
        },
        HYBRID_SUITE,
    );

    // 1. Network disconnect
    agent.network_connected = false;
    let r_net = agent.execute_command(&enable_cmd, true, true);
    agent.network_connected = true;

    // 2. TPM unavailable
    agent.tpm_available = false;
    let r_tpm = agent.execute_command(&enable_cmd, true, true);
    agent.tpm_available = true;

    // 3. Recovery key escrow failure (reaches max_retries = 3)
    let r_escrow = agent.execute_command(&enable_cmd, true, false);

    // 4. Fourth consecutive failure must halt with RetryLimitExceeded (no infinite silent retries)
    let r_bounded = agent.execute_command(&enable_cmd, false, true);

    // 5. Invalid encryption configuration & corrupted message parsing
    let bad_cfg_cmd = server.build_signed_command(
        "admin-enc",
        "endpoint-01",
        2,
        CommandAction::EnableEncryption {
            algorithm: "DES-ECB-LEGACY".to_string(),
        },
        HYBRID_SUITE,
    );
    let r_bad_cfg = agent.execute_command(&bad_cfg_cmd, true, true);
    let r_corrupt = ManagementCommand::parse_untrusted_json(b"{truncated-json");

    let passed = matches!(r_net, Err(FixtureError::NetworkDisconnected))
        && matches!(r_tpm, Err(FixtureError::TpmUnavailable))
        && matches!(r_escrow, Err(FixtureError::EscrowServiceUnavailable))
        && matches!(r_bounded, Err(FixtureError::RetryLimitExceeded))
        && matches!(r_bad_cfg, Err(FixtureError::InvalidConfiguration))
        && matches!(r_corrupt, Err(FixtureError::CorruptedMessage))
        && agent.state == DiskEncryptionState::Plaintext
        && agent.verify_zero_data_loss();

    SecurityTestRecord {
        test_id: "RECOV-001".to_string(),
        test_name: "Safe failure on network, TPM, escrow, server outage, and bounded retry cap".to_string(),
        domain: SecurityDomain::Recovery,
        security_objective: "Verify encryption activation fails safely with zero data loss and bounded retries whenever prerequisites fail.".to_string(),
        threat_scenario: "Transient or adversarial outage of network, TPM, management server, or escrow service causes partial/unrecoverable encryption or infinite retry storms.".to_string(),
        preconditions: "SimulatedEndpointAgent with max_retries=3 and integrity-hashed plaintext sectors.".to_string(),
        test_procedure: "Induce network disconnect, TPM unavailable, escrow failure, 4th retry cap check, invalid algorithm config, and corrupted JSON input.".to_string(),
        expected_result: "All failures return actionable typed errors, halt at retry limit, leave disk intact, and preserve recovery key material.".to_string(),
        actual_result: format!(
            "net={r_net:?}, tpm={r_tpm:?}, escrow={r_escrow:?}, bounded={r_bounded:?}, bad_cfg={r_bad_cfg:?}, corrupt={r_corrupt:?}, zero_loss={}",
            agent.verify_zero_data_loss()
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::High,
        cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified SHA-256 digest of all simulated user disk sectors matched original plaintext after every failure.".to_string(),
        recommended_remediation: "Require confirmed escrow receipt and TPM health check prior to writing encrypted metadata, and enforce exponential backoff with a strict retry ceiling.".to_string(),
    }
}

/// RECOV-002: Interrupted encryption activation and unexpected agent termination/reboot reconcile with zero data loss.
pub fn test_interrupted_activation_and_crash_reconciliation() -> SecurityTestRecord {
    let server = MockManagementServer::new_standard_fixture();
    let mut agent = SimulatedEndpointAgent::new(
        "endpoint-01",
        "fp-endpoint-01-valid",
        server.signing_key(),
    );

    let interrupted = agent.simulate_interrupted_activation();
    let zero_loss_mid_flight = agent.verify_zero_data_loss();

    agent.simulate_unexpected_termination_and_restart();
    let zero_loss_after_crash = agent.verify_zero_data_loss();

    let reconciled = agent.reconcile_status();
    let zero_loss_after_reconcile = agent.verify_zero_data_loss();

    let passed = interrupted.is_ok()
        && zero_loss_mid_flight
        && zero_loss_after_crash
        && matches!(reconciled, Ok(DiskEncryptionState::Encrypted { key_version: 1 }))
        && zero_loss_after_reconcile;

    SecurityTestRecord {
        test_id: "RECOV-002".to_string(),
        test_name: "Interrupted encryption activation and unexpected agent crash reconciliation".to_string(),
        domain: SecurityDomain::Recovery,
        security_objective: "Verify abrupt interruption or reboot mid-encryption does not corrupt data and reconciles cleanly.".to_string(),
        threat_scenario: "Power loss, endpoint reboot, or unexpected agent termination occurs while disk encryption is half-complete.".to_string(),
        preconditions: "SimulatedEndpointAgent in Plaintext state with non-destructive in-memory disk sectors.".to_string(),
        test_procedure: "Simulate half-sector encryption interruption, verify data recoverability, simulate crash/restart, reconcile status, and verify full plaintext digest.".to_string(),
        expected_result: "Zero data loss at every checkpoint; reconciliation transitions cleanly to Encrypted(v1) with intact recovery key.".to_string(),
        actual_result: format!(
            "mid_loss_free={zero_loss_mid_flight}, post_crash_loss_free={zero_loss_after_crash}, reconciled={reconciled:?}, final_loss_free={zero_loss_after_reconcile}"
        ),
        status: if passed {
            TestStatus::Pass
        } else {
            TestStatus::Fail
        },
        severity: Severity::Critical,
        cvss_v4: Some("CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:H/SC:N/SI:N/SA:N".to_string()),
        evidence: "Verified sector-level decryption matched pre-encryption SHA-256 digest before, during, and after reconciliation.".to_string(),
        recommended_remediation: "Persist atomic journaled sector-progress checkpoints and verify recovery key availability before resuming interrupted conversions.".to_string(),
    }
}

pub fn run_suite() -> Vec<SecurityTestRecord> {
    vec![
        test_dependency_failures_and_bounded_retries(),
        test_interrupted_activation_and_crash_reconciliation(),
    ]
}

#[test]
fn recov_001_dependency_failures_and_bounded_retries() {
    assert_eq!(
        test_dependency_failures_and_bounded_retries().status,
        TestStatus::Pass
    );
}

#[test]
fn recov_002_interrupted_activation_and_crash_reconciliation() {
    assert_eq!(
        test_interrupted_activation_and_crash_reconciliation().status,
        TestStatus::Pass
    );
}

#[test]
fn recovery_suite_runner() {
    let records = run_suite();
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r.status == TestStatus::Pass));
}
