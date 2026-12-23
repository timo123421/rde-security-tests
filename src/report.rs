use crate::model::{
    AssessmentReport, AssuranceDistinction, ControlClassification, FailedControlDetail,
    SecurityTestRecord, TestStatus,
};
use chrono::Utc;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;

/// Builds a complete 10-section Module 10 `AssessmentReport` strictly from observed test records.
/// Never fabricates pass outcomes; untested or inconclusive records are preserved verbatim.
pub fn build_assessment_report(records: Vec<SecurityTestRecord>) -> AssessmentReport {
    let total = records.len();
    let passed = records
        .iter()
        .filter(|r| r.status == TestStatus::Pass)
        .count();
    let failed = records
        .iter()
        .filter(|r| r.status == TestStatus::Fail)
        .count();
    let not_tested = records
        .iter()
        .filter(|r| r.status == TestStatus::NotTested)
        .count();
    let inconclusive = records
        .iter()
        .filter(|r| r.status == TestStatus::Inconclusive)
        .count();

    let mut tested_components = BTreeSet::new();
    let mut threat_scenarios = Vec::new();
    let mut controls_evaluated = Vec::new();
    let mut successful_defenses = Vec::new();
    let mut failed_controls = Vec::new();
    let mut untested_controls = Vec::new();
    let mut successfully_tested_controls = Vec::new();
    let mut failed_control_names = Vec::new();

    for rec in &records {
        tested_components.insert(rec.domain.to_string());
        threat_scenarios.push(format!("[{}] {}", rec.test_id, rec.threat_scenario));
        controls_evaluated.push(format!("[{}] {}", rec.test_id, rec.security_objective));

        match rec.status {
            TestStatus::Pass => {
                successful_defenses.push(format!("[{}] {}: {}", rec.test_id, rec.test_name, rec.actual_result));
                successfully_tested_controls.push(format!("[{}] {}", rec.test_id, rec.test_name));
            }
            TestStatus::Fail => {
                failed_control_names.push(format!("[{}] {}", rec.test_id, rec.test_name));
                failed_controls.push(FailedControlDetail {
                    test_id: rec.test_id.clone(),
                    control_name: rec.test_name.clone(),
                    severity: rec.severity,
                    cvss_v4: rec.cvss_v4.clone(),
                    what_failed: rec.actual_result.clone(),
                    why_it_failed: format!("Observed outcome deviated from expected control behavior: {}", rec.expected_result),
                    potential_consequences: format!("Threat scenario '{}' may succeed against target component.", rec.threat_scenario),
                    safe_reproduction: rec.test_procedure.clone(),
                    remediation: rec.recommended_remediation.clone(),
                    verification_procedure: format!("Re-run test '{}' and confirm PASS status with updated evidence.", rec.test_id),
                });
            }
            TestStatus::NotTested => {
                untested_controls.push(format!("[{}] {} (NOT TESTED)", rec.test_id, rec.test_name));
            }
            TestStatus::Inconclusive => {
                untested_controls.push(format!("[{}] {} (INCONCLUSIVE)", rec.test_id, rec.test_name));
            }
        }
    }

    let executive_summary = format!(
        "Automated security validation executed against isolated remote disk encryption management fixtures. \
         Total test cases: {total} (PASS: {passed}, FAIL: {failed}, NOT TESTED: {not_tested}, INCONCLUSIVE: {inconclusive}). \
         Results validate the isolated harness and policy controls only; physical TPM hardware, live production network links, \
         and third-party cryptographic audits remain outside automated fixture coverage and are explicitly tracked as unverified."
    );

    let implemented_controls = vec![
        "AES-256-XTS 64-byte split-key validation (K1 != K2, non-zero check)".to_string(),
        "Domain-separated HKDF-SHA256 key derivation and Zeroize secret wiping".to_string(),
        "NIST FIPS 203 (ML-KEM-768/1024) & FIPS 204 (ML-DSA-65/87) parameter enforcement and downgrade rejection".to_string(),
        "Mutual authentication, certificate pinning, expiry, revocation, and session timeout enforcement".to_string(),
        "Command HMAC integrity, nonce replay cache, and monotonic sequence enforcement".to_string(),
        "RBAC least-privilege authorization and tamper-evident SHA-256 hash-chained audit logging".to_string(),
        "Safe-fail encryption activation with bounded retries, escrow gate, and zero-data-loss reconciliation".to_string(),
    ];

    let control_classification = ControlClassification {
        implemented_controls,
        successfully_tested_controls,
        failed_controls: failed_control_names,
        untested_controls,
        accepted_residual_risks: vec![
            "Physical cold-boot or DMA hardware attacks against an unlocked endpoint remain out of scope for remote software controls.".to_string(),
            "Post-quantum primitives remain subject to ongoing cryptanalytic research; hybrid classical+PQ agility mitigates single-family failure but does not constitute a 'quantum-proof' guarantee.".to_string(),
        ],
    };

    let post_quantum_assurance_boundary = vec![
        (
            AssuranceDistinction::StandardsCompliance,
            "Parameter lengths and suite policies align with NIST FIPS 203 (ML-KEM-768/1024) and FIPS 204 (ML-DSA-65/87).".to_string(),
        ),
        (
            AssuranceDistinction::CorrectImplementation,
            "Harness validates parameter sizes, hybrid transcript-bound key combination, and downgrade rejection; production PQC crates must additionally pass full NIST ACVP Known-Answer Test (KAT) vectors.".to_string(),
        ),
        (
            AssuranceDistinction::ResistanceToKnownAttacks,
            "Hybrid X25519 + ML-KEM design protects against harvest-now-decrypt-later threats assuming at least one primitive remains unbroken.".to_string(),
        ),
        (
            AssuranceDistinction::ExperimentalPostQuantum,
            "Post-quantum certificate chaining and OS/HSM PKI interoperability remain transitional and require explicit staging tests.".to_string(),
        ),
        (
            AssuranceDistinction::IndependentlyValidatedSecurity,
            "NOT YET ACHIEVED: Independent cryptographic module validation (e.g., FIPS 140-3 / third-party red-team review) is required prior to production compliance claims.".to_string(),
        ),
    ];

    AssessmentReport {
        generated_at: Utc::now(),
        framework_version: env!("CARGO_PKG_VERSION").to_string(),
        executive_summary,
        tested_system_components: tested_components.into_iter().collect(),
        threat_scenarios,
        security_controls_evaluated: controls_evaluated,
        confirmed_vulnerabilities: failed_controls.clone(),
        failed_security_controls: failed_controls,
        successful_defenses,
        unverified_assumptions: vec![
            "Production TLS/mTLS stack relies on external PKI CRL/OCSP freshness not exercised by in-memory mocks.".to_string(),
            "Hardware TPM 2.0 sealing, PCR binding, and OS kernel disk filter drivers are simulated rather than exercised on physical test devices.".to_string(),
            "Full NIST ACVP KAT vectors for production ML-KEM / ML-DSA crates must be bound once production PQC libraries are integrated.".to_string(),
            "Side-channel resistance (power, EM, cache timing on target CPUs) is not measured by unit/integration tests.".to_string(),
        ],
        recommended_improvements: vec![
            "Execute continuous cargo-fuzz campaigns on protocol parsers and certificate decoders in CI (Module 4).".to_string(),
            "Integrate official NIST ACVP FIPS 203 / FIPS 204 test vector suites against the production PQC crate.".to_string(),
            "Run isolated physical test-device validation for TPM 2.0 unavailability, BitLocker/LUKS/dm-crypt integration, and real power-loss recovery.".to_string(),
            "Enforce cargo audit, cargo deny, Miri, Semgrep, and CodeQL as required branch-protection checks.".to_string(),
        ],
        retesting_requirements: vec![
            "Re-run full automated suite on every PR, dependency update, and weekly CI schedule.".to_string(),
            "Execute targeted regression tests for any FAIL, INCONCLUSIVE, or NOT TESTED item before release sign-off.".to_string(),
            "Re-validate cryptographic downgrade and key-rotation suites after any protocol or algorithm-agility change.".to_string(),
        ],
        control_classification,
        post_quantum_assurance_boundary,
        test_records: records,
    }
}

/// Writes the structured JSON security assessment report to disk.
pub fn write_json_report(report: &AssessmentReport, path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(report)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fs::write(path, json)
}

/// Renders a human-readable Markdown summary covering all 10 Module 10 sections.
pub fn render_markdown_report(report: &AssessmentReport) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# Security Assessment Report — Remote Disk Encryption Platform\n");
    let _ = writeln!(md, "- **Generated (UTC):** {}", report.generated_at.to_rfc3339());
    let _ = writeln!(md, "- **Framework Version:** {}\n", report.framework_version);

    let _ = writeln!(md, "## 1. Executive Security Summary\n{}\n", report.executive_summary);

    let _ = writeln!(md, "## 2. Tested System Components");
    for comp in &report.tested_system_components {
        let _ = writeln!(md, "- {comp}");
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## 3. Threat Scenarios Evaluated");
    for ts in &report.threat_scenarios {
        let _ = writeln!(md, "- {ts}");
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## 4. Security Controls Evaluated");
    for ctrl in &report.security_controls_evaluated {
        let _ = writeln!(md, "- {ctrl}");
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## 5. Confirmed Vulnerabilities & 6. Failed Security Controls");
    if report.failed_security_controls.is_empty() {
        let _ = writeln!(md, "_None observed in executed automated tests._\n");
    } else {
        for fail in &report.failed_security_controls {
            let _ = writeln!(md, "### [{}] {} ({})", fail.test_id, fail.control_name, fail.severity);
            if let Some(cvss) = &fail.cvss_v4 {
                let _ = writeln!(md, "- **CVSS v4.0:** `{cvss}`");
            }
            let _ = writeln!(md, "- **What Failed:** {}", fail.what_failed);
            let _ = writeln!(md, "- **Why It Failed:** {}", fail.why_it_failed);
            let _ = writeln!(md, "- **Potential Consequences:** {}", fail.potential_consequences);
            let _ = writeln!(md, "- **Safe Reproduction:** {}", fail.safe_reproduction);
            let _ = writeln!(md, "- **Remediation:** {}", fail.remediation);
            let _ = writeln!(md, "- **Verification:** {}\n", fail.verification_procedure);
        }
    }

    let _ = writeln!(md, "## 7. Successful Defenses");
    for ok in &report.successful_defenses {
        let _ = writeln!(md, "- {ok}");
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## 8. Unverified Assumptions");
    for ua in &report.unverified_assumptions {
        let _ = writeln!(md, "- {ua}");
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## 9. Recommended Improvements");
    for rec in &report.recommended_improvements {
        let _ = writeln!(md, "- {rec}");
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## 10. Retesting Requirements");
    for req in &report.retesting_requirements {
        let _ = writeln!(md, "- {req}");
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## Control State Separation");
    let _ = writeln!(md, "- **Implemented Controls:** {}", report.control_classification.implemented_controls.len());
    let _ = writeln!(md, "- **Successfully Tested Controls:** {}", report.control_classification.successfully_tested_controls.len());
    let _ = writeln!(md, "- **Failed Controls:** {}", report.control_classification.failed_controls.len());
    let _ = writeln!(md, "- **Untested / Inconclusive Controls:** {}", report.control_classification.untested_controls.len());
    let _ = writeln!(md, "- **Accepted Residual Risks:** {}\n", report.control_classification.accepted_residual_risks.len());

    let _ = writeln!(md, "## Post-Quantum Assurance Boundary (Module 6)");
    for (category, note) in &report.post_quantum_assurance_boundary {
        let _ = writeln!(md, "- **{category}:** {note}");
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## Detailed Test Records (Module 9)");
    let _ = writeln!(md, "| Test ID | Domain | Test Name | Status | Severity | CVSS v4.0 |");
    let _ = writeln!(md, "| --- | --- | --- | --- | --- | --- |");
    for r in &report.test_records {
        let cvss = r.cvss_v4.as_deref().unwrap_or("N/A");
        let _ = writeln!(
            md,
            "| {} | {} | {} | **{}** | {} | `{}` |",
            r.test_id, r.domain, r.test_name, r.status, r.severity, cvss
        );
    }

    md
}

/// Writes the human-readable Markdown summary to disk.
pub fn write_markdown_report(report: &AssessmentReport, path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, render_markdown_report(report))
}
