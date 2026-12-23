#![forbid(unsafe_code)]

use rde_security_tests::model::{SecurityDomain, SecurityTestRecord, Severity, TestStatus};
use rde_security_tests::report::{
    build_assessment_report, write_json_report, write_markdown_report,
};
use std::path::Path;
use std::process::ExitCode;

#[path = "../security_tests/authentication/mod.rs"]
mod authentication;
#[path = "../security_tests/authorization/mod.rs"]
mod authorization;
#[path = "../security_tests/communication/mod.rs"]
mod communication;
#[path = "../security_tests/cryptography/mod.rs"]
mod cryptography;
#[path = "../security_tests/endpoint/mod.rs"]
mod endpoint;
#[path = "../security_tests/monitoring/mod.rs"]
mod monitoring;
#[path = "../security_tests/post_quantum/mod.rs"]
mod post_quantum;
#[path = "../security_tests/recovery/mod.rs"]
mod recovery;

fn out_of_band_not_tested_records() -> Vec<SecurityTestRecord> {
    vec![
        SecurityTestRecord {
            test_id: "FUZZ-001".to_string(),
            test_name: "Continuous libFuzzer campaign on management protocol parser".to_string(),
            domain: SecurityDomain::Fuzzing,
            security_objective: "Verify protocol command parser resists crashes, panics, and resource exhaustion under arbitrary malformed byte streams.".to_string(),
            threat_scenario: "Unauthenticated or compromised network peer sends malformed, deeply nested, or oversized JSON/protocol frames.".to_string(),
            preconditions: "Nightly Rust toolchain with cargo-fuzz installed in an isolated fuzzing environment.".to_string(),
            test_procedure: "Run `cargo +nightly fuzz run fuzz_protocol_parser` from `security_tests/fuzzing` for >= 15 minutes.".to_string(),
            expected_result: "Zero panics, zero OOM crashes, and zero undefined behavior.".to_string(),
            actual_result: "Fuzzing campaign not executed during synchronous unit/integration run.".to_string(),
            status: TestStatus::NotTested,
            severity: Severity::High,
            cvss_v4: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N".to_string()),
            evidence: "Fuzz target present at security_tests/fuzzing/fuzz_protocol_parser.rs; awaiting dedicated fuzz run.".to_string(),
            recommended_remediation: "Execute scheduled cargo-fuzz runs in CI and archive corpus/crash artifacts.".to_string(),
        },
        SecurityTestRecord {
            test_id: "PQC-KAT-001".to_string(),
            test_name: "Official NIST ACVP Known-Answer Test vectors for production ML-KEM / ML-DSA crate".to_string(),
            domain: SecurityDomain::PostQuantum,
            security_objective: "Verify bit-for-bit NIST FIPS 203 and FIPS 204 compliance against official ACVP KAT vectors.".to_string(),
            threat_scenario: "Subtle polynomial arithmetic or encoding defects in production PQC implementation.".to_string(),
            preconditions: "Production ML-KEM and ML-DSA cryptographic provider integrated with downloaded NIST ACVP JSON vectors.".to_string(),
            test_procedure: "Feed official NIST ACVP ML-KEM-768/1024 and ML-DSA-65/87 vectors through production encaps/decaps/sign/verify APIs.".to_string(),
            expected_result: "100% deterministic match against official NIST ACVP expected outputs.".to_string(),
            actual_result: "Awaiting binding to production PQC crate and NIST ACVP vector files.".to_string(),
            status: TestStatus::NotTested,
            severity: Severity::High,
            cvss_v4: None,
            evidence: "Parameter/size and negotiation controls verified in automated tests; full ACVP KAT execution pending.".to_string(),
            recommended_remediation: "Bind production PQC crates to official NIST ACVP vectors during cryptographic validation.".to_string(),
        },
    ]
}

fn main() -> ExitCode {
    let mut all_records = Vec::new();
    all_records.extend(cryptography::run_suite());
    all_records.extend(post_quantum::run_suite());
    all_records.extend(communication::run_suite());
    all_records.extend(authentication::run_suite());
    all_records.extend(authorization::run_suite());
    all_records.extend(endpoint::run_suite());
    all_records.extend(recovery::run_suite());
    all_records.extend(monitoring::run_suite());
    all_records.extend(out_of_band_not_tested_records());

    let any_failed = all_records.iter().any(|r| r.status == TestStatus::Fail);
    let report = build_assessment_report(all_records);

    let json_path = Path::new("security_tests/reports/security_assessment.json");
    let md_path = Path::new("security_tests/reports/security_assessment.md");

    if let Err(err) = write_json_report(&report, json_path) {
        eprintln!("Failed to write JSON report to {}: {err}", json_path.display());
        return ExitCode::FAILURE;
    }
    if let Err(err) = write_markdown_report(&report, md_path) {
        eprintln!("Failed to write Markdown report to {}: {err}", md_path.display());
        return ExitCode::FAILURE;
    }

    println!("{}", report.executive_summary);
    println!("JSON report written to: {}", json_path.display());
    println!("Markdown report written to: {}", md_path.display());

    if any_failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
