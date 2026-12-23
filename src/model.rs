use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Execution outcome for an individual security test case (Module 9 & 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TestStatus {
    Pass,
    Fail,
    NotTested,
    Inconclusive,
}

impl fmt::Display for TestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => write!(f, "PASS"),
            Self::Fail => write!(f, "FAIL"),
            Self::NotTested => write!(f, "NOT TESTED"),
            Self::Inconclusive => write!(f, "INCONCLUSIVE"),
        }
    }
}

/// Finding severity classification aligned with Module 10.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Critical => write!(f, "CRITICAL"),
            Self::High => write!(f, "HIGH"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::Low => write!(f, "LOW"),
            Self::Informational => write!(f, "INFORMATIONAL"),
        }
    }
}

/// Security test domain matching the Module 9 framework directory structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityDomain {
    Authentication,
    Authorization,
    Cryptography,
    PostQuantum,
    Communication,
    Endpoint,
    Fuzzing,
    Recovery,
    Monitoring,
}

impl fmt::Display for SecurityDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Authentication => "Authentication",
            Self::Authorization => "Authorization",
            Self::Cryptography => "Cryptography",
            Self::PostQuantum => "Post-Quantum",
            Self::Communication => "Communication",
            Self::Endpoint => "Endpoint Defense",
            Self::Fuzzing => "Fuzzing & Input Robustness",
            Self::Recovery => "Failure & Recovery",
            Self::Monitoring => "Security Monitoring",
        };
        write!(f, "{label}")
    }
}

/// Module 6 distinction between security assurance claims (never claim "quantum-proof").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceDistinction {
    StandardsCompliance,
    CorrectImplementation,
    ResistanceToKnownAttacks,
    ExperimentalPostQuantum,
    IndependentlyValidatedSecurity,
}

impl fmt::Display for AssuranceDistinction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::StandardsCompliance => "Standards Compliance",
            Self::CorrectImplementation => "Correct Implementation",
            Self::ResistanceToKnownAttacks => "Resistance to Known Attacks",
            Self::ExperimentalPostQuantum => "Experimental Post-Quantum Capabilities",
            Self::IndependentlyValidatedSecurity => "Independently Validated Security",
        };
        write!(f, "{label}")
    }
}

/// Mandatory per-test record schema defined in Module 9.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityTestRecord {
    pub test_id: String,
    pub test_name: String,
    pub domain: SecurityDomain,
    pub security_objective: String,
    pub threat_scenario: String,
    pub preconditions: String,
    pub test_procedure: String,
    pub expected_result: String,
    pub actual_result: String,
    pub status: TestStatus,
    pub severity: Severity,
    pub cvss_v4: Option<String>,
    pub evidence: String,
    pub recommended_remediation: String,
}

/// Detailed failure analysis required by Module 10 whenever a defense fails.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedControlDetail {
    pub test_id: String,
    pub control_name: String,
    pub severity: Severity,
    pub cvss_v4: Option<String>,
    pub what_failed: String,
    pub why_it_failed: String,
    pub potential_consequences: String,
    pub safe_reproduction: String,
    pub remediation: String,
    pub verification_procedure: String,
}

/// Explicit separation of control states required by the Final Security Testing Directive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlClassification {
    pub implemented_controls: Vec<String>,
    pub successfully_tested_controls: Vec<String>,
    pub failed_controls: Vec<String>,
    pub untested_controls: Vec<String>,
    pub accepted_residual_risks: Vec<String>,
}

/// Full 10-section Security Assessment Report defined in Module 10.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentReport {
    pub generated_at: DateTime<Utc>,
    pub framework_version: String,
    pub executive_summary: String,
    pub tested_system_components: Vec<String>,
    pub threat_scenarios: Vec<String>,
    pub security_controls_evaluated: Vec<String>,
    pub confirmed_vulnerabilities: Vec<FailedControlDetail>,
    pub failed_security_controls: Vec<FailedControlDetail>,
    pub successful_defenses: Vec<String>,
    pub unverified_assumptions: Vec<String>,
    pub recommended_improvements: Vec<String>,
    pub retesting_requirements: Vec<String>,
    pub control_classification: ControlClassification,
    pub post_quantum_assurance_boundary: Vec<(AssuranceDistinction, String)>,
    pub test_records: Vec<SecurityTestRecord>,
}
