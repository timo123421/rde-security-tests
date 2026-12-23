# Remote Disk Encryption — Adversarial Security Testing & Defense Validation Framework

A Rust-based automated security testing and defense validation framework designed for a remote disk encryption management platform. All tests execute against isolated, non-destructive fixtures (mocked management server, simulated endpoint agent, and in-memory append-only audit log) and emit structured JSON and human-readable Markdown assessment reports.

> **Important Scope & Honesty Statement**
> - This framework validates security controls against isolated simulations and standards-derived checks. Passing tests here validate the harness and control logic under test—they do **not** establish production compliance or claim "quantum-proof" security.
> - Tests that have not been executed (for example, external fuzzing campaigns or live hardware TPM tests) are explicitly reported as `NOT TESTED`.

## Directory Structure

```text
rde-security-tests/
├── Cargo.toml
├── deny.toml                                  # cargo-deny policy (Module 4)
├── .github/workflows/security-tests.yml       # CI/CD pipeline (Modules 4 & 11)
├── src/
│   ├── lib.rs                                 # Core crate exports
│   ├── model.rs                               # Module 9 & 10 schemas (TestRecord, AssessmentReport, CVSS v4.0)
│   ├── fixtures.rs                            # MockManagementServer, SimulatedEndpointAgent, AuditLogSink
│   ├── crypto_validation.rs                   # AES-256-XTS, HKDF-SHA256, zeroization, FIPS 203/204 parameter checks
│   ├── report.rs                              # JSON & Markdown report generators
│   └── main.rs                                # CLI runner executing suites and writing reports
└── security_tests/
    ├── authentication/mod.rs                  # Module 3: Credential expiry, revocation, impersonation
    ├── authorization/mod.rs                   # Module 3: RBAC least-privilege, unauthorized device, replay
    ├── cryptography/mod.rs                    # Module 1: AES-256-XTS, ciphertext integrity, HKDF, zeroization, recovery key
    ├── post_quantum/mod.rs                    # Module 6: ML-KEM-768/1024, ML-DSA, hybrid negotiation, downgrade rejection
    ├── communication/mod.rs                   # Module 2: mTLS/certs, command integrity, replay, reordering, session expiry
    ├── endpoint/mod.rs                        # Module 5: Unauthorized config/service changes, audit tamper, recovery key access
    ├── recovery/mod.rs                        # Module 7: Disconnects, interrupted encryption, TPM/escrow/server outages, bounded retry
    ├── monitoring/mod.rs                      # Module 8: Auth/admin/encryption/recovery audit trails & chain verification
    ├── fuzzing/
    │   ├── Cargo.toml                         # Standalone cargo-fuzz manifest
    │   └── fuzz_protocol_parser.rs            # Module 4: libFuzzer target for protocol/command parser
    └── reports/                               # Output directory for generated JSON & Markdown reports
```

## Standards & Frameworks Referenced

- **NIST FIPS 203** (ML-KEM-768 / ML-KEM-1024 parameter and encapsulation structure validation)
- **NIST FIPS 204** (ML-DSA-65 / ML-DSA-87 signature and key parameter validation)
- **NIST SP 800-53**, **SP 800-57**, **SP 800-115** (Security controls, key lifecycle, technical security testing)
- **IEEE 1619 / NIST SP 800-38E** (AES-256-XTS sector encryption key requirements)
- **OWASP ASVS**, **MITRE ATT&CK**, **MITRE D3FEND**, **CIS Controls**
- **CVSS v4.0** (Vulnerability severity scoring)

## Prerequisites

Install the Rust toolchain via [rustup](https://rustup.rs/):

```bash
rustup toolchain install stable
rustup component add clippy rustfmt
```

Optional security auditing tools (Module 4):

```bash
cargo install cargo-audit cargo-deny cargo-fuzz
```

## Running Tests & Generating Reports

1. **Run all automated security test suites:**
   ```bash
   cargo test --all-targets
   ```

2. **Execute the report runner (writes JSON + Markdown reports to `security_tests/reports/`):**
   ```bash
   cargo run
   ```
   Outputs:
   - `security_tests/reports/security_assessment.json`
   - `security_tests/reports/security_assessment.md`

3. **Run static analysis & supply-chain checks (Module 4):**
   ```bash
   cargo clippy --all-targets -- -D warnings
   cargo audit
   cargo deny check
   ```

4. **Run Miri for memory-safety checks on nightly:**
   ```bash
   cargo +nightly miri test --lib
   ```

5. **Run protocol parser fuzzing (requires nightly + Linux/macOS/WSL):**
   ```bash
   cd security_tests/fuzzing
   cargo +nightly fuzz run fuzz_protocol_parser
   ```
