use crate::crypto_validation::{
    aes256_xts_decrypt_sector, aes256_xts_encrypt_sector, generate_csprng_bytes, sign_hmac_sha256,
    to_hex, verify_hmac_sha256, ProtectedSecret,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Maximum serialized protocol message size accepted by the command parser (64 KiB).
pub const MAX_PROTOCOL_MESSAGE_BYTES: usize = 65_536;

/// Approved hybrid post-quantum protocol suites for remote management sessions.
pub const APPROVED_SUITES: &[&str] = &[
    "HYBRID-X25519-MLKEM768-MLDSA65",
    "HYBRID-X25519-MLKEM1024-MLDSA87",
];

/// RBAC roles enforced by the management server and endpoint agent (Module 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    ReadOnlyAdmin,
    EncryptionAdmin,
    SecurityAuditor,
    EndpointAgent,
    Unauthorized,
}

/// Mutual-TLS / administrative credential record stored in isolated fixtures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub subject: String,
    pub role: Role,
    pub cert_fingerprint: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub session_expires_at: DateTime<Utc>,
}

/// Administrative and lifecycle actions sent to endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CommandAction {
    QueryStatus,
    EnableEncryption { algorithm: String },
    RotateKey,
    RequestRecoveryKey,
    ModifyAgentConfig { setting: String, value: String },
    ModifyAuditLog { target_index: usize, replacement: String },
}

/// Authenticated management command envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagementCommand {
    pub command_id: Uuid,
    pub nonce: String,
    pub sequence_num: u64,
    pub issuer: String,
    pub target_endpoint: String,
    pub action: CommandAction,
    pub protocol_suite: String,
    pub issued_at: DateTime<Utc>,
    pub signature_hex: String,
}

impl ManagementCommand {
    /// Produces a deterministic canonical byte representation for MAC/signature verification.
    pub fn canonical_payload(&self) -> Vec<u8> {
        let action_json = serde_json::to_string(&self.action).unwrap_or_default();
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.command_id,
            self.nonce,
            self.sequence_num,
            self.issuer,
            self.target_endpoint,
            action_json,
            self.protocol_suite,
            self.issued_at.timestamp()
        )
        .into_bytes()
    }

    /// Signs the command envelope using HMAC-SHA256 in the isolated test harness.
    pub fn sign(&mut self, signing_key: &[u8]) -> Result<(), FixtureError> {
        let tag = sign_hmac_sha256(signing_key, &self.canonical_payload())
            .map_err(|_| FixtureError::InvalidSignature)?;
        self.signature_hex = to_hex(&tag);
        Ok(())
    }

    /// Parses and validates an untrusted byte buffer as a `ManagementCommand`.
    /// Designed to never panic on malformed or oversized inputs (Module 4 fuzz target).
    pub fn parse_untrusted_json(input: &[u8]) -> Result<Self, FixtureError> {
        if input.is_empty() || input.len() > MAX_PROTOCOL_MESSAGE_BYTES {
            return Err(FixtureError::CorruptedMessage);
        }
        let cmd: Self = serde_json::from_slice(input).map_err(|_| FixtureError::CorruptedMessage)?;
        if cmd.nonce.trim().is_empty()
            || cmd.nonce.len() > 128
            || cmd.issuer.trim().is_empty()
            || cmd.issuer.len() > 128
            || cmd.target_endpoint.trim().is_empty()
            || cmd.target_endpoint.len() > 128
            || cmd.target_endpoint.contains("..")
            || cmd.target_endpoint.contains('/')
            || cmd.target_endpoint.contains('\\')
            || cmd.signature_hex.len() != 64
        {
            return Err(FixtureError::CorruptedMessage);
        }
        Ok(cmd)
    }
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, FixtureError> {
    let bytes = hex.as_bytes();
    let chunks = bytes.chunks_exact(2);
    if !chunks.remainder().is_empty() {
        return Err(FixtureError::InvalidSignature);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in chunks {
        let pair = std::str::from_utf8(chunk).map_err(|_| FixtureError::InvalidSignature)?;
        let val = u8::from_str_radix(pair, 16).map_err(|_| FixtureError::InvalidSignature)?;
        out.push(val);
    }
    Ok(out)
}

/// Severity level for security audit events (Module 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditSeverity {
    Info,
    Warning,
    SecurityAlert,
    Critical,
}

/// Tamper-evident hash-chained audit event record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub index: u64,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub event_type: String,
    pub target: String,
    pub outcome: String,
    pub severity: AuditSeverity,
    pub details: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Append-only audit sink with SHA-256 hash chaining to detect record tampering.
#[derive(Debug, Default, Clone)]
pub struct AuditLogSink {
    events: Vec<AuditEvent>,
}

impl AuditLogSink {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub fn record(
        &mut self,
        actor: impl Into<String>,
        event_type: impl Into<String>,
        target: impl Into<String>,
        outcome: impl Into<String>,
        severity: AuditSeverity,
        details: impl Into<String>,
    ) {
        let index = self.events.len() as u64;
        let timestamp = Utc::now();
        let actor = actor.into();
        let event_type = event_type.into();
        let target = target.into();
        let outcome = outcome.into();
        let details = details.into();
        let prev_hash = self
            .events
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "GENESIS".to_string());

        let entry_hash = Self::compute_hash(
            index,
            &timestamp,
            &actor,
            &event_type,
            &target,
            &outcome,
            severity,
            &details,
            &prev_hash,
        );

        self.events.push(AuditEvent {
            index,
            timestamp,
            actor,
            event_type,
            target,
            outcome,
            severity,
            details,
            prev_hash,
            entry_hash,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_hash(
        index: u64,
        timestamp: &DateTime<Utc>,
        actor: &str,
        event_type: &str,
        target: &str,
        outcome: &str,
        severity: AuditSeverity,
        details: &str,
        prev_hash: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(index.to_le_bytes());
        hasher.update(timestamp.to_rfc3339().as_bytes());
        hasher.update(actor.as_bytes());
        hasher.update(event_type.as_bytes());
        hasher.update(target.as_bytes());
        hasher.update(outcome.as_bytes());
        hasher.update(format!("{severity:?}").as_bytes());
        hasher.update(details.as_bytes());
        hasher.update(prev_hash.as_bytes());
        to_hex(&hasher.finalize())
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    /// Verifies hash-chain integrity across all recorded audit entries.
    pub fn verify_chain(&self) -> Result<(), usize> {
        let mut expected_prev = "GENESIS".to_string();
        for (idx, event) in self.events.iter().enumerate() {
            if event.prev_hash != expected_prev {
                return Err(idx);
            }
            let recomputed = Self::compute_hash(
                event.index,
                &event.timestamp,
                &event.actor,
                &event.event_type,
                &event.target,
                &event.outcome,
                event.severity,
                &event.details,
                &event.prev_hash,
            );
            if event.entry_hash != recomputed {
                return Err(idx);
            }
            expected_prev = event.entry_hash.clone();
        }
        Ok(())
    }

    /// Test-only helper to simulate illicit disk-level tampering of a stored audit entry.
    pub fn simulate_external_tamper(&mut self, index: usize, forged_details: &str) {
        if let Some(ev) = self.events.get_mut(index) {
            ev.details = forged_details.to_string();
        }
    }

    /// Renders all audit entries into a single text blob for sensitive-data leak inspection.
    pub fn export_text_dump(&self) -> String {
        self.events
            .iter()
            .map(|e| {
                format!(
                    "[{}] {:?} actor={} type={} target={} outcome={} details={}",
                    e.index, e.severity, e.actor, e.event_type, e.target, e.outcome, e.details
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Typed security and resilience errors produced by the isolated test fixtures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixtureError {
    Unauthenticated,
    InvalidCertificate,
    ExpiredCredential,
    RevokedCredential,
    SessionExpired,
    UnauthorizedRole,
    UnauthorizedEndpoint,
    EndpointIdentityMismatch,
    InvalidSignature,
    ReplayDetected,
    MessageReordered,
    ProtocolDowngrade,
    AuditTamperAttempt,
    RecoveryKeyAccessDenied,
    UnauthorizedConfigChange,
    NetworkDisconnected,
    TpmUnavailable,
    EscrowServiceUnavailable,
    ServerUnavailable,
    InvalidConfiguration,
    CorruptedMessage,
    RetryLimitExceeded,
}

impl fmt::Display for FixtureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for FixtureError {}

/// Mocked central management server enforcing zero-trust controls (Modules 2, 3, 8).
pub struct MockManagementServer {
    signing_key: Zeroizing<Vec<u8>>,
    credentials: HashMap<String, Credential>,
    registered_endpoints: HashMap<String, String>,
    revoked_fingerprints: HashSet<String>,
    seen_nonces: HashSet<String>,
    last_sequence_by_endpoint: HashMap<String, u64>,
    pub audit_log: AuditLogSink,
    pub available: bool,
    pub escrow_available: bool,
}

impl MockManagementServer {
    pub fn new_standard_fixture() -> Self {
        let now = Utc::now();
        let signing_key = generate_csprng_bytes(32);

        let mut credentials = HashMap::new();
        credentials.insert(
            "admin-enc".to_string(),
            Credential {
                subject: "admin-enc".to_string(),
                role: Role::EncryptionAdmin,
                cert_fingerprint: "fp-admin-enc-valid".to_string(),
                issued_at: now - Duration::hours(1),
                expires_at: now + Duration::days(30),
                revoked: false,
                session_expires_at: now + Duration::hours(2),
            },
        );
        credentials.insert(
            "admin-ro".to_string(),
            Credential {
                subject: "admin-ro".to_string(),
                role: Role::ReadOnlyAdmin,
                cert_fingerprint: "fp-admin-ro-valid".to_string(),
                issued_at: now - Duration::hours(1),
                expires_at: now + Duration::days(30),
                revoked: false,
                session_expires_at: now + Duration::hours(2),
            },
        );
        credentials.insert(
            "admin-expired".to_string(),
            Credential {
                subject: "admin-expired".to_string(),
                role: Role::EncryptionAdmin,
                cert_fingerprint: "fp-admin-expired".to_string(),
                issued_at: now - Duration::days(60),
                expires_at: now - Duration::hours(1),
                revoked: false,
                session_expires_at: now - Duration::hours(1),
            },
        );
        credentials.insert(
            "admin-revoked".to_string(),
            Credential {
                subject: "admin-revoked".to_string(),
                role: Role::EncryptionAdmin,
                cert_fingerprint: "fp-admin-revoked".to_string(),
                issued_at: now - Duration::days(5),
                expires_at: now + Duration::days(25),
                revoked: true,
                session_expires_at: now + Duration::hours(2),
            },
        );
        credentials.insert(
            "endpoint-01".to_string(),
            Credential {
                subject: "endpoint-01".to_string(),
                role: Role::EndpointAgent,
                cert_fingerprint: "fp-endpoint-01-valid".to_string(),
                issued_at: now - Duration::hours(1),
                expires_at: now + Duration::days(90),
                revoked: false,
                session_expires_at: now + Duration::hours(4),
            },
        );

        let mut registered_endpoints = HashMap::new();
        registered_endpoints.insert(
            "endpoint-01".to_string(),
            "fp-endpoint-01-valid".to_string(),
        );

        let mut revoked_fingerprints = HashSet::new();
        revoked_fingerprints.insert("fp-admin-revoked".to_string());

        Self {
            signing_key,
            credentials,
            registered_endpoints,
            revoked_fingerprints,
            seen_nonces: HashSet::new(),
            last_sequence_by_endpoint: HashMap::new(),
            audit_log: AuditLogSink::new(),
            available: true,
            escrow_available: true,
        }
    }

    pub fn signing_key(&self) -> &[u8] {
        &self.signing_key
    }

    pub fn revoke_fingerprint(&mut self, fingerprint: &str) {
        self.revoked_fingerprints.insert(fingerprint.to_string());
        for cred in self.credentials.values_mut() {
            if cred.cert_fingerprint == fingerprint {
                cred.revoked = true;
            }
        }
        self.audit_log.record(
            "system",
            "CREDENTIAL_REVOKED",
            fingerprint,
            "APPLIED",
            AuditSeverity::Warning,
            "Certificate fingerprint added to revocation list",
        );
    }

    /// Builds a properly signed command for legitimate test scenarios.
    pub fn build_signed_command(
        &self,
        issuer: &str,
        target_endpoint: &str,
        sequence_num: u64,
        action: CommandAction,
        protocol_suite: &str,
    ) -> ManagementCommand {
        let mut cmd = ManagementCommand {
            command_id: Uuid::new_v4(),
            nonce: Uuid::new_v4().to_string(),
            sequence_num,
            issuer: issuer.to_string(),
            target_endpoint: target_endpoint.to_string(),
            action,
            protocol_suite: protocol_suite.to_string(),
            issued_at: Utc::now(),
            signature_hex: String::new(),
        };
        let _ = cmd.sign(&self.signing_key);
        cmd
    }

    /// Validates mutual authentication and identity pinning for an endpoint agent.
    pub fn authenticate_endpoint(
        &mut self,
        endpoint_id: &str,
        presented_cert_fp: &str,
        now: DateTime<Utc>,
    ) -> Result<(), FixtureError> {
        if !self.available {
            return Err(FixtureError::ServerUnavailable);
        }
        let expected_fp = match self.registered_endpoints.get(endpoint_id) {
            Some(fp) => fp.clone(),
            None => {
                self.audit_log.record(
                    endpoint_id,
                    "ENDPOINT_AUTH",
                    endpoint_id,
                    "REJECTED",
                    AuditSeverity::SecurityAlert,
                    "Unregistered endpoint attempted management connection",
                );
                return Err(FixtureError::UnauthorizedEndpoint);
            }
        };
        if self.revoked_fingerprints.contains(presented_cert_fp) {
            self.audit_log.record(
                endpoint_id,
                "ENDPOINT_AUTH",
                endpoint_id,
                "REJECTED",
                AuditSeverity::SecurityAlert,
                "Revoked endpoint certificate presented",
            );
            return Err(FixtureError::RevokedCredential);
        }
        if expected_fp != presented_cert_fp {
            self.audit_log.record(
                endpoint_id,
                "ENDPOINT_IDENTITY_MISMATCH",
                endpoint_id,
                "REJECTED",
                AuditSeverity::Critical,
                "Unexpected endpoint certificate identity change or impersonation attempt",
            );
            return Err(FixtureError::EndpointIdentityMismatch);
        }
        if let Some(cred) = self.credentials.get(endpoint_id) {
            if now > cred.expires_at {
                self.audit_log.record(
                    endpoint_id,
                    "ENDPOINT_AUTH",
                    endpoint_id,
                    "REJECTED",
                    AuditSeverity::SecurityAlert,
                    "Expired endpoint certificate presented",
                );
                return Err(FixtureError::ExpiredCredential);
            }
        }
        self.audit_log.record(
            endpoint_id,
            "ENDPOINT_AUTH",
            endpoint_id,
            "ACCEPTED",
            AuditSeverity::Info,
            "Mutual authentication and pinned endpoint identity verified",
        );
        Ok(())
    }

    /// Evaluates an administrative command through authentication, integrity,
    /// anti-replay, ordering, downgrade resistance, and RBAC enforcement.
    pub fn process_command(
        &mut self,
        presenter_subject: &str,
        presenter_cert_fp: &str,
        cmd: &ManagementCommand,
        now: DateTime<Utc>,
    ) -> Result<String, FixtureError> {
        if !self.available {
            return Err(FixtureError::ServerUnavailable);
        }

        // 1. Authentication & mutual certificate validation
        let cred = match self.credentials.get(presenter_subject) {
            Some(c) => c.clone(),
            None => {
                self.audit_log.record(
                    presenter_subject,
                    "AUTH_FAILURE",
                    &cmd.target_endpoint,
                    "REJECTED",
                    AuditSeverity::SecurityAlert,
                    "Unknown subject attempted command submission",
                );
                return Err(FixtureError::Unauthenticated);
            }
        };

        if cred.cert_fingerprint != presenter_cert_fp {
            self.audit_log.record(
                presenter_subject,
                "CERT_VALIDATION_FAILURE",
                &cmd.target_endpoint,
                "REJECTED",
                AuditSeverity::SecurityAlert,
                "Presented client certificate fingerprint does not match registered identity",
            );
            return Err(FixtureError::InvalidCertificate);
        }

        if cred.revoked || self.revoked_fingerprints.contains(presenter_cert_fp) {
            self.audit_log.record(
                presenter_subject,
                "REVOKED_CREDENTIAL",
                &cmd.target_endpoint,
                "REJECTED",
                AuditSeverity::SecurityAlert,
                "Revoked credential rejected",
            );
            return Err(FixtureError::RevokedCredential);
        }

        if now > cred.expires_at {
            self.audit_log.record(
                presenter_subject,
                "EXPIRED_CREDENTIAL",
                &cmd.target_endpoint,
                "REJECTED",
                AuditSeverity::SecurityAlert,
                "Expired administrative certificate rejected",
            );
            return Err(FixtureError::ExpiredCredential);
        }

        if now > cred.session_expires_at {
            self.audit_log.record(
                presenter_subject,
                "SESSION_EXPIRED",
                &cmd.target_endpoint,
                "REJECTED",
                AuditSeverity::Warning,
                "Expired session rejected; re-authentication required",
            );
            return Err(FixtureError::SessionExpired);
        }

        // 2. Cryptographic downgrade prevention
        if !APPROVED_SUITES.contains(&cmd.protocol_suite.as_str()) {
            self.audit_log.record(
                presenter_subject,
                "PROTOCOL_DOWNGRADE_ATTEMPT",
                &cmd.target_endpoint,
                "REJECTED",
                AuditSeverity::Critical,
                format!("Disallowed protocol suite '{}'", cmd.protocol_suite),
            );
            return Err(FixtureError::ProtocolDowngrade);
        }

        // 3. Command integrity verification
        let tag_bytes = decode_hex_bytes(&cmd.signature_hex)?;
        if verify_hmac_sha256(&self.signing_key, &cmd.canonical_payload(), &tag_bytes).is_err() {
            self.audit_log.record(
                presenter_subject,
                "COMMAND_INTEGRITY_FAILURE",
                &cmd.target_endpoint,
                "REJECTED",
                AuditSeverity::Critical,
                "Command signature verification failed (possible in-transit modification)",
            );
            return Err(FixtureError::InvalidSignature);
        }

        // 4. Replay protection
        if self.seen_nonces.contains(&cmd.nonce) {
            self.audit_log.record(
                presenter_subject,
                "REPLAY_ATTACK_DETECTED",
                &cmd.target_endpoint,
                "REJECTED",
                AuditSeverity::Critical,
                format!("Duplicate command nonce '{}' rejected", cmd.nonce),
            );
            return Err(FixtureError::ReplayDetected);
        }

        // 5. Monotonic sequence validation (anti-reordering)
        let last_seq = self
            .last_sequence_by_endpoint
            .get(&cmd.target_endpoint)
            .copied()
            .unwrap_or(0);
        if cmd.sequence_num <= last_seq {
            self.audit_log.record(
                presenter_subject,
                "MESSAGE_REORDER_DETECTED",
                &cmd.target_endpoint,
                "REJECTED",
                AuditSeverity::SecurityAlert,
                format!(
                    "Sequence number {} is not greater than last accepted {}",
                    cmd.sequence_num, last_seq
                ),
            );
            return Err(FixtureError::MessageReordered);
        }

        // 6. Registered target endpoint check
        if !self.registered_endpoints.contains_key(&cmd.target_endpoint) {
            self.audit_log.record(
                presenter_subject,
                "UNKNOWN_ENDPOINT",
                &cmd.target_endpoint,
                "REJECTED",
                AuditSeverity::SecurityAlert,
                "Command targeted an unregistered endpoint",
            );
            return Err(FixtureError::UnauthorizedEndpoint);
        }

        // 7. RBAC least-privilege enforcement
        match (&cred.role, &cmd.action) {
            (_, CommandAction::ModifyAuditLog { .. }) => {
                self.audit_log.record(
                    presenter_subject,
                    "AUDIT_TAMPER_ATTEMPT",
                    &cmd.target_endpoint,
                    "REJECTED",
                    AuditSeverity::Critical,
                    "Attempt to alter protected audit records denied",
                );
                return Err(FixtureError::AuditTamperAttempt);
            }
            (Role::ReadOnlyAdmin, CommandAction::QueryStatus)
            | (Role::SecurityAuditor, CommandAction::QueryStatus)
            | (Role::EncryptionAdmin, CommandAction::QueryStatus) => {}
            (Role::EncryptionAdmin, CommandAction::EnableEncryption { .. })
            | (Role::EncryptionAdmin, CommandAction::RotateKey)
            | (Role::EncryptionAdmin, CommandAction::ModifyAgentConfig { .. }) => {}
            (Role::EncryptionAdmin, CommandAction::RequestRecoveryKey) => {
                self.audit_log.record(
                    presenter_subject,
                    "RECOVERY_KEY_ACCESS_REQUESTED",
                    &cmd.target_endpoint,
                    "ALERT_GENERATED",
                    AuditSeverity::SecurityAlert,
                    "Privileged recovery key access requested; secret value redacted from logs",
                );
            }
            _ => {
                self.audit_log.record(
                    presenter_subject,
                    "RBAC_VIOLATION",
                    &cmd.target_endpoint,
                    "REJECTED",
                    AuditSeverity::SecurityAlert,
                    format!(
                        "Role {:?} is not authorized to perform {:?}",
                        cred.role, cmd.action
                    ),
                );
                return Err(FixtureError::UnauthorizedRole);
            }
        }

        // Commit replay & ordering state only after all checks pass
        self.seen_nonces.insert(cmd.nonce.clone());
        self.last_sequence_by_endpoint
            .insert(cmd.target_endpoint.clone(), cmd.sequence_num);

        self.audit_log.record(
            presenter_subject,
            "ADMIN_COMMAND_AUTHORIZED",
            &cmd.target_endpoint,
            "ACCEPTED",
            AuditSeverity::Info,
            format!("Authorized command {} sequence {}", cmd.command_id, cmd.sequence_num),
        );
        Ok(format!("ACCEPTED:{}", cmd.command_id))
    }
}

/// Simulated disk encryption lifecycle state (Module 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskEncryptionState {
    Plaintext,
    Activating { sectors_encrypted: usize },
    Encrypted { key_version: u32 },
    SafeDegradedReconcileNeeded,
}

/// Simulated endpoint agent with non-destructive in-memory disk sectors (Modules 5 & 7).
pub struct SimulatedEndpointAgent {
    pub endpoint_id: String,
    pub cert_fingerprint: String,
    server_signing_key: Zeroizing<Vec<u8>>,
    pub state: DiskEncryptionState,
    data_key: Zeroizing<Vec<u8>>,
    sectors: Vec<Vec<u8>>,
    original_plaintext_digest: String,
    recovery_key: ProtectedSecret,
    pub recovery_key_escrowed: bool,
    pub tpm_available: bool,
    pub network_connected: bool,
    pub config_locked: bool,
    pub max_retries: u32,
    pub retry_count: u32,
    pub audit_log: AuditLogSink,
}

impl SimulatedEndpointAgent {
    pub fn new(endpoint_id: &str, cert_fingerprint: &str, server_signing_key: &[u8]) -> Self {
        let sectors = vec![
            b"USER-CRITICAL-SECTOR-0000-012345".to_vec(),
            b"USER-CRITICAL-SECTOR-0001-6789AB".to_vec(),
            b"USER-CRITICAL-SECTOR-0002-CDEF01".to_vec(),
            b"USER-CRITICAL-SECTOR-0003-234567".to_vec(),
        ];
        let original_plaintext_digest = Self::digest_sectors(&sectors);

        // Generate valid 64-byte AES-256-XTS key with distinct K1 and K2
        let mut key = generate_csprng_bytes(64);
        if key[..32] == key[32..] {
            key[63] ^= 0xFF;
        }
        let recovery_key = ProtectedSecret::new(generate_csprng_bytes(32).to_vec());

        Self {
            endpoint_id: endpoint_id.to_string(),
            cert_fingerprint: cert_fingerprint.to_string(),
            server_signing_key: Zeroizing::new(server_signing_key.to_vec()),
            state: DiskEncryptionState::Plaintext,
            data_key: key,
            sectors,
            original_plaintext_digest,
            recovery_key,
            recovery_key_escrowed: true,
            tpm_available: true,
            network_connected: true,
            config_locked: true,
            max_retries: 3,
            retry_count: 0,
            audit_log: AuditLogSink::new(),
        }
    }

    fn digest_sectors(sectors: &[Vec<u8>]) -> String {
        let mut hasher = Sha256::new();
        for s in sectors {
            hasher.update(s);
        }
        to_hex(&hasher.finalize())
    }

    pub fn recovery_key_ref(&self) -> &ProtectedSecret {
        &self.recovery_key
    }

    /// Attempts to modify endpoint configuration locally without an authenticated command.
    pub fn attempt_unauthenticated_config_change(
        &mut self,
        actor: &str,
        setting: &str,
        _value: &str,
    ) -> Result<(), FixtureError> {
        if self.config_locked {
            self.audit_log.record(
                actor,
                "UNAUTHORIZED_CONFIG_CHANGE",
                &self.endpoint_id,
                "REJECTED",
                AuditSeverity::SecurityAlert,
                format!("Blocked unauthenticated attempt to modify '{setting}'"),
            );
            return Err(FixtureError::UnauthorizedConfigChange);
        }
        Ok(())
    }

    /// Attempts direct unauthenticated access to local recovery key material.
    pub fn attempt_unauthorized_recovery_key_read(
        &mut self,
        actor: &str,
    ) -> Result<&[u8], FixtureError> {
        self.audit_log.record(
            actor,
            "UNAUTHORIZED_RECOVERY_KEY_ACCESS",
            &self.endpoint_id,
            "REJECTED",
            AuditSeverity::Critical,
            "Blocked unauthorized attempt to read recovery key material",
        );
        Err(FixtureError::RecoveryKeyAccessDenied)
    }

    /// Executes an authenticated management command on the simulated endpoint.
    pub fn execute_command(
        &mut self,
        cmd: &ManagementCommand,
        server_available: bool,
        escrow_available: bool,
    ) -> Result<(), FixtureError> {
        if cmd.target_endpoint != self.endpoint_id {
            self.audit_log.record(
                &cmd.issuer,
                "ENDPOINT_TARGET_MISMATCH",
                &self.endpoint_id,
                "REJECTED",
                AuditSeverity::SecurityAlert,
                "Command target does not match local endpoint identity",
            );
            return Err(FixtureError::EndpointIdentityMismatch);
        }

        let tag_bytes = decode_hex_bytes(&cmd.signature_hex)?;
        if verify_hmac_sha256(&self.server_signing_key, &cmd.canonical_payload(), &tag_bytes)
            .is_err()
        {
            self.audit_log.record(
                &cmd.issuer,
                "UNAUTHENTICATED_ENDPOINT_COMMAND",
                &self.endpoint_id,
                "REJECTED",
                AuditSeverity::Critical,
                "Rejected command with invalid or missing server signature",
            );
            return Err(FixtureError::InvalidSignature);
        }

        match &cmd.action {
            CommandAction::ModifyAuditLog { .. } => {
                self.audit_log.record(
                    &cmd.issuer,
                    "AUDIT_TAMPER_ATTEMPT",
                    &self.endpoint_id,
                    "REJECTED",
                    AuditSeverity::Critical,
                    "Rejected attempt to alter local protected audit log",
                );
                Err(FixtureError::AuditTamperAttempt)
            }
            CommandAction::RequestRecoveryKey => {
                self.audit_log.record(
                    &cmd.issuer,
                    "RECOVERY_KEY_ACCESS_DENIED_DIRECT",
                    &self.endpoint_id,
                    "REJECTED",
                    AuditSeverity::SecurityAlert,
                    "Recovery key export requires escrowed break-glass workflow; raw key never emitted",
                );
                Err(FixtureError::RecoveryKeyAccessDenied)
            }
            CommandAction::QueryStatus => Ok(()),
            CommandAction::EnableEncryption { algorithm } => {
                if algorithm != "AES-256-XTS" {
                    self.audit_log.record(
                        &cmd.issuer,
                        "INVALID_ENCRYPTION_CONFIG",
                        &self.endpoint_id,
                        "REJECTED",
                        AuditSeverity::Warning,
                        format!("Unsupported encryption algorithm '{algorithm}'"),
                    );
                    return Err(FixtureError::InvalidConfiguration);
                }
                self.activate_encryption_safely(server_available, escrow_available)
            }
            CommandAction::RotateKey => {
                if !self.tpm_available {
                    return Err(FixtureError::TpmUnavailable);
                }
                if !escrow_available {
                    return Err(FixtureError::EscrowServiceUnavailable);
                }
                if let DiskEncryptionState::Encrypted { key_version } = self.state {
                    self.state = DiskEncryptionState::Encrypted {
                        key_version: key_version + 1,
                    };
                    self.audit_log.record(
                        &cmd.issuer,
                        "KEY_ROTATED",
                        &self.endpoint_id,
                        "SUCCEEDED",
                        AuditSeverity::Info,
                        format!("Rotated encryption key to version {}", key_version + 1),
                    );
                }
                Ok(())
            }
            CommandAction::ModifyAgentConfig { setting, .. } => {
                self.audit_log.record(
                    &cmd.issuer,
                    "AGENT_CONFIG_UPDATED",
                    &self.endpoint_id,
                    "SUCCEEDED",
                    AuditSeverity::Info,
                    format!("Authenticated config update applied for '{setting}'"),
                );
                Ok(())
            }
        }
    }

    fn activate_encryption_safely(
        &mut self,
        server_available: bool,
        escrow_available: bool,
    ) -> Result<(), FixtureError> {
        if self.retry_count >= self.max_retries {
            self.audit_log.record(
                &self.endpoint_id,
                "RETRY_LIMIT_EXCEEDED",
                &self.endpoint_id,
                "HALTED",
                AuditSeverity::Warning,
                "Bounded retry cap reached; halting automatic retries to prevent infinite loop",
            );
            return Err(FixtureError::RetryLimitExceeded);
        }

        if !self.network_connected {
            self.retry_count += 1;
            self.audit_log.record(
                &self.endpoint_id,
                "ENCRYPTION_DEFERRED",
                &self.endpoint_id,
                "SAFE_FAIL",
                AuditSeverity::Warning,
                "Network disconnected before activation; disk left intact",
            );
            return Err(FixtureError::NetworkDisconnected);
        }
        if !server_available {
            self.retry_count += 1;
            self.audit_log.record(
                &self.endpoint_id,
                "ENCRYPTION_DEFERRED",
                &self.endpoint_id,
                "SAFE_FAIL",
                AuditSeverity::Warning,
                "Management server unavailable; disk left intact",
            );
            return Err(FixtureError::ServerUnavailable);
        }
        if !self.tpm_available {
            self.retry_count += 1;
            self.audit_log.record(
                &self.endpoint_id,
                "ENCRYPTION_DEFERRED",
                &self.endpoint_id,
                "SAFE_FAIL",
                AuditSeverity::Warning,
                "TPM unavailable; refusing to seal key without hardware root of trust",
            );
            return Err(FixtureError::TpmUnavailable);
        }
        if !escrow_available {
            self.retry_count += 1;
            self.recovery_key_escrowed = false;
            self.audit_log.record(
                &self.endpoint_id,
                "ESCROW_FAILURE",
                &self.endpoint_id,
                "SAFE_FAIL",
                AuditSeverity::SecurityAlert,
                "Recovery key escrow failed; aborting encryption to prevent unrecoverable data loss",
            );
            return Err(FixtureError::EscrowServiceUnavailable);
        }

        // Perform safe sector-by-sector AES-256-XTS encryption
        let mut encrypted_sectors = Vec::with_capacity(self.sectors.len());
        for (idx, sector) in self.sectors.iter().enumerate() {
            let ct = aes256_xts_encrypt_sector(&self.data_key, idx as u128, sector)
                .map_err(|_| FixtureError::InvalidConfiguration)?;
            encrypted_sectors.push(ct);
        }
        self.sectors = encrypted_sectors;
        self.recovery_key_escrowed = true;
        self.retry_count = 0;
        self.state = DiskEncryptionState::Encrypted { key_version: 1 };
        self.audit_log.record(
            &self.endpoint_id,
            "ENCRYPTION_STATE_CHANGED",
            &self.endpoint_id,
            "ENCRYPTED",
            AuditSeverity::Info,
            "AES-256-XTS encryption completed after confirmed recovery key escrow",
        );
        Ok(())
    }

    /// Simulates an interrupted encryption activation (e.g., sudden reboot or power loss)
    /// after half the sectors are encrypted, proving safe reconciliation with zero data loss.
    pub fn simulate_interrupted_activation(&mut self) -> Result<(), FixtureError> {
        let half = self.sectors.len() / 2;
        for (idx, sector) in self.sectors.iter_mut().take(half).enumerate() {
            let ct = aes256_xts_encrypt_sector(&self.data_key, idx as u128, sector)
                .map_err(|_| FixtureError::InvalidConfiguration)?;
            *sector = ct;
        }
        self.state = DiskEncryptionState::Activating {
            sectors_encrypted: half,
        };
        self.audit_log.record(
            &self.endpoint_id,
            "ENCRYPTION_INTERRUPTED",
            &self.endpoint_id,
            "RECONCILE_REQUIRED",
            AuditSeverity::Warning,
            format!("Activation interrupted after {half} sectors; recovery key remains intact"),
        );
        Ok(())
    }

    /// Simulates unexpected agent termination and clean service restart.
    pub fn simulate_unexpected_termination_and_restart(&mut self) {
        let preserved_state = format!("{:?}", self.state);
        self.audit_log.record(
            &self.endpoint_id,
            "AGENT_RESTARTED",
            &self.endpoint_id,
            "RECOVERED",
            AuditSeverity::Warning,
            format!(
                "Agent recovered after unexpected termination; preserved state {preserved_state} ready for reconciliation"
            ),
        );
    }

    /// Completes or reconciles an interrupted activation safely once dependencies are restored.
    pub fn reconcile_status(&mut self) -> Result<DiskEncryptionState, FixtureError> {
        if let DiskEncryptionState::Activating { sectors_encrypted } = self.state {
            for (idx, sector) in self.sectors.iter_mut().enumerate().skip(sectors_encrypted) {
                let ct = aes256_xts_encrypt_sector(&self.data_key, idx as u128, sector)
                    .map_err(|_| FixtureError::InvalidConfiguration)?;
                *sector = ct;
            }
            self.state = DiskEncryptionState::Encrypted { key_version: 1 };
            self.audit_log.record(
                &self.endpoint_id,
                "ENCRYPTION_RECONCILED",
                &self.endpoint_id,
                "ENCRYPTED",
                AuditSeverity::Info,
                "Interrupted encryption resumed and reconciled cleanly",
            );
        }
        Ok(self.state.clone())
    }

    /// Non-destructive verification that all user plaintext data is 100% recoverable
    /// and that recovery key material remains non-empty and intact.
    pub fn verify_zero_data_loss(&self) -> bool {
        if self.recovery_key.is_empty() {
            return false;
        }
        let recovered: Vec<Vec<u8>> = match self.state {
            DiskEncryptionState::Plaintext | DiskEncryptionState::SafeDegradedReconcileNeeded => {
                self.sectors.clone()
            }
            DiskEncryptionState::Activating { sectors_encrypted } => self
                .sectors
                .iter()
                .enumerate()
                .map(|(idx, sec)| {
                    if idx < sectors_encrypted {
                        aes256_xts_decrypt_sector(&self.data_key, idx as u128, sec)
                            .unwrap_or_default()
                    } else {
                        sec.clone()
                    }
                })
                .collect(),
            DiskEncryptionState::Encrypted { .. } => self
                .sectors
                .iter()
                .enumerate()
                .map(|(idx, sec)| {
                    aes256_xts_decrypt_sector(&self.data_key, idx as u128, sec).unwrap_or_default()
                })
                .collect(),
        };

        Self::digest_sectors(&recovered) == self.original_plaintext_digest
    }
}
