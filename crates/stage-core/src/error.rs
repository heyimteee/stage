use crate::evidence_v2::BackendIdentity;
use serde::de;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Map, Value};
use std::fmt;

/// Record a best-effort failure (Drop, cleanup after an already-failing operation)
/// to the daemon log instead of discarding the result silently.
pub fn best_effort<T, E: fmt::Debug>(result: Result<T, E>, reason: &str) {
    if let Err(error) = result {
        eprintln!("stage: best-effort {reason}: {error:?}");
    }
}

pub const ENVELOPE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RetryPolicyKind {
    Never,
    Conditional,
    Declared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorClassSpec {
    pub class: ErrorClass,
    pub name: &'static str,
    pub rank: u8,
    pub exit: u8,
    pub allows_retry: bool,
    pub retry_policy: RetryPolicyKind,
}

macro_rules! define_error_classes {
    ($( $variant:ident => ($name:literal, $rank:literal, $exit:literal, $allows:literal, $retry:ident) ),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ErrorClass { $($variant),* }

        pub const CLASS_CATALOG: &[ErrorClassSpec] = &[
            $(ErrorClassSpec {
                class: ErrorClass::$variant,
                name: $name,
                rank: $rank,
                exit: $exit,
                allows_retry: $allows,
                retry_policy: RetryPolicyKind::$retry,
            }),*
        ];

        impl ErrorClass {
            pub const ALL: &'static [ErrorClass] = &[$(ErrorClass::$variant),*];

            pub fn spec(self) -> &'static ErrorClassSpec {
                CLASS_CATALOG
                    .iter()
                    .find(|spec| spec.class == self)
                    .unwrap_or(&CLASS_CATALOG[0])
            }

            pub fn as_str(self) -> &'static str { self.spec().name }
            pub fn from_name(name: &str) -> Option<Self> {
                CLASS_CATALOG.iter().find(|spec| spec.name == name).map(|spec| spec.class)
            }
            pub fn rank(self) -> u8 { self.spec().rank }
            pub fn default_exit_code(self) -> u8 { self.spec().exit }
            pub fn allows_retry(self) -> bool { self.spec().allows_retry }
            pub fn retry_policy(self) -> RetryPolicyKind { self.spec().retry_policy }
        }
    };
}

define_error_classes!(
    ProductFailure => ("product_failure", 9, 1, true, Declared),
    HarnessFailure => ("harness_failure", 5, 5, false, Never),
    EnvironmentFailure => ("environment_failure", 4, 6, true, Conditional),
    CapabilityFailure => ("capability_failure", 3, 7, false, Never),
    UserError => ("user_error", 8, 2, false, Never),
    PolicyRefusal => ("policy_refusal", 2, 97, false, Never),
    Timeout => ("timeout", 6, 98, true, Conditional),
    Cancelled => ("cancelled", 7, 9, false, Never),
    CleanupFailure => ("cleanup_failure", 1, 70, false, Never),
);

impl ErrorClass {
    pub fn agent_action(self) -> AgentAction {
        match self {
            ErrorClass::ProductFailure => AgentAction::InspectEvidence,
            ErrorClass::UserError => AgentAction::FixAndRetry,
            ErrorClass::PolicyRefusal | ErrorClass::CapabilityFailure => AgentAction::EscalateHuman,
            ErrorClass::Timeout => AgentAction::RetryAfterBackoff,
            ErrorClass::Cancelled => AgentAction::Stop,
            ErrorClass::CleanupFailure => AgentAction::RunRecovery,
            ErrorClass::EnvironmentFailure | ErrorClass::HarnessFailure => {
                AgentAction::EscalateHuman
            }
        }
    }

    pub fn human_required_by_default(self) -> bool {
        matches!(
            self,
            ErrorClass::PolicyRefusal | ErrorClass::CapabilityFailure | ErrorClass::CleanupFailure
        )
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ErrorClass {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for ErrorClass {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        ErrorClass::from_name(&name)
            .ok_or_else(|| de::Error::custom(format!("unknown error class '{name}'")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    Fatal,
    Error,
    Warning,
}

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Severity::Fatal => 0,
            Severity::Error => 1,
            Severity::Warning => 2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Fatal => "fatal",
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Severity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for Severity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "fatal" => Ok(Severity::Fatal),
            "error" => Ok(Severity::Error),
            "warning" => Ok(Severity::Warning),
            other => Err(de::Error::custom(format!("unknown severity '{other}'"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Phase {
    Parse,
    Validate,
    Plan,
    Preflight,
    Lease,
    SessionStart,
    Viewer,
    Execute,
    Artifact,
    Cleanup,
    Restore,
    Report,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Parse => "parse",
            Phase::Validate => "validate",
            Phase::Plan => "plan",
            Phase::Preflight => "preflight",
            Phase::Lease => "lease",
            Phase::SessionStart => "session_start",
            Phase::Viewer => "viewer",
            Phase::Execute => "execute",
            Phase::Artifact => "artifact",
            Phase::Cleanup => "cleanup",
            Phase::Restore => "restore",
            Phase::Report => "report",
        }
    }

    pub fn order(self) -> u8 {
        match self {
            Phase::Parse => 0,
            Phase::Validate => 1,
            Phase::Plan => 2,
            Phase::Preflight => 3,
            Phase::Lease => 4,
            Phase::SessionStart => 5,
            Phase::Viewer => 6,
            Phase::Execute => 7,
            Phase::Artifact => 8,
            Phase::Cleanup => 9,
            Phase::Restore => 10,
            Phase::Report => 11,
        }
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Phase {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for Phase {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "parse" => Ok(Phase::Parse),
            "validate" => Ok(Phase::Validate),
            "plan" => Ok(Phase::Plan),
            "preflight" => Ok(Phase::Preflight),
            "lease" => Ok(Phase::Lease),
            "session_start" => Ok(Phase::SessionStart),
            "viewer" => Ok(Phase::Viewer),
            "execute" => Ok(Phase::Execute),
            "artifact" => Ok(Phase::Artifact),
            "cleanup" => Ok(Phase::Cleanup),
            "restore" => Ok(Phase::Restore),
            "report" => Ok(Phase::Report),
            other => Err(de::Error::custom(format!("unknown phase '{other}'"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeEntry {
    pub id: ErrorCode,
    pub code: &'static str,
    pub class: ErrorClass,
    pub exit: u8,
    pub retry: RetryPolicyKind,
}

macro_rules! define_error_codes {
    ($( $variant:ident => ($code:literal, $class:ident, $exit:literal, $retry:ident) ),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum ErrorCode { $($variant),* }

        pub const ERROR_CATALOG: &[CodeEntry] = &[
            $(CodeEntry {
                id: ErrorCode::$variant,
                code: $code,
                class: ErrorClass::$class,
                exit: $exit,
                retry: RetryPolicyKind::$retry,
            }),*
        ];

        impl ErrorCode {
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant),*];
            pub fn as_str(self) -> &'static str { self.entry().code }
            pub fn from_code(code: &str) -> Option<Self> {
                ERROR_CATALOG.iter().find(|entry| entry.code == code).map(|entry| entry.id)
            }
            pub fn entry(self) -> &'static CodeEntry {
                ERROR_CATALOG
                    .iter()
                    .find(|entry| entry.id == self)
                    .unwrap_or(&ERROR_CATALOG[0])
            }
            pub fn class(self) -> ErrorClass { self.entry().class }
            pub fn exit(self) -> u8 { self.entry().exit }
            pub fn retry_policy(self) -> RetryPolicyKind { self.entry().retry }
        }
    };
}

define_error_codes!(
    ConfigInvalidToml => ("config.invalid_toml", UserError, 2, Never),
    ConfigStagefileInvalid => ("config.stagefile_invalid", UserError, 2, Never),
    ConfigManifestNotFound => ("config.manifest_not_found", UserError, 2, Never),
    ConfigManifestAmbiguous => ("config.manifest_ambiguous", UserError, 2, Never),
    ConfigManifestParseError => ("config.manifest_parse_error", UserError, 2, Never),
    ConfigManifestSchemaInvalid => ("config.manifest_schema_invalid", UserError, 2, Never),
    ConfigManifestVersionUnsupported => ("config.manifest_version_unsupported", UserError, 2, Never),
    ConfigManifestPathEscape => ("config.manifest_path_escape", UserError, 2, Never),
    ConfigModeNotAllowed => ("config.mode_not_allowed", UserError, 2, Never),
    ConfigModeUnknown => ("config.mode_unknown", UserError, 2, Never),
    ConfigModeAmbiguous => ("config.mode_ambiguous", UserError, 2, Never),
    ConfigModeIncompatibleOption => ("config.mode_incompatible_option", UserError, 2, Never),
    ConfigOptionConflict => ("config.option_conflict", UserError, 2, Never),
    ConfigUsageInvalid => ("config.usage_invalid", UserError, 2, Never),
    ConfigStageNotFound => ("config.stage_not_found", UserError, 2, Never),
    ConfigRunNotFound => ("config.run_not_found", UserError, 2, Never),
    ConfigNotInitialized => ("config.not_initialized", UserError, 2, Never),
    ConfigProfileUnknown => ("config.profile_unknown", UserError, 2, Never),
    ConfigProfileInvalid => ("config.profile_invalid", UserError, 2, Never),
    ConfigDuplicateTestName => ("config.duplicate_test_name", UserError, 2, Never),
    ConfigSecretMissing => ("config.secret_missing", UserError, 2, Never),
    ConfigSecretProviderUnsupported => ("config.secret_provider_unsupported", UserError, 2, Never),
    ConfigDependencyUnknown => ("config.dependency_unknown", UserError, 2, Never),
    ConfigDependencyCycle => ("config.dependency_cycle", UserError, 2, Never),
    ConfigTimeoutOutOfRange => ("config.timeout_out_of_range", UserError, 2, Never),
    ConfigRetryPolicyInvalid => ("config.retry_policy_invalid", UserError, 2, Never),
    ConfigPlanStale => ("config.plan_stale", UserError, 2, Never),
    ConfigLockMissing => ("config.lock_missing", UserError, 2, Never),
    ConfigBundleMissing => ("config.bundle_missing", UserError, 2, Never),
    ConfigInteractiveRequired => ("config.interactive_required", UserError, 2, Never),
    PolicyGuardRefused => ("policy.guard_refused", PolicyRefusal, 97, Never),
    PolicyProtectedLabel => ("policy.protected_label", PolicyRefusal, 97, Never),
    PolicyConsoleUserTarget => ("policy.console_user_target", PolicyRefusal, 97, Never),
    PolicySipMutationForbidden => ("policy.sip_mutation_forbidden", PolicyRefusal, 97, Never),
    PolicyApprovalRequired => ("policy.approval_required", PolicyRefusal, 97, Never),
    PolicyApprovalDenied => ("policy.approval_denied", PolicyRefusal, 97, Never),
    PolicyApprovalExpired => ("policy.approval_expired", PolicyRefusal, 97, Never),
    PolicySelfApproval => ("policy.self_approval", PolicyRefusal, 97, Never),
    PolicyLeaseConflict => ("policy.lease_conflict", PolicyRefusal, 97, Never),
    PolicyLeaseOwnerMismatch => ("policy.lease_owner_mismatch", PolicyRefusal, 97, Never),
    PolicyModeConflict => ("policy.mode_conflict", PolicyRefusal, 97, Never),
    PolicyPeerDenied => ("policy.peer_denied", PolicyRefusal, 97, Never),
    PolicyConfigScopeViolation => ("policy.config_scope_violation", PolicyRefusal, 97, Never),
    PolicyHelperIdentityMismatch => ("policy.helper_identity_mismatch", PolicyRefusal, 97, Never),
    PolicyHelperOpUnapproved => ("policy.helper_op_unapproved", PolicyRefusal, 97, Never),
    PolicyShadowDisabled => ("policy.shadow_disabled", PolicyRefusal, 97, Never),
    PolicyConsentMissing => ("policy.consent_missing", PolicyRefusal, 97, Never),
    PolicyTrimEntryRefused => ("policy.trim_entry_refused", PolicyRefusal, 97, Never),
    LifecycleInvalidTransition => ("lifecycle.invalid_transition", PolicyRefusal, 97, Never),
    CapabilityMissing => ("capability.missing", CapabilityFailure, 7, Never),
    CapabilityModeUnavailable => ("capability.mode_unavailable", CapabilityFailure, 7, Never),
    CapabilitySipPostureMismatch => ("capability.sip_posture_mismatch", CapabilityFailure, 7, Never),
    CapabilityLoginQuorumRequired => ("capability.login_quorum_required", CapabilityFailure, 7, Never),
    CapabilityPhysicalPanelMissing => ("capability.physical_panel_missing", CapabilityFailure, 7, Never),
    CapabilityRealCursorUnavailable => ("capability.real_cursor_unavailable", CapabilityFailure, 7, Never),
    CapabilityDisplayGeometryMismatch => ("capability.display_geometry_mismatch", CapabilityFailure, 7, Never),
    CapabilityHardwareProbeUnavailable => ("capability.hardware_probe_unavailable", CapabilityFailure, 7, Never),
    CapabilityTccGrantMissing => ("capability.tcc_grant_missing", CapabilityFailure, 7, Never),
    SessionNotUp => ("session.not_up", EnvironmentFailure, 3, Conditional),
    SessionLocked => ("session.locked", EnvironmentFailure, 6, Conditional),
    SessionAccountLocked => ("session.account_locked", EnvironmentFailure, 6, Never),
    SessionTainted => ("session.tainted", EnvironmentFailure, 6, Never),
    SessionLoginQuorumFailed => ("session.login_quorum_failed", EnvironmentFailure, 6, Never),
    SessionStartFailed => ("session.start_failed", EnvironmentFailure, 6, Conditional),
    SessionLogoutFailed => ("session.logout_failed", EnvironmentFailure, 6, Conditional),
    SessionDrift => ("session.drift", EnvironmentFailure, 6, Conditional),
    ViewerDisconnected => ("viewer.disconnected", EnvironmentFailure, 6, Conditional),
    ViewerCaptureBroken => ("viewer.capture_broken", EnvironmentFailure, 4, Never),
    ViewerDropped => ("viewer.dropped", EnvironmentFailure, 6, Never),
    ViewerInputNotLive => ("viewer.input_not_live", EnvironmentFailure, 6, Conditional),
    DaemonUnavailable => ("daemon.unavailable", EnvironmentFailure, 6, Conditional),
    DaemonBusy => ("daemon.busy", EnvironmentFailure, 6, Conditional),
    DaemonRestarted => ("daemon.restarted", EnvironmentFailure, 6, Conditional),
    DaemonStateStale => ("daemon.state_stale", EnvironmentFailure, 6, Conditional),
    DaemonRecoveryRequired => ("daemon.recovery_required", EnvironmentFailure, 6, Conditional),
    DaemonTimeout => ("daemon.timeout", Timeout, 98, Conditional),
    DaemonProtocolUnsupported => ("daemon.protocol_unsupported", EnvironmentFailure, 6, Never),
    DaemonEventLogUnavailable => ("daemon.event_log_unavailable", EnvironmentFailure, 6, Never),
    DaemonIdempotencyConflict => ("daemon.idempotency_conflict", UserError, 2, Never),
    DaemonRateLimited => ("daemon.rate_limited", EnvironmentFailure, 6, Conditional),
    EventsCursorExpired => ("events.cursor_expired", EnvironmentFailure, 6, Conditional),
    RequestInvalid => ("request.invalid", UserError, 2, Never),
    RequestUnknownOp => ("request.unknown_op", UserError, 2, Never),
    HostDiskPressure => ("host.disk_pressure", EnvironmentFailure, 6, Never),
    HostCommandFailed => ("host.command_failed", EnvironmentFailure, 6, Conditional),
    HostHelperUnavailable => ("host.helper_unavailable", EnvironmentFailure, 6, Never),
    HostEvidenceWriteFailed => ("host.evidence_write_failed", EnvironmentFailure, 6, Never),
    HostIoError => ("host.io_error", EnvironmentFailure, 6, Conditional),
    HostSipPostureChanged => ("host.sip_posture_changed", EnvironmentFailure, 6, Never),
    TestAssertionFailed => ("test.assertion_failed", ProductFailure, 1, Declared),
    TestAppCrashed => ("test.app_crashed", ProductFailure, 1, Declared),
    TestAppHung => ("test.app_hung", ProductFailure, 1, Declared),
    DriverNotFound => ("driver.not_found", ProductFailure, 1, Never),
    DriverStaleRef => ("driver.stale_ref", ProductFailure, 1, Never),
    TestArtifactMissing => ("test.artifact_missing", HarnessFailure, 5, Never),
    TestFixtureFailed => ("test.fixture_failed", HarnessFailure, 5, Never),
    TestAdapterFailed => ("test.adapter_failed", HarnessFailure, 5, Never),
    TestSetupFailed => ("test.setup_failed", HarnessFailure, 5, Never),
    TestArtifactDigestMismatch => ("test.artifact_digest_mismatch", HarnessFailure, 5, Never),
    DriverInvalidArgument => ("driver.invalid_argument", UserError, 2, Never),
    DriverConflict => ("driver.conflict", EnvironmentFailure, 6, Never),
    HarnessInternalError => ("harness.internal_error", HarnessFailure, 5, Never),
    HarnessInvariantViolation => ("harness.invariant_violation", HarnessFailure, 5, Never),
    HarnessEvidenceSchemaInvalid => ("harness.evidence_schema_invalid", HarnessFailure, 5, Never),
    HarnessEvidenceIntegrityFailed => ("harness.evidence_integrity_failed", HarnessFailure, 5, Never),
    HarnessEvidenceInputChanged => ("harness.evidence_input_changed", HarnessFailure, 5, Never),
    HarnessAppChangedMidRun => ("harness.app_changed_mid_run", HarnessFailure, 5, Never),
    HarnessEvidenceRedactionFailed => ("harness.evidence_redaction_failed", HarnessFailure, 5, Never),
    EvidenceArtifactBudgetExceeded => ("evidence.artifact_budget_exceeded", HarnessFailure, 0, Never),
    TimeoutOperation => ("timeout.operation", Timeout, 98, Conditional),
    TimeoutTest => ("timeout.test", Timeout, 98, Declared),
    TimeoutCleanup => ("timeout.cleanup", CleanupFailure, 70, Never),
    CancelRequested => ("cancel.requested", Cancelled, 9, Never),
    CancelShutdown => ("cancel.shutdown", Cancelled, 9, Never),
    CleanupIncomplete => ("cleanup.incomplete", CleanupFailure, 70, Never),
    CleanupTeardownFailed => ("cleanup.teardown_failed", CleanupFailure, 70, Never),
    CleanupJobStopFailed => ("cleanup.job_stop_failed", CleanupFailure, 70, Never),
    CleanupLogoutFailed => ("cleanup.logout_failed", CleanupFailure, 70, Never),
    CleanupLabelRestoreFailed => ("cleanup.label_restore_failed", CleanupFailure, 70, Never),
    CleanupViewerDisconnectFailed => ("cleanup.viewer_disconnect_failed", CleanupFailure, 70, Never),
    CleanupLeaseReleaseFailed => ("cleanup.lease_release_failed", CleanupFailure, 70, Never),
    CleanupSecretRemovalFailed => ("cleanup.secret_removal_failed", CleanupFailure, 70, Never),
    CleanupVerificationFailed => ("cleanup.verification_failed", CleanupFailure, 70, Never),
);

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<&str> for ErrorCode {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<str> for ErrorCode {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = String::deserialize(deserializer)?;
        ErrorCode::from_code(&code)
            .ok_or_else(|| de::Error::custom(format!("unknown error code '{code}'")))
    }
}

pub fn lookup_code(code: &str) -> Option<&'static CodeEntry> {
    ErrorCode::from_code(code).map(ErrorCode::entry)
}

pub fn is_dotted_code(code: &str) -> bool {
    code.split('.').count() >= 2
        && code.split('.').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backoff {
    None,
    BoundedExponential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryRequirement {
    CleanupVerified,
    SameLeaseOwner,
    FreshSession,
    RemediationComplete,
    NoPartialState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryDecision {
    pub eligible: bool,
    pub max_attempts: u32,
    pub backoff: Backoff,
    #[serde(default)]
    pub requires: Vec<RetryRequirement>,
    pub reason: String,
}

impl RetryDecision {
    pub fn never(reason: impl Into<String>) -> Self {
        Self {
            eligible: false,
            max_attempts: 0,
            backoff: Backoff::None,
            requires: Vec::new(),
            reason: reason.into(),
        }
    }

    pub fn conditional(
        max_attempts: u32,
        requires: Vec<RetryRequirement>,
        reason: impl Into<String>,
    ) -> Self {
        let max_attempts = max_attempts.clamp(1, 2);
        Self {
            eligible: true,
            max_attempts,
            backoff: Backoff::BoundedExponential,
            requires,
            reason: reason.into(),
        }
    }

    pub fn declared(max_attempts: u32, reason: impl Into<String>) -> Self {
        let max_attempts = max_attempts.clamp(1, 2);
        Self {
            eligible: true,
            max_attempts,
            backoff: Backoff::BoundedExponential,
            requires: vec![RetryRequirement::CleanupVerified],
            reason: reason.into(),
        }
    }

    pub fn is_consistent(&self) -> bool {
        if self.eligible {
            self.max_attempts >= 1 && self.max_attempts <= 2 && !self.reason.trim().is_empty()
        } else {
            self.max_attempts == 0 && !self.reason.trim().is_empty()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentAction {
    Stop,
    FixAndRetry,
    RetryAfterBackoff,
    EscalateHuman,
    InspectEvidence,
    RunRecovery,
}

impl AgentAction {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentAction::Stop => "stop",
            AgentAction::FixAndRetry => "fix_and_retry",
            AgentAction::RetryAfterBackoff => "retry_after_backoff",
            AgentAction::EscalateHuman => "escalate_human",
            AgentAction::InspectEvidence => "inspect_evidence",
            AgentAction::RunRecovery => "run_recovery",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Command,
    StageCommand,
    Human,
    Doc,
    InspectEvidence,
    RequestApproval,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemediationStep {
    pub id: String,
    pub kind: StepKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutates: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl RemediationStep {
    pub fn command(id: &str, argv: &[&str]) -> Self {
        Self {
            id: id.to_owned(),
            kind: StepKind::Command,
            argv: Some(argv.iter().map(|value| (*value).to_owned()).collect()),
            instruction: None,
            mutates: Some(false),
            after_step: None,
            expect: None,
            detail: None,
        }
    }

    pub fn stage_command(id: &str, argv: &[&str]) -> Self {
        Self {
            id: id.to_owned(),
            kind: StepKind::StageCommand,
            argv: Some(argv.iter().map(|value| (*value).to_owned()).collect()),
            instruction: None,
            mutates: Some(true),
            after_step: None,
            expect: None,
            detail: None,
        }
    }

    pub fn human(id: &str, instruction: &str) -> Self {
        Self {
            id: id.to_owned(),
            kind: StepKind::Human,
            argv: None,
            instruction: Some(instruction.to_owned()),
            mutates: Some(true),
            after_step: None,
            expect: None,
            detail: None,
        }
    }

    pub fn doc(id: &str, detail: &str) -> Self {
        Self {
            id: id.to_owned(),
            kind: StepKind::Doc,
            argv: None,
            instruction: None,
            mutates: Some(false),
            after_step: None,
            expect: None,
            detail: Some(detail.to_owned()),
        }
    }

    pub fn inspect_evidence(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            kind: StepKind::InspectEvidence,
            argv: None,
            instruction: None,
            mutates: Some(false),
            after_step: None,
            expect: None,
            detail: None,
        }
    }

    pub fn request_approval(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            kind: StepKind::RequestApproval,
            argv: None,
            instruction: None,
            mutates: Some(true),
            after_step: None,
            expect: None,
            detail: None,
        }
    }

    pub fn with_after(mut self, after: &str) -> Self {
        self.after_step = Some(after.to_owned());
        self
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.id.trim().is_empty() {
            return Err(String::from("step id must not be empty"));
        }
        match self.kind {
            StepKind::Command => {
                let argv = self
                    .argv
                    .as_ref()
                    .ok_or_else(|| String::from("command step requires argv"))?;
                if argv.is_empty() || argv[0].trim().is_empty() {
                    return Err(String::from("command step requires non-empty argv"));
                }
                if self.mutates != Some(false) {
                    return Err(String::from(
                        "command step must be read-only (mutates: false)",
                    ));
                }
                if self.instruction.is_some() {
                    return Err(String::from("command step must not carry a shell string"));
                }
            }
            StepKind::StageCommand => {
                let argv = self
                    .argv
                    .as_ref()
                    .ok_or_else(|| String::from("stage_command step requires argv"))?;
                if argv.is_empty() || argv[0].trim().is_empty() {
                    return Err(String::from("stage_command step requires non-empty argv"));
                }
            }
            StepKind::Human => {
                if self
                    .instruction
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(String::from("human step requires instruction text"));
                }
                if self.argv.is_some() {
                    return Err(String::from("human step must not carry executable argv"));
                }
            }
            StepKind::Doc | StepKind::InspectEvidence | StepKind::RequestApproval => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Remediation {
    pub summary: String,
    pub agent_action: AgentAction,
    #[serde(default)]
    pub human_required: bool,
    #[serde(default)]
    pub requires_sudo: bool,
    #[serde(default)]
    pub requires_reboot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs_ref: Option<String>,
    #[serde(default)]
    pub steps: Vec<RemediationStep>,
    #[serde(default)]
    pub do_not: Vec<String>,
}

impl Remediation {
    pub fn new(summary: impl Into<String>, agent_action: AgentAction) -> Self {
        Self {
            summary: summary.into(),
            agent_action,
            human_required: false,
            requires_sudo: false,
            requires_reboot: false,
            docs_ref: None,
            steps: Vec::new(),
            do_not: Vec::new(),
        }
    }

    pub fn for_code(code: ErrorCode, summary: impl Into<String>) -> Self {
        let class = code.class();
        Self::new(summary, class.agent_action()).human_required(class.human_required_by_default())
    }

    pub fn human_required(mut self, value: bool) -> Self {
        self.human_required = value;
        self
    }

    pub fn requires_sudo(mut self, value: bool) -> Self {
        self.requires_sudo = value;
        self
    }

    pub fn requires_reboot(mut self, value: bool) -> Self {
        self.requires_reboot = value;
        self
    }

    pub fn docs_ref(mut self, value: &str) -> Self {
        self.docs_ref = Some(value.to_owned());
        self
    }

    pub fn step(mut self, step: RemediationStep) -> Self {
        self.steps.push(step);
        self
    }

    pub fn do_not(mut self, rule: &str) -> Self {
        self.do_not.push(rule.to_owned());
        self
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.summary.trim().is_empty() {
            return Err(String::from("remediation summary must not be empty"));
        }
        if self.human_required && self.agent_action == AgentAction::FixAndRetry {
            return Err(String::from(
                "human_required errors must not instruct fix_and_retry",
            ));
        }
        if self.agent_action == AgentAction::RetryAfterBackoff && self.human_required {
            return Err(String::from(
                "retry_after_backoff is not a human remediation action",
            ));
        }
        if self.steps.len() > 5 {
            return Err(String::from("remediation carries more than five steps"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for step in &self.steps {
            step.validate()?;
            if !ids.insert(step.id.as_str()) {
                return Err(format!("duplicate remediation step id `{}`", step.id));
            }
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StageError(Box<StageErrorInner>);

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct StageErrorInner {
    pub id: String,
    pub code: ErrorCode,
    pub class: ErrorClass,
    pub severity: Severity,
    pub phase: Phase,
    pub ts_unix_ms: u64,
    pub message: String,
    pub retryable: bool,
    pub retry: RetryDecision,
    pub remediation: Remediation,
    #[serde(default)]
    pub context: Map<String, Value>,
    #[serde(default)]
    pub details: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_write: Option<crate::durable::DurableWrite>,
}

impl fmt::Debug for StageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StageError")
            .field("id", &self.id)
            .field("code", &self.code)
            .field("class", &self.class)
            .field("severity", &self.severity)
            .field("phase", &self.phase)
            .field("ts_unix_ms", &self.ts_unix_ms)
            .field("message", &self.message)
            .field("retryable", &self.retryable)
            .field("retry", &self.retry)
            .field("remediation", &self.remediation)
            .field("context", &self.context)
            .field("details", &self.details)
            .field("durable_write", &self.durable_write)
            .finish()
    }
}

impl std::fmt::Display for StageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for StageError {}

impl std::ops::Deref for StageError {
    type Target = StageErrorInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for StageError {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl StageError {
    pub fn new(code: ErrorCode, phase: Phase, message: impl Into<String>) -> Self {
        let spec = code.entry();
        let class = spec.class;
        let message = message.into();
        let retry = RetryDecision::never("retry is not enabled for this error");
        let remediation = default_remediation(code, class, &message);
        Self(Box::new(StageErrorInner {
            id: String::from("e1"),
            code,
            class,
            severity: if class == ErrorClass::CleanupFailure {
                Severity::Fatal
            } else {
                Severity::Error
            },
            phase,
            ts_unix_ms: 0,
            message,
            retryable: retry.eligible,
            retry,
            remediation,
            context: Map::new(),
            details: Value::Object(Map::new()),
            durable_write: None,
        }))
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    pub fn with_ts(mut self, ts_unix_ms: u64) -> Self {
        self.ts_unix_ms = ts_unix_ms;
        self
    }

    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    pub fn with_context(mut self, key: &str, value: Value) -> Self {
        self.context.insert(key.to_owned(), value);
        self
    }

    pub fn with_remediation(mut self, remediation: Remediation) -> Self {
        self.remediation = remediation;
        self
    }

    pub fn with_retry(mut self, retry: RetryDecision) -> Self {
        self.retry = retry;
        self.enforce_retry();
        self
    }

    pub fn with_conditional_retry(
        self,
        max_attempts: u32,
        requires: Vec<RetryRequirement>,
        reason: &str,
    ) -> Self {
        self.with_retry(RetryDecision::conditional(max_attempts, requires, reason))
    }

    pub fn with_declared_retry(self, max_attempts: u32, reason: &str) -> Self {
        self.with_retry(RetryDecision::declared(max_attempts, reason))
    }

    pub fn warning(mut self) -> Self {
        self.severity = Severity::Warning;
        self
    }

    fn enforce_retry(&mut self) {
        let allowed =
            self.class.allows_retry() && self.code.retry_policy() != RetryPolicyKind::Never;
        if !allowed {
            self.retry = RetryDecision::never("retry is never allowed for this error class/code");
        } else if self.retry.eligible {
            if self.retry.max_attempts == 0 {
                self.retry.max_attempts = 1;
            }
            self.retry.max_attempts = self.retry.max_attempts.min(2);
            if self.retry.reason.trim().is_empty() {
                self.retry.reason = String::from("explicitly retryable");
            }
        } else if self.retry.reason.trim().is_empty() {
            self.retry.reason = String::from("retry preconditions are not satisfied");
        }
        self.retryable = self.retry.eligible;
    }

    pub fn is_warning(&self) -> bool {
        self.severity == Severity::Warning
    }

    pub fn sort_key(&self) -> (u8, u8, u8, Option<&str>, &'static str, &str) {
        (
            self.severity.rank(),
            self.class.rank(),
            self.phase.order(),
            self.details.get("pointer").and_then(Value::as_str),
            self.code.as_str(),
            self.id.as_str(),
        )
    }
}

fn default_remediation(code: ErrorCode, _class: ErrorClass, message: &str) -> Remediation {
    Remediation::for_code(code, format!("Resolve `{}`: {message}", code.as_str()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupStatus {
    NotRequired,
    Clean,
    Degraded,
    Failed,
}

impl CleanupStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CleanupStatus::NotRequired => "not_required",
            CleanupStatus::Clean => "clean",
            CleanupStatus::Degraded => "degraded",
            CleanupStatus::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupStepStatus {
    Ok,
    Failed,
    Skipped,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupStep {
    pub step: String,
    pub status: CleanupStepStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl CleanupStep {
    pub fn ok(step: &str) -> Self {
        Self {
            step: step.to_owned(),
            status: CleanupStepStatus::Ok,
            duration_ms: None,
            error_code: None,
            error_id: None,
            detail: None,
        }
    }

    pub fn failed(step: &str, code: ErrorCode, detail: &str) -> Self {
        Self {
            step: step.to_owned(),
            status: CleanupStepStatus::Failed,
            duration_ms: None,
            error_code: Some(code),
            error_id: None,
            detail: Some(detail.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResidualState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_connected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_held: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs_running: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels_restored: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_secrets_removed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_state_drift: Option<Vec<String>>,
}

impl ResidualState {
    pub fn has_unprobed(&self) -> bool {
        self.session_present.is_none()
            || self.viewer_connected.is_none()
            || self.lease_held.is_none()
            || self.jobs_running.is_none()
            || self.labels_restored.is_none()
            || self.temp_secrets_removed.is_none()
            || self.machine_state_drift.is_none()
    }

    pub fn verified_clean(&self) -> bool {
        self.session_present == Some(false)
            && self.viewer_connected == Some(false)
            && self.lease_held == Some(false)
            && self
                .jobs_running
                .as_ref()
                .is_some_and(std::vec::Vec::is_empty)
            && self.labels_restored == Some(true)
            && self.temp_secrets_removed == Some(true)
            && self
                .machine_state_drift
                .as_ref()
                .is_some_and(std::vec::Vec::is_empty)
    }

    pub fn clean() -> Self {
        Self {
            session_present: Some(false),
            viewer_connected: Some(false),
            lease_held: Some(false),
            jobs_running: Some(Vec::new()),
            labels_restored: Some(true),
            temp_secrets_removed: Some(true),
            machine_state_drift: Some(Vec::new()),
        }
    }

    pub fn partial(labels_restored: bool, lease_held: bool, session_present: bool) -> Self {
        Self {
            session_present: Some(session_present),
            viewer_connected: Some(false),
            lease_held: Some(lease_held),
            jobs_running: Some(Vec::new()),
            labels_restored: Some(labels_restored),
            temp_secrets_removed: Some(true),
            machine_state_drift: Some(Vec::new()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupReport {
    pub required: bool,
    pub status: CleanupStatus,
    pub verified: bool,
    #[serde(default)]
    pub steps: Vec<CleanupStep>,
    #[serde(default)]
    pub residual: ResidualState,
}

impl Default for CleanupReport {
    fn default() -> Self {
        Self::not_required()
    }
}

impl CleanupReport {
    pub fn not_required() -> Self {
        Self {
            required: false,
            status: CleanupStatus::NotRequired,
            verified: true,
            steps: Vec::new(),
            residual: ResidualState::default(),
        }
    }

    pub fn clean(steps: Vec<CleanupStep>, residual: ResidualState) -> Self {
        let verified = residual.verified_clean();
        Self {
            required: true,
            status: CleanupStatus::Clean,
            verified,
            steps,
            residual,
        }
    }

    pub fn degraded(steps: Vec<CleanupStep>, residual: ResidualState) -> Self {
        let verified = residual.verified_clean();
        Self {
            required: true,
            status: CleanupStatus::Degraded,
            verified,
            steps,
            residual,
        }
    }

    pub fn failed(steps: Vec<CleanupStep>, residual: ResidualState) -> Self {
        Self {
            required: true,
            status: CleanupStatus::Failed,
            verified: false,
            steps,
            residual,
        }
    }

    pub fn effective_verified(&self) -> bool {
        if self.status == CleanupStatus::NotRequired {
            return true;
        }
        self.verified
            && self.status != CleanupStatus::Failed
            && !self.residual.has_unprobed()
            && self.residual.verified_clean()
            && !self
                .steps
                .iter()
                .any(|step| step.status == CleanupStepStatus::Failed)
    }

    pub fn success_ok(&self) -> bool {
        match self.status {
            CleanupStatus::NotRequired => true,
            CleanupStatus::Clean | CleanupStatus::Degraded => self.effective_verified(),
            CleanupStatus::Failed => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PartialState {
    #[serde(default)]
    pub present: bool,
    #[serde(default = "default_true")]
    pub safe_to_retry: bool,
    #[serde(default)]
    pub blocks: Vec<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub recovery: Vec<RemediationStep>,
}

fn default_true() -> bool {
    true
}

impl PartialState {
    pub fn none() -> Self {
        Self {
            present: false,
            safe_to_retry: true,
            blocks: Vec::new(),
            summary: String::from("No host state was modified."),
            recovery: Vec::new(),
        }
    }

    pub fn present(summary: impl Into<String>, blocks: Vec<String>) -> Self {
        Self {
            present: true,
            safe_to_retry: false,
            blocks,
            summary: summary.into(),
            recovery: vec![
                RemediationStep::stage_command("recover", &["stage", "recover"]),
                RemediationStep::stage_command("doctor", &["stage", "doctor", "--json"]),
            ],
        }
    }
}

impl Default for PartialState {
    fn default() -> Self {
        Self::none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default = "default_true")]
    pub redacted: bool,
}

impl Default for EvidenceRef {
    fn default() -> Self {
        Self {
            bundle_id: None,
            redacted: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunContext {
    pub run_id: String,
    pub parent_run_id: Option<String>,
    pub correlation_id: Option<String>,
    pub operation: String,
    pub mode: Option<String>,
    pub attempt: u32,
}

impl RunContext {
    pub fn new(run_id: impl Into<String>, operation: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            parent_run_id: None,
            correlation_id: None,
            operation: operation.into(),
            mode: None,
            attempt: 1,
        }
    }

    pub fn deterministic(operation: &str) -> Self {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(operation.as_bytes());
        let suffix: String = digest
            .iter()
            .take(4)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Self::new(format!("run-19700101T000000Z-{suffix}"), operation)
    }

    pub fn with_mode(mut self, mode: Option<String>) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_correlation(mut self, correlation: Option<String>) -> Self {
        self.correlation_id = correlation;
        self
    }

    pub fn with_parent(mut self, parent: Option<String>) -> Self {
        self.parent_run_id = parent;
        self
    }

    pub fn with_attempt(mut self, attempt: u32) -> Self {
        self.attempt = attempt.max(1);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyErrorHint {
    Error,
    Refused,
}

impl LegacyErrorHint {
    pub fn as_str(self) -> &'static str {
        match self {
            LegacyErrorHint::Error => "error",
            LegacyErrorHint::Refused => "refused",
        }
    }
}

impl PartialEq<&str> for LegacyErrorHint {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_kind: Option<String>,
    pub run_id: String,
    #[serde(default)]
    pub parent_run_id: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    pub operation: String,
    #[serde(default)]
    pub stage_version: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<StageError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_error_id: Option<String>,
    #[serde(default)]
    pub warnings: Vec<StageError>,
    pub cleanup: CleanupReport,
    pub partial_state: PartialState,
    pub evidence: EvidenceRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<LegacyErrorHint>,
}

impl ErrorEnvelope {
    pub fn success(ctx: RunContext, result: Value, cleanup: CleanupReport) -> Self {
        Self::success_with(
            ctx,
            result,
            cleanup,
            PartialState::none(),
            Vec::new(),
            EvidenceRef::default(),
        )
    }

    pub fn success_with(
        ctx: RunContext,
        result: Value,
        cleanup: CleanupReport,
        partial_state: PartialState,
        warnings: Vec<StageError>,
        evidence: EvidenceRef,
    ) -> Self {
        let mut warnings: Vec<StageError> = warnings
            .into_iter()
            .map(|mut warning| {
                warning.severity = Severity::Warning;
                warning.retry = RetryDecision::never("warnings never affect retry or exit");
                warning.retryable = false;
                warning
            })
            .collect();
        warnings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        for (index, warning) in warnings.iter_mut().enumerate() {
            warning.id = format!("w{}", index + 1);
        }
        if !cleanup.success_ok() {
            return Self::failure_with(
                ctx,
                Vec::new(),
                cleanup,
                if partial_state.present {
                    partial_state
                } else {
                    PartialState::present(
                        "Cleanup did not verify residual state.",
                        vec![String::from("stage.up"), String::from("stage.test")],
                    )
                },
                warnings,
                evidence,
                Some(result),
            );
        }
        Self {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            ok: true,
            protocol_version: None,
            id: None,
            replayed: None,
            backend: None,
            backend_kind: None,
            run_id: ctx.run_id,
            parent_run_id: ctx.parent_run_id,
            correlation_id: ctx.correlation_id,
            operation: ctx.operation,
            stage_version: env!("CARGO_PKG_VERSION").to_owned(),
            mode: ctx.mode,
            attempt: ctx.attempt.max(1),
            result: Some(result),
            errors: Vec::new(),
            primary_error_id: None,
            warnings,
            cleanup,
            partial_state,
            evidence,
            error: None,
            error_code: None,
        }
    }

    pub fn with_protocol(mut self, protocol_version: u64, id: Option<String>) -> Self {
        self.protocol_version = Some(protocol_version);
        self.id = id;
        self
    }

    pub fn with_replayed(mut self, replayed: bool) -> Self {
        self.replayed = Some(replayed);
        self
    }

    pub fn with_backend(mut self, backend: BackendIdentity) -> Self {
        self.backend_kind = Some(backend.kind.clone());
        self.backend = Some(backend);
        self
    }

    pub fn failure(
        ctx: RunContext,
        errors: Vec<StageError>,
        cleanup: CleanupReport,
        partial_state: PartialState,
    ) -> Self {
        Self::failure_with(
            ctx,
            errors,
            cleanup,
            partial_state,
            Vec::new(),
            EvidenceRef::default(),
            None,
        )
    }

    pub fn failure_with(
        ctx: RunContext,
        errors: Vec<StageError>,
        cleanup: CleanupReport,
        mut partial_state: PartialState,
        warnings_in: Vec<StageError>,
        evidence: EvidenceRef,
        result: Option<Value>,
    ) -> Self {
        let mut warnings: Vec<StageError> = warnings_in
            .into_iter()
            .map(|mut warning| {
                warning.severity = Severity::Warning;
                warning.retry = RetryDecision::never("warnings never affect retry or exit");
                warning.retryable = false;
                warning
            })
            .collect();
        let mut fatal_errors: Vec<StageError> = Vec::new();
        for mut error in errors {
            if error.severity == Severity::Warning {
                error.retry = RetryDecision::never("warnings never affect retry or exit");
                error.retryable = false;
                warnings.push(error);
            } else {
                if error.severity != Severity::Fatal {
                    error.severity = Severity::Error;
                }
                error.enforce_retry();
                fatal_errors.push(error);
            }
        }
        if !cleanup.success_ok()
            && !fatal_errors
                .iter()
                .any(|error| error.class == ErrorClass::CleanupFailure)
        {
            let cleanup_code = if cleanup.status == CleanupStatus::Failed {
                cleanup
                    .steps
                    .iter()
                    .find(|step| step.status == CleanupStepStatus::Failed)
                    .and_then(|step| step.error_code)
                    .filter(|code| code.class() == ErrorClass::CleanupFailure)
                    .unwrap_or(ErrorCode::CleanupIncomplete)
            } else {
                ErrorCode::CleanupIncomplete
            };
            let mut cleanup_error = StageError::new(
                cleanup_code,
                Phase::Cleanup,
                "cleanup failed or could not be verified",
            )
            .with_severity(Severity::Fatal);
            cleanup_error.enforce_retry();
            fatal_errors.push(cleanup_error);
        }
        if fatal_errors.is_empty() {
            fatal_errors.push(
                StageError::new(
                    ErrorCode::HarnessInternalError,
                    Phase::Report,
                    "failure envelope constructed without a fatal error",
                )
                .with_id("e1"),
            );
        }
        if fatal_errors
            .iter()
            .any(|error| error.class == ErrorClass::CleanupFailure)
            && !cleanup.success_ok()
            && !partial_state.present
        {
            partial_state = PartialState::present(
                "Cleanup failure left possible residual state.",
                vec![String::from("stage.up"), String::from("stage.test")],
            );
        }
        fatal_errors.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        for (index, error) in fatal_errors.iter_mut().enumerate() {
            error.id = format!("e{}", index + 1);
        }
        warnings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        for (index, warning) in warnings.iter_mut().enumerate() {
            warning.id = format!("w{}", index + 1);
        }
        let (primary_id, message, error_code) = match fatal_errors.first() {
            Some(primary) => (
                primary.id.clone(),
                primary.message.clone(),
                if primary.class == ErrorClass::PolicyRefusal {
                    LegacyErrorHint::Refused
                } else {
                    LegacyErrorHint::Error
                },
            ),
            None => (String::new(), String::new(), LegacyErrorHint::Error),
        };
        Self {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            ok: false,
            protocol_version: None,
            id: None,
            replayed: None,
            backend: None,
            backend_kind: None,
            run_id: ctx.run_id,
            parent_run_id: ctx.parent_run_id,
            correlation_id: ctx.correlation_id,
            operation: ctx.operation,
            stage_version: env!("CARGO_PKG_VERSION").to_owned(),
            mode: ctx.mode,
            attempt: ctx.attempt.max(1),
            result,
            errors: fatal_errors,
            primary_error_id: Some(primary_id),
            warnings,
            cleanup,
            partial_state,
            evidence,
            error: Some(message),
            error_code: Some(error_code),
        }
    }

    pub fn primary_error(&self) -> Option<&StageError> {
        self.errors.first()
    }

    pub fn exit_code(&self) -> u8 {
        if self.ok {
            return 0;
        }
        if self
            .errors
            .iter()
            .any(|error| error.class == ErrorClass::CleanupFailure)
        {
            return 70;
        }
        let Some(primary) = self.primary_error() else {
            return 5;
        };
        if primary.code.exit() != 0 {
            return primary.code.exit();
        }
        primary.class.default_exit_code()
    }

    pub fn check_invariants(&self) -> std::result::Result<(), String> {
        if self.schema_version != ENVELOPE_SCHEMA_VERSION {
            return Err(String::from("unsupported envelope schema_version"));
        }
        if self.ok {
            if !self.errors.is_empty() || self.primary_error_id.is_some() {
                return Err(String::from("ok envelope must not carry errors"));
            }
            if self.error.is_some() || self.error_code.is_some() {
                return Err(String::from(
                    "ok envelope must not carry legacy error hints",
                ));
            }
            if !self.cleanup.success_ok() {
                return Err(String::from("ok envelope requires verified cleanup"));
            }
            if self.exit_code() != 0 {
                return Err(String::from("ok envelope must exit 0"));
            }
        } else {
            if self.errors.is_empty() {
                return Err(String::from("failure envelope requires errors[]"));
            }
            if self.primary_error_id.as_deref() != Some(self.errors[0].id.as_str()) {
                return Err(String::from(
                    "primary_error_id must identify errors[0] after deterministic sorting",
                ));
            }
            if self.error.is_none() || self.error_code.is_none() {
                return Err(String::from("failure envelope requires legacy error hints"));
            }
            let mut sorted = self.errors.clone();
            sorted.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
            if sorted != self.errors {
                return Err(String::from("errors[] must be deterministically sorted"));
            }
            let primary = &self.errors[0];
            let expected_hint = if primary.class == ErrorClass::PolicyRefusal {
                LegacyErrorHint::Refused
            } else {
                LegacyErrorHint::Error
            };
            if self.error_code != Some(expected_hint) {
                return Err(String::from(
                    "legacy error_code hint must match the primary error class",
                ));
            }
            if self.error.as_deref() != Some(primary.message.as_str()) {
                return Err(String::from(
                    "legacy error alias must match the primary error message",
                ));
            }
            let mut ids = std::collections::BTreeSet::new();
            for error in &self.errors {
                if error.severity == Severity::Warning {
                    return Err(String::from("warnings must not live in errors[]"));
                }
                if error.class != error.code.class() {
                    return Err(String::from(
                        "error class must match the catalog class for its code",
                    ));
                }
                if !ids.insert(error.id.as_str()) {
                    return Err(String::from("error ids must be unique"));
                }
                if !error.retry.is_consistent() {
                    return Err(String::from("inconsistent retry decision"));
                }
                if error.retryable != error.retry.eligible {
                    return Err(String::from("retryable must mirror retry.eligible"));
                }
                if !error.class.allows_retry() && error.retry.eligible {
                    return Err(String::from(
                        "ineligible error class carried an eligible retry",
                    ));
                }
                if error.code.retry_policy() == RetryPolicyKind::Never && error.retry.eligible {
                    return Err(String::from("never-retry code carried an eligible retry"));
                }
                error.remediation.validate()?;
            }
        }
        let mut sorted_warnings = self.warnings.clone();
        sorted_warnings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        if sorted_warnings != self.warnings {
            return Err(String::from("warnings[] must be deterministically sorted"));
        }
        for warning in &self.warnings {
            if warning.severity != Severity::Warning {
                return Err(String::from("warnings[] entries must be warning severity"));
            }
            if warning.class != warning.code.class() {
                return Err(String::from(
                    "warning class must match the catalog class for its code",
                ));
            }
            if warning.retry.eligible || warning.retryable {
                return Err(String::from("warnings must not be retryable"));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

pub fn from_legacy_error(error: &crate::Error) -> StageError {
    use crate::Error;
    match error {
        Error::Config(message) => {
            let code = if message.contains("mode") {
                ErrorCode::ConfigOptionConflict
            } else if message.contains("stagefile") || message.contains("manifest") {
                ErrorCode::ConfigStagefileInvalid
            } else {
                ErrorCode::ConfigInvalidToml
            };
            StageError::new(code, Phase::Parse, message.clone())
        }
        Error::Refused(problems) => {
            let joined = problems.join("; ");
            let lower = joined.to_ascii_lowercase();
            let code = if lower.contains("protected label")
                || lower.contains("protected login/session/capture label")
            {
                ErrorCode::PolicyProtectedLabel
            } else if lower.contains("trim_entry_refused") || lower.contains("prelogin disable") {
                ErrorCode::PolicyTrimEntryRefused
            } else if lower.contains("com.apple.") {
                ErrorCode::PolicyProtectedLabel
            } else if lower.contains("lease") {
                ErrorCode::PolicyLeaseConflict
            } else if lower.contains("self-approval") || lower.contains("requester") {
                ErrorCode::PolicySelfApproval
            } else if lower.contains("approval") {
                ErrorCode::PolicyApprovalRequired
            } else if lower.contains("stagefile") || lower.contains("config") {
                ErrorCode::PolicyConfigScopeViolation
            } else if lower.contains("shadow")
                && (lower.contains("disabled") || lower.contains("off"))
            {
                ErrorCode::PolicyShadowDisabled
            } else if lower.contains("consent") {
                ErrorCode::PolicyConsentMissing
            } else {
                ErrorCode::PolicyGuardRefused
            };
            StageError::new(code, Phase::Preflight, joined)
                .with_details(json!({"problems": problems}))
        }
        Error::Timeout(message) => {
            StageError::new(ErrorCode::TimeoutOperation, Phase::Execute, message.clone())
        }
        Error::Command(message) => {
            let lower = message.to_ascii_lowercase();
            let code = if lower.contains("daemon not reachable") || lower.contains("connect") {
                ErrorCode::DaemonUnavailable
            } else if lower.contains("capture-broken") {
                ErrorCode::ViewerCaptureBroken
            } else {
                ErrorCode::HostCommandFailed
            };
            StageError::new(code, Phase::Execute, message.clone())
        }
        Error::Io(io_error) => {
            StageError::new(ErrorCode::HostIoError, Phase::Execute, io_error.to_string())
        }
        Error::Stage(stage_error) => (**stage_error).clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeSet;

    #[test]
    fn legacy_stage_variant_preserves_canonical_stage_error() {
        let original = StageError::new(
            ErrorCode::PolicyPeerDenied,
            Phase::Preflight,
            "foreign daemon",
        );
        let legacy = crate::Error::Stage(Box::new(original.clone()));
        assert_eq!(from_legacy_error(&legacy), original);
        assert_eq!(original.to_string(), "policy.peer_denied: foreign daemon");
    }

    #[test]
    fn catalog_codes_are_unique_dotted_and_map_to_declared_class_and_exit() {
        let mut seen = BTreeSet::new();
        for entry in ERROR_CATALOG {
            assert!(
                seen.insert(entry.code),
                "duplicate catalog code {}",
                entry.code
            );
            assert!(
                is_dotted_code(entry.code),
                "code must be dotted lowercase: {}",
                entry.code
            );
            assert_eq!(entry.class, lookup_code(entry.code).unwrap().class);
            let exit = entry.exit;
            assert!(
                matches!(exit, 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 9 | 70 | 97 | 98),
                "invalid exit {exit} for {}",
                entry.code
            );
            assert!(exit != 76 && exit != 130 && exit != 8);
            if entry.retry == RetryPolicyKind::Never {
                assert!(!entry.class.allows_retry() || entry.exit != 0);
            }
        }
        for exit in [8u8, 76, 130] {
            assert!(ERROR_CATALOG.iter().all(|entry| entry.exit != exit));
        }
        assert_eq!(ErrorCode::ALL.len(), ERROR_CATALOG.len());
        let mut class_names = BTreeSet::new();
        for class in ErrorClass::ALL {
            assert!(class_names.insert(class.as_str()));
            assert!(class.default_exit_code() != 0);
            assert_eq!(ErrorClass::from_name(class.as_str()), Some(*class));
            assert_eq!(class.retry_policy(), class.retry_policy());
        }
        let mut ranks: Vec<u8> = ErrorClass::ALL.iter().map(|class| class.rank()).collect();
        ranks.sort_unstable();
        ranks.dedup();
        assert_eq!(ranks, vec![1, 2, 3, 4, 5, 6, 7, 8, 9]);
        for (index, entry) in ERROR_CATALOG.iter().enumerate() {
            assert_eq!(entry.id.entry().code, entry.code);
            assert_eq!(ErrorCode::ALL[index], entry.id);
            assert_eq!(entry.class, entry.id.class());
            assert_eq!(entry.exit, entry.id.exit());
            assert_eq!(entry.retry, entry.id.retry_policy());
        }
    }

    #[test]
    fn catalog_covers_core_dotted_codes_and_legacy_overrides() {
        for code in [
            ErrorCode::ConfigManifestSchemaInvalid,
            ErrorCode::ConfigManifestPathEscape,
            ErrorCode::ConfigModeIncompatibleOption,
            ErrorCode::ConfigTimeoutOutOfRange,
            ErrorCode::ConfigRetryPolicyInvalid,
            ErrorCode::PolicyProtectedLabel,
            ErrorCode::PolicyShadowDisabled,
            ErrorCode::PolicyLeaseConflict,
            ErrorCode::DaemonRecoveryRequired,
            ErrorCode::CapabilityMissing,
            ErrorCode::CapabilitySipPostureMismatch,
            ErrorCode::TestAssertionFailed,
            ErrorCode::CleanupTeardownFailed,
            ErrorCode::TimeoutOperation,
            ErrorCode::CancelRequested,
            ErrorCode::HarnessEvidenceIntegrityFailed,
        ] {
            assert_eq!(code.entry().id, code);
            assert_eq!(lookup_code(code.as_str()).unwrap().id, code);
        }
        assert_eq!(lookup_code("session.not_up").unwrap().exit, 3);
        assert_eq!(ErrorCode::ViewerCaptureBroken.exit(), 4);
        assert_eq!(lookup_code("timeout.cleanup").unwrap().exit, 70);
        assert_eq!(ErrorCode::PolicyLeaseConflict.exit(), 97);
        let recovery = lookup_code("daemon.recovery_required").unwrap();
        assert_eq!(recovery.id, ErrorCode::DaemonRecoveryRequired);
        assert_eq!(recovery.class, ErrorClass::EnvironmentFailure);
        assert_eq!(recovery.exit, 6);
        assert_eq!(recovery.retry, RetryPolicyKind::Conditional);
        assert_eq!(lookup_code("capability.missing").unwrap().exit, 7);
        assert_eq!(lookup_code("timeout.test").unwrap().exit, 98);
    }

    #[test]
    fn aggregation_is_permutation_invariant_and_cleanup_always_wins() {
        let ctx = RunContext::new("run-20261220T101502Z-a1b2c3d4", "stage.test")
            .with_mode(Some("bare".into()));
        let product = StageError::new(
            ErrorCode::TestAssertionFailed,
            Phase::Execute,
            "test failed",
        );
        let harness = StageError::new(ErrorCode::HarnessInternalError, Phase::Report, "bug");
        let cleanup = StageError::new(
            ErrorCode::CleanupLabelRestoreFailed,
            Phase::Cleanup,
            "labels not restored",
        )
        .with_severity(Severity::Fatal);
        let conflict = StageError::new(ErrorCode::CapabilityMissing, Phase::Preflight, "missing");
        let cleanup_report = CleanupReport::failed(
            vec![CleanupStep::failed(
                "restore_launchd_labels",
                ErrorCode::CleanupLabelRestoreFailed,
                "2 labels remain",
            )],
            ResidualState::partial(false, true, false),
        );
        let partial = PartialState::present("labels remain", vec![String::from("stage.test")]);
        let a = ErrorEnvelope::failure(
            ctx.clone(),
            vec![
                product.clone(),
                harness.clone(),
                cleanup.clone(),
                conflict.clone(),
            ],
            cleanup_report.clone(),
            partial.clone(),
        );
        let b = ErrorEnvelope::failure(
            ctx.clone(),
            vec![conflict, cleanup, harness, product],
            cleanup_report,
            partial,
        );
        assert_eq!(a.to_json(), b.to_json());
        a.check_invariants().expect("invariants");
        assert_eq!(a.exit_code(), 70);
        assert_eq!(
            a.primary_error().unwrap().code,
            "cleanup.label_restore_failed"
        );
        assert_eq!(a.primary_error().unwrap().severity, Severity::Fatal);
        assert_eq!(a.error_code, Some(LegacyErrorHint::Error));
        assert_eq!(a.errors.len(), 4);
    }

    #[test]
    fn envelope_assignment_gives_every_error_a_unique_sequential_id() {
        let envelope = ErrorEnvelope::failure(
            RunContext::new("run-1", "stage.test"),
            vec![
                StageError::new(ErrorCode::TestAssertionFailed, Phase::Execute, "a"),
                StageError::new(ErrorCode::HarnessInternalError, Phase::Report, "b"),
                StageError::new(ErrorCode::CapabilityMissing, Phase::Preflight, "c"),
            ],
            CleanupReport::not_required(),
            PartialState::none(),
        );
        let ids: Vec<&str> = envelope.errors.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["e1", "e2", "e3"]);
        assert_eq!(envelope.primary_error_id.as_deref(), Some("e1"));
        envelope.check_invariants().expect("invariants");
    }

    #[test]
    fn warnings_never_change_exit_or_primary() {
        let ctx = RunContext::new("run-1", "stage.test");
        let primary = StageError::new(ErrorCode::TestAssertionFailed, Phase::Execute, "failed");
        let warning = StageError::new(
            ErrorCode::EvidenceArtifactBudgetExceeded,
            Phase::Artifact,
            "artifact truncated",
        )
        .warning();
        let envelope = ErrorEnvelope::failure_with(
            ctx.clone(),
            vec![primary.clone()],
            CleanupReport::not_required(),
            PartialState::none(),
            vec![warning.clone()],
            EvidenceRef::default(),
            None,
        );
        envelope.check_invariants().expect("invariants");
        assert_eq!(envelope.exit_code(), 1);
        assert_eq!(envelope.warnings.len(), 1);
        assert_eq!(envelope.warnings[0].severity, Severity::Warning);
        assert!(!envelope.warnings[0].retryable);

        let success = ErrorEnvelope::success_with(
            ctx,
            json!({"x": 1}),
            CleanupReport::not_required(),
            PartialState::none(),
            vec![warning],
            EvidenceRef::default(),
        );
        success.check_invariants().expect("success invariants");
        assert_eq!(success.exit_code(), 0);
    }

    #[test]
    fn envelope_invariants_enforce_catalog_class_hints_and_sorted_warnings() {
        let warning_a =
            StageError::new(ErrorCode::HarnessInternalError, Phase::Report, "warning a").warning();
        let warning_b = StageError::new(
            ErrorCode::EvidenceArtifactBudgetExceeded,
            Phase::Artifact,
            "warning b",
        )
        .warning();
        let success = ErrorEnvelope::success_with(
            RunContext::new("run-1", "stage.doctor"),
            json!({"ok": true}),
            CleanupReport::not_required(),
            PartialState::none(),
            vec![warning_a, warning_b],
            EvidenceRef::default(),
        );
        success.check_invariants().expect("sorted warnings");
        assert!(success.warnings[0].sort_key() <= success.warnings[1].sort_key());
        assert_eq!(success.warnings[0].id, "w1");
        assert_eq!(success.warnings[1].id, "w2");

        let mut unsorted = success.clone();
        unsorted.warnings.reverse();
        assert!(unsorted.check_invariants().is_err());

        let mut bad_class = ErrorEnvelope::failure(
            RunContext::new("run-1", "stage.test"),
            vec![StageError::new(
                ErrorCode::CapabilityMissing,
                Phase::Preflight,
                "missing",
            )],
            CleanupReport::not_required(),
            PartialState::none(),
        );
        bad_class.errors[0].class = ErrorClass::HarnessFailure;
        assert!(bad_class.check_invariants().is_err());

        let mut bad_hint = ErrorEnvelope::failure(
            RunContext::new("run-1", "stage.test"),
            vec![StageError::new(
                ErrorCode::ConfigPlanStale,
                Phase::Plan,
                "stale",
            )],
            CleanupReport::not_required(),
            PartialState::none(),
        );
        bad_hint.error_code = Some(LegacyErrorHint::Refused);
        assert!(bad_hint.check_invariants().is_err());

        let mut bad_alias = ErrorEnvelope::failure(
            RunContext::new("run-1", "stage.test"),
            vec![StageError::new(
                ErrorCode::ConfigPlanStale,
                Phase::Plan,
                "stale",
            )],
            CleanupReport::not_required(),
            PartialState::none(),
        );
        bad_alias.error = Some(String::from("different"));
        assert!(bad_alias.check_invariants().is_err());
    }

    #[test]
    fn retry_invariants_hold_for_never_classes_and_declared_product_retries() {
        let cases = [
            (ErrorCode::HarnessInternalError, ErrorClass::HarnessFailure),
            (ErrorCode::PolicyLeaseConflict, ErrorClass::PolicyRefusal),
            (ErrorCode::CapabilityMissing, ErrorClass::CapabilityFailure),
            (ErrorCode::CancelRequested, ErrorClass::Cancelled),
            (ErrorCode::CleanupIncomplete, ErrorClass::CleanupFailure),
        ];
        for (code, class) in cases {
            let error = StageError::new(code, Phase::Execute, "x").with_conditional_retry(
                2,
                vec![RetryRequirement::CleanupVerified],
                "must not apply",
            );
            assert_eq!(error.class, class);
            assert!(!error.retry.eligible);
            assert_eq!(error.retry.max_attempts, 0);
            assert!(!error.retryable);
        }
        let product = StageError::new(ErrorCode::TestAssertionFailed, Phase::Execute, "x")
            .with_declared_retry(2, "declared exit code retry")
            .with_id("p");
        assert!(product.retry.eligible);
        assert_eq!(product.retry.max_attempts, 2);
        assert!(product.retryable);
        let clamped = StageError::new(ErrorCode::TestAssertionFailed, Phase::Execute, "x")
            .with_declared_retry(9, "bounded");
        assert_eq!(clamped.retry.max_attempts, 2);
        let env_error = StageError::new(ErrorCode::SessionNotUp, Phase::Preflight, "no session")
            .with_conditional_retry(
                1,
                vec![
                    RetryRequirement::CleanupVerified,
                    RetryRequirement::FreshSession,
                ],
                "after verified cleanup",
            );
        assert!(env_error.retry.eligible);
    }

    #[test]
    fn envelope_failure_and_success_shapes_match_area01_contract() {
        let ctx = RunContext::new("run-20261220T101502Z-a1b2c3d4", "stage.test")
            .with_mode(Some("bare".into()));
        let error = StageError::new(ErrorCode::CapabilitySipPostureMismatch,
            Phase::Preflight,
            "Bare requires SIP with filesystem protections disabled; Stage never changes SIP automatically.",
        )
        .with_id("e1")
        .with_details(json!({"required_sip": "filesystem_protections_disabled"}))
        .with_remediation(
            Remediation::new(
                "Set the Bare-compatible SIP posture manually, reboot, then re-plan.",
                AgentAction::EscalateHuman,
            )
            .human_required(true)
            .requires_reboot(true)
            .docs_ref("docs/recovery.md#bare-sip-posture")
            .step(RemediationStep::command("check", crate::sip::SIP_CHECK_ARGV))
            .step(RemediationStep::human(
                "sip",
                crate::sip::SIP_RECOVERY_INSTRUCTION,
            ))
            .step(
                RemediationStep::stage_command("retry", &["stage", "plan", "--mode", "bare"])
                    .with_after("sip"),
            )
            .do_not(crate::sip::SIP_DO_NOT_RUN_THROUGH_STAGE)
            .do_not("substitute Twin or Shadow silently"),
        );
        let envelope = ErrorEnvelope::failure(
            ctx,
            vec![error],
            CleanupReport::not_required(),
            PartialState::none(),
        );
        envelope.check_invariants().expect("invariants");
        assert_eq!(envelope.exit_code(), 7);
        let value = envelope.to_json();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["ok"], false);
        assert_eq!(value["primary_error_id"], "e1");
        assert_eq!(value["error_code"], "error");
        assert_eq!(
            value["errors"][0]["code"],
            "capability.sip_posture_mismatch"
        );
        assert_eq!(value["errors"][0]["class"], "capability_failure");
        assert_eq!(value["errors"][0]["retry"]["eligible"], false);
        assert_eq!(
            value["errors"][0]["remediation"]["agent_action"],
            "escalate_human"
        );
        assert_eq!(value["cleanup"]["status"], "not_required");
        assert_eq!(value["partial_state"]["present"], false);
        assert_eq!(value["evidence"]["redacted"], true);
        assert!(value.get("result").is_none());

        let refused = ErrorEnvelope::failure(
            RunContext::new("run-2", "stage.up"),
            vec![StageError::new(
                ErrorCode::PolicyShadowDisabled,
                Phase::Preflight,
                "off",
            )],
            CleanupReport::not_required(),
            PartialState::none(),
        );
        assert_eq!(refused.error_code, Some(LegacyErrorHint::Refused));
        assert_eq!(refused.exit_code(), 97);
    }

    #[test]
    fn success_envelope_is_never_ok_with_failed_or_unverified_cleanup() {
        let failed = CleanupReport::failed(
            vec![CleanupStep::failed(
                "logout",
                ErrorCode::CleanupLogoutFailed,
                "session still present",
            )],
            ResidualState::partial(true, true, true),
        );
        let envelope = ErrorEnvelope::success(
            RunContext::new("run-1", "stage.test"),
            json!({"status": "pass"}),
            failed,
        );
        assert!(!envelope.ok);
        assert_eq!(envelope.exit_code(), 70);
        assert_eq!(envelope.errors[0].code, "cleanup.logout_failed");
        assert!(envelope.partial_state.present);
        envelope.check_invariants().expect("invariants");

        let unprobed = CleanupReport {
            required: true,
            status: CleanupStatus::Clean,
            verified: true,
            steps: vec![CleanupStep::ok("logout")],
            residual: ResidualState::default(),
        };
        assert!(!unprobed.effective_verified());
        let envelope =
            ErrorEnvelope::success(RunContext::new("run-2", "stage.test"), json!({}), unprobed);
        assert!(!envelope.ok);
        assert_eq!(envelope.exit_code(), 70);
    }

    #[test]
    fn failure_with_normalizes_non_cleanup_step_code_to_cleanup_incomplete() {
        let cleanup = CleanupReport::failed(
            vec![CleanupStep::failed(
                "logout",
                ErrorCode::ConfigInvalidToml,
                "cleanup step attached a non-cleanup code",
            )],
            ResidualState::partial(true, false, false),
        );
        let envelope = ErrorEnvelope::failure(
            RunContext::new("run-cleanup-code", "stage.test"),
            Vec::new(),
            cleanup,
            PartialState::none(),
        );
        assert_eq!(envelope.errors.len(), 1);
        assert_eq!(envelope.errors[0].code, ErrorCode::CleanupIncomplete);
        assert_eq!(envelope.errors[0].class, envelope.errors[0].code.class());
        assert_eq!(envelope.errors[0].class, ErrorClass::CleanupFailure);
        envelope.check_invariants().expect("invariants");
        assert_eq!(envelope.exit_code(), 70);
    }

    #[test]
    fn remediation_validation_forbids_shell_strings_and_mutating_commands() {
        let mut step = RemediationStep::command("x", crate::sip::SIP_CHECK_ARGV);
        assert!(step.validate().is_ok());
        step.mutates = Some(true);
        assert!(step.validate().is_err());
        let mut shell = RemediationStep::command("s", &["sh", "-c", "rm -rf x"]);
        shell.instruction = Some(String::from("rm -rf x"));
        assert!(shell.validate().is_err());
        let human = RemediationStep::human("h", crate::sip::SIP_RECOVERY_INSTRUCTION);
        assert!(human.validate().is_ok());
        let mut too_many = Remediation::new("s", AgentAction::Stop);
        for index in 0..6 {
            too_many = too_many.step(RemediationStep::doc(&format!("d{index}"), "detail"));
        }
        assert!(too_many.validate().is_err());
    }

    #[test]
    fn legacy_error_conversion_maps_classes_and_exit_codes() {
        let refused = from_legacy_error(&crate::Error::Refused(vec![String::from(
            "Mac lease held by other-owner",
        )]));
        assert_eq!(refused.code, ErrorCode::PolicyLeaseConflict);
        assert_eq!(refused.class, ErrorClass::PolicyRefusal);
        let protected = from_legacy_error(&crate::Error::Refused(vec![String::from(
            "protected label com.apple.SystemUIServer.agent",
        )]));
        assert_eq!(protected.code, ErrorCode::PolicyProtectedLabel);
        let timeout = from_legacy_error(&crate::Error::Timeout(String::from("slow")));
        assert_eq!(timeout.code, ErrorCode::TimeoutOperation);
        let io = from_legacy_error(&crate::Error::Io(std::io::Error::other("disk")));
        assert_eq!(io.class, ErrorClass::EnvironmentFailure);
    }

    #[test]
    fn envelope_json_roundtrips_and_shared_shape_works_for_cli_rpc_and_mcp() {
        let envelope = ErrorEnvelope::failure(
            RunContext::new("run-1", "stage.plan"),
            vec![StageError::new(
                ErrorCode::ConfigPlanStale,
                Phase::Plan,
                "lock stale",
            )],
            CleanupReport::not_required(),
            PartialState::none(),
        );
        let value = envelope.to_json();
        let parsed: ErrorEnvelope = serde_json::from_value(value.clone()).expect("roundtrip");
        assert_eq!(parsed, envelope);
        let rpc = json!({"id": "req-1", "protocol_version": 2, "ok": false, "error": value});
        let mcp = json!({"isError": true, "structuredContent": value});
        assert_eq!(rpc["error"]["errors"][0]["code"], "config.plan_stale");
        assert_eq!(
            mcp["structuredContent"]["errors"][0]["code"],
            "config.plan_stale"
        );
    }

    #[test]
    fn representative_error_envelope_roundtrips_byte_identical_to_golden_json() {
        use crate::durable::{DurableWrite, DurableWriteClass};
        let golden = include_str!("../tests/fixtures/error_envelope.golden.json");
        let golden_value: Value = serde_json::from_str(golden).expect("parse golden json");
        let ctx = RunContext::new("run-20261220T101502Z-a1b2c3d4", "stage.test")
            .with_parent(Some("run-parent".into()))
            .with_correlation(Some("corr-1".into()))
            .with_mode(Some("twin".into()))
            .with_attempt(2);
        let mut primary = StageError::new(
            ErrorCode::TimeoutOperation,
            Phase::Execute,
            "operation timed out",
        )
        .with_id("e1")
        .with_ts(1_790_000_001_234)
        .with_context("stage", json!({"name": "demo"}))
        .with_details(json!({
            "boundary": "runtime.view.save",
            "retry_after_ms": 500,
            "nested": [1, true, null]
        }))
        .with_conditional_retry(
            2,
            vec![
                RetryRequirement::CleanupVerified,
                RetryRequirement::NoPartialState,
            ],
            "transient timeout after cleanup verification",
        )
        .with_remediation(
            Remediation::new("free space and retry", AgentAction::RetryAfterBackoff)
                .requires_sudo(false)
                .docs_ref("docs/recovery.md#timeout")
                .step(RemediationStep::stage_command(
                    "doctor",
                    &["stage", "doctor", "--json"],
                ))
                .step(RemediationStep::human(
                    "retry",
                    "Retry the operation after cleanup.",
                ))
                .do_not("do not delete the journal"),
        );
        primary.durable_write = Some(DurableWrite::new(
            "runtime.view.save",
            DurableWriteClass::DerivedView,
        ));
        let warning = StageError::new(
            ErrorCode::EvidenceArtifactBudgetExceeded,
            Phase::Artifact,
            "artifact truncated",
        )
        .warning()
        .with_context("artifact", json!("capture.png"));
        let cleanup = CleanupReport::clean(
            vec![CleanupStep::ok("restore_labels")],
            ResidualState::clean(),
        );
        let envelope = ErrorEnvelope::failure_with(
            ctx,
            vec![primary],
            cleanup,
            PartialState::present(
                "retry after cleanup verification",
                vec![String::from("stage.test")],
            ),
            vec![warning],
            EvidenceRef {
                bundle_id: Some(String::from("bundle-1")),
                redacted: false,
            },
            Some(json!({"result": "timeout"})),
        )
        .with_protocol(2, Some(String::from("req-1")))
        .with_replayed(true)
        .with_backend(BackendIdentity {
            kind: String::from("fake"),
            version: Some(String::from("0.1.0")),
        });
        envelope.check_invariants().expect("golden invariants");
        assert_eq!(envelope.to_json(), golden_value);
        assert_eq!(
            serde_json::to_string_pretty(&envelope).expect("serialize envelope"),
            golden.trim_end_matches('\n')
        );
        let parsed: ErrorEnvelope = serde_json::from_str(golden).expect("deserialize golden");
        assert_eq!(parsed, envelope);
        assert_eq!(parsed.to_json(), golden_value);
        assert!(parsed.errors[0].retryable);
        assert!(parsed.errors[0].retry.eligible);
        assert!(!parsed.errors[0].remediation.human_required);
        assert!(!parsed.errors[0].remediation.steps.is_empty());
        assert_eq!(
            parsed.errors[0].remediation.docs_ref.as_deref(),
            Some("docs/recovery.md#timeout")
        );
        assert_eq!(
            std::mem::size_of::<StageError>(),
            std::mem::size_of::<usize>(),
            "StageError must stay boxed to pointer size"
        );
        assert_eq!(
            std::mem::size_of::<Result<(), StageError>>(),
            std::mem::size_of::<usize>(),
            "Result<(), StageError> must stay pointer sized"
        );
    }
}
