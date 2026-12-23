//! Area 01 canonical error contract: closed taxonomy, dotted code catalog, retry and remediation
//! decisions, cleanup/partial-state reporting, deterministic aggregation and shared envelope.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fmt;

pub const ENVELOPE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    ProductFailure,
    HarnessFailure,
    EnvironmentFailure,
    CapabilityFailure,
    UserError,
    PolicyRefusal,
    Timeout,
    Cancelled,
    CleanupFailure,
}

impl ErrorClass {
    pub const ALL: [ErrorClass; 9] = [
        ErrorClass::ProductFailure,
        ErrorClass::HarnessFailure,
        ErrorClass::EnvironmentFailure,
        ErrorClass::CapabilityFailure,
        ErrorClass::UserError,
        ErrorClass::PolicyRefusal,
        ErrorClass::Timeout,
        ErrorClass::Cancelled,
        ErrorClass::CleanupFailure,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ErrorClass::ProductFailure => "product_failure",
            ErrorClass::HarnessFailure => "harness_failure",
            ErrorClass::EnvironmentFailure => "environment_failure",
            ErrorClass::CapabilityFailure => "capability_failure",
            ErrorClass::UserError => "user_error",
            ErrorClass::PolicyRefusal => "policy_refusal",
            ErrorClass::Timeout => "timeout",
            ErrorClass::Cancelled => "cancelled",
            ErrorClass::CleanupFailure => "cleanup_failure",
        }
    }

    /// Aggregation precedence rank: cleanup outranks everything, product is last.
    pub fn rank(self) -> u8 {
        match self {
            ErrorClass::CleanupFailure => 1,
            ErrorClass::PolicyRefusal => 2,
            ErrorClass::CapabilityFailure => 3,
            ErrorClass::EnvironmentFailure => 4,
            ErrorClass::HarnessFailure => 5,
            ErrorClass::Timeout => 6,
            ErrorClass::Cancelled => 7,
            ErrorClass::UserError => 8,
            ErrorClass::ProductFailure => 9,
        }
    }

    pub fn default_exit_code(self) -> u8 {
        match self {
            ErrorClass::ProductFailure => 1,
            ErrorClass::HarnessFailure => 5,
            ErrorClass::EnvironmentFailure => 6,
            ErrorClass::CapabilityFailure => 7,
            ErrorClass::UserError => 2,
            ErrorClass::PolicyRefusal => 97,
            ErrorClass::Timeout => 98,
            ErrorClass::Cancelled => 9,
            ErrorClass::CleanupFailure => 70,
        }
    }

    /// Whether this class may ever carry an eligible retry decision.
    pub fn allows_retry(self) -> bool {
        matches!(
            self,
            ErrorClass::ProductFailure | ErrorClass::EnvironmentFailure | ErrorClass::Timeout
        )
    }

    pub fn retry_policy(self) -> RetryPolicyKind {
        match self {
            ErrorClass::ProductFailure => RetryPolicyKind::Declared,
            ErrorClass::EnvironmentFailure => RetryPolicyKind::Conditional,
            ErrorClass::Timeout => RetryPolicyKind::Conditional,
            _ => RetryPolicyKind::Never,
        }
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryPolicyKind {
    Never,
    Conditional,
    Declared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeEntry {
    pub code: &'static str,
    pub class: ErrorClass,
    pub exit: u8,
    pub retry: RetryPolicyKind,
}

const fn code(
    code: &'static str,
    class: ErrorClass,
    exit: u8,
    retry: RetryPolicyKind,
) -> CodeEntry {
    CodeEntry {
        code,
        class,
        exit,
        retry,
    }
}

use ErrorClass::{
    Cancelled, CapabilityFailure, CleanupFailure, EnvironmentFailure, HarnessFailure, PolicyRefusal,
    ProductFailure, Timeout as TimeoutClass, UserError,
};
use RetryPolicyKind::{Conditional as ConditionalRetry, Declared as DeclaredRetry, Never};

/// Closed Area 01 error-code catalog. Dotted codes only; renaming requires a schema bump.
pub const ERROR_CATALOG: &[CodeEntry] = &[
    // Configuration / Stagefile (user_error, exit 2)
    code("config.invalid_toml", UserError, 2, Never),
    code("config.stagefile_invalid", UserError, 2, Never),
    code("config.manifest_not_found", UserError, 2, Never),
    code("config.manifest_ambiguous", UserError, 2, Never),
    code("config.manifest_parse_error", UserError, 2, Never),
    code("config.manifest_schema_invalid", UserError, 2, Never),
    code("config.manifest_version_unsupported", UserError, 2, Never),
    code("config.manifest_path_escape", UserError, 2, Never),
    code("config.mode_not_allowed", UserError, 2, Never),
    code("config.mode_unknown", UserError, 2, Never),
    code("config.mode_ambiguous", UserError, 2, Never),
    code("config.mode_incompatible_option", UserError, 2, Never),
    code("config.option_conflict", UserError, 2, Never),
    code("config.usage_invalid", UserError, 2, Never),
    code("config.stage_not_found", UserError, 2, Never),
    code("config.run_not_found", UserError, 2, Never),
    code("config.not_initialized", UserError, 2, Never),
    code("config.profile_unknown", UserError, 2, Never),
    code("config.profile_invalid", UserError, 2, Never),
    code("config.duplicate_test_name", UserError, 2, Never),
    code("config.secret_missing", UserError, 2, Never),
    code("config.secret_provider_unsupported", UserError, 2, Never),
    code("config.dependency_unknown", UserError, 2, Never),
    code("config.dependency_cycle", UserError, 2, Never),
    code("config.timeout_out_of_range", UserError, 2, Never),
    code("config.retry_policy_invalid", UserError, 2, Never),
    code("config.plan_stale", UserError, 2, Never),
    code("config.lock_missing", UserError, 2, Never),
    code("config.bundle_missing", UserError, 2, Never),
    code("config.interactive_required", UserError, 2, Never),
    // Policy refusals (exit 97)
    code("policy.guard_refused", PolicyRefusal, 97, Never),
    code("policy.protected_label", PolicyRefusal, 97, Never),
    code("policy.console_user_target", PolicyRefusal, 97, Never),
    code("policy.sip_mutation_forbidden", PolicyRefusal, 97, Never),
    code("policy.approval_required", PolicyRefusal, 97, Never),
    code("policy.approval_denied", PolicyRefusal, 97, Never),
    code("policy.approval_expired", PolicyRefusal, 97, Never),
    code("policy.self_approval", PolicyRefusal, 97, Never),
    code("policy.lease_conflict", PolicyRefusal, 97, Never),
    code("policy.lease_owner_mismatch", PolicyRefusal, 97, Never),
    code("policy.mode_conflict", PolicyRefusal, 97, Never),
    code("policy.peer_denied", PolicyRefusal, 97, Never),
    code("policy.config_scope_violation", PolicyRefusal, 97, Never),
    code("policy.helper_identity_mismatch", PolicyRefusal, 97, Never),
    code("policy.helper_op_unapproved", PolicyRefusal, 97, Never),
    code("policy.shadow_disabled", PolicyRefusal, 97, Never),
    code("policy.consent_missing", PolicyRefusal, 97, Never),
    code("lifecycle.invalid_transition", PolicyRefusal, 97, Never),
    // Capability / mode / SIP (exit 7)
    code("capability.missing", CapabilityFailure, 7, Never),
    code("capability.mode_unavailable", CapabilityFailure, 7, Never),
    code("capability.sip_posture_mismatch", CapabilityFailure, 7, Never),
    code("capability.login_quorum_required", CapabilityFailure, 7, Never),
    code("capability.physical_panel_missing", CapabilityFailure, 7, Never),
    code("capability.real_cursor_unavailable", CapabilityFailure, 7, Never),
    code("capability.display_geometry_mismatch", CapabilityFailure, 7, Never),
    code("capability.hardware_probe_unavailable", CapabilityFailure, 7, Never),
    code("capability.tcc_grant_missing", CapabilityFailure, 7, Never),
    // Session / viewer / daemon / host (environment_failure, exit 6 unless overridden)
    code("session.not_up", EnvironmentFailure, 3, ConditionalRetry),
    code("session.locked", EnvironmentFailure, 6, ConditionalRetry),
    code("session.account_locked", EnvironmentFailure, 6, Never),
    code("session.tainted", EnvironmentFailure, 6, Never),
    code("session.login_quorum_failed", EnvironmentFailure, 6, Never),
    code("session.start_failed", EnvironmentFailure, 6, ConditionalRetry),
    code("session.logout_failed", EnvironmentFailure, 6, ConditionalRetry),
    code("session.drift", EnvironmentFailure, 6, ConditionalRetry),
    code("viewer.disconnected", EnvironmentFailure, 6, ConditionalRetry),
    code("viewer.capture_broken", EnvironmentFailure, 4, Never),
    code("viewer.dropped", EnvironmentFailure, 6, Never),
    code("viewer.input_not_live", EnvironmentFailure, 6, ConditionalRetry),
    code("daemon.unavailable", EnvironmentFailure, 6, ConditionalRetry),
    code("daemon.busy", EnvironmentFailure, 6, ConditionalRetry),
    code("daemon.restarted", EnvironmentFailure, 6, ConditionalRetry),
    code("daemon.state_stale", EnvironmentFailure, 6, ConditionalRetry),
    code("daemon.timeout", TimeoutClass, 98, ConditionalRetry),
    code("daemon.protocol_unsupported", EnvironmentFailure, 6, Never),
    code("daemon.event_log_unavailable", EnvironmentFailure, 6, Never),
    code("daemon.idempotency_conflict", UserError, 2, Never),
    code("daemon.rate_limited", EnvironmentFailure, 6, ConditionalRetry),
    code("events.cursor_expired", EnvironmentFailure, 6, ConditionalRetry),
    code("request.invalid", UserError, 2, Never),
    code("request.unknown_op", UserError, 2, Never),
    code("host.disk_pressure", EnvironmentFailure, 6, Never),
    code("host.command_failed", EnvironmentFailure, 6, ConditionalRetry),
    code("host.helper_unavailable", EnvironmentFailure, 6, Never),
    code("host.evidence_write_failed", EnvironmentFailure, 6, Never),
    code("host.io_error", EnvironmentFailure, 6, ConditionalRetry),
    code("host.sip_posture_changed", EnvironmentFailure, 6, Never),
    // Product / harness / driver
    code("test.assertion_failed", ProductFailure, 1, DeclaredRetry),
    code("test.app_crashed", ProductFailure, 1, DeclaredRetry),
    code("test.app_hung", ProductFailure, 1, DeclaredRetry),
    code("driver.not_found", ProductFailure, 1, Never),
    code("driver.stale_ref", ProductFailure, 1, Never),
    code("test.artifact_missing", HarnessFailure, 5, Never),
    code("test.fixture_failed", HarnessFailure, 5, Never),
    code("test.adapter_failed", HarnessFailure, 5, Never),
    code("test.setup_failed", HarnessFailure, 5, Never),
    code("test.artifact_digest_mismatch", HarnessFailure, 5, Never),
    code("driver.invalid_argument", UserError, 2, Never),
    code("driver.conflict", EnvironmentFailure, 6, Never),
    code("harness.internal_error", HarnessFailure, 5, Never),
    code("harness.invariant_violation", HarnessFailure, 5, Never),
    code("harness.evidence_schema_invalid", HarnessFailure, 5, Never),
    code("harness.evidence_integrity_failed", HarnessFailure, 5, Never),
    code("harness.evidence_input_changed", HarnessFailure, 5, Never),
    code("harness.app_changed_mid_run", HarnessFailure, 5, Never),
    code("harness.evidence_redaction_failed", HarnessFailure, 5, Never),
    code(
        "evidence.artifact_budget_exceeded",
        HarnessFailure,
        0,
        Never,
    ),
    // Timeout / cancel / cleanup
    code("timeout.operation", TimeoutClass, 98, ConditionalRetry),
    code("timeout.test", TimeoutClass, 98, DeclaredRetry),
    code("timeout.cleanup", CleanupFailure, 70, Never),
    code("cancel.requested", Cancelled, 9, Never),
    code("cancel.shutdown", Cancelled, 9, Never),
    code("cleanup.incomplete", CleanupFailure, 70, Never),
    code("cleanup.teardown_failed", CleanupFailure, 70, Never),
    code("cleanup.job_stop_failed", CleanupFailure, 70, Never),
    code("cleanup.logout_failed", CleanupFailure, 70, Never),
    code("cleanup.label_restore_failed", CleanupFailure, 70, Never),
    code("cleanup.viewer_disconnect_failed", CleanupFailure, 70, Never),
    code("cleanup.lease_release_failed", CleanupFailure, 70, Never),
    code("cleanup.secret_removal_failed", CleanupFailure, 70, Never),
    code("cleanup.verification_failed", CleanupFailure, 70, Never),
];

pub fn lookup_code(code: &str) -> Option<&'static CodeEntry> {
    ERROR_CATALOG.iter().find(|entry| entry.code == code)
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
            self.max_attempts == 0 && self.reason.trim().is_empty() == false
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
                    return Err(String::from("command step must be read-only (mutates: false)"));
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
            StepKind::Doc | StepKind::InspectEvidence | StepKind::RequestApproval => {
                if self.kind == StepKind::RequestApproval && self.instruction.is_none() && self.detail.is_none() {
                    // Approval requests are valid without free text; the approval id lives in context.
                }
            }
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StageError {
    pub id: String,
    pub code: String,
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
}

impl StageError {
    pub fn new(code: &str, phase: Phase, message: impl Into<String>) -> Self {
        let spec = lookup_code(code);
        let class = spec.map(|entry| entry.class).unwrap_or(ErrorClass::HarnessFailure);
        let message = message.into();
        let retry = RetryDecision::never("retry is not enabled for this error");
        let remediation = default_remediation(code, class, &message);
        Self {
            id: String::from("e1"),
            code: code.to_owned(),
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
        }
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
        let spec = lookup_code(&self.code);
        let allowed = self.class.allows_retry()
            && spec.map(|entry| entry.retry) != Some(RetryPolicyKind::Never);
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

    pub fn sort_key(&self) -> (u8, u8, u8, &str, &str) {
        (
            self.severity.rank(),
            self.class.rank(),
            self.phase.order(),
            self.code.as_str(),
            self.id.as_str(),
        )
    }
}

fn default_remediation(code: &str, class: ErrorClass, message: &str) -> Remediation {
    let (action, human) = match class {
        ErrorClass::ProductFailure => (AgentAction::InspectEvidence, false),
        ErrorClass::UserError => (AgentAction::FixAndRetry, false),
        ErrorClass::PolicyRefusal | ErrorClass::CapabilityFailure => {
            (AgentAction::EscalateHuman, true)
        }
        ErrorClass::Timeout => (AgentAction::RetryAfterBackoff, false),
        ErrorClass::Cancelled => (AgentAction::Stop, false),
        ErrorClass::CleanupFailure => (AgentAction::RunRecovery, true),
        ErrorClass::EnvironmentFailure | ErrorClass::HarnessFailure => {
            (AgentAction::EscalateHuman, false)
        }
    };
    let summary = if code.is_empty() {
        String::from("Inspect the failure and retry as directed.")
    } else {
        format!("Resolve `{code}`: {message}")
    };
    Remediation::new(summary, action).human_required(human)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupStatus {
    NotRequired,
    Clean,
    Degraded,
    Failed,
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
    pub error_code: Option<String>,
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

    pub fn failed(step: &str, code: &str, detail: &str) -> Self {
        Self {
            step: step.to_owned(),
            status: CleanupStepStatus::Failed,
            duration_ms: None,
            error_code: Some(code.to_owned()),
            error_id: None,
            detail: Some(detail.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResidualState {
    #[serde(default)]
    pub session_present: Option<bool>,
    #[serde(default)]
    pub viewer_connected: Option<bool>,
    #[serde(default)]
    pub lease_held: Option<bool>,
    #[serde(default)]
    pub jobs_running: Option<Vec<String>>,
    #[serde(default)]
    pub labels_restored: Option<bool>,
    #[serde(default)]
    pub temp_secrets_removed: Option<bool>,
    #[serde(default)]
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
        Self {
            required: true,
            status: CleanupStatus::Clean,
            verified: true,
            steps,
            residual,
        }
    }

    pub fn degraded(steps: Vec<CleanupStep>, residual: ResidualState) -> Self {
        Self {
            required: true,
            status: CleanupStatus::Degraded,
            verified: true,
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

    /// Effective verification accounts for unprobed residual fields on cleanup-bearing reports.
    pub fn effective_verified(&self) -> bool {
        if self.status == CleanupStatus::NotRequired {
            return true;
        }
        self.verified
            && self.status != CleanupStatus::Failed
            && matches!(self.residual.session_present, Some(_))
            && matches!(self.residual.lease_held, Some(_))
            && matches!(self.residual.labels_restored, Some(_))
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

    /// Deterministic offline context for read-only local commands; no clock or host data.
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub schema_version: u32,
    pub ok: bool,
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
    pub error_code: Option<String>,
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
        let warnings: Vec<StageError> = warnings
            .into_iter()
            .map(|mut warning| {
                warning.severity = Severity::Warning;
                warning.retry = RetryDecision::never("warnings never affect retry or exit");
                warning.retryable = false;
                warning
            })
            .collect();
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
            let mut cleanup_error = StageError::new(
                "cleanup.incomplete",
                Phase::Cleanup,
                "cleanup failed or could not be verified",
            )
            .with_severity(Severity::Fatal);
            if cleanup.status == CleanupStatus::Failed {
                if let Some(step) = cleanup
                    .steps
                    .iter()
                    .find(|step| step.status == CleanupStepStatus::Failed)
                {
                    if let Some(code) = step.error_code.as_deref() {
                        cleanup_error.code = code.to_owned();
                        cleanup_error.class = ErrorClass::CleanupFailure;
                    }
                }
            }
            cleanup_error.enforce_retry();
            fatal_errors.push(cleanup_error);
        }
        if fatal_errors.is_empty() {
            fatal_errors.push(
                StageError::new(
                    "harness.internal_error",
                    Phase::Report,
                    "failure envelope constructed without a fatal error",
                )
                .with_id("e1"),
            );
        }
        if fatal_errors
            .iter()
            .any(|error| error.class == ErrorClass::CleanupFailure)
        {
            if !cleanup.success_ok() && !partial_state.present {
                partial_state = PartialState::present(
                    "Cleanup failure left possible residual state.",
                    vec![String::from("stage.up"), String::from("stage.test")],
                );
            }
        }
        fatal_errors.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        for (index, error) in fatal_errors.iter_mut().enumerate() {
            if error.id.is_empty() {
                error.id = format!("e{}", index + 1);
            }
        }
        warnings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        for (index, warning) in warnings.iter_mut().enumerate() {
            if warning.id.is_empty() {
                warning.id = format!("w{}", index + 1);
            }
        }
        let primary = fatal_errors.first().expect("non-empty fatal errors");
        let primary_id = primary.id.clone();
        let message = primary.message.clone();
        let error_code = if primary.class == ErrorClass::PolicyRefusal {
            String::from("refused")
        } else {
            String::from("error")
        };
        Self {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            ok: false,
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
        if let Some(entry) = lookup_code(&primary.code) {
            if entry.exit != 0 {
                return entry.exit;
            }
        }
        primary.class.default_exit_code()
    }

    /// Validate structural invariants; used by contract and schema tests.
    pub fn check_invariants(&self) -> std::result::Result<(), String> {
        if self.schema_version != ENVELOPE_SCHEMA_VERSION {
            return Err(String::from("unsupported envelope schema_version"));
        }
        if self.ok {
            if !self.errors.is_empty() || self.primary_error_id.is_some() {
                return Err(String::from("ok envelope must not carry errors"));
            }
            if self.error.is_some() || self.error_code.is_some() {
                return Err(String::from("ok envelope must not carry legacy error hints"));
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
            for error in &self.errors {
                if error.severity == Severity::Warning {
                    return Err(String::from("warnings must not live in errors[]"));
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
                if let Some(entry) = lookup_code(&error.code) {
                    if entry.retry == RetryPolicyKind::Never && error.retry.eligible {
                        return Err(String::from("never-retry code carried an eligible retry"));
                    }
                }
                error.remediation.validate()?;
            }
            for warning in &self.warnings {
                if warning.severity != Severity::Warning {
                    return Err(String::from("warnings[] entries must be warning severity"));
                }
                if warning.retry.eligible || warning.retryable {
                    return Err(String::from("warnings must not be retryable"));
                }
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

impl From<ErrorClass> for StageError {
    fn from(class: ErrorClass) -> Self {
        let code = match class {
            ErrorClass::ProductFailure => "test.assertion_failed",
            ErrorClass::HarnessFailure => "harness.internal_error",
            ErrorClass::EnvironmentFailure => "host.command_failed",
            ErrorClass::CapabilityFailure => "capability.missing",
            ErrorClass::UserError => "config.usage_invalid",
            ErrorClass::PolicyRefusal => "policy.guard_refused",
            ErrorClass::Timeout => "timeout.operation",
            ErrorClass::Cancelled => "cancel.requested",
            ErrorClass::CleanupFailure => "cleanup.incomplete",
        };
        StageError::new(code, Phase::Execute, class.as_str())
    }
}

/// Convert a legacy `stage_core::Error` into the canonical error record boundary.
pub fn from_legacy_error(error: &crate::Error) -> StageError {
    use crate::Error;
    match error {
        Error::Config(message) => {
            let code = if message.contains("mode") {
                "config.option_conflict"
            } else if message.contains("stagefile") || message.contains("manifest") {
                "config.stagefile_invalid"
            } else {
                "config.invalid_toml"
            };
            StageError::new(code, Phase::Parse, message.clone())
        }
        Error::Refused(problems) => {
            let joined = problems.join("; ");
            let lower = joined.to_ascii_lowercase();
            let code = if lower.contains("protected label") || lower.contains("com.apple.") {
                "policy.protected_label"
            } else if lower.contains("lease") {
                if lower.contains("owner") || lower.contains("held by") {
                    "policy.lease_conflict"
                } else {
                    "policy.lease_conflict"
                }
            } else if lower.contains("self-approval") || lower.contains("requester") {
                "policy.self_approval"
            } else if lower.contains("approval") {
                "policy.approval_required"
            } else if lower.contains("stagefile") || lower.contains("config") {
                "policy.config_scope_violation"
            } else if lower.contains("shadow") && (lower.contains("disabled") || lower.contains("off")) {
                "policy.shadow_disabled"
            } else if lower.contains("consent") {
                "policy.consent_missing"
            } else {
                "policy.guard_refused"
            };
            StageError::new(code, Phase::Preflight, joined)
                .with_details(json!({"problems": problems}))
        }
        Error::Timeout(message) => {
            StageError::new("timeout.operation", Phase::Execute, message.clone())
        }
        Error::Command(message) => {
            let lower = message.to_ascii_lowercase();
            let code = if lower.contains("daemon not reachable") || lower.contains("connect") {
                "daemon.unavailable"
            } else if lower.contains("capture-broken") {
                "viewer.capture_broken"
            } else {
                "host.command_failed"
            };
            StageError::new(code, Phase::Execute, message.clone())
        }
        Error::Io(io_error) => {
            StageError::new("host.io_error", Phase::Execute, io_error.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeSet;

    #[test]
    fn catalog_codes_are_unique_dotted_and_map_to_declared_class_and_exit() {
        let mut seen = BTreeSet::new();
        for entry in ERROR_CATALOG {
            assert!(seen.insert(entry.code), "duplicate catalog code {}", entry.code);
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
        for class in ErrorClass::ALL {
            assert!(class.default_exit_code() != 0);
        }
    }

    #[test]
    fn catalog_covers_core_dotted_codes_and_legacy_overrides() {
        for code in [
            "config.manifest_schema_invalid",
            "config.manifest_path_escape",
            "config.mode_incompatible_option",
            "config.timeout_out_of_range",
            "config.retry_policy_invalid",
            "policy.protected_label",
            "policy.shadow_disabled",
            "policy.lease_conflict",
            "capability.missing",
            "capability.sip_posture_mismatch",
            "test.assertion_failed",
            "cleanup.teardown_failed",
            "timeout.operation",
            "cancel.requested",
            "harness.evidence_integrity_failed",
        ] {
            assert!(lookup_code(code).is_some(), "missing catalog code {code}");
        }
        assert_eq!(lookup_code("session.not_up").unwrap().exit, 3);
        assert_eq!(lookup_code("viewer.capture_broken").unwrap().exit, 4);
        assert_eq!(lookup_code("timeout.cleanup").unwrap().exit, 70);
        assert_eq!(lookup_code("policy.lease_conflict").unwrap().exit, 97);
        assert_eq!(lookup_code("capability.missing").unwrap().exit, 7);
        assert_eq!(lookup_code("timeout.test").unwrap().exit, 98);
    }

    #[test]
    fn aggregation_is_permutation_invariant_and_cleanup_always_wins() {
        let ctx = RunContext::new("run-20261220T101502Z-a1b2c3d4", "stage.test").with_mode(Some("bare".into()));
        let product = StageError::new("test.assertion_failed", Phase::Execute, "test failed");
        let harness = StageError::new("harness.internal_error", Phase::Report, "bug");
        let cleanup = StageError::new(
            "cleanup.label_restore_failed",
            Phase::Cleanup,
            "labels not restored",
        )
        .with_severity(Severity::Fatal);
        let conflict = StageError::new("capability.missing", Phase::Preflight, "missing");
        let cleanup_report = CleanupReport::failed(
            vec![CleanupStep::failed(
                "restore_launchd_labels",
                "cleanup.label_restore_failed",
                "2 labels remain",
            )],
            ResidualState::partial(false, true, false),
        );
        let partial = PartialState::present("labels remain", vec![String::from("stage.test")]);
        let a = ErrorEnvelope::failure(
            ctx.clone(),
            vec![product.clone(), harness.clone(), cleanup.clone(), conflict.clone()],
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
        assert_eq!(a.primary_error().unwrap().code, "cleanup.label_restore_failed");
        assert_eq!(a.primary_error().unwrap().severity, Severity::Fatal);
        assert_eq!(a.error_code.as_deref(), Some("error"));
        assert_eq!(a.errors.len(), 4);
    }

    #[test]
    fn warnings_never_change_exit_or_primary() {
        let ctx = RunContext::new("run-1", "stage.test");
        let primary = StageError::new("test.assertion_failed", Phase::Execute, "failed");
        let warning = StageError::new(
            "evidence.artifact_budget_exceeded",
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
    fn retry_invariants_hold_for_never_classes_and_declared_product_retries() {
        let cases = [
            ("harness.internal_error", ErrorClass::HarnessFailure),
            ("policy.lease_conflict", ErrorClass::PolicyRefusal),
            ("capability.missing", ErrorClass::CapabilityFailure),
            ("cancel.requested", ErrorClass::Cancelled),
            ("cleanup.incomplete", ErrorClass::CleanupFailure),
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
        let product = StageError::new("test.assertion_failed", Phase::Execute, "x")
            .with_declared_retry(2, "declared exit code retry")
            .with_id("p");
        assert!(product.retry.eligible);
        assert_eq!(product.retry.max_attempts, 2);
        assert!(product.retryable);
        let clamped = StageError::new("test.assertion_failed", Phase::Execute, "x")
            .with_declared_retry(9, "bounded");
        assert_eq!(clamped.retry.max_attempts, 2);
        let env_error = StageError::new("session.not_up", Phase::Preflight, "no session")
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
        let error = StageError::new(
            "capability.sip_posture_mismatch",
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
            .step(RemediationStep::command("check", &["csrutil", "status"]))
            .step(RemediationStep::human(
                "sip",
                "From recoveryOS run `csrutil enable --without fs`, then reboot.",
            ))
            .step(
                RemediationStep::stage_command("retry", &["stage", "plan", "--mode", "bare"])
                    .with_after("sip"),
            )
            .do_not("run csrutil through Stage")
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
        assert_eq!(value["errors"][0]["code"], "capability.sip_posture_mismatch");
        assert_eq!(value["errors"][0]["class"], "capability_failure");
        assert_eq!(value["errors"][0]["retry"]["eligible"], false);
        assert_eq!(value["errors"][0]["remediation"]["agent_action"], "escalate_human");
        assert_eq!(value["cleanup"]["status"], "not_required");
        assert_eq!(value["partial_state"]["present"], false);
        assert_eq!(value["evidence"]["redacted"], true);
        assert!(value.get("result").is_none());

        let refused = ErrorEnvelope::failure(
            RunContext::new("run-2", "stage.up"),
            vec![StageError::new("policy.shadow_disabled", Phase::Preflight, "off")],
            CleanupReport::not_required(),
            PartialState::none(),
        );
        assert_eq!(refused.error_code.as_deref(), Some("refused"));
        assert_eq!(refused.exit_code(), 97);
    }

    #[test]
    fn success_envelope_is_never_ok_with_failed_or_unverified_cleanup() {
        let failed = CleanupReport::failed(
            vec![CleanupStep::failed(
                "logout",
                "cleanup.logout_failed",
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
        let envelope = ErrorEnvelope::success(
            RunContext::new("run-2", "stage.test"),
            json!({}),
            unprobed,
        );
        assert!(!envelope.ok);
        assert_eq!(envelope.exit_code(), 70);
    }

    #[test]
    fn remediation_validation_forbids_shell_strings_and_mutating_commands() {
        let mut step = RemediationStep::command("x", &["csrutil", "status"]);
        assert!(step.validate().is_ok());
        step.mutates = Some(true);
        assert!(step.validate().is_err());
        let mut shell = RemediationStep::command("s", &["sh", "-c", "rm -rf x"]);
        shell.instruction = Some(String::from("rm -rf x"));
        assert!(shell.validate().is_err());
        let human = RemediationStep::human("h", "Run `csrutil enable --without fs` from Recovery.");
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
        assert_eq!(refused.code, "policy.lease_conflict");
        assert_eq!(refused.class, ErrorClass::PolicyRefusal);
        let protected = from_legacy_error(&crate::Error::Refused(vec![String::from(
            "protected label com.apple.SystemUIServer.agent",
        )]));
        assert_eq!(protected.code, "policy.protected_label");
        let timeout = from_legacy_error(&crate::Error::Timeout(String::from("slow")));
        assert_eq!(timeout.code, "timeout.operation");
        let io = from_legacy_error(&crate::Error::Io(std::io::Error::new(
            std::io::ErrorKind::Other,
            "disk",
        )));
        assert_eq!(io.class, ErrorClass::EnvironmentFailure);
    }

    #[test]
    fn envelope_json_roundtrips_and_shared_shape_works_for_cli_rpc_and_mcp() {
        let envelope = ErrorEnvelope::failure(
            RunContext::new("run-1", "stage.plan"),
            vec![StageError::new("config.plan_stale", Phase::Plan, "lock stale")],
            CleanupReport::not_required(),
            PartialState::none(),
        );
        let value = envelope.to_json();
        let parsed: ErrorEnvelope = serde_json::from_value(value.clone()).expect("roundtrip");
        assert_eq!(parsed, envelope);
        // CLI --json, RPC error `error` payload and MCP structuredContent share this exact object.
        let rpc = json!({"id": "req-1", "protocol_version": 2, "ok": false, "error": value});
        let mcp = json!({"isError": true, "structuredContent": value});
        assert_eq!(rpc["error"]["errors"][0]["code"], "config.plan_stale");
        assert_eq!(
            mcp["structuredContent"]["errors"][0]["code"],
            "config.plan_stale"
        );
    }
}
