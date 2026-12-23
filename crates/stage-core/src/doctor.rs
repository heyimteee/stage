use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{ErrorCode, Phase, Remediation, Severity, StageError};
use crate::mode::ModeId;

pub const DOCTOR_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    NotRun,
    NotChecked,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
            CheckStatus::NotRun => "not_run",
            CheckStatus::NotChecked => "not_checked",
        }
    }

    pub fn is_failure(self) -> bool {
        self == CheckStatus::Fail
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub category: String,
    pub status: CheckStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    pub duration_ms: u64,
}

impl DoctorCheck {
    fn base(id: &str, category: &str, status: CheckStatus, message: String) -> Self {
        Self {
            id: id.to_owned(),
            category: category.to_owned(),
            status,
            code: None,
            message,
            remediation: None,
            details: None,
            retryable: false,
            duration_ms: 0,
        }
    }

    pub fn pass(id: &str, category: &str, message: impl Into<String>) -> Self {
        Self::base(id, category, CheckStatus::Pass, message.into())
    }

    pub fn warn(
        id: &str,
        category: &str,
        code: Option<ErrorCode>,
        message: impl Into<String>,
        remediation: Option<Remediation>,
    ) -> Self {
        let mut check = Self::base(id, category, CheckStatus::Warn, message.into());
        check.code = code;
        check.remediation = remediation;
        check
    }

    pub fn warn_summary(
        id: &str,
        category: &str,
        code: Option<ErrorCode>,
        message: impl Into<String>,
        summary: Option<&str>,
    ) -> Self {
        let remediation = summary.map(|summary| {
            let code = code.unwrap_or(ErrorCode::HarnessInternalError);
            Remediation::for_code(code, summary)
        });
        Self::warn(id, category, code, message, remediation)
    }

    pub fn fail(
        id: &str,
        category: &str,
        code: ErrorCode,
        message: impl Into<String>,
        remediation: Remediation,
    ) -> Self {
        let mut check = Self::base(id, category, CheckStatus::Fail, message.into());
        check.code = Some(code);
        check.remediation = Some(remediation);
        check
    }

    pub fn fail_summary(
        id: &str,
        category: &str,
        code: ErrorCode,
        message: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        Self::fail(
            id,
            category,
            code,
            message,
            Remediation::for_code(code, summary),
        )
    }

    pub fn not_checked(id: &str, category: &str, message: impl Into<String>) -> Self {
        Self::base(id, category, CheckStatus::NotChecked, message.into())
    }

    pub fn not_run(id: &str, category: &str, message: impl Into<String>) -> Self {
        Self::base(id, category, CheckStatus::NotRun, message.into())
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeId>,
    pub offline: bool,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn new(offline: bool, mode: Option<ModeId>, mut checks: Vec<DoctorCheck>) -> Self {
        checks.sort_by(|a, b| a.id.cmp(&b.id));
        Self {
            schema_version: DOCTOR_SCHEMA_VERSION,
            kind: String::from("doctor"),
            mode,
            offline,
            checks,
        }
    }

    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    pub fn failures(&self) -> Vec<&DoctorCheck> {
        self.checks
            .iter()
            .filter(|check| check.status.is_failure())
            .collect()
    }

    pub fn warnings(&self) -> Vec<&DoctorCheck> {
        self.checks
            .iter()
            .filter(|check| check.status == CheckStatus::Warn && check.code.is_some())
            .collect()
    }

    pub fn failing_errors(&self, ts_unix_ms: u64) -> Vec<StageError> {
        self.failures()
            .into_iter()
            .enumerate()
            .map(|(index, check)| {
                let code = check.code.unwrap_or(ErrorCode::HarnessInternalError);
                let remediation = check
                    .remediation
                    .clone()
                    .unwrap_or_else(|| Remediation::for_code(code, check.message.clone()));
                let mut error = StageError::new(code, Phase::Report, check.message.clone())
                    .with_id(format!("e{}", index + 1))
                    .with_ts(ts_unix_ms)
                    .with_details(json!({"check": check.id, "category": check.category}))
                    .with_remediation(remediation);
                error.severity = if error.class == crate::error::ErrorClass::CleanupFailure {
                    Severity::Fatal
                } else {
                    Severity::Error
                };
                error
            })
            .collect()
    }

    pub fn warning_errors(&self, ts_unix_ms: u64) -> Vec<StageError> {
        self.warnings()
            .into_iter()
            .enumerate()
            .map(|(index, check)| {
                let code = check.code.unwrap_or(ErrorCode::HarnessInternalError);
                let remediation = check
                    .remediation
                    .clone()
                    .unwrap_or_else(|| Remediation::for_code(code, check.message.clone()));
                StageError::new(code, Phase::Preflight, check.message.clone())
                    .with_id(format!("w{}", index + 1))
                    .with_ts(ts_unix_ms)
                    .with_remediation(remediation)
                    .warning()
                    .with_details(json!({"check": check.id, "category": check.category}))
            })
            .collect()
    }

    pub fn exit_code(&self) -> u8 {
        let errors = self.failing_errors(0);
        if errors.is_empty() {
            return 0;
        }
        let mut sorted = errors;
        sorted.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        let primary = &sorted[0];
        if primary.code.exit() != 0 {
            return primary.code.exit();
        }
        primary.class.default_exit_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::RemediationStep;

    #[test]
    fn doctor_report_is_deterministic_sorted_and_exit_follows_highest_class() {
        let report = DoctorReport::new(
            true,
            None,
            vec![
                DoctorCheck::fail_summary(
                    "z.config",
                    "config",
                    ErrorCode::ConfigInvalidToml,
                    "bad config",
                    "fix config",
                ),
                DoctorCheck::fail_summary(
                    "a.cleanup",
                    "cleanup",
                    ErrorCode::CleanupIncomplete,
                    "pending cleanup",
                    "stage recover",
                ),
                DoctorCheck::warn(
                    "m.daemon",
                    "daemon",
                    Some(ErrorCode::DaemonUnavailable),
                    "daemon socket absent",
                    None,
                ),
                DoctorCheck::pass("b.schema", "contract", "ok"),
            ],
        );
        let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["a.cleanup", "b.schema", "m.daemon", "z.config"]);
        assert_eq!(report.exit_code(), 70);
        let value = report.to_value();
        assert_eq!(value["schema_version"], 2);
        assert_eq!(value["kind"], "doctor");
        assert_eq!(value["checks"][0]["status"], "fail");
        assert_eq!(value["checks"][2]["duration_ms"], 0);
        let warning_only = DoctorReport::new(
            true,
            None,
            vec![DoctorCheck::warn(
                "m.daemon",
                "daemon",
                Some(ErrorCode::DaemonUnavailable),
                "absent",
                None,
            )],
        );
        assert_eq!(warning_only.exit_code(), 0);
        assert!(warning_only.failing_errors(0).is_empty());
        let warning_errors = warning_only.warning_errors(0);
        assert_eq!(warning_errors[0].severity, Severity::Warning);
        assert!(!warning_errors[0].retryable);
        let remediation = Remediation::for_code(
            ErrorCode::CapabilityModeUnavailable,
            "probe host capabilities",
        )
        .step(RemediationStep::human("probe", "run the platform probe"));
        let capability = DoctorReport::new(
            true,
            Some(ModeId::Bare),
            vec![DoctorCheck::fail(
                "mode.bare",
                "mode",
                ErrorCode::CapabilityModeUnavailable,
                "mode unprobed",
                remediation.clone(),
            )],
        );
        assert_eq!(capability.exit_code(), 7);
        let errors = capability.failing_errors(0);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].class, crate::error::ErrorClass::CapabilityFailure);
        assert_eq!(errors[0].remediation, remediation);
        assert_eq!(
            errors[0].remediation.agent_action,
            crate::error::AgentAction::EscalateHuman
        );
        assert!(errors[0].remediation.human_required);
        let value = capability.to_value();
        assert_eq!(
            value["checks"][0]["remediation"]["agent_action"],
            "escalate_human"
        );
        assert_eq!(
            value["checks"][0]["remediation"]["steps"][0]["kind"],
            "human"
        );
    }
}
