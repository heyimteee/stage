use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::helper::{plan_helper_op_with_console, ConsoleIdentity, HelperOp};
use stage_engine::platform::{
    Clock, HelperClient, HelperOperation, HelperRequest, HelperResult, SystemClock,
};

use crate::process::ProcessRunner;

/// Shell-free client for the allowlisted `stage-helper` binary. The helper independently
/// re-validates the plan, approvals and uid floor; this client only maps engine operations to
/// allowlisted helper subcommands and applies a bounded timeout.
pub struct MacHelperClient {
    runner: Arc<dyn ProcessRunner>,
    binary: PathBuf,
    account: String,
    uid: u32,
    console: Option<ConsoleIdentity>,
    timeout_ms: u64,
    approvals_file: Option<PathBuf>,
    approval_id: Option<String>,
}

impl std::fmt::Debug for MacHelperClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MacHelperClient")
            .field("binary", &self.binary)
            .field("account", &self.account)
            .field("uid", &self.uid)
            .finish_non_exhaustive()
    }
}

impl MacHelperClient {
    pub fn new(
        runner: Arc<dyn ProcessRunner>,
        binary: PathBuf,
        account: String,
        uid: u32,
        console: Option<ConsoleIdentity>,
        timeout_ms: u64,
    ) -> Self {
        Self {
            runner,
            binary,
            account,
            uid,
            console,
            timeout_ms,
            approvals_file: None,
            approval_id: None,
        }
    }

    pub fn with_approval(mut self, approvals_file: PathBuf, approval_id: String) -> Self {
        self.approvals_file = Some(approvals_file);
        self.approval_id = Some(approval_id);
        self
    }

    fn map_operation(&self, operation: HelperOperation) -> HelperOp {
        match operation {
            HelperOperation::SnapshotBaseline => HelperOp::SnapshotBaseline {
                account: self.account.clone(),
                uid: self.uid,
            },
            HelperOperation::RestoreBaseline => HelperOp::RestoreBaseline {
                account: self.account.clone(),
                uid: self.uid,
            },
            HelperOperation::VerifyBaseline => HelperOp::VerifyBaseline {
                account: self.account.clone(),
                uid: self.uid,
            },
        }
    }

    pub fn invoke_op(
        &self,
        operation: &HelperOp,
        phase: Phase,
    ) -> Result<HelperResult, StageError> {
        let plan = plan_helper_op_with_console(
            operation.clone(),
            None,
            SystemClock.now_unix(),
            self.console.as_ref(),
        )
        .map_err(|error| {
            let message = error.to_string();
            let code = if message.contains("console user") {
                ErrorCode::PolicyConsoleUserTarget
            } else if message.contains("protected") {
                ErrorCode::PolicyProtectedLabel
            } else {
                ErrorCode::PolicyHelperOpUnapproved
            };
            StageError::new(code, phase, message)
        })?;
        let mut argv: Vec<String> = plan.argv.clone();
        if let Some(first) = argv.first_mut() {
            *first = self.binary.to_string_lossy().into_owned();
        }
        let mut with_flags = vec![argv[0].clone()];
        if let (Some(file), Some(id)) = (&self.approvals_file, &self.approval_id) {
            with_flags.push(String::from("--approvals-file"));
            with_flags.push(file.to_string_lossy().into_owned());
            with_flags.push(String::from("--approval-id"));
            with_flags.push(id.clone());
        }
        with_flags.push(String::from("--execute"));
        with_flags.push(String::from("--json"));
        with_flags.extend(argv.into_iter().skip(1));
        let output = match self.runner.run(&with_flags, self.timeout_ms) {
            Ok(output) => output,
            Err(error) if error.code == ErrorCode::TimeoutOperation => {
                let mut timeout = StageError::new(
                    ErrorCode::TimeoutOperation,
                    phase,
                    format!("stage-helper timed out after {} ms", self.timeout_ms),
                );
                timeout.details = serde_json::json!({
                    "helper": "stage-helper",
                    "operation": operation_kind(operation),
                    "timeout_ms": self.timeout_ms,
                });
                return Err(timeout);
            }
            Err(error) if error.code == ErrorCode::HostCommandFailed => {
                return Err(StageError::new(
                    ErrorCode::HostHelperUnavailable,
                    phase,
                    format!("stage-helper unavailable: {}", error.message),
                ));
            }
            Err(error) => return Err(error),
        };
        let parsed = serde_json::from_str::<Value>(output.stdout.trim()).ok();
        if output.success {
            let detail = parsed
                .as_ref()
                .and_then(|value| value.get("summary"))
                .and_then(Value::as_str)
                .unwrap_or("helper operation completed")
                .to_owned();
            return Ok(HelperResult {
                operation: operation_for_result(operation),
                ok: true,
                detail,
            });
        }
        let message = parsed
            .as_ref()
            .and_then(|value| value.get("error"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if output.stderr.trim().is_empty() {
                    format!("stage-helper exited with {:?}", output.exit_code)
                } else {
                    output.stderr.trim().to_owned()
                }
            });
        let code = match output.exit_code {
            Some(97) if message.contains("console user") => ErrorCode::PolicyConsoleUserTarget,
            Some(97) if message.contains("protected") => ErrorCode::PolicyProtectedLabel,
            Some(97) => ErrorCode::PolicyHelperOpUnapproved,
            Some(98) => ErrorCode::TimeoutOperation,
            _ => ErrorCode::HostCommandFailed,
        };
        let mut error = StageError::new(code, phase, message.clone());
        error.details = serde_json::json!({
            "operation": operation_kind(operation),
            "exit_code": output.exit_code,
            "helper_message": message,
        });
        Err(error)
    }
}

impl HelperClient for MacHelperClient {
    fn invoke(&self, request: &HelperRequest) -> Result<HelperResult, StageError> {
        let operation = self.map_operation(request.operation);
        self.invoke_op(&operation, Phase::Restore)
    }
}

fn operation_kind(operation: &HelperOp) -> &'static str {
    match operation {
        HelperOp::CreateStageAccount { .. } => "create-account",
        HelperOp::RemoveStageAccount { .. } => "remove-account",
        HelperOp::SeedGoldenHome { .. } => "seed-golden-home",
        HelperOp::ResetHomeFromGolden { .. } => "reset-home-from-golden",
        HelperOp::VerifyStageAccount { .. } => "verify-account",
        HelperOp::VerifyGoldenHome { .. } => "verify-golden-home",
        HelperOp::SnapshotBaseline { .. } => "snapshot-baseline",
        HelperOp::RestoreBaseline { .. } => "restore-baseline",
        HelperOp::VerifyBaseline { .. } => "verify-baseline",
        HelperOp::LogoutStageSession { .. } => "logout-stage-session",
        HelperOp::ApplyFirewallRules { .. } => "apply-firewall-rules",
        HelperOp::SeedTccApproval { .. } => "seed-tcc-approval",
    }
}

fn operation_for_result(operation: &HelperOp) -> HelperOperation {
    match operation {
        HelperOp::SnapshotBaseline { .. } => HelperOperation::SnapshotBaseline,
        HelperOp::RestoreBaseline { .. } => HelperOperation::RestoreBaseline,
        _ => HelperOperation::VerifyBaseline,
    }
}

impl MacHelperClient {
    pub fn provision_account_op(&self) -> HelperOp {
        HelperOp::CreateStageAccount {
            account: self.account.clone(),
            uid: self.uid,
            full_name: String::from("Stage Test Account"),
            admin: false,
        }
    }
}
