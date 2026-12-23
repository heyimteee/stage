use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use stage_core::error::{ErrorEnvelope, StageError};
use stage_core::evidence_v2::RunResult;
use stage_engine::engine::RunOutcome;
use stage_engine::platform::Clock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunMeta {
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_run_id: Option<String>,
    pub operation: String,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default)]
    pub modes: Vec<String>,
    pub owner: String,
    pub started_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub selection: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FinishedRun {
    pub envelope: ErrorEnvelope,
    pub status: String,
    pub result: Option<String>,
    pub rc: Option<i32>,
    pub cleanup_status: Option<String>,
    pub cleanup_verified: Option<bool>,
    pub bundle_id: Option<String>,
    pub matrix: Option<Value>,
}

pub struct RunState {
    pub finished: bool,
    pub finished_run: Option<FinishedRun>,
}

pub struct RunHandle {
    pub meta: RunMeta,
    pub cancel: Arc<AtomicBool>,
    pub timed_out: Arc<AtomicBool>,
    pub event_seq: AtomicU64,
    deadline_unix_ms: Option<u64>,
    clock: Arc<dyn Clock>,
    state: Mutex<RunState>,
    cond: Condvar,
}

impl RunHandle {
    pub fn new(meta: RunMeta, deadline_unix_ms: Option<u64>, clock: Arc<dyn Clock>) -> Self {
        Self {
            meta,
            cancel: Arc::new(AtomicBool::new(false)),
            timed_out: Arc::new(AtomicBool::new(false)),
            event_seq: AtomicU64::new(0),
            deadline_unix_ms,
            clock,
            state: Mutex::new(RunState {
                finished: false,
                finished_run: None,
            }),
            cond: Condvar::new(),
        }
    }

    pub fn set_event_seq(&self, seq: u64) {
        self.event_seq.store(seq, Ordering::SeqCst);
    }

    pub fn should_cancel(&self) -> bool {
        if self.cancel.load(Ordering::SeqCst) {
            return true;
        }
        if let Some(deadline) = self.deadline_unix_ms {
            if self.clock.now_unix_ms() >= deadline {
                self.timed_out.store(true, Ordering::SeqCst);
                return true;
            }
        }
        false
    }

    pub fn finish(&self, finished: FinishedRun) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.finished {
            return;
        }
        state.finished = true;
        state.finished_run = Some(finished);
        self.cond.notify_all();
    }

    pub fn is_finished(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.finished
    }

    pub fn snapshot(&self) -> Option<FinishedRun> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.finished_run.clone()
    }

    pub fn wait_timeout(&self, timeout_ms: u64) -> Option<FinishedRun> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(finished) = state.finished_run.clone() {
                return Some(finished);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next, _) = self
                .cond
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
    }
}

pub fn finished_from_outcome(
    mut outcome: RunOutcome,
    operation: &str,
    timed_out: bool,
) -> FinishedRun {
    let result_label = outcome.verdict.result.as_str().to_owned();
    let rc = outcome.verdict.rc;
    let cleanup_status = Some(outcome.cleanup.status.as_str().to_owned());
    let cleanup_verified = Some(outcome.cleanup.effective_verified());
    let bundle_id = Some(outcome.run_id.clone());
    outcome.envelope.operation = operation.to_owned();
    if timed_out {
        outcome.envelope = timeout_envelope(&outcome);
        return FinishedRun {
            envelope: outcome.envelope,
            status: String::from("timeout"),
            result: Some(String::from("timeout")),
            rc: Some(98),
            cleanup_status,
            cleanup_verified,
            bundle_id,
            matrix: None,
        };
    }
    let status = if outcome.envelope.ok {
        String::from("completed")
    } else if outcome.verdict.result == RunResult::Cancelled {
        String::from("cancelled")
    } else if outcome.cleanup.status == stage_core::error::CleanupStatus::Failed {
        String::from("cleanup_failed")
    } else {
        String::from("failed")
    };
    FinishedRun {
        envelope: outcome.envelope,
        status,
        result: Some(result_label),
        rc: Some(rc),
        cleanup_status,
        cleanup_verified,
        bundle_id,
        matrix: None,
    }
}

fn timeout_envelope(outcome: &RunOutcome) -> ErrorEnvelope {
    let mut error = stage_core::error::StageError::new(
        stage_core::error::ErrorCode::TimeoutTest,
        stage_core::error::Phase::Execute,
        "run exceeded its deadline and was cancelled with cleanup verified",
    );
    error.details = serde_json::json!({
        "run_id": outcome.run_id,
        "mode": outcome.mode,
        "work_result": outcome.verdict.result,
    });
    ErrorEnvelope::failure_with(
        stage_core::error::RunContext::new(&outcome.run_id, "tests.run")
            .with_mode(Some(outcome.mode.to_string())),
        vec![error],
        outcome.cleanup.clone(),
        outcome.partial_state.clone(),
        outcome.verdict.warnings.clone(),
        outcome.envelope.evidence.clone(),
        outcome.envelope.result.clone(),
    )
}

pub fn finished_from_error(
    run_id: &str,
    operation: &str,
    stage: &str,
    mode: Option<String>,
    error: StageError,
) -> FinishedRun {
    let partial = if error.class == stage_core::error::ErrorClass::CleanupFailure {
        stage_core::error::PartialState::present(
            "cleanup or recovery failed; recover before starting new work",
            vec![String::from("stage.up"), String::from("stage.test")],
        )
    } else {
        stage_core::error::PartialState::none()
    };
    let cleanup = if error.class == stage_core::error::ErrorClass::CleanupFailure {
        stage_core::error::CleanupReport::failed(
            Vec::new(),
            stage_core::error::ResidualState::default(),
        )
    } else {
        stage_core::error::CleanupReport::not_required()
    };
    let mut ctx = stage_core::error::RunContext::new(run_id, operation);
    ctx.mode = mode;
    let envelope = ErrorEnvelope::failure(ctx, vec![error], cleanup, partial);
    let _ = stage;
    FinishedRun {
        envelope,
        status: String::from("failed"),
        result: Some(String::from("error")),
        rc: Some(1),
        cleanup_status: None,
        cleanup_verified: None,
        bundle_id: None,
        matrix: None,
    }
}
