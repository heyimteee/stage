//! Per-operation context: cooperative cancellation and a monotonic deadline (contract §1.7).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use stage_core::error::{ErrorCode, Phase, StageError};

use crate::held::HeldScope;

/// Shared between the executor running an op and the connection reader that may cancel it.
pub struct OpCtx {
    id: String,
    held: HeldScope,
    cancelled: AtomicBool,
    parked: Mutex<()>,
    wake: Condvar,
    timeout: Duration,
    deadline: Mutex<Option<Instant>>,
}

impl OpCtx {
    pub fn new(id: &str, timeout: Duration, held: HeldScope) -> Self {
        Self {
            id: id.to_owned(),
            held,
            cancelled: AtomicBool::new(false),
            parked: Mutex::new(()),
            wake: Condvar::new(),
            timeout,
            deadline: Mutex::new(None),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn held(&self) -> &HeldScope {
        &self.held
    }

    /// Start the deadline clock when the op begins executing (queue time does not count).
    pub fn start(&self) -> Result<(), StageError> {
        let mut deadline = self.deadline.lock().map_err(|_| poisoned())?;
        *deadline = Some(Instant::now() + self.timeout);
        Ok(())
    }

    fn deadline(&self) -> Result<Option<Instant>, StageError> {
        Ok(*self.deadline.lock().map_err(|_| poisoned())?)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.wake.notify_all();
    }

    /// A cancellation point: every backend call boundary and every poll calls this.
    pub fn check(&self) -> Result<(), StageError> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(StageError::new(
                ErrorCode::CancelRequested,
                Phase::Execute,
                "the operation was cancelled",
            ));
        }
        if self
            .deadline()?
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(StageError::new(
                ErrorCode::TimeoutOperation,
                Phase::Execute,
                "the operation deadline passed",
            ));
        }
        Ok(())
    }

    /// Wait up to `step` (never past the deadline); returns early when cancelled.
    pub fn park(&self, step: Duration) {
        let remaining = match self.deadline() {
            Ok(Some(deadline)) => deadline.saturating_duration_since(Instant::now()),
            _ => step,
        };
        let guard = self
            .parked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        drop(self.wake.wait_timeout(guard, step.min(remaining)));
    }
}

fn poisoned() -> StageError {
    StageError::new(
        ErrorCode::HarnessInvariantViolation,
        Phase::Execute,
        "operation context lock poisoned",
    )
}
