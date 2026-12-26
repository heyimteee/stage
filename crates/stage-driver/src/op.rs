//! Per-operation context: cooperative cancellation and a monotonic deadline (contract §1.7).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use stage_core::error::{ErrorCode, Phase, StageError};

/// Shared between the executor running an op and the connection reader that may cancel it.
pub struct OpCtx {
    cancelled: AtomicBool,
    parked: Mutex<()>,
    wake: Condvar,
    deadline: Instant,
}

impl OpCtx {
    pub fn new(timeout: Duration) -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            parked: Mutex::new(()),
            wake: Condvar::new(),
            deadline: Instant::now() + timeout,
        }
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
        if Instant::now() >= self.deadline {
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
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if let Ok(guard) = self.parked.lock() {
            drop(self.wake.wait_timeout(guard, step.min(remaining)));
        }
    }
}
