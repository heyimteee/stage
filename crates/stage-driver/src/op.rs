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
    run_deadline: Instant,
    deadline: Mutex<Option<Instant>>,
}

impl OpCtx {
    pub fn new(id: &str, timeout: Duration, held: HeldScope, run_deadline: Instant) -> Self {
        Self {
            id: id.to_owned(),
            held,
            cancelled: AtomicBool::new(false),
            parked: Mutex::new(()),
            wake: Condvar::new(),
            timeout,
            run_deadline,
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
        // min(requested, remaining test deadline); an unrepresentable sum is the test deadline.
        let own = Instant::now().checked_add(self.timeout);
        *deadline = Some(own.map_or(self.run_deadline, |own| own.min(self.run_deadline)));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::held::HeldRegistry;

    #[test]
    fn an_unrepresentable_timeout_is_bounded_by_the_run_deadline_and_never_panics() {
        let scope = HeldScope::new(HeldRegistry::new(), 1, "x");
        let run_deadline = Instant::now() + Duration::from_secs(3600);
        let ctx = OpCtx::new("x", Duration::MAX, scope, run_deadline);
        ctx.start().unwrap();
        ctx.check().unwrap();
        let past = OpCtx::new(
            "y",
            Duration::from_secs(60),
            HeldScope::new(HeldRegistry::new(), 2, "y"),
            Instant::now(),
        );
        past.start().unwrap();
        assert_eq!(past.check().unwrap_err().code, ErrorCode::TimeoutOperation);
    }
}
