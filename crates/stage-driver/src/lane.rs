//! The run-wide FIFO lane that serializes ops which mutate session state (contract §1.5).

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use stage_core::error::StageError;

use crate::agent::invariant;
use crate::limits;
use crate::op::OpCtx;

#[derive(Default)]
struct LaneState {
    next_ticket: u64,
    waiting: VecDeque<u64>,
}

#[derive(Default)]
pub struct Lane {
    state: Mutex<LaneState>,
    changed: Condvar,
}

/// Holding it means this op is the one mutation in flight.
pub struct LaneGuard<'a> {
    lane: &'a Lane,
}

impl Lane {
    /// Wait for this op's turn. A cancel or deadline while waiting leaves the line.
    pub fn enter(&self, ctx: &OpCtx) -> Result<LaneGuard<'_>, StageError> {
        let poisoned = || invariant("mutation lane lock poisoned");
        let mut state = self.state.lock().map_err(|_| poisoned())?;
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        state.waiting.push_back(ticket);
        while state.waiting.front() != Some(&ticket) {
            if let Err(error) = ctx.check() {
                state.waiting.retain(|waiting| *waiting != ticket);
                self.changed.notify_all();
                return Err(error);
            }
            // Cancellation does not signal this condvar, so re-check on the poll step.
            state = self
                .changed
                .wait_timeout(state, Duration::from_millis(limits::MIN_POLL_MS))
                .map_err(|_| poisoned())?
                .0;
        }
        Ok(LaneGuard { lane: self })
    }
}

impl Drop for LaneGuard<'_> {
    fn drop(&mut self) {
        let mut state = self
            .lane
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.waiting.pop_front();
        drop(state);
        self.lane.changed.notify_all();
    }
}
