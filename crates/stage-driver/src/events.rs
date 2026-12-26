//! The run-wide event ring behind `events.poll` (contract §1.4, §1.5).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use stage_core::error::{ErrorCode, Phase, StageError};

use crate::limits;

/// The v1 event kinds; backends and the core cannot invent others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    AppLaunching,
    AppRunning,
    AppNotResponding,
    AppExited,
    AppCrashed,
    AppTerminated,
    DisplayChanged,
    PermissionPromptSeen,
    ViewerCaptureBroken,
    SessionTainted,
    InputReleased,
    EventsGap,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppLaunching => "app.launching",
            Self::AppRunning => "app.running",
            Self::AppNotResponding => "app.not_responding",
            Self::AppExited => "app.exited",
            Self::AppCrashed => "app.crashed",
            Self::AppTerminated => "app.terminated",
            Self::DisplayChanged => "display.changed",
            Self::PermissionPromptSeen => "permission.prompt_seen",
            Self::ViewerCaptureBroken => "viewer.capture_broken",
            Self::SessionTainted => "session.tainted",
            Self::InputReleased => "input.released",
            Self::EventsGap => "events.gap",
        }
    }
}

struct StoredEvent {
    seq: u64,
    mono_ms: u64,
    unix_ms: u64,
    kind: EventKind,
    op_id: Option<String>,
    data: Value,
}

#[derive(Default)]
struct RingState {
    last_seq: u64,
    events: VecDeque<StoredEvent>,
}

/// Bounded ring; overflow drops the oldest and a later poll reports the hole as `events.gap`.
pub struct EventRing {
    started: Instant,
    state: Mutex<RingState>,
}

/// What a poll returned: events in order and the cursor for the next poll.
pub struct Polled {
    pub events: Vec<Value>,
    pub next_after_seq: u64,
}

fn exhausted() -> StageError {
    StageError::new(
        ErrorCode::HarnessInvariantViolation,
        Phase::Execute,
        "driver event sequence numbers are exhausted",
    )
}

fn poisoned() -> StageError {
    StageError::new(
        ErrorCode::HarnessInvariantViolation,
        Phase::Execute,
        "driver event ring lock poisoned",
    )
}

impl EventRing {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            state: Mutex::new(RingState::default()),
        })
    }

    pub fn emit(
        &self,
        kind: EventKind,
        op_id: Option<&str>,
        data: Value,
    ) -> Result<u64, StageError> {
        let mono_ms = u64::try_from(self.started.elapsed().as_millis()).map_err(|_| poisoned())?;
        let unix_ms = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| poisoned())?
                .as_millis(),
        )
        .map_err(|_| poisoned())?;
        let mut state = self.state.lock().map_err(|_| poisoned())?;
        let seq = state.last_seq.checked_add(1).ok_or_else(exhausted)?;
        state.last_seq = seq;
        if state.events.len() >= limits::EVENT_RING_CAPACITY {
            state.events.pop_front();
        }
        state.events.push_back(StoredEvent {
            seq,
            mono_ms,
            unix_ms,
            kind,
            op_id: op_id.map(str::to_owned),
            data,
        });
        Ok(seq)
    }

    /// Events with `seq > after_seq`, at most `max`. A poll that starts below the retained floor
    /// gets one `events.gap {from,to}` first; its `seq` is the last dropped one.
    pub fn poll(&self, after_seq: u64, max: usize) -> Result<Polled, StageError> {
        let state = self.state.lock().map_err(|_| poisoned())?;
        let mut events = Vec::new();
        let mut next = after_seq;
        // No seq can follow the largest one, so there is nothing to return.
        let Some(first_wanted) = after_seq.checked_add(1) else {
            return Ok(Polled {
                events,
                next_after_seq: after_seq,
            });
        };
        let floor = match state.events.front() {
            Some(event) => event.seq,
            None => state.last_seq.checked_add(1).ok_or_else(exhausted)?,
        };
        if first_wanted < floor && max > 0 {
            let (from, to) = (first_wanted, floor - 1);
            // The dropped events' times are unknown, so they are null, never 0.
            events.push(json!({
                "seq": to, "ts_mono_ms": null, "ts_unix_ms": null,
                "kind": EventKind::EventsGap.as_str(), "op_id": null,
                "data": {"from": from, "to": to},
            }));
            next = to;
        }
        let from_seq = next;
        for event in state.events.iter().filter(|e| e.seq > from_seq) {
            if events.len() >= max {
                break;
            }
            events.push(json!({
                "seq": event.seq, "ts_mono_ms": event.mono_ms, "ts_unix_ms": event.unix_ms,
                "kind": event.kind.as_str(), "op_id": event.op_id, "data": event.data,
            }));
            next = event.seq;
        }
        Ok(Polled {
            events,
            next_after_seq: next,
        })
    }
}

/// The handle a backend uses to emit events.
#[derive(Clone)]
pub struct EventSink(Arc<EventRing>);

impl EventSink {
    pub fn new(ring: Arc<EventRing>) -> Self {
        Self(ring)
    }

    pub fn emit(
        &self,
        kind: EventKind,
        op_id: Option<&str>,
        data: Value,
    ) -> Result<u64, StageError> {
        self.0.emit(kind, op_id, data)
    }
}
