//! Held state (a pressed button, a held key) per connection, so a vanished client cannot leave
//! input stuck (contract §6).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use stage_core::error::{ErrorCode, Phase, StageError};

use crate::backend::Held;

#[derive(Default)]
pub struct HeldRegistry {
    by_conn: Mutex<BTreeMap<u64, Vec<(String, Held)>>>,
}

fn poisoned() -> StageError {
    StageError::new(
        ErrorCode::HarnessInvariantViolation,
        Phase::Execute,
        "driver held-state lock poisoned",
    )
}

impl HeldRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Remove and return everything `conn_id` still holds.
    pub fn take_conn(&self, conn_id: u64) -> Result<Vec<Held>, StageError> {
        let removed = self
            .by_conn
            .lock()
            .map_err(|_| poisoned())?
            .remove(&conn_id);
        // A connection that never held anything has no entry: that is "nothing held", observed.
        match removed {
            Some(items) => Ok(items.into_iter().map(|(_, held)| held).collect()),
            None => Ok(Vec::new()),
        }
    }

    /// Remove and return what one op of `conn_id` holds (it was cancelled or timed out).
    pub fn take_op(&self, conn_id: u64, op_id: &str) -> Result<Vec<Held>, StageError> {
        let mut map = self.by_conn.lock().map_err(|_| poisoned())?;
        let Some(items) = map.get_mut(&conn_id) else {
            return Ok(Vec::new());
        };
        let (mine, rest): (Vec<_>, Vec<_>) = items.drain(..).partition(|(op, _)| op == op_id);
        *items = rest;
        Ok(mine.into_iter().map(|(_, held)| held).collect())
    }
}

/// An op's view of its connection's held state.
#[derive(Clone)]
pub struct HeldScope {
    registry: Arc<HeldRegistry>,
    conn_id: u64,
    op_id: String,
}

impl HeldScope {
    pub fn new(registry: Arc<HeldRegistry>, conn_id: u64, op_id: &str) -> Self {
        Self {
            registry,
            conn_id,
            op_id: op_id.to_owned(),
        }
    }

    pub fn hold(&self, kind: &str, key: &str) -> Result<(), StageError> {
        let mut map = self.registry.by_conn.lock().map_err(|_| poisoned())?;
        map.entry(self.conn_id).or_default().push((
            self.op_id.clone(),
            Held {
                kind: kind.to_owned(),
                key: key.to_owned(),
            },
        ));
        Ok(())
    }

    pub fn unhold(&self, kind: &str, key: &str) -> Result<(), StageError> {
        let mut map = self.registry.by_conn.lock().map_err(|_| poisoned())?;
        if let Some(items) = map.get_mut(&self.conn_id) {
            items.retain(|(_, held)| !(held.kind == kind && held.key == key));
        }
        Ok(())
    }
}
