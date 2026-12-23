use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::store;

const LEDGER_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRecord {
    schema_version: u32,
    key: String,
    operation: String,
    peer_uid: u32,
    params_hash: String,
    completed_at_unix: u64,
    response: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedLedger {
    schema_version: u32,
    records: BTreeMap<String, StoredRecord>,
}

impl Default for PersistedLedger {
    fn default() -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            records: BTreeMap::new(),
        }
    }
}

enum Entry {
    InFlight { params_hash: String },
    Done(StoredRecord),
}

struct Ledger {
    entries: BTreeMap<String, Entry>,
}

pub struct IdempotencyToken {
    pub scope_key: String,
    pub params_hash: String,
}

pub enum IdempotencyStart {
    Execute(IdempotencyToken),
    Replay(Value),
}

#[derive(Clone)]
pub struct IdempotencyStore {
    path: PathBuf,
    max_records: usize,
    ttl_secs: u64,
    inner: Arc<(Mutex<Ledger>, Condvar)>,
}

fn conflict_error(
    key: &str,
    operation: &str,
    existing_hash: &str,
    params_hash: &str,
) -> StageError {
    let mut error = StageError::new(
        ErrorCode::DaemonIdempotencyConflict,
        Phase::Preflight,
        format!(
            "idempotency key '{key}' for operation '{operation}' was already used with different parameters"
        ),
    );
    error.details = serde_json::json!({
        "key": key,
        "operation": operation,
        "existing_params_hash": existing_hash,
        "params_hash": params_hash,
    });
    error
}

fn scope_key(peer_uid: u32, operation: &str, key: &str) -> String {
    format!("{peer_uid}:{operation}:{key}")
}

fn io_error(context: &str, error: impl std::fmt::Display) -> StageError {
    StageError::new(
        ErrorCode::HostIoError,
        Phase::Preflight,
        format!("{context}: {error}"),
    )
}

impl IdempotencyStore {
    pub fn open(
        path: impl Into<PathBuf>,
        max_records: usize,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<Self, StageError> {
        let path = path.into();
        let mut persisted = load_ledger(&path)?;
        prune_expired(&mut persisted.records, now_unix, ttl_secs, max_records);
        let mut entries = BTreeMap::new();
        for (key, record) in persisted.records {
            entries.insert(key, Entry::Done(record));
        }
        Ok(Self {
            path,
            max_records,
            ttl_secs,
            inner: Arc::new((Mutex::new(Ledger { entries }), Condvar::new())),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.inner
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn begin(
        &self,
        peer_uid: u32,
        operation: &str,
        key: &str,
        params_hash: &str,
        now_unix: u64,
    ) -> Result<IdempotencyStart, StageError> {
        let composite = scope_key(peer_uid, operation, key);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut ledger = self.lock();
        loop {
            match ledger.entries.get(&composite) {
                Some(Entry::InFlight {
                    params_hash: existing,
                }) => {
                    if existing != params_hash {
                        return Err(conflict_error(key, operation, existing, params_hash));
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        let mut error = StageError::new(
                            ErrorCode::DaemonBusy,
                            Phase::Preflight,
                            format!("idempotency key '{key}' is still in flight"),
                        );
                        error.details = serde_json::json!({
                            "key": key,
                            "operation": operation,
                            "retryable": true,
                        });
                        return Err(error);
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let (next, _) = self
                        .inner
                        .1
                        .wait_timeout(ledger, remaining)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    ledger = next;
                }
                Some(Entry::Done(record)) => {
                    if record.params_hash != params_hash {
                        return Err(conflict_error(
                            key,
                            operation,
                            &record.params_hash,
                            params_hash,
                        ));
                    }
                    let expired = now_unix > record.completed_at_unix
                        && now_unix.saturating_sub(record.completed_at_unix) > self.ttl_secs;
                    if expired {
                        ledger.entries.remove(&composite);
                        continue;
                    }
                    return Ok(IdempotencyStart::Replay(record.response.clone()));
                }
                None => {
                    ledger.entries.insert(
                        composite.clone(),
                        Entry::InFlight {
                            params_hash: params_hash.to_owned(),
                        },
                    );
                    return Ok(IdempotencyStart::Execute(IdempotencyToken {
                        scope_key: composite,
                        params_hash: params_hash.to_owned(),
                    }));
                }
            }
        }
    }

    pub fn finish(
        &self,
        token: &IdempotencyToken,
        operation: &str,
        peer_uid: u32,
        key: &str,
        response: Value,
        now_unix: u64,
    ) -> Result<(), StageError> {
        let record = StoredRecord {
            schema_version: LEDGER_SCHEMA_VERSION,
            key: key.to_owned(),
            operation: operation.to_owned(),
            peer_uid,
            params_hash: token.params_hash.clone(),
            completed_at_unix: now_unix,
            response,
        };
        let snapshot = {
            let mut ledger = self.lock();
            ledger
                .entries
                .insert(token.scope_key.clone(), Entry::Done(record));
            let mut records = BTreeMap::new();
            for (scope, entry) in &ledger.entries {
                if let Entry::Done(record) = entry {
                    records.insert(scope.clone(), record.clone());
                }
            }
            prune_expired(&mut records, now_unix, self.ttl_secs, self.max_records);
            for removed in records
                .keys()
                .filter(|scope| !ledger.entries.contains_key(*scope))
                .cloned()
                .collect::<Vec<_>>()
            {
                ledger.entries.remove(&removed);
            }
            PersistedLedger {
                schema_version: LEDGER_SCHEMA_VERSION,
                records,
            }
        };
        let mut text = serde_json::to_string_pretty(&snapshot)
            .map_err(|error| io_error("serialize idempotency ledger", error))?;
        text.push('\n');
        let result = store::write_atomic(&self.path, text.as_bytes(), 0o600);
        self.inner.1.notify_all();
        result
    }

    pub fn abort(&self, token: &IdempotencyToken) {
        let mut ledger = self.lock();
        ledger.entries.remove(&token.scope_key);
        self.inner.1.notify_all();
    }
}

fn prune_expired(
    records: &mut BTreeMap<String, StoredRecord>,
    now_unix: u64,
    ttl_secs: u64,
    max_records: usize,
) {
    records.retain(|_, record| {
        !(now_unix > record.completed_at_unix
            && now_unix.saturating_sub(record.completed_at_unix) > ttl_secs)
    });
    if records.len() > max_records {
        let mut ordered: Vec<(u64, String)> = records
            .iter()
            .map(|(scope, record)| (record.completed_at_unix, scope.clone()))
            .collect();
        ordered.sort();
        let drop_count = records.len().saturating_sub(max_records);
        for (_, scope) in ordered.into_iter().take(drop_count) {
            records.remove(&scope);
        }
    }
}

fn load_ledger(path: &Path) -> Result<PersistedLedger, StageError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PersistedLedger::default())
        }
        Err(error) => return Err(io_error("read idempotency ledger", error)),
    };
    if text.trim().is_empty() {
        return Ok(PersistedLedger::default());
    }
    let ledger: PersistedLedger =
        serde_json::from_str(&text).map_err(|error| io_error("parse idempotency ledger", error))?;
    if ledger.schema_version != LEDGER_SCHEMA_VERSION {
        return Err(io_error(
            "idempotency ledger schema",
            format!("unsupported schema {}", ledger.schema_version),
        ));
    }
    Ok(ledger)
}
