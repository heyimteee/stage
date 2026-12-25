//! Shared protocol v2 operation registry, envelopes, limits and schema validation.
//!
//! CLI, RPC and MCP all consume these descriptors and envelopes so machines never parse prose.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

use crate::error::{ErrorCode, Phase, RunContext, StageError};

pub const PROTOCOL_VERSION: u64 = 2;
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u64 = 2;
pub const API_SCHEMA_VERSION: u32 = 1;

pub const DEFAULT_MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_PAGE_SIZE: usize = 200;
pub const DEFAULT_MAX_WAIT_MS: u64 = 30_000;
pub const DEFAULT_MAX_IN_FLIGHT_REQUESTS: usize = 8;
pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 4;
pub const DEFAULT_MAX_RUNS: usize = 6;
pub const DEFAULT_MAX_RUN_TIMEOUT_MS: u64 = 6 * 60 * 60 * 1000;
pub const DEFAULT_MAX_INPUT_OPS_PER_SEC: u32 = 20;
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 15_000;
pub const DEFAULT_SUBSCRIBER_QUEUE_FRAMES: usize = 64;
pub const DEFAULT_SUBSCRIBER_WRITE_STALL_MS: u64 = 5_000;
pub const MAX_SUBSCRIBER_WRITE_STALL_MS: u64 = 30_000;
pub const DEFAULT_IDEMPOTENCY_TTL_SECS: u64 = 24 * 60 * 60;
pub const DEFAULT_MAX_IDEMPOTENCY_RECORDS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: usize,
    #[serde(default = "default_max_page_size")]
    pub max_page_size: usize,
    #[serde(default = "default_max_wait_ms")]
    pub max_wait_ms: u64,
    #[serde(default = "default_max_in_flight_requests")]
    pub max_in_flight_requests: usize,
    #[serde(default = "default_max_subscriptions")]
    pub max_subscriptions: usize,
    #[serde(default = "default_max_runs")]
    pub max_runs: usize,
    #[serde(default = "default_max_run_timeout_ms")]
    pub max_run_timeout_ms: u64,
    #[serde(default = "default_max_input_ops_per_sec")]
    pub max_input_ops_per_sec: u32,
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    #[serde(default = "default_subscriber_queue_frames")]
    pub subscriber_queue_frames: usize,
    #[serde(default = "default_subscriber_write_stall_ms")]
    pub subscriber_write_stall_ms: u64,
    #[serde(default = "default_idempotency_ttl_secs")]
    pub idempotency_ttl_secs: u64,
    #[serde(default = "default_max_idempotency_records")]
    pub max_idempotency_records: usize,
}

fn default_max_request_bytes() -> usize {
    DEFAULT_MAX_REQUEST_BYTES
}
fn default_max_page_size() -> usize {
    DEFAULT_MAX_PAGE_SIZE
}
fn default_max_wait_ms() -> u64 {
    DEFAULT_MAX_WAIT_MS
}
fn default_max_in_flight_requests() -> usize {
    DEFAULT_MAX_IN_FLIGHT_REQUESTS
}
fn default_max_subscriptions() -> usize {
    DEFAULT_MAX_SUBSCRIPTIONS
}
fn default_max_runs() -> usize {
    DEFAULT_MAX_RUNS
}
fn default_max_run_timeout_ms() -> u64 {
    DEFAULT_MAX_RUN_TIMEOUT_MS
}
fn default_max_input_ops_per_sec() -> u32 {
    DEFAULT_MAX_INPUT_OPS_PER_SEC
}
fn default_heartbeat_interval_ms() -> u64 {
    DEFAULT_HEARTBEAT_INTERVAL_MS
}
fn default_subscriber_queue_frames() -> usize {
    DEFAULT_SUBSCRIBER_QUEUE_FRAMES
}
fn default_subscriber_write_stall_ms() -> u64 {
    DEFAULT_SUBSCRIBER_WRITE_STALL_MS
}
fn default_idempotency_ttl_secs() -> u64 {
    DEFAULT_IDEMPOTENCY_TTL_SECS
}
fn default_max_idempotency_records() -> usize {
    DEFAULT_MAX_IDEMPOTENCY_RECORDS
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_page_size: DEFAULT_MAX_PAGE_SIZE,
            max_wait_ms: DEFAULT_MAX_WAIT_MS,
            max_in_flight_requests: DEFAULT_MAX_IN_FLIGHT_REQUESTS,
            max_subscriptions: DEFAULT_MAX_SUBSCRIPTIONS,
            max_runs: DEFAULT_MAX_RUNS,
            max_run_timeout_ms: DEFAULT_MAX_RUN_TIMEOUT_MS,
            max_input_ops_per_sec: DEFAULT_MAX_INPUT_OPS_PER_SEC,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            subscriber_queue_frames: DEFAULT_SUBSCRIBER_QUEUE_FRAMES,
            subscriber_write_stall_ms: DEFAULT_SUBSCRIBER_WRITE_STALL_MS,
            idempotency_ttl_secs: DEFAULT_IDEMPOTENCY_TTL_SECS,
            max_idempotency_records: DEFAULT_MAX_IDEMPOTENCY_RECORDS,
        }
    }
}

impl Limits {
    pub fn validate(&self) -> Result<(), String> {
        if self.subscriber_write_stall_ms == 0
            || self.subscriber_write_stall_ms > MAX_SUBSCRIBER_WRITE_STALL_MS
        {
            return Err(format!(
                "limits.subscriber_write_stall_ms must be between 1 and {MAX_SUBSCRIBER_WRITE_STALL_MS}"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpPolicy {
    Read,
    AgentMutate,
    OwnerMutate,
    HumanOnly,
}

impl OpPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            OpPolicy::Read => "read",
            OpPolicy::AgentMutate => "agent_mutate",
            OpPolicy::OwnerMutate => "owner_mutate",
            OpPolicy::HumanOnly => "human_only",
        }
    }

    pub const fn requires_owner(self) -> bool {
        matches!(self, OpPolicy::AgentMutate | OpPolicy::OwnerMutate)
    }

    pub const fn human_only(self) -> bool {
        matches!(self, OpPolicy::HumanOnly)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

impl ToolAnnotations {
    pub const fn read() -> Self {
        Self {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }

    pub const fn mutate(idempotent: bool) -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: false,
            idempotent_hint: idempotent,
            open_world_hint: false,
        }
    }

    pub const fn destructive(idempotent: bool) -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: true,
            idempotent_hint: idempotent,
            open_world_hint: false,
        }
    }

    pub const fn input() -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: false,
            idempotent_hint: false,
            open_world_hint: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpToolSpec {
    pub name: &'static str,
    pub annotations: ToolAnnotations,
}

#[derive(Debug, Clone, Copy)]
pub struct OperationDescriptor {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub policy: OpPolicy,
    pub mutating: bool,
    pub idempotent: bool,
    pub stream: bool,
    pub mcp: Option<McpToolSpec>,
    pub input_schema: &'static str,
    pub output_schema: &'static str,
}

impl OperationDescriptor {
    pub fn input_schema_value(&self) -> Value {
        serde_json::from_str(self.input_schema).unwrap_or_else(|_| json!({"type": "object"}))
    }

    pub fn output_schema_value(&self) -> Value {
        let mut schema = serde_json::from_str::<Value>(self.output_schema)
            .unwrap_or_else(|_| json!({"type": "object"}));
        let cap_def = json!({
            "type": "object",
            "required": ["status"],
            "additionalProperties": false,
            "properties": {
                "status": {"type": "string", "enum": ["available", "unavailable", "unprobed"]},
                "fidelity": {"type": ["string", "null"], "enum": ["native", "emulated", null]},
                "expected_fidelity": {
                    "type": ["string", "null"],
                    "enum": ["native", "emulated", "none", null]
                },
                "mechanism": {"type": ["string", "null"]},
                "observation_source": {"type": ["string", "null"]},
                "reason": {"type": ["string", "null"]}
            }
        });
        let cap_map = json!({
            "type": "object",
            "additionalProperties": {"$ref": "#/$defs/capabilityResult"}
        });
        if let Some(object) = schema.as_object_mut() {
            if let Some(defs) = object.get_mut("$defs").and_then(Value::as_object_mut) {
                defs.insert(String::from("capabilityResult"), cap_def);
            } else {
                object.insert(String::from("$defs"), json!({"capabilityResult": cap_def}));
            }
            if matches!(
                self.name,
                "modes.list" | "tests.run" | "runs.start" | "runs.show" | "runs.wait" | "runs.list"
            ) {
                let result_properties = match self.name {
                    "modes.list" => json!({
                        "modes": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "capability_results": cap_map.clone(),
                                    "capabilities": cap_map.clone()
                                }
                            }
                        },
                        "capability_results": cap_map.clone(),
                        "capabilities": cap_map.clone()
                    }),
                    "tests.run" | "runs.start" | "runs.show" | "runs.wait" | "runs.list" => json!({
                        "capability_results": cap_map.clone(),
                        "capabilities": cap_map.clone(),
                        "runs": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "capability_results": cap_map.clone(),
                                    "capabilities": cap_map.clone()
                                }
                            }
                        },
                        "result": {
                            "type": "object",
                            "properties": {
                                "capability_results": cap_map.clone(),
                                "capabilities": cap_map.clone()
                            }
                        }
                    }),
                    _ => json!({}),
                };
                let properties = object.get_mut("properties").and_then(Value::as_object_mut);
                if let Some(properties) = properties {
                    properties.insert(
                        String::from("result"),
                        json!({"type": "object", "properties": result_properties}),
                    );
                }
            }
        }
        schema
    }

    pub fn mcp_input_schema(&self) -> Value {
        let mut schema = self.input_schema_value();
        if self.policy.requires_owner() {
            if let Some(object) = schema.as_object_mut() {
                let properties = object
                    .entry("properties")
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(properties) = properties.as_object_mut() {
                    properties.insert(
                        String::from("idempotency_key"),
                        json!({"type": "string", "description": "optional idempotency key for retries"}),
                    );
                }
            }
        }
        schema
    }

    pub fn mcp_allowed(&self) -> bool {
        self.mcp.is_some() && !self.policy.human_only()
    }

    pub fn allows_mutation(&self) -> bool {
        self.mutating || self.policy.requires_owner()
    }
}

const ENVELOPE_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["schema_version", "ok", "run_id", "operation", "cleanup", "partial_state", "evidence"],
  "additionalProperties": true,
  "properties": {
    "schema_version": {"type": "integer"},
    "ok": {"type": "boolean"},
    "protocol_version": {"type": "integer"},
    "id": {"type": "string"},
    "replayed": {"type": "boolean"},
    "backend": {"type": "object"},
    "backend_kind": {"type": "string"},
    "run_id": {"type": "string"},
    "operation": {"type": "string"},
    "mode": {"type": ["string", "null"]},
    "result": {},
    "errors": {"type": "array"},
    "primary_error_id": {"type": "string"},
    "warnings": {"type": "array"},
    "cleanup": {"type": "object"},
    "partial_state": {"type": "object"},
    "evidence": {"type": "object"},
    "error": {"type": "string"},
    "error_code": {"type": "string"}
  }
}"#;

const EMPTY_SCHEMA: &str = r#"{"type": "object", "additionalProperties": false, "properties": {}}"#;

/// `daemon.health` / `daemon.metrics`: `deep` forces a full evidence rescan before answering.
const DEEP_OPTIONAL_SCHEMA: &str = r#"{"type": "object", "additionalProperties": false, "properties": {"deep": {"type": "boolean"}}}"#;

const MODES_LIST_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]}
  }
}"#;

const PLAN_RESOLVE_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
    "file": {"type": "string"},
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]},
    "modes": {"type": "array", "items": {"type": "string", "enum": ["shadow", "twin", "bare"]}},
    "profile": {"type": "string"},
    "frozen": {"type": "boolean"},
    "probe": {"type": "boolean"}
  }
}"#;

const DOCTOR_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
    "offline": {"type": "boolean"},
    "online": {"type": "boolean"},
    "deep": {"type": "boolean"},
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]}
  }
}"#;

const DOCTOR_FIX_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
    "offline": {"type": "boolean"},
    "online": {"type": "boolean"},
    "deep": {"type": "boolean"},
    "fix": {"type": "boolean"},
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]}
  }
}"#;

const DOCTOR_BUNDLE_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["bundle"],
  "additionalProperties": false,
  "properties": {
    "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
    "offline": {"type": "boolean"},
    "online": {"type": "boolean"},
    "deep": {"type": "boolean"},
    "bundle": {"type": "string", "minLength": 1},
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]}
  }
}"#;

const STAGE_REQUIRED_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["stage"],
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string", "minLength": 1, "maxLength": 128}
  }
}"#;

const STAGES_UP_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["mode"],
  "additionalProperties": false,
  "properties": {
    "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
    "stage": {"type": "string", "minLength": 1, "maxLength": 128},
    "file": {"type": "string"},
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]},
    "profile": {"type": "string"},
    "timeout_ms": {"type": "integer", "minimum": 1}
  }
}"#;

const STAGES_DOWN_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string", "minLength": 1, "maxLength": 128},
    "file": {"type": "string"},
    "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
    "force": {"type": "boolean"},
    "timeout_ms": {"type": "integer", "minimum": 1}
  }
}"#;

const TESTS_RUN_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
    "stage": {"type": "string", "minLength": 1, "maxLength": 128},
    "file": {"type": "string"},
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]},
    "modes": {"type": "array", "minItems": 1, "items": {"type": "string", "enum": ["shadow", "twin", "bare"]}},
    "profile": {"type": "string"},
    "test": {"type": "string"},
    "tests": {"type": "array", "items": {"type": "string"}},
    "timeout_ms": {"type": "integer", "minimum": 1},
    "wait": {"type": "boolean"}
  }
}"#;

const RUNS_START_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "cwd": {"type": "string", "minLength": 1, "maxLength": 4096},
    "stage": {"type": "string", "minLength": 1, "maxLength": 128},
    "file": {"type": "string"},
    "test": {"type": "string"},
    "tests": {"type": "array", "items": {"type": "string"}},
    "exec": {
      "type": "object",
      "required": ["argv"],
      "additionalProperties": false,
      "properties": {
        "argv": {"type": "array", "minItems": 1, "items": {"type": "string"}},
        "name": {"type": "string"},
        "timeout_ms": {"type": "integer", "minimum": 1}
      }
    },
    "timeout_ms": {"type": "integer", "minimum": 1},
    "wait": {"type": "boolean"},
    "cancel_on_disconnect": {"type": "boolean"}
  }
}"#;

const RUNS_WAIT_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["run_id"],
  "additionalProperties": false,
  "properties": {
    "run_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "timeout_ms": {"type": "integer", "minimum": 1}
  }
}"#;

const RUNS_CANCEL_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["run_id"],
  "additionalProperties": false,
  "properties": {
    "run_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "reason": {"type": "string", "maxLength": 256}
  }
}"#;

const RUNS_LIST_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string"},
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]},
    "limit": {"type": "integer", "minimum": 1},
    "cursor": {"type": "string"}
  }
}"#;

const RUNS_SHOW_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["run_id"],
  "additionalProperties": false,
  "properties": {
    "run_id": {"type": "string", "minLength": 1, "maxLength": 128}
  }
}"#;

const SHOTS_CAPTURE_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string"},
    "run_id": {"type": "string"},
    "selector": {"type": "string"},
    "out": {"type": "string"},
    "scale": {"type": "integer", "minimum": 1}
  }
}"#;

const INPUT_POINT_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["x", "y"],
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string"},
    "run_id": {"type": "string"},
    "x": {"type": "integer"},
    "y": {"type": "integer"}
  }
}"#;

const INPUT_DRAG_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["x", "y", "x2", "y2"],
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string"},
    "run_id": {"type": "string"},
    "x": {"type": "integer"},
    "y": {"type": "integer"},
    "x2": {"type": "integer"},
    "y2": {"type": "integer"}
  }
}"#;

const INPUT_TEXT_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["text"],
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string"},
    "run_id": {"type": "string"},
    "text": {"type": "string"}
  }
}"#;

const INPUT_KEY_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["key"],
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string"},
    "run_id": {"type": "string"},
    "key": {"type": "string", "minLength": 1}
  }
}"#;

const INPUT_COMBO_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["keys"],
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string"},
    "run_id": {"type": "string"},
    "keys": {"type": "array", "minItems": 1, "items": {"type": "string"}}
  }
}"#;

const EVENTS_LIST_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "since_seq": {"type": "integer", "minimum": 0},
    "category": {"type": "string", "enum": ["lease", "stage", "run", "approval", "evidence", "mode", "shadow", "helper", "system"]},
    "stage": {"type": "string"},
    "run_id": {"type": "string"},
    "limit": {"type": "integer", "minimum": 1}
  }
}"#;

const EVENTS_SUBSCRIBE_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "since_seq": {"type": "integer", "minimum": 0},
    "category": {"type": "string", "enum": ["lease", "stage", "run", "approval", "evidence", "mode", "shadow", "helper", "system"]},
    "stage": {"type": "string"},
    "run_id": {"type": "string"},
    "wait_ms": {"type": "integer", "minimum": 0},
    "heartbeat_ms": {"type": "integer", "minimum": 0}
  }
}"#;

const EVIDENCE_LIST_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "kind": {"type": "string", "enum": ["all", "run", "twin", "shadow", "bare", "composite", "legacy"]},
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]},
    "result": {"type": "string", "enum": ["pass", "fail", "error", "not_run", "timeout", "cancelled", "incomplete"]},
    "since": {"type": ["string", "integer"]},
    "limit": {"type": "integer", "minimum": 1},
    "cursor": {"type": "string"}
  }
}"#;

const EVIDENCE_SHOW_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["id"],
  "additionalProperties": false,
  "properties": {
    "id": {"type": "string", "minLength": 1, "maxLength": 128},
    "section": {"type": "string", "enum": ["summary", "verdict", "tests", "measurements", "events", "artifacts", "cleanup", "all"]}
  }
}"#;

const EVIDENCE_EXPORT_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["id"],
  "additionalProperties": false,
  "properties": {
    "id": {"type": "string", "minLength": 1, "maxLength": 128},
    "out": {"type": "string"},
    "format": {"type": "string", "enum": ["json", "bundle"]},
    "include_logs": {"type": "boolean"},
    "include_artifacts": {"type": "boolean"},
    "include_visual": {"type": "boolean"},
    "include_events": {"type": "integer", "minimum": 0}
  }
}"#;

const EVIDENCE_VERIFY_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["id"],
  "additionalProperties": false,
  "properties": {
    "id": {"type": "string", "minLength": 1, "maxLength": 128}
  }
}"#;

const EVIDENCE_ARTIFACTS_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["id"],
  "additionalProperties": false,
  "properties": {
    "id": {"type": "string", "minLength": 1, "maxLength": 128},
    "verify": {"type": "boolean"}
  }
}"#;

const EVIDENCE_MEASUREMENTS_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["id"],
  "additionalProperties": false,
  "properties": {
    "id": {"type": "string", "minLength": 1, "maxLength": 128},
    "test": {"type": "string", "minLength": 1}
  }
}"#;

const EVIDENCE_PIN_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["id", "reason"],
  "additionalProperties": false,
  "properties": {
    "id": {"type": "string", "minLength": 1, "maxLength": 128},
    "reason": {"type": "string", "minLength": 1, "maxLength": 512},
    "until": {"type": "string"}
  }
}"#;

const EVIDENCE_UNPIN_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["id"],
  "additionalProperties": false,
  "properties": {
    "id": {"type": "string", "minLength": 1, "maxLength": 128}
  }
}"#;

const EVIDENCE_PRUNE_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "kind": {"type": "string", "enum": ["all", "run", "twin", "shadow", "bare", "composite", "legacy"]},
    "keep": {"type": "integer", "minimum": 0},
    "keep_completed": {"type": "integer", "minimum": 0},
    "keep_failed": {"type": "integer", "minimum": 0},
    "older_than_days": {"type": "integer", "minimum": 0},
    "older_than": {"type": ["string", "integer"]},
    "max_bytes": {"type": ["string", "integer"]},
    "dry_run": {"type": "boolean"},
    "confirm": {"type": "boolean"},
    "force": {"type": "boolean"}
  }
}"#;

const EVIDENCE_IMPORT_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["file"],
  "additionalProperties": false,
  "properties": {
    "file": {"type": "string", "minLength": 1},
    "target": {"type": "string", "minLength": 1}
  }
}"#;

const LOGS_TAIL_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "run_id": {"type": "string"},
    "stage": {"type": "string"},
    "component": {"type": "string", "enum": ["daemon", "run"]},
    "test": {"type": "string"},
    "format": {"type": "string", "enum": ["json", "ndjson"]},
    "follow": {"type": "boolean"},
    "limit": {"type": "integer", "minimum": 1}
  }
}"#;

const APPROVALS_LIST_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "status": {"type": "string"},
    "cursor": {"type": "string"},
    "limit": {"type": "integer", "minimum": 1}
  }
}"#;

const APPROVALS_REQUEST_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["kind", "summary"],
  "additionalProperties": false,
  "properties": {
    "kind": {"type": "string", "minLength": 1, "maxLength": 64},
    "summary": {"type": "string", "minLength": 1, "maxLength": 512},
    "stage": {"type": "string"},
    "mode": {"type": "string", "enum": ["shadow", "twin", "bare"]}
  }
}"#;

const APPROVAL_DECISION_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["approval_id"],
  "additionalProperties": false,
  "properties": {
    "approval_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "reason": {"type": "string"}
  }
}"#;

const HELPER_OP_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "op": {"type": "string"},
    "stage": {"type": "string"}
  }
}"#;

const LEASE_ACQUIRE_SCHEMA: &str = r#"{
  "type": "object",
  "required": ["stage"],
  "additionalProperties": false,
  "properties": {
    "stage": {"type": "string"},
    "force": {"type": "boolean"},
    "timeout_ms": {"type": "integer", "minimum": 1}
  }
}"#;

pub const DEFAULT_LOG_COMPONENT: &str = "daemon";

pub const OPERATIONS: &[OperationDescriptor] = &[
    OperationDescriptor {
        name: "modes.list",
        title: "List modes",
        description: "Closed mode contract, capabilities, availability and fingerprint metadata.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_modes",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: MODES_LIST_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "plan.resolve",
        title: "Resolve plan",
        description: "Deterministic offline plan with capability checks, refusals and plan hash.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_plan",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: PLAN_RESOLVE_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "doctor",
        title: "Doctor",
        description: "Read-only diagnostics checks with canonical doctor report.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_doctor",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: DOCTOR_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "doctor.run",
        title: "Doctor run (alias)",
        description: "Alias of doctor read-only diagnostics checks.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: DOCTOR_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "doctor.fix",
        title: "Doctor fix",
        description:
            "Apply safe user-scope evidence repairs (trash, expired pins, doctor bundle trim).",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: DOCTOR_FIX_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "doctor.bundle",
        title: "Doctor bundle",
        description: "Write a deterministic redacted doctor diagnostic bundle.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: DOCTOR_BUNDLE_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "daemon.health",
        title: "Daemon health",
        description: "Local daemon health snapshot and checks.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_status",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: DEEP_OPTIONAL_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "daemon.metrics",
        title: "Daemon metrics",
        description: "Low-cardinality local daemon metrics.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_metrics",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: DEEP_OPTIONAL_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "logs.tail",
        title: "Tail logs",
        description: "Bounded local daemon/run log tail.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_logs",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: LOGS_TAIL_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "stages.list",
        title: "List stages",
        description: "List stage runtimes and runtime states.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: EMPTY_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "stages.show",
        title: "Show stage",
        description: "Show one stage runtime state, session, viewer and last error.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: STAGE_REQUIRED_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "leases.status",
        title: "Lease status",
        description: "Inspect the host lease without mutating it.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: EMPTY_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "stages.up",
        title: "Up stage",
        description: "Acquire a verified session and viewer for a stage; idempotent on ready.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_up",
            annotations: ToolAnnotations::mutate(true),
        }),
        input_schema: STAGES_UP_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "stages.down",
        title: "Down stage",
        description: "Run ordered cleanup, verify residual state and release locks.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_down",
            annotations: ToolAnnotations::destructive(true),
        }),
        input_schema: STAGES_DOWN_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "stages.reset",
        title: "Reset stage",
        description: "Clean down followed by a fresh up for the selected mode.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: STAGES_DOWN_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "tests.run",
        title: "Run tests",
        description: "Managed one-shot test run: plan, lease, session, tests, evidence, cleanup.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_test",
            annotations: ToolAnnotations::mutate(true),
        }),
        input_schema: TESTS_RUN_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "runs.start",
        title: "Start run",
        description: "Start a low-level test or guarded exec run against a ready stage.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: RUNS_START_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "runs.wait",
        title: "Wait for run",
        description: "Reattach to a run and wait within bounds or return its cursor.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_run_wait",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: RUNS_WAIT_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "runs.cancel",
        title: "Cancel run",
        description: "Request cooperative cancellation and report cleanup status.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_cancel",
            annotations: ToolAnnotations::destructive(false),
        }),
        input_schema: RUNS_CANCEL_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "runs.list",
        title: "List runs",
        description: "Deterministic newest-first list of persisted and live runs.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: RUNS_LIST_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "runs.show",
        title: "Show run",
        description: "Show one run record, verdict, cleanup and evidence reference.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_runs_show",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: RUNS_SHOW_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "shots.capture",
        title: "Capture screenshot",
        description: "Capture through the verified stage viewer with recorded fidelity.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_shot",
            annotations: ToolAnnotations::input(),
        }),
        input_schema: SHOTS_CAPTURE_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "input.click",
        title: "Click",
        description: "Perform a coordinate click through the verified input mechanism.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_click",
            annotations: ToolAnnotations::input(),
        }),
        input_schema: INPUT_POINT_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "input.move",
        title: "Move pointer",
        description: "Move pointer to normalized display-local points.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: None,
        input_schema: INPUT_POINT_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "input.drag",
        title: "Drag",
        description: "Drag between normalized display-local points.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: None,
        input_schema: INPUT_DRAG_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "input.type",
        title: "Type text",
        description: "Type Unicode text through the verified input mechanism.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_type",
            annotations: ToolAnnotations::input(),
        }),
        input_schema: INPUT_TEXT_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "input.key",
        title: "Press key",
        description: "Press a named key through the verified input mechanism.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_key",
            annotations: ToolAnnotations::input(),
        }),
        input_schema: INPUT_KEY_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "input.combo",
        title: "Press key combination",
        description: "Press an atomic key combination with guaranteed release.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: None,
        input_schema: INPUT_COMBO_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "events.list",
        title: "List events",
        description: "Replay durable v2 events after a cursor with retention-floor reporting.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_events",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: EVENTS_LIST_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "events.subscribe",
        title: "Subscribe events",
        description: "Stream ack/event/heartbeat/end frames over a dedicated connection.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: true,
        mcp: None,
        input_schema: EVENTS_SUBSCRIBE_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.list",
        title: "List evidence",
        description: "List sealed evidence bundles newest-first.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_evidence_list",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: EVIDENCE_LIST_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.show",
        title: "Show evidence",
        description: "Show one sealed evidence bundle or section.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_evidence_show",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: EVIDENCE_SHOW_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.verify",
        title: "Verify evidence",
        description: "Verify one evidence bundle schema, integrity and path safety.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_evidence_verify",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: EVIDENCE_VERIFY_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.artifacts",
        title: "Evidence artifacts",
        description: "List one bundle's artifacts and optionally rehash stored bytes.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_evidence_artifacts",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: EVIDENCE_ARTIFACTS_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.measurements",
        title: "Evidence measurements",
        description: "List measurement records and quality/not_measured metadata.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: Some(McpToolSpec {
            name: "stage_evidence_measurements",
            annotations: ToolAnnotations::read(),
        }),
        input_schema: EVIDENCE_MEASUREMENTS_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.pin",
        title: "Pin evidence",
        description:
            "Protect one evidence bundle from automatic prune (local operator control data).",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: EVIDENCE_PIN_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.unpin",
        title: "Unpin evidence",
        description: "Remove an evidence retention pin (local operator control data).",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: EVIDENCE_UNPIN_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.prune",
        title: "Prune evidence",
        description:
            "Prune evidence beyond retention with dry-run/confirm, pins and cleanup protection.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: EVIDENCE_PRUNE_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.import",
        title: "Import evidence",
        description:
            "Validate and import a redacted export archive as untrusted imported evidence.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: EVIDENCE_IMPORT_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "evidence.export",
        title: "Export evidence",
        description: "Write a redacted evidence export bundle.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: EVIDENCE_EXPORT_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "approvals.list",
        title: "List approvals",
        description: "List approval requests and statuses read-only.",
        policy: OpPolicy::Read,
        mutating: false,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: APPROVALS_LIST_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "approvals.request",
        title: "Request approval",
        description: "Create a pending approval request for a human local-TTY decision.",
        policy: OpPolicy::AgentMutate,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: APPROVALS_REQUEST_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "approvals.approve",
        title: "Approve request",
        description: "Human-only approval decision requiring local interactive TTY confirmation.",
        policy: OpPolicy::HumanOnly,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: None,
        input_schema: APPROVAL_DECISION_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "approvals.deny",
        title: "Deny request",
        description: "Human-only approval denial requiring local interactive TTY confirmation.",
        policy: OpPolicy::HumanOnly,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: None,
        input_schema: APPROVAL_DECISION_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "leases.acquire",
        title: "Acquire lease",
        description: "Human-only forced lease acquisition; never available to agents.",
        policy: OpPolicy::HumanOnly,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: None,
        input_schema: LEASE_ACQUIRE_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "helper.apply",
        title: "Helper apply",
        description: "Human-only privileged helper trim application; excluded from MCP.",
        policy: OpPolicy::HumanOnly,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: None,
        input_schema: HELPER_OP_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "helper.restore_trim",
        title: "Helper restore trim",
        description: "Allowlisted safety restore handled by the guard/helper boundary.",
        policy: OpPolicy::HumanOnly,
        mutating: true,
        idempotent: true,
        stream: false,
        mcp: None,
        input_schema: HELPER_OP_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
    OperationDescriptor {
        name: "sip.set",
        title: "Set SIP",
        description: "Forbidden: Stage never changes SIP; manual RecoveryOS action only.",
        policy: OpPolicy::HumanOnly,
        mutating: true,
        idempotent: false,
        stream: false,
        mcp: None,
        input_schema: HELPER_OP_SCHEMA,
        output_schema: ENVELOPE_SCHEMA,
    },
];

pub fn operation(name: &str) -> Option<&'static OperationDescriptor> {
    OPERATIONS.iter().find(|item| item.name == name)
}

pub fn operation_names() -> Vec<&'static str> {
    OPERATIONS.iter().map(|item| item.name).collect()
}

pub fn mcp_operations() -> Vec<&'static OperationDescriptor> {
    OPERATIONS
        .iter()
        .filter(|item| item.mcp_allowed())
        .collect()
}

pub fn mcp_operation_by_tool(tool: &str) -> Option<&'static OperationDescriptor> {
    OPERATIONS
        .iter()
        .find(|item| item.mcp_allowed() && item.mcp.map(|spec| spec.name == tool).unwrap_or(false))
}

pub fn schemas() -> BTreeMap<String, u32> {
    let mut map = BTreeMap::new();
    map.insert(String::from("envelope"), 1);
    map.insert(String::from("error"), 1);
    map.insert(String::from("event"), 2);
    map.insert(String::from("evidence"), 2);
    map.insert(String::from("mode"), 1);
    map.insert(String::from("plan"), 1);
    map.insert(String::from("run"), 1);
    map.insert(String::from("operation"), 1);
    map.insert(String::from("capability"), 1);
    map
}

pub fn capabilities() -> Vec<String> {
    [
        "events.cursor",
        "events.subscribe",
        "idempotency",
        "runs.detach",
        "runs.wait",
        "runs.cancel",
        "tests.run",
        "matrix",
        "mcp.stdio",
        "capture",
        "input",
        "approvals.queue",
        "response.envelope.v1",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfo {
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloRequest {
    pub protocol_version: u64,
    pub client: Option<ClientInfo>,
}

/// Operations whose request must identify the client working directory or a resolved manifest.
pub fn manifest_operation(name: &str) -> bool {
    matches!(
        name,
        "plan.resolve"
            | "doctor"
            | "doctor.fix"
            | "doctor.bundle"
            | "stages.up"
            | "stages.down"
            | "stages.reset"
            | "tests.run"
            | "runs.start"
    )
}

/// Attach a client-side absolute cwd and resolved manifest path to request params.
/// The daemon validates these fields and never consults its own cwd/environment for Stagefiles.
pub fn attach_manifest_request(
    operation: &str,
    params: &mut Value,
    cwd: &std::path::Path,
    env_file: Option<&std::path::Path>,
) -> Result<(), StageError> {
    if !manifest_operation(operation) {
        return Ok(());
    }
    if !cwd.is_absolute() {
        let error = StageError::new(
            crate::error::ErrorCode::RequestInvalid,
            crate::error::Phase::Preflight,
            format!("client cwd '{}' must be absolute", cwd.display()),
        );
        return Err(error);
    }
    let Some(object) = params.as_object_mut() else {
        let error = StageError::new(
            crate::error::ErrorCode::RequestInvalid,
            crate::error::Phase::Parse,
            "request params must be an object",
        );
        return Err(error);
    };
    object.insert(
        String::from("cwd"),
        Value::String(cwd.to_string_lossy().into_owned()),
    );
    let existing = object
        .get("file")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let chosen = existing
        .map(std::path::PathBuf::from)
        .or_else(|| env_file.map(std::path::Path::to_path_buf));
    if let Some(file) = chosen {
        let resolved = if file.is_absolute() {
            file
        } else {
            cwd.join(file)
        };
        object.insert(
            String::from("file"),
            Value::String(resolved.to_string_lossy().into_owned()),
        );
    }
    Ok(())
}

/// Canonical hash of RPC mutation params for idempotency conflict detection.
pub fn idempotency_params_hash(params: &Value) -> String {
    let mut canonical = params.clone();
    if let Some(object) = canonical.as_object_mut() {
        object.remove("wait");
        object.remove("timeout_ms");
    }
    let text = serde_json::to_string(&canonical).unwrap_or_default();
    crate::evidence_v2::sha256_hex(text.as_bytes())
}

/// Typed idempotency scope shared by daemon and engine journal ledger.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IdempotencyScope {
    pub peer_uid: u32,
    pub op: String,
    pub key: String,
}

impl IdempotencyScope {
    pub fn new(peer_uid: u32, op: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            peer_uid,
            op: op.into(),
            key: key.into(),
        }
    }

    /// Stable encoded map key for the journal snapshot/idempotency index.
    pub fn ledger_key(&self) -> String {
        serde_json::to_string(&(self.peer_uid, &self.op, &self.key)).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloPayload {
    pub protocol_version: u64,
    pub min_supported: u64,
    pub daemon_instance_id: String,
    pub backend: crate::evidence_v2::BackendIdentity,
    pub backend_kind: String,
    pub schemas: BTreeMap<String, u32>,
    pub capabilities: Vec<String>,
    pub ops: Vec<String>,
    pub limits: Limits,
    pub modes: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RpcRequest {
    pub op: String,
    pub id: Option<String>,
    pub protocol_version: Option<u64>,
    pub idempotency_key: Option<String>,
    pub owner: Option<String>,
    pub correlation_id: Option<String>,
    pub request_id: Option<String>,
    pub params: Value,
}

fn request_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::RequestInvalid, Phase::Parse, message)
}

pub fn parse_request(value: &Value) -> Result<RpcRequest, StageError> {
    let Some(object) = value.as_object() else {
        return Err(request_error("request must be a JSON object"));
    };
    let op = object
        .get("op")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|op| !op.is_empty())
        .ok_or_else(|| request_error("request requires a non-empty string 'op'"))?
        .to_owned();
    let id = match object.get("id") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(Value::Number(number)) => Some(number.to_string()),
        Some(_) => return Err(request_error("'id' must be a string or number")),
    };
    let protocol_version = match object
        .get("protocol")
        .or_else(|| object.get("protocol_version"))
    {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .ok_or_else(|| request_error("'protocol' must be a non-negative integer"))?,
        ),
    };
    let idempotency_key = match object.get("idempotency_key") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed.len() > 256 {
                return Err(request_error(
                    "'idempotency_key' must be 1..=256 non-empty characters",
                ));
            }
            Some(trimmed.to_owned())
        }
        Some(_) => return Err(request_error("'idempotency_key' must be a string")),
    };
    let owner = match object.get("owner") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.trim().to_owned()),
        Some(Value::String(_)) => None,
        Some(_) => return Err(request_error("'owner' must be a string")),
    };
    let correlation_id = match object.get("correlation_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if valid_correlation_id(text) => Some(text.clone()),
        Some(Value::String(_)) => {
            return Err(request_error(
                "'correlation_id' must match [A-Za-z0-9._-]{1,64}",
            ))
        }
        Some(_) => return Err(request_error("'correlation_id' must be a string")),
    };
    let request_id = match object.get("request_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.clone()),
        Some(_) => return Err(request_error("'request_id' must be a non-empty string")),
    };
    let params = match object.get("params") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(Value::Object(map)) => Value::Object(map.clone()),
        Some(_) => return Err(request_error("'params' must be an object")),
    };
    Ok(RpcRequest {
        op,
        id,
        protocol_version,
        idempotency_key,
        owner,
        correlation_id,
        request_id,
        params,
    })
}

pub fn parse_hello(value: &Value) -> Result<HelloRequest, StageError> {
    let Some(object) = value.as_object() else {
        return Err(request_error("hello request must be a JSON object"));
    };
    let protocol_version = object
        .get("protocol")
        .or_else(|| object.get("protocol_version"))
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            StageError::new(
                ErrorCode::DaemonProtocolUnsupported,
                Phase::Parse,
                "hello requires a numeric protocol version",
            )
        })?;
    let client = match object.get("client") {
        None | Some(Value::Null) => None,
        Some(value) => serde_json::from_value::<ClientInfo>(value.clone())
            .map(Some)
            .map_err(|error| request_error(format!("invalid hello client metadata: {error}")))?,
    };
    Ok(HelloRequest {
        protocol_version,
        client,
    })
}

pub fn valid_correlation_id(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

pub fn protocol_error(supported: &[u64], requested: u64) -> StageError {
    let mut error = StageError::new(
        ErrorCode::DaemonProtocolUnsupported,
        Phase::Parse,
        format!(
            "unsupported protocol version {requested}; daemon supports protocol {} (no downgrade)",
            supported
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    error.details = json!({
        "requested": requested,
        "supported": supported,
        "min_supported": MIN_SUPPORTED_PROTOCOL_VERSION,
        "protocol_version": PROTOCOL_VERSION,
    });
    error
}

pub fn unknown_op_error(op: &str) -> StageError {
    let mut error = StageError::new(
        ErrorCode::RequestUnknownOp,
        Phase::Parse,
        format!("unknown operation '{op}'"),
    );
    error.details = json!({"operation": op, "ops": operation_names()});
    error
}

pub fn validate_params(descriptor: &OperationDescriptor, params: &Value) -> Result<(), String> {
    let schema = descriptor.input_schema_value();
    validate_schema(&schema, params, &format!("params({})", descriptor.name))
}

pub fn validate_schema(schema: &Value, value: &Value, path: &str) -> Result<(), String> {
    if let Some(types) = schema.get("type") {
        let allowed: Vec<&str> = match types {
            Value::String(text) => vec![text.as_str()],
            Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !allowed.is_empty() && !allowed.iter().any(|kind| value_matches_kind(value, kind)) {
            return Err(format!(
                "{path}: expected {}, got {}",
                allowed.join("|"),
                value_kind(value)
            ));
        }
    }
    if let Some(options) = schema.get("enum").and_then(Value::as_array) {
        if !options.iter().any(|option| option == value) {
            return Err(format!("{path}: value is not in enum"));
        }
    }
    if let Some(text) = value.as_str() {
        if let Some(min) = schema.get("minLength").and_then(Value::as_u64) {
            if (text.chars().count() as u64) < min {
                return Err(format!("{path}: shorter than minLength {min}"));
            }
        }
        if let Some(max) = schema.get("maxLength").and_then(Value::as_u64) {
            if (text.chars().count() as u64) > max {
                return Err(format!("{path}: longer than maxLength {max}"));
            }
        }
    }
    if let Some(number) = value.as_i64() {
        if let Some(min) = schema.get("minimum").and_then(Value::as_i64) {
            if number < min {
                return Err(format!("{path}: below minimum {min}"));
            }
        }
        if let Some(max) = schema.get("maximum").and_then(Value::as_i64) {
            if number > max {
                return Err(format!("{path}: above maximum {max}"));
            }
        }
    }
    if let Some(array) = value.as_array() {
        if let Some(min) = schema.get("minItems").and_then(Value::as_u64) {
            if (array.len() as u64) < min {
                return Err(format!("{path}: fewer than minItems {min}"));
            }
        }
        if let Some(max) = schema.get("maxItems").and_then(Value::as_u64) {
            if (array.len() as u64) > max {
                return Err(format!("{path}: more than maxItems {max}"));
            }
        }
        if let Some(item_schema) = schema.get("items") {
            for (index, item) in array.iter().enumerate() {
                validate_schema(item_schema, item, &format!("{path}[{index}]"))?;
            }
        }
    }
    if let Some(object) = value.as_object() {
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for key in required.iter().filter_map(Value::as_str) {
                if !object.contains_key(key) {
                    return Err(format!("{path}: missing required field '{key}'"));
                }
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        if let Some(properties) = properties {
            for (key, child) in object {
                match properties.get(key) {
                    Some(child_schema) => {
                        validate_schema(child_schema, child, &format!("{path}.{key}"))?
                    }
                    None if schema.get("additionalProperties").and_then(Value::as_bool)
                        == Some(false) =>
                    {
                        return Err(format!("{path}: unknown field '{key}'"));
                    }
                    None => {}
                }
            }
        }
    }
    Ok(())
}

fn value_matches_kind(value: &Value, kind: &str) -> bool {
    match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => true,
    }
}

fn value_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_i64() || number.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

pub fn context_for(op: &str, request: &RpcRequest, run_id: &str) -> RunContext {
    let mut context = RunContext::new(run_id.to_owned(), op);
    context.correlation_id = request.correlation_id.clone();
    context.mode = request
        .params
        .get("mode")
        .and_then(Value::as_str)
        .map(str::to_owned);
    context
}

pub fn envelope_json(envelope: &crate::error::ErrorEnvelope) -> Value {
    serde_json::to_value(envelope).unwrap_or(Value::Null)
}

/// Pure socket path policy for a resolved runtime root.
pub fn control_socket_path(runtime_root: &std::path::Path) -> std::path::PathBuf {
    runtime_root.join("control.sock")
}

pub fn run_id_for_request(op: &str, request: &RpcRequest, now_unix: u64) -> String {
    if let Some(run_id) = request
        .params
        .get("run_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        return run_id.to_owned();
    }
    let seed = request
        .id
        .as_deref()
        .or(request.request_id.as_deref())
        .unwrap_or(op);
    crate::evidence_v2::new_run_id(now_unix, seed)
}
