//! Protocol v1 limits (contract §1.3). Constants are protocol-fixed; the defaults of the
//! tunables are named here until `[driver]` config loading lands.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stage_core::error::{ErrorCode, Phase, StageError};

pub const PROTOCOL_MIN: u64 = 1;
pub const PROTOCOL_MAX: u64 = 1;
pub const MAX_REQUEST_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_RESPONSE_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_CONNECTIONS: usize = 16;
pub const MAX_QUEUED_PER_CONN: usize = 8;
/// Raw request bytes one connection may hold queued: two maximal frames. With
/// `MAX_CONNECTIONS` this also bounds the agent's total queued bytes.
pub const MAX_QUEUED_BYTES_PER_CONN: usize = 4 * MAX_REQUEST_FRAME_BYTES;
/// Most heap one request may hold once parsed (`wire::estimate_value_bytes`); the parser itself
/// stops at this size, so a larger tree is never built.
pub const MAX_REQUEST_PARSED_BYTES: usize = MAX_QUEUED_BYTES_PER_CONN / 2;
/// Most heap a client builds for one response (4 times its frame limit).
pub const MAX_RESPONSE_PARSED_BYTES: usize = 4 * MAX_RESPONSE_FRAME_BYTES;
/// Documented ceiling on request memory, per connection and summed over all of them. One
/// connection holds at most: its queued and in-flight requests (`MAX_QUEUED_BYTES_PER_CONN`),
/// the line being read (one frame), the tree being parsed (`MAX_REQUEST_PARSED_BYTES`) and the
/// parser's one scratch string (at most one frame). 256 MiB with the v1 constants (contract §1.3).
pub const REQUEST_MEMORY_CEILING_BYTES: usize = MAX_CONNECTIONS
    * (MAX_QUEUED_BYTES_PER_CONN
        + MAX_REQUEST_FRAME_BYTES
        + MAX_REQUEST_PARSED_BYTES
        + MAX_REQUEST_FRAME_BYTES);
pub const MAX_REFS: usize = 65_536;
pub const EVENT_RING_CAPACITY: usize = 4_096;
pub const CLIPBOARD_MAX_BYTES: usize = 1024 * 1024;
pub const AX_MAX_NODES: usize = 10_000;
pub const AX_MAX_DEPTH: usize = 64;
pub const MAX_ID_BYTES: usize = 64;
pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_FRAME_READ_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 300_000;
pub const DEFAULT_OP_TIMEOUT_MS: u64 = 10_000;
/// How often the accept loop re-checks for shutdown (internal, not a protocol value).
pub const DEFAULT_POLL_MS: u64 = 100;
pub const MIN_POLL_MS: u64 = 20;
pub const MAX_POLL_MS: u64 = 2_000;
pub const DEFAULT_AGENT_READY_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_HANG_WINDOW_MS: u64 = 5_000;
pub const DEFAULT_RELEASE_DEADLINE_MS: u64 = 500;
pub const DEFAULT_CLEANUP_GRACE_MS: u64 = 10_000;

/// Tunable timeouts with the ranges of §1.3; out-of-range values are `config.invalid_toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    pub handshake_ms: u64,
    pub frame_read_ms: u64,
    pub write_ms: u64,
    pub idle_ms: u64,
    pub default_op_ms: u64,
    pub release_ms: u64,
}

const HANDSHAKE_RANGE: (u64, u64) = (100, 10_000);
const FRAME_READ_RANGE: (u64, u64) = (100, 60_000);
const WRITE_RANGE: (u64, u64) = (100, 60_000);
const IDLE_RANGE: (u64, u64) = (1_000, 3_600_000);
/// Longest per-op timeout a request or the config may ask for.
pub const MAX_OP_TIMEOUT_MS: u64 = 3_600_000;
const OP_RANGE: (u64, u64) = (1, MAX_OP_TIMEOUT_MS);
const RELEASE_RANGE: (u64, u64) = (50, 5_000);
/// Most events one `events.poll` returns.
pub const MAX_POLL_EVENTS: usize = 256;

impl Timeouts {
    pub fn v1_defaults() -> Self {
        Self {
            handshake_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            frame_read_ms: DEFAULT_FRAME_READ_TIMEOUT_MS,
            write_ms: DEFAULT_WRITE_TIMEOUT_MS,
            idle_ms: DEFAULT_IDLE_TIMEOUT_MS,
            default_op_ms: DEFAULT_OP_TIMEOUT_MS,
            release_ms: DEFAULT_RELEASE_DEADLINE_MS,
        }
    }

    pub fn validate(self) -> Result<Self, StageError> {
        for (name, value, (min, max)) in [
            ("handshake_timeout_ms", self.handshake_ms, HANDSHAKE_RANGE),
            (
                "frame_read_timeout_ms",
                self.frame_read_ms,
                FRAME_READ_RANGE,
            ),
            ("write_timeout_ms", self.write_ms, WRITE_RANGE),
            ("idle_timeout_ms", self.idle_ms, IDLE_RANGE),
            ("default_op_timeout_ms", self.default_op_ms, OP_RANGE),
            ("release_deadline_ms", self.release_ms, RELEASE_RANGE),
        ] {
            if !(min..=max).contains(&value) {
                return Err(StageError::new(
                    ErrorCode::ConfigInvalidToml,
                    Phase::Validate,
                    format!("[driver] {name} = {value} is outside {min}..={max}"),
                ));
            }
        }
        Ok(self)
    }
}

/// Every §1.3 value, as advertised in the `hello` result.
pub fn advertised() -> Value {
    json!({
        "max_request_frame_bytes": MAX_REQUEST_FRAME_BYTES,
        "max_response_frame_bytes": MAX_RESPONSE_FRAME_BYTES,
        "max_json_depth": MAX_JSON_DEPTH,
        "max_connections": MAX_CONNECTIONS,
        "max_queued_per_conn": MAX_QUEUED_PER_CONN,
        "max_queued_bytes_per_conn": MAX_QUEUED_BYTES_PER_CONN,
        "max_request_parsed_bytes": MAX_REQUEST_PARSED_BYTES,
        "request_memory_ceiling_bytes": REQUEST_MEMORY_CEILING_BYTES,
        "max_refs": MAX_REFS,
        "event_ring_capacity": EVENT_RING_CAPACITY,
        "clipboard_max_bytes": CLIPBOARD_MAX_BYTES,
        "ax_max_nodes": AX_MAX_NODES,
        "ax_max_depth": AX_MAX_DEPTH,
        "handshake_timeout_ms": DEFAULT_HANDSHAKE_TIMEOUT_MS,
        "frame_read_timeout_ms": DEFAULT_FRAME_READ_TIMEOUT_MS,
        "write_timeout_ms": DEFAULT_WRITE_TIMEOUT_MS,
        "idle_timeout_ms": DEFAULT_IDLE_TIMEOUT_MS,
        "default_op_timeout_ms": DEFAULT_OP_TIMEOUT_MS,
        "poll_ms": {"default": DEFAULT_POLL_MS, "min": MIN_POLL_MS, "max": MAX_POLL_MS},
        "agent_ready_timeout_ms": DEFAULT_AGENT_READY_TIMEOUT_MS,
        "hang_window_ms": DEFAULT_HANG_WINDOW_MS,
        "release_deadline_ms": DEFAULT_RELEASE_DEADLINE_MS,
        "cleanup_grace_ms": DEFAULT_CLEANUP_GRACE_MS,
    })
}
