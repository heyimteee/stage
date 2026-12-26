//! Protocol v1 limits (contract §1.3). Constants are protocol-fixed; the defaults of the
//! tunables are named here until `[driver]` config loading lands.

use serde_json::{json, Value};

pub const PROTOCOL_MIN: u64 = 1;
pub const PROTOCOL_MAX: u64 = 1;
pub const MAX_REQUEST_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_RESPONSE_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_CONNECTIONS: usize = 16;
pub const MAX_QUEUED_PER_CONN: usize = 8;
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
pub const ACCEPT_POLL_MS: u16 = 100;
pub const DEFAULT_POLL_MS: u64 = 100;
pub const MIN_POLL_MS: u64 = 20;
pub const MAX_POLL_MS: u64 = 2_000;
pub const DEFAULT_AGENT_READY_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_HANG_WINDOW_MS: u64 = 5_000;
pub const DEFAULT_RELEASE_DEADLINE_MS: u64 = 500;
pub const DEFAULT_CLEANUP_GRACE_MS: u64 = 10_000;

/// Every §1.3 value, as advertised in the `hello` result.
pub fn advertised() -> Value {
    json!({
        "max_request_frame_bytes": MAX_REQUEST_FRAME_BYTES,
        "max_response_frame_bytes": MAX_RESPONSE_FRAME_BYTES,
        "max_json_depth": MAX_JSON_DEPTH,
        "max_connections": MAX_CONNECTIONS,
        "max_queued_per_conn": MAX_QUEUED_PER_CONN,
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
