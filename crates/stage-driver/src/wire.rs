//! Envelope, strict JSON parsing and error frames (contract §1.1–§1.4).

use serde_json::Value;
use stage_core::error::StageError;

/// Frame-level faults close the connection after one `request.invalid` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameFault {
    InvalidUtf8,
    InvalidJson,
    DuplicateKey,
    TooDeep,
}

impl FrameFault {
    pub fn reason(self) -> &'static str {
        match self {
            FrameFault::InvalidUtf8 => "invalid_utf8",
            FrameFault::InvalidJson => "invalid_json",
            FrameFault::DuplicateKey => "duplicate_key",
            FrameFault::TooDeep => "too_deep",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub v: u64,
    pub id: String,
    pub op: String,
    pub args: Value,
    pub timeout_ms: Option<u64>,
}

/// Parse one frame (without its newline) into a JSON object, strictly.
pub fn parse_frame(_line: &[u8]) -> Result<Value, FrameFault> {
    Err(FrameFault::InvalidJson)
}

impl Request {
    /// Validate the envelope of an already parsed frame. Errors keep the connection.
    pub fn from_value(_value: Value) -> Result<Request, StageError> {
        Err(crate::not_implemented("envelope"))
    }
}
