//! Envelope, strict JSON parsing and error frames (contract §1.1–§1.4).

use std::cell::Cell;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Number, Value};
use stage_core::error::{ErrorCode, Phase, Remediation, StageError};

use crate::limits::{MAX_ID_BYTES, MAX_JSON_DEPTH};

pub const ENVELOPE_VERSION_KEY: &str = "v";

/// Frame-level faults close the connection after one `request.invalid` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameFault {
    InvalidUtf8,
    InvalidJson,
    DuplicateKey,
    TooDeep,
    /// The parsed tree would hold more than the caller's byte limit; parsing stopped there.
    TooComplex,
}

impl FrameFault {
    pub fn reason(self) -> &'static str {
        match self {
            FrameFault::InvalidUtf8 => "invalid_utf8",
            FrameFault::InvalidJson => "invalid_json",
            FrameFault::DuplicateKey => "duplicate_key",
            FrameFault::TooDeep => "too_deep",
            FrameFault::TooComplex => "too_complex",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub v: u64,
    pub id: String,
    pub op: String,
    pub args: Map<String, Value>,
    pub timeout_ms: Option<u64>,
}

/// An envelope fault: the id is known only when it was itself valid.
#[derive(Debug)]
pub struct EnvelopeError {
    pub id: Option<String>,
    pub error: StageError,
}

/// The heap a parse may still build. Every node is charged before it is allocated, so a frame
/// that would exceed the limit stops there and no oversized tree ever exists.
struct Budget {
    left: Cell<usize>,
}

impl Budget {
    fn charge(&self, bytes: usize) -> bool {
        match self.left.get().checked_sub(bytes) {
            Some(left) => {
                self.left.set(left);
                true
            }
            None => false,
        }
    }
}

struct Strict<'a> {
    depth: usize,
    fault: &'a Cell<Option<FrameFault>>,
    budget: &'a Budget,
}

impl Strict<'_> {
    fn charge<E: serde::de::Error>(&self, bytes: usize) -> Result<(), E> {
        if self.budget.charge(bytes) {
            Ok(())
        } else {
            Err(self.fail(FrameFault::TooComplex))
        }
    }

    fn fail<E: serde::de::Error>(&self, fault: FrameFault) -> E {
        self.fault.set(Some(fault));
        E::custom(fault.reason())
    }

    fn child(&self) -> Strict<'_> {
        Strict {
            depth: self.depth + 1,
            fault: self.fault,
            budget: self.budget,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Value, E> {
        self.charge(NODE_BYTES)?;
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Value, E> {
        self.charge(NODE_BYTES)?;
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Value, E> {
        self.charge(NODE_BYTES)?;
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Value, E> {
        self.charge(NODE_BYTES)?;
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| self.fail(FrameFault::InvalidJson))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Value, E> {
        self.charge(NODE_BYTES + value.len())?;
        Ok(Value::String(value.to_owned()))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        self.charge(NODE_BYTES)?;
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.fail(FrameFault::TooDeep));
        }
        self.charge(NODE_BYTES)?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self.child())? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.fail(FrameFault::TooDeep));
        }
        self.charge(NODE_BYTES)?;
        let mut object = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(self.fail(FrameFault::DuplicateKey));
            }
            self.charge(ENTRY_OVERHEAD_BYTES + key.len())?;
            let value = access.next_value_seed(self.child())?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// Parse one frame (without its newline) into a JSON object, strictly: UTF-8, no duplicate
/// keys at any depth, nesting within `MAX_JSON_DEPTH`, nothing after the object, and a tree
/// whose estimated size (`estimate_value_bytes`) is at most `max_parsed_bytes`: the parse stops
/// with `FrameFault::TooComplex` the moment the next node would not fit.
pub fn parse_frame(line: &[u8], max_parsed_bytes: usize) -> Result<Value, FrameFault> {
    let text = std::str::from_utf8(line).map_err(|_| FrameFault::InvalidUtf8)?;
    let fault = Cell::new(None);
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let budget = Budget {
        left: Cell::new(max_parsed_bytes),
    };
    let parsed = Strict {
        depth: 1,
        fault: &fault,
        budget: &budget,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value));
    match parsed {
        Ok(value @ Value::Object(_)) => Ok(value),
        Ok(_) => Err(FrameFault::InvalidJson),
        Err(_) => Err(fault.get().unwrap_or(FrameFault::InvalidJson)),
    }
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-'))
}

fn request_invalid(reason: &str, detail: Value) -> StageError {
    StageError::new(
        ErrorCode::RequestInvalid,
        Phase::Parse,
        format!("invalid request envelope: {reason}"),
    )
    .with_details(json!({"reason": reason, "detail": detail}))
}

impl Request {
    /// Validate the envelope of an already parsed frame. Errors keep the connection.
    pub fn from_value(value: Value) -> Result<Request, EnvelopeError> {
        let Value::Object(mut object) = value else {
            return Err(EnvelopeError {
                id: None,
                error: request_invalid("not_an_object", Value::Null),
            });
        };
        let id = match object.remove("id") {
            Some(Value::String(id)) if valid_id(&id) => id,
            _ => {
                return Err(EnvelopeError {
                    id: None,
                    error: request_invalid("bad_id", Value::Null),
                })
            }
        };
        let fault = |reason: &str, detail: Value| EnvelopeError {
            id: Some(id.clone()),
            error: request_invalid(reason, detail),
        };
        let Some(Value::Number(v)) = object.remove(ENVELOPE_VERSION_KEY) else {
            return Err(fault("bad_version", Value::Null));
        };
        let v = v
            .as_u64()
            .ok_or_else(|| fault("bad_version", Value::Null))?;
        let Some(Value::String(op)) = object.remove("op") else {
            return Err(fault("bad_op", Value::Null));
        };
        let Some(Value::Object(args)) = object.remove("args") else {
            return Err(fault("bad_args", Value::Null));
        };
        let timeout_ms = match object.remove("timeout_ms") {
            None => None,
            Some(Value::Number(n)) => Some(
                n.as_u64()
                    .ok_or_else(|| fault("bad_timeout", Value::Null))?,
            ),
            Some(_) => return Err(fault("bad_timeout", Value::Null)),
        };
        if let Some(key) = object.keys().next() {
            return Err(fault("unknown_key", json!(key)));
        }
        Ok(Request {
            v,
            id: id.clone(),
            op,
            args,
            timeout_ms,
        })
    }
}

/// The `request.invalid` error for a frame-level fault.
pub fn frame_fault_error(fault: FrameFault) -> StageError {
    request_invalid(fault.reason(), Value::Null)
}

pub fn bad_version_error(expected: u64) -> StageError {
    request_invalid("bad_version", json!({"expected": expected}))
}

pub fn frame_too_large_error(limit: usize) -> StageError {
    StageError::new(
        ErrorCode::RequestInvalid,
        Phase::Parse,
        "request frame exceeds the size limit",
    )
    .with_details(json!({"reason": "frame_too_large", "limit": limit}))
}

/// `driver.invalid_argument` naming the offending JSON pointer.
pub fn invalid_argument(pointer: &str, message: &str) -> StageError {
    StageError::new(ErrorCode::DriverInvalidArgument, Phase::Parse, message)
        .with_details(json!({"pointer": pointer}))
}

/// Refuse any key of `args` not in `allowed`, naming it by pointer.
pub fn check_keys(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), StageError> {
    match args.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(key) => Err(invalid_argument(
            &format!("/args/{key}"),
            &format!("unknown argument `{key}`"),
        )),
        None => Ok(()),
    }
}

pub fn protocol_unsupported(agent: (u64, u64), client: (u64, u64)) -> StageError {
    StageError::new(
        ErrorCode::DriverProtocolUnsupported,
        Phase::Parse,
        "driver client and agent share no protocol version",
    )
    .with_details(json!({
        "agent": {"min": agent.0, "max": agent.1},
        "client": {"min": client.0, "max": client.1},
    }))
    .with_remediation(
        Remediation::for_code(
            ErrorCode::DriverProtocolUnsupported,
            "Use a stage-driver client whose protocol range overlaps the agent's.",
        )
        .docs_ref("docs/plan/areas/driver-contract.md#11-versioning-and-negotiation"),
    )
}

/// A response frame for a failed request. The caller redacts the whole envelope.
pub fn error_frame(
    id: Option<&str>,
    version: u64,
    error: &StageError,
) -> Result<Value, StageError> {
    let error = serde_json::to_value(error).map_err(|error| {
        StageError::new(
            ErrorCode::HarnessInvariantViolation,
            Phase::Execute,
            format!("encode driver error: {error}"),
        )
    })?;
    Ok(json!({"v": version, "id": id, "ok": false, "error": error}))
}

pub fn ok_frame(id: &str, version: u64, result: Value, elapsed_ms: u64) -> Value {
    json!({"v": version, "id": id, "ok": true, "result": result, "elapsed_ms": elapsed_ms})
}

/// Heap one parsed JSON node is charged: its `Value` (32 bytes) three times over. A `Vec` or map
/// grows by doubling, so its capacity can be twice its length, and while it reallocates the old
/// buffer (half the new one) is still alive: at most 3 × the live length.
const NODE_BYTES: usize = 3 * std::mem::size_of::<Value>();
/// Extra heap per object entry (the map node and the key's allocation header).
const ENTRY_OVERHEAD_BYTES: usize = 48;

/// Conservative estimate of the heap a parsed request holds: every node costs a `Value`, strings
/// and keys cost their bytes, objects pay for their map entries. Used to charge queued and
/// in-flight requests (the raw line is freed once parsed; this tree is what stays).
pub fn estimate_value_bytes(value: &Value) -> usize {
    match value {
        Value::String(text) => NODE_BYTES + text.len(),
        Value::Array(items) => NODE_BYTES + items.iter().map(estimate_value_bytes).sum::<usize>(),
        Value::Object(map) => NODE_BYTES + estimate_object_bytes(map),
        Value::Null | Value::Bool(_) | Value::Number(_) => NODE_BYTES,
    }
}

/// The estimate for an object's entries (a request's `args`).
pub fn estimate_object_bytes(map: &Map<String, Value>) -> usize {
    map.iter()
        .map(|(key, value)| ENTRY_OVERHEAD_BYTES + key.len() + estimate_value_bytes(value))
        .sum()
}

/// `request.invalid` for a request whose parsed form would hold too much memory.
pub fn request_too_complex_error(limit: usize) -> StageError {
    StageError::new(
        ErrorCode::RequestInvalid,
        Phase::Parse,
        "request is too large once parsed",
    )
    .with_details(json!({"reason": "too_complex", "limit": limit}))
}
