//! The seam between the protocol core and a platform (macOS agent, or a fake in tests).

use serde::Serialize;
use serde_json::{Map, Value};
use stage_core::error::StageError;

use crate::events::EventSink;
use crate::op::OpCtx;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DisplayDescriptor {
    #[serde(rename = "ref")]
    pub reference: String,
    pub width_pt: u32,
    pub height_pt: u32,
    pub scale: u32,
    pub fidelity: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionInfo {
    pub display: DisplayDescriptor,
}

/// Whether an op changes session state (and so passes the run-wide mutation lane, §1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpClass {
    Read,
    Mutation,
}

/// State a connection holds on the platform (a pressed button); released if it disconnects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub kind: String,
    pub key: String,
}

pub trait DriverBackend: Send + Sync {
    fn session_info(&self, ctx: &OpCtx) -> Result<SessionInfo, StageError>;
    /// The backend's own ops (beyond the core's); `None` means the op is unknown.
    fn op_class(&self, op: &str) -> Option<OpClass>;
    fn call(&self, op: &str, args: &Map<String, Value>, ctx: &OpCtx) -> Result<Value, StageError>;
    /// Undo one piece of held state; called once per item when its connection ends.
    fn release(&self, held: &Held) -> Result<(), StageError>;
    /// Hand the backend the sink it emits platform events into.
    fn bind_events(&self, sink: EventSink);
}
