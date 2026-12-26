//! The seam between the protocol core and a platform (macOS agent, or a fake in tests).

use serde::Serialize;
use stage_core::error::StageError;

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

pub trait DriverBackend: Send + Sync {
    fn session_info(&self, ctx: &OpCtx) -> Result<SessionInfo, StageError>;
}
