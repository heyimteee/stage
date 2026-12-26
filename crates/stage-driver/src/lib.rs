#![forbid(unsafe_code)]
//! Stage driver protocol v1: wire format, authenticated transport, server core and client.

pub mod agent;
pub mod backend;
pub mod client;
pub mod exec_spec;
pub mod journal;
pub mod limits;
pub mod token;
pub mod wire;

use stage_core::error::{ErrorCode, Phase, StageError};

/// Placeholder body used while an entry point is not implemented yet.
pub(crate) fn not_implemented(what: &str) -> StageError {
    StageError::new(
        ErrorCode::HarnessInternalError,
        Phase::Execute,
        format!("{what} is not implemented"),
    )
}
