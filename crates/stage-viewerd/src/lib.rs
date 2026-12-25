//! Persistent local RFB/Screen Sharing viewer process for one stage session.
//!
//! A `stage-viewerd` owns exactly one RFB connection, keeps the stage session alive, and exposes
//! a private 0600 Unix control socket with status, capture and input operations. It never
//! decides logins, logouts or leases. A dropped connection or an all-black frame taints the
//! viewer and requires a reset; it never silently passes.
#![forbid(unsafe_code)]
#![allow(
    clippy::result_large_err,
    reason = "stage-viewerd returns StageError results across viewer client/server protocol helpers"
)]

pub mod client;
pub mod protocol;
pub mod rfb;
pub mod server;
pub mod transport;

pub use client::{ViewerClient, MAX_VIEWER_REPLY_BYTES};
pub use protocol::{
    input_command_from_request, parse_probe_snapshot, InputCommand, ProbeSnapshot, ViewerStatus,
};
pub use rfb::RfbTransport;
pub use server::{ViewerConfig, ViewerServer, ViewerStateFile};
pub use transport::{ViewerTransport, ViewerTransportError, ViewerTransportErrorKind};
