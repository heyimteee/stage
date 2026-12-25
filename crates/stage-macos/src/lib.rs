//! Local macOS platform backend for Stage.
//!
//! Thin OS adapters live behind the seams in this crate: command execution probes, helper
//! invocation, session/account probes and the persistent `stage-viewerd` viewer. Lifecycle,
//! capability resolution, presentation and setup planning are OS-neutral and tested on Linux.
//! No lab-specific account, uid, path, port or display fact is hardcoded here; values come from
//! host config and live probes, and a probe that cannot run yields `unprobed`, never an assumed
//! available fact.
#![forbid(unsafe_code)]
#![allow(
    clippy::result_large_err,
    reason = "stage-macos platform adapters return StageError results from OS probes and lifecycle seams"
)]

pub mod backend;
pub mod console;
pub mod helper;
pub mod plan;
pub mod probe;
pub mod process;
pub mod signing;
pub mod viewer;

pub use backend::{
    capability_status_map, probe_summary, MacHostConfig, MacPlatform, DEFAULT_HELPER_BIN,
    DEFAULT_HELPER_SOCKET, DEFAULT_VIEWER_GRACE_MS,
};
pub use console::{
    console_uid_probe_argv, observe_stage_account, probe_console_identity, StageAccountObservation,
};
pub use helper::{
    helper_channel_execute, helper_channel_plan, send_helper_request, MacHelperClient,
    MAX_HELPER_REPLY_BYTES,
};
#[cfg(feature = "test-seams")]
pub use helper::{
    helper_channel_execute_expecting_peer, helper_channel_plan_expecting_peer,
    send_helper_request_expecting_peer,
};
pub use plan::{
    plan_account_setup, plan_daemon_setup, plan_helper_command, AccountPlanInputs,
    DaemonPlanInputs, SetupPlan, SetupPlanStep,
};
pub use probe::{
    parse_panel_probe, parse_ps_processes, parse_ps_sessions, parse_ps_uid_comm,
    parse_virtual_display_support, probe_host_facts, sip_probe_argv, PsProcess, SessionProbe,
};
pub use process::{CommandOutput, ProcessRunner, SystemProcessRunner};
pub use signing::{
    normalize_certificate_sha256, parse_codesign_metadata, parse_designated_requirement,
    MacSignatureVerifier, SignatureRecord, SignatureVerifier, SignedArtifactPolicy, TrustAnchor,
};
pub use viewer::{
    MacViewerDriver, SystemViewerSpawner, ViewerReceipt, ViewerReceipts, ViewerSpawner,
};
