//! Local macOS platform backend for Stage.
//!
//! Thin OS adapters live behind the seams in this crate: command execution probes, helper
//! invocation, session/account probes and the persistent `stage-viewerd` viewer. Lifecycle,
//! capability resolution, presentation and setup planning are OS-neutral and tested on Linux.
//! No lab-specific account, uid, path, port or display fact is hardcoded here; values come from
//! host config and live probes, and a probe that cannot run yields `unprobed`, never an assumed
//! available fact.
#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

pub mod backend;
pub mod helper;
pub mod plan;
pub mod probe;
pub mod process;
pub mod viewer;

pub use backend::{capability_status_map, probe_summary, MacHostConfig, MacPlatform};
pub use helper::MacHelperClient;
pub use plan::{
    plan_account_setup, plan_daemon_setup, plan_helper_command, AccountPlanInputs,
    DaemonPlanInputs, SetupPlan, SetupPlanStep,
};
pub use probe::{parse_panel_probe, parse_ps_sessions, probe_host_facts, SessionProbe};
pub use process::{CommandOutput, ProcessRunner, SystemProcessRunner};
pub use viewer::{MacViewerDriver, SystemViewerSpawner, ViewerSpawner};
