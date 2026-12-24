//! Minimal scoped privileged installer for Stage's root-owned helper.
//!
//! Supported verbs are exactly `install-helper`, `uninstall-helper`, and `status`. Every verb
//! supports `--plan` dry-run rendering of files, owners/modes, launchd labels and the sudoers
//! drop-in. Execution refuses anything other than root via scoped sudo by the configured owner,
//! verifies code signatures through `stage_macos::signing::SignedArtifactPolicy`, uses shell-free
//! argv with sanitized environments and absolute tool paths, and writes root files atomically
//! through stage-platform store primitives.
#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

pub mod config;
pub mod plan;
pub mod runtime;

pub use config::{
    check_root_owned_file, check_root_owned_path, layout_path_for_installer,
    read_root_file_metadata, IdentityConfig, InstallConfig, RootFileMetadata,
};
pub use plan::{
    check_privileged_invocation, plan_for_verb, plan_install, plan_status, plan_uninstall,
    InstallFileSpec, InstallPlan, InstallPlanStep, InstallVerb,
};
pub use runtime::{
    check_layout_file, check_layout_trust, execute_install, execute_status, execute_uninstall,
    verify_plan_files, StatusReport,
};
