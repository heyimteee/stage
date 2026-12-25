//! Minimal scoped privileged installer for Stage's root-owned helper.
//!
//! Supported verbs are exactly `install-helper`, `uninstall-helper`, and `status`. Every verb
//! supports `--plan` dry-run rendering of files, owners/modes, launchd labels and the sudoers
//! drop-in. Execution refuses anything other than root via scoped sudo by the configured owner,
//! verifies code signatures through `stage_macos::signing::SignedArtifactPolicy`, uses shell-free
//! argv with sanitized environments and absolute tool paths, and writes root files atomically
//! through stage-platform store primitives.
#![forbid(unsafe_code)]
#![allow(
    clippy::result_large_err,
    reason = "stage-install installer plans and execution return StageError results"
)]

pub mod config;
pub mod plan;
pub mod runtime;

pub use config::{
    check_root_owned_file, check_root_owned_path, layout_path_for_installer,
    read_root_file_metadata, IdentityConfig, InstallConfig, RootFileMetadata,
};
pub use plan::{
    check_privileged_invocation, plan_for_verb, plan_install, plan_install_with_hashes,
    plan_status, plan_uninstall, InstallFileSpec, InstallPlan, InstallPlanStep, InstallVerb,
};
pub use runtime::{
    approve_digest_in_state_dir, check_layout_file, check_layout_trust,
    check_layout_trust_with_verifier, confirm_approval_at_path, confirm_approval_on_tty,
    confirm_approval_with_io, create_private_staging_dir, execute_install, execute_status,
    execute_uninstall, installer_trust_doctor_check, load_pending_approval_request_in_state_dir,
    load_pinned_layout, remove_staging_dir, validate_helper_ping_response, verify_install_trust,
    verify_plan_files, verify_staged_bytes, verify_state_dir, StatusReport,
};
