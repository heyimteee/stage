use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::sha256_hex;
use stage_engine::platform::SystemClock;
use stage_macos::process::{ProcessRunner, SystemProcessRunner};
use stage_macos::signing::{
    MacSignatureVerifier, SignatureRecord, SignatureVerifier, SignedArtifactPolicy, TrustAnchor,
};

use crate::config::{
    check_root_owned_file, check_root_owned_path, layout_path_for_installer,
    read_root_file_metadata, verify_path_ancestors, InstallConfig,
};
use crate::plan::{InstallFileSpec, InstallPlan};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusCheck {
    pub id: String,
    pub description: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub schema_version: u32,
    pub installer_path: String,
    pub helper_dest: String,
    pub helper_label: String,
    pub bootstrap_command: String,
    pub installer_trusted: bool,
    pub checks: Vec<StatusCheck>,
}

impl StatusReport {
    pub fn healthy(&self) -> bool {
        self.installer_trusted && self.checks.iter().all(|check| check.ok)
    }

    pub fn first_error(&self) -> Option<StageError> {
        let failed = self.checks.iter().find(|check| !check.ok)?;
        let code = if failed.id.contains("signature")
            || failed.id.contains("trust")
            || failed.id.contains("layout")
        {
            ErrorCode::PolicyHelperIdentityMismatch
        } else {
            ErrorCode::HostIoError
        };
        let mut error = StageError::new(
            code,
            Phase::Preflight,
            format!(
                "installer status check '{}' failed: {}",
                failed.id, failed.detail
            ),
        );
        error.details = json!({
            "check": failed.id,
            "detail": failed.detail,
            "installer_trusted": self.installer_trusted,
        });
        Some(error)
    }
}

fn runtime_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Execute, message)
}

fn command_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostCommandFailed, Phase::Execute, message)
}

fn file_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Execute, message)
}

fn policy_error(reason: &str, message: impl Into<String>) -> StageError {
    let mut error = StageError::new(
        ErrorCode::PolicyHelperIdentityMismatch,
        Phase::Preflight,
        message,
    );
    error.details = json!({"reason": reason});
    error
}

fn validate_argv(argv: &[String]) -> Result<(), StageError> {
    let Some(program) = argv.first() else {
        return Err(runtime_error(
            ErrorCode::HarnessInvariantViolation,
            "installer step has empty argv",
        ));
    };
    if !program.starts_with('/') {
        return Err(runtime_error(
            ErrorCode::HarnessInvariantViolation,
            format!("installer step program is not absolute: {program}"),
        ));
    }
    for arg in argv {
        if arg.contains('\n') || arg.contains('\r') || arg.contains('\0') {
            return Err(runtime_error(
                ErrorCode::HarnessInvariantViolation,
                "installer argv contains control characters",
            ));
        }
        if matches!(arg.as_str(), "sh" | "bash" | "zsh" | "dash" | "-c") {
            return Err(runtime_error(
                ErrorCode::HarnessInvariantViolation,
                format!("installer argv contains shell token: {arg}"),
            ));
        }
    }
    Ok(())
}

fn run_step_command(
    runner: &dyn ProcessRunner,
    argv: &[String],
    tolerate_absent_service: bool,
) -> Result<Option<String>, StageError> {
    validate_argv(argv)?;
    let output = runner.run(argv, 30_000)?;
    if output.success {
        return Ok(None);
    }
    let combined = format!("{}\n{}", output.stdout, output.stderr);
    if tolerate_absent_service
        && (combined.contains("Could not find service")
            || combined.contains("No such process")
            || combined.contains("service not found")
            || combined.contains("not loaded"))
    {
        return Ok(Some(String::from("already absent")));
    }
    let mut error = command_error(format!(
        "installer command failed ({}): {}",
        output
            .exit_code
            .map(|code| code.to_string())
            .unwrap_or_else(|| String::from("signal")),
        argv.first().map(String::as_str).unwrap_or("?")
    ));
    error.details = json!({
        "argv": argv,
        "exit_code": output.exit_code,
        "stdout": output.stdout.trim(),
        "stderr": output.stderr.trim(),
    });
    Err(error)
}

pub fn verify_file_spec(spec: &InstallFileSpec, check_contents: bool) -> Result<(), StageError> {
    verify_path_ancestors("installed_file", &spec.path, true)?;
    let metadata = read_root_file_metadata(&spec.path).map_err(|error| {
        policy_error(
            "missing_or_unreadable_installed_file",
            format!("{}: {}", spec.path.display(), error.message),
        )
    })?;
    check_root_owned_file(&spec.path, &metadata, Some(spec.mode_u32()?))?;
    if metadata.gid != 0 {
        return Err(policy_error(
            "wrong_group",
            format!(
                "{} is owned by gid {} (expected 0)",
                spec.path.display(),
                metadata.gid
            ),
        ));
    }
    if check_contents {
        if let Some(expected) = spec.expected_sha256() {
            let bytes = std::fs::read(&spec.path)
                .map_err(|error| file_error(format!("read {}: {error}", spec.path.display())))?;
            let actual = sha256_hex(&bytes);
            if actual != expected {
                return Err(policy_error(
                    "content_digest_mismatch",
                    format!(
                        "{} content does not match the planned digest",
                        spec.path.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

pub fn verify_plan_files(plan: &InstallPlan) -> Result<(), StageError> {
    for spec in &plan.files {
        verify_file_spec(spec, spec.contents.is_some() || spec.sha256.is_some())?;
    }
    Ok(())
}

pub fn check_installer_binary(path: &Path) -> Result<(), StageError> {
    verify_path_ancestors("installer_path", path, true)?;
    check_root_owned_path(path, Some(0o555))
}

fn load_trust_anchor(path: &Path) -> Result<TrustAnchor, StageError> {
    verify_path_ancestors("trust_anchor_path", path, true)?;
    check_root_owned_path(path, Some(0o444))?;
    let text = std::fs::read_to_string(path)
        .map_err(|error| file_error(format!("read trust anchor {}: {error}", path.display())))?;
    let anchor: TrustAnchor = serde_json::from_str(&text).map_err(|error| {
        policy_error(
            "invalid_trust_anchor",
            format!("trust anchor {} is invalid JSON: {error}", path.display()),
        )
    })?;
    anchor.validate()?;
    if anchor.layout_sha256.is_none() {
        return Err(policy_error(
            "missing_layout_digest",
            "trust anchor must pin the installed layout SHA-256",
        ));
    }
    Ok(anchor)
}

fn verify_layout_digest(config: &InstallConfig, anchor: &TrustAnchor) -> Result<(), StageError> {
    let layout_path = layout_path_for_installer(&config.installer_path);
    let expected = anchor.layout_sha256.as_deref().ok_or_else(|| {
        policy_error(
            "missing_layout_digest",
            "trust anchor does not pin a layout digest",
        )
    })?;
    let bytes = std::fs::read(&layout_path).map_err(|error| {
        file_error(format!(
            "read install layout {}: {error}",
            layout_path.display()
        ))
    })?;
    let actual = sha256_hex(&bytes);
    if actual != expected {
        return Err(policy_error(
            "layout_digest_mismatch",
            format!(
                "install layout {} digest does not match the pinned trust anchor",
                layout_path.display()
            ),
        ));
    }
    Ok(())
}

fn same_identity(left: &TrustAnchor, right: &TrustAnchor) -> Result<bool, StageError> {
    let l = left.normalized()?;
    let r = right.normalized()?;
    Ok(l.identity_name == r.identity_name
        && l.certificate_sha256 == r.certificate_sha256
        && l.designated_requirement == r.designated_requirement)
}

pub(crate) fn resolve_policy(
    config: &InstallConfig,
    bootstrap: bool,
) -> Result<SignedArtifactPolicy, StageError> {
    let configured = config.trust_anchor()?;
    if config.trust_anchor_path.exists() {
        let existing = load_trust_anchor(&config.trust_anchor_path)?;
        if !same_identity(&existing, &configured)? {
            return Err(policy_error(
                "trust_anchor_mismatch",
                "existing root-owned trust anchor does not match the configured Stage identity",
            ));
        }
        verify_layout_digest(config, &existing)?;
        SignedArtifactPolicy::new(existing)
    } else if bootstrap {
        SignedArtifactPolicy::new(configured)
    } else {
        Err(policy_error(
            "trust_anchor_missing",
            format!(
                "trust anchor {} is missing; run bootstrap install-helper via sudo first",
                config.trust_anchor_path.display()
            ),
        ))
    }
}

fn deepest_existing_ancestor(path: &Path) -> Result<PathBuf, StageError> {
    let mut current = path.parent().map(Path::to_path_buf);
    while let Some(dir) = current {
        if dir.exists() {
            return Ok(dir);
        }
        let Some(parent) = dir.parent() else {
            break;
        };
        if parent == dir {
            break;
        }
        current = Some(parent.to_path_buf());
    }
    Err(file_error(format!(
        "no existing trusted ancestor for {}",
        path.display()
    )))
}

/// Create a private 0700 root-owned staging directory via the store ownership-checked primitive.
pub fn create_private_staging_dir(
    config: &InstallConfig,
    label: &str,
) -> Result<PathBuf, StageError> {
    let base = deepest_existing_ancestor(&config.installer_path)?;
    let uid = stage_platform::unix::current_uid()?;
    if uid == 0 {
        verify_path_ancestors("installer_path", &config.installer_path, false)?;
    } else {
        return Err(policy_error(
            "root_required_for_root_temp",
            "private staging directories for root installation require root",
        ));
    }
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = base.join(format!(
        ".stage-install-{label}-{}-{seq}",
        std::process::id()
    ));
    stage_platform::store::create_private_dir_checked(&dir, uid)?;
    Ok(dir)
}

/// Build the `--plan` for `verb` and attach every observable execution check. Runs without
/// root; the signature checks use a private scratch directory of the current user.
pub fn plan_with_checks(
    config: &InstallConfig,
    current_exe: &Path,
    verb: crate::plan::InstallVerb,
    explicit_config: Option<&Path>,
) -> Result<InstallPlan, StageError> {
    let mut plan = crate::plan::plan_for_verb(config, current_exe, verb, true)?;
    let bootstrap =
        verb == crate::plan::InstallVerb::InstallHelper && current_exe != config.installer_path;
    let scratch = create_temp_root_for_verify(config, "plan")?;
    let clock: Arc<dyn stage_engine::platform::Clock> = Arc::new(SystemClock);
    let runner = Arc::new(SystemProcessRunner::new(clock));
    let verifier = MacSignatureVerifier::new(runner, scratch.clone());
    plan.checks = crate::preflight::plan_checks(&crate::preflight::PlanInputs {
        config,
        verb,
        installer_source: current_exe,
        explicit_config,
        bootstrap,
        verifier: &verifier,
    });
    remove_staging_dir(&scratch)?;
    Ok(plan)
}

pub fn remove_staging_dir(path: &Path) -> Result<(), StageError> {
    stage_platform::store::remove_dir_all_if_exists(path)
}

pub fn verify_state_dir(path: &Path) -> Result<String, StageError> {
    verify_path_ancestors("helper_state_dir", path, true)?;
    let dir_meta = std::fs::symlink_metadata(path).map_err(|error| {
        policy_error(
            "helper_state_dir_missing",
            format!("stat helper state dir {}: {error}", path.display()),
        )
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(policy_error(
            "helper_state_dir_not_dir",
            format!(
                "helper state dir {} must be a real directory (no symlink)",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = dir_meta.permissions().mode() & 0o777;
        if dir_meta.uid() != 0 || mode != 0o700 {
            return Err(policy_error(
                "helper_state_dir_metadata",
                format!(
                    "helper state dir {} must be root-owned 0700 (found uid {} mode {:04o})",
                    path.display(),
                    dir_meta.uid(),
                    mode
                ),
            ));
        }
    }
    Ok(format!("{} verified root-owned 0700", path.display()))
}

/// Verify installed layout metadata/ownership/digest against the pinned root trust anchor
/// before trusting it for installed-path verbs or approve.
pub fn load_pinned_layout(current_exe: &Path) -> Result<InstallConfig, StageError> {
    let layout_path = layout_path_for_installer(current_exe);
    let config = check_layout_file(&layout_path)?;
    let anchor = load_trust_anchor(&config.trust_anchor_path)?;
    if !same_identity(&anchor, &config.trust_anchor()?)? {
        return Err(policy_error(
            "trust_anchor_mismatch",
            "installed trust anchor does not match configured Stage identity",
        ));
    }
    verify_layout_digest(&config, &anchor)?;
    Ok(config)
}

fn verify_existing_private_state_dir(
    state_dir: &Path,
    expected_dir_uid: u32,
) -> Result<(), StageError> {
    let metadata = std::fs::symlink_metadata(state_dir).map_err(|error| {
        file_error(format!(
            "stat helper state dir {}: {error}",
            state_dir.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(file_error(format!(
            "helper state dir {} must be a real directory",
            state_dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != expected_dir_uid || metadata.permissions().mode() & 0o777 != 0o700 {
            return Err(StageError::new(
                ErrorCode::PolicyHelperIdentityMismatch,
                Phase::Preflight,
                format!(
                    "helper state dir {} must be mode 0700 owned by uid {expected_dir_uid} (found {:04o} uid {})",
                    state_dir.display(),
                    metadata.permissions().mode() & 0o777,
                    metadata.uid()
                ),
            ));
        }
    }
    Ok(())
}

fn lock_approval_store_checked(
    state_dir: &Path,
    expected_dir_uid: u32,
) -> Result<stage_platform::store::LockGuard, StageError> {
    verify_existing_private_state_dir(state_dir, expected_dir_uid)?;
    stage_platform::store::lock_exclusive(&stage_core::helper::helper_approval_lock_path(state_dir))
}

fn read_approval_store_checked(
    state_dir: &Path,
    expected_dir_uid: u32,
) -> Result<stage_core::helper::HelperApprovalStore, StageError> {
    verify_existing_private_state_dir(state_dir, expected_dir_uid)?;
    let path = stage_core::helper::helper_approval_store_path(state_dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str::<stage_core::helper::HelperApprovalStore>(&text).map_err(
            |error| {
                StageError::new(
                    ErrorCode::PolicyHelperOpUnapproved,
                    Phase::Preflight,
                    format!("parse helper approval store {}: {error}", path.display()),
                )
                .with_details(serde_json::json!({"reason": "approval_store_invalid"}))
            },
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(stage_core::helper::HelperApprovalStore::default())
        }
        Err(error) => Err(file_error(format!(
            "read helper approval store {}: {error}",
            path.display()
        ))),
    }
}

fn write_approval_store_checked(
    state_dir: &Path,
    expected_dir_uid: u32,
    store: &stage_core::helper::HelperApprovalStore,
) -> Result<(), StageError> {
    stage_platform::store::create_private_dir_checked(state_dir, expected_dir_uid)?;
    let path = stage_core::helper::helper_approval_store_path(state_dir);
    let mut text = serde_json::to_string_pretty(store).map_err(|error| {
        StageError::new(
            ErrorCode::HarnessInternalError,
            Phase::Report,
            format!("serialize helper approval store: {error}"),
        )
    })?;
    text.push('\n');
    stage_platform::store::write_atomic_private(&path, text.as_bytes(), 0o600)
}

/// Load the pending request persisted by the helper's read-only Plan action. The installer refuses
/// to approve a bare digest with no matching current-policy, unexpired pending plan.
pub fn load_pending_approval_request_in_state_dir(
    state_dir: &Path,
    digest: &str,
    now_unix: u64,
) -> Result<stage_core::helper::HelperApprovalRequest, StageError> {
    load_pending_approval_request_in_state_dir_for_uid(state_dir, digest, now_unix, 0)
}

#[cfg(feature = "test-seams")]
pub fn load_pending_approval_request_in_state_dir_for_uid(
    state_dir: &Path,
    digest: &str,
    now_unix: u64,
    expected_dir_uid: u32,
) -> Result<stage_core::helper::HelperApprovalRequest, StageError> {
    load_pending_approval_request_in_state_dir_inner(state_dir, digest, now_unix, expected_dir_uid)
}

#[cfg(not(feature = "test-seams"))]
pub(crate) fn load_pending_approval_request_in_state_dir_for_uid(
    state_dir: &Path,
    digest: &str,
    now_unix: u64,
    expected_dir_uid: u32,
) -> Result<stage_core::helper::HelperApprovalRequest, StageError> {
    load_pending_approval_request_in_state_dir_inner(state_dir, digest, now_unix, expected_dir_uid)
}

fn load_pending_approval_request_in_state_dir_inner(
    state_dir: &Path,
    digest: &str,
    now_unix: u64,
    expected_dir_uid: u32,
) -> Result<stage_core::helper::HelperApprovalRequest, StageError> {
    let _lock = lock_approval_store_checked(state_dir, expected_dir_uid)?;
    load_pending_approval_request_locked(state_dir, digest, now_unix, expected_dir_uid)
}

fn load_pending_approval_request_locked(
    state_dir: &Path,
    digest: &str,
    now_unix: u64,
    expected_dir_uid: u32,
) -> Result<stage_core::helper::HelperApprovalRequest, StageError> {
    if !stage_core::helper::valid_approval_digest(digest) {
        return Err(StageError::new(
            ErrorCode::ConfigUsageInvalid,
            Phase::Parse,
            "approval digest must be 64 hexadecimal characters",
        ));
    }
    let digest = digest.to_ascii_lowercase();
    let store = read_approval_store_checked(state_dir, expected_dir_uid)?;
    let Some(request) = store
        .pending
        .iter()
        .find(|pending| pending.digest.eq_ignore_ascii_case(&digest))
    else {
        return Err(StageError::new(
            ErrorCode::PolicyApprovalRequired,
            Phase::Preflight,
            format!(
                "no pending approval request is bound to digest {digest}; request the operation plan through the helper first"
            ),
        )
        .with_details(serde_json::json!({"reason": "pending_approval_missing"})));
    };
    if request.policy_digest != stage_core::helper::helper_policy_digest() {
        return Err(StageError::new(
            ErrorCode::PolicyApprovalRequired,
            Phase::Preflight,
            "pending approval request is bound to a stale helper policy digest; request a fresh plan"
                .to_owned(),
        )
        .with_details(serde_json::json!({"reason": "pending_policy_mismatch"})));
    }
    if now_unix >= request.expires_at_unix {
        return Err(StageError::new(
            ErrorCode::PolicyApprovalExpired,
            Phase::Preflight,
            format!("pending approval request for digest {digest} is expired"),
        )
        .with_details(serde_json::json!({"reason": "pending_approval_expired"})));
    }
    let expected_digest = stage_core::helper::helper_approval_digest(&request.op, &request.effects)
        .map_err(|error| {
            StageError::new(
                ErrorCode::HarnessInternalError,
                Phase::Preflight,
                format!("compute pending approval digest: {error}"),
            )
        })?;
    if request.digest != expected_digest {
        return Err(StageError::new(
            ErrorCode::PolicyApprovalRequired,
            Phase::Preflight,
            "pending approval request digest does not match its bound operation and action list",
        )
        .with_details(serde_json::json!({"reason": "pending_approval_drift"})));
    }
    let canonical = request.rederive_verified().map_err(|message| {
        StageError::new(
            ErrorCode::PolicyApprovalRequired,
            Phase::Preflight,
            format!("pending approval request failed plan re-derivation: {message}"),
        )
        .with_details(serde_json::json!({"reason": "pending_approval_drift"}))
    })?;
    if !canonical.digest.eq_ignore_ascii_case(&digest) {
        return Err(StageError::new(
            ErrorCode::PolicyApprovalRequired,
            Phase::Preflight,
            "pending approval request re-derived a different digest",
        )
        .with_details(serde_json::json!({"reason": "pending_approval_drift"})));
    }
    Ok(canonical)
}

/// Write a single-use approval bound to `digest` into the root-private helper store. Only
/// `sudo stage-install approve <digest>` invokes this path after loading the pending request and
/// collecting an explicit typed TTY confirmation.
pub fn approve_digest_in_state_dir(
    state_dir: &Path,
    digest: &str,
    approved_by_uid: u32,
    now_unix: u64,
) -> Result<serde_json::Value, StageError> {
    approve_digest_in_state_dir_for_uid(state_dir, digest, approved_by_uid, now_unix, 0)
}

#[cfg(feature = "test-seams")]
pub fn approve_digest_in_state_dir_for_uid(
    state_dir: &Path,
    digest: &str,
    approved_by_uid: u32,
    now_unix: u64,
    expected_dir_uid: u32,
) -> Result<serde_json::Value, StageError> {
    approve_digest_in_state_dir_inner(
        state_dir,
        digest,
        approved_by_uid,
        now_unix,
        expected_dir_uid,
    )
}

#[cfg(not(feature = "test-seams"))]
pub(crate) fn approve_digest_in_state_dir_for_uid(
    state_dir: &Path,
    digest: &str,
    approved_by_uid: u32,
    now_unix: u64,
    expected_dir_uid: u32,
) -> Result<serde_json::Value, StageError> {
    approve_digest_in_state_dir_inner(
        state_dir,
        digest,
        approved_by_uid,
        now_unix,
        expected_dir_uid,
    )
}

fn approve_digest_in_state_dir_inner(
    state_dir: &Path,
    digest: &str,
    approved_by_uid: u32,
    now_unix: u64,
    expected_dir_uid: u32,
) -> Result<serde_json::Value, StageError> {
    let _lock = lock_approval_store_checked(state_dir, expected_dir_uid)?;
    let request =
        load_pending_approval_request_locked(state_dir, digest, now_unix, expected_dir_uid)?;
    let digest = request.digest.clone();
    let mut store = read_approval_store_checked(state_dir, expected_dir_uid)?;
    let id = format!("apr-approve-{now_unix}-{}", store.records.len() + 1);
    let expires_at_unix = now_unix.saturating_add(stage_core::helper::HELPER_APPROVAL_TTL_SECS);
    store.schema_version = 1;
    store
        .records
        .push(stage_core::helper::HelperApprovalRecord {
            id: id.clone(),
            op_digest: digest.clone(),
            policy_digest: stage_core::helper::helper_policy_digest(),
            summary: request.summary.clone(),
            approved_by_uid,
            created_at_unix: now_unix,
            expires_at_unix,
            used_at_unix: None,
        });
    store.pending.retain(|pending| pending.digest != digest);
    write_approval_store_checked(state_dir, expected_dir_uid, &store)?;
    drop(_lock);
    Ok(json!({
        "verb": "approve",
        "digest": digest,
        "approval_id": id,
        "expires_at_unix": expires_at_unix,
        "state_dir": state_dir.display().to_string(),
        "single_use": true,
        "summary": request.render_summary(),
        "approval_request": request,
    }))
}

pub fn confirm_approval_with_io(
    request: &stage_core::helper::HelperApprovalRequest,
    reader: &mut dyn std::io::BufRead,
    writer: &mut dyn std::io::Write,
) -> Result<(), StageError> {
    write!(
        writer,
        "Type the approval digest {} to confirm: ",
        request.digest
    )
    .and_then(|()| writer.flush())
    .map_err(|error| file_error(format!("write approval confirmation prompt: {error}")))?;
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|error| file_error(format!("read approval confirmation from TTY: {error}")))?;
    if read == 0 || line.trim().to_ascii_lowercase() != request.digest {
        return Err(StageError::new(
            ErrorCode::PolicyApprovalDenied,
            Phase::Preflight,
            "typed approval confirmation did not match the approval digest",
        )
        .with_details(serde_json::json!({"reason": "typed_confirmation_mismatch"})));
    }
    Ok(())
}

/// Require a local controlling terminal at `tty_path` (`/dev/tty` in production) and an explicit
/// typed digest confirmation read from that terminal, never from stdin or an env/file input.
pub fn confirm_approval_at_path(
    request: &stage_core::helper::HelperApprovalRequest,
    tty_path: &Path,
) -> Result<(), StageError> {
    let mut tty = stage_platform::unix::open_tty_read_write(tty_path).map_err(|error| {
            StageError::new(
                ErrorCode::PolicyApprovalRequired,
                Phase::Preflight,
                format!(
                    "approval requires an interactive local TTY at {}; refusing without a terminal ({error})",
                    tty_path.display()
                ),
            )
            .with_details(serde_json::json!({"reason": "tty_required"}))
        })?;
    let read_tty = tty.try_clone().map_err(|error| {
        file_error(format!(
            "clone approval terminal {}: {error}",
            tty_path.display()
        ))
    })?;
    let mut reader = std::io::BufReader::new(read_tty);
    confirm_approval_with_io(request, &mut reader, &mut tty)
}

pub fn confirm_approval_on_tty(
    request: &stage_core::helper::HelperApprovalRequest,
) -> Result<(), StageError> {
    confirm_approval_at_path(request, Path::new("/dev/tty"))
}

fn create_temp_root_for_verify(config: &InstallConfig, label: &str) -> Result<PathBuf, StageError> {
    let uid = stage_platform::unix::current_uid()?;
    if uid == 0 {
        return create_private_staging_dir(config, label);
    }
    let base = std::env::temp_dir();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = base.join(format!(
        ".stage-install-{label}-{}-{seq}",
        std::process::id()
    ));
    stage_platform::store::create_private_dir_checked(&dir, uid)?;
    Ok(dir)
}

fn verify_signatures(
    config: &InstallConfig,
    policy: &SignedArtifactPolicy,
    verifier: &dyn SignatureVerifier,
    installer_path: &Path,
    helper_path: &Path,
) -> Result<(SignatureRecord, SignatureRecord), StageError> {
    let installer = policy.verify_expected(
        verifier,
        installer_path,
        Some(&config.installer_identifier),
        None,
    )?;
    let helper =
        policy.verify_expected(verifier, helper_path, Some(&config.helper_identifier), None)?;
    Ok((installer, helper))
}

/// Every directory the installer writes a file into.
fn install_dirs(config: &InstallConfig) -> BTreeSet<PathBuf> {
    let layout = layout_path_for_installer(&config.installer_path);
    [
        &config.installer_path,
        &config.helper_dest,
        &config.helper_plist_path,
        &config.sudoers_path,
        &config.trust_anchor_path,
        &layout,
    ]
    .into_iter()
    .filter_map(|path| path.parent().map(Path::to_path_buf))
    .collect()
}

/// Remove temp files a crashed trusted write left in an install directory: exact writer temp
/// names, regular root-owned files only. Each removal is reported on stderr and returned.
pub fn remove_stale_install_temps(config: &InstallConfig) -> Result<Vec<PathBuf>, StageError> {
    let mut removed = Vec::new();
    for dir in install_dirs(config) {
        for name in stage_platform::store::remove_stale_trusted_temps(&dir, ROOT_UID, ROOT_UID)? {
            let path = dir.join(name);
            eprintln!("stage-install: removed stale temp file {}", path.display());
            removed.push(path);
        }
    }
    Ok(removed)
}

/// The only owner the installer writes: root:wheel (uid 0, gid 0 on macOS).
const ROOT_UID: u32 = 0;

fn installed_file_owner(spec: &InstallFileSpec) -> Result<(u32, u32), StageError> {
    match (spec.owner.as_str(), spec.group.as_str()) {
        ("root", "wheel") => Ok((ROOT_UID, 0)),
        (owner, group) => Err(runtime_error(
            ErrorCode::HarnessInvariantViolation,
            format!(
                "install file {} has unsupported owner {owner}:{group}; only root:wheel is installed",
                spec.path.display()
            ),
        )),
    }
}

fn write_bytes_to(
    spec: &InstallFileSpec,
    bytes: &[u8],
    content_check: bool,
) -> Result<(), StageError> {
    let parent = spec
        .path
        .parent()
        .ok_or_else(|| file_error(format!("{} has no parent directory", spec.path.display())))?;
    if !parent.exists() {
        return Err(file_error(format!(
            "parent directory {} was not created before write",
            parent.display()
        )));
    }
    verify_path_ancestors("install_write", &spec.path, true)?;
    // Installed files live in root-owned, non-private directories (0755); the private writer
    // would reject those parents. The trusted writer pins the parent fd and sets owner and mode
    // on the temp before the atomic rename.
    let (uid, gid) = installed_file_owner(spec)?;
    stage_platform::store::write_atomic_trusted_file(
        &spec.path,
        bytes,
        stage_platform::store::TrustedFileSpec {
            uid,
            gid,
            mode: spec.mode_u32()?,
        },
        ROOT_UID,
    )?;
    verify_file_spec(spec, content_check)
}

fn read_staged(path: &Path) -> Result<Vec<u8>, StageError> {
    std::fs::read(path).map_err(|error| file_error(format!("read {}: {error}", path.display())))
}

/// Re-check staged bytes against the planned digest before writing them to an installed path;
/// a staged copy tampered after signature verification is refused (`staged_bytes_changed`).
pub fn verify_staged_bytes(spec: &InstallFileSpec, bytes: &[u8]) -> Result<(), StageError> {
    if let Some(expected) = spec.expected_sha256() {
        let actual = sha256_hex(bytes);
        if actual != expected {
            return Err(policy_error(
                "staged_bytes_changed",
                format!(
                    "staged bytes for {} changed after verification (expected {}, got {})",
                    spec.path.display(),
                    expected,
                    actual
                ),
            ));
        }
    }
    Ok(())
}

struct InstallStepContext<'a> {
    plan: &'a InstallPlan,
    config: &'a InstallConfig,
    verifier: &'a dyn SignatureVerifier,
    policy: &'a SignedArtifactPolicy,
    runner: &'a dyn ProcessRunner,
    staged: &'a BTreeMap<PathBuf, PathBuf>,
    records: &'a BTreeMap<PathBuf, SignatureRecord>,
}

impl InstallStepContext<'_> {
    fn apply(&self, step: &crate::plan::InstallPlanStep) -> Result<(), StageError> {
        let InstallStepContext {
            plan,
            config,
            verifier,
            policy,
            runner,
            staged,
            records,
        } = *self;
        let in_process = step.in_process.as_deref().unwrap_or("");
        match step.kind.as_str() {
            "verify-signature" => Ok(()),
            "command" => {
                let tolerate = step.id == "bootout-launch-daemon";
                run_step_command(runner, &step.argv, tolerate).map(|_| ())
            }
            "write-file" => {
                let spec = step.file.as_ref().ok_or_else(|| {
                    runtime_error(
                        ErrorCode::HarnessInvariantViolation,
                        "write-file step has no file spec",
                    )
                })?;
                if let Some(staged_path) = staged.get(&spec.path) {
                    let bytes = read_staged(staged_path)?;
                    verify_staged_bytes(spec, &bytes)?;
                    write_bytes_to(spec, &bytes, false)?;
                    let record = records.get(&spec.path).ok_or_else(|| {
                        runtime_error(
                            ErrorCode::HarnessInvariantViolation,
                            "missing staged signature record",
                        )
                    })?;
                    let identifier = if spec.path == config.installer_path {
                        &config.installer_identifier
                    } else {
                        &config.helper_identifier
                    };
                    let cdhash = record.cdhash.as_deref().ok_or_else(|| {
                        policy_error("missing_cdhash", "staged artifact record has no CDHash")
                    })?;
                    policy.verify_expected(verifier, &spec.path, Some(identifier), Some(cdhash))?;
                    Ok(())
                } else if let Some(contents) = &spec.contents {
                    write_bytes_to(spec, contents.as_bytes(), true)
                } else {
                    Err(runtime_error(
                        ErrorCode::HarnessInvariantViolation,
                        format!(
                            "plan write step for {} has no contents",
                            spec.path.display()
                        ),
                    ))
                }
            }
            other => match in_process {
                "rename_sudoers" if other == "atomic-move" => {
                    let temp = config.sudoers_temp_path()?;
                    let final_spec = step.file.as_ref().ok_or_else(|| {
                        runtime_error(
                            ErrorCode::HarnessInvariantViolation,
                            "sudoers move step has no final spec",
                        )
                    })?;
                    let temp_meta = read_root_file_metadata(&temp)?;
                    check_root_owned_file(&temp, &temp_meta, Some(0o440))?;
                    stage_platform::store::rename_file(&temp, &final_spec.path)?;
                    verify_file_spec(final_spec, true)
                }
                "verify_installed" => {
                    verify_plan_files(plan)?;
                    for path in [&config.installer_path, &config.helper_dest] {
                        let record = records.get(path).ok_or_else(|| {
                            runtime_error(
                                ErrorCode::HarnessInvariantViolation,
                                "missing installed signature record",
                            )
                        })?;
                        let identifier = if path == &config.installer_path {
                            &config.installer_identifier
                        } else {
                            &config.helper_identifier
                        };
                        let cdhash = record.cdhash.as_deref().ok_or_else(|| {
                            policy_error(
                                "missing_cdhash",
                                "installed artifact record has no CDHash",
                            )
                        })?;
                        policy.verify_expected(verifier, path, Some(identifier), Some(cdhash))?;
                    }
                    let print_argv = vec![
                        String::from("/bin/launchctl"),
                        String::from("print"),
                        format!("system/{}", config.helper_label),
                    ];
                    validate_argv(&print_argv)?;
                    let output = runner.run(&print_argv, 15_000)?;
                    if !output.success {
                        return Err(command_error(format!(
                            "LaunchDaemon label {} is not loaded after bootstrap",
                            config.helper_label
                        )));
                    }
                    Ok(())
                }
                "verify_state_dir" => {
                    let path = step.target_path.as_deref().ok_or_else(|| {
                        runtime_error(
                            ErrorCode::HarnessInvariantViolation,
                            "verify_state_dir step has no target path",
                        )
                    })?;
                    verify_state_dir(path)?;
                    Ok(())
                }
                "verify_installer_trust" => {
                    check_installer_binary(&config.installer_path)?;
                    policy.verify_expected(
                        verifier,
                        &config.installer_path,
                        Some(&config.installer_identifier),
                        None,
                    )?;
                    Ok(())
                }
                "remove_file" => {
                    let path = step.target_path.as_deref().ok_or_else(|| {
                        runtime_error(
                            ErrorCode::HarnessInvariantViolation,
                            "remove step has no target path",
                        )
                    })?;
                    stage_platform::store::remove_file_if_exists(path)
                }
                "verify_removed" => verify_removed_check(config, runner),
                other => Err(runtime_error(
                    ErrorCode::HarnessInvariantViolation,
                    format!("unknown installer in-process action '{other}'"),
                )),
            },
        }
    }
}

fn rollback_install(
    written: &[PathBuf],
    config: &InstallConfig,
    runner: &dyn ProcessRunner,
) -> Vec<String> {
    let mut errors = Vec::new();
    let bootout = vec![
        String::from("/bin/launchctl"),
        String::from("bootout"),
        format!("system/{}", config.helper_label),
    ];
    if let Err(error) = run_step_command(runner, &bootout, true) {
        errors.push(format!("bootout: {}", error.message));
    }
    for path in written.iter().rev() {
        if let Err(error) = stage_platform::store::remove_file_if_exists(path) {
            errors.push(format!("remove {}: {}", path.display(), error.message));
        }
    }
    let temp = config.sudoers_temp_path().ok();
    if let Some(temp) = temp {
        if let Err(error) = stage_platform::store::remove_file_if_exists(&temp) {
            errors.push(format!("remove temp sudoers: {}", error.message));
        }
    }
    errors
}

pub fn execute_install(
    config: &InstallConfig,
    installer_source: &Path,
    bootstrap: bool,
    verifier: &dyn SignatureVerifier,
    runner: &dyn ProcessRunner,
) -> Result<serde_json::Value, StageError> {
    config.validate()?;
    if !bootstrap {
        check_installer_binary(&config.installer_path)?;
    }
    let policy = resolve_policy(config, bootstrap)?;
    let staging = create_private_staging_dir(config, "bootstrap")?;
    let outcome = (|| -> Result<serde_json::Value, StageError> {
        // Read each source once and stage root-owned 0600 copies; verify signatures on the copies.
        let installer_bytes = read_staged(installer_source)
            .map_err(|error| file_error(format!("read installer source: {}", error.message)))?;
        let helper_bytes = read_staged(&config.helper_source)
            .map_err(|error| file_error(format!("read helper source: {}", error.message)))?;
        let staged_installer = staging.join("installer.bin");
        let staged_helper = staging.join("helper.bin");
        stage_platform::store::write_atomic_private(&staged_installer, &installer_bytes, 0o600)?;
        stage_platform::store::write_atomic_private(&staged_helper, &helper_bytes, 0o600)?;
        let (installer_record, helper_record) =
            verify_signatures(config, &policy, verifier, &staged_installer, &staged_helper)?;
        if installer_record.cdhash.is_none() || helper_record.cdhash.is_none() {
            return Err(policy_error(
                "missing_cdhash",
                "staged artifact signature did not provide a CDHash",
            ));
        }
        let installer_sha = sha256_hex(&installer_bytes);
        let helper_sha = sha256_hex(&helper_bytes);
        let plan = crate::plan::plan_install_with_hashes(
            config,
            installer_source,
            &installer_sha,
            &helper_sha,
            false,
        )?;
        let mut staged = BTreeMap::new();
        staged.insert(config.installer_path.clone(), staged_installer);
        staged.insert(config.helper_dest.clone(), staged_helper);
        let mut records = BTreeMap::new();
        records.insert(config.installer_path.clone(), installer_record);
        records.insert(config.helper_dest.clone(), helper_record);
        for step in &plan.steps {
            if step.kind == "command" {
                validate_argv(&step.argv)?;
            }
        }
        let stale_temps = remove_stale_install_temps(config)?;
        let mut written: Vec<PathBuf> = Vec::new();
        for step in &plan.steps {
            let context = InstallStepContext {
                plan: &plan,
                config,
                verifier,
                policy: &policy,
                runner,
                staged: &staged,
                records: &records,
            };
            if let Err(error) = context.apply(step) {
                let rollback_errors = rollback_install(&written, config, runner);
                if rollback_errors.is_empty() {
                    return Err(error);
                }
                let mut cleanup = StageError::new(
                    ErrorCode::CleanupIncomplete,
                    Phase::Cleanup,
                    format!(
                        "{}; rollback incomplete: {}",
                        error.message.clone(),
                        rollback_errors.join("; ")
                    ),
                );
                cleanup.details = json!({
                    "primary_code": error.code.as_str(),
                    "rollback_errors": rollback_errors,
                });
                return Err(cleanup);
            }
            if step.kind == "write-file" || step.in_process.as_deref() == Some("atomic-move") {
                if let Some(spec) = &step.file {
                    written.push(spec.path.clone());
                }
            }
        }
        Ok(json!({
            "verb": "install-helper",
            "installed": true,
            "installer": config.installer_path,
            "helper": config.helper_dest,
            "helper_label": config.helper_label,
            "sudoers_drop_in": config.sudoers_path,
            "trust_anchor": config.trust_anchor_path,
            "layout": layout_path_for_installer(&config.installer_path),
            "bootstrap": bootstrap,
            "removed_stale_temps": stale_temps,
        }))
    })();
    let cleanup = remove_staging_dir(&staging);
    let result = match (outcome, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup_error)) => Err(file_error(format!(
            "remove staging dir {}: {}",
            staging.display(),
            cleanup_error.message
        ))),
        (Err(error), Err(cleanup_error)) => {
            let mut combined = error;
            combined.details["staging_cleanup_error"] = json!(cleanup_error.message);
            Err(combined)
        }
    };
    result
}

pub fn execute_uninstall(
    config: &InstallConfig,
    verifier: &dyn SignatureVerifier,
    runner: &dyn ProcessRunner,
) -> Result<serde_json::Value, StageError> {
    config.validate()?;
    check_installer_binary(&config.installer_path)?;
    let policy = resolve_policy(config, false)?;
    if config.helper_dest.exists() {
        policy.verify_expected(
            verifier,
            &config.helper_dest,
            Some(&config.helper_identifier),
            None,
        )?;
    }
    policy.verify_expected(
        verifier,
        &config.installer_path,
        Some(&config.installer_identifier),
        None,
    )?;
    let plan = crate::plan::plan_uninstall(config, false)?;
    let mut first_error: Option<StageError> = None;
    let empty_staged = BTreeMap::new();
    let empty_records = BTreeMap::new();
    for step in &plan.steps {
        if step.kind == "command" {
            validate_argv(&step.argv)?;
        }
        let context = InstallStepContext {
            plan: &plan,
            config,
            verifier,
            policy: &policy,
            runner,
            staged: &empty_staged,
            records: &empty_records,
        };
        if let Err(error) = context.apply(step) {
            if step.id == "verify-removed" {
                return Err(error);
            }
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    verify_removed_check(config, runner)?;
    let stale_temps = remove_stale_install_temps(config)?;
    Ok(json!({
        "verb": "uninstall-helper",
        "removed": true,
        "removed_files": plan.removed_files,
        "removed_stale_temps": stale_temps,
        "helper_label": config.helper_label,
    }))
}

fn verify_removed_check(
    config: &InstallConfig,
    runner: &dyn ProcessRunner,
) -> Result<(), StageError> {
    let temp = config.sudoers_temp_path()?;
    for path in [
        config.installer_path.clone(),
        config.helper_dest.clone(),
        config.helper_plist_path.clone(),
        config.helper_socket_path.clone(),
        config.trust_anchor_path.clone(),
        layout_path_for_installer(&config.installer_path),
        config.sudoers_path.clone(),
        temp,
    ] {
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                return Err(policy_error(
                    "removal_incomplete",
                    format!("{} still exists after uninstall", path.display()),
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(file_error(format!(
                    "inspect {} after uninstall: {error}",
                    path.display()
                )))
            }
        }
    }
    let print_argv = vec![
        String::from("/bin/launchctl"),
        String::from("print"),
        format!("system/{}", config.helper_label),
    ];
    validate_argv(&print_argv)?;
    let output = runner.run(&print_argv, 15_000)?;
    if output.success {
        return Err(policy_error(
            "removal_incomplete",
            format!("LaunchDaemon label {} is still loaded", config.helper_label),
        ));
    }
    Ok(())
}

fn expect_file_check(
    path: &Path,
    expected_mode: u32,
    require_ancestors: bool,
    ancestors_name: &str,
) -> Result<String, StageError> {
    if require_ancestors {
        verify_path_ancestors(ancestors_name, path, true)?;
    }
    let metadata = read_root_file_metadata(path)?;
    check_root_owned_file(path, &metadata, Some(expected_mode))?;
    Ok(format!(
        "{} verified mode {expected_mode:04o}",
        path.display()
    ))
}

pub fn verify_install_trust(
    config: &InstallConfig,
    verifier: &dyn SignatureVerifier,
) -> Result<TrustAnchor, StageError> {
    config.validate()?;
    for (name, path) in [
        ("installer_path", &config.installer_path),
        ("helper_dest", &config.helper_dest),
        ("helper_plist_path", &config.helper_plist_path),
        ("sudoers_path", &config.sudoers_path),
        ("trust_anchor_path", &config.trust_anchor_path),
    ] {
        verify_path_ancestors(name, path, true)?;
    }
    let layout_path = layout_path_for_installer(&config.installer_path);
    verify_path_ancestors("layout_path", &layout_path, true)?;
    let anchor = load_trust_anchor(&config.trust_anchor_path)?;
    if !same_identity(&anchor, &config.trust_anchor()?)? {
        return Err(policy_error(
            "trust_anchor_mismatch",
            "installed trust anchor does not match configured identity",
        ));
    }
    verify_file_spec(
        &InstallFileSpec {
            path: layout_path,
            mode: String::from("0444"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        false,
    )?;
    verify_layout_digest(config, &anchor)?;
    verify_state_dir(&config.helper_state_dir)?;
    let policy = SignedArtifactPolicy::new(anchor.clone())?;
    verify_file_spec(
        &InstallFileSpec {
            path: config.installer_path.clone(),
            mode: String::from("0555"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        false,
    )?;
    verify_file_spec(
        &InstallFileSpec {
            path: config.helper_dest.clone(),
            mode: String::from("0555"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        false,
    )?;
    verify_file_spec(
        &InstallFileSpec {
            path: config.helper_plist_path.clone(),
            mode: String::from("0644"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        false,
    )?;
    let sudoers_spec = InstallFileSpec {
        path: config.sudoers_path.clone(),
        mode: String::from("0440"),
        owner: String::from("root"),
        group: String::from("wheel"),
        source: None,
        contents: Some(config.sudoers_content()?),
        sha256: Some(sha256_hex(config.sudoers_content()?.as_bytes())),
    };
    verify_file_spec(&sudoers_spec, true)?;
    policy.verify_expected(
        verifier,
        &config.installer_path,
        Some(&config.installer_identifier),
        None,
    )?;
    policy.verify_expected(
        verifier,
        &config.helper_dest,
        Some(&config.helper_identifier),
        None,
    )?;
    Ok(anchor)
}

/// Validate an authenticated helper-channel ping reply against the installed config binding.
pub fn validate_helper_ping_response(
    response: &stage_core::helper::HelperChannelResponse,
    config: &InstallConfig,
) -> Result<String, StageError> {
    if !response.ok {
        return Err(policy_error(
            "helper_channel_unhealthy",
            response
                .error
                .clone()
                .unwrap_or_else(|| String::from("helper channel ping failed")),
        ));
    }
    let expected_policy = stage_core::helper::helper_policy_digest();
    if response.policy_digest.as_deref() != Some(expected_policy.as_str())
        || response.stage_account.as_deref() != Some(config.stage_account.as_str())
        || response.stage_uid != Some(config.stage_uid)
    {
        return Err(policy_error(
            "helper_channel_binding_mismatch",
            "helper channel ping did not match configured policy/stage account/uid",
        ));
    }
    Ok(format!(
        "serving at {} (policy {}, stage {} uid {})",
        config.helper_socket_path.display(),
        expected_policy,
        config.stage_account,
        config.stage_uid
    ))
}

pub fn execute_status(
    config: &InstallConfig,
    current_exe: &Path,
    verifier: &dyn SignatureVerifier,
    runner: &dyn ProcessRunner,
) -> StatusReport {
    let mut checks = Vec::new();
    let mut push = |id: &str, description: &str, result: Result<String, StageError>| {
        let (ok, detail) = match result {
            Ok(detail) => (true, detail),
            Err(error) => (false, format!("{}: {}", error.code.as_str(), error.message)),
        };
        checks.push(StatusCheck {
            id: id.to_owned(),
            description: description.to_owned(),
            ok,
            detail,
        });
    };
    let installer_trust = check_installer_binary(current_exe).and_then(|()| {
        if current_exe == config.installer_path {
            Ok(())
        } else {
            Err(policy_error(
                "installer_path_mismatch",
                format!(
                    "running installer {} does not match configured installed path {}",
                    current_exe.display(),
                    config.installer_path.display()
                ),
            ))
        }
    });
    let installer_trusted = installer_trust.is_ok();
    push(
        "check-installer-binary",
        "installer binary is root-owned, non-writable, at configured path with trusted ancestors",
        installer_trust.map(|()| format!("{} trusted", config.installer_path.display())),
    );
    let anchor_result = load_trust_anchor(&config.trust_anchor_path).and_then(|anchor| {
        if !same_identity(&anchor, &config.trust_anchor()?)? {
            return Err(policy_error(
                "trust_anchor_mismatch",
                "installed trust anchor does not match configured identity",
            ));
        }
        let layout_spec = InstallFileSpec {
            path: layout_path_for_installer(&config.installer_path),
            mode: String::from("0444"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        };
        verify_file_spec(&layout_spec, false)?;
        verify_layout_digest(config, &anchor)?;
        Ok(anchor)
    });
    push(
        "check-trust-anchor",
        "root-owned trust anchor matches configured Stage identity and pins layout digest",
        anchor_result
            .as_ref()
            .map(|anchor| {
                format!(
                    "pinned certificate {} requirement {}",
                    anchor.certificate_sha256, anchor.designated_requirement
                )
            })
            .map_err(Clone::clone),
    );
    let policy = match anchor_result {
        Ok(anchor) => SignedArtifactPolicy::new(anchor).ok(),
        Err(_) => None,
    };
    push(
        "check-installer-signature",
        "installer satisfies pinned identity, identifier, designated requirement and CDHash",
        match &policy {
            Some(policy) => policy
                .verify_expected(
                    verifier,
                    &config.installer_path,
                    Some(&config.installer_identifier),
                    None,
                )
                .map(|record| {
                    format!(
                        "signed identifier {} cdhash {}",
                        record.identifier.as_deref().unwrap_or("-"),
                        record.cdhash.as_deref().unwrap_or("-")
                    )
                }),
            None => Err(policy_error(
                "trust_anchor_unavailable",
                "cannot verify installer signature without a valid trust anchor",
            )),
        },
    );
    push(
        "check-helper-signature",
        "helper satisfies pinned identity, identifier, designated requirement and CDHash",
        match &policy {
            Some(policy) => policy
                .verify_expected(
                    verifier,
                    &config.helper_dest,
                    Some(&config.helper_identifier),
                    None,
                )
                .map(|record| {
                    format!(
                        "signed identifier {} cdhash {}",
                        record.identifier.as_deref().unwrap_or("-"),
                        record.cdhash.as_deref().unwrap_or("-")
                    )
                }),
            None => Err(policy_error(
                "trust_anchor_unavailable",
                "cannot verify helper signature without a valid trust anchor",
            )),
        },
    );
    for (id, name, path, mode, description) in [
        (
            "check-helper-binary",
            "helper_dest",
            config.helper_dest.clone(),
            0o555,
            "helper binary is root-owned and non-writable with trusted ancestors",
        ),
        (
            "check-launch-daemon-plist",
            "helper_plist_path",
            config.helper_plist_path.clone(),
            0o644,
            "LaunchDaemon plist is root-owned (0644) with trusted ancestors",
        ),
        (
            "check-layout",
            "layout_path",
            layout_path_for_installer(&config.installer_path),
            0o444,
            "install layout is root-owned read-only (0444) and matches trust digest",
        ),
        (
            "check-trust-anchor-file",
            "trust_anchor_path",
            config.trust_anchor_path.clone(),
            0o444,
            "trust anchor file is root-owned read-only (0444)",
        ),
    ] {
        push(id, description, expect_file_check(&path, mode, true, name));
    }
    push(
        "check-helper-state-dir",
        "helper state dir is root-owned 0700 with trusted ancestors",
        verify_state_dir(&config.helper_state_dir),
    );
    push(
        "check-helper-serving",
        "helper channel answers authenticated ping receipt with matching policy/stage binding",
        (|| -> Result<String, StageError> {
            let request = stage_core::helper::HelperChannelRequest {
                request_id: format!("installer-status-{}", std::process::id()),
                action: stage_core::helper::HelperChannelAction::Ping,
            };
            let response =
                stage_macos::send_helper_request(&config.helper_socket_path, &request, 5_000)?;
            validate_helper_ping_response(&response, config)
        })(),
    );
    push(
        "check-sudoers-drop-in",
        "sudoers drop-in is root-owned 0440 and matches the exact scoped verbs",
        (|| -> Result<String, StageError> {
            verify_path_ancestors("sudoers_path", &config.sudoers_path, true)?;
            let root_metadata = read_root_file_metadata(&config.sudoers_path)?;
            check_root_owned_file(&config.sudoers_path, &root_metadata, Some(0o440))?;
            let text = std::fs::read_to_string(&config.sudoers_path)
                .map_err(|error| file_error(format!("read sudoers drop-in: {error}")))?;
            if text != config.sudoers_content()? {
                return Err(policy_error(
                    "sudoers_drift",
                    "installed sudoers drop-in does not match the scoped verb policy",
                ));
            }
            Ok(format!(
                "{} matches scoped drop-in",
                config.sudoers_path.display()
            ))
        })(),
    );
    push(
        "check-launchd-label",
        "LaunchDaemon label is loaded",
        (|| -> Result<String, StageError> {
            let argv = vec![
                String::from("/bin/launchctl"),
                String::from("print"),
                format!("system/{}", config.helper_label),
            ];
            validate_argv(&argv)?;
            let output = runner.run(&argv, 15_000)?;
            if !output.success {
                return Err(command_error(format!(
                    "launchd label {} is not loaded",
                    config.helper_label
                )));
            }
            Ok(format!("{} loaded", config.helper_label))
        })(),
    );
    StatusReport {
        schema_version: 1,
        installer_path: config.installer_path.to_string_lossy().into_owned(),
        helper_dest: config.helper_dest.to_string_lossy().into_owned(),
        helper_label: config.helper_label.clone(),
        bootstrap_command: format!(
            "sudo {} --config <install-config.json> install-helper",
            stage_core::shellquote::quote_arg(&config.installer_path.display().to_string())
        ),
        installer_trusted,
        checks,
    }
}

/// Read-only install layout validation: ancestors, root ownership/mode and no symlink.
pub fn check_layout_file(path: &Path) -> Result<InstallConfig, StageError> {
    verify_path_ancestors("layout_path", path, true)?;
    let metadata = read_root_file_metadata(path)?;
    check_root_owned_file(path, &metadata, Some(0o444))?;
    let config = InstallConfig::load(path)?;
    Ok(config)
}

/// Shared installer-trust check for `stage doctor` and `stage-install status`: validates
/// ancestors, layout metadata/digest, trust anchor, installer/helper modes and both signatures.
pub fn check_layout_trust_with_verifier(
    layout_path: &Path,
    verifier: &dyn SignatureVerifier,
) -> Result<InstallConfig, StageError> {
    let config = check_layout_file(layout_path)?;
    verify_install_trust(&config, verifier)?;
    Ok(config)
}

/// Single source of truth for the installer-trust doctor check used by `stage doctor` and the
/// daemon's doctor operation. The layout path comes from validated config/CLI forwarding.
pub fn installer_trust_doctor_check(layout_path: Option<&Path>) -> stage_core::doctor::DoctorCheck {
    match layout_path {
        Some(path) => match check_layout_trust(path) {
            Ok(()) => stage_core::doctor::DoctorCheck::pass(
                "installer.trust",
                "security",
                "root-owned stage-install binary and layout are trusted (0555 root)",
            ),
            Err(error) => stage_core::doctor::DoctorCheck::fail_summary(
                "installer.trust",
                "security",
                error.code,
                error.message.clone(),
                "Re-run the passworded bootstrap command with the signed installer and packaged layout.",
            ),
        },
        None => stage_core::doctor::DoctorCheck::not_checked(
            "installer.trust",
            "security",
            "installer trust not checked; pass --install-layout or set [stage].install_layout, or run stage-install status",
        ),
    }
}

pub fn check_layout_trust(path: &Path) -> Result<(), StageError> {
    let config = check_layout_file(path)?;
    let temp_root = create_temp_root_for_verify(&config, "doctor")?;
    let clock: Arc<dyn stage_engine::platform::Clock> = Arc::new(SystemClock);
    let runner: Arc<dyn ProcessRunner> = Arc::new(SystemProcessRunner::new(clock));
    let verifier = MacSignatureVerifier::new(runner, temp_root.clone());
    let result = verify_install_trust(&config, &verifier);
    let cleanup = remove_staging_dir(&temp_root);
    match (result, cleanup) {
        (Ok(_), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup_error)) => Err(cleanup_error),
        (Err(error), Err(cleanup_error)) => {
            let mut combined = error;
            combined.details["cleanup_error"] = json!(cleanup_error.message);
            Err(combined)
        }
    }
}
