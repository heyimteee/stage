use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::json;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::sha256_hex;
use stage_macos::process::ProcessRunner;
use stage_macos::signing::{SignatureVerifier, SignedArtifactPolicy, TrustAnchor};

use crate::config::{
    check_root_owned_file, check_root_owned_path, layout_path_for_installer,
    read_root_file_metadata, InstallConfig, RootFileMetadata,
};
use crate::plan::{InstallFileSpec, InstallPlan};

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
        let code = if failed.id.contains("signature") || failed.id.contains("trust") {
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
    let metadata = read_root_file_metadata(&spec.path).map_err(|error| {
        policy_error(
            "missing_or_unreadable_installed_file",
            format!("{}: {}", spec.path.display(), error.message),
        )
    })?;
    if metadata.is_symlink || !metadata.is_regular_file {
        return Err(policy_error(
            "not_regular_file",
            format!("{} is not a regular file", spec.path.display()),
        ));
    }
    if metadata.uid != 0 || metadata.gid != 0 {
        return Err(policy_error(
            "wrong_owner",
            format!(
                "{} is owned by {}:{} (expected 0:0)",
                spec.path.display(),
                metadata.uid,
                metadata.gid
            ),
        ));
    }
    let expected_mode = spec.mode_u32()?;
    if metadata.mode & 0o777 != expected_mode {
        return Err(policy_error(
            "wrong_mode",
            format!(
                "{} has mode {:04o} (expected {:04o})",
                spec.path.display(),
                metadata.mode,
                expected_mode
            ),
        ));
    }
    if metadata.mode & 0o022 != 0 {
        return Err(policy_error(
            "writable_by_non_root",
            format!("{} must not be group/world writable", spec.path.display()),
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
    check_root_owned_path(path, Some(0o555))?;
    check_ancestor_directories(path)
}

fn check_ancestor_directories(path: &Path) -> Result<(), StageError> {
    let mut current = path.parent().map(std::path::Path::to_path_buf);
    while let Some(dir) = current {
        let metadata = read_root_file_metadata(&dir)?;
        if metadata.is_symlink || !metadata.is_regular_file {
            // Directory metadata uses the same uid/mode fields.
            if metadata.uid != 0 || metadata.mode & 0o022 != 0 {
                return Err(policy_error(
                    "untrusted_parent_directory",
                    format!(
                        "parent directory {} must be root-owned and not group/world writable (uid {}, mode {:04o})",
                        dir.display(),
                        metadata.uid,
                        metadata.mode
                    ),
                ));
            }
        }
        if dir.to_string_lossy() == "/" {
            break;
        }
        let Some(parent) = dir.parent() else {
            break;
        };
        if parent == dir {
            break;
        }
        current = Some(parent.to_path_buf());
    }
    Ok(())
}

fn load_trust_anchor(path: &Path) -> Result<TrustAnchor, StageError> {
    let metadata = read_root_file_metadata(path)?;
    if metadata.uid != 0 || metadata.mode & 0o022 != 0 || metadata.is_symlink {
        return Err(policy_error(
            "untrusted_trust_anchor",
            format!(
                "trust anchor {} must be root-owned and read-only",
                path.display()
            ),
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|error| file_error(format!("read trust anchor {}: {error}", path.display())))?;
    let anchor: TrustAnchor = serde_json::from_str(&text).map_err(|error| {
        policy_error(
            "invalid_trust_anchor",
            format!("trust anchor {} is invalid JSON: {error}", path.display()),
        )
    })?;
    anchor.validate()?;
    Ok(anchor)
}

fn resolve_policy(
    config: &InstallConfig,
    bootstrap: bool,
) -> Result<SignedArtifactPolicy, StageError> {
    let configured = config.trust_anchor()?;
    if config.trust_anchor_path.exists() {
        let existing = load_trust_anchor(&config.trust_anchor_path)?;
        if existing.normalized()? != configured.normalized()? {
            return Err(policy_error(
                "trust_anchor_mismatch",
                "existing root-owned trust anchor does not match the configured Stage identity",
            ));
        }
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

fn write_plan_file(
    runner: &dyn ProcessRunner,
    spec: &InstallFileSpec,
    expected_source_sha: Option<&str>,
) -> Result<(), StageError> {
    let bytes = if let Some(source) = &spec.source {
        let bytes = std::fs::read(source).map_err(|error| {
            file_error(format!("read install source {}: {error}", source.display()))
        })?;
        let digest = sha256_hex(&bytes);
        if let Some(expected) = expected_source_sha {
            if digest != expected {
                return Err(policy_error(
                    "source_changed",
                    format!("install source {} changed after planning", source.display()),
                ));
            }
        }
        bytes
    } else if let Some(contents) = &spec.contents {
        contents.as_bytes().to_vec()
    } else {
        return Err(runtime_error(
            ErrorCode::HarnessInvariantViolation,
            format!(
                "plan write step for {} has no source or contents",
                spec.path.display()
            ),
        ));
    };
    let parent = spec
        .path
        .parent()
        .ok_or_else(|| file_error(format!("{} has no parent directory", spec.path.display())))?;
    if !parent.exists() {
        let dir_argv = vec![
            String::from("/bin/mkdir"),
            String::from("-p"),
            String::from("-m"),
            String::from("0755"),
            parent.to_string_lossy().into_owned(),
        ];
        run_step_command(runner, &dir_argv, false)?;
    }
    stage_platform::store::write_atomic_private(&spec.path, &bytes, spec.mode_u32()?)?;
    verify_file_spec(spec, spec.contents.is_some())
}

#[allow(clippy::too_many_arguments)]
fn apply_step(
    plan: &InstallPlan,
    config: &InstallConfig,
    step: &crate::plan::InstallPlanStep,
    verifier: &dyn SignatureVerifier,
    policy: &SignedArtifactPolicy,
    runner: &dyn ProcessRunner,
) -> Result<(), StageError> {
    let in_process = step.in_process.as_deref().unwrap_or("");
    match step.kind.as_str() {
        "verify-signature" => {
            let target = step.target_path.as_deref().ok_or_else(|| {
                runtime_error(
                    ErrorCode::HarnessInvariantViolation,
                    "verify-signature step has no target path",
                )
            })?;
            policy.verify(verifier, target)?;
            Ok(())
        }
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
            let expected_source_sha = plan
                .files
                .iter()
                .find(|item| item.path == spec.path)
                .and_then(|item| item.sha256.as_deref())
                .or(spec.sha256.as_deref());
            write_plan_file(runner, spec, expected_source_sha)
        }
        _ => match in_process {
            "write_root_file" => {
                let spec = step.file.as_ref().ok_or_else(|| {
                    runtime_error(
                        ErrorCode::HarnessInvariantViolation,
                        "write step has no file spec",
                    )
                })?;
                write_plan_file(runner, spec, spec.sha256.as_deref())
            }
            "rename_sudoers" => {
                let temp = config.sudoers_temp_path()?;
                let final_spec = step.file.as_ref().ok_or_else(|| {
                    runtime_error(
                        ErrorCode::HarnessInvariantViolation,
                        "sudoers move step has no final spec",
                    )
                })?;
                let temp_meta = read_root_file_metadata(&temp)?;
                if temp_meta.uid != 0 || temp_meta.mode & 0o777 != 0o440 {
                    return Err(policy_error(
                        "untrusted_sudoers_temp",
                        "validated sudoers temp file must be root-owned 0440",
                    ));
                }
                stage_platform::store::rename_file(&temp, &final_spec.path)?;
                verify_file_spec(final_spec, true)
            }
            "verify_installed" => {
                verify_plan_files(plan)?;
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
            "verify_installer_trust" => {
                check_installer_binary(&config.installer_path)?;
                policy.verify(verifier, &config.installer_path)?;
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
            "verify_removed" => {
                for path in [
                    &config.installer_path,
                    &config.helper_dest,
                    &config.helper_plist_path,
                    &config.trust_anchor_path,
                    &config.sudoers_path,
                ] {
                    match std::fs::symlink_metadata(path) {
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
                let temp = config.sudoers_temp_path()?;
                if temp.exists() {
                    return Err(policy_error(
                        "removal_incomplete",
                        format!("temporary sudoers file {} still exists", temp.display()),
                    ));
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
            other => Err(runtime_error(
                ErrorCode::HarnessInvariantViolation,
                format!("unknown in-process installer action '{other}'"),
            )),
        },
    }
}

fn rollback_install(
    plan: &InstallPlan,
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
    for spec in plan.files.iter().rev() {
        if let Err(error) = stage_platform::store::remove_file_if_exists(&spec.path) {
            errors.push(format!("remove {}: {}", spec.path.display(), error.message));
        }
    }
    if let Ok(temp) = config.sudoers_temp_path() {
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
    policy.verify(verifier, installer_source)?;
    policy.verify(verifier, &config.helper_source)?;
    let plan = crate::plan::plan_install(config, installer_source, false)?;
    // Validate all shell-free command steps before side effects.
    for step in &plan.steps {
        if step.kind == "command" {
            validate_argv(&step.argv)?;
        }
    }
    for step in &plan.steps {
        if let Err(error) = apply_step(&plan, config, step, verifier, &policy, runner) {
            let rollback_errors = rollback_install(&plan, config, runner);
            if rollback_errors.is_empty() {
                return Err(error);
            }
            let mut cleanup = StageError::new(
                ErrorCode::CleanupIncomplete,
                Phase::Cleanup,
                format!(
                    "{}; rollback incomplete: {}",
                    error.message,
                    rollback_errors.join("; ")
                ),
            );
            cleanup.details = json!({
                "primary_code": error.code.as_str(),
                "rollback_errors": rollback_errors,
            });
            return Err(cleanup);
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
    }))
}

pub fn execute_uninstall(
    config: &InstallConfig,
    verifier: &dyn SignatureVerifier,
    runner: &dyn ProcessRunner,
) -> Result<serde_json::Value, StageError> {
    config.validate()?;
    check_installer_binary(&config.installer_path)?;
    let policy = resolve_policy(config, false)
        .or_else(|_| SignedArtifactPolicy::new(config.trust_anchor()?))?;
    if config.helper_dest.exists() {
        policy.verify(verifier, &config.helper_dest)?;
    }
    policy.verify(verifier, &config.installer_path)?;
    let plan = crate::plan::plan_uninstall(config, false)?;
    let mut first_error: Option<StageError> = None;
    for step in &plan.steps {
        if let Err(error) = apply_step(&plan, config, step, verifier, &policy, runner) {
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
    Ok(json!({
        "verb": "uninstall-helper",
        "removed": true,
        "removed_files": plan.removed_files,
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
        "installer binary is root-owned, non-writable, at configured path",
        installer_trust.map(|()| format!("{} trusted", config.installer_path.display())),
    );
    let anchor_result = load_trust_anchor(&config.trust_anchor_path).and_then(|anchor| {
        let configured = config.trust_anchor()?;
        if anchor.normalized()? != configured.normalized()? {
            Err(policy_error(
                "trust_anchor_mismatch",
                "installed trust anchor does not match configured identity",
            ))
        } else {
            Ok(anchor)
        }
    });
    push(
        "check-trust-anchor",
        "root-owned trust anchor matches configured Stage identity",
        anchor_result
            .as_ref()
            .map(|anchor| {
                format!(
                    "pinned certificate {} requirement {}",
                    anchor.certificate_sha256, anchor.designated_requirement
                )
            })
            .map_err(|error| error.clone()),
    );
    let policy = match anchor_result {
        Ok(anchor) => SignedArtifactPolicy::new(anchor).ok(),
        Err(_) => None,
    };
    push(
        "check-helper-signature",
        "helper satisfies pinned code signature identity and designated requirement",
        match &policy {
            Some(policy) => policy.verify(verifier, &config.helper_dest).map(|record| {
                format!(
                    "signed identifier {}",
                    record.identifier.as_deref().unwrap_or("-")
                )
            }),
            None => Err(policy_error(
                "trust_anchor_unavailable",
                "cannot verify helper signature without a valid trust anchor",
            )),
        },
    );
    for (id, path, expected_mode, description) in [
        (
            "check-helper-binary",
            config.helper_dest.clone(),
            Some(0o555),
            "helper binary is root-owned and non-writable",
        ),
        (
            "check-launch-daemon-plist",
            config.helper_plist_path.clone(),
            Some(0o644),
            "LaunchDaemon plist is root-owned (0644)",
        ),
        (
            "check-layout",
            layout_path_for_installer(&config.installer_path),
            Some(0o444),
            "install layout is root-owned read-only (0444)",
        ),
    ] {
        push(
            id,
            description,
            check_root_owned_path(&path, expected_mode)
                .map(|()| format!("{} verified", path.display())),
        );
    }
    push(
        "check-sudoers-drop-in",
        "sudoers drop-in is root-owned 0440 and matches the exact scoped verbs",
        (|| -> Result<String, StageError> {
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
            config.installer_path.display()
        ),
        installer_trusted,
        checks,
    }
}

/// Read-only installer trust check for `stage doctor`: verifies a root-owned layout/binary if a
/// layout path is configured, otherwise reports not checked by the caller.
pub fn check_layout_file(path: &Path) -> Result<InstallConfig, StageError> {
    let metadata: RootFileMetadata = read_root_file_metadata(path)?;
    check_root_owned_file(path, &metadata, Some(0o444))?;
    InstallConfig::load(path)
}

/// Check that an installed layout is root-owned 0444 and its configured installer binary is
/// root-owned non-writable 0555. Used by `stage doctor` and `stage-install status`.
pub fn check_layout_trust(path: &Path) -> Result<(), StageError> {
    let config = check_layout_file(path)?;
    check_root_owned_path(&config.installer_path, Some(0o555))
}
