use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::sha256_hex;
use stage_macos::signing::TrustAnchor;

use crate::config::{layout_path_for_installer, InstallConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallVerb {
    InstallHelper,
    UninstallHelper,
    Status,
}

impl InstallVerb {
    pub fn as_str(self) -> &'static str {
        match self {
            InstallVerb::InstallHelper => "install-helper",
            InstallVerb::UninstallHelper => "uninstall-helper",
            InstallVerb::Status => "status",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallFileSpec {
    pub path: PathBuf,
    pub mode: String,
    pub owner: String,
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contents: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl InstallFileSpec {
    fn mode_bits(&self) -> Result<u32, StageError> {
        u32::from_str_radix(&self.mode, 8).map_err(|_| {
            plan_error(
                ErrorCode::HarnessInvariantViolation,
                format!("invalid octal mode '{}' in install plan", self.mode),
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlanStep {
    pub id: String,
    pub kind: String,
    pub description: String,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<InstallFileSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launchd_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_process: Option<String>,
    pub requires_root: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlan {
    pub schema_version: u32,
    pub verb: String,
    pub dry_run: bool,
    pub owner: String,
    pub owner_uid: u32,
    pub installer_path: PathBuf,
    pub helper_dest: PathBuf,
    pub helper_label: String,
    pub helper_plist_path: PathBuf,
    pub sudoers_path: PathBuf,
    pub sudoers_drop_in: Option<String>,
    pub trust_anchor: TrustAnchor,
    pub files: Vec<InstallFileSpec>,
    #[serde(default)]
    pub removed_files: Vec<PathBuf>,
    pub launchd_labels: Vec<String>,
    pub steps: Vec<InstallPlanStep>,
    /// Every observable execution check, with remediation for each would-fail one.
    #[serde(default)]
    pub checks: Vec<crate::preflight::PlanCheck>,
    /// Shell steps to run before `bootstrap_command` (placing a root-owned config).
    #[serde(default)]
    pub prerequisite_commands: Vec<String>,
    /// The same steps as argv arrays, so callers execute them without a shell.
    #[serde(default)]
    pub prerequisite_argv: Vec<Vec<String>>,
    pub bootstrap_command: String,
}

impl InstallPlan {
    /// The checks that execution would fail on.
    pub fn would_fail(&self) -> Vec<&crate::preflight::PlanCheck> {
        self.checks.iter().filter(|check| !check.ok).collect()
    }
}

fn plan_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Plan, message)
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn source_sha256(path: &Path) -> Result<String, StageError> {
    let bytes = std::fs::read(path).map_err(|error| {
        plan_error(
            ErrorCode::HostIoError,
            format!("read install source {}: {error}", path.display()),
        )
    })?;
    Ok(sha256_hex(&bytes))
}

fn file_mode(mode: &str) -> Result<u32, StageError> {
    u32::from_str_radix(mode, 8).map_err(|_| {
        plan_error(
            ErrorCode::HarnessInvariantViolation,
            format!("invalid octal mode '{mode}'"),
        )
    })
}

impl InstallFileSpec {
    pub fn mode_u32(&self) -> Result<u32, StageError> {
        file_mode(&self.mode)
    }

    pub fn expected_sha256(&self) -> Option<String> {
        self.sha256.clone().or_else(|| {
            self.contents
                .as_ref()
                .map(|contents| sha256_hex(contents.as_bytes()))
        })
    }
}

fn plist_xml(config: &InstallConfig) -> String {
    let program = xml_escape(&config.helper_dest.to_string_lossy());
    let socket = xml_escape(&config.helper_socket_path.to_string_lossy());
    let state_dir = xml_escape(&config.helper_state_dir.to_string_lossy());
    let stage_account = xml_escape(&config.stage_account);
    let stage_uid = config.stage_uid;
    let label = xml_escape(&config.helper_label);
    let owner_uid = config.owner_uid;
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{program}</string>
    <string>--serve</string>
    <string>--socket</string>
    <string>{socket}</string>
    <string>--owner-uid</string>
    <string>{owner_uid}</string>
    <string>--state-dir</string>
    <string>{state_dir}</string>
    <string>--stage-account</string>
    <string>{stage_account}</string>
    <string>--stage-uid</string>
    <string>{stage_uid}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
"#
    )
}

fn anchor_json(anchor: &TrustAnchor) -> Result<String, StageError> {
    let mut text = serde_json::to_string_pretty(anchor)
        .map_err(|error| plan_error(ErrorCode::HarnessInternalError, error.to_string()))?;
    text.push('\n');
    Ok(text)
}

fn step(
    id: &str,
    kind: &str,
    description: impl Into<String>,
    requires_root: bool,
) -> InstallPlanStep {
    InstallPlanStep {
        id: id.to_owned(),
        kind: kind.to_owned(),
        description: description.into(),
        argv: Vec::new(),
        file: None,
        target_path: None,
        launchd_label: None,
        in_process: None,
        requires_root,
    }
}

fn ensure_shell_free(argv: &[String]) -> Result<(), StageError> {
    let Some(program) = argv.first() else {
        return Err(plan_error(
            ErrorCode::HarnessInvariantViolation,
            "installer plan emitted empty argv",
        ));
    };
    if !program.starts_with('/') {
        return Err(plan_error(
            ErrorCode::HarnessInvariantViolation,
            format!("installer plan program must be absolute: {program}"),
        ));
    }
    for arg in argv {
        if arg.contains('\n') || arg.contains('\r') || arg.contains('\0') {
            return Err(plan_error(
                ErrorCode::HarnessInvariantViolation,
                "installer plan argv contains control characters",
            ));
        }
        if matches!(arg.as_str(), "sh" | "bash" | "zsh" | "dash" | "-c") {
            return Err(plan_error(
                ErrorCode::HarnessInvariantViolation,
                format!("installer plan contains shell token: {arg}"),
            ));
        }
    }
    Ok(())
}

pub fn validate_step_argv(argv: &[String]) -> Result<(), StageError> {
    ensure_shell_free(argv)
}

fn command_step(
    id: &str,
    description: impl Into<String>,
    argv: Vec<String>,
    requires_root: bool,
) -> Result<InstallPlanStep, StageError> {
    ensure_shell_free(&argv)?;
    let mut value = step(id, "command", description, requires_root);
    value.argv = argv;
    Ok(value)
}

fn write_step(
    id: &str,
    description: impl Into<String>,
    file: InstallFileSpec,
    requires_root: bool,
) -> Result<InstallPlanStep, StageError> {
    file.mode_bits()?;
    let mut value = step(id, "write-file", description, requires_root);
    value.file = Some(file);
    value.in_process = Some(String::from("write_root_file"));
    Ok(value)
}

pub fn plan_install(
    config: &InstallConfig,
    installer_source: &Path,
    dry_run: bool,
) -> Result<InstallPlan, StageError> {
    let installer_sha = source_sha256(installer_source)?;
    let helper_sha = source_sha256(&config.helper_source)?;
    plan_install_with_hashes(
        config,
        installer_source,
        &installer_sha,
        &helper_sha,
        dry_run,
    )
}

pub fn plan_install_with_hashes(
    config: &InstallConfig,
    installer_source: &Path,
    installer_sha: &str,
    helper_sha: &str,
    dry_run: bool,
) -> Result<InstallPlan, StageError> {
    config.validate()?;
    let installer_source_text = installer_source.to_string_lossy();
    if !installer_source.is_absolute() {
        return Err(plan_error(
            ErrorCode::ConfigUsageInvalid,
            "installer source path must be absolute",
        ));
    }
    let layout_path = layout_path_for_installer(&config.installer_path);
    let layout_text = config.layout_json()?;
    let layout_digest = sha256_hex(layout_text.as_bytes());
    let anchor = config.trust_anchor()?.with_layout_sha256(&layout_digest)?;
    let sudoers = config.sudoers_content()?;
    let sudoers_temp = config.sudoers_temp_path()?;
    let anchor_text = anchor_json(&anchor)?;
    let plist = plist_xml(config);

    let installer_spec = InstallFileSpec {
        path: config.installer_path.clone(),
        mode: String::from("0555"),
        owner: String::from("root"),
        group: String::from("wheel"),
        source: Some(installer_source.to_path_buf()),
        contents: None,
        sha256: Some(installer_sha.to_owned()),
    };
    let helper_spec = InstallFileSpec {
        path: config.helper_dest.clone(),
        mode: String::from("0555"),
        owner: String::from("root"),
        group: String::from("wheel"),
        source: Some(config.helper_source.clone()),
        contents: None,
        sha256: Some(helper_sha.to_owned()),
    };
    let trust_spec = InstallFileSpec {
        path: config.trust_anchor_path.clone(),
        mode: String::from("0444"),
        owner: String::from("root"),
        group: String::from("wheel"),
        source: None,
        contents: Some(anchor_text.clone()),
        sha256: Some(sha256_hex(anchor_text.as_bytes())),
    };
    let layout_spec = InstallFileSpec {
        path: layout_path.clone(),
        mode: String::from("0444"),
        owner: String::from("root"),
        group: String::from("wheel"),
        source: None,
        contents: Some(layout_text.clone()),
        sha256: Some(sha256_hex(layout_text.as_bytes())),
    };
    let plist_spec = InstallFileSpec {
        path: config.helper_plist_path.clone(),
        mode: String::from("0644"),
        owner: String::from("root"),
        group: String::from("wheel"),
        source: None,
        contents: Some(plist.clone()),
        sha256: Some(sha256_hex(plist.as_bytes())),
    };
    let sudoers_spec = InstallFileSpec {
        path: config.sudoers_path.clone(),
        mode: String::from("0440"),
        owner: String::from("root"),
        group: String::from("wheel"),
        source: None,
        contents: Some(sudoers.clone()),
        sha256: Some(sha256_hex(sudoers.as_bytes())),
    };
    let sudoers_temp_spec = InstallFileSpec {
        path: sudoers_temp.clone(),
        mode: String::from("0440"),
        owner: String::from("root"),
        group: String::from("wheel"),
        source: None,
        contents: Some(sudoers.clone()),
        sha256: Some(sha256_hex(sudoers.as_bytes())),
    };
    let files = vec![
        installer_spec.clone(),
        helper_spec.clone(),
        trust_spec.clone(),
        layout_spec.clone(),
        plist_spec.clone(),
        sudoers_spec.clone(),
    ];
    let mut steps = Vec::new();
    let mut verify_helper = step(
        "verify-helper-signature",
        "verify-signature",
        format!(
            "verify helper signature satisfies pinned identity '{}' (identifier '{}', designated requirement, CDHash)",
            anchor.identity_name,
            config.helper_identifier
        ),
        true,
    );
    verify_helper.target_path = Some(config.helper_source.clone());
    verify_helper.in_process = Some(String::from("verify_signature"));
    steps.push(verify_helper);
    let mut verify_installer = step(
        "verify-installer-signature",
        "verify-signature",
        format!(
            "verify installer source '{}' satisfies pinned identity '{}' (identifier '{}', designated requirement, CDHash)",
            installer_source_text,
            anchor.identity_name,
            config.installer_identifier
        ),
        true,
    );
    verify_installer.target_path = Some(installer_source.to_path_buf());
    verify_installer.in_process = Some(String::from("verify_signature"));
    steps.push(verify_installer);

    let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for path in files
        .iter()
        .map(|spec| spec.path.as_path())
        .chain(std::iter::once(config.helper_socket_path.as_path()))
    {
        if let Some(parent) = path.parent() {
            if parent != Path::new("/") {
                dirs.insert(parent.to_path_buf());
            }
        }
    }
    let mut current_parent = config.helper_state_dir.parent().map(Path::to_path_buf);
    while let Some(dir) = current_parent {
        if dir == Path::new("/") || dir.as_os_str().is_empty() {
            break;
        }
        dirs.insert(dir.clone());
        let next = dir.parent().map(Path::to_path_buf);
        if next.as_deref() == Some(dir.as_path()) {
            break;
        }
        current_parent = next;
    }
    for dir in dirs {
        let dir_text = dir.to_string_lossy().into_owned();
        steps.push(command_step(
            &format!("ensure-directory-{}", steps.len()),
            format!("ensure root-owned directory {dir_text}"),
            vec![
                String::from("/bin/mkdir"),
                String::from("-p"),
                String::from("-m"),
                String::from("0755"),
                dir_text,
            ],
            true,
        )?);
    }

    let state_dir_text = config.helper_state_dir.to_string_lossy().into_owned();
    steps.push(command_step(
        "create-helper-state-dir",
        format!("create root-private helper state directory {state_dir_text} (0700 root:wheel)"),
        vec![
            String::from("/bin/mkdir"),
            String::from("-p"),
            String::from("-m"),
            String::from("0700"),
            state_dir_text.clone(),
        ],
        true,
    )?);
    let mut verify_state_dir = step(
        "verify-helper-state-dir",
        "verify-directory",
        format!("verify helper state directory {state_dir_text} is root-owned 0700 with trusted ancestors"),
        true,
    );
    verify_state_dir.target_path = Some(config.helper_state_dir.clone());
    verify_state_dir.in_process = Some(String::from("verify_state_dir"));
    steps.push(verify_state_dir);
    steps.push(write_step(
        "write-trust-anchor",
        format!(
            "write root-owned trust anchor {} (0444 root:wheel)",
            config.trust_anchor_path.display()
        ),
        trust_spec,
        true,
    )?);
    steps.push(write_step(
        "write-installer",
        format!(
            "install signed stage-install binary at {} (0555 root:wheel)",
            config.installer_path.display()
        ),
        installer_spec,
        true,
    )?);
    steps.push(write_step(
        "write-layout",
        format!(
            "write root-owned install layout {} (0444 root:wheel)",
            layout_path.display()
        ),
        layout_spec,
        true,
    )?);
    steps.push(write_step(
        "write-helper",
        format!(
            "install signed stage-helper at {} (0555 root:wheel)",
            config.helper_dest.display()
        ),
        helper_spec,
        true,
    )?);
    steps.push(write_step(
        "write-launch-daemon",
        format!(
            "write LaunchDaemon plist {} for label {} (0644 root:wheel)",
            config.helper_plist_path.display(),
            config.helper_label
        ),
        plist_spec,
        true,
    )?);
    steps.push(write_step(
        "write-sudoers-temp",
        format!(
            "write temporary sudoers drop-in {} (0440 root:wheel)",
            sudoers_temp.display()
        ),
        sudoers_temp_spec,
        true,
    )?);
    steps.push(command_step(
        "validate-sudoers",
        format!(
            "validate sudoers drop-in with /usr/sbin/visudo -cf {}",
            sudoers_temp.display()
        ),
        vec![
            String::from("/usr/sbin/visudo"),
            String::from("-cf"),
            sudoers_temp.to_string_lossy().into_owned(),
        ],
        true,
    )?);
    let mut install_sudoers = step(
        "install-sudoers",
        "atomic-move",
        "move validated sudoers drop-in atomically into place (0440 root:wheel)",
        true,
    );
    install_sudoers.kind = String::from("atomic-move");
    install_sudoers.in_process = Some(String::from("rename_sudoers"));
    install_sudoers.target_path = Some(config.sudoers_path.clone());
    install_sudoers.file = Some(sudoers_spec);
    steps.push(install_sudoers);
    let mut bootstrap = command_step(
        "bootstrap-launch-daemon",
        format!(
            "bootstrap LaunchDaemon {} from {}",
            config.helper_label,
            config.helper_plist_path.display()
        ),
        vec![
            String::from("/bin/launchctl"),
            String::from("bootstrap"),
            String::from("system"),
            config.helper_plist_path.to_string_lossy().into_owned(),
        ],
        true,
    )?;
    bootstrap.launchd_label = Some(config.helper_label.clone());
    steps.push(bootstrap);
    let mut verify_installed = step(
        "verify-installed",
        "verify",
        "verify installed files, modes, sudoers drop-in and launchd label",
        true,
    );
    verify_installed.kind = String::from("verify");
    verify_installed.in_process = Some(String::from("verify_installed"));
    steps.push(verify_installed);

    Ok(InstallPlan {
        schema_version: 1,
        verb: InstallVerb::InstallHelper.as_str().to_owned(),
        dry_run,
        owner: config.owner.clone(),
        owner_uid: config.owner_uid,
        installer_path: config.installer_path.clone(),
        helper_dest: config.helper_dest.clone(),
        helper_label: config.helper_label.clone(),
        helper_plist_path: config.helper_plist_path.clone(),
        sudoers_path: config.sudoers_path.clone(),
        sudoers_drop_in: Some(sudoers),
        trust_anchor: anchor,
        files,
        removed_files: Vec::new(),
        launchd_labels: vec![config.helper_label.clone()],
        steps,
        checks: Vec::new(),
        prerequisite_commands: Vec::new(),
        prerequisite_argv: Vec::new(),
        bootstrap_command: format!(
            "sudo {} --config <install-config.json> install-helper",
            stage_core::shellquote::quote_arg(&installer_source_text)
        ),
    })
}

pub fn plan_uninstall(config: &InstallConfig, dry_run: bool) -> Result<InstallPlan, StageError> {
    config.validate()?;
    let anchor = config.trust_anchor()?;
    let layout_path = layout_path_for_installer(&config.installer_path);
    let files = vec![
        InstallFileSpec {
            path: config.installer_path.clone(),
            mode: String::from("0555"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: config.helper_dest.clone(),
            mode: String::from("0555"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: config.helper_plist_path.clone(),
            mode: String::from("0644"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: config.trust_anchor_path.clone(),
            mode: String::from("0444"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: layout_path.clone(),
            mode: String::from("0444"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: config.sudoers_path.clone(),
            mode: String::from("0440"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
    ];
    let mut steps = Vec::new();
    let mut verify_installer = step(
        "verify-installer-trust",
        "verify",
        format!(
            "verify {} is root-owned, read-only and signed by the pinned identity",
            config.installer_path.display()
        ),
        true,
    );
    verify_installer.target_path = Some(config.installer_path.clone());
    verify_installer.in_process = Some(String::from("verify_installer_trust"));
    steps.push(verify_installer);
    let mut bootout = command_step(
        "bootout-launch-daemon",
        format!("boot out LaunchDaemon {} if loaded", config.helper_label),
        vec![
            String::from("/bin/launchctl"),
            String::from("bootout"),
            format!("system/{}", config.helper_label),
        ],
        true,
    )?;
    bootout.launchd_label = Some(config.helper_label.clone());
    steps.push(bootout);
    for (index, spec) in files.iter().enumerate() {
        let mut remove = step(
            &format!(
                "remove-{index}-{}",
                spec.path
                    .file_name()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_else(|| String::from("file"))
            ),
            "remove-file",
            format!("remove {}", spec.path.display()),
            true,
        );
        remove.file = Some(spec.clone());
        remove.target_path = Some(spec.path.clone());
        remove.in_process = Some(String::from("remove_file"));
        steps.push(remove);
    }
    let mut remove_socket = step(
        "remove-helper-socket",
        "remove-file",
        format!(
            "remove helper channel socket {}",
            config.helper_socket_path.display()
        ),
        true,
    );
    remove_socket.target_path = Some(config.helper_socket_path.clone());
    remove_socket.in_process = Some(String::from("remove_file"));
    steps.push(remove_socket);
    let mut verify_removed = step(
        "verify-removed",
        "verify",
        "verify installed files, sudoers drop-in, helper socket and launchd label are absent",
        true,
    );
    verify_removed.in_process = Some(String::from("verify_removed"));
    steps.push(verify_removed);
    let mut removed_files: Vec<PathBuf> = files.iter().map(|spec| spec.path.clone()).collect();
    removed_files.push(config.helper_socket_path.clone());
    Ok(InstallPlan {
        schema_version: 1,
        verb: InstallVerb::UninstallHelper.as_str().to_owned(),
        dry_run,
        owner: config.owner.clone(),
        owner_uid: config.owner_uid,
        installer_path: config.installer_path.clone(),
        helper_dest: config.helper_dest.clone(),
        helper_label: config.helper_label.clone(),
        helper_plist_path: config.helper_plist_path.clone(),
        sudoers_path: config.sudoers_path.clone(),
        sudoers_drop_in: None,
        trust_anchor: anchor,
        files,
        removed_files,
        launchd_labels: vec![config.helper_label.clone()],
        steps,
        checks: Vec::new(),
        prerequisite_commands: Vec::new(),
        prerequisite_argv: Vec::new(),
        bootstrap_command: stage_core::shellquote::quote_argv(&[
            "sudo",
            &config.installer_path.display().to_string(),
            "uninstall-helper",
        ]),
    })
}

pub fn plan_status(config: &InstallConfig, dry_run: bool) -> Result<InstallPlan, StageError> {
    config.validate()?;
    let anchor = config.trust_anchor()?;
    let layout_path = layout_path_for_installer(&config.installer_path);
    let sudoers = config.sudoers_content()?;
    let files = vec![
        InstallFileSpec {
            path: config.installer_path.clone(),
            mode: String::from("0555"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: config.helper_dest.clone(),
            mode: String::from("0555"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: config.helper_plist_path.clone(),
            mode: String::from("0644"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: config.trust_anchor_path.clone(),
            mode: String::from("0444"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: layout_path.clone(),
            mode: String::from("0444"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: None,
            sha256: None,
        },
        InstallFileSpec {
            path: config.sudoers_path.clone(),
            mode: String::from("0440"),
            owner: String::from("root"),
            group: String::from("wheel"),
            source: None,
            contents: Some(sudoers.clone()),
            sha256: Some(sha256_hex(sudoers.as_bytes())),
        },
    ];
    let mut steps = Vec::new();
    for (id, path, description) in [
        (
            "check-installer-binary",
            &config.installer_path,
            "installer binary is root-owned, regular, non-writable (0555)",
        ),
        (
            "check-helper-binary",
            &config.helper_dest,
            "helper binary is root-owned, regular, non-writable (0555)",
        ),
        (
            "check-trust-anchor",
            &config.trust_anchor_path,
            "trust anchor is root-owned read-only (0444)",
        ),
        (
            "check-layout",
            &layout_path,
            "install layout is root-owned read-only (0444)",
        ),
        (
            "check-launch-daemon-plist",
            &config.helper_plist_path,
            "LaunchDaemon plist is root-owned (0644)",
        ),
        (
            "check-sudoers-drop-in",
            &config.sudoers_path,
            "sudoers drop-in is root-owned 0440 and matches the exact scoped verbs",
        ),
    ] {
        let mut check = step(id, "check-file", description, false);
        check.target_path = Some(path.clone());
        check.in_process = Some(String::from("check_file"));
        steps.push(check);
    }
    let mut check_serving = step(
        "check-helper-serving",
        "verify-channel",
        "helper channel answers an authenticated ping receipt with matching policy/stage binding",
        false,
    );
    check_serving.target_path = Some(config.helper_socket_path.clone());
    check_serving.in_process = Some(String::from("verify_channel"));
    steps.push(check_serving);
    let mut check_installer_signature = step(
        "check-installer-signature",
        "verify-signature",
        format!(
            "installer satisfies pinned identity '{}' (identifier '{}', designated requirement, CDHash)",
            anchor.identity_name, config.installer_identifier
        ),
        false,
    );
    check_installer_signature.target_path = Some(config.installer_path.clone());
    check_installer_signature.in_process = Some(String::from("verify_signature"));
    steps.push(check_installer_signature);
    let mut check_signature = step(
        "check-helper-signature",
        "verify-signature",
        format!(
            "helper satisfies pinned identity '{}' and designated requirement",
            anchor.identity_name
        ),
        false,
    );
    check_signature.target_path = Some(config.helper_dest.clone());
    check_signature.in_process = Some(String::from("verify_signature"));
    steps.push(check_signature);
    let mut check_label = command_step(
        "check-launchd-label",
        format!(
            "verify LaunchDaemon label {} is loaded",
            config.helper_label
        ),
        vec![
            String::from("/bin/launchctl"),
            String::from("print"),
            format!("system/{}", config.helper_label),
        ],
        false,
    )?;
    check_label.launchd_label = Some(config.helper_label.clone());
    steps.push(check_label);
    Ok(InstallPlan {
        schema_version: 1,
        verb: InstallVerb::Status.as_str().to_owned(),
        dry_run,
        owner: config.owner.clone(),
        owner_uid: config.owner_uid,
        installer_path: config.installer_path.clone(),
        helper_dest: config.helper_dest.clone(),
        helper_label: config.helper_label.clone(),
        helper_plist_path: config.helper_plist_path.clone(),
        sudoers_path: config.sudoers_path.clone(),
        sudoers_drop_in: Some(sudoers),
        trust_anchor: anchor,
        files,
        removed_files: Vec::new(),
        launchd_labels: vec![config.helper_label.clone()],
        steps,
        checks: Vec::new(),
        prerequisite_commands: Vec::new(),
        prerequisite_argv: Vec::new(),
        bootstrap_command: stage_core::shellquote::quote_argv(&[
            "sudo",
            &config.installer_path.display().to_string(),
            "status",
        ]),
    })
}

pub fn plan_for_verb(
    config: &InstallConfig,
    installer_source: &Path,
    verb: InstallVerb,
    dry_run: bool,
) -> Result<InstallPlan, StageError> {
    match verb {
        InstallVerb::InstallHelper => plan_install(config, installer_source, dry_run),
        InstallVerb::UninstallHelper => plan_uninstall(config, dry_run),
        InstallVerb::Status => plan_status(config, dry_run),
    }
}

/// Pure root/owner gate for execution verbs. `--plan` bypasses this for unprivileged rendering.
pub fn check_privileged_invocation(
    config: &InstallConfig,
    euid: u32,
    sudo_uid: Option<u32>,
    sudo_user: Option<&str>,
) -> Result<(), StageError> {
    if euid != 0 {
        let mut error = StageError::new(
            ErrorCode::PolicyApprovalRequired,
            Phase::Preflight,
            "stage-install mutating/status verbs must run as root via sudo by the configured owner; use --plan for a dry-run",
        );
        error.details = serde_json::json!({
            "reason": "root_required",
            "installer": "stage-install",
        });
        return Err(error);
    }
    if sudo_uid != Some(config.owner_uid) {
        let mut error = StageError::new(
            ErrorCode::PolicyPeerDenied,
            Phase::Preflight,
            format!(
                "stage-install must be invoked via sudo by configured owner '{}' (uid {})",
                config.owner, config.owner_uid
            ),
        );
        error.details = serde_json::json!({
            "reason": "owner_mismatch",
            "configured_owner": config.owner,
            "configured_owner_uid": config.owner_uid,
        });
        return Err(error);
    }
    if let Some(user) = sudo_user {
        if user != config.owner {
            let mut error = StageError::new(
                ErrorCode::PolicyPeerDenied,
                Phase::Preflight,
                format!(
                    "sudo caller '{user}' does not match configured owner '{}'",
                    config.owner
                ),
            );
            error.details = serde_json::json!({
                "reason": "owner_mismatch",
                "configured_owner": config.owner,
            });
            return Err(error);
        }
    }
    Ok(())
}
