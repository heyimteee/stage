use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::helper::{
    plan_helper_op_with_console, preview_helper_op, ConsoleIdentity, HelperOp, HelperPlan,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupPlanStep {
    pub id: String,
    pub description: String,
    /// Executor action: command, write-file, remove-file, verify-socket or verify-absent.
    #[serde(default = "default_step_action")]
    pub action: String,
    pub argv: Vec<String>,
    /// Planned file mode for write-file actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub launchd_labels: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub privileges: Vec<String>,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_contents: Option<String>,
}

fn default_step_action() -> String {
    String::from("command")
}

impl SetupPlanStep {
    fn new(id: &str, description: impl Into<String>, argv: Vec<String>) -> Self {
        Self {
            id: id.to_owned(),
            description: description.into(),
            action: String::from("command"),
            argv,
            mode: None,
            files: Vec::new(),
            launchd_labels: Vec::new(),
            users: Vec::new(),
            privileges: Vec::new(),
            requires_approval: false,
            file_contents: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupPlan {
    pub schema_version: u32,
    pub kind: String,
    pub action: String,
    pub dry_run: bool,
    pub steps: Vec<SetupPlanStep>,
    pub files: Vec<String>,
    pub launchd_labels: Vec<String>,
    pub users: Vec<String>,
    pub privileges: Vec<String>,
    #[serde(default)]
    pub helper_plans: Vec<HelperPlan>,
}

fn setup_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Plan, message)
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('.')
        && label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
}

fn ensure_absolute_safe(path: &Path, what: &str) -> Result<String, StageError> {
    let text = path.to_string_lossy().into_owned();
    if !path.is_absolute()
        || text.contains('\n')
        || text.contains('\r')
        || text.contains('\0')
        || text.split('/').any(|part| part == "..")
    {
        return Err(setup_error(
            ErrorCode::ConfigUsageInvalid,
            format!("{what} must be an absolute safe path, got '{text}'"),
        ));
    }
    Ok(text)
}

fn dedup_push(items: &mut Vec<String>, value: String) {
    if !items.contains(&value) {
        items.push(value);
    }
}

#[derive(Debug, Clone)]
pub struct DaemonPlanInputs {
    pub label: String,
    pub backend: String,
    pub program: PathBuf,
    pub socket: PathBuf,
    pub launch_agents_dir: PathBuf,
    pub logs_dir: PathBuf,
    /// Resolved config file the daemon is started with (`--config`), so the daemon and the CLI
    /// read one config.
    pub config: PathBuf,
    pub uid: u32,
    pub action: PlanAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanAction {
    Setup,
    Uninstall,
    Rollback,
}

impl PlanAction {
    pub fn as_str(self) -> &'static str {
        match self {
            PlanAction::Setup => "setup",
            PlanAction::Uninstall => "uninstall",
            PlanAction::Rollback => "rollback",
        }
    }
}

fn plist_xml(
    label: &str,
    program: &str,
    socket: &str,
    logs_dir: &str,
    backend: &str,
    config: &str,
) -> String {
    let config = xml_escape(config);
    let label = xml_escape(label);
    let program = xml_escape(program);
    let socket = xml_escape(socket);
    let backend = xml_escape(backend);
    let log_out = xml_escape(&format!("{logs_dir}/staged.out.log"));
    let log_err = xml_escape(&format!("{logs_dir}/staged.err.log"));
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{program}</string>
    <string>--backend</string>
    <string>{backend}</string>
    <string>--socket</string>
    <string>{socket}</string>
    <string>--config</string>
    <string>{config}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{log_out}</string>
  <key>StandardErrorPath</key><string>{log_err}</string>
</dict>
</plist>
"#
    )
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn plan_daemon_setup(inputs: &DaemonPlanInputs) -> Result<SetupPlan, StageError> {
    if !valid_label(&inputs.label) {
        return Err(setup_error(
            ErrorCode::ConfigUsageInvalid,
            format!("invalid launchd label '{}'", inputs.label),
        ));
    }
    if inputs.backend.trim().is_empty() {
        return Err(setup_error(
            ErrorCode::ConfigUsageInvalid,
            "daemon backend must not be empty",
        ));
    }
    let program = ensure_absolute_safe(&inputs.program, "daemon program")?;
    let socket = ensure_absolute_safe(&inputs.socket, "daemon socket")?;
    let launch_agents = ensure_absolute_safe(&inputs.launch_agents_dir, "LaunchAgents dir")?;
    let logs_dir = ensure_absolute_safe(&inputs.logs_dir, "daemon log dir")?;
    let config = ensure_absolute_safe(&inputs.config, "daemon config")?;
    let plist_path = PathBuf::from(&launch_agents).join(format!("{}.plist", inputs.label));
    let plist = plist_path.to_string_lossy().into_owned();
    let target = format!("gui/{}/{}", inputs.uid, inputs.label);
    let mut plan = SetupPlan {
        schema_version: 1,
        kind: String::from("daemon"),
        action: inputs.action.as_str().to_owned(),
        dry_run: true,
        steps: Vec::new(),
        files: vec![plist.clone(), program.clone()],
        launchd_labels: vec![inputs.label.clone()],
        users: Vec::new(),
        privileges: vec![String::from("current user LaunchAgent (no root)")],
        helper_plans: Vec::new(),
    };
    match inputs.action {
        PlanAction::Setup => {
            // launchd opens StandardOutPath/StandardErrorPath itself and does not create the
            // directory; without it the job fails to start.
            let mut logs = SetupPlanStep::new(
                "ensure-log-dir",
                format!("create private log directory {logs_dir} (0700)"),
                Vec::new(),
            );
            logs.action = String::from("ensure-private-dir");
            logs.files.push(logs_dir.clone());
            logs.privileges.push(String::from("current user"));
            plan.steps.push(logs);
            plan.files.push(logs_dir.clone());
            let contents = plist_xml(
                &inputs.label,
                &program,
                &socket,
                &logs_dir,
                &inputs.backend,
                &config,
            );
            let mut write = SetupPlanStep::new(
                "write-launch-agent",
                format!(
                    "write per-user LaunchAgent {} (0644 via store primitive)",
                    plist_path.display()
                ),
                Vec::new(),
            );
            write.action = String::from("write-file");
            write.mode = Some(String::from("0644"));
            write.files.push(plist.clone());
            write.privileges.push(String::from("current user"));
            write.file_contents = Some(contents.clone());
            plan.steps.push(write);
            let mut bootstrap = SetupPlanStep::new(
                "bootstrap",
                format!("bootstrap LaunchAgent {}", inputs.label),
                vec![
                    String::from("/bin/launchctl"),
                    String::from("bootstrap"),
                    format!("gui/{}", inputs.uid),
                    plist.clone(),
                ],
            );
            bootstrap.launchd_labels.push(inputs.label.clone());
            bootstrap
                .privileges
                .push(String::from("current user launchd domain"));
            plan.steps.push(bootstrap);
            let mut enable = SetupPlanStep::new(
                "enable",
                format!("enable LaunchAgent {}", inputs.label),
                vec![
                    String::from("/bin/launchctl"),
                    String::from("enable"),
                    target.clone(),
                ],
            );
            enable.launchd_labels.push(inputs.label.clone());
            enable
                .privileges
                .push(String::from("current user launchd domain"));
            plan.steps.push(enable);
            let mut kickstart = SetupPlanStep::new(
                "kickstart",
                format!("start LaunchAgent {}", inputs.label),
                vec![
                    String::from("/bin/launchctl"),
                    String::from("kickstart"),
                    String::from("-k"),
                    target.clone(),
                ],
            );
            kickstart.launchd_labels.push(inputs.label.clone());
            plan.steps.push(kickstart);
            let mut verify = SetupPlanStep::new(
                "verify-socket",
                format!("verify local socket {socket} is served"),
                vec![
                    String::from("/bin/launchctl"),
                    String::from("print"),
                    target.clone(),
                ],
            );
            verify.action = String::from("verify-socket");
            verify.files.push(socket.clone());
            verify.launchd_labels.push(inputs.label.clone());
            plan.steps.push(verify);
        }
        PlanAction::Uninstall | PlanAction::Rollback => {
            let mut bootout = SetupPlanStep::new(
                "bootout",
                format!("boot out LaunchAgent {}", inputs.label),
                vec![
                    String::from("/bin/launchctl"),
                    String::from("bootout"),
                    target.clone(),
                ],
            );
            bootout.launchd_labels.push(inputs.label.clone());
            bootout
                .privileges
                .push(String::from("current user launchd domain"));
            plan.steps.push(bootout);
            let mut remove_plist = SetupPlanStep::new(
                "remove-launch-agent",
                format!(
                    "remove LaunchAgent plist {} via store primitive",
                    plist_path.display()
                ),
                Vec::new(),
            );
            remove_plist.action = String::from("remove-file");
            remove_plist.files.push(plist.clone());
            plan.steps.push(remove_plist);
            let mut remove_socket = SetupPlanStep::new(
                "remove-socket",
                format!("remove daemon socket {socket} via store primitive"),
                Vec::new(),
            );
            remove_socket.action = String::from("remove-file");
            remove_socket.files.push(socket.clone());
            plan.steps.push(remove_socket);
            // The log directory itself stays (it lives in the shared state root); the files the
            // daemon wrote into it go with the agent.
            for name in ["staged.out.log", "staged.err.log"] {
                let file = format!("{logs_dir}/{name}");
                let mut remove_log = SetupPlanStep::new(
                    &format!("remove-{name}"),
                    format!("remove daemon log {file} via store primitive"),
                    Vec::new(),
                );
                remove_log.action = String::from("remove-file");
                remove_log.files.push(file.clone());
                plan.steps.push(remove_log);
                plan.files.push(file);
            }
            let mut verify = SetupPlanStep::new(
                "verify-absent",
                format!(
                    "verify LaunchAgent {} is unloaded and socket/plist are absent",
                    inputs.label
                ),
                vec![
                    String::from("/bin/launchctl"),
                    String::from("print"),
                    target.clone(),
                ],
            );
            verify.action = String::from("verify-absent");
            verify.files.push(plist.clone());
            verify.files.push(socket.clone());
            verify.launchd_labels.push(inputs.label.clone());
            plan.steps.push(verify);
        }
    }
    Ok(plan)
}

#[derive(Debug, Clone)]
pub struct AccountPlanInputs {
    pub account: String,
    pub uid: u32,
    pub full_name: String,
    pub profile_hash: String,
    pub golden_home_tag: String,
    pub prelogin_disable_labels: Vec<String>,
    pub console: Option<ConsoleIdentity>,
    pub helper_binary: PathBuf,
    pub now_unix: u64,
    pub action: PlanAction,
}

fn helper_step_from_plan(plan: &HelperPlan, id: &str, helper_binary: &str) -> SetupPlanStep {
    let mut argv: Vec<String> = plan.argv.clone();
    if let Some(first) = argv.first_mut() {
        *first = helper_binary.to_owned();
    }
    let mut step = SetupPlanStep::new(id, plan.summary.clone(), argv);
    step.files = plan.details.files.clone();
    step.launchd_labels = plan.details.launchd_labels.clone();
    step.users = plan.details.users.clone();
    step.privileges = plan.details.privileges.clone();
    step.requires_approval = plan.requires_approval;
    step
}

pub fn plan_account_setup(inputs: &AccountPlanInputs) -> Result<SetupPlan, StageError> {
    if let Some(console) = &inputs.console {
        if inputs.account == console.account || inputs.uid == console.uid {
            return Err(setup_error(
                ErrorCode::PolicyConsoleUserTarget,
                format!(
                    "refusing to provision the console user (account '{}', uid {})",
                    inputs.account, inputs.uid
                ),
            ));
        }
    }
    if inputs.uid < 502 {
        return Err(setup_error(
            ErrorCode::ConfigUsageInvalid,
            format!("stage account uid {} is below 502", inputs.uid),
        ));
    }
    let binary = ensure_absolute_safe(&inputs.helper_binary, "helper binary")?;
    let console = inputs.console.as_ref();
    let mut ops: Vec<(HelperOp, bool)> = Vec::new();
    match inputs.action {
        PlanAction::Setup => {
            ops.push((
                HelperOp::CreateStageAccount {
                    account: inputs.account.clone(),
                    uid: inputs.uid,
                    full_name: inputs.full_name.clone(),
                    admin: false,
                },
                false,
            ));
            ops.push((
                HelperOp::SeedGoldenHome {
                    account: inputs.account.clone(),
                    uid: inputs.uid,
                    profile_hash: inputs.profile_hash.clone(),
                    prelogin_disable_labels: inputs.prelogin_disable_labels.clone(),
                },
                false,
            ));
            ops.push((
                HelperOp::VerifyStageAccount {
                    account: inputs.account.clone(),
                    uid: inputs.uid,
                },
                false,
            ));
            ops.push((
                HelperOp::VerifyGoldenHome {
                    account: inputs.account.clone(),
                    uid: inputs.uid,
                    golden_home_tag: inputs.golden_home_tag.clone(),
                },
                false,
            ));
        }
        PlanAction::Uninstall => {
            ops.push((
                HelperOp::RemoveStageAccount {
                    account: inputs.account.clone(),
                    uid: inputs.uid,
                },
                true,
            ));
            ops.push((
                HelperOp::VerifyStageAccountAbsent {
                    account: inputs.account.clone(),
                    uid: inputs.uid,
                },
                false,
            ));
        }
        PlanAction::Rollback => {
            ops.push((
                HelperOp::RemoveStageAccount {
                    account: inputs.account.clone(),
                    uid: inputs.uid,
                },
                true,
            ));
            ops.push((
                HelperOp::VerifyStageAccountAbsent {
                    account: inputs.account.clone(),
                    uid: inputs.uid,
                },
                false,
            ));
        }
    }
    let mut plan = SetupPlan {
        schema_version: 1,
        kind: String::from("account"),
        action: inputs.action.as_str().to_owned(),
        dry_run: true,
        steps: Vec::new(),
        files: Vec::new(),
        launchd_labels: Vec::new(),
        users: vec![inputs.account.clone()],
        privileges: vec![String::from("root helper (allowlisted plans only)")],
        helper_plans: Vec::new(),
    };
    for (op, preview_only) in ops {
        let helper_plan = if preview_only {
            preview_helper_op(op.clone(), inputs.now_unix, console).map_err(helper_error)?
        } else {
            plan_helper_op_with_console(op.clone(), None, inputs.now_unix, console)
                .map_err(helper_error)?
        };
        let step_id = helper_plan.op.op_kind().to_owned();
        let step = helper_step_from_plan(&helper_plan, &step_id, &binary);
        for file in &step.files {
            dedup_push(&mut plan.files, file.clone());
        }
        for label in &step.launchd_labels {
            dedup_push(&mut plan.launchd_labels, label.clone());
        }
        for user in &step.users {
            dedup_push(&mut plan.users, user.clone());
        }
        for privilege in &step.privileges {
            dedup_push(&mut plan.privileges, privilege.clone());
        }
        plan.steps.push(step);
        plan.helper_plans.push(helper_plan);
    }
    Ok(plan)
}

fn helper_error(error: stage_core::Error) -> StageError {
    let message = error.to_string();
    let code = if message.contains("console user") {
        ErrorCode::PolicyConsoleUserTarget
    } else if message.contains("protected") {
        ErrorCode::PolicyProtectedLabel
    } else {
        ErrorCode::PolicyHelperOpUnapproved
    };
    setup_error(code, message)
}

trait HelperOpExt {
    fn op_kind(&self) -> &'static str;
}

impl HelperOpExt for HelperOp {
    fn op_kind(&self) -> &'static str {
        stage_core::helper::helper_op_kind(self)
    }
}

/// Plan one helper invocation as a shell-free argv list (used by setup/test helpers).
pub fn plan_helper_command(
    binary: &Path,
    op: &HelperOp,
    approval: Option<&stage_core::approvals::ApprovalRequest>,
    now_unix: u64,
    console: Option<&ConsoleIdentity>,
) -> Result<Vec<String>, StageError> {
    let binary_text = ensure_absolute_safe(binary, "helper binary")?;
    let plan = plan_helper_op_with_console(op.clone(), approval, now_unix, console)
        .map_err(helper_error)?;
    let mut argv = plan.argv;
    if let Some(first) = argv.first_mut() {
        *first = binary_text;
    }
    Ok(argv)
}

/// Verify a planned setup file path is inside the allowed launch agents directory.
pub fn ensure_plist_in_agents_dir(plist: &Path, launch_agents: &Path) -> bool {
    plist.parent() == Some(launch_agents)
}
