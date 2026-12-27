//! Narrow allowlisted stage-helper privileged operation planner and R1/R21 policy validator.
//! The helper never runs a shell: every planned operation is an exact argv vector.

use serde::{Deserialize, Serialize};

use crate::approvals::{ApprovalRequest, ApprovalStatus};
use crate::{Error, Result};

const HELPER_BIN: &str = "/Library/PrivilegedHelperTools/stage-helper";
/// Default root-private helper state directory (same volume as /Users on macOS).
pub const DEFAULT_HELPER_STATE_DIR: &str = "/Library/Application Support/Stage/helper";
/// Internal helper filesystem action marker emitted in the concrete action list.
pub const HELPER_INTERNAL_PROGRAM: &str = "/usr/libexec/stage-helper-internal";
/// Golden-home template root (root-owned read-only).
pub const GOLDEN_HOME_ROOT: &str = "/Library/Application Support/Stage/golden";
/// Root-owned private helper directory on the same volume as `/Users`, holding home-reset
/// quarantine and staging trees.
pub const HELPER_HOME_RESET_ROOT: &str = "/Users/.stage-helper";

/// macOS users root shared by helper path construction.
pub const MACOS_USERS_ROOT: &str = "/Users";

/// Directory-service record path (`/Users/<account>`) for a validated Stage account, for use
/// with `dscl` record operations only.
///
/// The helper allowlist validates the account name (`valid_account`) before any action is
/// planned. Directory-service record paths are kept distinct from filesystem home paths.
pub fn stage_account_ds_record_path(account: &str) -> String {
    format!("{MACOS_USERS_ROOT}/{account}")
}

/// Return the filesystem home directory for a validated Stage-provisioned account.
///
/// The helper operation allowlist validates the account name (`valid_account`) before any
/// action is planned, and Stage provisions stage accounts directly under the macOS users root.
/// Keeping path construction here avoids scattering formatted home paths across security-
/// critical helper actions.
pub fn stage_account_home(account: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(MACOS_USERS_ROOT).join(account)
}
const RESERVED_ACCOUNTS: [&str; 7] = [
    "root",
    "admin",
    "administrator",
    "daemon",
    "nobody",
    "guest",
    "shared",
];
const TCC_SERVICES: [&str; 3] = ["accessibility", "listen_event", "screen_capture"];
const PROTECTED_BUNDLES: [&str; 2] = ["com.heyimteee.glance", "com.hnc.Discord"];
/// Protected login-quorum/session/capture labels that the helper never disables.
const PROTECTED_LABELS: [&str; 14] = [
    "com.apple.SystemUIServer.agent",
    "com.apple.Finder",
    "com.apple.Dock.agent",
    "com.apple.controlcenter",
    "com.apple.notificationcenterui.agent",
    "com.apple.pboard",
    "com.apple.universalaccessd",
    "com.apple.AccessibilityUIServer",
    "com.apple.TextInputMenuAgent",
    "com.apple.tccd",
    "com.apple.secd",
    "com.apple.trustd.agent",
    "com.apple.screensharing.agent",
    "com.apple.screensharing",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleIdentity {
    pub account: String,
    pub uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HelperPlanDetails {
    /// Exact shell-free command argv list the helper executes for this operation.
    #[serde(default)]
    pub commands: Vec<Vec<String>>,
    pub users: Vec<String>,
    pub files: Vec<String>,
    pub launchd_labels: Vec<String>,
    pub privileges: Vec<String>,
}

/// Input preference domains mirrored whole from the console user into the stage account.
pub const INPUT_DOMAINS: &[&str] = &[
    "com.apple.AppleMultitouchTrackpad",
    "com.apple.driver.AppleBluetoothMultitouch.trackpad",
    "com.apple.AppleMultitouchMouse",
    "com.apple.driver.AppleBluetoothMultitouch.mouse",
];

/// Global (`-g`) and per-host (`-currentHost -g`) input keys mirrored one by one.
pub const INPUT_GLOBAL_KEYS: &[&str] = &[
    "com.apple.mouse.tapBehavior",
    "com.apple.trackpad.scaling",
    "com.apple.trackpad.forceClick",
    "com.apple.swipescrolldirection",
    "com.apple.mouse.scaling",
    "com.apple.mouse.doubleClickThreshold",
    "com.apple.keyboard.fnState",
    "KeyRepeat",
    "InitialKeyRepeat",
];

pub const MAX_INPUT_PREFS: usize = 128;

/// Where a mirrored input preference lives in the stage account's `~/Library/Preferences`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", content = "domain", rename_all = "snake_case")]
pub enum InputTarget {
    /// One of [`INPUT_DOMAINS`], by domain name.
    Domain(String),
    /// `.GlobalPreferences` (one of [`INPUT_GLOBAL_KEYS`]).
    Global,
    /// `ByHost/.GlobalPreferences.<host uuid>` (one of [`INPUT_GLOBAL_KEYS`]).
    GlobalByHost,
}

/// A scalar preference value. Floats travel as their decimal text so the op is `Eq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum InputValue {
    Bool(bool),
    Int(i64),
    Real(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputPref {
    pub target: InputTarget,
    pub key: String,
    pub value: InputValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperOp {
    CreateStageAccount {
        account: String,
        uid: u32,
        full_name: String,
        admin: bool,
    },
    RemoveStageAccount {
        account: String,
        uid: u32,
    },
    SeedGoldenHome {
        account: String,
        uid: u32,
        profile_hash: String,
        prelogin_disable_labels: Vec<String>,
    },
    ResetHomeFromGolden {
        account: String,
        uid: u32,
        golden_home_tag: String,
    },
    VerifyStageAccount {
        account: String,
        uid: u32,
    },
    VerifyStageAccountAbsent {
        account: String,
        uid: u32,
    },
    VerifyGoldenHome {
        account: String,
        uid: u32,
        golden_home_tag: String,
    },
    SnapshotBaseline {
        account: String,
        uid: u32,
    },
    RestoreBaseline {
        account: String,
        uid: u32,
    },
    VerifyBaseline {
        account: String,
        uid: u32,
    },
    LogoutStageSession {
        account: String,
        uid: u32,
    },
    ApplyFirewallRules {
        uid: u32,
        allow_localhost_only: bool,
    },
    SeedTccApproval {
        account: String,
        uid: u32,
        service: String,
        bundle_id: String,
    },
    /// Write the console user's input preferences into the stage account's home BEFORE its
    /// first login, so the login pushes the console user's own values into the shared HID driver
    /// instead of the stage account's defaults.
    MirrorInputSettings {
        account: String,
        uid: u32,
        /// Hardware UUID naming the stage account's `ByHost` preference files.
        host_uuid: String,
        prefs: Vec<InputPref>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperPlan {
    pub op: HelperOp,
    pub approval_id: Option<String>,
    pub argv: Vec<String>,
    pub summary: String,
    pub requires_approval: bool,
    #[serde(default)]
    pub details: HelperPlanDetails,
}

pub fn helper_op_uid(op: &HelperOp) -> u32 {
    match op {
        HelperOp::CreateStageAccount { uid, .. }
        | HelperOp::RemoveStageAccount { uid, .. }
        | HelperOp::SeedGoldenHome { uid, .. }
        | HelperOp::ResetHomeFromGolden { uid, .. }
        | HelperOp::VerifyStageAccount { uid, .. }
        | HelperOp::VerifyStageAccountAbsent { uid, .. }
        | HelperOp::VerifyGoldenHome { uid, .. }
        | HelperOp::SnapshotBaseline { uid, .. }
        | HelperOp::RestoreBaseline { uid, .. }
        | HelperOp::VerifyBaseline { uid, .. }
        | HelperOp::LogoutStageSession { uid, .. }
        | HelperOp::ApplyFirewallRules { uid, .. }
        | HelperOp::SeedTccApproval { uid, .. }
        | HelperOp::MirrorInputSettings { uid, .. } => *uid,
    }
}

pub fn helper_op_account(op: &HelperOp) -> Option<&str> {
    match op {
        HelperOp::CreateStageAccount { account, .. }
        | HelperOp::RemoveStageAccount { account, .. }
        | HelperOp::SeedGoldenHome { account, .. }
        | HelperOp::ResetHomeFromGolden { account, .. }
        | HelperOp::VerifyStageAccount { account, .. }
        | HelperOp::VerifyStageAccountAbsent { account, .. }
        | HelperOp::VerifyGoldenHome { account, .. }
        | HelperOp::SnapshotBaseline { account, .. }
        | HelperOp::RestoreBaseline { account, .. }
        | HelperOp::VerifyBaseline { account, .. }
        | HelperOp::LogoutStageSession { account, .. }
        | HelperOp::SeedTccApproval { account, .. }
        | HelperOp::MirrorInputSettings { account, .. } => Some(account),
        HelperOp::ApplyFirewallRules { .. } => None,
    }
}

pub const MAX_ACCOUNT_LEN: usize = 32;
pub const MAX_LABEL_LEN: usize = 255;
pub const MAX_PRELOGIN_DISABLE_LABELS: usize = 64;

fn valid_account(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= MAX_ACCOUNT_LEN
        && account
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_LEN
        && !label.starts_with('.')
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Strict golden-home tag: safe charset, bounded, and no dot-only/empty path component.
pub fn valid_golden_home_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && !tag.starts_with('.')
        && !tag.ends_with('.')
        && !tag.contains("..")
        && tag
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
}

fn valid_helper_state_dir(path: &std::path::Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let text = path.to_string_lossy();
    !text.is_empty()
        && text.len() <= 512
        && !text.contains('\n')
        && !text.contains('\r')
        && !text.contains('\0')
        && path.components().all(|component| {
            matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
        && path != std::path::Path::new("/")
}

fn internal_action(verb: &str, args: &[String]) -> Vec<String> {
    let mut argv = vec![String::from(HELPER_INTERNAL_PROGRAM), String::from(verb)];
    argv.extend(args.iter().cloned());
    argv
}

fn flag_pair(name: &str, value: impl Into<String>) -> Vec<String> {
    vec![String::from(name), value.into()]
}

fn valid_account_display_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.trim() == value
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '.' | '\'' | '-' | '_'))
}

fn valid_profile_hash(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
}

fn valid_tcc_bundle_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-'))
}

pub fn is_protected_label(label: &str) -> bool {
    PROTECTED_LABELS.contains(&label)
}

pub fn protected_labels() -> &'static [&'static str] {
    &PROTECTED_LABELS
}

fn require_approval(
    op_name: &str,
    approval: Option<&ApprovalRequest>,
    target: &str,
    now_unix: u64,
) -> Result<String> {
    let Some(request) = approval else {
        return Err(Error::Refused(vec![format!(
            "{op_name} requires an Approved ApprovalRequest"
        )]));
    };
    if request.status != ApprovalStatus::Approved {
        return Err(Error::Refused(vec![format!(
            "approval {} is not approved (status {})",
            request.id,
            request.status.as_str()
        )]));
    }
    if request.id.trim().is_empty() {
        return Err(Error::Refused(vec![String::from(
            "approval request id must not be empty",
        )]));
    }
    if now_unix >= request.expires_at_unix {
        return Err(Error::Refused(vec![format!(
            "approval {} is expired",
            request.id
        )]));
    }
    if request.stage.trim() != target.trim() {
        return Err(Error::Refused(vec![format!(
            "approval {} is for stage '{}', not '{}'",
            request.id, request.stage, target
        )]));
    }
    Ok(request.id.trim().to_owned())
}

/// Whether the operation requires an explicit approval record (admin create, remove, TCC seed).
pub fn helper_requires_approval(op: &HelperOp) -> bool {
    matches!(
        op,
        HelperOp::RemoveStageAccount { .. } | HelperOp::SeedTccApproval { .. }
    ) || matches!(op, HelperOp::CreateStageAccount { admin: true, .. })
}

/// Whether execution mutates host/session state (requires root on macOS).
pub fn helper_is_mutating(op: &HelperOp) -> bool {
    matches!(
        op,
        HelperOp::CreateStageAccount { .. }
            | HelperOp::RemoveStageAccount { .. }
            | HelperOp::SeedGoldenHome { .. }
            | HelperOp::ResetHomeFromGolden { .. }
            | HelperOp::SnapshotBaseline { .. }
            | HelperOp::RestoreBaseline { .. }
            | HelperOp::ApplyFirewallRules { .. }
            | HelperOp::SeedTccApproval { .. }
            | HelperOp::MirrorInputSettings { .. }
            | HelperOp::LogoutStageSession { .. }
    )
}

pub fn helper_op_kind(op: &HelperOp) -> &'static str {
    match op {
        HelperOp::CreateStageAccount { .. } => "create-account",
        HelperOp::RemoveStageAccount { .. } => "remove-account",
        HelperOp::SeedGoldenHome { .. } => "seed-golden-home",
        HelperOp::ResetHomeFromGolden { .. } => "reset-home-from-golden",
        HelperOp::VerifyStageAccount { .. } => "verify-account",
        HelperOp::VerifyStageAccountAbsent { .. } => "verify-account-absent",
        HelperOp::VerifyGoldenHome { .. } => "verify-golden-home",
        HelperOp::SnapshotBaseline { .. } => "snapshot-baseline",
        HelperOp::RestoreBaseline { .. } => "restore-baseline",
        HelperOp::VerifyBaseline { .. } => "verify-baseline",
        HelperOp::LogoutStageSession { .. } => "logout-stage-session",
        HelperOp::ApplyFirewallRules { .. } => "apply-firewall-rules",
        HelperOp::SeedTccApproval { .. } => "seed-tcc-approval",
        HelperOp::MirrorInputSettings { .. } => "mirror-input-settings",
    }
}

/// Digest of the helper allowlist/policy contract. Approval records pin this so a policy change
/// invalidates previously issued approvals.
pub const HELPER_POLICY_VERSION: &str = "stage-helper-policy-v1";

/// Root-private approval store and its persistent flock companion (never unlinked).
pub fn helper_approval_store_path(state_dir: &std::path::Path) -> std::path::PathBuf {
    state_dir.join("helper-approvals.json")
}

pub fn helper_approval_lock_path(state_dir: &std::path::Path) -> std::path::PathBuf {
    state_dir.join("helper-approvals.lock")
}
pub const HELPER_APPROVAL_TTL_SECS: u64 = 600;

pub fn helper_policy_digest() -> String {
    let policy = format!(
        "{}|uid_min=502|reserved={}|protected={}|tcc_services={}",
        HELPER_POLICY_VERSION,
        RESERVED_ACCOUNTS.join(","),
        PROTECTED_LABELS.join(","),
        TCC_SERVICES.join(",")
    );
    crate::evidence_v2::sha256_hex(policy.as_bytes())
}

/// True when `digest` is a 64-character lowercase/uppercase hex sha256 digest.
pub fn valid_approval_digest(digest: &str) -> bool {
    digest.len() == 64 && digest.chars().all(|ch| ch.is_ascii_hexdigit())
}

/// Canonical binding digest for one typed operation (normalized args + policy digest).
pub fn helper_op_binding_digest(op: &HelperOp) -> Result<String> {
    let normalized = serde_json::to_string(op).map_err(|error| {
        Error::Command(format!("serialize helper op for binding digest: {error}"))
    })?;
    Ok(crate::evidence_v2::sha256_hex(
        format!("{normalized}\n{}", helper_policy_digest()).as_bytes(),
    ))
}

/// Digest of the concrete action list (commands, files, launchd targets, users, privileges).
/// Approval records bind this digest alongside the operation and policy digest so action drift
/// from a baseline change or helper upgrade invalidates old approvals.
pub fn helper_action_digest(details: &HelperPlanDetails) -> Result<String> {
    let normalized = serde_json::to_string(details).map_err(|error| {
        Error::Command(format!(
            "serialize helper action list for binding digest: {error}"
        ))
    })?;
    Ok(crate::evidence_v2::sha256_hex(normalized.as_bytes()))
}

/// Canonical approval digest: operation binding + current concrete action-list digest.
pub fn helper_approval_digest(op: &HelperOp, details: &HelperPlanDetails) -> Result<String> {
    let material = format!(
        "{}\n{}",
        helper_op_binding_digest(op)?,
        helper_action_digest(details)?
    );
    Ok(crate::evidence_v2::sha256_hex(material.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HelperChannelAction {
    Plan { op: HelperOp },
    Execute { op: HelperOp },
    Ping,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperChannelRequest {
    pub request_id: String,
    pub action: HelperChannelAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperReceipt {
    pub op_kind: String,
    pub op_digest: String,
    pub executed: bool,
    pub verified: bool,
    pub detail: String,
    #[serde(default)]
    pub outputs: Vec<String>,
    pub completed_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HelperChannelResponse {
    pub ok: bool,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub plan: Option<HelperPlan>,
    #[serde(default)]
    pub approval_digest: Option<String>,
    #[serde(default)]
    pub approval_request: Option<HelperApprovalRequest>,
    #[serde(default)]
    pub policy_digest: Option<String>,
    #[serde(default)]
    pub stage_account: Option<String>,
    #[serde(default)]
    pub stage_uid: Option<u32>,
    #[serde(default)]
    pub receipt: Option<HelperReceipt>,
}

impl HelperChannelResponse {
    pub fn failure(code: crate::error::ErrorCode, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: Some(code.as_str().to_owned()),
            error: Some(message.into()),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperApprovalRecord {
    pub id: String,
    pub op_digest: String,
    pub policy_digest: String,
    pub summary: String,
    pub approved_by_uid: u32,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(default)]
    pub used_at_unix: Option<u64>,
}

/// Human-readable pending request persisted by the root helper when it plans a high-risk
/// operation. `stage-install approve <digest>` loads this record, renders it, and requires an
/// interactive typed confirmation bound to the digest before writing a single-use approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperApprovalRequest {
    pub digest: String,
    pub policy_version: String,
    pub policy_digest: String,
    pub op_kind: String,
    pub op: HelperOp,
    pub target_account: Option<String>,
    pub target_uid: u32,
    pub summary: String,
    pub effects: HelperPlanDetails,
    pub argv: Vec<String>,
    pub requested_at_unix: u64,
    pub expires_at_unix: u64,
}

impl HelperApprovalRequest {
    pub fn from_plan(op: &HelperOp, plan: &HelperPlan, now_unix: u64) -> Result<Self> {
        Ok(Self {
            digest: helper_approval_digest(op, &plan.details)?,
            policy_version: HELPER_POLICY_VERSION.to_owned(),
            policy_digest: helper_policy_digest(),
            op_kind: helper_op_kind(op).to_owned(),
            op: op.clone(),
            target_account: helper_op_account(op).map(str::to_owned),
            target_uid: helper_op_uid(op),
            summary: plan.summary.clone(),
            effects: plan.details.clone(),
            argv: plan.argv.clone(),
            requested_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(HELPER_APPROVAL_TTL_SECS),
        })
    }

    /// Re-derive every display field from `op` with the same shared plan builder the helper
    /// executes from, and refuse any stored prose/metadata drift.
    pub fn rederive_verified(&self) -> std::result::Result<Self, String> {
        let plan = preview_helper_op(self.op.clone(), self.requested_at_unix, None)
            .map_err(|error| format!("re-derive helper approval plan: {error}"))?;
        let expected = Self::from_plan(&self.op, &plan, self.requested_at_unix)
            .map_err(|error| format!("re-derive helper approval digest: {error}"))?;
        if self.digest != expected.digest
            || self.policy_version != expected.policy_version
            || self.policy_digest != expected.policy_digest
            || self.op_kind != expected.op_kind
            || self.target_account != expected.target_account
            || self.target_uid != expected.target_uid
            || self.summary != expected.summary
            || self.effects != expected.effects
            || self.argv != expected.argv
            || self.expires_at_unix != expected.expires_at_unix
        {
            return Err(String::from(
                "stored approval request differs from the re-derived operation plan",
            ));
        }
        Ok(expected)
    }

    /// Shared human-readable rendering used by both the requesting CLI and the passworded
    /// installer approve confirmation. Every dynamic value is escaped so control/bidi characters
    /// cannot inject terminal commands or spoof prompt lines.
    pub fn render_summary(&self) -> String {
        fn escape(value: &str) -> String {
            let mut out = String::new();
            for ch in value.chars() {
                if matches!(ch, ' '..='~') {
                    out.push(ch);
                } else {
                    out.push_str(&format!("\\u{{{:x}}}", u32::from(ch)));
                }
            }
            out
        }
        fn joined(values: &[String]) -> String {
            if values.is_empty() {
                String::from("<none>")
            } else {
                escape(&values.join(", "))
            }
        }
        let mut out = String::new();
        out.push_str(&format!("Approval request {}\n", escape(&self.digest)));
        out.push_str(&format!(
            "  operation: {} ({})\n",
            escape(&self.op_kind),
            escape(&serde_json::to_string(&self.op).unwrap_or_else(|_| String::from("{}")))
        ));
        out.push_str(&format!(
            "  target account: {}\n",
            escape(self.target_account.as_deref().unwrap_or("<none>"))
        ));
        out.push_str(&format!("  target uid: {}\n", self.target_uid));
        out.push_str(&format!("  summary: {}\n", escape(&self.summary)));
        out.push_str("  effects:\n");
        out.push_str(&format!("    users: {}\n", joined(&self.effects.users)));
        out.push_str(&format!("    files: {}\n", joined(&self.effects.files)));
        out.push_str(&format!(
            "    launchd_labels: {}\n",
            joined(&self.effects.launchd_labels)
        ));
        out.push_str(&format!(
            "    privileges: {}\n",
            joined(&self.effects.privileges)
        ));
        if !self.effects.commands.is_empty() {
            out.push_str("    commands:\n");
            for command in &self.effects.commands {
                out.push_str(&format!(
                    "      {}\n",
                    escape(&serde_json::to_string(command).unwrap_or_else(|_| String::from("[]")))
                ));
            }
        }
        out.push_str(&format!(
            "  argv: {}\n",
            escape(&serde_json::to_string(&self.argv).unwrap_or_else(|_| String::from("[]")))
        ));
        out.push_str(&format!(
            "  policy: {} ({})\n",
            escape(&self.policy_version),
            escape(&self.policy_digest)
        ));
        out.push_str(&format!("  expires_at_unix: {}\n", self.expires_at_unix));
        out.push_str("  confirmation: type the approval digest at /dev/tty\n");
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperApprovalStore {
    #[serde(default = "helper_store_schema")]
    pub schema_version: u32,
    #[serde(default)]
    pub records: Vec<HelperApprovalRecord>,
    #[serde(default)]
    pub pending: Vec<HelperApprovalRequest>,
}

fn helper_store_schema() -> u32 {
    1
}

impl Default for HelperApprovalStore {
    fn default() -> Self {
        Self {
            schema_version: helper_store_schema(),
            records: Vec::new(),
            pending: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperBaselineRecord {
    pub schema_version: u32,
    pub uid: u32,
    pub disabled_labels: Vec<String>,
    pub snapshot_at_unix: u64,
}

/// Compute the launchctl enable/disable commands that transform the current disabled label set
/// back into the persisted baseline set for `uid`.
pub fn baseline_restore_commands(
    uid: u32,
    baseline_disabled: &[String],
    current_disabled: &[String],
) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut expected = baseline_disabled.to_vec();
    expected.sort();
    expected.dedup();
    for label in &expected {
        if !current_disabled.iter().any(|current| current == label) {
            commands.push(vec![
                String::from("/bin/launchctl"),
                String::from("disable"),
                format!("gui/{uid}/{label}"),
            ]);
        }
    }
    let mut current_sorted = current_disabled.to_vec();
    current_sorted.sort();
    current_sorted.dedup();
    for label in &current_sorted {
        if !expected.iter().any(|baseline| baseline == label) {
            commands.push(vec![
                String::from("/bin/launchctl"),
                String::from("enable"),
                format!("gui/{uid}/{label}"),
            ]);
        }
    }
    commands
}

/// Strictly parse disabled labels from `launchctl print-disabled gui/<uid>` output. A recognized
/// header and closing brace are required; any malformed/truncated line is a parse error instead
/// of silently yielding zero disabled labels.
pub fn parse_launchctl_disabled(output: &str) -> Result<Vec<String>> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Err(Error::Command(String::from(
            "parse launchctl print-disabled output: empty output",
        )));
    }
    let mut lines = trimmed.lines().map(str::trim);
    let Some(header) = lines.next() else {
        return Err(Error::Command(String::from(
            "parse launchctl print-disabled output: missing header",
        )));
    };
    if header != "disabled services = {" {
        return Err(Error::Command(format!(
            "parse launchctl print-disabled output: unrecognized header '{header}'"
        )));
    }
    let mut closed = false;
    let mut labels = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line == "}" {
            if closed {
                return Err(Error::Command(String::from(
                    "parse launchctl print-disabled output: duplicate closing brace",
                )));
            }
            closed = true;
            continue;
        }
        if closed {
            return Err(Error::Command(format!(
                "parse launchctl print-disabled output: trailing content after closing brace: '{line}'"
            )));
        }
        let Some(rest) = line.strip_prefix('"') else {
            return Err(Error::Command(format!(
                "parse launchctl print-disabled output: expected quoted service label, got '{line}'"
            )));
        };
        let Some(second_quote) = rest.find('"') else {
            return Err(Error::Command(format!(
                "parse launchctl print-disabled output: unterminated service label in '{line}'"
            )));
        };
        let label = &rest[..second_quote];
        if !valid_label(label) {
            return Err(Error::Command(format!(
                "parse launchctl print-disabled output: invalid service label '{label}'"
            )));
        }
        let tail = rest[second_quote + 1..].trim();
        let Some(value) = tail.strip_prefix("=>").map(str::trim) else {
            return Err(Error::Command(format!(
                "parse launchctl print-disabled output: expected '=> state' for '{label}', got '{tail}'"
            )));
        };
        let disabled = match value {
            "true" | "disabled" => true,
            "false" | "enabled" => false,
            other => {
                return Err(Error::Command(format!(
                "parse launchctl print-disabled output: unrecognized state '{other}' for '{label}'"
            )))
            }
        };
        if disabled {
            labels.push(label.to_owned());
        }
    }
    if !closed {
        return Err(Error::Command(String::from(
            "parse launchctl print-disabled output: missing closing brace (truncated output)",
        )));
    }
    labels.sort();
    labels.dedup();
    Ok(labels)
}
/// Validate that protected labels are enabled (not in the disabled set).
pub fn ensure_protected_labels_enabled(disabled: &[String]) -> std::result::Result<(), String> {
    for label in PROTECTED_LABELS {
        if disabled
            .iter()
            .any(|disabled_label| disabled_label == label)
        {
            return Err(format!(
                "protected label {label} is disabled; baseline restore required"
            ));
        }
    }
    Ok(())
}

/// Canonical shell-free argv tail for one typed helper operation. `plan_helper_op` renders from
/// this and `parse_helper_op_args` parses the exact same tokens, so plan argv always round-trips
/// through the real helper binary parser.
pub fn helper_op_argv_tail(op: &HelperOp) -> Vec<String> {
    fn flag(argv: &mut Vec<String>, name: &str, value: String) {
        argv.push(name.to_owned());
        argv.push(value);
    }
    let mut argv = Vec::new();
    match op {
        HelperOp::CreateStageAccount {
            account,
            uid,
            full_name,
            admin,
        } => {
            argv.push(String::from("create-account"));
            flag(&mut argv, "--account", account.clone());
            flag(&mut argv, "--uid", uid.to_string());
            flag(&mut argv, "--full-name", full_name.clone());
            flag(
                &mut argv,
                "--admin",
                if *admin {
                    String::from("true")
                } else {
                    String::from("false")
                },
            );
        }
        HelperOp::RemoveStageAccount { account, uid } => {
            argv.push(String::from("remove-account"));
            flag(&mut argv, "--account", account.clone());
            flag(&mut argv, "--uid", uid.to_string());
        }
        HelperOp::SeedGoldenHome {
            account,
            uid,
            profile_hash,
            prelogin_disable_labels,
        } => {
            argv.push(String::from("seed-golden-home"));
            flag(&mut argv, "--account", account.clone());
            flag(&mut argv, "--uid", uid.to_string());
            flag(&mut argv, "--profile-hash", profile_hash.clone());
            for label in prelogin_disable_labels {
                flag(&mut argv, "--prelogin-disable-label", label.clone());
            }
        }
        HelperOp::ResetHomeFromGolden {
            account,
            uid,
            golden_home_tag,
        } => {
            argv.push(String::from("reset-home-from-golden"));
            flag(&mut argv, "--account", account.clone());
            flag(&mut argv, "--uid", uid.to_string());
            flag(&mut argv, "--golden-home-tag", golden_home_tag.clone());
        }
        HelperOp::VerifyStageAccount { account, uid }
        | HelperOp::VerifyStageAccountAbsent { account, uid } => {
            argv.push(match op {
                HelperOp::VerifyStageAccountAbsent { .. } => String::from("verify-account-absent"),
                _ => String::from("verify-account"),
            });
            flag(&mut argv, "--account", account.clone());
            flag(&mut argv, "--uid", uid.to_string());
        }
        HelperOp::VerifyGoldenHome {
            account,
            uid,
            golden_home_tag,
        } => {
            argv.push(String::from("verify-golden-home"));
            flag(&mut argv, "--account", account.clone());
            flag(&mut argv, "--uid", uid.to_string());
            flag(&mut argv, "--golden-home-tag", golden_home_tag.clone());
        }
        HelperOp::SnapshotBaseline { account, uid }
        | HelperOp::RestoreBaseline { account, uid }
        | HelperOp::VerifyBaseline { account, uid }
        | HelperOp::LogoutStageSession { account, uid } => {
            argv.push(match op {
                HelperOp::SnapshotBaseline { .. } => String::from("snapshot-baseline"),
                HelperOp::RestoreBaseline { .. } => String::from("restore-baseline"),
                HelperOp::VerifyBaseline { .. } => String::from("verify-baseline"),
                _ => String::from("logout-stage-session"),
            });
            flag(&mut argv, "--account", account.clone());
            flag(&mut argv, "--uid", uid.to_string());
        }
        HelperOp::ApplyFirewallRules {
            uid,
            allow_localhost_only,
        } => {
            argv.push(String::from("apply-firewall-rules"));
            flag(&mut argv, "--uid", uid.to_string());
            flag(
                &mut argv,
                "--allow-localhost-only",
                if *allow_localhost_only {
                    String::from("true")
                } else {
                    String::from("false")
                },
            );
        }
        HelperOp::SeedTccApproval {
            account,
            uid,
            service,
            bundle_id,
        } => {
            argv.push(String::from("seed-tcc-approval"));
            flag(&mut argv, "--account", account.clone());
            flag(&mut argv, "--uid", uid.to_string());
            flag(&mut argv, "--service", service.clone());
            flag(&mut argv, "--bundle-id", bundle_id.clone());
        }
        HelperOp::MirrorInputSettings {
            account,
            uid,
            host_uuid,
            prefs,
        } => {
            argv.push(String::from("mirror-input-settings"));
            flag(&mut argv, "--account", account.clone());
            flag(&mut argv, "--uid", uid.to_string());
            flag(&mut argv, "--host-uuid", host_uuid.clone());
            flag(&mut argv, "--prefs", format_input_prefs_json(prefs));
        }
    }
    argv
}

fn parse_bool_flag(value: &str) -> std::result::Result<bool, String> {
    match value {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(format!("invalid boolean flag value '{other}'")),
    }
}

/// Parse the canonical argv tail produced by `helper_op_argv_tail` (plus documented legacy
/// aliases) into the same typed operation. Unknown verbs/flags or malformed values are refused.
pub fn parse_helper_op_args(args: &[String]) -> std::result::Result<HelperOp, String> {
    let Some(verb) = args.first() else {
        return Err(String::from("missing helper operation verb"));
    };
    let mut flags: Vec<(String, String)> = Vec::new();
    let mut index = 1;
    while index < args.len() {
        let token = &args[index];
        if !token.starts_with("--") || token.len() <= 2 {
            return Err(format!("unexpected helper argument '{token}'"));
        }
        let name = token.trim_start_matches("--").to_owned();
        let bool_flag = matches!(
            name.as_str(),
            "admin" | "allow-localhost-only" | "allow_localhost_only"
        );
        if let Some(value) = args.get(index + 1) {
            if !value.starts_with("--") {
                flags.push((name, value.clone()));
                index += 2;
                continue;
            }
        }
        if bool_flag {
            flags.push((name, String::from("true")));
            index += 1;
        } else {
            return Err(format!("flag --{name} requires a value"));
        }
    }
    let allowed: &[&str] = match verb.as_str() {
        "create-account" => &["account", "uid", "full-name", "admin"],
        "remove-account"
        | "verify-account"
        | "verify-account-absent"
        | "snapshot-baseline"
        | "restore-baseline"
        | "verify-baseline"
        | "logout-stage-session" => &["account", "uid"],
        "seed-golden-home" => &[
            "account",
            "uid",
            "profile-hash",
            "prelogin-disable-label",
            "prelogin-disable",
            "disable-label",
        ],
        "reset-home-from-golden" | "reset-home" => {
            &["account", "uid", "golden-home-tag", "golden-tag"]
        }
        "verify-golden-home" => &["account", "uid", "golden-home-tag", "golden-tag"],
        "apply-firewall-rules" | "apply-firewall" => {
            &["uid", "allow-localhost-only", "allow_localhost_only"]
        }
        "seed-tcc-approval" | "seed-tcc" => &["account", "uid", "service", "bundle-id"],
        "mirror-input-settings" => &["account", "uid", "host-uuid", "prefs"],
        other => return Err(format!("unknown helper operation '{other}'")),
    };
    for (name, _) in &flags {
        if !allowed.contains(&name.as_str()) {
            return Err(format!("unknown flag --{name} for operation '{verb}'"));
        }
    }
    let take = |names: &[&str]| -> std::result::Result<Option<String>, String> {
        let mut found: Option<String> = None;
        for (name, value) in &flags {
            if names.contains(&name.as_str()) {
                if found.is_some() {
                    return Err(format!("duplicate flag --{name}"));
                }
                found = Some(value.clone());
            }
        }
        Ok(found)
    };
    let required = |names: &[&str]| -> std::result::Result<String, String> {
        take(names)?.ok_or_else(|| format!("missing required flag --{}", names[0]))
    };
    let account = || required(&["account"]);
    let uid = || -> std::result::Result<u32, String> {
        let raw = required(&["uid"])?;
        raw.parse::<u32>()
            .map_err(|_| format!("invalid --uid '{raw}'"))
    };
    let op = match verb.as_str() {
        "create-account" => {
            let account = account()?;
            let uid = uid()?;
            let full_name = take(&["full-name"])?.unwrap_or_else(String::new);
            let admin = take(&["admin"])?
                .map(|value| parse_bool_flag(&value))
                .transpose()?
                .unwrap_or(false);
            HelperOp::CreateStageAccount {
                account,
                uid,
                full_name,
                admin,
            }
        }
        "remove-account" => HelperOp::RemoveStageAccount {
            account: account()?,
            uid: uid()?,
        },
        "seed-golden-home" => {
            let account = account()?;
            let uid = uid()?;
            let profile_hash = required(&["profile-hash"])?;
            let labels = flags
                .iter()
                .filter(|(name, _)| {
                    matches!(
                        name.as_str(),
                        "prelogin-disable-label" | "prelogin-disable" | "disable-label"
                    )
                })
                .map(|(_, value)| value.clone())
                .collect();
            HelperOp::SeedGoldenHome {
                account,
                uid,
                profile_hash,
                prelogin_disable_labels: labels,
            }
        }
        "reset-home-from-golden" | "reset-home" => HelperOp::ResetHomeFromGolden {
            account: account()?,
            uid: uid()?,
            golden_home_tag: required(&["golden-home-tag", "golden-tag"])?,
        },
        "verify-account" => HelperOp::VerifyStageAccount {
            account: account()?,
            uid: uid()?,
        },
        "verify-account-absent" => HelperOp::VerifyStageAccountAbsent {
            account: account()?,
            uid: uid()?,
        },
        "verify-golden-home" => HelperOp::VerifyGoldenHome {
            account: account()?,
            uid: uid()?,
            golden_home_tag: required(&["golden-home-tag", "golden-tag"])?,
        },
        "snapshot-baseline" => HelperOp::SnapshotBaseline {
            account: account()?,
            uid: uid()?,
        },
        "restore-baseline" => HelperOp::RestoreBaseline {
            account: account()?,
            uid: uid()?,
        },
        "verify-baseline" => HelperOp::VerifyBaseline {
            account: account()?,
            uid: uid()?,
        },
        "logout-stage-session" => HelperOp::LogoutStageSession {
            account: account()?,
            uid: uid()?,
        },
        "apply-firewall-rules" | "apply-firewall" => {
            let uid = uid()?;
            let allow = take(&["allow-localhost-only", "allow_localhost_only"])?
                .map(|value| parse_bool_flag(&value))
                .transpose()?
                .unwrap_or(true);
            HelperOp::ApplyFirewallRules {
                uid,
                allow_localhost_only: allow,
            }
        }
        "seed-tcc-approval" | "seed-tcc" => HelperOp::SeedTccApproval {
            account: account()?,
            uid: uid()?,
            service: required(&["service"])?,
            bundle_id: required(&["bundle-id"])?,
        },
        "mirror-input-settings" => HelperOp::MirrorInputSettings {
            account: account()?,
            uid: uid()?,
            host_uuid: required(&["host-uuid"])?,
            prefs: serde_json::from_str(&required(&["prefs"])?)
                .map_err(|error| format!("invalid --prefs JSON: {error}"))?,
        },
        other => return Err(format!("unknown helper operation '{other}'")),
    };
    Ok(op)
}

pub fn plan_helper_op(
    op: HelperOp,
    approval: Option<&ApprovalRequest>,
    now_unix: u64,
) -> Result<HelperPlan> {
    plan_helper_op_with_console(op, approval, now_unix, None)
}

pub fn plan_helper_op_with_console(
    op: HelperOp,
    approval: Option<&ApprovalRequest>,
    now_unix: u64,
    console: Option<&ConsoleIdentity>,
) -> Result<HelperPlan> {
    plan_helper_op_with_context(
        op,
        approval,
        now_unix,
        console,
        None,
        std::path::Path::new(DEFAULT_HELPER_STATE_DIR),
        None,
    )
}

pub fn plan_helper_op_with_console_and_baseline(
    op: HelperOp,
    approval: Option<&ApprovalRequest>,
    now_unix: u64,
    console: Option<&ConsoleIdentity>,
    baseline: Option<&HelperBaselineRecord>,
) -> Result<HelperPlan> {
    plan_helper_op_with_context(
        op,
        approval,
        now_unix,
        console,
        baseline,
        std::path::Path::new(DEFAULT_HELPER_STATE_DIR),
        None,
    )
}

/// Plan one typed helper operation with the configured root-private helper state directory and
/// any observations (currently launchctl disabled labels) gathered at plan time.
pub fn plan_helper_op_with_context(
    op: HelperOp,
    approval: Option<&ApprovalRequest>,
    now_unix: u64,
    console: Option<&ConsoleIdentity>,
    baseline: Option<&HelperBaselineRecord>,
    state_dir: &std::path::Path,
    observed_disabled: Option<&[String]>,
) -> Result<HelperPlan> {
    build_helper_plan(
        op,
        now_unix,
        console,
        true,
        HelperPlanContext {
            approval,
            baseline,
            state_dir,
            observed_disabled,
        },
    )
}

/// Render an allowlisted helper plan without requiring an approval to exist yet; the
/// `requires_approval` flag and `approval_id: None` show the owner what will be needed.
pub fn preview_helper_op(
    op: HelperOp,
    now_unix: u64,
    console: Option<&ConsoleIdentity>,
) -> Result<HelperPlan> {
    build_helper_plan(
        op,
        now_unix,
        console,
        false,
        HelperPlanContext {
            approval: None,
            baseline: None,
            state_dir: std::path::Path::new(DEFAULT_HELPER_STATE_DIR),
            observed_disabled: None,
        },
    )
}

/// Render an allowlisted helper plan with the persisted baseline snapshot when the operation
/// requires one (RestoreBaseline).
pub fn preview_helper_op_with_baseline(
    op: HelperOp,
    now_unix: u64,
    console: Option<&ConsoleIdentity>,
    baseline: Option<&HelperBaselineRecord>,
) -> Result<HelperPlan> {
    build_helper_plan(
        op,
        now_unix,
        console,
        false,
        HelperPlanContext {
            approval: None,
            baseline,
            state_dir: std::path::Path::new(DEFAULT_HELPER_STATE_DIR),
            observed_disabled: None,
        },
    )
}

/// Preview with an explicit state directory and plan-time disabled-label observation.
pub fn preview_helper_op_with_context(
    op: HelperOp,
    now_unix: u64,
    console: Option<&ConsoleIdentity>,
    baseline: Option<&HelperBaselineRecord>,
    state_dir: &std::path::Path,
    observed_disabled: Option<&[String]>,
) -> Result<HelperPlan> {
    build_helper_plan(
        op,
        now_unix,
        console,
        false,
        HelperPlanContext {
            approval: None,
            baseline,
            state_dir,
            observed_disabled,
        },
    )
}

struct HelperPlanContext<'a> {
    approval: Option<&'a ApprovalRequest>,
    baseline: Option<&'a HelperBaselineRecord>,
    state_dir: &'a std::path::Path,
    observed_disabled: Option<&'a [String]>,
}

/// Static argument validation (uid range, names, labels, tags, TCC service). It needs no
/// host observation, so callers run it before any environment probe (console identity, root
/// checks) and report a bad argument the same way on every platform.
pub fn validate_helper_op_args(op: &HelperOp) -> Result<()> {
    let uid = helper_op_uid(op);
    if uid < 502 {
        return Err(Error::Refused(vec![format!(
            "uid {uid} is below 502 (console and system uids are protected by R1)"
        )]));
    }
    if let Some(account) = helper_op_account(op) {
        if !valid_account(account) {
            return Err(Error::Refused(vec![format!(
                "invalid stage account name '{account}' (must match [a-z0-9_-]{{1,{MAX_ACCOUNT_LEN}}})"
            )]));
        }
        if RESERVED_ACCOUNTS.contains(&account) {
            return Err(Error::Refused(vec![format!(
                "reserved account '{account}' cannot be used for a stage"
            )]));
        }
    }
    match op {
        HelperOp::CreateStageAccount { full_name, .. }
            if !valid_account_display_name(full_name) =>
        {
            return Err(Error::Refused(vec![format!(
                "invalid account full name {full_name:?} (1-128 printable ASCII letters/digits/spaces . ' - _)"
            )]));
        }
        HelperOp::SeedGoldenHome { profile_hash, .. } if !valid_profile_hash(profile_hash) => {
            return Err(Error::Refused(vec![format!(
                "invalid profile hash {profile_hash:?} (1-128 ASCII letters/digits . - _)"
            )]));
        }
        HelperOp::SeedTccApproval { bundle_id, .. } if !valid_tcc_bundle_id(bundle_id) => {
            return Err(Error::Refused(vec![format!(
                "invalid TCC bundle_id {bundle_id:?} (1-255 ASCII reverse-DNS letters/digits . -)"
            )]));
        }
        _ => {}
    }
    if let HelperOp::SeedGoldenHome {
        prelogin_disable_labels,
        ..
    } = op
    {
        if prelogin_disable_labels.len() > MAX_PRELOGIN_DISABLE_LABELS {
            return Err(Error::Refused(vec![format!(
                "too many prelogin disable labels ({} > {MAX_PRELOGIN_DISABLE_LABELS})",
                prelogin_disable_labels.len()
            )]));
        }
        for label in prelogin_disable_labels {
            if !valid_label(label) {
                return Err(Error::Refused(vec![format!(
                    "invalid launchd label '{label}' for prelogin disable"
                )]));
            }
            if is_protected_label(label) {
                return Err(Error::Refused(vec![format!(
                    "protected login/session/capture label '{label}' cannot be disabled"
                )]));
            }
        }
    }
    if let Some(label) = match op {
        HelperOp::ResetHomeFromGolden {
            golden_home_tag, ..
        }
        | HelperOp::VerifyGoldenHome {
            golden_home_tag, ..
        } => Some(golden_home_tag),
        _ => None,
    } {
        if !valid_golden_home_tag(label) {
            return Err(Error::Refused(vec![format!(
                "invalid golden-home tag '{label}'"
            )]));
        }
    }
    if let HelperOp::MirrorInputSettings {
        host_uuid, prefs, ..
    } = op
    {
        validate_mirror_input(host_uuid, prefs)?;
    }
    if let HelperOp::SeedTccApproval {
        service, bundle_id, ..
    } = op
    {
        if !TCC_SERVICES.contains(&service.as_str()) {
            return Err(Error::Refused(vec![format!(
                "unknown TCC service '{service}' (allowed: accessibility, listen_event, screen_capture)"
            )]));
        }
        if PROTECTED_BUNDLES.contains(&bundle_id.as_str()) {
            return Err(Error::Refused(vec![format!(
                "protected bundle {bundle_id} is refused for TCC seeding"
            )]));
        }
    }
    Ok(())
}

fn format_input_prefs_json(prefs: &[InputPref]) -> String {
    serde_json::Value::Array(
        prefs
            .iter()
            .map(|pref| {
                let target = match &pref.target {
                    InputTarget::Domain(domain) => serde_json::json!({
                        "scope": "domain",
                        "domain": domain,
                    }),
                    InputTarget::Global => serde_json::json!({ "scope": "global" }),
                    InputTarget::GlobalByHost => serde_json::json!({ "scope": "global_by_host" }),
                };
                let value = match &pref.value {
                    InputValue::Bool(flag) => serde_json::json!({
                        "type": "bool",
                        "value": flag,
                    }),
                    InputValue::Int(number) => serde_json::json!({
                        "type": "int",
                        "value": number,
                    }),
                    InputValue::Real(text) => serde_json::json!({
                        "type": "real",
                        "value": text,
                    }),
                };
                serde_json::json!({
                    "target": target,
                    "key": pref.key,
                    "value": value,
                })
            })
            .collect(),
    )
    .to_string()
}

fn valid_pref_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && !key.starts_with('-')
        && !key.contains("..")
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
}

fn valid_host_uuid(host_uuid: &str) -> bool {
    let mut parts = host_uuid.split('-');
    let expected_lens = [8usize, 4, 4, 4, 12];
    for expected in expected_lens {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.len() != expected || !part.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return false;
        }
    }
    parts.next().is_none()
}

fn valid_real_value(text: &str) -> bool {
    if text.is_empty() || text.len() > 32 {
        return false;
    }
    let finite = text.parse::<f64>().is_ok_and(f64::is_finite);
    let plain = text
        .chars()
        .all(|ch| ch.is_ascii_digit() || matches!(ch, '.' | '-' | '+' | 'e' | 'E'));
    finite && plain
}

fn valid_int_value(text: &str) -> bool {
    if text.is_empty() || text.len() > 21 {
        return false;
    }
    let plain = text
        .strip_prefix('-')
        .unwrap_or(text)
        .bytes()
        .all(|byte| byte.is_ascii_digit());
    plain && text.parse::<i64>().is_ok()
}

fn validate_mirror_input(host_uuid: &str, prefs: &[InputPref]) -> Result<()> {
    let refuse = |message: String| Err(Error::Refused(vec![message]));
    if !valid_host_uuid(host_uuid) {
        return refuse(format!("invalid host uuid {host_uuid:?}"));
    }
    if prefs.len() > MAX_INPUT_PREFS {
        return refuse(format!(
            "too many input preferences ({} > {MAX_INPUT_PREFS})",
            prefs.len()
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for pref in prefs {
        if !valid_pref_key(&pref.key) {
            return refuse(format!("invalid input preference key {:?}", pref.key));
        }
        let scope_key = match &pref.target {
            InputTarget::Domain(domain) => {
                if !INPUT_DOMAINS.contains(&domain.as_str()) {
                    return refuse(format!("input domain {domain:?} is not mirrored"));
                }
                (domain.as_str(), pref.key.as_str())
            }
            InputTarget::Global => {
                if !INPUT_GLOBAL_KEYS.contains(&pref.key.as_str()) {
                    return refuse(format!("global input key {:?} is not mirrored", pref.key));
                }
                (".GlobalPreferences", pref.key.as_str())
            }
            InputTarget::GlobalByHost => {
                if !INPUT_GLOBAL_KEYS.contains(&pref.key.as_str()) {
                    return refuse(format!("global input key {:?} is not mirrored", pref.key));
                }
                ("ByHost/.GlobalPreferences", pref.key.as_str())
            }
        };
        if !seen.insert(scope_key) {
            return refuse(format!(
                "duplicate input preference {} in {}",
                pref.key, scope_key.0
            ));
        }
        if let InputValue::Real(text) = &pref.value {
            if !valid_real_value(text) {
                return refuse(format!("invalid real input value {text:?}"));
            }
        }
    }
    Ok(())
}

/// Validate one `run-as-uid` inner argv emitted for [`HelperOp::MirrorInputSettings`] against
/// the stage account's own `Library/Preferences` tree, allowlisted domains/global keys, UUID
/// format, and scalar value syntax.
pub fn validate_mirror_run_as_uid_argv(account: &str, inner: &[String]) -> bool {
    if !valid_account(account) || RESERVED_ACCOUNTS.contains(&account) {
        return false;
    }
    let prefs_dir = stage_account_home(account).join("Library/Preferences");
    let by_host = prefs_dir.join("ByHost");
    let by_host_str = by_host.to_string_lossy();
    let global_str = prefs_dir
        .join(".GlobalPreferences")
        .to_string_lossy()
        .into_owned();
    let by_host_prefix = format!("{by_host_str}/.GlobalPreferences.");
    let target_allowed = |path: &str, key: &str| -> bool {
        if !valid_pref_key(key) {
            return false;
        }
        if path == global_str
            || path
                .strip_prefix(&by_host_prefix)
                .is_some_and(valid_host_uuid)
        {
            return INPUT_GLOBAL_KEYS.contains(&key);
        }
        INPUT_DOMAINS
            .iter()
            .any(|domain| path == prefs_dir.join(domain).to_string_lossy())
    };
    let parts: Vec<&str> = inner.iter().map(String::as_str).collect();
    match parts.as_slice() {
        ["/bin/mkdir", "-p", path] => *path == by_host_str,
        ["/usr/bin/defaults", "write", path, key, flag, value] => {
            target_allowed(path, key)
                && match (*flag, *value) {
                    ("-bool", "true" | "false") => true,
                    ("-int", text) => valid_int_value(text),
                    ("-float", text) => valid_real_value(text),
                    _ => false,
                }
        }
        ["/usr/bin/defaults", "read", path, key] => target_allowed(path, key),
        _ => false,
    }
}

/// The `defaults` domain argument (absolute path, no extension) for a mirrored target.
fn input_target_path(home: &std::path::Path, target: &InputTarget, host_uuid: &str) -> String {
    let prefs = home.join("Library/Preferences");
    let path = match target {
        InputTarget::Domain(domain) => prefs.join(domain),
        InputTarget::Global => prefs.join(".GlobalPreferences"),
        InputTarget::GlobalByHost => prefs.join(format!("ByHost/.GlobalPreferences.{host_uuid}")),
    };
    path.to_string_lossy().into_owned()
}

fn input_value_args(value: &InputValue) -> (&'static str, String) {
    match value {
        InputValue::Bool(flag) => ("-bool", flag.to_string()),
        InputValue::Int(number) => ("-int", number.to_string()),
        InputValue::Real(text) => ("-float", text.clone()),
    }
}

fn build_helper_plan(
    op: HelperOp,
    now_unix: u64,
    console: Option<&ConsoleIdentity>,
    enforce_approval: bool,
    context: HelperPlanContext<'_>,
) -> Result<HelperPlan> {
    let HelperPlanContext {
        approval,
        baseline,
        state_dir,
        observed_disabled,
    } = context;
    let uid = helper_op_uid(&op);
    if let Some(console) = console {
        let account_conflict =
            helper_op_account(&op).is_some_and(|account| account == console.account);
        if account_conflict || uid == console.uid {
            return Err(Error::Refused(vec![format!(
                "refusing to touch the console user (account '{}', uid {uid})",
                helper_op_account(&op).unwrap_or("")
            )]));
        }
    }
    validate_helper_op_args(&op)?;

    let (requires_approval, target) = match &op {
        HelperOp::CreateStageAccount { account, admin, .. } => (*admin, Some(account.as_str())),
        HelperOp::RemoveStageAccount { account, .. } => (true, Some(account.as_str())),
        HelperOp::SeedTccApproval { account, .. } => (true, Some(account.as_str())),
        _ => (false, None),
    };
    let approval_id = if requires_approval && enforce_approval {
        Some(require_approval(
            "this helper operation",
            approval,
            target.unwrap_or(""),
            now_unix,
        )?)
    } else {
        None
    };

    let mut argv = vec![HELPER_BIN.to_owned()];
    argv.extend(helper_op_argv_tail(&op));
    let summary = match &op {
        HelperOp::CreateStageAccount { account, uid, full_name, admin } => format!(
            "create stage account {account} (uid {uid}, full name {full_name}, admin={admin})"
        ),
        HelperOp::RemoveStageAccount { account, uid } => format!("remove stage account {account} (uid {uid})"),
        HelperOp::SeedGoldenHome { account, uid, profile_hash, prelogin_disable_labels } => format!(
            "seed golden home for {account} (uid {uid}, profile {profile_hash}, {} prelogin disable labels)",
            prelogin_disable_labels.len()
        ),
        HelperOp::ResetHomeFromGolden { account, uid, golden_home_tag } => format!(
            "reset home for {account} (uid {uid}) from {golden_home_tag}"
        ),
        HelperOp::VerifyStageAccount { account, uid } => format!(
            "verify stage account {account} (uid {uid}) is provisioned and non-admin"
        ),
        HelperOp::VerifyStageAccountAbsent { account, uid } => format!(
            "verify stage account {account} (uid {uid}) and home are absent"
        ),
        HelperOp::VerifyGoldenHome { account, uid, golden_home_tag } => format!(
            "verify golden home {golden_home_tag} for {account} (uid {uid})"
        ),
        HelperOp::SnapshotBaseline { account, uid } => format!("snapshot baseline labels for {account} (uid {uid})"),
        HelperOp::RestoreBaseline { account, uid } => format!("restore baseline labels for {account} (uid {uid})"),
        HelperOp::VerifyBaseline { account, uid } => format!("verify baseline labels for {account} (uid {uid})"),
        HelperOp::LogoutStageSession { account, uid } => format!("log out only the stage GUI session for {account} (uid {uid})"),
        HelperOp::ApplyFirewallRules { uid, allow_localhost_only } => format!(
            "apply firewall rules for uid {uid} (allow_localhost_only={allow_localhost_only})"
        ),
        HelperOp::SeedTccApproval { account, uid, service, bundle_id } => format!(
            "seed TCC approval {service} for {bundle_id} into {account} (uid {uid})"
        ),
        HelperOp::MirrorInputSettings { account, uid, prefs, .. } => format!(
            "mirror {} console input preference(s) into {account} (uid {uid}) before login",
            prefs.len()
        ),
    };

    let details = helper_actions_with_context(&op, baseline, state_dir, observed_disabled)?;
    Ok(HelperPlan {
        op,
        approval_id,
        argv,
        summary,
        requires_approval,
        details,
    })
}

/// ONE canonical concrete action builder for a validated helper operation: every command argv,
/// file path and launchctl target is produced here together. The helper executes
/// `details.commands`, and plan/dry-run/approval rendering consume the same `HelperPlanDetails`.
pub fn helper_actions(
    op: &HelperOp,
    baseline: Option<&HelperBaselineRecord>,
) -> Result<HelperPlanDetails> {
    helper_actions_with_context(
        op,
        baseline,
        std::path::Path::new(DEFAULT_HELPER_STATE_DIR),
        None,
    )
}

/// Canonical concrete action builder with an explicit helper state directory and optional
/// plan-time observations (currently launchctl disabled labels for RestoreBaseline).
pub fn helper_actions_with_context(
    op: &HelperOp,
    baseline: Option<&HelperBaselineRecord>,
    _state_dir: &std::path::Path,
    observed_disabled: Option<&[String]>,
) -> Result<HelperPlanDetails> {
    let mut details = HelperPlanDetails::default();
    match op {
        HelperOp::CreateStageAccount {
            account,
            uid,
            full_name,
            admin,
        } => {
            let home = stage_account_home(account).to_string_lossy().into_owned();
            let ds_record = stage_account_ds_record_path(account);
            let uid_text = uid.to_string();
            details.commands.push(vec![
                String::from("/usr/sbin/sysadminctl"),
                String::from("-addUser"),
                account.clone(),
                String::from("-fullName"),
                full_name.clone(),
                String::from("-UID"),
                uid_text,
                String::from("-home"),
                home.clone(),
                String::from("-shell"),
                String::from("/bin/zsh"),
                String::from("-password"),
                String::from("-"),
            ]);
            details.commands.push(vec![
                String::from("/usr/bin/dscl"),
                String::from("."),
                String::from("-create"),
                ds_record,
                String::from("IsHidden"),
                String::from("1"),
            ]);
            if *admin {
                details.commands.push(vec![
                    String::from("/usr/sbin/dseditgroup"),
                    String::from("-o"),
                    String::from("edit"),
                    String::from("-a"),
                    account.clone(),
                    String::from("-t"),
                    String::from("user"),
                    String::from("admin"),
                ]);
            }
            details.users.push(account.clone());
            details.files.push(home);
            details
                .privileges
                .push(String::from("root helper (account create)"));
            if *admin {
                details
                    .privileges
                    .push(String::from("administrator membership (requires approval)"));
            } else {
                details
                    .privileges
                    .push(String::from("standard non-admin account"));
            }
        }
        HelperOp::RemoveStageAccount { account, .. } => {
            let home = stage_account_home(account).to_string_lossy().into_owned();
            let ds_record = stage_account_ds_record_path(account);
            details.commands.push(vec![
                String::from("/usr/sbin/sysadminctl"),
                String::from("-deleteUser"),
                account.clone(),
                String::from("-secure"),
            ]);
            details.commands.push(vec![
                String::from("/usr/bin/dscl"),
                String::from("."),
                String::from("-delete"),
                ds_record,
            ]);
            details.users.push(account.clone());
            details.files.push(home);
            details.privileges.push(String::from(
                "root helper (account removal, requires approval)",
            ));
        }
        HelperOp::SeedGoldenHome {
            account,
            uid,
            profile_hash,
            prelogin_disable_labels,
        } => {
            let home = stage_account_home(account).to_string_lossy().into_owned();
            let mut prepare_args = flag_pair("--path", home.clone());
            prepare_args.extend(flag_pair("--uid", uid.to_string()));
            prepare_args.extend(flag_pair("--group", String::from("staff")));
            prepare_args.extend(flag_pair("--mode", String::from("0750")));
            prepare_args.extend(flag_pair("--profile-hash", profile_hash.clone()));
            details
                .commands
                .push(internal_action("prepare-golden-home", &prepare_args));
            for label in prelogin_disable_labels {
                let target = format!("gui/{uid}/{label}");
                details.commands.push(vec![
                    String::from("/bin/launchctl"),
                    String::from("disable"),
                    target.clone(),
                ]);
                details.launchd_labels.push(target);
            }
            details.users.push(account.clone());
            details.files.push(home);
            details
                .privileges
                .push(String::from("root helper (golden home layout)"));
        }
        HelperOp::ResetHomeFromGolden {
            account,
            uid,
            golden_home_tag,
        } => {
            let reset_root_path = std::path::Path::new(HELPER_HOME_RESET_ROOT);
            if !valid_helper_state_dir(reset_root_path) {
                return Err(Error::Refused(vec![format!(
                    "invalid helper home-reset root '{HELPER_HOME_RESET_ROOT}'"
                )]));
            }
            let home_parent = String::from(MACOS_USERS_ROOT);
            let home = stage_account_home(account).to_string_lossy().into_owned();
            let golden = format!("{GOLDEN_HOME_ROOT}/{golden_home_tag}");
            let reset_root = String::from(HELPER_HOME_RESET_ROOT);
            let quarantine_root = format!("{reset_root}/quarantine");
            let quarantine_dir = format!("{quarantine_root}/{account}-{golden_home_tag}");
            let quarantine_home = format!("{quarantine_dir}/home");
            let staging_root = format!("{reset_root}/staging");
            let staging_dir = format!("{staging_root}/{account}-{golden_home_tag}");
            let mut session_args = flag_pair("--uid", uid.to_string());
            session_args.extend(flag_pair("--account", account.clone()));
            details
                .commands
                .push(internal_action("verify-session-logged-out", &session_args));
            let mut reset_root_args = flag_pair("--path", reset_root.clone());
            reset_root_args.extend(flag_pair("--owner-uid", "0"));
            details
                .commands
                .push(internal_action("ensure-private-dir", &reset_root_args));
            let mut same_device_args = flag_pair("--home-parent", home_parent);
            same_device_args.extend(flag_pair("--staging-root", reset_root.clone()));
            details
                .commands
                .push(internal_action("verify-same-device", &same_device_args));
            let mut quarantine_root_args = flag_pair("--path", quarantine_root.clone());
            quarantine_root_args.extend(flag_pair("--owner-uid", "0"));
            details
                .commands
                .push(internal_action("ensure-private-dir", &quarantine_root_args));
            let mut staging_root_args = flag_pair("--path", staging_root.clone());
            staging_root_args.extend(flag_pair("--owner-uid", "0"));
            details
                .commands
                .push(internal_action("ensure-private-dir", &staging_root_args));
            details.commands.push(internal_action(
                "remove-tree-if-exists-no-follow",
                &flag_pair("--path", staging_dir.clone()),
            ));
            let mut restore_args = flag_pair("--home", home.clone());
            restore_args.extend(flag_pair("--quarantine-home", quarantine_home.clone()));
            details
                .commands
                .push(internal_action("restore-quarantined-home", &restore_args));
            details.commands.push(internal_action(
                "remove-tree-if-exists-no-follow",
                &flag_pair("--path", quarantine_dir.clone()),
            ));
            let mut quarantine_dir_args = flag_pair("--path", quarantine_dir.clone());
            quarantine_dir_args.extend(flag_pair("--owner-uid", "0"));
            details.commands.push(internal_action(
                "create-fresh-private-dir",
                &quarantine_dir_args,
            ));
            let mut rename_home_args = flag_pair("--from", home.clone());
            rename_home_args.extend(flag_pair("--to", quarantine_home.clone()));
            details
                .commands
                .push(internal_action("rename", &rename_home_args));
            let mut staging_dir_args = flag_pair("--path", staging_dir.clone());
            staging_dir_args.extend(flag_pair("--owner-uid", "0"));
            details.commands.push(internal_action(
                "create-fresh-private-dir",
                &staging_dir_args,
            ));
            details.commands.push(internal_action(
                "verify-root-trusted-dir",
                &flag_pair("--path", golden.clone()),
            ));
            details.commands.push(vec![
                String::from("/usr/bin/ditto"),
                golden.clone(),
                staging_dir.clone(),
            ]);
            let mut chown_args = flag_pair("--path", staging_dir.clone());
            chown_args.extend(flag_pair("--uid", uid.to_string()));
            chown_args.extend(flag_pair("--group", String::from("staff")));
            details
                .commands
                .push(internal_action("chown-tree-no-follow", &chown_args));
            let mut chmod_args = flag_pair("--path", staging_dir.clone());
            chmod_args.extend(flag_pair("--mode", "0750"));
            details
                .commands
                .push(internal_action("chmod-dir-no-follow", &chmod_args));
            let mut install_args = flag_pair("--from", staging_dir.clone());
            install_args.extend(flag_pair("--to", home.clone()));
            details
                .commands
                .push(internal_action("rename", &install_args));
            details.commands.push(internal_action(
                "remove-tree-no-follow",
                &flag_pair("--path", quarantine_dir.clone()),
            ));
            details.users.push(account.clone());
            for path in [
                home,
                golden,
                reset_root,
                quarantine_root,
                quarantine_dir,
                quarantine_home,
                staging_root,
                staging_dir,
            ] {
                details.files.push(path);
            }
            details.privileges.push(String::from(
                "root helper (Users-volume home quarantine + no-follow staging rebuild)",
            ));
        }
        HelperOp::VerifyStageAccount { account, uid } => {
            let home = stage_account_home(account).to_string_lossy().into_owned();
            let ds_record = stage_account_ds_record_path(account);
            if *uid >= 502 {
                details.commands.push(vec![
                    String::from("/usr/bin/id"),
                    String::from("-u"),
                    account.clone(),
                ]);
                details.commands.push(vec![
                    String::from("/usr/bin/dscl"),
                    String::from("."),
                    String::from("-read"),
                    ds_record,
                    String::from("UniqueID"),
                ]);
                details.commands.push(vec![
                    String::from("/usr/bin/dscl"),
                    String::from("."),
                    String::from("-read"),
                    String::from("/Groups/admin"),
                    String::from("GroupMembership"),
                ]);
            }
            details.users.push(account.clone());
            details.files.push(home);
            details
                .privileges
                .push(String::from("read-only account probe"));
        }
        HelperOp::VerifyStageAccountAbsent { account, .. } => {
            details.commands.push(vec![
                String::from("/usr/bin/dscl"),
                String::from("."),
                String::from("-list"),
                String::from(MACOS_USERS_ROOT),
                String::from("UniqueID"),
            ]);
            details.commands.push(vec![
                String::from("/usr/bin/find"),
                String::from(MACOS_USERS_ROOT),
                String::from("-maxdepth"),
                String::from("1"),
                String::from("-name"),
                account.clone(),
            ]);
            details.users.push(account.clone());
            details
                .files
                .push(stage_account_home(account).to_string_lossy().into_owned());
            details
                .privileges
                .push(String::from("read-only absence probe"));
        }
        HelperOp::VerifyGoldenHome {
            account,
            golden_home_tag,
            ..
        } => {
            let home = stage_account_home(account).to_string_lossy().into_owned();
            let golden = format!("/Library/Application Support/Stage/golden/{golden_home_tag}");
            details.commands.push(vec![
                String::from("/bin/ls"),
                String::from("-ld"),
                golden.clone(),
            ]);
            details.commands.push(vec![
                String::from("/bin/ls"),
                String::from("-ld"),
                home.clone(),
            ]);
            details.users.push(account.clone());
            details.files.push(home);
            details.files.push(golden);
            details
                .privileges
                .push(String::from("read-only golden-home probe"));
        }
        HelperOp::SnapshotBaseline { uid, .. } => {
            details.commands.push(vec![
                String::from("/bin/launchctl"),
                String::from("print-disabled"),
                format!("gui/{uid}"),
            ]);
            details.launchd_labels.push(format!("gui/{uid}"));
            details
                .privileges
                .push(String::from("root helper (baseline)"));
        }
        HelperOp::RestoreBaseline { uid, .. } => {
            let Some(baseline) = baseline else {
                return Err(Error::Refused(vec![String::from(
                    "restore-baseline requires the persisted baseline snapshot",
                )]));
            };
            if baseline.schema_version != 1 {
                return Err(Error::Refused(vec![format!(
                    "unsupported baseline snapshot schema {}",
                    baseline.schema_version
                )]));
            }
            if baseline.uid != *uid {
                return Err(Error::Refused(vec![format!(
                    "baseline snapshot uid {} does not match restore uid {uid}",
                    baseline.uid
                )]));
            }
            let Some(observed) = observed_disabled else {
                return Err(Error::Refused(vec![String::from(
                    "current disabled-label observation required for restore-baseline",
                )]));
            };
            let mut labels = baseline.disabled_labels.clone();
            labels.sort();
            labels.dedup();
            for label in &labels {
                if !valid_label(label) {
                    return Err(Error::Refused(vec![format!(
                        "invalid label '{label}' in persisted baseline snapshot"
                    )]));
                }
                if is_protected_label(label) {
                    return Err(Error::Refused(vec![format!(
                        "protected label '{label}' cannot appear in a restored baseline disabled set"
                    )]));
                }
                let target = format!("gui/{uid}/{label}");
                details.commands.push(vec![
                    String::from("/bin/launchctl"),
                    String::from("disable"),
                    target.clone(),
                ]);
                details.launchd_labels.push(target);
            }
            let mut observed_labels = observed.to_vec();
            observed_labels.sort();
            observed_labels.dedup();
            for label in &observed_labels {
                if !valid_label(label) {
                    return Err(Error::Refused(vec![format!(
                        "invalid label '{label}' observed in launchctl disabled set"
                    )]));
                }
                if labels.iter().any(|baseline_label| baseline_label == label) {
                    continue;
                }
                let target = format!("gui/{uid}/{label}");
                details.commands.push(vec![
                    String::from("/bin/launchctl"),
                    String::from("enable"),
                    target.clone(),
                ]);
                details.launchd_labels.push(target);
            }
            let verify_target = format!("gui/{uid}");
            details.commands.push(vec![
                String::from("/bin/launchctl"),
                String::from("print-disabled"),
                verify_target.clone(),
            ]);
            details.launchd_labels.push(verify_target);
            details
                .privileges
                .push(String::from("root helper (baseline)"));
        }
        HelperOp::VerifyBaseline { uid, .. } => {
            details.commands.push(vec![
                String::from("/bin/launchctl"),
                String::from("print-disabled"),
                format!("gui/{uid}"),
            ]);
            details.launchd_labels.push(format!("gui/{uid}"));
            details
                .privileges
                .push(String::from("root helper (baseline)"));
        }
        HelperOp::LogoutStageSession { account, uid } => {
            details.commands.push(vec![
                String::from("/bin/launchctl"),
                String::from("bootout"),
                format!("gui/{uid}"),
            ]);
            details.commands.push(vec![
                String::from("/bin/ps"),
                String::from("-axo"),
                String::from("uid=,comm="),
            ]);
            details.users.push(account.clone());
            details.launchd_labels.push(format!("gui/{uid}"));
            details
                .privileges
                .push(String::from("root helper (uid-scoped session logout)"));
        }
        HelperOp::ApplyFirewallRules {
            uid,
            allow_localhost_only,
        } => {
            let suffix = if *allow_localhost_only {
                "localhost"
            } else {
                "open"
            };
            let conf = format!("/etc/stage/pf/{uid}-{suffix}.conf");
            details.commands.push(vec![
                String::from("/sbin/pfctl"),
                String::from("-a"),
                format!("org.stage/{uid}"),
                String::from("-f"),
                conf.clone(),
            ]);
            details
                .commands
                .push(vec![String::from("/sbin/pfctl"), String::from("-E")]);
            details.files.push(conf);
            details
                .privileges
                .push(String::from("root helper (pf localhost rules)"));
        }
        HelperOp::SeedTccApproval {
            account,
            uid,
            service,
            bundle_id,
        } => {
            let tcc_db = stage_account_home(account)
                .join("Library/Application Support/com.apple.TCC/TCC.db")
                .to_string_lossy()
                .into_owned();
            let sql = format!(
                "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version) VALUES ('{}', '{}', 0, 2, 2, 1)",
                service.replace('\'', "''"),
                bundle_id.replace('\'', "''")
            );
            details.commands.push(vec![
                String::from(HELPER_INTERNAL_PROGRAM),
                String::from("run-as-uid"),
                String::from("--uid"),
                uid.to_string(),
                String::from("--group"),
                String::from("staff"),
                String::from("--"),
                String::from("/usr/bin/sqlite3"),
                tcc_db.clone(),
                sql,
            ]);
            details.users.push(account.clone());
            details.files.push(tcc_db);
            details.privileges.push(format!(
                "root helper (TCC seed {service}, requires approval)"
            ));
        }
        HelperOp::MirrorInputSettings {
            account,
            uid,
            host_uuid,
            prefs,
        } => {
            validate_mirror_input(host_uuid, prefs)?;
            let home = stage_account_home(account);
            let as_stage = |inner: Vec<String>| -> Vec<String> {
                let mut argv = vec![
                    String::from(HELPER_INTERNAL_PROGRAM),
                    String::from("run-as-uid"),
                    String::from("--uid"),
                    uid.to_string(),
                    String::from("--group"),
                    String::from("staff"),
                    String::from("--"),
                ];
                argv.extend(inner);
                argv
            };
            let by_host = home
                .join("Library/Preferences/ByHost")
                .to_string_lossy()
                .into_owned();
            details.commands.push(as_stage(vec![
                String::from("/bin/mkdir"),
                String::from("-p"),
                by_host,
            ]));
            // Writes first, then one read-back per write: a write that did not land fails the op.
            for pref in prefs {
                let path = input_target_path(&home, &pref.target, host_uuid);
                let (flag_name, value) = input_value_args(&pref.value);
                details.commands.push(as_stage(vec![
                    String::from("/usr/bin/defaults"),
                    String::from("write"),
                    path.clone(),
                    pref.key.clone(),
                    String::from(flag_name),
                    value,
                ]));
                details.files.push(path);
            }
            for pref in prefs {
                let path = input_target_path(&home, &pref.target, host_uuid);
                details.commands.push(as_stage(vec![
                    String::from("/usr/bin/defaults"),
                    String::from("read"),
                    path,
                    pref.key.clone(),
                ]));
            }
            details.users.push(account.clone());
            details.privileges.push(String::from(
                "root helper (run as stage uid: input preference mirror)",
            ));
        }
    }
    Ok(details)
}

/// Backwards-compatible wrapper around [`helper_actions`] (same canonical action list).
pub fn plan_details(
    op: &HelperOp,
    baseline: Option<&HelperBaselineRecord>,
) -> Result<HelperPlanDetails> {
    helper_actions(op, baseline)
}

#[cfg(test)]
mod tests {
    #[test]
    fn argument_validation_refuses_low_uid_without_any_console_observation() {
        let op = HelperOp::CreateStageAccount {
            account: String::from("smoke"),
            uid: 501,
            full_name: String::from("Smoke"),
            admin: false,
        };
        let error = validate_helper_op_args(&op).unwrap_err().to_string();
        assert!(error.contains("below 502"), "{error}");
        let ok = HelperOp::CreateStageAccount {
            account: String::from("smoke"),
            uid: 502,
            full_name: String::from("Smoke"),
            admin: false,
        };
        validate_helper_op_args(&ok).unwrap();
    }

    use super::*;
    use crate::approvals::ApprovalKind;

    fn approved(id: &str, stage: &str, expires_at_unix: u64) -> ApprovalRequest {
        ApprovalRequest {
            id: id.to_owned(),
            stage: stage.to_owned(),
            kind: ApprovalKind::HelperAction,
            requested_by: String::from("agent-a"),
            reason: String::from("test"),
            command: String::from("stage-helper"),
            risk_badge: String::from("elevated"),
            created_at_unix: 1,
            expires_at_unix,
            status: ApprovalStatus::Approved,
            decided_by: Some(String::from("owner")),
            decided_at_unix: Some(2),
            decision_note: Some(String::from("ok")),
        }
    }

    fn assert_shell_free(plan: &HelperPlan) {
        assert_eq!(plan.argv[0], HELPER_BIN);
        assert!(
            !plan
                .argv
                .iter()
                .any(|arg| matches!(arg.as_str(), "sh" | "bash" | "zsh" | "-c")),
            "argv must never invoke a shell: {:?}",
            plan.argv
        );
        assert!(plan.argv.iter().all(|arg| !arg.contains('\n')));
    }

    #[test]
    fn helper_ops_serialize_tagged_snake_case() {
        let op = HelperOp::SeedGoldenHome {
            account: String::from("glance-stage"),
            uid: 502,
            profile_hash: String::from("abc"),
            prelogin_disable_labels: vec![String::from("label")],
        };
        let value = serde_json::to_value(&op).expect("json");
        assert_eq!(value["op"], "seed_golden_home");
        assert_eq!(value["account"], "glance-stage");
        assert_eq!(value["uid"], 502);
        let back: HelperOp = serde_json::from_value(value).expect("back");
        assert_eq!(back, op);
    }

    #[test]
    fn every_operation_plans_exact_shell_free_argv_and_approval_requirement() {
        let approval = approved("apr-1", "glance-stage", 1000);

        let create_user = HelperOp::CreateStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
            full_name: String::from("Glance Stage"),
            admin: false,
        };
        let plan = plan_helper_op(create_user.clone(), None, 100).expect("create");
        assert!(!plan.requires_approval);
        assert_eq!(plan.approval_id, None);
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "create-account",
                "--account",
                "glance-stage",
                "--uid",
                "502",
                "--full-name",
                "Glance Stage",
                "--admin",
                "false",
            ]
        );
        assert_eq!(plan.op, create_user);
        assert_shell_free(&plan);

        let create_admin = HelperOp::CreateStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
            full_name: String::from("Glance Stage"),
            admin: true,
        };
        let plan = plan_helper_op(create_admin, Some(&approval), 100).expect("admin create");
        assert!(plan.requires_approval);
        assert_eq!(plan.approval_id.as_deref(), Some("apr-1"));
        assert!(plan.argv.windows(2).any(|w| w == ["--admin", "true"]));
        assert_shell_free(&plan);

        let remove = HelperOp::RemoveStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
        };
        let plan = plan_helper_op(remove, Some(&approval), 100).expect("remove");
        assert!(plan.requires_approval);
        assert_eq!(plan.approval_id.as_deref(), Some("apr-1"));
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "remove-account",
                "--account",
                "glance-stage",
                "--uid",
                "502",
            ]
        );
        assert_shell_free(&plan);

        let seed = HelperOp::SeedGoldenHome {
            account: String::from("glance-stage"),
            uid: 502,
            profile_hash: String::from("deadbeef"),
            prelogin_disable_labels: vec![
                String::from("com.apple.Siri.agent"),
                String::from("com.apple.spotlight"),
            ],
        };
        let plan = plan_helper_op(seed, None, 100).expect("seed golden");
        assert!(!plan.requires_approval);
        assert_eq!(plan.approval_id, None);
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "seed-golden-home",
                "--account",
                "glance-stage",
                "--uid",
                "502",
                "--profile-hash",
                "deadbeef",
                "--prelogin-disable-label",
                "com.apple.Siri.agent",
                "--prelogin-disable-label",
                "com.apple.spotlight",
            ]
        );
        assert_shell_free(&plan);

        let reset = HelperOp::ResetHomeFromGolden {
            account: String::from("glance-stage"),
            uid: 502,
            golden_home_tag: String::from("golden-deadbeef0000"),
        };
        let plan = plan_helper_op(reset, None, 100).expect("reset");
        assert!(!plan.requires_approval);
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "reset-home-from-golden",
                "--account",
                "glance-stage",
                "--uid",
                "502",
                "--golden-home-tag",
                "golden-deadbeef0000",
            ]
        );
        assert_shell_free(&plan);

        let firewall = HelperOp::ApplyFirewallRules {
            uid: 502,
            allow_localhost_only: true,
        };
        let plan = plan_helper_op(firewall, None, 100).expect("firewall");
        assert!(!plan.requires_approval);
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "apply-firewall-rules",
                "--uid",
                "502",
                "--allow-localhost-only",
                "true",
            ]
        );
        assert_shell_free(&plan);

        let tcc = HelperOp::SeedTccApproval {
            account: String::from("glance-stage"),
            uid: 502,
            service: String::from("accessibility"),
            bundle_id: String::from("com.heyimteee.glance.dev"),
        };
        let plan = plan_helper_op(tcc, Some(&approval), 100).expect("tcc");
        assert!(plan.requires_approval);
        assert_eq!(plan.approval_id.as_deref(), Some("apr-1"));
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "seed-tcc-approval",
                "--account",
                "glance-stage",
                "--uid",
                "502",
                "--service",
                "accessibility",
                "--bundle-id",
                "com.heyimteee.glance.dev",
            ]
        );
        assert_shell_free(&plan);
    }

    #[test]
    fn reset_home_plan_quarantines_then_rebuilds_without_chowning_live_home() {
        let op = HelperOp::ResetHomeFromGolden {
            account: String::from("stageaccount"),
            uid: 502,
            golden_home_tag: String::from("golden-1"),
        };
        let plan = preview_helper_op(op.clone(), 100, None).expect("reset plan");
        let home = format!("/{}/{}", "Users", "stageaccount");
        let golden = String::from("/Library/Application Support/Stage/golden/golden-1");
        let flat: Vec<&str> = plan
            .details
            .commands
            .iter()
            .flat_map(|argv| argv.iter().map(String::as_str))
            .collect();
        assert!(
            !flat.iter().any(|arg| arg.contains("/usr/sbin/chown")),
            "no root recursive chown in home reset: {:?}",
            plan.details.commands
        );
        for argv in &plan.details.commands {
            if argv.first().map(String::as_str) == Some("/usr/bin/ditto") {
                assert_eq!(argv.get(1).map(String::as_str), Some(golden.as_str()));
                assert_ne!(
                    argv.get(2).map(String::as_str),
                    Some(home.as_str()),
                    "ditto must never write directly into the live stage home"
                );
            }
        }
        let home_only = format!("{home}/home");
        fn internal_verb(argv: &[String]) -> Option<&str> {
            (argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM))
                .then(|| argv.get(1).map(String::as_str).unwrap_or(""))
        }
        let quarantine_rename = plan
            .details
            .commands
            .iter()
            .position(|argv| {
                internal_verb(argv) == Some("rename")
                    && argv.get(2).map(String::as_str) == Some("--from")
                    && argv.get(3).map(String::as_str) == Some(home.as_str())
            })
            .expect("home rename into quarantine");
        let copy = plan
            .details
            .commands
            .iter()
            .position(|argv| argv.first().map(String::as_str) == Some("/usr/bin/ditto"))
            .expect("ditto copy");
        let chown = plan
            .details
            .commands
            .iter()
            .position(|argv| internal_verb(argv) == Some("chown-tree-no-follow"))
            .expect("no-follow chown step");
        let install_rename = plan
            .details
            .commands
            .iter()
            .position(|argv| {
                internal_verb(argv) == Some("rename")
                    && argv.get(2).map(String::as_str) == Some("--from")
                    && argv.iter().any(|arg| arg.contains("staging"))
                    && argv.get(4).map(String::as_str) == Some("--to")
                    && argv.get(5).map(String::as_str) == Some(home.as_str())
            })
            .expect("staging rename into home");
        let delete = plan
            .details
            .commands
            .iter()
            .position(|argv| {
                internal_verb(argv) == Some("remove-tree-no-follow")
                    && argv.iter().any(|arg| arg.contains("quarantine"))
            })
            .expect("quarantine delete");
        assert!(quarantine_rename < copy, "{:?}", plan.details.commands);
        assert!(copy < chown, "{:?}", plan.details.commands);
        assert!(chown < install_rename, "{:?}", plan.details.commands);
        assert!(install_rename < delete, "{:?}", plan.details.commands);
        assert!(
            !flat.iter().any(|arg| arg == &home_only),
            "unexpected quarantine child path {home_only}"
        );
        let request = HelperApprovalRequest::from_plan(&op, &plan, 100).expect("request");
        let rendered = request.render_summary();
        assert!(rendered.contains("quarantine"), "{rendered}");
        assert!(rendered.contains("staging"), "{rendered}");
        assert!(rendered.contains(&golden), "{rendered}");
    }

    #[test]
    fn reset_home_plan_uses_users_reset_root_and_verifies_same_device_before_rename() {
        let op = HelperOp::ResetHomeFromGolden {
            account: String::from("stageaccount"),
            uid: 502,
            golden_home_tag: String::from("golden-1"),
        };
        let plan = preview_helper_op(op, 100, None).expect("reset plan");
        let internal = |verb: &str| -> Vec<&Vec<String>> {
            plan.details
                .commands
                .iter()
                .filter(|argv| {
                    argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM)
                        && argv.get(1).map(String::as_str) == Some(verb)
                })
                .collect()
        };
        let verify = internal("verify-same-device");
        assert_eq!(verify.len(), 1, "{:?}", plan.details.commands);
        let verify_argv = verify[0];
        assert!(
            verify_argv
                .windows(2)
                .any(|pair| pair == ["--home-parent", MACOS_USERS_ROOT]),
            "{verify_argv:?}"
        );
        assert!(
            verify_argv
                .windows(2)
                .any(|pair| pair == ["--staging-root", HELPER_HOME_RESET_ROOT]),
            "{verify_argv:?}"
        );
        let first_rename = plan
            .details
            .commands
            .iter()
            .position(|argv| {
                argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM)
                    && argv.get(1).map(String::as_str) == Some("rename")
            })
            .expect("first rename");
        let verify_index = plan
            .details
            .commands
            .iter()
            .position(|argv| argv == verify_argv)
            .expect("verify index");
        assert!(
            verify_index < first_rename,
            "same-device proof must precede the first rename: {:?}",
            plan.details.commands
        );
        for argv in &plan.details.commands {
            for arg in argv {
                if arg.starts_with('/') && (arg.contains("quarantine") || arg.contains("staging")) {
                    assert!(
                        arg.starts_with(&format!("{HELPER_HOME_RESET_ROOT}/"))
                            || arg == HELPER_HOME_RESET_ROOT,
                        "reset root action must live under {HELPER_HOME_RESET_ROOT}: {argv:?}"
                    );
                }
            }
        }
        assert!(internal("ensure-private-dir").iter().any(|argv| argv
            .windows(2)
            .any(|pair| pair == ["--path", HELPER_HOME_RESET_ROOT])));
    }

    #[test]
    fn reset_home_plan_clears_stale_staging_and_quarantine_before_reuse() {
        let op = HelperOp::ResetHomeFromGolden {
            account: String::from("stageaccount"),
            uid: 502,
            golden_home_tag: String::from("golden-1"),
        };
        let plan = preview_helper_op(op, 100, None).expect("reset plan");
        let verbs: Vec<&str> = plan
            .details
            .commands
            .iter()
            .filter(|argv| argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM))
            .map(|argv| argv.get(1).map(String::as_str).unwrap_or(""))
            .collect();
        let stale_staging = verbs
            .iter()
            .position(|verb| *verb == "remove-tree-if-exists-no-follow")
            .expect("stale staging cleanup action");
        let restore = verbs
            .iter()
            .position(|verb| *verb == "restore-quarantined-home")
            .expect("stale quarantined home recovery action");
        let create_count = verbs
            .iter()
            .take(stale_staging)
            .filter(|verb| **verb == "create-fresh-private-dir")
            .count();
        assert_eq!(
            create_count, 0,
            "stale cleanup must run before fresh dirs: {verbs:?}"
        );
        let first_quarantine_create = verbs
            .iter()
            .position(|verb| *verb == "create-fresh-private-dir")
            .expect("quarantine create");
        let second_quarantine_create = verbs
            .iter()
            .enumerate()
            .filter(|(_, verb)| **verb == "create-fresh-private-dir")
            .map(|(index, _)| index)
            .nth(1)
            .expect("staging create");
        assert!(stale_staging < first_quarantine_create, "{verbs:?}");
        assert!(restore < second_quarantine_create, "{verbs:?}");
        let remove_if_exists_indices: Vec<usize> = verbs
            .iter()
            .enumerate()
            .filter(|(_, verb)| **verb == "remove-tree-if-exists-no-follow")
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            remove_if_exists_indices.len(),
            2,
            "stale staging and stale quarantine must both be cleared: {verbs:?}"
        );
        assert!(
            remove_if_exists_indices[1] > restore
                && remove_if_exists_indices[1] < first_quarantine_create,
            "stale quarantine is restored then removed before fresh create: {verbs:?}"
        );
    }

    #[test]
    fn uid_below_502_is_refused_for_every_operation() {
        let approval = approved("apr-1", "glance-stage", 1000);
        let ops = vec![
            HelperOp::CreateStageAccount {
                account: String::from("glance-stage"),
                uid: 501,
                full_name: String::from("Stage"),
                admin: false,
            },
            HelperOp::RemoveStageAccount {
                account: String::from("glance-stage"),
                uid: 501,
            },
            HelperOp::SeedGoldenHome {
                account: String::from("glance-stage"),
                uid: 0,
                profile_hash: String::from("h"),
                prelogin_disable_labels: Vec::new(),
            },
            HelperOp::ResetHomeFromGolden {
                account: String::from("glance-stage"),
                uid: 501,
                golden_home_tag: String::from("golden-1"),
            },
            HelperOp::ApplyFirewallRules {
                uid: 1,
                allow_localhost_only: true,
            },
            HelperOp::SeedTccApproval {
                account: String::from("glance-stage"),
                uid: 501,
                service: String::from("accessibility"),
                bundle_id: String::from("com.example.app"),
            },
        ];
        for op in ops {
            let error = plan_helper_op(op, Some(&approval), 100).expect_err("uid refused");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");
            assert!(error.to_string().contains("502"), "{error}");
        }
    }

    #[test]
    fn invalid_and_reserved_accounts_are_refused() {
        for account in [
            "",
            "Upper",
            "bad name",
            "a/b",
            "root",
            "admin",
            "administrator",
            "daemon",
            "nobody",
            "guest",
            "shared",
        ] {
            let op = HelperOp::SeedGoldenHome {
                account: account.to_owned(),
                uid: 502,
                profile_hash: String::from("h"),
                prelogin_disable_labels: Vec::new(),
            };
            let error = plan_helper_op(op, None, 100).expect_err("account refused");
            assert!(matches!(error, Error::Refused(_)), "{account}: {error:?}");
        }
        let good = HelperOp::SeedGoldenHome {
            account: String::from("glance-stage_2"),
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: Vec::new(),
        };
        assert!(plan_helper_op(good, None, 100).is_ok());
        let alice = HelperOp::SeedGoldenHome {
            account: String::from("alice"),
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: Vec::new(),
        };
        assert!(plan_helper_op(alice, None, 100).is_ok());
    }

    #[test]
    fn approval_digest_binds_concrete_action_list_changes() {
        let op = HelperOp::CreateStageAccount {
            account: String::from("stageaccount"),
            uid: 502,
            full_name: String::from("Stage Account"),
            admin: true,
        };
        let plan = preview_helper_op(op.clone(), 100, None).unwrap();
        let base = helper_approval_digest(&op, &plan.details).expect("digest");
        let mut changed_commands = plan.details.clone();
        changed_commands.commands.push(vec![
            String::from("/bin/launchctl"),
            String::from("disable"),
        ]);
        assert_ne!(
            base,
            helper_approval_digest(&op, &changed_commands).expect("digest")
        );
        let mut changed_files = plan.details.clone();
        changed_files
            .files
            .push(String::from("/Library/Application Support/Stage/changed"));
        assert_ne!(
            base,
            helper_approval_digest(&op, &changed_files).expect("digest")
        );
        let mut changed_targets = plan.details.clone();
        changed_targets
            .launchd_labels
            .push(String::from("gui/502/changed"));
        assert_ne!(
            base,
            helper_approval_digest(&op, &changed_targets).expect("digest")
        );
        assert_eq!(
            base,
            helper_approval_digest(&op, &plan.details).expect("digest")
        );
    }

    #[test]
    fn approval_gated_ops_actions_are_context_independent_and_rederive_verified() {
        let account = String::from("stageaccount");
        let uid = 502u32;
        let all_ops = vec![
            HelperOp::CreateStageAccount {
                account: account.clone(),
                uid,
                full_name: String::from("Stage Account"),
                admin: false,
            },
            HelperOp::CreateStageAccount {
                account: account.clone(),
                uid,
                full_name: String::from("Stage Account"),
                admin: true,
            },
            HelperOp::RemoveStageAccount {
                account: account.clone(),
                uid,
            },
            HelperOp::SeedGoldenHome {
                account: account.clone(),
                uid,
                profile_hash: String::from("abc123"),
                prelogin_disable_labels: vec![String::from("com.example.prelogin")],
            },
            HelperOp::ResetHomeFromGolden {
                account: account.clone(),
                uid,
                golden_home_tag: String::from("golden-1"),
            },
            HelperOp::VerifyStageAccount {
                account: account.clone(),
                uid,
            },
            HelperOp::VerifyStageAccountAbsent {
                account: account.clone(),
                uid,
            },
            HelperOp::VerifyGoldenHome {
                account: account.clone(),
                uid,
                golden_home_tag: String::from("golden-1"),
            },
            HelperOp::SnapshotBaseline {
                account: account.clone(),
                uid,
            },
            HelperOp::RestoreBaseline {
                account: account.clone(),
                uid,
            },
            HelperOp::VerifyBaseline {
                account: account.clone(),
                uid,
            },
            HelperOp::LogoutStageSession {
                account: account.clone(),
                uid,
            },
            HelperOp::ApplyFirewallRules {
                uid,
                allow_localhost_only: true,
            },
            HelperOp::SeedTccApproval {
                account: account.clone(),
                uid,
                service: String::from("screen_capture"),
                bundle_id: String::from("com.example.app"),
            },
        ];
        let gated: Vec<HelperOp> = all_ops
            .into_iter()
            .filter(helper_requires_approval)
            .collect();
        assert_eq!(gated.len(), 3, "expected all approval-gated ops: {gated:?}");
        let baseline = HelperBaselineRecord {
            schema_version: 1,
            uid,
            disabled_labels: vec![String::from("com.example.baseline")],
            snapshot_at_unix: 1_000,
        };
        let observation = vec![String::from("com.example.observed")];
        type BaselineContext<'a> = (
            &'a std::path::Path,
            Option<&'a HelperBaselineRecord>,
            Option<&'a [String]>,
        );
        let contexts: Vec<BaselineContext<'_>> = vec![
            (std::path::Path::new(DEFAULT_HELPER_STATE_DIR), None, None),
            (
                std::path::Path::new("/private/var/tmp/stage-helper-state-a"),
                Some(&baseline),
                Some(&observation),
            ),
            (
                std::path::Path::new("/private/var/tmp/stage-helper-state-b"),
                Some(&baseline),
                Some(&[]),
            ),
        ];
        let approval = approved("apr-1", &account, 1_000);
        for op in gated {
            let mut baseline_plan = None;
            let mut baseline_digest = None;
            for (state_dir, baseline, observed) in &contexts {
                let plan = plan_helper_op_with_context(
                    op.clone(),
                    Some(&approval),
                    100,
                    None,
                    *baseline,
                    state_dir,
                    *observed,
                )
                .unwrap_or_else(|error| panic!("plan {op:?} in {}: {error}", state_dir.display()));
                let request = HelperApprovalRequest::from_plan(&op, &plan, 100)
                    .unwrap_or_else(|error| panic!("approval request {op:?}: {error}"));
                let rederived = request.rederive_verified().unwrap_or_else(|error| {
                    panic!("rederive {op:?} from non-default context: {error}")
                });
                assert_eq!(rederived, request, "rederived approval drifted for {op:?}");
                if let Some(expected) = &baseline_plan {
                    assert_eq!(
                        plan.details, *expected,
                        "approval-gated action list changed with context for {op:?}"
                    );
                    assert_eq!(
                        request.digest,
                        *baseline_digest.as_ref().expect("digest"),
                        "approval digest changed with context for {op:?}"
                    );
                } else {
                    baseline_plan = Some(plan.details.clone());
                    baseline_digest = Some(request.digest.clone());
                }
            }
        }
    }

    #[test]
    fn approval_guards_check_status_expiry_match_and_nonempty_id() {
        let create_admin = HelperOp::CreateStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
            full_name: String::from("Stage"),
            admin: true,
        };
        let remove = HelperOp::RemoveStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
        };
        let tcc = HelperOp::SeedTccApproval {
            account: String::from("glance-stage"),
            uid: 502,
            service: String::from("listen_event"),
            bundle_id: String::from("com.example.app"),
        };

        for op in [create_admin.clone(), remove.clone(), tcc.clone()] {
            let error = plan_helper_op(op.clone(), None, 100).expect_err("missing");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");

            for status in [
                ApprovalStatus::Pending,
                ApprovalStatus::Denied,
                ApprovalStatus::Expired,
            ] {
                let mut request = approved("apr-1", "glance-stage", 1000);
                request.status = status;
                let error = plan_helper_op(op.clone(), Some(&request), 100)
                    .expect_err("status must be approved");
                assert!(matches!(error, Error::Refused(_)), "{status}: {error:?}");
            }

            let expired = approved("apr-1", "glance-stage", 100);
            let error =
                plan_helper_op(op.clone(), Some(&expired), 100).expect_err("expired at boundary");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");

            let mismatch = approved("apr-1", "other-stage", 1000);
            let error =
                plan_helper_op(op.clone(), Some(&mismatch), 100).expect_err("stage mismatch");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");

            let empty_id = approved("  ", "glance-stage", 1000);
            let error = plan_helper_op(op.clone(), Some(&empty_id), 100).expect_err("empty id");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");

            let valid = approved("apr-1", "glance-stage", 1001);
            let plan = plan_helper_op(op, Some(&valid), 100).expect("approved");
            assert!(plan.requires_approval);
            assert_eq!(plan.approval_id.as_deref(), Some("apr-1"));
        }
    }

    #[test]
    fn seed_tcc_runs_sqlite_as_stage_uid_not_root_in_stage_home() {
        let op = HelperOp::SeedTccApproval {
            account: String::from("stageaccount"),
            uid: 502,
            service: String::from("screen_capture"),
            bundle_id: String::from("com.example.app"),
        };
        let plan = preview_helper_op(op, 100, None).expect("seed tcc plan");
        let home = format!("/{}/{}", "Users", "stageaccount");
        let home_prefix = format!("{home}/");
        assert!(
            plan.details
                .commands
                .iter()
                .all(|argv| argv.first().map(String::as_str) != Some("/usr/bin/sqlite3")),
            "sqlite3 must not run as root on a stage-home path: {:?}",
            plan.details.commands
        );
        let action = plan
            .details
            .commands
            .iter()
            .find(|argv| argv.iter().any(|arg| arg == "/usr/bin/sqlite3"))
            .expect("sqlite3 action present");
        assert_eq!(
            action.first().map(String::as_str),
            Some(HELPER_INTERNAL_PROGRAM)
        );
        assert!(
            action.windows(2).any(|pair| pair == ["--uid", "502"]),
            "{action:?}"
        );
        assert!(
            action
                .windows(2)
                .any(|pair| pair[0] == "--" && pair[1] == "/usr/bin/sqlite3"),
            "{action:?}"
        );
        assert!(action
            .iter()
            .any(|arg| arg.ends_with("TCC.db") && arg.starts_with(&home_prefix)));
    }

    #[test]
    fn seed_tcc_rejects_protected_bundles_and_unlisted_services() {
        let approval = approved("apr-1", "glance-stage", 1000);
        for bundle in ["com.heyimteee.glance", "com.hnc.Discord"] {
            let op = HelperOp::SeedTccApproval {
                account: String::from("glance-stage"),
                uid: 502,
                service: String::from("accessibility"),
                bundle_id: bundle.to_owned(),
            };
            let error = plan_helper_op(op, Some(&approval), 100).expect_err("protected bundle");
            assert!(matches!(error, Error::Refused(_)), "{bundle}: {error:?}");
            assert!(error.to_string().contains("protected"));
        }
        for service in ["", "camera", "microphone", "full_disk_access"] {
            let op = HelperOp::SeedTccApproval {
                account: String::from("glance-stage"),
                uid: 502,
                service: service.to_owned(),
                bundle_id: String::from("com.example.app"),
            };
            let error = plan_helper_op(op, Some(&approval), 100).expect_err("unknown service");
            assert!(matches!(error, Error::Refused(_)), "{service}: {error:?}");
        }
        let empty_bundle = HelperOp::SeedTccApproval {
            account: String::from("glance-stage"),
            uid: 502,
            service: String::from("accessibility"),
            bundle_id: String::from("   "),
        };
        assert!(plan_helper_op(empty_bundle, Some(&approval), 100).is_err());

        for service in ["accessibility", "listen_event", "screen_capture"] {
            for bundle in ["com.example.app", "com.heyimteee.glance.dev"] {
                let op = HelperOp::SeedTccApproval {
                    account: String::from("glance-stage"),
                    uid: 502,
                    service: service.to_owned(),
                    bundle_id: bundle.to_owned(),
                };
                let plan = plan_helper_op(op, Some(&approval), 100).expect("allowed");
                assert!(plan.requires_approval);
                assert!(plan.argv.windows(2).any(|w| w == ["--service", service]));
                assert!(plan.argv.windows(2).any(|w| w == ["--bundle-id", bundle]));
            }
        }
    }

    #[test]
    fn helper_parse_firewall_defaults_to_closed_localhost_only() {
        let defaulted = parse_helper_op_args(&[
            String::from("apply-firewall-rules"),
            String::from("--uid"),
            String::from("502"),
        ])
        .expect("omitted allow-localhost-only must parse fail-closed");
        assert_eq!(
            defaulted,
            HelperOp::ApplyFirewallRules {
                uid: 502,
                allow_localhost_only: true,
            }
        );
        let explicit_open = parse_helper_op_args(&[
            String::from("apply-firewall-rules"),
            String::from("--uid"),
            String::from("502"),
            String::from("--allow-localhost-only"),
            String::from("false"),
        ])
        .expect("explicit false remains expressible");
        assert_eq!(
            explicit_open,
            HelperOp::ApplyFirewallRules {
                uid: 502,
                allow_localhost_only: false,
            }
        );
    }

    #[test]
    fn seed_golden_home_uses_secure_fs_action_not_symlink_following_tools() {
        let op = HelperOp::SeedGoldenHome {
            account: String::from("stageaccount"),
            uid: 502,
            profile_hash: String::from("abc123"),
            prelogin_disable_labels: Vec::new(),
        };
        let plan = preview_helper_op(op, 100, None).expect("seed plan");
        let programs: Vec<&str> = plan
            .details
            .commands
            .iter()
            .filter_map(|argv| argv.first().map(String::as_str))
            .collect();
        assert!(
            !programs.contains(&"/usr/bin/install"),
            "seed plan must not run symlink-following install: {programs:?}"
        );
        assert!(
            !programs.contains(&"/usr/bin/xattr"),
            "seed plan must not run symlink-following xattr: {programs:?}"
        );
        assert!(
            plan.details.commands.iter().any(|argv| {
                argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM)
                    && argv.get(1).map(String::as_str) == Some("prepare-golden-home")
            }),
            "seed plan must route through secure_fs action: {:?}",
            plan.details.commands
        );
    }

    #[test]
    fn restore_baseline_refuses_missing_disabled_label_observation() {
        let uid = 502u32;
        let baseline = HelperBaselineRecord {
            schema_version: 1,
            uid,
            disabled_labels: vec![String::from("com.example.baseline")],
            snapshot_at_unix: 1_000,
        };
        let op = HelperOp::RestoreBaseline {
            account: String::from("stageaccount"),
            uid,
        };
        let state_dir = std::path::Path::new(DEFAULT_HELPER_STATE_DIR);
        let error = helper_actions_with_context(&op, Some(&baseline), state_dir, None)
            .expect_err("missing observation must be refused");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        assert!(
            error
                .to_string()
                .contains("current disabled-label observation required for restore-baseline"),
            "{error}"
        );
        let error = helper_actions(&op, Some(&baseline))
            .expect_err("legacy wrapper must also refuse missing observation");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let error = preview_helper_op_with_baseline(op.clone(), 100, None, Some(&baseline))
            .expect_err("preview must refuse missing observation");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let plan = helper_actions_with_context(&op, Some(&baseline), state_dir, Some(&[]))
            .expect("explicit empty observation is accepted");
        assert_eq!(
            plan.commands,
            vec![
                vec![
                    String::from("/bin/launchctl"),
                    String::from("disable"),
                    format!("gui/{uid}/com.example.baseline"),
                ],
                vec![
                    String::from("/bin/launchctl"),
                    String::from("print-disabled"),
                    format!("gui/{uid}"),
                ],
            ]
        );
    }

    #[test]
    fn baseline_parsing_and_restore_commands_are_observed_and_deterministic() {
        let output = "disabled services = {\n\t\"com.apple.Finder\" => false\n\t\"com.example.prelogin\" => true\n\t\"com.example.old\" => disabled\n}\n";
        let disabled = parse_launchctl_disabled(output).expect("valid launchctl output");
        assert_eq!(
            disabled,
            vec![
                String::from("com.example.old"),
                String::from("com.example.prelogin")
            ]
        );
        assert!(ensure_protected_labels_enabled(&disabled).is_ok());
        assert!(ensure_protected_labels_enabled(&[String::from("com.apple.Finder")]).is_err());
        let commands = baseline_restore_commands(
            502,
            &[String::from("com.example.prelogin")],
            &[String::from("com.example.old")],
        );
        assert_eq!(
            commands,
            vec![
                vec![
                    String::from("/bin/launchctl"),
                    String::from("disable"),
                    String::from("gui/502/com.example.prelogin"),
                ],
                vec![
                    String::from("/bin/launchctl"),
                    String::from("enable"),
                    String::from("gui/502/com.example.old"),
                ],
            ]
        );
    }

    #[test]
    fn approval_owner_fields_reject_ansi_bidi_and_invalid_charsets() {
        for full_name in [
            "Stage \u{1b}[31mRed",
            "Stage \u{202e}spoof",
            "Stage\u{0007}Bell",
            "Stage / Name",
            "",
        ] {
            let op = HelperOp::CreateStageAccount {
                account: String::from("stageaccount"),
                uid: 502,
                full_name: full_name.to_owned(),
                admin: false,
            };
            assert!(
                preview_helper_op(op, 100, None).is_err(),
                "full_name {full_name:?} must be refused"
            );
        }
        for profile in ["bad\u{1b}", "bad\u{202e}", "", "bad/hash"] {
            let op = HelperOp::SeedGoldenHome {
                account: String::from("stageaccount"),
                uid: 502,
                profile_hash: profile.to_owned(),
                prelogin_disable_labels: Vec::new(),
            };
            assert!(
                preview_helper_op(op, 100, None).is_err(),
                "profile_hash {profile:?} must be refused"
            );
        }
        for bundle in [
            "com.\u{1b}bad",
            "com.\u{202e}bad",
            "",
            ".com.example",
            "com..example",
        ] {
            let op = HelperOp::SeedTccApproval {
                account: String::from("stageaccount"),
                uid: 502,
                service: String::from("accessibility"),
                bundle_id: bundle.to_owned(),
            };
            assert!(
                preview_helper_op(op, 100, None).is_err(),
                "bundle_id {bundle:?} must be refused"
            );
        }
    }

    #[test]
    fn approval_render_and_rederive_reject_tampered_plan_and_escape_controls() {
        let op = HelperOp::CreateStageAccount {
            account: String::from("stageaccount"),
            uid: 502,
            full_name: String::from("Stage Account"),
            admin: true,
        };
        let plan = preview_helper_op(op.clone(), 100, None).unwrap();
        let request = HelperApprovalRequest::from_plan(&op, &plan, 100).expect("approval request");
        assert_eq!(request.rederive_verified().unwrap(), request);
        let mut tampered = request.clone();
        tampered.summary = String::from("injected summary");
        assert!(tampered.rederive_verified().is_err());
        let mut tampered_argv = request.clone();
        tampered_argv.argv.push(String::from("--extra"));
        assert!(tampered_argv.rederive_verified().is_err());

        let mut malicious = request;
        malicious.summary = String::from(
            "safe\u{1b}[2J\u{202e}\u{200b}\u{200c}\u{200d}\u{2060}\u{feff}\u{00ad}\u{e9}\tspoof",
        );
        malicious.effects.users = vec![String::from("user\u{0007}bell")];
        let rendered = malicious.render_summary();
        for forbidden in [
            '\u{1b}', '\u{202e}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}',
            '\u{00ad}', '\u{e9}', '\t', '\u{0007}',
        ] {
            assert!(
                !rendered.contains(forbidden),
                "unprintable {forbidden:?} leaked: {rendered}"
            );
        }
        for expected in [
            "\\u{1b}[2J",
            "\\u{202e}",
            "\\u{200b}",
            "\\u{200c}",
            "\\u{200d}",
            "\\u{2060}",
            "\\u{feff}",
            "\\u{ad}",
            "\\u{e9}",
            "\\u{9}",
            "\\u{7}",
        ] {
            assert!(
                rendered.contains(expected),
                "missing escaped {expected:?}: {rendered}"
            );
        }
    }

    #[test]
    fn account_label_and_prelogin_list_lengths_are_bounded() {
        let account_ok = "a".repeat(MAX_ACCOUNT_LEN);
        let op = HelperOp::SeedGoldenHome {
            account: account_ok.clone(),
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: Vec::new(),
        };
        assert!(preview_helper_op(op, 100, None).is_ok());
        let account_too_long = "a".repeat(MAX_ACCOUNT_LEN + 1);
        let op = HelperOp::SeedGoldenHome {
            account: account_too_long,
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: Vec::new(),
        };
        assert!(preview_helper_op(op, 100, None).is_err());

        let label_ok = "a".repeat(MAX_LABEL_LEN);
        let op = HelperOp::SeedGoldenHome {
            account: String::from("stageaccount"),
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: vec![label_ok],
        };
        assert!(preview_helper_op(op, 100, None).is_ok());
        let label_too_long = "a".repeat(MAX_LABEL_LEN + 1);
        let op = HelperOp::SeedGoldenHome {
            account: String::from("stageaccount"),
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: vec![label_too_long],
        };
        assert!(preview_helper_op(op, 100, None).is_err());

        let labels_ok: Vec<String> = (0..MAX_PRELOGIN_DISABLE_LABELS)
            .map(|index| format!("com.example.label-{index}"))
            .collect();
        let op = HelperOp::SeedGoldenHome {
            account: String::from("stageaccount"),
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: labels_ok,
        };
        assert!(preview_helper_op(op, 100, None).is_ok());
        let labels_too_many: Vec<String> = (0..=MAX_PRELOGIN_DISABLE_LABELS)
            .map(|index| format!("com.example.label-{index}"))
            .collect();
        let op = HelperOp::SeedGoldenHome {
            account: String::from("stageaccount"),
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: labels_too_many,
        };
        assert!(preview_helper_op(op, 100, None).is_err());
    }

    #[test]
    fn launchctl_disabled_parser_rejects_empty_malformed_and_truncated_outputs() {
        let valid = "disabled services = {\n\t\"com.example.prelogin\" => true\n\t\"com.apple.Finder\" => false\n}\n";
        assert_eq!(
            parse_launchctl_disabled(valid).unwrap(),
            vec![String::from("com.example.prelogin")]
        );
        for (name, output) in [
            ("empty", ""),
            ("truncated-header", "disabled services = {\n"),
            ("wrong-header", "{\n}\n"),
            (
                "missing-quote",
                "disabled services = {\ncom.example.foo => true\n}\n",
            ),
            (
                "bad-state",
                "disabled services = {\n\"com.example.foo\" => maybe\n}\n",
            ),
            ("trailing", "disabled services = {\n}\nextra\n"),
        ] {
            assert!(
                parse_launchctl_disabled(output).is_err(),
                "{name} must be rejected: {output:?}"
            );
        }
    }

    #[test]
    fn golden_home_tag_rejects_dot_components_and_unsafe_charset() {
        for valid in ["golden-1", "golden_deadbeef", "golden.v2"] {
            assert!(valid_golden_home_tag(valid), "{valid}");
        }
        for invalid in [
            "",
            ".",
            "..",
            ".hidden",
            "golden..tag",
            "golden.",
            "a/b",
            "a b",
            "a\nb",
        ] {
            assert!(!valid_golden_home_tag(invalid), "{invalid:?}");
        }
        for tag in [
            ".",
            "..",
            ".hidden",
            "golden..tag",
            "golden.",
            "a/b",
            "a b",
            "a\nb",
        ] {
            let op = HelperOp::VerifyGoldenHome {
                account: String::from("stageaccount"),
                uid: 502,
                golden_home_tag: tag.to_owned(),
            };
            assert!(preview_helper_op(op, 100, None).is_err(), "{tag:?}");
        }
    }

    #[test]
    fn account_absence_operation_round_trips_through_shared_parser() {
        let op = HelperOp::VerifyStageAccountAbsent {
            account: String::from("stage-smoke"),
            uid: 502,
        };
        let argv = helper_op_argv_tail(&op);
        assert_eq!(parse_helper_op_args(&argv).unwrap(), op);
        let rendered = preview_helper_op(op.clone(), 100, None).unwrap();
        assert!(rendered.summary.contains("absent"));
        assert!(rendered
            .argv
            .windows(2)
            .any(|pair| pair == ["--uid", "502"]));
    }

    fn mirror_op(prefs: Vec<InputPref>) -> HelperOp {
        HelperOp::MirrorInputSettings {
            account: String::from("stageaccount"),
            uid: 502,
            host_uuid: String::from("11111111-2222-3333-4444-555555555555"),
            prefs,
        }
    }

    fn domain_pref(key: &str, value: InputValue) -> InputPref {
        InputPref {
            target: InputTarget::Domain(String::from("com.apple.AppleMultitouchTrackpad")),
            key: key.to_owned(),
            value,
        }
    }

    #[test]
    fn input_mirror_plan_writes_then_reads_back_every_pref_as_the_stage_uid_shell_free() {
        let op = mirror_op(vec![
            domain_pref("Clicking", InputValue::Bool(true)),
            InputPref {
                target: InputTarget::Global,
                key: String::from("KeyRepeat"),
                value: InputValue::Int(2),
            },
            InputPref {
                target: InputTarget::GlobalByHost,
                key: String::from("com.apple.mouse.tapBehavior"),
                value: InputValue::Real(String::from("1.5")),
            },
        ]);
        let plan = plan_helper_op(op, None, 100).unwrap();
        assert!(!plan.requires_approval);
        let commands = &plan.details.commands;
        assert_eq!(commands.len(), 1 + 3 + 3, "mkdir + writes + read-backs");
        for argv in commands {
            assert_eq!(argv[0], HELPER_INTERNAL_PROGRAM);
            assert_eq!(
                &argv[1..7],
                ["run-as-uid", "--uid", "502", "--group", "staff", "--"]
            );
            assert!(!argv
                .iter()
                .any(|arg| matches!(arg.as_str(), "sh" | "bash" | "-c")));
        }
        let prefs_root = stage_account_home("stageaccount").join("Library/Preferences");
        assert_eq!(
            commands[0][7..],
            [
                "/bin/mkdir",
                "-p",
                prefs_root.join("ByHost").to_string_lossy().as_ref()
            ]
        );
        assert_eq!(
            commands[1][7..],
            [
                "/usr/bin/defaults",
                "write",
                prefs_root
                    .join("com.apple.AppleMultitouchTrackpad")
                    .to_string_lossy()
                    .as_ref(),
                "Clicking",
                "-bool",
                "true"
            ]
        );
        assert_eq!(commands[2][8], "write");
        assert!(commands[2][9].ends_with("/Library/Preferences/.GlobalPreferences"));
        assert!(commands[3][9].ends_with(
            "/Library/Preferences/ByHost/.GlobalPreferences.11111111-2222-3333-4444-555555555555"
        ));
        assert_eq!(commands[4][8], "read");
        assert_eq!(commands[6][8], "read");
    }

    #[test]
    fn input_mirror_round_trips_the_argv_and_binds_the_payload_in_the_digest() {
        let op = mirror_op(vec![
            domain_pref("Clicking", InputValue::Bool(true)),
            InputPref {
                target: InputTarget::Global,
                key: String::from("KeyRepeat"),
                value: InputValue::Int(2),
            },
            InputPref {
                target: InputTarget::GlobalByHost,
                key: String::from("com.apple.trackpad.scaling"),
                value: InputValue::Real(String::from("1.5")),
            },
        ]);
        let argv = helper_op_argv_tail(&op);
        assert_eq!(parse_helper_op_args(&argv).unwrap(), op);
        let other = mirror_op(vec![
            domain_pref("Clicking", InputValue::Bool(false)),
            InputPref {
                target: InputTarget::Global,
                key: String::from("KeyRepeat"),
                value: InputValue::Int(2),
            },
            InputPref {
                target: InputTarget::GlobalByHost,
                key: String::from("com.apple.trackpad.scaling"),
                value: InputValue::Real(String::from("1.5")),
            },
        ]);
        assert_ne!(
            helper_op_binding_digest(&op).unwrap(),
            helper_op_binding_digest(&other).unwrap(),
            "the mirrored values are covered by the approval binding digest"
        );
    }

    #[test]
    fn input_mirror_refuses_unlisted_domains_keys_values_and_the_console_user() {
        let cases = [
            domain_pref("Clicking", InputValue::Real(String::from("nan"))),
            domain_pref("../x", InputValue::Bool(true)),
            domain_pref("-flag", InputValue::Bool(true)),
            domain_pref("a..b", InputValue::Bool(true)),
            domain_pref("a b", InputValue::Bool(true)),
            InputPref {
                target: InputTarget::Domain(String::from("com.apple.dock")),
                key: String::from("Clicking"),
                value: InputValue::Bool(true),
            },
            InputPref {
                target: InputTarget::Global,
                key: String::from("AppleLanguages"),
                value: InputValue::Int(1),
            },
        ];
        for pref in cases {
            let error = plan_helper_op(mirror_op(vec![pref.clone()]), None, 100)
                .unwrap_err()
                .to_string();
            assert!(!error.is_empty(), "{pref:?} must be refused");
        }
        assert!(
            plan_helper_op(
                mirror_op(vec![
                    domain_pref("Clicking", InputValue::Bool(true)),
                    domain_pref("Clicking", InputValue::Bool(false)),
                ]),
                None,
                100
            )
            .is_err(),
            "duplicate domain/key entries must be refused"
        );
        for bad in [
            "../../etc",
            "------------------------------------",
            "111111112222333344445555555555555555",
        ] {
            let bad_uuid = HelperOp::MirrorInputSettings {
                account: String::from("stageaccount"),
                uid: 502,
                host_uuid: bad.to_owned(),
                prefs: Vec::new(),
            };
            assert!(plan_helper_op(bad_uuid, None, 100).is_err(), "{bad:?}");
        }
        let console = ConsoleIdentity {
            account: String::from("stageaccount"),
            uid: 501,
        };
        assert!(
            plan_helper_op_with_console(mirror_op(Vec::new()), None, 100, Some(&console)).is_err(),
            "the op never targets the console account"
        );
        let too_many: Vec<InputPref> = (0..=MAX_INPUT_PREFS)
            .map(|_| domain_pref("Clicking", InputValue::Bool(true)))
            .collect();
        assert!(plan_helper_op(mirror_op(too_many), None, 100).is_err());
    }
}
