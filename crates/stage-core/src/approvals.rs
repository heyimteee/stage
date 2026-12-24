//! R21 durable approvals queue: requests for human-only operations (privacy grants, admin
//! escalation, GUI-only settings, login items, helper actions) stored atomically at
//! `<evidence_root>/approvals.json`. Agents can create and inspect requests; only a different
//! human actor can decide a pending, unexpired request.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::{Config, Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    TccGrant,
    AdminEscalation,
    GuiSetting,
    LoginItem,
    HelperAction,
}

impl ApprovalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalKind::TccGrant => "tcc_grant",
            ApprovalKind::AdminEscalation => "admin_escalation",
            ApprovalKind::GuiSetting => "gui_setting",
            ApprovalKind::LoginItem => "login_item",
            ApprovalKind::HelperAction => "helper_action",
        }
    }

    pub fn risk_badge(self) -> &'static str {
        match self {
            ApprovalKind::AdminEscalation | ApprovalKind::HelperAction => "elevated",
            ApprovalKind::TccGrant => "privacy",
            ApprovalKind::GuiSetting | ApprovalKind::LoginItem => "session",
        }
    }
}

impl fmt::Display for ApprovalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApprovalKind {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "tcc_grant" => Ok(ApprovalKind::TccGrant),
            "admin_escalation" => Ok(ApprovalKind::AdminEscalation),
            "gui_setting" => Ok(ApprovalKind::GuiSetting),
            "login_item" => Ok(ApprovalKind::LoginItem),
            "helper_action" => Ok(ApprovalKind::HelperAction),
            other => Err(format!(
                "unknown approval kind '{other}' (expected tcc_grant, admin_escalation, gui_setting, login_item or helper_action)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

impl ApprovalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalStatus::Pending => "pending",
            ApprovalStatus::Approved => "approved",
            ApprovalStatus::Denied => "denied",
            ApprovalStatus::Expired => "expired",
        }
    }
}

impl fmt::Display for ApprovalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApprovalStatus {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(ApprovalStatus::Pending),
            "approved" => Ok(ApprovalStatus::Approved),
            "denied" => Ok(ApprovalStatus::Denied),
            "expired" => Ok(ApprovalStatus::Expired),
            other => Err(format!(
                "unknown approval status '{other}' (expected pending, approved, denied or expired)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    pub stage: String,
    pub kind: ApprovalKind,
    pub requested_by: String,
    pub reason: String,
    pub command: String,
    pub risk_badge: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub status: ApprovalStatus,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub decided_at_unix: Option<u64>,
    #[serde(default)]
    pub decision_note: Option<String>,
}

/// The durable approvals queue lives beside evidence under the evidence root.
pub fn approvals_path(cfg: &Config) -> PathBuf {
    cfg.evidence_root().join("approvals.json")
}

fn read_requests(path: &Path) -> Result<Vec<ApprovalRequest>> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<Vec<ApprovalRequest>>(&text)
            .map_err(|error| Error::Config(format!("approvals {}: {error}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(Error::Io(error)),
    }
}

fn write_requests(path: &Path, requests: &[ApprovalRequest]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("approvals.json")),
        std::process::id(),
        nanos
    ));
    let json = serde_json::to_string_pretty(requests)
        .map_err(|error| Error::Config(format!("approvals json: {error}")))?;
    std::fs::write(&tmp, json)?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "returns the rename error; failing to clean up the temp file is secondary and cannot displace it"
        )]
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::Io(error));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn create_request(
    path: &Path,
    stage: &str,
    kind: ApprovalKind,
    requested_by: &str,
    reason: &str,
    command: &str,
    ttl_secs: u64,
    now_unix: u64,
) -> Result<ApprovalRequest> {
    let stage = stage.trim();
    let requested_by = requested_by.trim();
    let reason = reason.trim();
    let command = command.trim();
    for (name, value) in [
        ("stage", stage),
        ("requested_by", requested_by),
        ("reason", reason),
        ("command", command),
    ] {
        if value.is_empty() {
            return Err(Error::Config(format!(
                "approval request {name} must not be empty"
            )));
        }
    }
    if ttl_secs == 0 {
        return Err(Error::Config(String::from(
            "approval request ttl_secs must be greater than zero",
        )));
    }
    let mut requests = read_requests(path)?;
    let id = format!("apr-{}-{}", now_unix, requests.len() + 1);
    let request = ApprovalRequest {
        id,
        stage: stage.to_owned(),
        kind,
        requested_by: requested_by.to_owned(),
        reason: reason.to_owned(),
        command: command.to_owned(),
        risk_badge: kind.risk_badge().to_owned(),
        created_at_unix: now_unix,
        expires_at_unix: now_unix.saturating_add(ttl_secs),
        status: ApprovalStatus::Pending,
        decided_by: None,
        decided_at_unix: None,
        decision_note: None,
    };
    requests.push(request.clone());
    write_requests(path, &requests)?;
    Ok(request)
}

fn effective_status(request: &ApprovalRequest, now_unix: u64) -> ApprovalStatus {
    if request.status == ApprovalStatus::Pending && now_unix >= request.expires_at_unix {
        ApprovalStatus::Expired
    } else {
        request.status
    }
}

pub fn list_requests(
    path: &Path,
    status_filter: Option<ApprovalStatus>,
    stage_filter: Option<&str>,
    now_unix: u64,
) -> Result<Vec<ApprovalRequest>> {
    let requests = read_requests(path)?;
    let stage_filter = stage_filter.map(str::trim);
    let mut listed = Vec::new();
    for mut request in requests {
        request.status = effective_status(&request, now_unix);
        if let Some(status) = status_filter {
            if request.status != status {
                continue;
            }
        }
        if let Some(stage) = stage_filter {
            if request.stage != stage {
                continue;
            }
        }
        listed.push(request);
    }
    Ok(listed)
}

/// Persist Pending -> Expired transitions for expired rows; returns how many changed.
pub fn expire_stale(path: &Path, now_unix: u64) -> Result<usize> {
    let mut requests = read_requests(path)?;
    let mut expired = 0usize;
    for request in &mut requests {
        if request.status == ApprovalStatus::Pending && now_unix >= request.expires_at_unix {
            request.status = ApprovalStatus::Expired;
            expired += 1;
        }
    }
    if expired > 0 {
        write_requests(path, &requests)?;
    }
    Ok(expired)
}

pub fn decide_request(
    path: &Path,
    id: &str,
    approve: bool,
    decided_by: &str,
    note: &str,
    now_unix: u64,
) -> Result<ApprovalRequest> {
    let mut requests = read_requests(path)?;
    let Some(index) = requests.iter().position(|request| request.id == id) else {
        return Err(Error::Config(format!("approval request {id} not found")));
    };
    let actor = decided_by.trim();
    if actor.is_empty() {
        return Err(Error::Config(String::from("decided_by must not be empty")));
    }
    let current = &requests[index];
    match current.status {
        ApprovalStatus::Approved | ApprovalStatus::Denied => {
            return Err(Error::Refused(vec![format!(
                "approval request {id} is already {}",
                current.status.as_str()
            )]));
        }
        ApprovalStatus::Expired => {
            return Err(Error::Refused(vec![format!(
                "approval request {id} is expired"
            )]));
        }
        ApprovalStatus::Pending => {}
    }
    if now_unix >= current.expires_at_unix {
        requests[index].status = ApprovalStatus::Expired;
        write_requests(path, &requests)?;
        return Err(Error::Refused(vec![format!(
            "approval request {id} is expired"
        )]));
    }
    if actor.eq_ignore_ascii_case(current.requested_by.trim()) {
        return Err(Error::Refused(vec![format!(
            "R21: requester {} cannot decide their own approval request {id}",
            current.requested_by
        )]));
    }
    let mut updated = current.clone();
    updated.status = if approve {
        ApprovalStatus::Approved
    } else {
        ApprovalStatus::Denied
    };
    updated.decided_by = Some(actor.to_owned());
    updated.decided_at_unix = Some(now_unix);
    updated.decision_note = Some(note.trim().to_owned());
    requests[index] = updated.clone();
    write_requests(path, &requests)?;
    Ok(updated)
}

/// Return the request only if a human approved it and it has not expired; otherwise refuse.
pub fn verify_executable(path: &Path, id: &str, now_unix: u64) -> Result<ApprovalRequest> {
    let requests = read_requests(path)?;
    let Some(request) = requests.into_iter().find(|request| request.id == id) else {
        return Err(Error::Refused(vec![format!(
            "approval request {id} not found"
        )]));
    };
    if request.status != ApprovalStatus::Approved {
        return Err(Error::Refused(vec![format!(
            "approval request {id} is not approved (status {})",
            request.status.as_str()
        )]));
    }
    if now_unix >= request.expires_at_unix {
        return Err(Error::Refused(vec![format!(
            "approval request {id} is expired"
        )]));
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "stage-approvals-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        root.join("approvals.json")
    }

    fn cleanup(path: &Path) {
        if let Some(parent) = path.parent() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test cleanup of the temporary directory is best-effort and has no error channel"
            )]
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn approvals_path_is_under_evidence_root() {
        let root = std::env::temp_dir().join(format!("stage-approvals-cfg-{}", std::process::id()));
        let cfg = Config {
            mac: crate::config::Mac {
                ssh_host: Some(String::from("macbook")),
                vnc_host: String::from("127.0.0.1"),
                vnc_port: 5900,
                console_user: String::from("alice"),
                lab_dir: String::from("dev/stage-lab"),
            },
            local: crate::config::Local::default(),
            stage: crate::config::Stage {
                name: String::from("glance"),
                account: String::from("glance-stage"),
                uid: 502,
                secret_file: String::from("~/.secret"),
                shared: String::from("/Users/Shared/glance-lab"),
                evidence: root.to_string_lossy().into_owned(),
                idle_down_minutes: None,
                helper_bin: None,
                viewerd_bin: None,
                panel_probe: None,
                golden_home_tag: None,
                profile_hash: None,
                prelogin_disable_labels: Vec::new(),
                viewer_grace_ms: None,
                install_layout: None,
            },
            shadow: crate::config::ShadowConfig::default(),
        };
        assert_eq!(approvals_path(&cfg), root.join("approvals.json"));
    }

    #[test]
    fn create_request_validates_fields_and_assigns_risk_badges_and_ids() {
        let path = temp_path("create");
        for (stage, by, reason, command, ttl) in [
            ("", "actor", "reason", "cmd", 60),
            ("stage", " ", "reason", "cmd", 60),
            ("stage", "actor", "  ", "cmd", 60),
            ("stage", "actor", "reason", "\t", 60),
            ("stage", "actor", "reason", "cmd", 0),
        ] {
            let error = create_request(
                &path,
                stage,
                ApprovalKind::TccGrant,
                by,
                reason,
                command,
                ttl,
                100,
            )
            .expect_err("invalid request must fail");
            assert!(matches!(error, Error::Config(_)), "{error:?}");
        }
        assert_eq!(
            list_requests(&path, None, None, 100).expect("empty"),
            vec![]
        );

        let tcc = create_request(
            &path,
            " glance-stage ",
            ApprovalKind::TccGrant,
            "agent-a",
            "Accessibility for gate",
            "tccutil grant",
            60,
            100,
        )
        .expect("tcc");
        assert_eq!(tcc.id, "apr-100-1");
        assert_eq!(tcc.stage, "glance-stage");
        assert_eq!(tcc.risk_badge, "privacy");
        assert_eq!(tcc.status, ApprovalStatus::Pending);
        assert_eq!(tcc.created_at_unix, 100);
        assert_eq!(tcc.expires_at_unix, 160);
        assert_eq!(tcc.decided_by, None);

        for (kind, badge) in [
            (ApprovalKind::AdminEscalation, "elevated"),
            (ApprovalKind::HelperAction, "elevated"),
            (ApprovalKind::GuiSetting, "session"),
            (ApprovalKind::LoginItem, "session"),
        ] {
            let request = create_request(
                &path,
                "glance-stage",
                kind,
                "agent-a",
                "reason",
                "command",
                60,
                101,
            )
            .expect("request");
            assert_eq!(request.risk_badge, badge, "{kind}");
        }

        let all = list_requests(&path, None, None, 101).expect("list");
        assert_eq!(all.len(), 5);
        let mut ids: Vec<&str> = all.iter().map(|request| request.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 5);

        let entries: Vec<String> = std::fs::read_dir(path.parent().expect("parent"))
            .expect("dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["approvals.json"], "no temp files remain");
        cleanup(&path);
    }

    #[test]
    fn list_requests_filters_and_classifies_expired_pending_rows() {
        let path = temp_path("list");
        create_request(
            &path,
            "stage-a",
            ApprovalKind::TccGrant,
            "agent-a",
            "r1",
            "c1",
            60,
            100,
        )
        .expect("r1");
        create_request(
            &path,
            "stage-b",
            ApprovalKind::GuiSetting,
            "agent-a",
            "r2",
            "c2",
            300,
            100,
        )
        .expect("r2");

        assert_eq!(
            list_requests(&path, Some(ApprovalStatus::Pending), None, 120)
                .expect("pending")
                .len(),
            2
        );
        let expired =
            list_requests(&path, Some(ApprovalStatus::Expired), None, 160).expect("expired view");
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].stage, "stage-a");
        assert_eq!(expired[0].status, ApprovalStatus::Expired);
        assert_eq!(
            list_requests(&path, Some(ApprovalStatus::Pending), None, 160)
                .expect("pending later")
                .len(),
            1
        );
        let by_stage = list_requests(&path, None, Some("stage-b"), 160).expect("stage filter");
        assert_eq!(by_stage.len(), 1);
        assert_eq!(by_stage[0].risk_badge, "session");

        // list_requests classifies in memory; expire_stale persists the transition once.
        let stored = read_requests(&path).expect("raw");
        assert_eq!(stored[0].status, ApprovalStatus::Pending);
        assert_eq!(expire_stale(&path, 160).expect("expire"), 1);
        let stored = read_requests(&path).expect("raw after");
        assert_eq!(stored[0].status, ApprovalStatus::Expired);
        assert_eq!(expire_stale(&path, 160).expect("expire again"), 0);
        cleanup(&path);
    }

    #[test]
    fn decide_request_refuses_self_approval_case_insensitively_and_double_decisions() {
        let path = temp_path("decide");
        let request = create_request(
            &path,
            "stage-a",
            ApprovalKind::AdminEscalation,
            "Agent-One",
            "need admin",
            "dscl . create",
            300,
            100,
        )
        .expect("request");

        let error = decide_request(&path, &request.id, true, "  agent-one  ", "self", 110)
            .expect_err("self approval");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        assert_eq!(
            read_requests(&path).expect("stored")[0].status,
            ApprovalStatus::Pending
        );

        let approved = decide_request(&path, &request.id, true, " owner ", "looks ok", 120)
            .expect("human approve");
        assert_eq!(approved.status, ApprovalStatus::Approved);
        assert_eq!(approved.decided_by.as_deref(), Some("owner"));
        assert_eq!(approved.decided_at_unix, Some(120));
        assert_eq!(approved.decision_note.as_deref(), Some("looks ok"));

        for approve in [true, false] {
            let error = decide_request(&path, &request.id, approve, "owner2", "again", 130)
                .expect_err("already decided");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");
        }

        let denied_request = create_request(
            &path,
            "stage-a",
            ApprovalKind::LoginItem,
            "agent-a",
            "login item",
            "launchctl",
            300,
            100,
        )
        .expect("second");
        let denied =
            decide_request(&path, &denied_request.id, false, "owner", "no", 140).expect("deny");
        assert_eq!(denied.status, ApprovalStatus::Denied);
        assert_eq!(denied.decided_by.as_deref(), Some("owner"));
        assert_eq!(denied.decision_note.as_deref(), Some("no"));
        assert!(decide_request(&path, &denied_request.id, true, "owner", "flip", 150).is_err());
        assert!(decide_request(&path, "missing-id", true, "owner", "", 150).is_err());
        assert!(decide_request(&path, &denied_request.id, true, "  ", "", 150).is_err());
        cleanup(&path);
    }

    #[test]
    fn decide_request_persists_expiry_and_refuses_with_guards() {
        let path = temp_path("expiry");
        let request = create_request(
            &path,
            "stage-a",
            ApprovalKind::TccGrant,
            "agent-a",
            "grant",
            "tccutil",
            10,
            100,
        )
        .expect("request");
        let error = decide_request(&path, &request.id, true, "owner", "late", 110)
            .expect_err("expired decision");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let stored = read_requests(&path).expect("stored");
        assert_eq!(stored[0].status, ApprovalStatus::Expired);
        let error = decide_request(&path, &request.id, false, "owner", "late deny", 111)
            .expect_err("stored expired decision");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        cleanup(&path);
    }

    #[test]
    fn verify_executable_only_accepts_approved_unexpired_requests() {
        let path = temp_path("verify");
        let request = create_request(
            &path,
            "stage-a",
            ApprovalKind::HelperAction,
            "agent-a",
            "run helper",
            "/usr/local/bin/stage-helper op",
            100,
            100,
        )
        .expect("request");
        let error = verify_executable(&path, &request.id, 120).expect_err("pending");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");

        decide_request(&path, &request.id, true, "owner", "ok", 120).expect("approve");
        let verified = verify_executable(&path, &request.id, 120).expect("approved");
        assert_eq!(verified.id, request.id);
        assert_eq!(verified.risk_badge, "elevated");
        let error = verify_executable(&path, &request.id, 200).expect_err("expired approved");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let error = verify_executable(&path, "missing", 120).expect_err("missing");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");

        let denied_request = create_request(
            &path,
            "stage-a",
            ApprovalKind::GuiSetting,
            "agent-a",
            "setting",
            "defaults",
            100,
            100,
        )
        .expect("second");
        decide_request(&path, &denied_request.id, false, "owner", "no", 120).expect("deny");
        let error = verify_executable(&path, &denied_request.id, 120).expect_err("denied");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        cleanup(&path);
    }

    #[test]
    fn malformed_queue_file_is_a_config_error() {
        let path = temp_path("malformed");
        std::fs::write(&path, "not json").expect("write");
        let error = list_requests(&path, None, None, 1).expect_err("malformed");
        assert!(matches!(error, Error::Config(_)), "{error:?}");
        cleanup(&path);
    }
}
