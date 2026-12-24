//! Typed Unix-socket JSON-lines RPC client for `staged` and the future Rune GUI `stage-app`.
//! One request line per connection, one JSON reply line, mirroring the daemon socket protocol.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use stage_core::apply::ApplyPlan;
use stage_core::approvals::{ApprovalKind, ApprovalRequest, ApprovalStatus};
use stage_core::events::{EventCategory, StageEvent};
use stage_core::evidence::{EvidenceKind, EvidenceSummary};
use stage_core::helper::HelperPlan;
use stage_core::lease::{Lease, LeaseState};
use stage_core::profile::{CatalogEntry, ProfileValidation, StageProfile};
use stage_core::registry::{StageLifecycleState, StageRecord};
use stage_core::{Error, Result};

pub const PROTOCOL_VERSION: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonHello {
    pub protocol_version: u64,
    pub stage: String,
    pub ops: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonStatus {
    #[serde(default)]
    pub want_up: bool,
    #[serde(default)]
    pub reconnects: u64,
    #[serde(default)]
    pub connected_now: bool,
    #[serde(default)]
    pub idle_s: u64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePlanResponse {
    pub apply_plan: ApplyPlan,
    #[serde(default)]
    pub helper_plans: Option<Vec<HelperPlan>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonLeaseStatus {
    #[serde(default)]
    pub held: bool,
    #[serde(default)]
    pub state: Option<LeaseState>,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub lease: Option<Lease>,
}

#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket_path: PathBuf,
    timeout: Duration,
}

fn map_io(context: &str, error: std::io::Error) -> Error {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            Error::Timeout(format!("{context}: {error}"))
        }
        _ => Error::Command(format!("{context}: {error}")),
    }
}

fn ensure_ok(value: &Value) -> Result<()> {
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(())
    } else {
        let message = value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        if value.get("error_code").and_then(Value::as_str) == Some("refused") {
            Err(Error::Refused(vec![format!("daemon: {message}")]))
        } else {
            Err(Error::Command(format!("daemon: {message}")))
        }
    }
}

fn parse_field<T: DeserializeOwned>(value: &Value, field: &str) -> Result<T> {
    let raw = value
        .get(field)
        .cloned()
        .ok_or_else(|| Error::Config(format!("daemon response missing '{field}'")))?;
    serde_json::from_value(raw)
        .map_err(|error| Error::Config(format!("daemon response '{field}': {error}")))
}

fn field_typed<T: DeserializeOwned>(value: &Value, field: &str) -> Result<T> {
    ensure_ok(value)?;
    parse_field(value, field)
}

impl DaemonClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        DaemonClient {
            socket_path: socket_path.into(),
            timeout: Duration::from_secs(30),
        }
    }

    pub fn with_timeout(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        DaemonClient {
            socket_path: socket_path.into(),
            timeout,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Send one JSON request line over a fresh Unix socket connection and return the raw reply
    /// JSON (including `ok:false` if the daemon reported an error). Transport, timeout and JSON
    /// parse failures return `Err`.
    pub fn call_raw<P: AsRef<Path>>(
        socket_path: P,
        req_json: &Value,
        timeout: Duration,
    ) -> Result<Value> {
        let path = socket_path.as_ref();
        let mut stream = UnixStream::connect(path).map_err(|error| {
            Error::Command(format!(
                "daemon not reachable at {}: {error}",
                path.display()
            ))
        })?;
        let expected_uid = crate::unix::current_uid().map_err(|error| {
            Error::Config(format!("{}: {}", error.code.as_str(), error.message))
        })?;
        crate::unix::verify_peer_uid(&stream, expected_uid, path).map_err(|error| {
            Error::Config(format!("{}: {}", error.code.as_str(), error.message))
        })?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|error| map_io("daemon set_read_timeout", error))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|error| map_io("daemon set_write_timeout", error))?;
        let line = serde_json::to_string(req_json)
            .map_err(|error| Error::Config(format!("daemon request json: {error}")))?;
        stream
            .write_all(format!("{line}\n").as_bytes())
            .map_err(|error| map_io("daemon write", error))?;
        stream
            .flush()
            .map_err(|error| map_io("daemon flush", error))?;
        let mut reply = String::new();
        BufReader::new(stream)
            .read_line(&mut reply)
            .map_err(|error| map_io("daemon read", error))?;
        if reply.trim().is_empty() {
            return Err(Error::Command(String::from(
                "daemon closed the connection without a reply",
            )));
        }
        serde_json::from_str(reply.trim())
            .map_err(|error| Error::Config(format!("daemon reply json: {error}")))
    }

    fn call(&self, req: &Value) -> Result<Value> {
        Self::call_raw(&self.socket_path, req, self.timeout)
    }

    fn typed_field<T: DeserializeOwned>(&self, req: &Value, field: &str) -> Result<T> {
        let reply = self.call(req)?;
        field_typed(&reply, field)
    }

    pub fn hello(&self) -> Result<DaemonHello> {
        let reply = self.call(&json!({"op": "hello"}))?;
        ensure_ok(&reply)?;
        serde_json::from_value(reply)
            .map_err(|error| Error::Config(format!("daemon hello: {error}")))
    }

    pub fn status(&self) -> Result<DaemonStatus> {
        let reply = self.call(&json!({"op": "status"}))?;
        ensure_ok(&reply)?;
        serde_json::from_value(reply)
            .map_err(|error| Error::Config(format!("daemon status: {error}")))
    }

    pub fn profiles_catalog(&self) -> Result<Vec<CatalogEntry>> {
        self.typed_field(&json!({"op": "profiles.catalog"}), "catalog")
    }

    pub fn validate_profile(&self, profile: &StageProfile) -> Result<ProfileValidation> {
        self.typed_field(
            &json!({"op": "profiles.validate", "profile": profile}),
            "validation",
        )
    }

    pub fn plan_profile(
        &self,
        profile: &StageProfile,
        uid: u32,
        account: Option<&str>,
        full_name: Option<&str>,
        approval_id: Option<&str>,
    ) -> Result<ProfilePlanResponse> {
        let mut req = Map::new();
        req.insert(
            String::from("op"),
            Value::String(String::from("profiles.plan")),
        );
        req.insert(
            String::from("profile"),
            serde_json::to_value(profile)
                .map_err(|error| Error::Config(format!("profile request json: {error}")))?,
        );
        req.insert(String::from("uid"), json!(uid));
        if let Some(account) = account {
            req.insert(String::from("account"), Value::String(account.to_owned()));
        }
        if let Some(full_name) = full_name {
            req.insert(
                String::from("full_name"),
                Value::String(full_name.to_owned()),
            );
        }
        if let Some(approval_id) = approval_id {
            req.insert(
                String::from("approval_id"),
                Value::String(approval_id.to_owned()),
            );
        }
        let reply = self.call(&Value::Object(req))?;
        ensure_ok(&reply)?;
        serde_json::from_value(reply)
            .map_err(|error| Error::Config(format!("daemon profiles.plan: {error}")))
    }

    pub fn leases_status(&self) -> Result<DaemonLeaseStatus> {
        let reply = self.call(&json!({"op": "leases.status"}))?;
        ensure_ok(&reply)?;
        serde_json::from_value(reply)
            .map_err(|error| Error::Config(format!("daemon leases.status: {error}")))
    }

    pub fn lease_acquire(
        &self,
        owner: &str,
        reason: &str,
        ttl_mins: u64,
        force: bool,
    ) -> Result<Lease> {
        let reply = self.call(&json!({
            "op": "leases.acquire",
            "owner": owner,
            "reason": reason,
            "ttl_mins": ttl_mins,
            "force": force,
        }))?;
        ensure_ok(&reply)?;
        parse_field(&reply, "lease")
    }

    pub fn lease_release(&self, owner: &str, force: bool) -> Result<()> {
        let reply = self.call(&json!({
            "op": "leases.release",
            "owner": owner,
            "force": force,
        }))?;
        ensure_ok(&reply)?;
        if reply.get("released").and_then(Value::as_bool) == Some(true) {
            Ok(())
        } else {
            Err(Error::Config(String::from(
                "daemon leases.release did not report released=true",
            )))
        }
    }

    pub fn stages_list(&self, include_destroyed: bool) -> Result<Vec<StageRecord>> {
        self.typed_field(
            &json!({"op": "stages.list", "include_destroyed": include_destroyed}),
            "stages",
        )
    }

    pub fn stage_create(
        &self,
        profile: &StageProfile,
        account: &str,
        uid: u32,
    ) -> Result<StageRecord> {
        let reply = self.call(&json!({
            "op": "stages.create",
            "profile": profile,
            "account": account,
            "uid": uid,
        }))?;
        ensure_ok(&reply)?;
        parse_field(&reply, "stage")
    }

    pub fn stage_clone(
        &self,
        source: &str,
        name: &str,
        account: &str,
        uid: u32,
    ) -> Result<StageRecord> {
        let reply = self.call(&json!({
            "op": "stages.clone",
            "source": source,
            "name": name,
            "account": account,
            "uid": uid,
        }))?;
        ensure_ok(&reply)?;
        parse_field(&reply, "stage")
    }

    pub fn stage_transition(
        &self,
        name: &str,
        target: StageLifecycleState,
        reason: &str,
    ) -> Result<StageRecord> {
        let reply = self.call(&json!({
            "op": "stages.transition",
            "name": name,
            "to": target.as_str(),
            "reason": reason,
        }))?;
        ensure_ok(&reply)?;
        parse_field(&reply, "stage")
    }

    pub fn approval_request(
        &self,
        stage: &str,
        kind: ApprovalKind,
        by: &str,
        reason: &str,
        command: &str,
        ttl_mins: u64,
    ) -> Result<ApprovalRequest> {
        let reply = self.call(&json!({
            "op": "approvals.request",
            "stage": stage,
            "kind": kind.as_str(),
            "by": by,
            "reason": reason,
            "command": command,
            "ttl_mins": ttl_mins,
        }))?;
        ensure_ok(&reply)?;
        parse_field(&reply, "request")
    }

    pub fn approval_decide(
        &self,
        id: &str,
        approve: bool,
        by: &str,
        note: &str,
    ) -> Result<ApprovalRequest> {
        let op = if approve {
            "approvals.approve"
        } else {
            "approvals.deny"
        };
        let reply = self.call(&json!({
            "op": op,
            "id": id,
            "by": by,
            "note": note,
        }))?;
        ensure_ok(&reply)?;
        parse_field(&reply, "request")
    }

    pub fn approval_expire(&self) -> Result<usize> {
        let reply = self.call(&json!({"op": "approvals.expire"}))?;
        ensure_ok(&reply)?;
        let expired = reply
            .get("expired")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                Error::Config(String::from("daemon approvals.expire missing expired"))
            })?;
        usize::try_from(expired)
            .map_err(|_| Error::Config(String::from("daemon expired count out of range")))
    }

    pub fn approvals_list(
        &self,
        status: Option<ApprovalStatus>,
        stage: Option<&str>,
    ) -> Result<Vec<ApprovalRequest>> {
        let mut req = Map::new();
        req.insert(
            String::from("op"),
            Value::String(String::from("approvals.list")),
        );
        if let Some(status) = status {
            req.insert(
                String::from("status"),
                Value::String(status.as_str().to_owned()),
            );
        }
        if let Some(stage) = stage {
            req.insert(String::from("stage"), Value::String(stage.to_owned()));
        }
        self.typed_field(&Value::Object(req), "requests")
    }

    pub fn evidence_list(
        &self,
        kind: Option<EvidenceKind>,
        limit: Option<usize>,
    ) -> Result<Vec<EvidenceSummary>> {
        let mut req = Map::new();
        req.insert(
            String::from("op"),
            Value::String(String::from("evidence.list")),
        );
        if let Some(kind) = kind {
            req.insert(
                String::from("kind"),
                Value::String(kind.as_str().to_owned()),
            );
        }
        if let Some(limit) = limit {
            req.insert(String::from("limit"), json!(limit as u64));
        }
        self.typed_field(&Value::Object(req), "evidence")
    }

    pub fn events_list(
        &self,
        since: Option<u64>,
        category: Option<EventCategory>,
        stage: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<StageEvent>> {
        let mut req = Map::new();
        req.insert(
            String::from("op"),
            Value::String(String::from("events.list")),
        );
        if let Some(since) = since {
            req.insert(String::from("since"), json!(since));
        }
        if let Some(category) = category {
            req.insert(
                String::from("category"),
                Value::String(category.as_str().to_owned()),
            );
        }
        if let Some(stage) = stage {
            req.insert(String::from("stage"), Value::String(stage.to_owned()));
        }
        if let Some(limit) = limit {
            req.insert(String::from("limit"), json!(limit as u64));
        }
        self.typed_field(&Value::Object(req), "events")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stage_core::profile::builtin_catalog;
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn short_temp_root(prefix: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir();
        let base = if base.as_os_str().as_encoded_bytes().len() > 16 {
            std::path::PathBuf::from("/tmp")
        } else {
            base
        };
        let root = base.join(format!("{prefix}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&root).expect("temp dir");
        root
    }

    #[test]
    fn daemon_client_round_trips_typed_calls_over_a_real_unix_socket() {
        let root = short_temp_root("rpc");
        let socket = root.join("daemon.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let seen: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_server = Arc::clone(&seen);

        let calls = 10usize;
        let server = thread::spawn(move || {
            for _ in 0..calls {
                let (stream, _) = listener.accept().expect("accept");
                let mut line = String::new();
                BufReader::new(stream.try_clone().expect("clone"))
                    .read_line(&mut line)
                    .expect("read");
                let req: Value = serde_json::from_str(line.trim()).expect("request json");
                seen_server.lock().expect("lock").push(req.clone());
                let reply = match req["op"].as_str().unwrap_or("") {
                    "hello" => json!({
                        "ok": true,
                        "protocol_version": 1,
                        "stage": "glance",
                        "ops": ["hello", "status", "profiles.catalog", "leases.status",
                                "stages.list", "approvals.list", "evidence.list", "events.list"]
                    }),
                    "status" => json!({
                        "ok": true,
                        "want_up": false,
                        "reconnects": 2,
                        "connected_now": false,
                        "idle_s": 7,
                        "connected": false
                    }),
                    "profiles.catalog" => {
                        let mut catalog = builtin_catalog();
                        catalog.truncate(1);
                        json!({"ok": true, "catalog": catalog})
                    }
                    "leases.status" => json!({
                        "ok": true,
                        "held": true,
                        "state": "active",
                        "path": "/tmp/mac.lease.json",
                        "lease": {
                            "owner": "stage",
                            "reason": "rpc test",
                            "acquired_at_unix": 1,
                            "expires_at_unix": 999
                        }
                    }),
                    "stages.list" => json!({"ok": true, "stages": []}),
                    "approvals.list" => json!({
                        "ok": true,
                        "requests": [{
                            "id": "apr-1",
                            "stage": "glance",
                            "kind": "tcc_grant",
                            "requested_by": "agent-a",
                            "reason": "test",
                            "command": "cmd",
                            "risk_badge": "privacy",
                            "created_at_unix": 1,
                            "expires_at_unix": 1000,
                            "status": "pending",
                            "decided_by": null,
                            "decided_at_unix": null,
                            "decision_note": null
                        }]
                    }),
                    "evidence.list" => json!({
                        "ok": true,
                        "evidence": [{
                            "id": "20261219-100000-a",
                            "kind": "twin",
                            "path": "/tmp/evidence/runs/20261219-100000-a/verdict.json",
                            "stamp": "20261219-100000",
                            "rc": 0,
                            "console_verdict": "clean",
                            "overall": null
                        }]
                    }),
                    "events.list" => json!({
                        "ok": true,
                        "events": [{
                            "seq": 3,
                            "ts_unix": 100,
                            "category": "stage",
                            "stage": "glance",
                            "action": "create",
                            "actor": null,
                            "ok": true,
                            "detail": {"n": 3}
                        }]
                    }),
                    "fail" => json!({"ok": false, "error": "boom"}),
                    other => json!({"ok": false, "error": format!("unknown op {other}")}),
                };
                let mut stream = stream;
                stream
                    .write_all(
                        format!("{}\n", serde_json::to_string(&reply).expect("reply")).as_bytes(),
                    )
                    .expect("write");
            }
        });

        let client = DaemonClient::with_timeout(&socket, Duration::from_secs(5));
        let hello = client.hello().expect("hello");
        assert_eq!(hello.protocol_version, PROTOCOL_VERSION);
        assert_eq!(hello.stage, "glance");
        assert!(hello.ops.contains(&String::from("events.list")));

        let status = client.status().expect("status");
        assert!(!status.want_up);
        assert_eq!(status.reconnects, 2);
        assert_eq!(status.idle_s, 7);
        assert_eq!(status.extra.get("connected"), Some(&json!(false)));

        let catalog = client.profiles_catalog().expect("catalog");
        assert_eq!(catalog.len(), 1);
        assert_eq!(catalog[0].id, "now_playing");

        let lease = client.leases_status().expect("lease");
        assert!(lease.held);
        assert_eq!(lease.state, Some(LeaseState::Active));
        assert_eq!(
            lease.lease.as_ref().map(|lease| lease.owner.as_str()),
            Some("stage")
        );

        assert!(client.stages_list(false).expect("stages").is_empty());
        assert!(client.stages_list(true).expect("stages all").is_empty());

        let approvals = client
            .approvals_list(Some(ApprovalStatus::Pending), Some("glance"))
            .expect("approvals");
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].id, "apr-1");
        assert_eq!(
            approvals[0].kind,
            stage_core::approvals::ApprovalKind::TccGrant
        );

        let evidence = client
            .evidence_list(Some(EvidenceKind::Twin), Some(5))
            .expect("evidence");
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].id, "20261219-100000-a");

        let events = client
            .events_list(
                Some(2),
                Some(EventCategory::Stage),
                Some("glance"),
                Some(10),
            )
            .expect("events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].seq, 3);
        assert_eq!(events[0].detail, json!({"n": 3}));

        let raw_err =
            DaemonClient::call_raw(&socket, &json!({"op": "fail"}), Duration::from_secs(5))
                .expect("raw reply");
        assert_eq!(raw_err["ok"], false);
        assert_eq!(raw_err["error"], "boom");

        server.join().expect("server thread");
        let seen = seen.lock().expect("seen lock");
        assert_eq!(seen.len(), calls);
        assert_eq!(seen[0]["op"], "hello");
        assert_eq!(
            seen[4],
            json!({"op": "stages.list", "include_destroyed": false})
        );
        assert_eq!(
            seen[5],
            json!({"op": "stages.list", "include_destroyed": true})
        );
        assert_eq!(
            seen[6],
            json!({"op": "approvals.list", "status": "pending", "stage": "glance"})
        );
        assert_eq!(
            seen[7],
            json!({"op": "evidence.list", "kind": "twin", "limit": 5})
        );
        assert_eq!(
            seen[8],
            json!({
                "op": "events.list",
                "since": 2,
                "category": "stage",
                "stage": "glance",
                "limit": 10
            })
        );
        assert_eq!(seen[9], json!({"op": "fail"}));

        let missing = root.join("missing.sock");
        assert!(
            DaemonClient::call_raw(&missing, &json!({"op": "hello"}), Duration::from_secs(1))
                .is_err()
        );
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn daemon_client_maps_refused_error_code_to_error_refused() {
        let root = short_temp_root("rpc-refused");
        let socket = root.join("daemon.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut line = String::new();
            BufReader::new(stream.try_clone().expect("clone"))
                .read_line(&mut line)
                .expect("read");
            let reply = json!({
                "ok": false,
                "error": "guard refused: uid 501 is below 502",
                "error_code": "refused"
            });
            stream
                .write_all(format!("{}\n", serde_json::to_string(&reply).expect("json")).as_bytes())
                .expect("write");
        });
        let client = DaemonClient::with_timeout(&socket, Duration::from_secs(5));
        let error = client
            .approval_decide("apr-missing", true, "owner", "no")
            .expect_err("refused RPC");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        assert!(error.to_string().contains("uid 501"));
        server.join().expect("server");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }
}
