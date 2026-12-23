//! Viewer daemon: serves screenshots/input to the stage over a unix socket through ONE Screen
//! Sharing connection, held for as long as the stage is up (want_up). A dropped viewer leaves the
//! stage session's display unpresented until a re-login (SPEC facts 4 and 24); the Mac can sleep
//! again once the gate flow takes the stage down (fact 21). "want up" is persisted so a daemon
//! restart does not log a stopped stage back in.

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use stage_core::apply::{compile_apply_plan, compile_provision_plan};
use stage_core::approvals::{
    approvals_path, create_request, decide_request, expire_stale, list_requests, ApprovalKind,
    ApprovalRequest, ApprovalStatus,
};
use stage_core::config::expand;
use stage_core::events::{append_event, events_path, read_events, EventCategory};
use stage_core::evidence::{list_evidence, EvidenceKind};
use stage_core::lease::{
    acquire as lease_acquire, lease_path, release as lease_release, status as lease_status,
    LeaseState,
};
use stage_core::profile::{builtin_catalog, validate_profile, StageProfile};
use stage_core::registry::{
    clone_stage, list_stages, register_stage, registry_path, transition_stage, StageLifecycleState,
};
use stage_core::Config;
use stage_rfb::{Credentials, Viewer};

use crate::{listener, ordering, set_state, shared, Shared};

fn want_file(cfg: &Config) -> PathBuf {
    expand(&format!("~/.local/state/stage/{}.want", cfg.stage.name))
}

fn persist_want(cfg: &Config, up: bool) -> Result<()> {
    persist_want_at(&want_file(cfg), up)
}

fn persist_want_at(path: &Path, up: bool) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).with_context(|| format!("create want dir {}", d.display()))?;
    }
    std::fs::write(path, if up { "up\n" } else { "down\n" })
        .with_context(|| format!("write want file {}", path.display()))?;
    Ok(())
}

fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn log(msg: &str) {
    eprintln!("{} stage-daemon: {msg}", chrono_like());
}

fn chrono_like() -> String {
    stage_core::stamp()
}

const BLACK: f64 = 0.002;

fn touch(sh: &Shared) {
    if let Ok(mut t) = sh.last_use.lock() {
        *t = Instant::now();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn viewer_alive(sh: &Shared) -> bool {
    lock(&sh.viewer)
        .as_ref()
        .map(|v| v.is_alive())
        .unwrap_or(false)
}

/// Connect if needed (creates the stage session when it is logged out).
fn ensure_connected(cfg: &Config, sh: &Shared) -> Result<()> {
    touch(sh);
    if viewer_alive(sh) {
        return Ok(());
    }
    if lock(&sh.viewer).take().is_some() {
        sh.reconnects.fetch_add(1, ordering());
    }
    connect(cfg, sh)?;
    set_state(sh, "connected", json!(true));
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "production daemon retry and wait polling backoff"
)]
fn connect(cfg: &Config, sh: &Shared) -> Result<()> {
    let creds = Credentials {
        user: cfg.stage.account.clone(),
        password: cfg.password()?,
    };
    let v = Viewer::connect(
        &cfg.mac.vnc_host,
        cfg.mac.vnc_port,
        &creds,
        Duration::from_secs(20),
    )
    .map_err(|e| anyhow!("connect: {e}"))?;
    let (w, h) = v.size();
    set_state(sh, "size", json!([w, h]));
    set_state(sh, "connected_since", json!(epoch()));
    // Give a freshly created session time to draw, then verify capture works.
    let mut nonblack = 0.0;
    for _ in 0..4 {
        if let Ok(f) = v.capture(Duration::from_secs(10)) {
            nonblack = f.nonblack_fraction();
            if nonblack >= BLACK {
                break;
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    set_state(sh, "capture_ok", json!(nonblack >= BLACK));
    set_state(sh, "last_nonblack", json!(nonblack));
    *lock(&sh.viewer) = Some(v);
    log(&format!(
        "connected {w}x{h}, capture nonblack={nonblack:.3}"
    ));
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "production daemon retry and wait polling backoff"
)]
fn supervisor(cfg: Config, sh: Arc<Shared>) {
    // The viewer stays connected for as long as the stage is up. A dropped viewer leaves the stage
    // session's display unpresented: visible-tier apps then behave as if nothing were visible, a
    // reconnect captures only black, and only a re-login revives it (SPEC facts 4 and 24). The
    // Mac can sleep again once the gate flow takes the stage down (SPEC fact 21).
    let mut last_keepalive = Instant::now();
    let mut last_idle_check = Instant::now();
    let mut backoff = 1u64;
    let mut next_try = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let want = sh.want_up.load(ordering());
        let alive = viewer_alive(&sh);
        if want && !alive && Instant::now() >= next_try {
            if lock(&sh.viewer).take().is_some() {
                sh.reconnects.fetch_add(1, ordering());
                log("viewer connection lost; reconnecting (captures may be black until a reset)");
            }
            match connect(&cfg, &sh) {
                Ok(()) => {
                    set_state(&sh, "connected", json!(true));
                    backoff = 1;
                }
                Err(e) => {
                    log(&format!("reconnect failed: {e:#}"));
                    backoff = (backoff * 2).min(60);
                    next_try = Instant::now() + Duration::from_secs(backoff);
                }
            }
        } else if !want && alive {
            if let Some(v) = lock(&sh.viewer).take() {
                v.close();
            }
            set_state(&sh, "connected", json!(false));
            log("disconnected (stage wanted down)");
        } else if alive && last_keepalive.elapsed() >= Duration::from_secs(3) {
            if let Some(v) = lock(&sh.viewer).as_ref() {
                if let Err(error) = v.keepalive() {
                    log(&format!("keepalive failed: {error}"));
                }
            }
            last_keepalive = Instant::now();
        }
        // Opt-in only (`idle_down_minutes` in stage.toml; unset = never): log the stage out after
        // that long with no request and no job. The gate flow owns up/down otherwise.
        let idle_down = cfg
            .stage
            .idle_down_minutes
            .filter(|_| want && last_idle_check.elapsed() >= Duration::from_secs(60));
        if let Some(minutes) = idle_down {
            last_idle_check = Instant::now();
            match crate::running_jobs(&cfg) {
                Ok(jobs) if !jobs.is_empty() => touch(&sh),
                Ok(_) => {
                    let idle = sh.last_use.lock().map(|t| t.elapsed()).unwrap_or_default();
                    if idle >= Duration::from_secs(minutes * 60) {
                        log(&format!("idle {} min with no job (idle_down_minutes={minutes}): logging the stage out", idle.as_secs() / 60));
                        match crate::cmd_down(&cfg, false) {
                            Ok(_) => log("idle auto-down done"),
                            Err(e) => log(&format!("idle auto-down failed: {e:#}")),
                        }
                    }
                }
                Err(e) => log(&format!("idle check: {e:#}")),
            }
        }
    }
}

fn u16_of(v: &Value, k: &str) -> Result<u16> {
    v[k].as_u64()
        .and_then(|x| u16::try_from(x).ok())
        .ok_or_else(|| anyhow!("missing/invalid {k}"))
}

const PROTOCOL_VERSION: u64 = 1;
const DAEMON_OPS: &[&str] = &[
    "hello",
    "status",
    "connect",
    "release",
    "disconnect",
    "shot",
    "click",
    "move",
    "drag",
    "type",
    "key",
    "combo",
    "unlock",
    "profiles.catalog",
    "profiles.validate",
    "profiles.plan",
    "leases.status",
    "leases.acquire",
    "leases.release",
    "stages.list",
    "stages.create",
    "stages.clone",
    "stages.transition",
    "approvals.list",
    "approvals.request",
    "approvals.approve",
    "approvals.deny",
    "approvals.expire",
    "evidence.list",
    "events.list",
];

fn req_str<'a>(req: &'a Value, field: &str) -> Result<&'a str> {
    req.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing/invalid {field}"))
}

fn req_uid(req: &Value) -> Result<u32> {
    let raw = req
        .get("uid")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("missing/invalid uid"))?;
    u32::try_from(raw).map_err(|_| anyhow!("uid out of range"))
}

fn parse_profile(req: &Value) -> Result<StageProfile> {
    let raw = req
        .get("profile")
        .cloned()
        .ok_or_else(|| anyhow!("missing profile"))?;
    serde_json::from_value(raw).map_err(|error| anyhow!("invalid profile: {error}"))
}

fn load_approval_request(cfg: &Config, id: &str, now_unix: u64) -> Result<ApprovalRequest> {
    let requests = list_requests(&approvals_path(cfg), None, None, now_unix)?;
    match requests.into_iter().find(|request| request.id == id) {
        Some(request) => Ok(request),
        None => {
            Err(stage_core::Error::Refused(vec![format!("approval request {id} not found")]).into())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_event(
    cfg: &Config,
    category: EventCategory,
    stage: Option<&str>,
    action: &str,
    actor: Option<&str>,
    detail: Value,
    now_unix: u64,
) -> Result<()> {
    append_event(
        &events_path(cfg),
        category,
        stage,
        action,
        actor,
        true,
        detail,
        now_unix,
    )?;
    Ok(())
}

fn error_reply(error: anyhow::Error) -> Value {
    let refused = matches!(
        error.downcast_ref::<stage_core::Error>(),
        Some(stage_core::Error::Refused(_))
    );
    json!({
        "ok": false,
        "error": format!("{error:#}"),
        "error_code": if refused { "refused" } else { "error" },
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "production daemon retry and wait polling backoff"
)]
fn handle(cfg: &Config, sh: &Shared, req: &Value) -> Result<Value> {
    let op = req["op"].as_str().unwrap_or("");
    match op {
        "hello" => Ok(json!({
            "ok": true,
            "protocol_version": PROTOCOL_VERSION,
            "stage": cfg.stage.name,
            "ops": DAEMON_OPS,
        })),
        "profiles.catalog" => Ok(json!({
            "ok": true,
            "catalog": builtin_catalog(),
        })),
        "leases.status" => {
            let path = lease_path(cfg);
            let current = lease_status(&path, epoch())?;
            Ok(match current {
                None => json!({
                    "ok": true,
                    "held": false,
                    "state": null,
                    "path": path,
                    "lease": null,
                }),
                Some((lease, state)) => json!({
                    "ok": true,
                    "held": state == LeaseState::Active,
                    "state": state,
                    "path": path,
                    "lease": lease,
                }),
            })
        }
        "stages.list" => {
            let include_destroyed = req["include_destroyed"].as_bool().unwrap_or(false);
            let stages = list_stages(&registry_path(cfg), include_destroyed)?;
            Ok(json!({"ok": true, "stages": stages}))
        }
        "approvals.list" => {
            let status_filter = match req["status"].as_str() {
                None | Some("all") => None,
                Some(value) => Some(
                    value
                        .parse::<ApprovalStatus>()
                        .map_err(|error| anyhow!(error))?,
                ),
            };
            let requests = list_requests(
                &approvals_path(cfg),
                status_filter,
                req["stage"].as_str(),
                epoch(),
            )?;
            Ok(json!({"ok": true, "requests": requests}))
        }
        "evidence.list" => {
            let kind_filter = match req["kind"].as_str() {
                None | Some("all") => None,
                Some(value) => Some(
                    value
                        .parse::<EvidenceKind>()
                        .map_err(|error| anyhow!(error))?,
                ),
            };
            let limit = req["limit"].as_u64().map(|value| value as usize);
            let evidence = list_evidence(cfg, kind_filter, limit)?;
            Ok(json!({"ok": true, "evidence": evidence}))
        }
        "events.list" => {
            let since = req["since"].as_u64();
            let category_filter = match req["category"].as_str() {
                None => None,
                Some(value) => Some(
                    value
                        .parse::<EventCategory>()
                        .map_err(|error| anyhow!(error))?,
                ),
            };
            let limit = req["limit"].as_u64().map(|value| value as usize);
            let events = read_events(
                &events_path(cfg),
                since,
                category_filter,
                req["stage"].as_str(),
                limit,
            )?;
            Ok(json!({"ok": true, "events": events}))
        }
        "profiles.validate" => {
            let profile = parse_profile(req)?;
            let validation = validate_profile(&profile);
            Ok(json!({"ok": true, "validation": validation}))
        }
        "profiles.plan" => {
            let profile = parse_profile(req)?;
            let uid = req_uid(req)?;
            let now_unix = epoch();
            if let Some(account) = req["account"].as_str() {
                let approval = match req["approval_id"].as_str() {
                    Some(id) => Some(load_approval_request(cfg, id, now_unix)?),
                    None => None,
                };
                let full_name = req["full_name"].as_str().unwrap_or("");
                let provision = compile_provision_plan(
                    &profile,
                    account,
                    uid,
                    full_name,
                    approval.as_ref(),
                    now_unix,
                )?;
                Ok(json!({
                    "ok": true,
                    "apply_plan": provision.apply_plan,
                    "helper_plans": provision.helper_plans,
                }))
            } else {
                let plan = compile_apply_plan(&profile, uid)?;
                Ok(json!({"ok": true, "apply_plan": plan}))
            }
        }
        "leases.acquire" => {
            let owner = req_str(req, "owner")?;
            let reason = req_str(req, "reason")?;
            let ttl_mins = req["ttl_mins"].as_u64().unwrap_or(90);
            let force = req["force"].as_bool().unwrap_or(false);
            let now_unix = epoch();
            let lease = lease_acquire(
                &lease_path(cfg),
                owner,
                reason,
                ttl_mins.saturating_mul(60),
                now_unix,
                force,
            )?;
            emit_event(
                cfg,
                EventCategory::Lease,
                None,
                "acquire",
                Some(owner),
                json!({"lease": &lease, "ttl_mins": ttl_mins}),
                now_unix,
            )?;
            Ok(json!({"ok": true, "path": lease_path(cfg), "lease": lease}))
        }
        "leases.release" => {
            let owner = req_str(req, "owner")?;
            let force = req["force"].as_bool().unwrap_or(false);
            let now_unix = epoch();
            lease_release(&lease_path(cfg), owner, force)?;
            emit_event(
                cfg,
                EventCategory::Lease,
                None,
                "release",
                Some(owner),
                json!({"owner": owner}),
                now_unix,
            )?;
            Ok(json!({"ok": true, "path": lease_path(cfg), "released": true}))
        }
        "approvals.request" => {
            let stage = req_str(req, "stage")?;
            let kind = req_str(req, "kind")?
                .parse::<ApprovalKind>()
                .map_err(|error| anyhow!(error))?;
            let by = req_str(req, "by")?;
            let reason = req_str(req, "reason")?;
            let command = req_str(req, "command")?;
            let ttl_mins = req["ttl_mins"].as_u64().unwrap_or(60);
            let now_unix = epoch();
            let request = create_request(
                &approvals_path(cfg),
                stage,
                kind,
                by,
                reason,
                command,
                ttl_mins.saturating_mul(60),
                now_unix,
            )?;
            emit_event(
                cfg,
                EventCategory::Approval,
                Some(request.stage.as_str()),
                "request",
                Some(request.requested_by.as_str()),
                json!({"request": &request}),
                now_unix,
            )?;
            Ok(json!({"ok": true, "request": request}))
        }
        "approvals.approve" | "approvals.deny" => {
            let approve = op == "approvals.approve";
            let id = req_str(req, "id")?;
            let by = req_str(req, "by")?;
            let note = req["note"].as_str().unwrap_or("");
            let now_unix = epoch();
            let request = decide_request(&approvals_path(cfg), id, approve, by, note, now_unix)?;
            emit_event(
                cfg,
                EventCategory::Approval,
                Some(request.stage.as_str()),
                if approve { "approve" } else { "deny" },
                request.decided_by.as_deref(),
                json!({"request": &request}),
                now_unix,
            )?;
            Ok(json!({"ok": true, "request": request}))
        }
        "approvals.expire" => {
            let now_unix = epoch();
            let expired = expire_stale(&approvals_path(cfg), now_unix)?;
            emit_event(
                cfg,
                EventCategory::Approval,
                None,
                "expire",
                None,
                json!({"expired": expired}),
                now_unix,
            )?;
            Ok(json!({"ok": true, "expired": expired}))
        }
        "stages.create" => {
            let profile = parse_profile(req)?;
            let account = req_str(req, "account")?;
            let uid = req_uid(req)?;
            let now_unix = epoch();
            let stage = register_stage(&registry_path(cfg), &profile, account, uid, now_unix)?;
            emit_event(
                cfg,
                EventCategory::Stage,
                Some(stage.name.as_str()),
                "create",
                None,
                json!({"stage": &stage}),
                now_unix,
            )?;
            Ok(json!({"ok": true, "stage": stage}))
        }
        "stages.clone" => {
            let source = req["source"]
                .as_str()
                .or_else(|| req["src"].as_str())
                .ok_or_else(|| anyhow!("missing/invalid source"))?;
            let name = req_str(req, "name")?;
            let account = req_str(req, "account")?;
            let uid = req_uid(req)?;
            let now_unix = epoch();
            let stage = clone_stage(&registry_path(cfg), source, name, account, uid, now_unix)?;
            emit_event(
                cfg,
                EventCategory::Stage,
                Some(stage.name.as_str()),
                "clone",
                None,
                json!({"stage": &stage, "source": source}),
                now_unix,
            )?;
            Ok(json!({"ok": true, "stage": stage}))
        }
        "stages.transition" => {
            let name = req_str(req, "name")?;
            let target = req_str(req, "to")?
                .parse::<StageLifecycleState>()
                .map_err(|error| anyhow!(error))?;
            let reason = req["reason"].as_str().unwrap_or("");
            let now_unix = epoch();
            let stage = transition_stage(&registry_path(cfg), name, target, reason, now_unix)?;
            emit_event(
                cfg,
                EventCategory::Stage,
                Some(stage.name.as_str()),
                "transition",
                None,
                json!({"stage": &stage, "to": target.as_str(), "reason": reason}),
                now_unix,
            )?;
            Ok(json!({"ok": true, "stage": stage}))
        }
        "status" => {
            let st = lock(&sh.state).clone();
            let idle = sh
                .last_use
                .lock()
                .map(|t| t.elapsed().as_secs())
                .unwrap_or(0);
            let mut v = json!({"ok": true, "want_up": sh.want_up.load(ordering()), "reconnects": sh.reconnects.load(ordering()),
                               "connected_now": viewer_alive(sh), "idle_s": idle});
            if let Value::Object(m) = st {
                for (k, x) in m {
                    v[k] = x;
                }
            }
            Ok(v)
        }
        "connect" => {
            sh.want_up.store(true, ordering());
            persist_want(cfg, true)?;
            ensure_connected(cfg, sh)?;
            Ok(json!({"ok": true, "connected": true}))
        }
        "release" => {
            // Close the viewer but keep the stage logged in (want_up unchanged). For experiments
            // and for hosts that need the Mac to sleep; the next request reconnects.
            if let Some(v) = lock(&sh.viewer).take() {
                v.close();
            }
            set_state(sh, "connected", json!(false));
            Ok(json!({"ok": true, "released": true}))
        }
        "disconnect" => {
            sh.want_up.store(false, ordering());
            persist_want(cfg, false)?;
            if let Some(v) = lock(&sh.viewer).take() {
                v.close();
            }
            set_state(sh, "connected", json!(false));
            Ok(json!({"ok": true}))
        }
        _ => {
            if !sh.want_up.load(ordering()) {
                return Err(anyhow!("stage not up (run `stage up`)"));
            }
            ensure_connected(cfg, sh)?;
            let guard = lock(&sh.viewer);
            let v = guard
                .as_ref()
                .filter(|v| v.is_alive())
                .ok_or_else(|| anyhow!("stage not up (viewer not connected)"))?;
            match op {
                "shot" => {
                    // A connect that already saw only black frames will not recover by itself.
                    if sh
                        .state
                        .lock()
                        .map(|st| st.get("capture_ok") == Some(&json!(false)))
                        .unwrap_or(false)
                    {
                        return Err(anyhow!("capture-broken: the viewer connected but captures only black frames; run `stage reset`"));
                    }
                    let scale = req["scale"].as_u64().unwrap_or(1).clamp(1, 16) as u32;
                    let f = v
                        .capture(Duration::from_secs(60))
                        .map_err(|e| anyhow!("capture: {e}"))?;
                    let nb = f.nonblack_fraction();
                    let path = req["path"].as_str().map(PathBuf::from).unwrap_or_else(|| {
                        cfg.evidence_root()
                            .join("shots")
                            .join(format!("{}.png", stage_core::stamp()))
                    });
                    if let Some(d) = path.parent() {
                        std::fs::create_dir_all(d)?;
                    }
                    std::fs::write(&path, f.to_png(scale))?;
                    set_state(sh, "last_nonblack", json!(nb));
                    set_state(sh, "capture_ok", json!(nb >= BLACK));
                    if nb < BLACK {
                        return Err(anyhow!(
                            "capture-broken: black frame saved to {}; run `stage reset`",
                            path.display()
                        ));
                    }
                    Ok(
                        json!({"ok": true, "png_path": path, "nonblack": nb, "width": f.width, "height": f.height}),
                    )
                }
                "click" => v
                    .click(u16_of(req, "x")?, u16_of(req, "y")?)
                    .map(|_| json!({"ok": true}))
                    .map_err(|e| anyhow!("{e}")),
                "move" => v
                    .move_to(u16_of(req, "x")?, u16_of(req, "y")?)
                    .map(|_| json!({"ok": true}))
                    .map_err(|e| anyhow!("{e}")),
                "drag" => v
                    .drag(
                        u16_of(req, "x1")?,
                        u16_of(req, "y1")?,
                        u16_of(req, "x2")?,
                        u16_of(req, "y2")?,
                        20,
                    )
                    .map(|_| json!({"ok": true}))
                    .map_err(|e| anyhow!("{e}")),
                "type" => v
                    .type_text(req["text"].as_str().unwrap_or(""))
                    .map(|_| json!({"ok": true}))
                    .map_err(|e| anyhow!("{e}")),
                "key" => {
                    let name = req["name"].as_str().unwrap_or("");
                    let ks =
                        stage_rfb::keysym(name).ok_or_else(|| anyhow!("unknown key {name:?}"))?;
                    v.key(ks)
                        .map(|_| json!({"ok": true}))
                        .map_err(|e| anyhow!("{e}"))
                }
                "unlock" => {
                    // Lock screen: wake it, type the stage password (never logged), Return.
                    // The password field sits at ~50% x, ~91% y of the lock screen; a click wakes
                    // the lock screen and focuses it. Clear whatever is in it, then type.
                    let pw = cfg.password()?;
                    let (w, h) = v.size();
                    let (fx, fy) = ((w / 2) as u16, (h * 91 / 100) as u16);
                    let e = |r: std::result::Result<(), stage_rfb::Error>| {
                        r.map_err(|e| anyhow!("{e}"))
                    };
                    e(v.click(fx, fy))?;
                    std::thread::sleep(Duration::from_millis(1500));
                    e(v.click(fx, fy))?;
                    std::thread::sleep(Duration::from_millis(400));
                    e(v.combo("Command+a"))?;
                    e(v.key(stage_rfb::keysym("BackSpace").unwrap_or(0xFF08)))?;
                    std::thread::sleep(Duration::from_millis(300));
                    v.type_text(pw.trim_end_matches('\n'))
                        .map_err(|e| anyhow!("{e}"))?;
                    v.key(stage_rfb::keysym("Return").unwrap_or(0xFF0D))
                        .map_err(|e| anyhow!("{e}"))?;
                    Ok(json!({"ok": true}))
                }
                "combo" => v
                    .combo(req["keys"].as_str().unwrap_or(""))
                    .map(|_| json!({"ok": true}))
                    .map_err(|e| anyhow!("{e}")),
                other => Err(anyhow!("unknown op {other:?}")),
            }
        }
    }
}

fn serve(cfg: &Config, sh: &Shared, s: UnixStream) {
    if s.set_read_timeout(Some(Duration::from_secs(30))).is_err() {
        return;
    }
    let mut w = match s.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut line = String::new();
    if BufReader::new(s).read_line(&mut line).is_err() {
        return;
    }
    let reply = match serde_json::from_str::<Value>(line.trim()) {
        Ok(req) => handle(cfg, sh, &req).unwrap_or_else(error_reply),
        Err(e) => json!({
            "ok": false,
            "error": format!("bad request: {e}"),
            "error_code": "error",
        }),
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the client may disconnect before reading the reply; serve has no error channel"
    )]
    let _ = w.write_all(format!("{reply}\n").as_bytes());
}

pub fn run(cfg: Config) -> Result<()> {
    let sh = shared();
    let want = std::fs::read_to_string(want_file(&cfg))
        .map(|s| s.trim() == "up")
        .unwrap_or(false);
    sh.want_up.store(want, ordering());
    set_state(&sh, "connected", json!(false));
    let lst = listener(&cfg.socket_path())?;
    log(&format!(
        "listening on {} (want_up={want})",
        cfg.socket_path().display()
    ));
    {
        let (cfg, sh) = (cfg.clone(), sh.clone());
        std::thread::spawn(move || supervisor(cfg, sh));
    }
    for s in lst.incoming() {
        match s {
            Ok(s) => {
                let (cfg, sh) = (cfg.clone(), sh.clone());
                std::thread::spawn(move || serve(&cfg, &sh, s));
            }
            Err(e) => log(&format!("accept: {e}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use stage_core::approvals::{approvals_path, create_request, decide_request, ApprovalKind};
    use stage_core::events::{append_event, events_path};
    use stage_core::lease::{acquire as lease_acquire, lease_path};
    use stage_core::profile::{preset_profile, Preset, StageKind as ProfileKind};
    use stage_core::registry::{
        register_stage, registry_path, transition_stage, StageLifecycleState,
    };
    use stage_core::rpc::DaemonClient;
    use stage_core::Config;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    fn temp_cfg(name: &str) -> (Config, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "stage-daemon-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        let cfg = Config {
            mac: stage_core::config::Mac {
                ssh_host: String::from("macbook"),
                vnc_host: String::from("127.0.0.1"),
                vnc_port: 5900,
                console_user: String::from("alice"),
                lab_dir: String::from("dev/stage-lab"),
            },
            stage: stage_core::config::Stage {
                name: String::from("glance"),
                account: String::from("glance-stage"),
                uid: 502,
                secret_file: String::from("~/.secret"),
                shared: String::from("/Users/Shared/glance-lab"),
                evidence: root.to_string_lossy().into_owned(),
                idle_down_minutes: None,
            },
            shadow: stage_core::config::ShadowConfig::default(),
        };
        (cfg, root)
    }

    #[test]
    fn control_plane_ops_work_while_stage_is_down_with_zero_ssh_or_vnc() {
        let (cfg, root) = temp_cfg("control");
        let sh = shared();
        assert!(!sh.want_up.load(ordering()));

        let hello = handle(&cfg, &sh, &json!({"op": "hello"})).expect("hello");
        assert_eq!(hello["ok"], true);
        assert_eq!(hello["protocol_version"], 1);
        assert_eq!(hello["stage"], "glance");
        let ops: Vec<&str> = hello["ops"]
            .as_array()
            .expect("ops array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for expected in [
            "hello",
            "status",
            "shot",
            "profiles.catalog",
            "profiles.validate",
            "profiles.plan",
            "leases.status",
            "leases.acquire",
            "leases.release",
            "stages.list",
            "stages.create",
            "stages.clone",
            "stages.transition",
            "approvals.list",
            "approvals.request",
            "approvals.approve",
            "approvals.deny",
            "approvals.expire",
            "evidence.list",
            "events.list",
        ] {
            assert!(ops.contains(&expected), "missing op {expected}: {ops:?}");
        }

        let catalog = handle(&cfg, &sh, &json!({"op": "profiles.catalog"})).expect("catalog");
        assert_eq!(catalog["ok"], true);
        assert_eq!(
            catalog["catalog"].as_array().expect("catalog array").len(),
            19
        );

        let leases = handle(&cfg, &sh, &json!({"op": "leases.status"})).expect("leases");
        assert_eq!(leases["ok"], true);
        assert_eq!(leases["held"], false);
        assert_eq!(leases["lease"], Value::Null);
        let now = epoch();
        lease_acquire(&lease_path(&cfg), "owner-a", "test", 3600, now, false).expect("lease");
        let leases = handle(&cfg, &sh, &json!({"op": "leases.status"})).expect("leases held");
        assert_eq!(leases["held"], true);
        assert_eq!(leases["lease"]["owner"], "owner-a");

        let stages = handle(&cfg, &sh, &json!({"op": "stages.list"})).expect("stages empty");
        assert_eq!(stages["ok"], true);
        assert_eq!(stages["stages"].as_array().expect("stages").len(), 0);
        let profile = preset_profile("daemon-stage", ProfileKind::Twin, Preset::Lean);
        register_stage(&registry_path(&cfg), &profile, "stage-acct", 502, now).expect("register");
        let stages = handle(&cfg, &sh, &json!({"op": "stages.list"})).expect("stages one");
        assert_eq!(stages["stages"].as_array().expect("stages").len(), 1);
        transition_stage(
            &registry_path(&cfg),
            "daemon-stage",
            StageLifecycleState::Destroyed,
            "retire",
            now,
        )
        .expect("destroy");
        let active = handle(&cfg, &sh, &json!({"op": "stages.list"})).expect("active");
        assert_eq!(active["stages"].as_array().expect("stages").len(), 0);
        let all = handle(
            &cfg,
            &sh,
            &json!({"op": "stages.list", "include_destroyed": true}),
        )
        .expect("all");
        assert_eq!(all["stages"].as_array().expect("stages").len(), 1);

        let approvals = handle(&cfg, &sh, &json!({"op": "approvals.list"})).expect("approvals");
        assert_eq!(approvals["ok"], true);
        assert_eq!(approvals["requests"].as_array().expect("requests").len(), 0);
        let request = create_request(
            &approvals_path(&cfg),
            "daemon-stage",
            ApprovalKind::TccGrant,
            "agent-a",
            "reason",
            "command",
            300,
            now,
        )
        .expect("request");
        let pending = handle(
            &cfg,
            &sh,
            &json!({"op": "approvals.list", "status": "pending", "stage": "daemon-stage"}),
        )
        .expect("pending");
        assert_eq!(pending["requests"].as_array().expect("requests").len(), 1);
        decide_request(
            &approvals_path(&cfg),
            &request.id,
            true,
            "owner",
            "ok",
            now + 1,
        )
        .expect("approve");
        let pending = handle(
            &cfg,
            &sh,
            &json!({"op": "approvals.list", "status": "pending"}),
        )
        .expect("pending after");
        assert_eq!(pending["requests"].as_array().expect("requests").len(), 0);
        let approved = handle(
            &cfg,
            &sh,
            &json!({"op": "approvals.list", "status": "approved", "stage": "daemon-stage"}),
        )
        .expect("approved");
        assert_eq!(approved["requests"].as_array().expect("requests").len(), 1);

        let evidence = handle(&cfg, &sh, &json!({"op": "evidence.list"})).expect("evidence empty");
        assert_eq!(evidence["ok"], true);
        assert_eq!(evidence["evidence"].as_array().expect("evidence").len(), 0);
        let run_dir = root.join("runs/20261219-100000-a");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        std::fs::write(
            run_dir.join("verdict.json"),
            "{\"rc\":0,\"console_verdict\":\"clean\"}",
        )
        .expect("verdict");
        std::fs::write(
            root.join("composite-20261219-110000-abc.json"),
            "{\"overall\":\"certified\"}",
        )
        .expect("composite");
        let listed =
            handle(&cfg, &sh, &json!({"op": "evidence.list", "limit": 1})).expect("evidence list");
        assert_eq!(listed["evidence"].as_array().expect("evidence").len(), 1);
        assert_eq!(listed["evidence"][0]["kind"], "composite");
        let twins = handle(&cfg, &sh, &json!({"op": "evidence.list", "kind": "twin"}))
            .expect("evidence twin");
        assert_eq!(twins["evidence"].as_array().expect("evidence").len(), 1);
        assert_eq!(twins["evidence"][0]["id"], "20261219-100000-a");

        let events = handle(&cfg, &sh, &json!({"op": "events.list"})).expect("events empty");
        assert_eq!(events["ok"], true);
        assert_eq!(events["events"].as_array().expect("events").len(), 0);
        append_event(
            &events_path(&cfg),
            EventCategory::Lease,
            None,
            "acquire",
            Some("owner-a"),
            true,
            json!({"n": 1}),
            now,
        )
        .expect("event 1");
        append_event(
            &events_path(&cfg),
            EventCategory::Stage,
            Some("daemon-stage"),
            "create",
            None,
            true,
            json!({"n": 2}),
            now + 1,
        )
        .expect("event 2");
        append_event(
            &events_path(&cfg),
            EventCategory::Approval,
            Some("daemon-stage"),
            "request",
            Some("agent-a"),
            true,
            json!({"n": 3}),
            now + 2,
        )
        .expect("event 3");
        let all_events = handle(&cfg, &sh, &json!({"op": "events.list"})).expect("events");
        assert_eq!(all_events["events"].as_array().expect("events").len(), 3);
        let after =
            handle(&cfg, &sh, &json!({"op": "events.list", "since": 1})).expect("events since");
        let seqs: Vec<u64> = after["events"]
            .as_array()
            .expect("events")
            .iter()
            .map(|event| event["seq"].as_u64().unwrap_or(0))
            .collect();
        assert_eq!(seqs, vec![2, 3]);
        let filtered = handle(
            &cfg,
            &sh,
            &json!({
                "op": "events.list",
                "since": 0,
                "category": "stage",
                "stage": "daemon-stage",
                "limit": 5
            }),
        )
        .expect("events filtered");
        let seqs: Vec<u64> = filtered["events"]
            .as_array()
            .expect("events")
            .iter()
            .map(|event| event["seq"].as_u64().unwrap_or(0))
            .collect();
        assert_eq!(seqs, vec![2]);

        // Viewer ops stay behind the want_up gate (and never reach SSH/VNC while down).
        let err = handle(&cfg, &sh, &json!({"op": "shot"})).expect_err("down shot");
        assert!(err.to_string().contains("stage not up"), "{err}");
        let err = handle(&cfg, &sh, &json!({"op": "unknown.op"})).expect_err("unknown");
        assert!(err.to_string().contains("stage not up"), "{err}");

        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "production daemon retry and wait polling backoff"
    )]
    fn write_control_plane_ops_round_trip_and_refusal_over_unix_socket() {
        let (cfg, root) = temp_cfg("write-e2e");
        let sh = shared();
        let socket = root.join("daemon.sock");
        let listener = crate::listener(&socket).expect("listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_server = stop.clone();
        let cfg_server = cfg.clone();
        let sh_server = sh.clone();
        let server = std::thread::spawn(move || {
            while !stop_server.load(AtomicOrdering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream
                            .set_nonblocking(false)
                            .expect("accepted stream blocking");
                        serve(&cfg_server, &sh_server, stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let client = DaemonClient::with_timeout(&socket, Duration::from_secs(10));
        let hello = client.hello().expect("hello");
        assert_eq!(hello.protocol_version, 1);
        for expected in [
            "profiles.validate",
            "profiles.plan",
            "leases.acquire",
            "leases.release",
            "stages.create",
            "stages.clone",
            "stages.transition",
            "approvals.request",
            "approvals.approve",
            "approvals.deny",
            "approvals.expire",
        ] {
            assert!(
                hello.ops.iter().any(|op| op == expected),
                "missing op {expected}"
            );
        }

        let profile = preset_profile("rpc-stage", ProfileKind::Twin, Preset::Lean);
        let validation = client.validate_profile(&profile).expect("validate");
        assert!(validation.ok);
        assert_eq!(validation.estimated_rss_mb, 1650);
        let mut invalid = preset_profile("rpc-invalid", ProfileKind::Twin, Preset::Custom);
        invalid.enabled_toggles = vec![String::from("wifi")];
        let invalid_validation = client.validate_profile(&invalid).expect("validate invalid");
        assert!(!invalid_validation.ok);

        let plan = client
            .plan_profile(&profile, 502, None, None, None)
            .expect("plan");
        assert_eq!(plan.apply_plan.disable_labels.len(), 33);
        assert!(plan.helper_plans.is_none());
        let provision = client
            .plan_profile(&profile, 502, Some("rpc-acct"), Some("RPC Stage"), None)
            .expect("plan provision");
        assert_eq!(provision.helper_plans.expect("helper plans").len(), 2);

        let lease = client
            .lease_acquire("rpc-owner", "e2e lease", 30, false)
            .expect("lease acquire");
        assert_eq!(lease.owner, "rpc-owner");
        assert!(client.leases_status().expect("lease status").held);
        let conflict = client
            .lease_acquire("rpc-other", "conflict", 30, false)
            .expect_err("lease conflict");
        assert!(
            matches!(conflict, stage_core::Error::Refused(_)),
            "{conflict:?}"
        );
        client.lease_release("rpc-owner", false).expect("release");
        assert!(!client.leases_status().expect("lease status").held);

        let request = client
            .approval_request(
                "rpc-stage",
                ApprovalKind::TccGrant,
                "agent-a",
                "need accessibility",
                "tccutil grant",
                30,
            )
            .expect("approval request");
        assert_eq!(
            request.status,
            stage_core::approvals::ApprovalStatus::Pending
        );
        let self_approve = client
            .approval_decide(&request.id, true, "agent-a", "self")
            .expect_err("self approval");
        assert!(
            matches!(self_approve, stage_core::Error::Refused(_)),
            "{self_approve:?}"
        );
        let approved = client
            .approval_decide(&request.id, true, "owner-human", "ok")
            .expect("approval approve");
        assert_eq!(
            approved.status,
            stage_core::approvals::ApprovalStatus::Approved
        );
        let double = client
            .approval_decide(&request.id, false, "owner-human", "again")
            .expect_err("double decide");
        assert!(
            matches!(double, stage_core::Error::Refused(_)),
            "{double:?}"
        );
        let second_request = client
            .approval_request(
                "rpc-stage",
                ApprovalKind::GuiSetting,
                "agent-a",
                "set gui option",
                "defaults write",
                30,
            )
            .expect("second request");
        let denied = client
            .approval_decide(&second_request.id, false, "owner-human", "no")
            .expect("approval deny");
        assert_eq!(denied.status, stage_core::approvals::ApprovalStatus::Denied);
        assert_eq!(client.approval_expire().expect("expire"), 0);

        let created = client
            .stage_create(&profile, "rpc-acct", 502)
            .expect("stage create");
        assert_eq!(created.state, StageLifecycleState::Created);
        let invalid_transition = client
            .stage_transition("rpc-stage", StageLifecycleState::Stopped, "bad")
            .expect_err("invalid transition");
        assert!(
            matches!(invalid_transition, stage_core::Error::Refused(_)),
            "{invalid_transition:?}"
        );
        let running = client
            .stage_transition("rpc-stage", StageLifecycleState::Running, "start")
            .expect("transition running");
        assert_eq!(running.state, StageLifecycleState::Running);
        let cloned = client
            .stage_clone("rpc-stage", "rpc-copy", "rpc-acct2", 503)
            .expect("stage clone");
        assert_eq!(cloned.golden_home_tag, created.golden_home_tag);
        let stages = client.stages_list(false).expect("stages list");
        assert_eq!(stages.len(), 2);

        let raw = DaemonClient::call_raw(
            &socket,
            &json!({
                "op": "stages.transition",
                "name": "rpc-stage",
                "to": "destroyed",
                "reason": "invalid from running"
            }),
            Duration::from_secs(5),
        )
        .expect("raw refused reply");
        assert_eq!(raw["ok"], false);
        assert_eq!(raw["error_code"], "refused");

        let events = client.events_list(None, None, None, None).expect("events");
        let actions: Vec<&str> = events.iter().map(|event| event.action.as_str()).collect();
        for expected in [
            "acquire",
            "release",
            "request",
            "approve",
            "deny",
            "expire",
            "create",
            "transition",
            "clone",
        ] {
            assert!(
                actions.contains(&expected),
                "missing event action {expected}: {actions:?}"
            );
        }

        stop.store(true, AtomicOrdering::SeqCst);
        server.join().expect("server thread");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn persist_want_reports_write_failure() {
        let (_, root) = temp_cfg("persist-want");
        let target = root.join("is-a-directory");
        std::fs::create_dir_all(&target).expect("dir");
        let error = persist_want_at(&target, true).expect_err("writing a directory fails");
        assert!(error.to_string().contains("write want file"), "{error}");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn emit_event_reports_append_failure() {
        let (mut cfg, root) = temp_cfg("emit-event");
        let blocker = root.join("not-a-directory");
        std::fs::write(&blocker, "x").expect("blocker");
        cfg.stage.evidence = blocker.to_string_lossy().into_owned();
        let error = emit_event(
            &cfg,
            EventCategory::Stage,
            None,
            "create",
            None,
            json!({}),
            1,
        )
        .expect_err("event append fails");
        assert!(
            error.downcast_ref::<stage_core::Error>().is_some(),
            "{error}"
        );
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }
}
