//! Viewer daemon: serves screenshots/input to the stage over a unix socket through ONE Screen
//! Sharing connection, held for as long as the stage is up (want_up). A dropped viewer leaves the
//! stage session's display unpresented until a re-login (SPEC facts 4 and 24); the Mac can sleep
//! again once the gate flow takes the stage down (fact 21). "want up" is persisted so a daemon
//! restart does not log a stopped stage back in.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use stage_core::approvals::{approvals_path, list_requests, ApprovalStatus};
use stage_core::config::expand;
use stage_core::events::{events_path, read_events, EventCategory};
use stage_core::evidence::{list_evidence, EvidenceKind};
use stage_core::lease::{lease_path, status as lease_status, LeaseState};
use stage_core::profile::builtin_catalog;
use stage_core::registry::{list_stages, registry_path};
use stage_core::Config;
use stage_rfb::{Credentials, Viewer};

use crate::{listener, ordering, set_state, shared, Shared};

fn want_file(cfg: &Config) -> PathBuf {
    expand(&format!("~/.local/state/stage/{}.want", cfg.stage.name))
}

fn persist_want(cfg: &Config, up: bool) {
    let f = want_file(cfg);
    if let Some(d) = f.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(f, if up { "up\n" } else { "down\n" });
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

fn viewer_alive(sh: &Shared) -> bool {
    sh.viewer
        .lock()
        .unwrap()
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
    if sh.viewer.lock().unwrap().take().is_some() {
        sh.reconnects.fetch_add(1, ordering());
    }
    connect(cfg, sh)?;
    set_state(sh, "connected", json!(true));
    Ok(())
}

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
    *sh.viewer.lock().unwrap() = Some(v);
    log(&format!(
        "connected {w}x{h}, capture nonblack={nonblack:.3}"
    ));
    Ok(())
}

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
            if sh.viewer.lock().unwrap().take().is_some() {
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
            if let Some(v) = sh.viewer.lock().unwrap().take() {
                v.close();
            }
            set_state(&sh, "connected", json!(false));
            log("disconnected (stage wanted down)");
        } else if alive && last_keepalive.elapsed() >= Duration::from_secs(3) {
            if let Some(v) = sh.viewer.lock().unwrap().as_ref() {
                let _ = v.keepalive();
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
    "leases.status",
    "stages.list",
    "approvals.list",
    "evidence.list",
    "events.list",
];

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
        "status" => {
            let st = sh.state.lock().unwrap().clone();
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
            persist_want(cfg, true);
            ensure_connected(cfg, sh)?;
            Ok(json!({"ok": true, "connected": true}))
        }
        "release" => {
            // Close the viewer but keep the stage logged in (want_up unchanged). For experiments
            // and for hosts that need the Mac to sleep; the next request reconnects.
            if let Some(v) = sh.viewer.lock().unwrap().take() {
                v.close();
            }
            set_state(sh, "connected", json!(false));
            Ok(json!({"ok": true, "released": true}))
        }
        "disconnect" => {
            sh.want_up.store(false, ordering());
            persist_want(cfg, false);
            if let Some(v) = sh.viewer.lock().unwrap().take() {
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
            let guard = sh.viewer.lock().unwrap();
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
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let mut w = match s.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut line = String::new();
    if BufReader::new(s).read_line(&mut line).is_err() {
        return;
    }
    let reply = match serde_json::from_str::<Value>(line.trim()) {
        Ok(req) => handle(cfg, sh, &req)
            .unwrap_or_else(|e| json!({"ok": false, "error": format!("{e:#}")})),
        Err(e) => json!({"ok": false, "error": format!("bad request: {e}")}),
    };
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
    use stage_core::Config;
    use std::path::PathBuf;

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
                console_user: String::from("consoleuser"),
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
            "leases.status",
            "stages.list",
            "approvals.list",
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

        let _ = std::fs::remove_dir_all(&root);
    }
}
