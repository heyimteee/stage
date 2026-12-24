use crate::*;

pub(crate) struct ShadowLockGuard<'a> {
    cfg: &'a Config,
    active: bool,
}

impl Drop for ShadowLockGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            if let Err(error) = mac::shadow_lock_release(self.cfg) {
                eprintln!("stage: shadow lock release failed: {error:#}");
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "shadow run CLI dispatch passes the parsed consent, app identity, timing and script inputs"
)]
pub(crate) fn cmd_shadow_run(
    cfg: &Config,
    cli: &Cli,
    name: &str,
    consent: &str,
    app_commit: &str,
    app_sha256: &str,
    timeout: u64,
    band_top: Option<f64>,
    file: &Option<PathBuf>,
    script: &[String],
) -> Result<i32> {
    let script_text = script_from(file, script)?;
    if let Err(problems) = check_shadow_script(&script_text) {
        let v = json!({
            "ok": false,
            "refused": true,
            "stage": "shadow",
            "reason": "script_guard",
            "problems": problems,
        });
        out(cli, &v, || {
            format!(
                "shadow run {name}: REFUSED (script guard)\n  {}",
                problems.join("\n  ")
            )
        });
        return Ok(97);
    }

    // Local-first refusal: a disabled config or missing consent must never reach SSH.
    let mut local_problems = Vec::new();
    if !cfg.shadow.enabled {
        local_problems.push(String::from(
            "shadow.enabled is false (Shadow is off by default)",
        ));
    }
    if !valid_consent(consent) {
        local_problems.push(String::from(
            "per-run consent is required (at least 4 non-whitespace characters)",
        ));
    }
    if !local_problems.is_empty() {
        let v = json!({
            "ok": false,
            "refused": true,
            "stage": "shadow",
            "reason": "local_preflight",
            "problems": local_problems,
        });
        out(cli, &v, || {
            format!(
                "shadow run {name}: REFUSED (local preflight)\n  {}",
                local_problems.join("\n  ")
            )
        });
        return Ok(97);
    }

    let preflight = mac::shadow_preflight(cfg)?;
    let input = ShadowPreflightInput {
        config_enabled: true,
        consent: consent.to_owned(),
        watcher_running: preflight["watcher_running"].as_bool().unwrap_or(false),
        watcher_violation: preflight["watcher_violation"].as_bool().unwrap_or(true),
        console_watchdog_alive: preflight["watch_alive"].as_bool().unwrap_or(false),
        active_call_or_device: preflight["active_call_or_device"].as_bool().unwrap_or(true),
        existing_shadow_running: preflight["shadow_lock_present"].as_bool().unwrap_or(true),
    };
    if let Err(problems) = validate_shadow_preflight(&input) {
        let v = json!({
            "ok": false,
            "refused": true,
            "stage": "shadow",
            "reason": "preflight",
            "problems": problems,
            "preflight": preflight,
        });
        out(cli, &v, || {
            format!(
                "shadow run {name}: REFUSED (preflight)\n  {}",
                problems.join("\n  ")
            )
        });
        return Ok(97);
    }

    mac::shadow_lock_acquire(cfg)?;
    let _lock = ShadowLockGuard { cfg, active: true };
    let safe = safe_name(name);
    let bundle = create_bundle(cfg, &safe, true)?;
    bundle.write("script.sh", &script_text)?;
    bundle.write_json("preflight.json", &preflight)?;

    let run_id = format!("shadow-{}-{safe}", stage_core::stamp());
    let (_, home_out) = stage_core::mac::ssh(cfg, "echo $HOME\n")?;
    let home = home_out.trim().to_owned();
    if home.is_empty() {
        bail!("could not read the Mac console user's home");
    }
    let heartbeat = format!("{home}/{}/shadow-heartbeat-{run_id}.txt", cfg.mac.lab_dir);
    let env = shadow_contract_env(&run_id, &heartbeat, band_top);
    let mut remote = String::from("set -u\n");
    for (key, value) in &env {
        remote.push_str(&format!("export {key}={}\n", shell_single_quote(value)));
    }
    remote.push_str(&script_text);

    let tag = format!("shadow-{}-{safe}", stage_core::stamp());
    let before_label = format!("{tag}-a");
    let after_label = format!("{tag}-b");
    let state_before = machine_state(cfg)?;
    let before = mac::snap(cfg, &before_label)?;
    let t0 = now();
    let (script_rc, script_out) = mac::ssh_timeout(cfg, &remote, timeout)?;
    let t1 = now();
    let after = mac::snap(cfg, &after_label)?;
    let diff = mac::diff(cfg, &before_label, &after_label)?;
    let state_after = machine_state(cfg)?;
    let changes = machine_state_changes(&state_before, &state_after);
    let post = mac::shadow_preflight(cfg)?;
    let watch = mac::report(
        cfg,
        Some(t0.saturating_sub(10)),
        Some(t1.saturating_add(10)),
    )?;

    bundle.write("script.out", &script_out)?;
    bundle.write_json("before-snap.json", &before)?;
    bundle.write_json("after-snap.json", &after)?;
    bundle.write_json("console-diff.json", &diff)?;
    bundle.write_json(
        "machine-state.json",
        &json!({"before": &state_before, "after": &state_after, "changes": &changes}),
    )?;
    bundle.write_json("watchdog.json", &watch)?;
    bundle.write_json("post-preflight.json", &post)?;

    let frontmost_hijacked = is_shadow_frontmost_hijack(post["frontmost"]["bundle"].as_str());
    let watcher_violations = u64::from(post["watcher_violation"].as_bool().unwrap_or(true));
    let console_problems: Vec<Value> = watch["problems"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| vec![json!("console watchdog report missing problems")]);
    let watchdog_clean = console_problems.is_empty()
        && watch["verdict"].as_str() == Some("clean")
        && post["watch_alive"].as_bool().unwrap_or(false);
    let console_verdict = if watchdog_clean { "clean" } else { "attention" };
    let panel_checks = match post.get("panel").filter(|value| !value.is_null()) {
        Some(panel) => match serde_json::from_value::<PanelGeometry>(panel.clone()) {
            Ok(geometry) => evaluate_panel_geometry(&geometry),
            Err(error) => vec![PanelCheck {
                name: String::from("panelprobe"),
                passed: false,
                detail: format!("panelprobe JSON: {error}"),
            }],
        },
        None => vec![PanelCheck {
            name: String::from("panelprobe"),
            passed: false,
            detail: post["panel_error"]
                .as_str()
                .unwrap_or("panelprobe returned no panel")
                .to_owned(),
        }],
    };
    let all_panel_ok = !panel_checks.is_empty() && panel_checks.iter().all(|check| check.passed);
    let machine_clean = changes.is_empty();
    let identity_ok = !app_commit.trim().is_empty() && !app_sha256.trim().is_empty();
    let script_ok = script_rc == 0;
    let clean = script_ok
        && watcher_violations == 0
        && !frontmost_hijacked
        && watchdog_clean
        && all_panel_ok
        && machine_clean
        && identity_ok;

    let mut notes = vec![format!(
        "script_rc={script_rc} timeout_s={timeout} heartbeat={heartbeat}"
    )];
    if !identity_ok {
        notes.push(String::from("app_commit or app_binary_sha256 is empty"));
    }
    if !changes.is_empty() {
        notes.push(format!(
            "machine_state_changes={}",
            serde_json::to_string(&changes)?
        ));
    }
    if !console_problems.is_empty() {
        notes.push(format!(
            "console_watchdog_problems={}",
            serde_json::to_string(&console_problems)?
        ));
    }
    notes.push(format!(
        "frontmost_before={} frontmost_after={}",
        preflight["frontmost"], post["frontmost"]
    ));
    if frontmost_hijacked {
        notes.push(format!(
            "shadow frontmost hijack: {}",
            post["frontmost"]["bundle"].as_str().unwrap_or("?")
        ));
    }
    if watcher_violations > 0 {
        notes.push(String::from("hidden watcher reported VIOLATION"));
    }
    if !all_panel_ok {
        notes.push(format!(
            "physical panel checks failed: {}",
            panel_checks
                .iter()
                .filter(|check| !check.passed)
                .map(|check| check.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let finished_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    let verdict = ShadowVerdict {
        kind: SHADOW_KIND.to_owned(),
        run_id,
        app_commit: app_commit.trim().to_owned(),
        app_binary_sha256: app_sha256.trim().to_owned(),
        consent: consent.trim().to_owned(),
        badge: SHADOW_BADGE.to_owned(),
        rc: if clean { 0 } else { 1 },
        console_verdict: console_verdict.to_owned(),
        watcher_violations,
        frontmost_hijacked,
        physical_panel_checks: panel_checks,
        finished_at_unix_ms,
        notes,
    };
    let verdict_value = serde_json::to_value(&verdict)?;
    bundle.write_json("verdict.json", &verdict_value)?;
    let v = json!({
        "ok": clean,
        "exit": if clean { 0 } else { 1 },
        "bundle": bundle.dir,
        "verdict": verdict_value,
    });
    out(cli, &v, || {
        format!(
            "shadow run {name}: {} (exit {})\nbundle: {}\nconsole_verdict={} frontmost_hijacked={} watcher_violations={} physical_panel_checks={}/{}\nnotes: {}",
            if clean { "clean" } else { "FAILED" },
            if clean { 0 } else { 1 },
            bundle.dir.display(),
            verdict.console_verdict,
            verdict.frontmost_hijacked,
            verdict.watcher_violations,
            verdict.physical_panel_checks.iter().filter(|c| c.passed).count(),
            verdict.physical_panel_checks.len(),
            verdict.notes.join("; "),
        )
    });
    Ok(if clean { 0 } else { 1 })
}
