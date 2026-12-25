use crate::*;

pub(crate) fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub(crate) fn script_from(file: &Option<PathBuf>, script: &[String]) -> Result<String> {
    if let Some(f) = file {
        return expand_includes(f, 0);
    }
    if script.is_empty() {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        return Ok(s);
    }
    Ok(script.join(" ") + "\n")
}

/// A job file may pull shared setup in with `# stage-include: NAME` (resolved next to the file;
/// plain file names only, nesting up to 4 deep). The job still ships as one script.
pub(crate) fn expand_includes(f: &std::path::Path, depth: u32) -> Result<String> {
    let text = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
    let mut out = String::new();
    for line in text.lines() {
        if let Some(name) = line.trim().strip_prefix("# stage-include:") {
            let name = name.trim();
            if depth >= 4 || name.is_empty() || name.contains('/') || name.starts_with('.') {
                bail!("{}: bad stage-include `{name}`", f.display());
            }
            let inc = f.parent().unwrap_or(std::path::Path::new(".")).join(name);
            out.push_str(&format!("# --- begin {name}\n"));
            out.push_str(&expand_includes(&inc, depth + 1)?);
            out.push_str(&format!("# --- end {name}\n"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
pub(crate) fn wait_runner(cfg: &Config, secs: u64) -> Result<()> {
    let start = Instant::now();
    loop {
        match run_job(cfg, Mode::Readonly, "ping", "id -un\n", 20) {
            Ok(r) if r.rc == 0 && r.output.contains(&cfg.stage.account) => return Ok(()),
            _ if start.elapsed().as_secs() > secs => bail!("runner did not answer within {secs}s"),
            _ => std::thread::sleep(Duration::from_secs(3)),
        }
    }
}

/// Whether the stage's GUI session is locked (sleep/wake or idle locks it).
pub(crate) fn stage_locked(cfg: &Config) -> Result<bool> {
    let r = run_job(
        cfg,
        Mode::Readonly,
        "lockcheck",
        &format!("{}/sessioninfo\n", cfg.apps_dir()),
        30,
    )?;
    Ok(r.output.contains("\"CGSSessionScreenIsLocked\" : \"1\""))
}

/// Unlock the stage if it is locked; verified afterwards.
#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
pub(crate) fn ensure_unlocked(cfg: &Config) -> Result<bool> {
    if !stage_locked(cfg)? {
        return Ok(false);
    }
    for _ in 0..3 {
        request(cfg, &json!({"op":"unlock"}), Duration::from_secs(60))?;
        std::thread::sleep(Duration::from_secs(4));
        if !stage_locked(cfg)? {
            return Ok(true);
        }
    }
    bail!("stage is still locked after 3 unlock attempts")
}

/// Privacy prompts ("X would like to control this Mac") in the stage's foreground change which
/// app owns the menu bar and disturb focus-sensitive tests. Deny every queued one (they cascade
/// 29 pt apart; Deny sits at +413,+149 pt from the dialog's origin) and report how many.
#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
pub(crate) fn clear_prompts(cfg: &Config) -> Result<u32> {
    let mut denied = 0;
    for _ in 0..60 {
        let r = run_job(
            cfg,
            Mode::Readonly,
            "prompts",
            &format!(
                "{}/sessioninfo | grep universalAccessAuthWarn | head -1\n",
                cfg.apps_dir()
            ),
            30,
        )?;
        let Some(at) = r.output.split('@').nth(1) else {
            break;
        };
        let mut it = at
            .trim()
            .trim_end_matches('"')
            .trim_end_matches(',')
            .split(',')
            .map(|v| v.trim().trim_matches('"').parse::<i64>().unwrap_or(-1));
        let (Some(x), Some(y)) = (it.next(), it.next()) else {
            break;
        };
        if x < 0 || y < 0 {
            break;
        }
        request(
            cfg,
            &json!({"op":"click","x":(x + 413) * 2,"y":(y + 149) * 2}),
            Duration::from_secs(30),
        )?;
        std::thread::sleep(Duration::from_millis(1500));
        denied += 1;
    }
    restore_front(cfg)?;
    Ok(denied)
}

/// Persistent system alerts (Login Items & Extensions) stay on the stage's screen even under Do
/// Not Disturb; Notification Center then holds a full-screen layer-23 window whose banners cover
/// the top right and answer WindowServer hit tests there (SPEC fact 19).
pub(crate) fn notifications_onscreen(cfg: &Config) -> Result<bool> {
    let r = run_job(
        cfg,
        Mode::Readonly,
        "notifications",
        &format!(
            "{}/sessioninfo | grep -c 'Notification Center L23 '\n",
            cfg.apps_dir()
        ),
        30,
    )?;
    Ok(r.output.trim().parse::<u32>().unwrap_or(0) > 0)
}

/// When the stage session logged in (its loginwindow's start), as a Unix time.
pub(crate) fn stage_login_epoch(cfg: &Config) -> Result<Option<u64>> {
    let (_, out) = stage_core::mac::ssh(
        cfg,
        &format!(
            // Effective uid: the session's loginwindow has real uid 0 (`ps -U` would miss it).
            "ps -axo uid=,etime=,comm= | awk -v u={} '$1==u && $3 ~ /\\/loginwindow$/ {{print $2; exit}}'\n",
            cfg.stage.uid
        ),
    )?;
    let e = out.trim();
    if e.is_empty() {
        return Ok(None);
    }
    // [[dd-]hh:]mm:ss
    let (days, rest) = match e.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().unwrap_or(0), r),
        None => (0, e),
    };
    let parts: Vec<u64> = rest.split(':').filter_map(|p| p.parse().ok()).collect();
    let secs = match parts.as_slice() {
        [h, m, s] => h * 3600 + m * 60 + s,
        [m, s] => m * 60 + s,
        _ => return Ok(None),
    } + days * 86_400;
    Ok(Some((now().max(0) as u64).saturating_sub(secs)))
}

/// Dismiss the system alerts a stage login re-posts ("App Background Activity", "Extensions
/// Added": they persist even under Do Not Disturb; SPEC fact 19): hover the top alert and click its
/// close button, which sits at the same place for each next alert. Verified by the window list.
#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
pub(crate) fn clear_notifications(cfg: &Config) -> Result<u32> {
    let mut dismissed = 0;
    for _ in 0..25 {
        if !notifications_onscreen(cfg)? {
            break;
        }
        request(
            cfg,
            &json!({"op":"move","x":3200,"y":170}),
            Duration::from_secs(30),
        )?;
        std::thread::sleep(Duration::from_millis(700));
        request(
            cfg,
            &json!({"op":"click","x":2888,"y":96}),
            Duration::from_secs(30),
        )?;
        std::thread::sleep(Duration::from_millis(1200));
        dismissed += 1;
    }
    // Park the pointer away from the notch and the alerts.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "parking the pointer after the alerts were dismissed is best-effort cleanup; failing it would hide the dismissal count"
    )]
    let _ = request(
        cfg,
        &json!({"op":"move","x":1800,"y":1500}),
        Duration::from_secs(30),
    );
    Ok(dismissed)
}

/// A denied or timed-out prompt can leave its windowless server app (AccessibilityUIServer,
/// UserNotificationCenter) as the stage's front app, a false baseline for focus checks. Hand the
/// front back to Finder through LaunchServices (`open -a`; AppleScript would raise an Automation
/// prompt of its own).
pub(crate) fn restore_front(cfg: &Config) -> Result<()> {
    let r = run_job(
        cfg,
        Mode::Apply,
        "front",
        concat!(
            // JXA's ObjC bridge reads NSWorkspace in-process: no Apple events, so no prompt.
            "f=$(osascript -l JavaScript -e 'ObjC.import(\"AppKit\"); ",
            "$.NSWorkspace.sharedWorkspace.frontmostApplication.bundleIdentifier.js' 2>/dev/null)\n",
            "case \"$f\" in *AccessibilityUIServer*|*UserNotificationCenter*|*SecurityAgent*|*CoreServicesUIAgent*)\n",
            "  open -a Finder && echo \"front-restored from $f\";;\nesac\n",
        ),
        30,
    )?;
    if r.output.contains("front-restored") {
        eprintln!("stage: {}", r.output.trim());
    }
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
pub(crate) fn cmd_up(cfg: &Config) -> Result<Value> {
    let tag = stage_core::stamp();
    let state_before = machine_state(cfg)?;
    let before = mac::snap(cfg, &format!("up-{tag}-a"))?;
    if !mac::watch_alive(cfg)? {
        mac::watch_start(cfg, 7 * 86400)?;
    }
    let had_session = mac::stage_session(cfg)?;
    if !had_session {
        mac::event(cfg, "stage-login")?;
    }
    request(cfg, &json!({"op":"connect"}), Duration::from_secs(60))?;
    wait_runner(cfg, 120)?;
    let unlocked = ensure_unlocked(cfg)?;
    // A login pushes the stage's own input settings into the machine-wide HID driver, which
    // changes the console user's trackpad (tap to click, three-finger drag). Mirror theirs and
    // re-apply, every time (they may have changed their settings since the last up).
    let input = mirror_input(cfg).unwrap_or_else(|e| json!({"error": format!("{e:#}")}));
    let notifications = clear_notifications(cfg).unwrap_or(0);
    std::thread::sleep(Duration::from_secs(if had_session { 1 } else { 20 }));
    let after = mac::snap(cfg, &format!("up-{tag}-b"))?;
    let diff = mac::diff(cfg, &format!("up-{tag}-a"), &format!("up-{tag}-b"))?;
    let st = request(cfg, &json!({"op":"status"}), Duration::from_secs(10))?;
    let state_after = machine_state(cfg)?;
    let changes = machine_state_changes(&state_before, &state_after);
    report_machine_state("stage up", &changes);
    Ok(
        json!({"logged_in_now": !had_session, "unlocked": unlocked, "input_settings": input, "notifications_dismissed": notifications, "machine_state_changes": changes, "machine_state": state_after, "before": before, "after": after, "console_diff": diff, "viewer": st}),
    )
}

/// Machine-wide state a stage login, logout or job could change for the console user, read
/// read-only from the console side (SPEC fact 23). Keys whose value differs before/after an
/// operation are reported as `machine_state_changes`. Brightness is recorded, not compared
/// (auto-brightness follows ambient light); Night Shift/True Tone are not readable without a
/// private API and are not monitored.
pub(crate) fn machine_state(cfg: &Config) -> Result<std::collections::BTreeMap<String, String>> {
    let script = format!(
        "set +e\n\
         echo \"volume=$(osascript -e 'get volume settings' 2>/dev/null)\"\n\
         echo \"audio_out=$(system_profiler SPAudioDataType 2>/dev/null | awk '/^        [^ ].*:$/ {{d=$0}} /Default Output Device: Yes/ {{gsub(/^ +|:$/,\"\",d); print d}}')\"\n\
         echo \"audio_in=$(system_profiler SPAudioDataType 2>/dev/null | awk '/^        [^ ].*:$/ {{d=$0}} /Default Input Device: Yes/ {{gsub(/^ +|:$/,\"\",d); print d}}')\"\n\
         echo \"key_mapping=$(hidutil property --get UserKeyMapping 2>/dev/null | awk 'NR>1 {{print $3}}' | sort -u | tr '\\n' ' ')\"\n\
         echo \"trackpad_driver=$(ioreg -l -w0 2>/dev/null | grep -v ApplePreferencesDefaultPreferences | grep -oE '\"(Clicking|TrackpadThreeFingerDrag|TrackpadRightClick|Dragging|DragLock|TrackpadScroll|TrackpadMomentumScroll)\"=[A-Za-z0-9]+' | sort -u | tr '\\n' ' ')\"\n\
         echo \"keyboard_backlight=$(ioreg -l -w0 2>/dev/null | grep -oE '\"KeyboardBacklight\" = [A-Za-z]+' | sort -u | tr '\\n' ' ')\"\n\
         echo \"stage_display_assertions=$(pmset -g assertions | sed -nE 's/.*pid ([0-9]+)\\(([^)]*)\\).*(PreventUserIdleDisplaySleep|PreventDisplaySleep|NoDisplaySleep).*/\\1 \\2 \\3/p' | while read p n a; do [ \"$(ps -o uid= -p $p 2>/dev/null | tr -d ' ')\" = {uid} ] && echo \"$n:$a\"; done | tr '\\n' ' ')\"\n\
         echo \"~brightness_millinits=$(ioreg -r -c AppleARMBacklight -w0 2>/dev/null | grep -oE '\"BrightnessMilliNits\"=\\{{[^}}]*\\}}' | grep -oE '\"value\"=[0-9]+' | head -1)\"\n",
        uid = cfg.stage.uid
    );
    let (rc, out) = stage_core::mac::ssh(cfg, &script)?;
    if rc != 0 {
        return Err(stage_core::Error::Command(format!(
            "machine state observation failed (rc {rc}): {}",
            out.trim()
        ))
        .into());
    }
    parse_machine_state_output(&out).map_err(|error| anyhow!(error))
}

pub(crate) fn parse_machine_state_output(
    output: &str,
) -> std::result::Result<std::collections::BTreeMap<String, String>, String> {
    const KEYS: [&str; 8] = [
        "volume",
        "audio_out",
        "audio_in",
        "key_mapping",
        "trackpad_driver",
        "keyboard_backlight",
        "stage_display_assertions",
        "~brightness_millinits",
    ];
    let mut state = std::collections::BTreeMap::new();
    for line in output.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!(
                "parse machine state output: malformed line '{line}'"
            ));
        };
        let key = key.trim();
        if !KEYS.contains(&key) {
            return Err(format!(
                "parse machine state output: unrecognized key '{key}'"
            ));
        }
        if state
            .insert(key.to_owned(), value.trim().to_owned())
            .is_some()
        {
            return Err(format!("parse machine state output: duplicate key '{key}'"));
        }
    }
    for key in KEYS {
        if !state.contains_key(key) {
            return Err(format!(
                "parse machine state output: missing key '{key}' (truncated output)"
            ));
        }
    }
    Ok(state)
}

/// Keys that changed between two machine-state snapshots (keys starting with `~` are recorded
/// only).
pub(crate) fn machine_state_changes(
    before: &std::collections::BTreeMap<String, String>,
    after: &std::collections::BTreeMap<String, String>,
) -> Vec<Value> {
    before
        .iter()
        .filter(|(k, _)| !k.starts_with('~'))
        .filter_map(|(k, b)| {
            let a = after.get(k).cloned().unwrap_or_default();
            (a != *b).then(|| json!({"key": k, "before": b, "after": a}))
        })
        .collect()
}

pub(crate) fn report_machine_state(op: &str, changes: &[Value]) {
    for c in changes {
        eprintln!(
            "stage: WARNING {op} changed machine-wide state {}: {} -> {}",
            c["key"].as_str().unwrap_or("?"),
            c["before"].as_str().unwrap_or(""),
            c["after"].as_str().unwrap_or("")
        );
    }
}

/// Input preference domains copied whole, and global keys copied one by one.
pub(crate) const INPUT_DOMAINS: &[&str] = &[
    "com.apple.AppleMultitouchTrackpad",
    "com.apple.driver.AppleBluetoothMultitouch.trackpad",
    "com.apple.AppleMultitouchMouse",
    "com.apple.driver.AppleBluetoothMultitouch.mouse",
];
pub(crate) const INPUT_GLOBAL_KEYS: &[&str] = &[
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

/// Read the console user's input settings (over ssh, read-only), write the same into the stage
/// account, and re-apply them from inside the stage session with activateSettings, so the shared
/// HID driver ends up with the console user's values again.
pub(crate) fn mirror_input(cfg: &Config) -> Result<Value> {
    // Console side: one line per item. D <domain> <hex plist> | G <scope> <key> <type> <value> | U ...
    let mut read = String::from("set -u\n");
    for d in INPUT_DOMAINS {
        read.push_str(&format!(
            "if defaults read {d} >/dev/null 2>&1; then printf 'D {d} %s\\n' \"$(defaults export {d} - | xxd -p | tr -d '\\n')\"; else echo 'U {d}'; fi\n"
        ));
    }
    for (scope, flag) in [("g", ""), ("h", "-currentHost ")] {
        for k in INPUT_GLOBAL_KEYS {
            read.push_str(&format!(
                "t=$(defaults {flag}read-type -g {k} 2>/dev/null | awk '{{print $NF}}'); if [ -n \"$t\" ]; then printf 'G {scope} {k} %s %s\\n' \"$t\" \"$(defaults {flag}read -g {k})\"; else echo 'N {scope} {k}'; fi\n"
            ));
        }
    }
    let (_, out) = stage_core::mac::ssh(cfg, &read)?;
    let mut job = String::from("set -u\n");
    let (mut domains, mut keys) = (0, 0);
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["D", d, hex]
                if INPUT_DOMAINS.contains(d) && hex.chars().all(|c| c.is_ascii_hexdigit()) =>
            {
                job.push_str(&format!("echo {hex} | xxd -r -p | defaults import {d} -\n"));
                domains += 1;
            }
            ["U", d] if INPUT_DOMAINS.contains(d) => {
                job.push_str(&format!("defaults delete {d} 2>/dev/null\n"))
            }
            ["G", scope, k, t, v] if INPUT_GLOBAL_KEYS.contains(k) => {
                let flag = if *scope == "h" { "-currentHost " } else { "" };
                let ty = match *t {
                    "integer" => "-int",
                    "float" => "-float",
                    "boolean" => "-bool",
                    _ => continue,
                };
                let v = if ty == "-bool" {
                    if *v == "1" {
                        "true"
                    } else {
                        "false"
                    }
                } else {
                    v
                };
                if !v
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    continue;
                }
                job.push_str(&format!("defaults {flag}write -g {k} {ty} {v}\n"));
                keys += 1;
            }
            ["N", scope, k] if INPUT_GLOBAL_KEYS.contains(k) => {
                let flag = if *scope == "h" { "-currentHost " } else { "" };
                job.push_str(&format!("defaults {flag}delete -g {k} 2>/dev/null\n"));
            }
            _ => {}
        }
    }
    job.push_str("/System/Library/PrivateFrameworks/SystemAdministration.framework/Resources/activateSettings -u >/dev/null 2>&1; echo \"activate rc=$?\"\n");
    job.push_str("defaults read com.apple.AppleMultitouchTrackpad Clicking 2>/dev/null | sed 's/^/stage Clicking=/'\n");
    job.push_str("defaults read com.apple.AppleMultitouchTrackpad TrackpadThreeFingerDrag 2>/dev/null | sed 's/^/stage TrackpadThreeFingerDrag=/'\n");
    let r = run_job(cfg, Mode::Apply, "mirror-input", &job, 60)?;
    // Verify on the driver itself: its active values (not the factory defaults dictionary) must
    // equal the console user's preferences.
    let check = "set -u\n\
        want_tap=$(defaults read com.apple.AppleMultitouchTrackpad Clicking 2>/dev/null || echo 0)\n\
        want_drag=$(defaults read com.apple.AppleMultitouchTrackpad TrackpadThreeFingerDrag 2>/dev/null || echo 0)\n\
        act=$(ioreg -l -w0 2>/dev/null | grep -v ApplePreferencesDefaultPreferences | grep -oE '\"(Clicking|TrackpadThreeFingerDrag)\"=[A-Za-z0-9]+' | sort -u | tr '\\n' ' ')\n\
        echo \"want Clicking=$want_tap TrackpadThreeFingerDrag=$want_drag; driver $act\"\n";
    let (_, verify) = stage_core::mac::ssh(cfg, check)?;
    let verify = verify.trim().to_string();
    let want = |k: &str| verify.contains(&format!("{k}=1"));
    let has = |k: &str, v: &str| verify.contains(&format!("\"{k}\"={v}"));
    let matches = ["Clicking", "TrackpadThreeFingerDrag"].iter().all(|k| {
        let (yes, no) = (has(k, "Yes") || has(k, "1"), has(k, "No") || has(k, "0"));
        if want(k) {
            yes && !no
        } else {
            no && !yes
        }
    });
    if !matches {
        eprintln!("stage: WARNING the trackpad driver does not match the console user's settings: {verify}");
    }
    Ok(
        json!({"domains": domains, "global_keys": keys, "stage": r.output.trim(), "driver_matches_console": matches, "driver": verify}),
    )
}

/// Stage jobs still running (the runner's per-job shells), by pid. Read from the console side
/// with ps, so it works whatever state the stage session is in.
pub fn running_jobs(cfg: &Config) -> Result<Vec<String>> {
    let (_, out) = stage_core::mac::ssh(
        cfg,
        &format!(
            "ps -U {} -o pid=,command= | awk '$2==\"/bin/sh\" && $3 ~ /glance-lab\\/results\\/.*\\.sh$/ {{print $1\" \"$3}}'\n",
            cfg.stage.uid
        ),
    )?;
    Ok(out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
pub(crate) fn cmd_down(cfg: &Config, force: bool) -> Result<Value> {
    if !force {
        let jobs = running_jobs(cfg)?;
        if !jobs.is_empty() {
            bail!(
                "refusing to log the stage out: {} job(s) still running ({}); wait, or --force",
                jobs.len(),
                jobs.join(", ")
            );
        }
    }
    let tag = stage_core::stamp();
    let state_before = machine_state(cfg)?;
    let before = mac::snap(cfg, &format!("down-{tag}-a"))?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort viewer disconnect before logout; logout must proceed even if the daemon is not running"
    )]
    let _ = request(cfg, &json!({"op":"disconnect"}), Duration::from_secs(20));
    if mac::stage_session(cfg)? {
        mac::event(cfg, "stage-logout")?;
        let script = "( sleep 2; osascript -e 'tell application \"loginwindow\" to «event aevtrlgo»' ) >/dev/null 2>&1 &\necho logout-scheduled\n";
        run_job(cfg, Mode::Apply, "logout", script, 30)?;
        let t = Instant::now();
        while mac::stage_session(cfg)? {
            if t.elapsed().as_secs() > 90 {
                bail!("stage session still present 90 s after logout");
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    }
    std::thread::sleep(Duration::from_secs(5));
    let after = mac::snap(cfg, &format!("down-{tag}-b"))?;
    let diff = mac::diff(cfg, &format!("down-{tag}-a"), &format!("down-{tag}-b"))?;
    let changes = machine_state_changes(&state_before, &machine_state(cfg)?);
    report_machine_state("stage down", &changes);
    Ok(
        json!({"before": before, "after": after, "console_diff": diff, "machine_state_changes": changes}),
    )
}

pub(crate) fn footprint(cfg: &Config) -> Result<Value> {
    let s = format!(
        "P=$(ps -axo uid=,pid= | awk '$1=={}{{print $2}}' | tr '\\n' ' ')\nfootprint --noCategories $P 2>/dev/null | awk '/Summary Footprint/{{print $3, $4}}'\n",
        cfg.stage.uid
    );
    let r = run_job(cfg, Mode::Readonly, "footprint", &s, 120)?;
    Ok(json!(r.output.trim()))
}
