//! Shadow stage policy (Phase 1): contract environment, preflight checks, script guard and
//! evidence schema. Shadow runs in the console user's session on the real panel, hidden below
//! the wallpaper; it is `hidden, not isolated` and is off by default (docs/SHADOW-SPEC.md).

use regex::Regex;
use serde::{Deserialize, Serialize};

pub const SHADOW_BADGE: &str = "hidden, not isolated";
pub const SHADOW_KIND: &str = "shadow";
pub const TWIN_KIND: &str = "twin";

/// Preflight facts for one Shadow attempt. The CLI's offline check fills the live guard fields
/// optimistically; the Mac-side runner supplies real values from the Stage watchdog/watchlist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowPreflightInput {
    pub config_enabled: bool,
    #[serde(default)]
    pub consent: String,
    pub watcher_running: bool,
    pub watcher_violation: bool,
    pub console_watchdog_alive: bool,
    pub active_call_or_device: bool,
    pub existing_shadow_running: bool,
}

/// Whether a per-run consent string is present (trimmed, at least four Unicode characters).
pub fn valid_consent(consent: &str) -> bool {
    consent.trim().chars().count() >= 4
}

/// Validate every Shadow preflight gate. Returns all refusal reasons, empty when allowed.
pub fn validate_shadow_preflight(input: &ShadowPreflightInput) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    if !input.config_enabled {
        problems.push(String::from(
            "shadow.enabled is false (Shadow is off by default)",
        ));
    }
    if !valid_consent(&input.consent) {
        problems.push(String::from(
            "per-run consent is required (at least 4 non-whitespace characters)",
        ));
    }
    if !input.watcher_running {
        problems.push(String::from("the hidden watcher is not running"));
    }
    if input.watcher_violation {
        problems.push(String::from("the hidden watcher reported a violation"));
    }
    if !input.console_watchdog_alive {
        problems.push(String::from("the console watchdog is not alive"));
    }
    if input.active_call_or_device {
        problems.push(String::from(
            "a call or device is active/in use on the console",
        ));
    }
    if input.existing_shadow_running {
        problems.push(String::from("another Shadow run is already active"));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// A frontmost app is a Shadow hijack when it is Glance's dev/test bundle (prefix
/// `com.heyimteee.glance.dev`). Normal console-user app switching during a non-away Shadow run
/// is not a hijack; a test app stealing focus always is.
pub fn is_shadow_frontmost_hijack(bundle: Option<&str>) -> bool {
    bundle
        .map(|value| {
            value
                .trim()
                .to_ascii_lowercase()
                .starts_with("com.heyimteee.glance.dev")
        })
        .unwrap_or(false)
}

/// The Shadow contract environment for an app run.
pub fn shadow_contract_env(
    run_id: &str,
    heartbeat: &str,
    band_top: Option<f64>,
) -> Vec<(&'static str, String)> {
    let mut env = vec![
        ("STAGE_SHADOW", String::from("1")),
        ("STAGE_SHADOW_RUN_ID", run_id.to_owned()),
        ("STAGE_SHADOW_HEARTBEAT", heartbeat.to_owned()),
        ("STAGE_SHADOW_BADGE", String::from(SHADOW_BADGE)),
    ];
    if let Some(top) = band_top {
        env.push(("STAGE_SHADOW_BAND_TOP", format!("{top}")));
    }
    env
}

#[expect(
    clippy::expect_used,
    reason = "shadow script rule regex is a static valid pattern"
)]
fn regex_matches(pattern: &str, text: &str) -> bool {
    Regex::new(pattern)
        .expect("shadow script rule regex is valid")
        .is_match(text)
}

/// Refuse a Shadow script that violates the Stage-side safety contract. Returns every distinct
/// refusal reason; empty means the script passed the static guard.
pub fn check_shadow_script(script: &str) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    let lower = script.to_ascii_lowercase();

    if regex_matches(
        r"(?im)\bcaffeinate\b[^\n]*?\s-[a-z]*d[a-z]*(?:\s|[;&|]|$)",
        script,
    ) {
        problems.push(String::from(
            "caffeinate -d is refused: a display assertion is machine-wide",
        ));
    }
    if lower.contains("/applications/glance.app") {
        problems.push(String::from("touching /Applications/Glance.app is refused"));
    }
    if lower.contains("discord") {
        problems.push(String::from("Discord must not be touched"));
    }
    if regex_matches(r"(?i)\bsudo\b", script) {
        problems.push(String::from("sudo is refused"));
    }
    if regex_matches(r"(?i)\bosascript\b[^\n]*\badministrator\b", script) {
        problems.push(String::from(
            "osascript with administrator privileges is refused",
        ));
    }
    if regex_matches(r"(?i)\b(killall|pkill)\b", script) {
        problems.push(String::from(
            "name-based killall/pkill is refused; kill only checked PIDs",
        ));
    }
    if regex_matches(
        r"(?i)\bdefaults\b[^\n]*\bwrite\b[^\n]*(?:\bNSGlobalDomain\b|\b-globalDomain\b|(?:^|\s)-g(?:\s|$)|\bcom\.apple\.[A-Za-z0-9_.-]+|\bcom\.heyimteee\.glance(?:\.[A-Za-z0-9_.-]+)?)",
        script,
    ) {
        problems.push(String::from(
            "defaults write to NSGlobalDomain or a console domain is refused",
        ));
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Real-panel geometry reported by `mac/panelprobe.swift` for `NSScreen.main`. The JSON keys are
/// snake_case matching these field names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PanelGeometry {
    pub is_builtin: bool,
    pub display_id: u32,
    pub width: f64,
    pub height: f64,
    pub visible_x: f64,
    pub visible_y: f64,
    pub visible_width: f64,
    pub visible_height: f64,
    pub backing_scale: f64,
    pub max_fps: i64,
    pub safe_area_top: f64,
    pub aux_top_left_width: f64,
    pub aux_top_right_width: f64,
}

/// Evaluate the physical-panel checks a Shadow run can only prove on the console's real display.
/// A virtual Stage display fails physical_builtin_panel, hardware_notch_geometry and
/// dock_menubar_visible_frame even when it reports 120 Hz.
pub fn evaluate_panel_geometry(geometry: &PanelGeometry) -> Vec<PanelCheck> {
    let builtin = PanelCheck {
        name: String::from("physical_builtin_panel"),
        passed: geometry.is_builtin,
        detail: format!(
            "is_builtin={} display_id={} {}x{}",
            geometry.is_builtin, geometry.display_id, geometry.width, geometry.height
        ),
    };
    let refresh = PanelCheck {
        name: String::from("promotion_refresh_hz"),
        passed: geometry.max_fps >= 120,
        detail: format!("max_fps={} (>= 120)", geometry.max_fps),
    };
    let notch = PanelCheck {
        name: String::from("hardware_notch_geometry"),
        passed: geometry.safe_area_top > 0.0
            && geometry.aux_top_left_width > 0.0
            && geometry.aux_top_right_width > 0.0,
        detail: format!(
            "safe_area_top={} aux_top_left_width={} aux_top_right_width={}",
            geometry.safe_area_top, geometry.aux_top_left_width, geometry.aux_top_right_width
        ),
    };
    let visible = PanelCheck {
        name: String::from("dock_menubar_visible_frame"),
        passed: geometry.visible_height < geometry.height,
        detail: format!(
            "visible_x={} visible_y={} visible_width={} visible_height={} height={}",
            geometry.visible_x,
            geometry.visible_y,
            geometry.visible_width,
            geometry.visible_height,
            geometry.height
        ),
    };
    vec![builtin, refresh, notch, visible]
}

/// One physical-panel check recorded by a Shadow run (notch geometry, ProMotion, display memory,
/// Dock/menu-bar visible frame, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelCheck {
    pub name: String,
    pub passed: bool,
    #[serde(default)]
    pub detail: String,
}

/// Shadow run evidence on the real panel. `twin` evidence comes from the Stage Host run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowVerdict {
    /// Must be [`SHADOW_KIND`].
    pub kind: String,
    pub run_id: String,
    pub app_commit: String,
    pub app_binary_sha256: String,
    pub consent: String,
    /// Must be [`SHADOW_BADGE`].
    pub badge: String,
    pub rc: i32,
    /// `clean` on success.
    pub console_verdict: String,
    pub watcher_violations: u64,
    pub frontmost_hijacked: bool,
    pub physical_panel_checks: Vec<PanelCheck>,
    pub finished_at_unix_ms: u64,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_preflight() -> ShadowPreflightInput {
        ShadowPreflightInput {
            config_enabled: true,
            consent: String::from("owner said yes"),
            watcher_running: true,
            watcher_violation: false,
            console_watchdog_alive: true,
            active_call_or_device: false,
            existing_shadow_running: false,
        }
    }

    #[test]
    fn preflight_passes_only_when_every_gate_is_clean() {
        assert_eq!(validate_shadow_preflight(&good_preflight()), Ok(()));
    }

    #[test]
    fn preflight_refuses_disabled_config() {
        let mut input = good_preflight();
        input.config_enabled = false;
        let problems = validate_shadow_preflight(&input).expect_err("disabled");
        assert!(problems
            .iter()
            .any(|p| p.contains("shadow.enabled is false")));
    }

    #[test]
    fn preflight_refuses_empty_or_short_consent() {
        for consent in ["", "   ", "ok", "  ok  ", "abc"] {
            let mut input = good_preflight();
            input.consent = consent.to_owned();
            assert!(validate_shadow_preflight(&input).is_err(), "{consent:?}");
        }
        let mut input = good_preflight();
        input.consent = String::from("  yes!  ");
        assert_eq!(validate_shadow_preflight(&input), Ok(()));
    }

    #[test]
    fn preflight_refuses_each_live_guard_and_collects_all_reasons() {
        let mut input = good_preflight();
        input.watcher_running = false;
        input.watcher_violation = true;
        input.console_watchdog_alive = false;
        input.active_call_or_device = true;
        input.existing_shadow_running = true;
        let problems = validate_shadow_preflight(&input).expect_err("guards");
        assert_eq!(problems.len(), 5, "{problems:?}");
        let text = problems.join("\n");
        for needle in [
            "hidden watcher is not running",
            "hidden watcher reported a violation",
            "console watchdog is not alive",
            "call or device is active",
            "another Shadow run is already active",
        ] {
            assert!(text.contains(needle), "missing {needle}: {text}");
        }
    }

    #[test]
    fn contract_env_names_the_contract_and_optional_band() {
        let env = shadow_contract_env("shadow-1", "/tmp/hb", None);
        assert_eq!(
            env,
            vec![
                ("STAGE_SHADOW", "1".to_owned()),
                ("STAGE_SHADOW_RUN_ID", "shadow-1".to_owned()),
                ("STAGE_SHADOW_HEARTBEAT", "/tmp/hb".to_owned()),
                ("STAGE_SHADOW_BADGE", SHADOW_BADGE.to_owned()),
            ]
        );
        let env = shadow_contract_env("r", "/tmp/hb", Some(790.0));
        assert_eq!(env.last().map(|(_, v)| v.as_str()), Some("790"));
    }

    #[test]
    fn script_guard_accepts_safe_shadow_scripts() {
        for script in [
            "set -u\nopen -a Finder\n",
            "caffeinate -i true\n",
            "defaults read NSGlobalDomain\n",
            "defaults write com.example.shadow test 1\n",
            "osascript -e 'display notification \"shadow\"'\n",
            "kill 12345\n",
            "echo hidden-not-isolated\n",
        ] {
            assert_eq!(check_shadow_script(script), Ok(()), "{script}");
        }
    }

    #[test]
    fn script_guard_refuses_caffeinate_display_and_combinations() {
        for script in [
            "caffeinate -d sleep 5\n",
            "caffeinate -di\n",
            "/usr/bin/caffeinate -i -d\n",
            "caffeinate -i\ncaffeinate -disu\n",
            "caffeinate -di; sudo echo x\n",
        ] {
            let problems = check_shadow_script(script).expect_err(script);
            assert!(
                problems.iter().any(|p| p.contains("caffeinate -d")),
                "{script}: {problems:?}"
            );
        }
    }

    #[test]
    fn script_guard_refuses_protected_paths_and_privilege_escalation() {
        let cases = [
            ("open -a /Applications/Glance.app", "Glance.app"),
            ("open -a /Applications/Glance.app --args", "Glance.app"),
            ("pkill Discord", "Discord"),
            ("echo discord", "Discord"),
            ("sudo echo hi", "sudo"),
            (
                "osascript -e 'do shell script \"x\" with administrator privileges'",
                "administrator",
            ),
            ("killall Glance", "killall/pkill"),
            ("pkill -f shadow", "killall/pkill"),
        ];
        for (script, needle) in cases {
            let problems = check_shadow_script(script).expect_err(script);
            assert!(
                problems.iter().any(|p| p.contains(needle)),
                "{script}: {problems:?}"
            );
        }
    }

    #[test]
    fn script_guard_refuses_defaults_writes_to_global_and_console_domains() {
        for script in [
            "defaults write NSGlobalDomain AppleInterfaceStyle Dark\n",
            "defaults write -g AppleShowAllExtensions -bool true\n",
            "defaults -currentHost write com.apple.dock autohide -bool true\n",
            "defaults write com.apple.WindowManager GloballyEnabled -bool true\n",
            "defaults write com.heyimteee.glance.dock test 1\n",
        ] {
            let problems = check_shadow_script(script).expect_err(script);
            assert!(
                problems.iter().any(|p| p.contains("defaults write")),
                "{script}: {problems:?}"
            );
        }
    }

    #[test]
    fn shadow_schema_round_trips_through_json() {
        let verdict = ShadowVerdict {
            kind: SHADOW_KIND.to_owned(),
            run_id: "shadow-1".to_owned(),
            app_commit: "abc".to_owned(),
            app_binary_sha256: "sha".to_owned(),
            consent: "owner said yes".to_owned(),
            badge: SHADOW_BADGE.to_owned(),
            rc: 0,
            console_verdict: "clean".to_owned(),
            watcher_violations: 0,
            frontmost_hijacked: false,
            physical_panel_checks: vec![PanelCheck {
                name: "notch_geometry".to_owned(),
                passed: true,
                detail: String::new(),
            }],
            finished_at_unix_ms: 123,
            notes: vec![],
        };
        let json = serde_json::to_string(&verdict).expect("serialize");
        let back: ShadowVerdict = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, verdict);
    }
    fn real_panel_geometry() -> PanelGeometry {
        PanelGeometry {
            is_builtin: true,
            display_id: 1,
            width: 1512.0,
            height: 982.0,
            visible_x: 0.0,
            visible_y: 0.0,
            visible_width: 1512.0,
            visible_height: 944.0,
            backing_scale: 2.0,
            max_fps: 120,
            safe_area_top: 38.0,
            aux_top_left_width: 224.0,
            aux_top_right_width: 224.0,
        }
    }

    fn virtual_display_geometry() -> PanelGeometry {
        PanelGeometry {
            is_builtin: false,
            display_id: 2,
            width: 1800.0,
            height: 1169.0,
            visible_x: 0.0,
            visible_y: 0.0,
            visible_width: 1800.0,
            visible_height: 1169.0,
            backing_scale: 2.0,
            max_fps: 120,
            safe_area_top: 0.0,
            aux_top_left_width: 0.0,
            aux_top_right_width: 0.0,
        }
    }

    #[test]
    fn physical_notched_120hz_panel_passes_all_panel_checks() {
        let checks = evaluate_panel_geometry(&real_panel_geometry());
        let names: Vec<&str> = checks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "physical_builtin_panel",
                "promotion_refresh_hz",
                "hardware_notch_geometry",
                "dock_menubar_visible_frame"
            ]
        );
        assert!(checks.iter().all(|c| c.passed), "{checks:?}");
    }

    #[test]
    fn virtual_display_without_notch_fails_physical_checks() {
        let checks = evaluate_panel_geometry(&virtual_display_geometry());
        let verdict = |name: &str| {
            checks
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("missing {name}"))
                .passed
        };
        assert!(!verdict("physical_builtin_panel"));
        assert!(verdict("promotion_refresh_hz"));
        assert!(!verdict("hardware_notch_geometry"));
        assert!(!verdict("dock_menubar_visible_frame"));
        assert!(checks
            .iter()
            .find(|c| c.name == "hardware_notch_geometry")
            .unwrap()
            .detail
            .contains("safe_area_top=0"));
    }

    #[test]
    fn low_refresh_or_partial_notch_fails_relevant_check() {
        let mut geometry = real_panel_geometry();
        geometry.max_fps = 60;
        geometry.aux_top_right_width = 0.0;
        let checks = evaluate_panel_geometry(&geometry);
        assert!(
            !checks
                .iter()
                .find(|c| c.name == "promotion_refresh_hz")
                .unwrap()
                .passed
        );
        assert!(
            !checks
                .iter()
                .find(|c| c.name == "hardware_notch_geometry")
                .unwrap()
                .passed
        );
        assert!(
            checks
                .iter()
                .find(|c| c.name == "physical_builtin_panel")
                .unwrap()
                .passed
        );
    }

    #[test]
    fn panel_geometry_round_trips_the_panelprobe_json_shape() {
        let json = r#"{"is_builtin":true,"display_id":1,"width":1512.0,"height":982.0,"visible_x":0.0,"visible_y":0.0,"visible_width":1512.0,"visible_height":944.0,"backing_scale":2.0,"max_fps":120,"safe_area_top":38.0,"aux_top_left_width":224.0,"aux_top_right_width":224.0}"#;
        let geometry: PanelGeometry = serde_json::from_str(json).expect("panelprobe json");
        assert_eq!(geometry, real_panel_geometry());
    }
    #[test]
    fn frontmost_hijack_matches_dev_bundles_only() {
        for dev in [
            Some("com.heyimteee.glance.dev"),
            Some("  COM.HEYIMTEEE.GLANCE.DEV  "),
            Some("com.heyimteee.glance.dev.peer"),
        ] {
            assert!(is_shadow_frontmost_hijack(dev), "{dev:?}");
        }
        for normal in [
            None,
            Some(""),
            Some("   "),
            Some("com.apple.finder"),
            Some("com.apple.Safari"),
            Some("com.heyimteee.glance"),
            Some("net.imput.helium"),
        ] {
            assert!(!is_shadow_frontmost_hijack(normal), "{normal:?}");
        }
    }
}
