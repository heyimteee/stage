//! Declarative profile apply-plan compiler and provisioning pipeline. Maps the built-in
//! macOS 26B131 toggle catalog to verified launchd/defaults/GUI steps and composes the narrow
//! privileged helper plans. Every command is an exact shell-free argv vector.

use serde::{Deserialize, Serialize};

use crate::approvals::ApprovalRequest;
use crate::helper::{plan_helper_op, HelperOp, HelperPlan};
use crate::profile::{builtin_catalog, validate_profile, StageKind, StageProfile, ToggleScope};
use crate::security::protected::is_protected;
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchdDomain {
    Gui,
    User,
}

impl LaunchdDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            LaunchdDomain::Gui => "gui",
            LaunchdDomain::User => "user",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum ApplyStep {
    LaunchctlDisable {
        domain: LaunchdDomain,
        uid: u32,
        label: String,
        argv: Vec<String>,
    },
    LaunchctlEnable {
        domain: LaunchdDomain,
        uid: u32,
        label: String,
        argv: Vec<String>,
    },
    DefaultsWrite {
        domain: String,
        key: String,
        value_type: String,
        value: String,
        argv: Vec<String>,
    },
    ManualGuiStep {
        toggle_id: String,
        enabled: bool,
        instruction: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyPlan {
    pub profile_name: String,
    pub profile_hash: String,
    pub uid: u32,
    pub kind: StageKind,
    pub estimated_rss_mb: u64,
    pub disable_labels: Vec<String>,
    pub enable_labels: Vec<String>,
    pub steps: Vec<ApplyStep>,
    pub manual_steps: Vec<ApplyStep>,
    pub badges: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionPlan {
    pub apply_plan: ApplyPlan,
    pub helper_plans: Vec<HelperPlan>,
}

fn launchd_labels(toggle_id: &str) -> Vec<(LaunchdDomain, &'static str)> {
    match toggle_id {
        "now_playing" => vec![(LaunchdDomain::Gui, "com.apple.mediaremoteagent")],
        "finder_quicklook" => vec![(LaunchdDomain::Gui, "com.apple.quicklook.ThumbnailsAgent")],
        "airdrop_sharing" => vec![
            (LaunchdDomain::Gui, "com.apple.sharingd"),
            (LaunchdDomain::Gui, "com.apple.rapportd"),
        ],
        "handoff" => vec![(LaunchdDomain::Gui, "com.apple.coreservices.useractivityd")],
        "spotlight" => vec![
            (LaunchdDomain::Gui, "com.apple.corespotlightd"),
            (
                LaunchdDomain::Gui,
                "com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9",
            ),
            (LaunchdDomain::User, "com.apple.metadata.mdbulkimport"),
            (LaunchdDomain::Gui, "com.apple.spotlightknowledged.updater"),
        ],
        "siri_ai" => vec![
            (LaunchdDomain::Gui, "com.apple.campo"),
            (LaunchdDomain::Gui, "com.apple.siriinferenced"),
            (LaunchdDomain::Gui, "com.apple.siriknowledged"),
            (LaunchdDomain::Gui, "com.apple.assistantd"),
            (LaunchdDomain::Gui, "com.apple.siriactionsd"),
            (LaunchdDomain::Gui, "com.apple.assistant_cdmd"),
            (LaunchdDomain::Gui, "com.apple.suggestd"),
            (LaunchdDomain::Gui, "com.apple.hybridsearchd"),
        ],
        "media_analysis" => vec![
            (LaunchdDomain::Gui, "com.apple.mediaanalysisd"),
            (LaunchdDomain::Gui, "com.apple.photoanalysisd"),
            (LaunchdDomain::Gui, "com.apple.photolibraryd"),
        ],
        "icloud_agents" => vec![
            (LaunchdDomain::Gui, "com.apple.amsengagementd"),
            (LaunchdDomain::Gui, "com.apple.cloudd"),
            (LaunchdDomain::Gui, "com.apple.icloud.searchpartyuseragent"),
            (LaunchdDomain::Gui, "com.apple.amsaccountsd"),
            (LaunchdDomain::Gui, "com.apple.findmy.findmylocateagent"),
            (LaunchdDomain::Gui, "com.apple.itunescloudd"),
            (
                LaunchdDomain::Gui,
                "com.apple.icloud.findmydeviced.findmydevice-user-agent",
            ),
            (LaunchdDomain::Gui, "com.apple.familycircled"),
            (LaunchdDomain::Gui, "com.apple.appleaccountd"),
            (LaunchdDomain::Gui, "com.apple.bird"),
            (LaunchdDomain::Gui, "com.apple.akd"),
            (LaunchdDomain::Gui, "com.apple.cloudphotod"),
            (LaunchdDomain::Gui, "com.apple.cksharingmanagementd"),
        ],
        _ => Vec::new(),
    }
}

/// Slice-1 interim allowed `(domain, label)` pairs for `seed-golden-home` (bare-security
/// contract §0.19): `stage_only` builtin catalog entries, domain-bound to `gui/`, minus
/// protected labels and UUID-suffixed labels.
pub fn interim_seed_gui_labels() -> &'static [&'static str] {
    static LABELS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    LABELS
        .get_or_init(|| {
            let mut labels = Vec::new();
            for entry in builtin_catalog()
                .into_iter()
                .filter(|entry| entry.scope == ToggleScope::StageOnly)
            {
                for (domain, label) in launchd_labels(&entry.id) {
                    if domain == LaunchdDomain::Gui
                        && !is_protected(label)
                        && !crate::security::has_uuid_segment(label)
                    {
                        labels.push(label);
                    }
                }
            }
            labels
        })
        .as_slice()
}

/// True when `(domain, label)` is in the Slice-1 interim `seed-golden-home` allowlist (§0.19).
pub fn is_allowed_interim_seed_label(domain: LaunchdDomain, label: &str) -> bool {
    domain == LaunchdDomain::Gui && interim_seed_gui_labels().contains(&label)
}

struct DefaultsSpec {
    domain: &'static str,
    key: &'static str,
    value_type: &'static str,
    value: &'static str,
}

fn defaults_write(toggle_id: &str, enabled: bool) -> Option<DefaultsSpec> {
    match toggle_id {
        "screen_saver" => Some(DefaultsSpec {
            domain: "com.apple.screensaver",
            key: "idleTime",
            value_type: "int",
            // 0 disables the idle screen saver; 300 s is the enabled 5-minute default.
            value: if enabled { "300" } else { "0" },
        }),
        "app_nap" => Some(DefaultsSpec {
            domain: "NSGlobalDomain",
            key: "NSAppSleepDisabled",
            value_type: "bool",
            // NSAppSleepDisabled=true turns App Nap off; false allows App Nap throttling.
            value: if enabled { "false" } else { "true" },
        }),
        _ => None,
    }
}

fn manual_instruction(toggle_id: &str, enabled: bool) -> Option<String> {
    match toggle_id {
        "batteries" => Some(if enabled {
            String::from(
                "In Notification Center > Edit Widgets, keep/add the Batteries widget (BatteriesAvocadoWidgetExtension).",
            )
        } else {
            String::from(
                "In Notification Center > Edit Widgets, remove the Batteries widget (BatteriesAvocadoWidgetExtension).",
            )
        }),
        "widgets" => Some(if enabled {
            String::from(
                "In Notification Center > Edit Widgets, add back the non-Batteries desktop and Notification Center widgets.",
            )
        } else {
            String::from(
                "In Notification Center > Edit Widgets, remove all non-Batteries desktop and Notification Center widgets; do not hand-edit chronod stores.",
            )
        }),
        "notifications" => Some(if enabled {
            String::from(
                "In Settings > Notifications, keep banner delivery enabled as desired for the stage's apps.",
            )
        } else {
            String::from(
                "In Settings > Notifications, set notification banner delivery to None for apps or enable a Focus/Do Not Disturb profile with notifications withheld.",
            )
        }),
        _ => None,
    }
}

/// Compile a validated profile into an apply plan for a stage account with `uid`.
pub fn compile_apply_plan(profile: &StageProfile, uid: u32) -> Result<ApplyPlan> {
    let validation = validate_profile(profile);
    if !validation.ok {
        return Err(Error::Refused(validation.errors));
    }
    if uid < 502 {
        return Err(Error::Refused(vec![format!(
            "uid {uid} is below 502 (console uid 501 and system uids are protected by R1)"
        )]));
    }

    let catalog = builtin_catalog();
    let mut disable_labels = Vec::new();
    let mut enable_labels = Vec::new();
    let mut steps = Vec::new();
    let mut manual_steps = Vec::new();
    let mut warnings = validation.warnings;

    for entry in catalog
        .iter()
        .filter(|entry| entry.scope == ToggleScope::StageOnly)
    {
        let enabled = profile
            .enabled_toggles
            .iter()
            .any(|toggle| toggle == &entry.id);

        let mut mapped = false;
        for (domain, label) in launchd_labels(&entry.id) {
            mapped = true;
            if is_protected(label) {
                return Err(Error::Refused(vec![format!(
                    "refusing to emit an action for protected label {label}"
                )]));
            }
            let target = format!("{}/{}/{}", domain.as_str(), uid, label);
            if enabled {
                enable_labels.push(label.to_owned());
                steps.push(ApplyStep::LaunchctlEnable {
                    domain,
                    uid,
                    label: label.to_owned(),
                    argv: vec![
                        String::from("/bin/launchctl"),
                        String::from("enable"),
                        target,
                    ],
                });
            } else {
                disable_labels.push(label.to_owned());
                steps.push(ApplyStep::LaunchctlDisable {
                    domain,
                    uid,
                    label: label.to_owned(),
                    argv: vec![
                        String::from("/bin/launchctl"),
                        String::from("disable"),
                        target,
                    ],
                });
            }
        }

        if let Some(spec) = defaults_write(&entry.id, enabled) {
            mapped = true;
            let flag = format!("-{}", spec.value_type);
            steps.push(ApplyStep::DefaultsWrite {
                domain: spec.domain.to_owned(),
                key: spec.key.to_owned(),
                value_type: spec.value_type.to_owned(),
                value: spec.value.to_owned(),
                argv: vec![
                    String::from("/usr/bin/defaults"),
                    String::from("write"),
                    spec.domain.to_owned(),
                    spec.key.to_owned(),
                    flag,
                    spec.value.to_owned(),
                ],
            });
        }

        if let Some(instruction) = manual_instruction(&entry.id, enabled) {
            mapped = true;
            manual_steps.push(ApplyStep::ManualGuiStep {
                toggle_id: entry.id.clone(),
                enabled,
                instruction,
            });
        }

        if !mapped {
            warnings.push(format!(
                "catalog toggle {} has no apply mapping in this compiler",
                entry.id
            ));
        }
    }

    Ok(ApplyPlan {
        profile_name: profile.name.clone(),
        profile_hash: validation.profile_hash,
        uid,
        kind: profile.kind,
        estimated_rss_mb: validation.estimated_rss_mb,
        disable_labels,
        enable_labels,
        steps,
        manual_steps,
        badges: validation.badges,
        warnings,
    })
}

/// Compile the full provisioning pipeline: the apply plan plus helper plans for creating the
/// stage account and seeding its golden home with the pre-login disable labels.
pub fn compile_provision_plan(
    profile: &StageProfile,
    account: &str,
    uid: u32,
    full_name: &str,
    approval: Option<&ApprovalRequest>,
    now_unix: u64,
) -> Result<ProvisionPlan> {
    let apply_plan = compile_apply_plan(profile, uid)?;
    let create = plan_helper_op(
        HelperOp::CreateStageAccount {
            account: account.to_owned(),
            uid,
            full_name: full_name.to_owned(),
            admin: profile.admin,
        },
        approval,
        now_unix,
    )?;
    let seed_labels: Vec<String> = apply_plan
        .steps
        .iter()
        .filter_map(|step| match step {
            ApplyStep::LaunchctlDisable {
                domain: LaunchdDomain::Gui,
                label,
                ..
            } if !crate::security::has_uuid_segment(label) => Some(label.clone()),
            _ => None,
        })
        .collect();
    let seed = plan_helper_op(
        HelperOp::SeedGoldenHome {
            account: account.to_owned(),
            uid,
            profile_hash: apply_plan.profile_hash.clone(),
            prelogin_disable_labels: seed_labels,
        },
        None,
        now_unix,
    )?;
    Ok(ProvisionPlan {
        apply_plan,
        helper_plans: vec![create, seed],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::{ApprovalKind, ApprovalRequest, ApprovalStatus};
    use crate::profile::{preset_profile, Preset};

    fn assert_shell_free(argv: &[String]) {
        assert!(!argv.is_empty());
        for arg in argv {
            assert!(!matches!(arg.as_str(), "sh" | "bash" | "zsh" | "-c"));
            assert!(!arg.contains('\n'));
        }
    }

    fn assert_plan_shell_free(plan: &ApplyPlan) {
        for step in plan.steps.iter().chain(plan.manual_steps.iter()) {
            match step {
                ApplyStep::LaunchctlDisable { argv, .. }
                | ApplyStep::LaunchctlEnable { argv, .. }
                | ApplyStep::DefaultsWrite { argv, .. } => assert_shell_free(argv),
                ApplyStep::ManualGuiStep { .. } => {}
            }
        }
    }

    #[test]
    fn keep_floor_labels_are_all_protected_by_the_single_catalog() {
        for required in [
            "com.apple.SystemUIServer.agent",
            "com.apple.Finder",
            "com.apple.Dock.agent",
            "com.apple.controlcenter",
            "com.apple.notificationcenterui.agent",
            "com.apple.pboard",
            "com.apple.universalaccessd",
            "com.apple.tccd",
            "com.apple.secd",
            "com.apple.trustd.agent",
            "com.apple.lsd",
            "com.apple.cfprefsd",
            "com.apple.distnoted.xpc.agent",
            "com.apple.wallpaper.agent",
            "com.apple.WindowManager.agent",
            "dev.stage.runner.session",
            "dev.glance.lab.twin-runner",
        ] {
            assert!(is_protected(required), "{required}");
        }
    }

    #[test]
    fn compile_apply_plan_refuses_invalid_profiles_and_uid_below_502() {
        let mut invalid = preset_profile("bad", StageKind::Twin, Preset::Custom);
        invalid.enabled_toggles = vec![String::from("wifi")];
        let error = compile_apply_plan(&invalid, 502).expect_err("invalid profile");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        assert!(error.to_string().contains("machine-wide blocked"));

        let lean = preset_profile("lean", StageKind::Twin, Preset::Lean);
        for uid in [0, 501] {
            let error = compile_apply_plan(&lean, uid).expect_err("uid < 502");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");
            assert!(error.to_string().contains("below 502"));
        }
    }

    #[test]
    fn lean_emits_full_trim_labels_with_zero_floor_overlap_and_defaults_off() {
        let lean = preset_profile("lean", StageKind::Twin, Preset::Lean);
        let plan = compile_apply_plan(&lean, 502).expect("lean plan");
        assert_eq!(plan.profile_name, "lean");
        assert_eq!(plan.uid, 502);
        assert_eq!(plan.kind, StageKind::Twin);
        assert_eq!(plan.estimated_rss_mb, 1650);
        assert!(plan.enable_labels.is_empty());
        assert_eq!(plan.disable_labels.len(), 33);

        let expected = [
            "com.apple.mediaremoteagent",
            "com.apple.quicklook.ThumbnailsAgent",
            "com.apple.sharingd",
            "com.apple.rapportd",
            "com.apple.coreservices.useractivityd",
            "com.apple.corespotlightd",
            "com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9",
            "com.apple.metadata.mdbulkimport",
            "com.apple.spotlightknowledged.updater",
            "com.apple.campo",
            "com.apple.siriinferenced",
            "com.apple.siriknowledged",
            "com.apple.assistantd",
            "com.apple.siriactionsd",
            "com.apple.assistant_cdmd",
            "com.apple.suggestd",
            "com.apple.hybridsearchd",
            "com.apple.mediaanalysisd",
            "com.apple.photoanalysisd",
            "com.apple.photolibraryd",
            "com.apple.amsengagementd",
            "com.apple.cloudd",
            "com.apple.icloud.searchpartyuseragent",
            "com.apple.amsaccountsd",
            "com.apple.findmy.findmylocateagent",
            "com.apple.itunescloudd",
            "com.apple.icloud.findmydeviced.findmydevice-user-agent",
            "com.apple.familycircled",
            "com.apple.appleaccountd",
            "com.apple.bird",
            "com.apple.akd",
            "com.apple.cloudphotod",
            "com.apple.cksharingmanagementd",
        ];
        for label in expected {
            assert!(
                plan.disable_labels.iter().any(|item| item == label),
                "missing label {label}"
            );
        }

        for label in &plan.disable_labels {
            assert!(!is_protected(label), "floor label {label}");
        }
        for step in &plan.steps {
            if let ApplyStep::LaunchctlDisable {
                domain,
                uid,
                label,
                argv,
            } = step
            {
                assert!(!is_protected(label), "floor step {label}");
                assert_eq!(*uid, 502);
                assert_eq!(
                    argv,
                    &vec![
                        String::from("/bin/launchctl"),
                        String::from("disable"),
                        format!("{}/502/{label}", domain.as_str()),
                    ]
                );
            }
        }
        assert_plan_shell_free(&plan);
        assert!(plan
            .steps
            .iter()
            .all(|step| !matches!(step, ApplyStep::ManualGuiStep { .. })));
        assert_eq!(plan.manual_steps.len(), 3);
        assert!(plan
            .manual_steps
            .iter()
            .all(|step| matches!(step, ApplyStep::ManualGuiStep { enabled: false, .. })));

        let mut screen_saver = None;
        let mut app_nap = None;
        for step in &plan.steps {
            if let ApplyStep::DefaultsWrite {
                domain,
                key,
                value_type,
                value,
                argv,
            } = step
            {
                if domain == "com.apple.screensaver" {
                    screen_saver = Some((key, value_type, value, argv));
                }
                if domain == "NSGlobalDomain" {
                    app_nap = Some((key, value_type, value, argv));
                }
            }
        }
        let (key, value_type, value, argv) = screen_saver.expect("screen_saver defaults");
        assert_eq!(key, "idleTime");
        assert_eq!(value_type, "int");
        assert_eq!(value, "0");
        assert_eq!(
            argv,
            &vec![
                "/usr/bin/defaults",
                "write",
                "com.apple.screensaver",
                "idleTime",
                "-int",
                "0"
            ]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
        );
        let (key, value_type, value, argv) = app_nap.expect("app_nap defaults");
        assert_eq!(key, "NSAppSleepDisabled");
        assert_eq!(value_type, "bool");
        assert_eq!(value, "true");
        assert_shell_free(argv);
    }

    #[test]
    fn realistic_enables_spotlight_and_now_playing_and_omits_their_labels() {
        let realistic = preset_profile("realistic", StageKind::Twin, Preset::Realistic);
        let plan = compile_apply_plan(&realistic, 503).expect("realistic plan");
        assert_eq!(plan.estimated_rss_mb, 1932);
        for label in [
            "com.apple.mediaremoteagent",
            "com.apple.quicklook.ThumbnailsAgent",
            "com.apple.corespotlightd",
            "com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9",
            "com.apple.metadata.mdbulkimport",
            "com.apple.spotlightknowledged.updater",
        ] {
            assert!(
                plan.enable_labels.iter().any(|item| item == label),
                "{label}"
            );
            assert!(
                !plan.disable_labels.iter().any(|item| item == label),
                "{label} must not be disabled"
            );
        }
        assert_eq!(plan.enable_labels.len(), 6);
        assert_eq!(plan.disable_labels.len(), 27);
        for label in &plan.enable_labels {
            assert!(!plan.disable_labels.contains(label));
        }
        for label in &plan.disable_labels {
            assert!(!is_protected(label), "{label}");
        }
        let enable_steps = plan
            .steps
            .iter()
            .filter(|step| matches!(step, ApplyStep::LaunchctlEnable { .. }))
            .count();
        let disable_steps = plan
            .steps
            .iter()
            .filter(|step| matches!(step, ApplyStep::LaunchctlDisable { .. }))
            .count();
        assert_eq!(enable_steps, 6);
        assert_eq!(disable_steps, 27);
        let manual_enabled: Vec<&str> = plan
            .manual_steps
            .iter()
            .filter_map(|step| match step {
                ApplyStep::ManualGuiStep {
                    toggle_id, enabled, ..
                } if *enabled => Some(toggle_id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(manual_enabled, vec!["batteries", "notifications"]);
        for step in &plan.steps {
            if let ApplyStep::LaunchctlEnable {
                domain,
                uid,
                label,
                argv,
            } = step
            {
                assert_eq!(*uid, 503);
                let expected_target = format!("{}/503/{label}", domain.as_str());
                assert_eq!(argv[0], "/bin/launchctl");
                assert_eq!(argv[1], "enable");
                assert_eq!(argv[2], expected_target);
            }
        }
        assert_plan_shell_free(&plan);
    }

    #[test]
    fn all_stage_only_toggles_enabled_emits_only_enable_steps_and_manual_on_steps() {
        let mut all = preset_profile("all-on", StageKind::Twin, Preset::Custom);
        all.enabled_toggles = vec![
            "now_playing",
            "batteries",
            "finder_quicklook",
            "airdrop_sharing",
            "handoff",
            "spotlight",
            "siri_ai",
            "media_analysis",
            "widgets",
            "icloud_agents",
            "notifications",
            "screen_saver",
            "app_nap",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let plan = compile_apply_plan(&all, 502).expect("all enabled plan");
        assert!(plan.disable_labels.is_empty());
        assert_eq!(plan.enable_labels.len(), 33);
        assert_eq!(plan.manual_steps.len(), 3);
        assert!(plan
            .manual_steps
            .iter()
            .all(|step| matches!(step, ApplyStep::ManualGuiStep { enabled: true, .. })));
        assert!(plan
            .steps
            .iter()
            .all(|step| !matches!(step, ApplyStep::LaunchctlDisable { .. })));
        assert_eq!(
            plan.steps
                .iter()
                .filter(|step| matches!(step, ApplyStep::LaunchctlEnable { .. }))
                .count(),
            33
        );
        let mut screensaver = None;
        let mut appnap = None;
        for step in &plan.steps {
            if let ApplyStep::DefaultsWrite { domain, value, .. } = step {
                if domain == "com.apple.screensaver" {
                    screensaver = Some(value.as_str());
                }
                if domain == "NSGlobalDomain" {
                    appnap = Some(value.as_str());
                }
            }
        }
        assert_eq!(screensaver, Some("300"));
        assert_eq!(appnap, Some("false"));
        assert!(plan.warnings.is_empty());
        assert_plan_shell_free(&plan);
    }

    #[test]
    fn shadow_profiles_carry_shadow_badge_and_zero_base_rss() {
        let shadow = preset_profile("shadow-lean", StageKind::Shadow, Preset::Lean);
        let plan = compile_apply_plan(&shadow, 502).expect("shadow plan");
        assert_eq!(plan.kind, StageKind::Shadow);
        assert_eq!(plan.estimated_rss_mb, 0);
        assert_eq!(plan.badges, vec!["hidden, not isolated"]);
    }

    fn approved_request(id: &str, stage: &str, expires_at_unix: u64) -> ApprovalRequest {
        ApprovalRequest {
            id: id.to_owned(),
            stage: stage.to_owned(),
            kind: ApprovalKind::AdminEscalation,
            requested_by: String::from("agent-a"),
            reason: String::from("admin create"),
            command: String::from("stage-helper create-account"),
            risk_badge: String::from("elevated"),
            created_at_unix: 1,
            expires_at_unix,
            status: ApprovalStatus::Approved,
            decided_by: Some(String::from("owner")),
            decided_at_unix: Some(2),
            decision_note: Some(String::from("ok")),
        }
    }

    #[test]
    fn provision_plan_combines_apply_and_helper_plans_and_admin_requires_approval() {
        let lean = preset_profile("lean-twin", StageKind::Twin, Preset::Lean);
        let provision =
            compile_provision_plan(&lean, "glance-stage", 502, "Glance Stage", None, 100)
                .expect("non-admin provision");
        assert_eq!(provision.helper_plans.len(), 2);
        assert!(!provision.helper_plans[0].requires_approval);
        assert_eq!(provision.helper_plans[0].approval_id, None);
        assert!(matches!(
            provision.helper_plans[0].op,
            HelperOp::CreateStageAccount {
                admin: false,
                uid: 502,
                ..
            }
        ));
        assert_shell_free(&provision.helper_plans[0].argv);
        assert!(!provision.helper_plans[1].requires_approval);
        match &provision.helper_plans[1].op {
            HelperOp::SeedGoldenHome {
                account,
                uid,
                profile_hash,
                prelogin_disable_labels,
            } => {
                assert_eq!(account, "glance-stage");
                assert_eq!(*uid, 502);
                assert_eq!(profile_hash, &provision.apply_plan.profile_hash);
                assert_eq!(prelogin_disable_labels.len(), 31);
                assert!(prelogin_disable_labels
                    .iter()
                    .all(|label| is_allowed_interim_seed_label(LaunchdDomain::Gui, label)));
            }
            other => panic!("unexpected seed helper op {other:?}"),
        }
        assert_shell_free(&provision.helper_plans[1].argv);

        let mut admin = preset_profile("admin-twin", StageKind::Twin, Preset::Lean);
        admin.admin = true;
        let error = compile_provision_plan(&admin, "glance-admin", 510, "Glance Admin", None, 100)
            .expect_err("admin requires approval");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        assert!(error.to_string().contains("ApprovalRequest"));

        let pending = {
            let mut request = approved_request("apr-1", "glance-admin", 1000);
            request.status = ApprovalStatus::Pending;
            request
        };
        assert!(compile_provision_plan(
            &admin,
            "glance-admin",
            510,
            "Glance Admin",
            Some(&pending),
            100
        )
        .is_err());

        let approved = approved_request("apr-1", "glance-admin", 1000);
        let provision = compile_provision_plan(
            &admin,
            "glance-admin",
            510,
            "Glance Admin",
            Some(&approved),
            100,
        )
        .expect("admin provision");
        assert!(provision.helper_plans[0].requires_approval);
        assert_eq!(
            provision.helper_plans[0].approval_id.as_deref(),
            Some("apr-1")
        );
        assert!(provision.helper_plans[1].approval_id.is_none());
        assert_shell_free(&provision.helper_plans[0].argv);

        assert!(compile_provision_plan(&lean, "bad name", 502, "X", None, 100).is_err());
        assert!(compile_provision_plan(&lean, "glance-stage", 501, "X", None, 100).is_err());
    }
}
