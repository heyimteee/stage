use crate::*;

pub(crate) fn format_plan_human(value: &Value) -> String {
    let mut lines = vec![format!(
        "plan {} hash={} modes={} profile={}",
        value["plan_version"],
        value["plan_hash"].as_str().unwrap_or("-"),
        value["requested"]["modes"]
            .as_array()
            .map(|modes| modes
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","))
            .unwrap_or_default(),
        value["requested"]["profile"].as_str().unwrap_or("-"),
    )];
    if let Some(refusals) = value["refusals"].as_array() {
        for refusal in refusals {
            lines.push(format!(
                "refusal {} {}: {}",
                refusal["code"].as_str().unwrap_or("-"),
                refusal["mode"].as_str().unwrap_or("*"),
                refusal["message"].as_str().unwrap_or("")
            ));
        }
    }
    lines.join("\n")
}

pub(crate) fn discover_manifest(
    explicit: Option<&Path>,
) -> std::result::Result<stage_project::DiscoveredStagefile, StagefileError> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let env_file = std::env::var_os("STAGE_FILE").map(PathBuf::from);
    stage_project::discover_with(explicit, env_file.as_deref(), &cwd)
}

pub(crate) fn manifest_file(
    file: Option<&Path>,
) -> std::result::Result<LoadedStagefile, StagefileError> {
    let discovered = discover_manifest(file)?;
    stage_project::load_discovered(discovered)
}

pub(crate) fn discovered_app_cooperation() -> mode_contract::AppCooperation {
    discover_manifest(None)
        .ok()
        .and_then(|discovered| stage_project::load_discovered(discovered).ok())
        .and_then(|loaded| loaded.manifest.app.map(|app| app.cooperation))
        .unwrap_or(mode_contract::AppCooperation::Unknown)
}

pub(crate) fn cmd_modes(cli: &Cli, mode: Option<&str>) -> Result<i32> {
    let probe_facts = sip::probe_host_facts();
    let report = mode_contract::modes_report_with(
        &probe_facts,
        discovered_app_cooperation(),
        mode_contract::ObservationPolicy::Real,
    );
    let report_value = serde_json::to_value(&report).unwrap_or(Value::Null);
    if let Some(mode_text) = mode {
        let mode_id = match parse_mode_arg(mode_text, "/mode") {
            Ok(mode) => mode,
            Err(error) => {
                let envelope = stagefile_failure_envelope("stage.modes", None, error);
                return Ok(print_envelope(cli, &envelope, |_| String::new()));
            }
        };
        if let Some(entry) = report.modes.iter().find(|entry| entry.id == mode_id) {
            if entry.status != mode_contract::ProbeState::Available {
                let code = entry
                    .reason_code
                    .unwrap_or(ErrorCode::CapabilityModeUnavailable);
                let default_remediation = Remediation::for_code(
                    code,
                    format!(
                        "Mode {mode_id} availability status is {}; resolve it and re-run stage modes.",
                        entry.status.as_str()
                    ),
                )
                .step(RemediationStep::stage_command(
                    "modes",
                    &["stage", "modes", "--json"],
                ));
                let remediation = entry.remediation.clone().unwrap_or(default_remediation);
                let error = StageError::new(
                    code,
                    Phase::Preflight,
                    entry.reason.clone().unwrap_or_else(|| {
                        format!("mode {mode_id} status is {}", entry.status.as_str())
                    }),
                )
                .with_id("e1")
                .with_remediation(remediation);
                let envelope = failure_envelope(
                    "stage.modes",
                    Some(mode_id.to_string()),
                    vec![error],
                    Some(report_value.clone()),
                );
                return Ok(print_envelope(cli, &envelope, |_| String::new()));
            }
        }
        let envelope = ErrorEnvelope::success(
            deterministic_ctx("stage.modes", Some(mode_id.to_string())),
            report_value,
            CleanupReport::not_required(),
        );
        return Ok(print_envelope(cli, &envelope, |value| {
            let status = value["modes"]
                .as_array()
                .and_then(|modes| modes.iter().find(|entry| entry["id"] == mode_id.as_str()))
                .and_then(|entry| entry["status"].as_str())
                .unwrap_or("unprobed");
            format!(
                "mode {mode_id} status={status} capabilities={}",
                CapabilityId::ALL.len()
            )
        }));
    }
    let envelope = ErrorEnvelope::success(
        deterministic_ctx("stage.modes", None),
        report_value,
        CleanupReport::not_required(),
    );
    Ok(print_envelope(cli, &envelope, |value| {
        let lines: Vec<String> = value["modes"]
            .as_array()
            .map(|modes| {
                modes
                    .iter()
                    .map(|entry| {
                        format!(
                            "{}: status={} available={}{}",
                            entry["id"].as_str().unwrap_or("?"),
                            entry["status"].as_str().unwrap_or("?"),
                            entry["available"] == true,
                            entry["reason_code"]
                                .as_str()
                                .map(|code| format!(" reason={code}"))
                                .unwrap_or_default()
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        lines.join("\n")
    }))
}

pub(crate) fn cmd_validate(cli: &Cli, file: Option<&Path>) -> Result<i32> {
    let envelope = match manifest_file(file) {
        Ok(loaded) => ErrorEnvelope::success(
            deterministic_ctx("stage.validate", None),
            json!({
                "schema_version": 1,
                "valid": true,
                "name": loaded.manifest.name,
                "manifest": {
                    "path": loaded.display_path,
                    "sha256": loaded.manifest_sha256,
                },
                "capability_catalog_version": mode_contract::CAPABILITY_CATALOG_VERSION,
                "diagnostics": [],
            }),
            CleanupReport::not_required(),
        ),
        Err(error) => stagefile_failure_envelope("stage.validate", None, error),
    };
    Ok(print_envelope(cli, &envelope, |value| {
        format!(
            "Stagefile valid: {} (sha256 {})",
            value["manifest"]["path"]
                .as_str()
                .unwrap_or("Stagefile.yaml"),
            value["manifest"]["sha256"].as_str().unwrap_or("-")
        )
    }))
}

pub(crate) struct PlanRequestFlags<'a> {
    pub(crate) file: Option<&'a Path>,
    pub(crate) mode: Option<&'a str>,
    pub(crate) modes: Option<&'a str>,
    pub(crate) all: bool,
    pub(crate) profile: Option<&'a str>,
}

pub(crate) fn resolve_plan_options(
    loaded: &LoadedStagefile,
    flags: &PlanRequestFlags<'_>,
) -> std::result::Result<PlanOptions, StagefileError> {
    let selector_count =
        u8::from(flags.mode.is_some()) + u8::from(flags.modes.is_some()) + u8::from(flags.all);
    if selector_count > 1 {
        return Err(StagefileError::single(
            ErrorCode::ConfigOptionConflict,
            "/modes",
            "--mode, --modes and --all are mutually exclusive",
        ));
    }
    let mut overrides: Vec<PlanOverride> = Vec::new();
    if flags.file.is_some() || std::env::var_os("STAGE_FILE").is_some() {
        overrides.push(PlanOverride {
            field: String::from("file"),
            source: if flags.file.is_some() {
                OverrideSource::Cli
            } else {
                OverrideSource::Env
            },
            value: json!(loaded.display_path),
        });
    }
    let mut requested: Option<Vec<ModeId>> = None;
    let mut modes_source: Option<OverrideSource> = None;
    if let Some(text) = flags.mode {
        let parsed = parse_mode_arg(text, "/modes")?;
        requested = Some(vec![parsed]);
        modes_source = Some(OverrideSource::Cli);
    } else if let Some(text) = flags.modes {
        requested = Some(parse_mode_list(text)?);
        modes_source = Some(OverrideSource::Cli);
    } else if flags.all {
        requested = Some(loaded.manifest.modes.allowed.clone());
        modes_source = Some(OverrideSource::Cli);
    } else {
        let env_mode = std::env::var("STAGE_MODE")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let env_modes = std::env::var("STAGE_MODES")
            .ok()
            .filter(|value| !value.trim().is_empty());
        if env_mode.is_some() && env_modes.is_some() {
            return Err(StagefileError::single(
                ErrorCode::ConfigOptionConflict,
                "/modes",
                "STAGE_MODE and STAGE_MODES are both set; set only one",
            ));
        }
        if let Some(text) = env_mode {
            requested = Some(vec![parse_mode_arg(&text, "/modes")?]);
            modes_source = Some(OverrideSource::Env);
        } else if let Some(text) = env_modes {
            requested = Some(parse_mode_list(&text)?);
            modes_source = Some(OverrideSource::Env);
        }
    }
    if let (Some(modes), Some(source)) = (&requested, modes_source) {
        overrides.push(PlanOverride {
            field: String::from("modes"),
            source,
            value: json!(modes
                .iter()
                .map(|mode| mode.to_string())
                .collect::<Vec<_>>()),
        });
    }
    let env_profile = std::env::var("STAGE_PROFILE")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let (profile_name, profile_source) = if let Some(name) = flags.profile {
        (Some(name.trim().to_owned()), Some(OverrideSource::Cli))
    } else if let Some(name) = env_profile {
        (Some(name.trim().to_owned()), Some(OverrideSource::Env))
    } else {
        (None, None)
    };
    if let (Some(name), Some(source)) = (&profile_name, profile_source) {
        if name.is_empty() {
            return Err(StagefileError::single(
                ErrorCode::ConfigOptionConflict,
                "/profile",
                "--profile must not be empty",
            ));
        }
        overrides.push(PlanOverride {
            field: String::from("profile"),
            source,
            value: json!(name),
        });
    }
    Ok(PlanOptions {
        modes: requested,
        profile: profile_name,
        overrides,
        probe: None,
        frozen: false,
    })
}

pub(crate) fn requested_mode_context(options: &PlanOptions) -> Option<String> {
    match options.modes.as_deref() {
        Some([mode]) => Some(mode.to_string()),
        _ => None,
    }
}

pub(crate) fn cmd_lock(
    cli: &Cli,
    file: Option<&Path>,
    mode: Option<&str>,
    profile: Option<&str>,
) -> Result<i32> {
    let loaded = match manifest_file(file) {
        Ok(loaded) => loaded,
        Err(error) => {
            let envelope = stagefile_failure_envelope("stage.lock", mode.map(str::to_owned), error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let options = match resolve_plan_options(
        &loaded,
        &PlanRequestFlags {
            file,
            mode,
            modes: None,
            all: false,
            profile,
        },
    ) {
        Ok(options) => options,
        Err(error) => {
            let envelope = stagefile_failure_envelope("stage.lock", mode.map(str::to_owned), error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let mode_context = requested_mode_context(&options);
    let lock = match stage_project::lock_plan(&loaded, &options) {
        Ok(lock) => lock,
        Err(error) => {
            let envelope = stagefile_failure_envelope("stage.lock", mode_context.clone(), error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let lock_path = stage_project::lock_path(&loaded.root);
    if let Err(error) = stage_project::write_lockfile(&lock_path, &lock) {
        let envelope = stagefile_failure_envelope("stage.lock", mode_context.clone(), error);
        return Ok(print_envelope(cli, &envelope, |_| String::new()));
    }
    let mut result = serde_json::to_value(&lock).unwrap_or(Value::Null);
    if let Value::Object(ref mut object) = result {
        object.insert(
            String::from("path"),
            Value::String(String::from("Stagefile.lock")),
        );
        object.insert(
            String::from("manifest_path"),
            Value::String(loaded.display_path.clone()),
        );
    }
    let envelope = ErrorEnvelope::success(
        deterministic_ctx("stage.lock", mode_context),
        result,
        CleanupReport::not_required(),
    );
    Ok(print_envelope(cli, &envelope, |value| {
        format!(
            "wrote Stagefile.lock manifest_sha256={} plan_hash={} files={}",
            value["manifest_sha256"].as_str().unwrap_or("-"),
            value["plan_hash"].as_str().unwrap_or("-"),
            value["files"].as_object().map(|map| map.len()).unwrap_or(0)
        )
    }))
}

pub(crate) struct PlanArgs<'a> {
    pub(crate) file: Option<&'a Path>,
    pub(crate) mode: Option<&'a str>,
    pub(crate) modes: Option<&'a str>,
    pub(crate) all: bool,
    pub(crate) profile: Option<&'a str>,
    pub(crate) probe: bool,
    pub(crate) frozen: bool,
}

pub(crate) fn cmd_plan(cli: &Cli, args: &PlanArgs<'_>) -> Result<i32> {
    let PlanArgs {
        file,
        mode,
        modes,
        all,
        profile,
        probe,
        frozen,
    } = *args;
    let loaded = match manifest_file(file) {
        Ok(loaded) => loaded,
        Err(error) => {
            let envelope = plan_manifest_failure("stage.plan", None, error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let mut options = match resolve_plan_options(
        &loaded,
        &PlanRequestFlags {
            file,
            mode,
            modes,
            all,
            profile,
        },
    ) {
        Ok(options) => options,
        Err(error) => {
            let envelope = plan_manifest_failure("stage.plan", None, error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    options.probe = probe.then(sip::probe_host_facts);
    options.frozen = frozen;
    let mode_context = requested_mode_context(&options);
    match stage_project::build_plan(&loaded, &options) {
        Ok(outcome) => {
            let mode_context = if outcome.plan.requested.modes.len() == 1 {
                Some(outcome.plan.requested.modes[0].to_string())
            } else {
                mode_context
            };
            let plan_value = serde_json::to_value(&outcome.plan).unwrap_or(Value::Null);
            let envelope = if outcome.errors.is_empty() {
                ErrorEnvelope::success(
                    deterministic_ctx("stage.plan", mode_context),
                    plan_value,
                    CleanupReport::not_required(),
                )
            } else {
                failure_envelope("stage.plan", mode_context, outcome.errors, Some(plan_value))
            };
            Ok(print_envelope(cli, &envelope, format_plan_human))
        }
        Err(error) => {
            let envelope = plan_manifest_failure("stage.plan", None, error);
            Ok(print_envelope(cli, &envelope, |_| String::new()))
        }
    }
}
