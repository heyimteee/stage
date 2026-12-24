use crate::*;

pub(crate) struct TestArgs<'a> {
    pub(crate) file: Option<&'a Path>,
    pub(crate) mode: Option<&'a str>,
    pub(crate) profile: Option<&'a str>,
    pub(crate) idempotency_key: Option<&'a str>,
    pub(crate) backend: Option<&'a str>,
    pub(crate) tests: &'a [String],
}

pub(crate) fn backend_unavailable_error(
    message: impl Into<String>,
    mode: Option<ModeId>,
    backend: Option<&str>,
) -> StageError {
    let mut error = StageError::new(
        ErrorCode::CapabilityModeUnavailable,
        Phase::Preflight,
        message,
    );
    error.details = json!({
        "mode": mode,
        "backend": backend,
        "available_backends": if cfg!(feature = "fake-backend") { vec!["fake"] } else { Vec::<&str>::new() },
    });
    error
}

#[allow(clippy::result_large_err)]
pub(crate) fn select_backend(
    backend: Option<&str>,
    mode: ModeId,
) -> std::result::Result<stage_engine::platform::PlatformBundle, StageError> {
    match backend {
        Some("fake") => {
            #[cfg(feature = "fake-backend")]
            {
                if mode != ModeId::Twin {
                    return Err(backend_unavailable_error(
                        "fake backend supports only the twin mode and never other modes",
                        Some(mode),
                        Some("fake"),
                    ));
                }
                Ok(stage_testkit::FakePlatform::with_system_clock().bundle())
            }
            #[cfg(not(feature = "fake-backend"))]
            {
                Err(backend_unavailable_error(
                    "fake backend is not compiled into this build; it requires the dev cargo feature 'fake-backend'",
                    Some(mode),
                    Some("fake"),
                ))
            }
        }
        Some(other) => Err(backend_unavailable_error(
            format!("unknown or unavailable platform backend '{other}'"),
            Some(mode),
            Some(other),
        )),
        None => Err(backend_unavailable_error(
            "no platform backend is available for this build; Stage fails closed rather than selecting a backend implicitly",
            Some(mode),
            None,
        )),
    }
}

pub(crate) fn format_test_human(value: &Value) -> String {
    format!(
        "test run {} mode={} result={} cleanup={} bundle={}",
        value["run_id"].as_str().unwrap_or("-"),
        value["mode"].as_str().unwrap_or("-"),
        value["work_result"].as_str().unwrap_or("-"),
        value["cleanup"]["status"].as_str().unwrap_or("-"),
        value["evidence"]["bundle_id"].as_str().unwrap_or("-"),
    )
}

pub(crate) fn cmd_test(cli: &Cli, args: TestArgs<'_>) -> Result<i32> {
    let parsed_mode = match args.mode {
        Some(text) => match parse_mode_arg(text, "/modes") {
            Ok(mode) => Some(mode),
            Err(error) => {
                let envelope = plan_manifest_failure("stage.test", None, error);
                return Ok(print_envelope(cli, &envelope, |_| String::new()));
            }
        },
        None => None,
    };
    let loaded = match manifest_file(args.file) {
        Ok(loaded) => loaded,
        Err(error) => {
            let envelope = plan_manifest_failure(
                "stage.test",
                parsed_mode.map(|mode| mode.to_string()),
                error,
            );
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let mut overrides = Vec::new();
    if args.file.is_some() || std::env::var_os("STAGE_FILE").is_some() {
        overrides.push(PlanOverride {
            field: String::from("file"),
            source: if args.file.is_some() {
                OverrideSource::Cli
            } else {
                OverrideSource::Env
            },
            value: json!(loaded.display_path),
        });
    }
    if let Some(mode) = parsed_mode {
        overrides.push(PlanOverride {
            field: String::from("modes"),
            source: OverrideSource::Cli,
            value: json!([mode.to_string()]),
        });
    }
    if let Some(profile) = args.profile {
        overrides.push(PlanOverride {
            field: String::from("profile"),
            source: OverrideSource::Cli,
            value: json!(profile),
        });
    }
    let options = PlanOptions {
        modes: parsed_mode.map(|mode| vec![mode]),
        profile: args.profile.map(str::to_owned),
        overrides,
        ..PlanOptions::default()
    };
    let outcome = match stage_project::build_plan(&loaded, &options) {
        Ok(outcome) => outcome,
        Err(error) => {
            let envelope = plan_manifest_failure(
                "stage.test",
                parsed_mode.map(|mode| mode.to_string()),
                error,
            );
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    if !outcome.errors.is_empty() {
        let mode_context = if outcome.plan.requested.modes.len() == 1 {
            Some(outcome.plan.requested.modes[0].to_string())
        } else {
            parsed_mode.map(|mode| mode.to_string())
        };
        let plan_value = serde_json::to_value(&outcome.plan).unwrap_or(Value::Null);
        let envelope =
            failure_envelope("stage.test", mode_context, outcome.errors, Some(plan_value));
        return Ok(print_envelope(cli, &envelope, |_| String::new()));
    }
    let plan = outcome.plan;
    let mode = match parsed_mode {
        Some(mode) => mode,
        None if plan.requested.modes.len() == 1 => plan.requested.modes[0],
        None => {
            let stage_error = StageError::new(
                ErrorCode::ConfigModeAmbiguous,
                Phase::Plan,
                "plan requested multiple modes; pass --mode for stage test",
            );
            let envelope = failure_envelope("stage.test", None, vec![stage_error], None);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let run_id =
        stage_core::evidence_v2::new_run_id(now_unix, &format!("{}-{nanos}", std::process::id()));
    let platform_bundle = match select_backend(args.backend, mode) {
        Ok(bundle) => bundle,
        Err(error) => {
            let ctx = RunContext::new(&run_id, "stage.test").with_mode(Some(mode.to_string()));
            let envelope = ErrorEnvelope::failure(
                ctx,
                vec![error],
                CleanupReport::not_required(),
                PartialState::none(),
            );
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, cancel_flag.clone())
        .map_err(|error| anyhow!("install SIGINT handler: {error}"))?;
    signal_hook::flag::register(signal_hook::consts::SIGTERM, cancel_flag.clone())
        .map_err(|error| anyhow!("install SIGTERM handler: {error}"))?;
    let cancel_closure = {
        let flag = cancel_flag.clone();
        Arc::new(move || flag.load(Ordering::SeqCst))
    };
    let backend_identity = platform_bundle.info.backend();
    let engine = stage_engine::engine::Engine::new(
        stage_engine::roots::EngineRoots::from_env(),
        platform_bundle,
    )
    .with_redactor(configured_redactor().clone());
    let idempotency_scope = match args.idempotency_key {
        Some(key) => Some(stage_core::api::IdempotencyScope::new(
            stage_platform::unix::current_uid().map_err(|error| anyhow!("read uid: {error:?}"))?,
            "tests.run",
            key,
        )),
        None => None,
    };
    let request = stage_engine::engine::TestRunRequest {
        run_id: run_id.clone(),
        stage: loaded.manifest.name.clone(),
        mode,
        owner: format!("cli:{}", std::process::id()),
        correlation_id: None,
        idempotency_scope,
        loaded: loaded.clone(),
        plan: plan.clone(),
        profile: plan.requested.profile.clone(),
        selection: args.tests.to_vec(),
        lockfile_sha256: plan.lock.sha256.clone(),
        lease_ttl_secs: 3600,
        cancel: Some(cancel_closure),
    };
    match engine.run_test(&request) {
        Ok(outcome) => Ok(print_envelope(cli, &outcome.envelope, format_test_human)),
        Err(error) => {
            let ctx = RunContext::new(&run_id, "stage.test").with_mode(Some(mode.to_string()));
            let envelope = ErrorEnvelope::failure(
                ctx,
                vec![error],
                CleanupReport::not_required(),
                PartialState::none(),
            )
            .with_backend(backend_identity);
            Ok(print_envelope(cli, &envelope, |_| String::new()))
        }
    }
}

pub(crate) fn emit_local_evidence_result(
    cli: &Cli,
    operation: &str,
    mode: Option<String>,
    result: std::result::Result<Value, StageError>,
) -> i32 {
    let ctx = deterministic_ctx(operation, mode);
    let envelope = match result {
        Ok(value) => ErrorEnvelope::success(ctx, value, CleanupReport::not_required()),
        Err(error) => ErrorEnvelope::failure(
            ctx,
            vec![error],
            CleanupReport::not_required(),
            PartialState::none(),
        ),
    };
    print_envelope(cli, &envelope, |value| {
        serde_json::to_string_pretty(value).unwrap_or_default()
    })
}
