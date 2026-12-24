use crate::*;

pub(crate) fn cmd_evidence(
    cli: &Cli,
    action: &EvidenceCmd,
    config_path: Option<&Path>,
) -> Result<i32> {
    let config_file = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(stage_platform::config::default_path);
    let evidence_root = if config_file.is_file() {
        stage_platform::config::load(Some(&config_file))
            .map(|cfg| cfg.evidence_root())
            .unwrap_or_else(|_| stage_engine::roots::EngineRoots::from_env().evidence_root)
    } else {
        stage_engine::roots::EngineRoots::from_env().evidence_root
    };
    let now_unix = now().max(0) as u64;
    let operation = match action {
        EvidenceCmd::List { .. } => "stage.evidence.list",
        EvidenceCmd::Show { .. } => "stage.evidence.show",
        EvidenceCmd::Verify { .. } => "stage.evidence.verify",
        EvidenceCmd::Artifacts { .. } => "stage.evidence.artifacts",
        EvidenceCmd::Measurements { .. } => "stage.evidence.measurements",
        EvidenceCmd::Pin { .. } => "stage.evidence.pin",
        EvidenceCmd::Unpin { .. } => "stage.evidence.unpin",
        EvidenceCmd::Prune { .. } => "stage.evidence.prune",
        EvidenceCmd::Export { .. } => "stage.evidence.export",
        EvidenceCmd::Import { .. } => "stage.evidence.import",
    };
    let result = match action {
        EvidenceCmd::List {
            kind,
            mode,
            result,
            since,
            limit,
            cursor,
        } => (|| -> std::result::Result<Value, StageError> {
            let parsed_mode = match mode.as_deref() {
                Some(text) => Some(stage_platform::evidence_ops::parse_mode_filter(text)?),
                None => None,
            };
            let parsed_result = match result.as_deref() {
                Some(text) => Some(stage_platform::evidence_ops::parse_result_filter(text)?),
                None => None,
            };
            let since_unix = match since.as_deref() {
                Some(text) => Some(stage_platform::evidence_ops::parse_since(text)?),
                None => None,
            };
            let query = stage_platform::evidence_ops::EvidenceQuery {
                kind: if kind == "all" {
                    None
                } else {
                    Some(kind.clone())
                },
                mode: parsed_mode,
                result: parsed_result,
                since_unix,
                limit: *limit,
                cursor: cursor.clone(),
            };
            stage_platform::evidence_ops::list_evidence(&evidence_root, &query)
        })(),
        EvidenceCmd::Show {
            id_or_path,
            section,
        } => stage_platform::evidence_ops::show_evidence(&evidence_root, id_or_path, section),
        EvidenceCmd::Verify { id_or_path } => {
            stage_platform::evidence_ops::verify_evidence(&evidence_root, id_or_path)
        }
        EvidenceCmd::Artifacts { id_or_path, verify } => {
            stage_platform::evidence_ops::artifact_evidence(&evidence_root, id_or_path, *verify)
        }
        EvidenceCmd::Measurements { id_or_path, test } => {
            stage_platform::evidence_ops::measurement_evidence(
                &evidence_root,
                id_or_path,
                test.as_deref(),
            )
        }
        EvidenceCmd::Pin {
            id_or_path,
            reason,
            until,
        } => stage_platform::evidence_ops::pin_evidence(
            &evidence_root,
            id_or_path,
            reason,
            until.as_deref(),
            now_unix,
        ),
        EvidenceCmd::Unpin { id_or_path } => {
            stage_platform::evidence_ops::unpin_evidence(&evidence_root, id_or_path)
        }
        EvidenceCmd::Prune {
            kind,
            keep,
            keep_completed,
            keep_failed,
            older_than,
            max_bytes,
            dry_run,
            force,
        } => (|| -> std::result::Result<Value, StageError> {
            let max_age_secs = match older_than.as_deref() {
                Some(text) => Some(stage_platform::evidence_ops::parse_duration_secs(text)?),
                None => None,
            };
            let max_bytes = match max_bytes.as_deref() {
                Some(text) => Some(stage_platform::evidence_ops::parse_bytes(text)?),
                None => None,
            };
            let options = stage_platform::evidence_ops::PruneOptions {
                kind: kind.clone(),
                keep_completed: keep_completed.or(*keep),
                keep_failed: keep_failed.or(*keep),
                max_age_secs,
                max_bytes,
                dry_run: *dry_run,
                force: *force,
            };
            let event_log = stage_platform::events_v2::EventLog::new(evidence_root.clone());
            stage_platform::evidence_ops::prune_evidence_shared(
                &evidence_root,
                &options,
                now_unix,
                &event_log,
                |event| event_log.append(event, now_unix),
            )
        })(),
        EvidenceCmd::Export {
            id_or_path,
            out,
            format,
            include_logs,
            include_artifacts,
            include_visual,
            include_events,
        } => (|| -> std::result::Result<Value, StageError> {
            let redactor = cli_redactor_for(Some(config_file.as_path()));
            let format = match format.as_deref() {
                Some(value) => value.to_owned(),
                None => {
                    match stage_platform::evidence_ops::resolve_bundle(&evidence_root, id_or_path) {
                        Ok(stage_platform::evidence_ops::ResolvedBundle::Legacy { .. }) => {
                            String::from("json")
                        }
                        _ => String::from("bundle"),
                    }
                }
            };
            if format == "json" {
                let config_file = config_path
                    .map(Path::to_path_buf)
                    .unwrap_or_else(stage_platform::config::default_path);
                if config_file.is_file() {
                    if let Ok(cfg) = stage_platform::config::load(Some(&config_file)) {
                        let bundle =
                            build_export_bundle(&cfg, id_or_path, *include_events, now_unix)
                                .map_err(|error| {
                                    StageError::new(
                                        ErrorCode::ConfigBundleMissing,
                                        Phase::Report,
                                        format!("{error:#}"),
                                    )
                                })?;
                        write_export_bundle(out, &bundle).map_err(|error| {
                            StageError::new(
                                ErrorCode::HostIoError,
                                Phase::Report,
                                format!("{error:#}"),
                            )
                        })?;
                        return Ok(json!({
                            "schema_version": 1,
                            "format": "json",
                            "written": true,
                            "redacted": true,
                            "export": bundle,
                        }));
                    }
                }
                let resolved =
                    stage_platform::evidence_ops::resolve_bundle(&evidence_root, id_or_path)?;
                let verdict_value = match resolved {
                    stage_platform::evidence_ops::ResolvedBundle::V2 { verified, .. } => {
                        serde_json::to_value(&verified.verdict).unwrap_or(Value::Null)
                    }
                    stage_platform::evidence_ops::ResolvedBundle::Legacy { verdict, .. } => verdict,
                };
                let export = json!({
                    "schema_version": 1,
                    "kind": "stage.evidence.export",
                    "exported_at_unix": now_unix,
                    "source_run_id": id_or_path,
                    "artifact": redactor.scrub_value(&verdict_value),
                    "redacted": true,
                    "rules_version": stage_core::redact::REDACTION_RULES_VERSION,
                });
                let mut text = serde_json::to_string_pretty(&export).map_err(|error| {
                    StageError::new(
                        ErrorCode::HarnessInternalError,
                        Phase::Report,
                        format!("export json: {error}"),
                    )
                })?;
                text.push('\n');
                stage_platform::store::write_atomic_user(out, text.as_bytes())?;
                return Ok(json!({
                    "schema_version": 1,
                    "format": "json",
                    "written": true,
                    "redacted": true,
                    "export": export,
                }));
            }
            if format != "bundle" {
                return Err(StageError::new(
                    ErrorCode::RequestInvalid,
                    Phase::Parse,
                    format!("unsupported export format '{format}'"),
                ));
            }
            let options = stage_platform::evidence_archive::ExportOptions {
                format: stage_platform::evidence_archive::ExportFormat::Bundle,
                include_logs: *include_logs,
                include_artifacts: *include_artifacts,
                include_visual: *include_visual,
                include_events: *include_events,
            };
            let export = stage_platform::evidence_archive::write_export_file(
                &evidence_root,
                id_or_path,
                out,
                &options,
                &redactor,
                now_unix,
            )?;
            let bytes = std::fs::metadata(out)
                .map_err(|error| {
                    StageError::new(
                        ErrorCode::HostIoError,
                        Phase::Report,
                        format!("stat exported archive {}: {error}", out.display()),
                    )
                })?
                .len();
            Ok(json!({
                "schema_version": 2,
                "format": "bundle",
                "run_id": id_or_path,
                "export_id": export.get("export_id"),
                "written": true,
                "redacted": true,
                "bytes": bytes,
                "selection": {
                    "include_logs": include_logs,
                    "include_artifacts": include_artifacts,
                    "include_visual": include_visual,
                    "include_events": include_events,
                },
                "export": export,
            }))
        })(),
        EvidenceCmd::Import { file, target } => (|| -> std::result::Result<Value, StageError> {
            let cwd = std::env::current_dir().map_err(|error| {
                StageError::new(
                    ErrorCode::HostIoError,
                    Phase::Parse,
                    format!("cwd: {error}"),
                )
            })?;
            let file_path = if file.is_absolute() {
                file.clone()
            } else {
                cwd.join(file)
            };
            let target_root = match target {
                Some(target) if target.is_absolute() => target.clone(),
                Some(target) => cwd.join(target),
                None => evidence_root.clone(),
            };
            let redactor = cli_redactor_for(Some(config_file.as_path()));
            stage_platform::evidence_archive::import_evidence_archive(
                &target_root,
                &file_path,
                &redactor,
                now_unix,
            )
        })(),
    };
    Ok(emit_local_evidence_result(cli, operation, None, result))
}
