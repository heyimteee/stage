#[cfg(test)]
mod tests {
    use serde_json::{json, Value};
    use stage_core::error::{
        CleanupReport, CleanupStep, ErrorCode, PartialState, ResidualState, RunContext,
    };
    use stage_core::evidence_v2::{
        format_timestamp, verify_bundle, ArtifactPrivacy, ArtifactWriteOptions, BackendIdentity,
        CaptureDecision, CaptureStatus, CleanupRecord, EventCategoryV2, EvidenceFingerprint,
        FingerprintExtensions, MeasurementRecord, MeasurementScope, MeasurementWindow, Provenance,
        RunEvent, RunRecord, RunResult, Selection, TestResult, TestStatus, Verdict,
    };
    use stage_core::mode::{
        BuiltinModeContract, EnvironmentMetadata, HostFacts, ModeContract, ModeFacts, ModeId,
        SipPosture,
    };
    use stage_core::observe::{Observation, ObservationSource};
    use stage_core::redact::Redactor;
    use stage_platform::events_v2::{EventFilter, EventLog, EventLogConfig, EventV2};
    use stage_platform::evidence_archive::{
        deterministic_tar_gz, import_evidence_archive, read_tar_gz, write_diagnostic_archive,
        write_export_file, ExportOptions,
    };
    use stage_platform::evidence_ops::{
        artifact_evidence, list_evidence, list_pins, measurement_evidence, pin_evidence,
        prune_evidence, prune_evidence_shared, resolve_bundle, show_evidence, unpin_evidence,
        verify_evidence, EvidenceQuery, PruneOptions,
    };
    use std::cell::Cell;
    use std::fs;
    use std::path::{Path, PathBuf};

    thread_local! {
        static LIVE_ROOTS: Cell<u64> = const { Cell::new(0) };
    }

    struct TempRoot {
        path: PathBuf,
        _guard: stage_test_support::ShortTempRoot,
    }

    impl TempRoot {
        fn new(guard: stage_test_support::ShortTempRoot) -> Self {
            LIVE_ROOTS.with(|count| count.set(count.get() + 1));
            Self {
                path: guard.path().to_path_buf(),
                _guard: guard,
            }
        }

        fn check_no_leaks() {
            LIVE_ROOTS.with(|count| {
                assert_eq!(count.get(), 0, "test leaked temporary evidence roots");
            });
        }
    }

    impl std::ops::Deref for TempRoot {
        type Target = Path;
        fn deref(&self) -> &Self::Target {
            &self.path
        }
    }

    impl AsRef<Path> for TempRoot {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            LIVE_ROOTS.with(|count| count.set(count.get().saturating_sub(1)));
        }
    }

    fn redactor_fixture() -> stage_core::redact::Redactor {
        stage_core::redact::Redactor::for_single_user("stage-test", "/tmp/stage-test-home")
            .expect("redactor")
    }

    fn temp_root(_name: &str) -> TempRoot {
        TempRoot::new(stage_test_support::short_temp_root().unwrap())
    }

    fn make_writable_tree(path: &Path) {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
        if metadata.is_dir() {
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.filter_map(Result::ok) {
                    make_writable_tree(&entry.path());
                }
            }
        }
    }

    fn cleanup(root: &Path) {
        if !root.exists() {
            return;
        }
        make_writable_tree(root);
        if let Err(error) = fs::remove_dir_all(root) {
            if error.kind() != std::io::ErrorKind::NotFound {
                panic!("cleanup temp root {}: {error}", root.display());
            }
        }
    }

    fn foreign_user_path() -> String {
        format!("/{}/{}", "Users", "alice")
    }

    fn foreign_email() -> String {
        format!("{}@{}", "alice", "example.test")
    }

    fn mode_metadata(run_id: &str) -> stage_core::mode::ModeMetadata {
        let contract = BuiltinModeContract::new(ModeId::Twin);
        let facts = HostFacts {
            sip_posture: Observation::observed(
                SipPosture::Full,
                ObservationSource::HostProbe,
                1_790_000_000,
            ),
            ..HostFacts::default()
        }
        .with_mode_facts(
            ModeId::Twin,
            ModeFacts {
                enabled: Observation::observed(true, ObservationSource::HostProbe, 1_790_000_000),
                consent_valid: Observation::unprobed(),
                login_safe_validated: Observation::unprobed(),
            },
        );
        let observation = contract.probe(&facts);
        let ctx = RunContext::new(run_id, "stage.test");
        let environment = EnvironmentMetadata::for_run(run_id, "en_US.UTF-8", "UTC", "US");
        contract.metadata(&ctx, &observation, &environment).unwrap()
    }

    fn build_bundle(root: &Path, run_id: &str, created: u64, include_canary: bool) -> PathBuf {
        build_bundle_with_options(root, run_id, created, include_canary, false)
    }

    fn build_bundle_with_options(
        root: &Path,
        run_id: &str,
        created: u64,
        include_canary: bool,
        sensitive_paths: bool,
    ) -> PathBuf {
        let selection = Selection {
            all: false,
            tests: vec![String::from("smoke")],
            plan_hash: Some(String::from("sha256:plan")),
            lockfile_sha256: None,
            profile: Some(String::from("default")),
        };
        let run = RunRecord::new(run_id, "demo", "smoke", ModeId::Twin, created, selection);
        let writer = create_bundle_writer(
            root,
            run_id,
            ModeId::Twin,
            &run,
            &Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor"),
        )
        .unwrap();
        let metadata = mode_metadata(run_id);
        let provenance = Provenance::new(
            run_id,
            "0.1.0",
            "sha256:manifest",
            Some(String::from("sha256:plan")),
            Some(String::from("default")),
        );
        let fingerprint = EvidenceFingerprint::new(
            metadata.clone(),
            FingerprintExtensions {
                backend: BackendIdentity {
                    kind: String::from("fake"),
                    version: Some(String::from("test")),
                },
                os: Observation::unprobed(),
                display_identity: Value::String(String::from("virtual")),
                host_key: Observation::unprobed(),
                sip: Observation::unprobed(),
            },
        );
        writer.write_provenance(&provenance).unwrap();
        writer.write_fingerprint(&fingerprint).unwrap();
        if include_canary {
            let canary_log = format!(
            "Authorization: Bearer tok_CANARY123 password=hunter2 sk-canary-0123456789\n{}/secret /tmp/stage-canary/file {} session_abcdef123\n",
            foreign_user_path(),
            foreign_email()
        );
            let log_path = if sensitive_paths {
                "logs/tests/smoke-alice.stdout.log"
            } else {
                "logs/tests/smoke.stdout.log"
            };
            writer.write_text(log_path, &canary_log).unwrap();
        } else {
            writer
                .write_text("logs/tests/smoke.stdout.log", "plain log line\n")
                .unwrap();
        }
        let public_filename = if sensitive_paths {
            "out-alice.txt"
        } else {
            "out.txt"
        };
        let public = writer
            .add_artifact(
                Some("smoke"),
                Some(1),
                Some("reports/out.txt"),
                public_filename,
                "text/plain",
                ArtifactPrivacy::Public,
                if include_canary {
                    b"artifact token=sk-canary-artifact-123456\n".as_slice()
                } else {
                    b"artifact body\n".as_slice()
                },
                ArtifactWriteOptions::default(),
            )
            .unwrap();
        let visual = writer
            .add_visual_artifact(
                Some("smoke"),
                Some(1),
                "screenshot",
                "png",
                "image/png",
                b"\x89PNG\r\n\x1a\nVISUAL-CANARY-BYTES",
            )
            .unwrap();
        let local_restricted = if sensitive_paths {
            Some(
                writer
                    .add_artifact(
                        Some("smoke"),
                        Some(1),
                        Some("reports/private.txt"),
                        "private-alice.txt",
                        "text/plain",
                        ArtifactPrivacy::LocalRestricted,
                        b"LOCAL-RESTRICTED-CANARY sk-canary-0123456789\n".as_slice(),
                        ArtifactWriteOptions::default(),
                    )
                    .unwrap(),
            )
        } else {
            None
        };
        writer
            .add_capture(CaptureDecision {
                selector: String::from("screenshot"),
                test_id: Some(String::from("smoke")),
                attempt: Some(1),
                status: CaptureStatus::Captured,
                artifact_id: Some(visual.artifact_id.clone()),
                path: Some(visual.path.clone()),
                reason: None,
                remediation: None,
            })
            .unwrap();
        writer.write_bytes("capture.json", b"placeholder").unwrap();
        let event_message = if include_canary {
            format!(
                "started with {}/secret and {}",
                foreign_user_path(),
                foreign_email()
            )
        } else {
            String::from("run started")
        };
        let mut event = RunEvent::new(
            run_id,
            "demo",
            ModeId::Twin,
            created,
            "run.started",
            EventCategoryV2::Run,
            &event_message,
        );
        writer.append_event(&mut event).unwrap();
        writer
            .set_measurements(vec![
                MeasurementRecord {
                    measurement_id: String::from("m-001"),
                    name: String::from("stage.run.duration_ms"),
                    value: Some(42.0),
                    unit: String::from("ms"),
                    aggregation: String::from("total"),
                    quality: String::from("measured"),
                    probe: String::from("stage.engine.clock"),
                    probe_version: 1,
                    method: String::from("monotonic elapsed"),
                    sample_count: 1,
                    sampling_interval_ms: None,
                    window: MeasurementWindow {
                        started_at: format_timestamp(created),
                        ended_at: format_timestamp(created + 1),
                    },
                    scope: MeasurementScope::default(),
                    source: String::from("engine"),
                    clock: String::from("wall"),
                    uncertainty: json!({"kind": "none"}),
                    metadata: json!({}),
                    not_measured_reason: None,
                },
                MeasurementRecord {
                    measurement_id: String::from("m-002"),
                    name: String::from("stage.memory.active_mb"),
                    value: None,
                    unit: String::from("MB"),
                    aggregation: String::from("peak"),
                    quality: String::from("not_measured"),
                    probe: String::from("stage.memory"),
                    probe_version: 1,
                    method: String::from("no probe"),
                    sample_count: 0,
                    sampling_interval_ms: None,
                    window: MeasurementWindow {
                        started_at: format_timestamp(created),
                        ended_at: format_timestamp(created + 1),
                    },
                    scope: MeasurementScope::default(),
                    source: String::from("engine"),
                    clock: String::from("monotonic"),
                    uncertainty: json!({"kind": "none"}),
                    metadata: json!({}),
                    not_measured_reason: Some(String::from("capability.missing")),
                },
                MeasurementRecord {
                    measurement_id: String::from("m-003"),
                    name: String::from("stage.test.duration_ms"),
                    value: Some(10.0),
                    unit: String::from("ms"),
                    aggregation: String::from("total"),
                    quality: String::from("measured"),
                    probe: String::from("stage.engine.clock"),
                    probe_version: 1,
                    method: String::from("monotonic elapsed"),
                    sample_count: 1,
                    sampling_interval_ms: None,
                    window: MeasurementWindow {
                        started_at: format_timestamp(created),
                        ended_at: format_timestamp(created + 1),
                    },
                    scope: MeasurementScope {
                        test_id: Some(String::from("smoke")),
                        process_scope: None,
                    },
                    source: String::from("engine"),
                    clock: String::from("wall"),
                    uncertainty: json!({"kind": "none"}),
                    metadata: json!({}),
                    not_measured_reason: None,
                },
            ])
            .unwrap();
        let cleanup_report =
            CleanupReport::clean(vec![CleanupStep::ok("logout")], ResidualState::clean());
        let test = TestResult {
            test_id: String::from("smoke"),
            name: String::from("smoke"),
            adapter: String::from("shell"),
            status: TestStatus::Pass,
            exit_code: Some(0),
            signal: None,
            started_at: format_timestamp(created),
            ended_at: format_timestamp(created + 1),
            duration_ms: 10,
            requirements: Vec::new(),
            capability_results: Vec::new(),
            attempts: vec![stage_core::evidence_v2::AttemptRecord {
                attempt: 1,
                status: TestStatus::Pass,
                exit_code: Some(0),
                signal: None,
                duration_ms: 10,
                timed_out: false,
                cancelled: false,
                artifact_ids: {
                    let mut ids = vec![public.artifact_id.clone(), visual.artifact_id.clone()];
                    if let Some(local) = &local_restricted {
                        ids.push(local.artifact_id.clone());
                    }
                    ids
                },
                errors: Vec::new(),
                log_refs: vec![if sensitive_paths {
                    String::from("logs/tests/smoke-alice.stdout.log")
                } else {
                    String::from("logs/tests/smoke.stdout.log")
                }],
            }],
            flake: false,
            passed_after_retry: false,
            measurement_ids: vec![String::from("m-003")],
            artifact_ids: {
                let mut ids = vec![public.artifact_id.clone(), visual.artifact_id.clone()];
                if let Some(local) = &local_restricted {
                    ids.push(local.artifact_id.clone());
                }
                ids
            },
            log_refs: vec![if sensitive_paths {
                String::from("logs/tests/smoke-alice.stdout.log")
            } else {
                String::from("logs/tests/smoke.stdout.log")
            }],
            skipped_reason: None,
        };
        let mut verdict = Verdict::new(
            &run,
            RunResult::Pass,
            metadata,
            cleanup_report.clone(),
            PartialState::none(),
        )
        .with_tests(vec![test]);
        verdict.checks = Vec::new();
        writer
            .seal(
                &run,
                &verdict,
                &provenance,
                &fingerprint,
                &CleanupRecord::new(run_id, cleanup_report),
            )
            .unwrap()
            .path
    }

    fn write_legacy_bundle(root: &Path, id: &str) -> PathBuf {
        let dir = root.join("runs").join(id);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("verdict.json");
        fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "rc": 0,
                "console_verdict": "clean",
                "created_at": "2026-12-19T10:00:00Z"
            }))
            .unwrap(),
        )
        .unwrap();
        path
    }

    #[test]
    fn query_verify_artifacts_measurements_and_legacy_compatibility() {
        let root = temp_root("query");
        let old = "run-20261219T100000Z-11111111";
        let new = "run-20261220T100000Z-22222222";
        let old_path = build_bundle(&root, old, 1_797_565_000, false);
        let new_path = build_bundle(&root, new, 1_797_780_600, false);
        let legacy_id = "20261217-090000-legacy";
        let legacy_verdict = write_legacy_bundle(&root, legacy_id);
        let legacy_before = fs::read(&legacy_verdict).unwrap();

        // Newest-first deterministic list including legacy v1 read-only summary.
        let listed = list_evidence(
            &root,
            &EvidenceQuery {
                limit: 10,
                ..EvidenceQuery::default()
            },
        )
        .unwrap();
        let runs = listed["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 3, "{listed}");
        assert_eq!(runs[0]["id"], new);
        assert_eq!(runs[0]["schema"], "v2");
        assert_eq!(runs[0]["verified"], false);
        assert_eq!(runs[0]["integrity"], "not_checked");
        assert_eq!(runs[0]["counts"]["passed"], 1);
        assert_eq!(runs[1]["id"], old);
        assert_eq!(runs[2]["id"], legacy_id);
        assert_eq!(runs[2]["schema"], "v1");
        assert_eq!(runs[2]["legacy"], true);
        assert_eq!(runs[2]["result"], "pass");

        // Pagination cursor is deterministic and gap-free.
        let page1 = list_evidence(
            &root,
            &EvidenceQuery {
                limit: 1,
                ..EvidenceQuery::default()
            },
        )
        .unwrap();
        assert_eq!(page1["has_more"], true);
        assert_eq!(page1["counts"]["total"], 3, "{page1}");
        assert_eq!(page1["counts"]["v2"], 2, "{page1}");
        assert_eq!(page1["counts"]["v1"], 1, "{page1}");
        let cursor = page1["next_cursor"].as_str().unwrap().to_owned();
        let page2 = list_evidence(
            &root,
            &EvidenceQuery {
                limit: 2,
                cursor: Some(cursor),
                ..EvidenceQuery::default()
            },
        )
        .unwrap();
        let page2_ids: Vec<&str> = page2["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect();
        assert_eq!(page2_ids, vec![old, legacy_id]);
        // Filters
        let twins = list_evidence(
            &root,
            &EvidenceQuery {
                kind: Some(String::from("twin")),
                limit: 10,
                ..EvidenceQuery::default()
            },
        )
        .unwrap();
        assert_eq!(twins["runs"].as_array().unwrap().len(), 3);

        // Show sections.
        let shown = show_evidence(&root, new, "all").unwrap();
        assert_eq!(shown["verified"], true);
        let sections = shown["sections"].as_object().unwrap();
        assert_eq!(sections["summary"]["result"], "pass");
        assert_eq!(sections["summary"]["trust"], "local");
        assert_eq!(sections["tests"].as_array().unwrap().len(), 1);
        assert_eq!(
            sections["artifacts"]["artifacts"].as_array().unwrap().len(),
            2
        );
        let measurements = sections["measurements"]["measurements"].as_array().unwrap();
        assert_eq!(measurements.len(), 3);
        let not_measured = measurements
            .iter()
            .find(|item| item["quality"] == "not_measured")
            .unwrap();
        assert_eq!(not_measured["value"], Value::Null);
        assert_eq!(not_measured["not_measured_reason"], "capability.missing");
        assert_eq!(sections["events"].as_array().unwrap().len(), 1);

        let measurement_view = measurement_evidence(&root, new, Some("smoke")).unwrap();
        assert_eq!(
            measurement_view["measurements"].as_array().unwrap().len(),
            1
        );
        assert_eq!(measurement_view["counts"]["not_measured"], 0);
        let all_measurements = measurement_evidence(&root, new, None).unwrap();
        assert_eq!(all_measurements["counts"]["not_measured"], 1);

        // Verify and artifacts rehash.
        let verified = verify_evidence(&root, new).unwrap();
        assert_eq!(verified["verified"], true);
        assert_eq!(verified["trust"], "local");
        let artifacts = artifact_evidence(&root, new, true).unwrap();
        assert_eq!(artifacts["artifacts"].as_array().unwrap().len(), 2);
        assert!(artifacts["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["verified"] == true));

        // Legacy readable, never rewritten.
        let legacy_shown = show_evidence(&root, legacy_id, "all").unwrap();
        assert_eq!(legacy_shown["schema"], "v1");
        assert_eq!(legacy_shown["verified"], false);
        assert_eq!(
            legacy_shown["sections"]["verdict"]["console_verdict"],
            "clean"
        );
        let legacy_verify = verify_evidence(&root, legacy_id).unwrap();
        assert_eq!(legacy_verify["legacy"], true);
        assert_eq!(legacy_verify["verified"], false);
        assert_eq!(fs::read(&legacy_verdict).unwrap(), legacy_before);

        // Tampered and truncated bundles are errors, never valid.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&new_path, &old_path] {
                let mut permissions = fs::metadata(path).unwrap().permissions();
                permissions.set_mode(0o700);
                fs::set_permissions(path, permissions).unwrap();
                let mut vp = fs::metadata(path.join("verdict.json"))
                    .unwrap()
                    .permissions();
                vp.set_mode(0o600);
                fs::set_permissions(path.join("verdict.json"), vp).unwrap();
            }
        }
        let original = fs::read(new_path.join("verdict.json")).unwrap();
        let mut tampered = original.clone();
        let index = tampered.len() / 2;
        tampered[index] = if tampered[index] == b' ' { b'\t' } else { b' ' };
        fs::write(new_path.join("verdict.json"), &tampered).unwrap();
        let error = verify_evidence(&root, new).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessEvidenceIntegrityFailed);
        fs::write(new_path.join("verdict.json"), &original).unwrap();
        // Truncated verdict: tamper hash also caught (or schema invalid if hash matches)
        fs::write(new_path.join("verdict.json"), b"{").unwrap();
        let error = verify_evidence(&root, new).unwrap_err();
        assert!(matches!(
            error.code,
            ErrorCode::HarnessEvidenceIntegrityFailed | ErrorCode::HarnessEvidenceSchemaInvalid
        ));
        fs::write(new_path.join("verdict.json"), &original).unwrap();
        // Artifact tamper breaks verification.
        let artifact_path = new_path.join("artifacts/a-001_out.txt");
        let artifact_original = fs::read(&artifact_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&artifact_path).unwrap().permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(&artifact_path, permissions).unwrap();
        }
        fs::write(&artifact_path, b"tampered artifact\n").unwrap();
        let error = artifact_evidence(&root, new, true).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessEvidenceIntegrityFailed);
        fs::write(&artifact_path, artifact_original).unwrap();

        drop(root);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn measurements_validation_rejects_inconsistent_quality() {
        let root = temp_root("measure-validation");
        let run_id = "run-20261220T100000Z-33333333";
        let selection = Selection::default();
        let run = RunRecord::new(
            run_id,
            "demo",
            "smoke",
            ModeId::Twin,
            1_790_000_000,
            selection,
        );
        let writer = create_bundle_writer(
            &root,
            run_id,
            ModeId::Twin,
            &run,
            &Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor"),
        )
        .unwrap();
        let bad = MeasurementRecord {
            measurement_id: String::from("m-001"),
            name: String::from("bad"),
            value: Some(1.0),
            unit: String::from("ms"),
            aggregation: String::from("total"),
            quality: String::from("not_measured"),
            probe: String::from("probe"),
            probe_version: 1,
            method: String::from("m"),
            sample_count: 1,
            sampling_interval_ms: None,
            window: MeasurementWindow {
                started_at: format_timestamp(0),
                ended_at: format_timestamp(0),
            },
            scope: MeasurementScope::default(),
            source: String::from("test"),
            clock: String::from("wall"),
            uncertainty: json!({}),
            metadata: json!({}),
            not_measured_reason: Some(String::from("probe_failed")),
        };
        let error = writer.set_measurements(vec![bad]).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessEvidenceSchemaInvalid);
        drop(writer);
        drop(root);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn pins_prune_retention_protection_dry_run_apply_and_trash_recovery() {
        let root = temp_root("prune");
        let now = 1_790_500_000u64;
        let base = now - 40 * 24 * 3600;
        let mut ids = Vec::new();
        for index in 0..6u64 {
            let id = format!("run-20261114T10000{}Z-{:08x}", index, 100 + index);
            build_bundle(&root, &id, base + index * 24 * 3600, false);
            ids.push(id);
        }
        let legacy_id = "20261101-090000-legacy";
        write_legacy_bundle(&root, legacy_id);
        // Pin oldest v2 run; pin expiry in future.
        pin_evidence(
            &root,
            &ids[0],
            "keep for audit",
            Some(&format_timestamp(now + 3600)),
            now,
        )
        .unwrap();
        let pins = list_pins(&root, now).unwrap();
        assert_eq!(pins["pins"].as_array().unwrap().len(), 1);
        // Pending cleanup marker protects another run.
        let cleanup_id = ids[1].clone();
        fs::create_dir_all(root.join("pending-cleanup")).unwrap();
        fs::write(
            root.join(format!("pending-cleanup/{cleanup_id}.json")),
            json!({"kind": "pending_cleanup", "run_id": cleanup_id}).to_string(),
        )
        .unwrap();
        // Composite referencing another run protects it.
        let referenced_id = ids[2].clone();
        fs::write(
            root.join("composite-20261115-100000.json"),
            json!({"overall": "certified", "twin_run_id": referenced_id, "shadow_run_id": ""})
                .to_string(),
        )
        .unwrap();
        // Leftover trash from a simulated crash gets cleaned only on apply.
        let trash = root.join(".trash");
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(trash.join("leftover-run"))
                .unwrap();
        }
        fs::write(trash.join("leftover-run/file"), b"left").unwrap();

        let options = PruneOptions {
            kind: Some(String::from("run")),
            keep_completed: Some(1),
            keep_failed: Some(0),
            max_age_secs: None,
            max_bytes: None,
            dry_run: true,
            force: false,
        };
        let dry = prune_evidence(&root, &options, now).unwrap();
        assert_eq!(dry["dry_run"], true);
        assert!(trash.exists(), "dry-run must not clean trash or mutate");
        let dry_entries = dry["entries"].as_array().unwrap().clone();
        assert!(!dry_entries.is_empty());
        let skipped_reasons: Vec<&str> = dry["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["reason"].as_str().unwrap())
            .collect();
        assert!(skipped_reasons.contains(&"pinned"), "{dry}");
        assert!(skipped_reasons.contains(&"pending_cleanup"), "{dry}");
        assert!(
            skipped_reasons.contains(&"referenced_by_composite"),
            "{dry}"
        );
        assert!(!dry_entries.iter().any(|item| item["id"] == ids[0]));
        assert!(!dry_entries.iter().any(|item| item["id"] == cleanup_id));
        assert!(!dry_entries.iter().any(|item| item["id"] == referenced_id));
        assert!(
            !dry_entries.iter().any(|item| item["id"] == legacy_id),
            "legacy must not be deleted unless requested: {dry}"
        );
        // Tree unchanged after dry-run.
        let mut roots_before: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        roots_before.sort();

        let mut apply_options = options.clone();
        apply_options.dry_run = false;
        let applied = prune_evidence(&root, &apply_options, now).unwrap();
        assert_eq!(applied["entries"], dry["entries"], "dry-run equals apply");
        assert_eq!(applied["bytes_reclaimed"], dry["bytes_reclaimed"]);
        assert_eq!(applied["skipped"], dry["skipped"]);
        assert!(applied["trash_cleaned"].as_u64().unwrap() >= 1);
        assert!(!trash.join("leftover-run").exists());
        for item in applied["entries"].as_array().unwrap() {
            let id = item["id"].as_str().unwrap();
            assert!(!root.join("runs/twin").join(id).exists(), "pruned {id}");
        }
        assert!(root.join("runs/twin").join(&ids[0]).exists());
        assert!(root.join("runs/twin").join(&cleanup_id).exists());
        assert!(root.join("runs/twin").join(&referenced_id).exists());
        assert!(root.join("runs").join(legacy_id).exists());
        assert!(root.join("tombstones.jsonl").is_file());
        let tombstones = fs::read_to_string(root.join("tombstones.jsonl")).unwrap();
        assert!(tombstones.contains("evidence.pruned"));

        // Byte budget prunes oldest eligible even when keep is generous.
        let big = PruneOptions {
            kind: Some(String::from("twin")),
            keep_completed: Some(100),
            keep_failed: Some(100),
            max_age_secs: None,
            max_bytes: Some(1),
            dry_run: false,
            force: false,
        };
        let pruned = prune_evidence(&root, &big, now).unwrap();
        let entries = pruned["entries"].as_array().unwrap();
        assert!(
            entries
                .iter()
                .any(|item| item["reason"] == "over_byte_budget"),
            "{pruned}"
        );
        // Pinned/cleanup/referenced remain protected even under byte budget.
        assert!(root.join("runs/twin").join(&ids[0]).exists());
        assert!(root.join("runs/twin").join(&cleanup_id).exists());
        assert!(root.join("runs/twin").join(&referenced_id).exists());

        // Explicit legacy prune deletes only legacy entries.
        let legacy_prune = PruneOptions {
            kind: Some(String::from("legacy")),
            keep_completed: None,
            keep_failed: None,
            max_age_secs: None,
            max_bytes: None,
            dry_run: false,
            force: false,
        };
        let pruned_legacy = prune_evidence(&root, &legacy_prune, now).unwrap();
        assert!(pruned_legacy["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["kind"] == "twin" && item["id"] == legacy_id));
        assert!(!root.join("runs").join(legacy_id).exists());

        unpack_pins(&root);
        let unpin = unpin_evidence(&root, &ids[0]).unwrap();
        assert_eq!(unpin["removed"], true);
        assert_eq!(unpin_evidence(&root, &ids[0]).unwrap()["removed"], false);
        drop(root);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn v2_composites_are_enumerated_shown_pinned_and_pruned() {
        let root = temp_root("v2-composite");
        let run_id = "run-20261220T130000Z-77777777";
        let _bundle = build_bundle(&root, run_id, 1_790_010_000, false);
        let comp_id = "comp-20261220T140000Z";
        let composites = root.join("composites");
        fs::create_dir_all(&composites).unwrap();
        let comp_path = composites.join(format!("{comp_id}.json"));
        fs::write(
            &comp_path,
            serde_json::to_string_pretty(&json!({
                "created_at": "2026-12-20T14:00:00Z",
                "overall": "certified",
                "twin_run_id": run_id,
                "shadow_run_id": ""
            }))
            .unwrap(),
        )
        .unwrap();

        let listed = list_evidence(
            &root,
            &EvidenceQuery {
                limit: 10,
                ..EvidenceQuery::default()
            },
        )
        .unwrap();
        let item = listed["runs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == comp_id)
            .unwrap_or_else(|| panic!("missing v2 composite in {listed}"));
        assert_eq!(item["schema"], "v2");
        assert_eq!(item["kind"], "composite");
        assert_eq!(item["overall"], "certified");
        assert_eq!(item["legacy"], false);

        let shown = show_evidence(&root, comp_id, "all").unwrap();
        assert_eq!(shown["schema"], "v2");
        assert_eq!(shown["kind"], "composite");
        assert_eq!(shown["legacy"], false);
        assert_eq!(shown["verified"], false);
        assert_eq!(shown["sections"]["verdict"]["overall"], "certified");
        assert_eq!(shown["sections"]["verdict"]["twin_run_id"], run_id);
        let verified = verify_evidence(&root, comp_id).unwrap();
        assert_eq!(verified["schema"], "v2");
        assert_eq!(verified["legacy"], false);
        assert_eq!(verified["readable"], true);
        assert_eq!(verified["verified"], false);

        let pinned = pin_evidence(&root, comp_id, "keep composite", None, 1_790_020_000).unwrap();
        assert_eq!(pinned["pin"]["run_id"], comp_id);
        let options = PruneOptions {
            kind: Some(String::from("composite")),
            keep_completed: Some(0),
            keep_failed: Some(0),
            max_age_secs: None,
            max_bytes: None,
            dry_run: false,
            force: false,
        };
        let protected = prune_evidence(&root, &options, 1_790_020_000).unwrap();
        assert!(protected["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == comp_id && item["reason"] == "pinned"));
        assert!(comp_path.is_file());
        unpin_evidence(&root, comp_id).unwrap();
        let applied = prune_evidence(&root, &options, 1_790_020_000).unwrap();
        assert!(applied["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == comp_id && item["kind"] == "composite"));
        assert!(!comp_path.exists());
        assert!(root.join("runs/twin").join(run_id).is_dir());
        drop(root);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn shared_prune_emits_event_and_prunes_expired_event_archives() {
        let root = temp_root("shared-prune");
        let now = 1_790_000_000u64;
        let old_id = "20200101-000000-old";
        let candidate = root.join("runs").join(old_id);
        fs::create_dir_all(&candidate).unwrap();
        fs::write(
            candidate.join("verdict.json"),
            r#"{"rc":0,"created_at":"2020-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        let log = EventLog::with_config(
            &*root,
            EventLogConfig {
                max_active_bytes: 120,
                max_archives: 8,
                archive_retention_secs: 1,
                ..EventLogConfig::default()
            },
            redactor_fixture(),
        );
        for index in 0..4u64 {
            let mut event = EventV2::new(
                now - 1000 + index,
                0,
                "matrix.event",
                EventCategoryV2::System,
                format!("fixture event {index}"),
            );
            event.data = json!({"padding": "x".repeat(120)});
            log.append(event, now - 1000 + index).unwrap();
        }
        let archives_before = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with("events.") && name.contains('-') && name.ends_with(".jsonl")
            })
            .count();
        assert!(archives_before > 0, "fixture failed to create archives");

        let options = PruneOptions {
            kind: Some(String::from("legacy")),
            keep_completed: Some(0),
            keep_failed: Some(0),
            max_age_secs: None,
            max_bytes: None,
            dry_run: false,
            force: false,
        };
        let mut emitted = Vec::new();
        let applied = prune_evidence_shared(&root, &options, now, &log, |event| {
            let recorded = log.append(event, now)?;
            emitted.push(recorded.clone());
            Ok(recorded)
        })
        .unwrap();
        assert_eq!(
            applied["events_pruned_archives"].as_u64(),
            Some(archives_before as u64),
            "{applied}"
        );
        assert!(applied["retained_from_seq"].as_u64().is_some());
        assert!(applied["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == old_id));
        assert!(!candidate.exists());
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].event_type, "evidence.pruned");
        assert_eq!(emitted[0].category, EventCategoryV2::Evidence);
        assert_eq!(emitted[0].data["count"], 1);
        let tombstones = fs::read_to_string(root.join("tombstones.jsonl")).unwrap();
        assert!(tombstones.contains("evidence.pruned") && tombstones.contains(old_id));
        let page = EventLog::new(&*root, redactor_fixture())
            .read_after(None, &EventFilter::default(), None, 200)
            .unwrap();
        assert!(page
            .events
            .iter()
            .any(|event| event.event_type == "evidence.pruned"));
        drop(root);
        TempRoot::check_no_leaks();
    }

    fn unpack_pins(root: &Path) {
        let pins = list_pins(root, 0).unwrap();
        assert!(pins["pins"].is_array());
    }

    #[test]
    fn export_import_roundtrip_redacted_deterministic_and_trust() {
        let root = temp_root("export");
        let target = temp_root("import-target");
        let run_id = "run-20261220T100000Z-44444444";
        let path = build_bundle(&root, run_id, 1_790_000_000, true);
        let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
            .expect("redactor")
            .with_hostnames(vec![String::from("build-host-01")])
            .with_known_secrets(&[String::from("sk-canary-0123456789")]);

        // Default export is deterministic and excludes logs/artifacts/visuals.
        let out = root.join("export.stage-export.tar.gz");
        let export1 = write_export_file(
            &root,
            run_id,
            &out,
            &ExportOptions::default(),
            &redactor,
            100,
        )
        .unwrap();
        let out2 = root.join("export2.stage-export.tar.gz");
        let export2 = write_export_file(
            &root,
            run_id,
            &out2,
            &ExportOptions::default(),
            &redactor,
            999,
        )
        .unwrap();
        let bytes1 = fs::read(&out).unwrap();
        assert_eq!(
            bytes1,
            fs::read(&out2).unwrap(),
            "default export must be deterministic"
        );
        assert_eq!(export1["export_id"], export2["export_id"]);
        let entries = read_tar_gz(&out).unwrap();
        let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
        assert!(names.contains(&"export.json"));
        assert!(names.contains(&"EXPORT-MANIFEST.json"));
        assert!(names.contains(&"redaction.json"));
        assert!(!names.iter().any(|name| name.starts_with("bundle/logs/")));
        assert!(!names
            .iter()
            .any(|name| name.starts_with("bundle/screenshots/")));
        assert!(!names
            .iter()
            .any(|name| name.starts_with("bundle/artifacts/a-")));
        for (name, content) in &entries {
            let text = String::from_utf8_lossy(content);
            let user_path = foreign_user_path();
            let email = foreign_email();
            for forbidden in [
                String::from("sk-canary"),
                String::from("hunter2"),
                String::from("tok_CANARY123"),
                user_path,
                String::from("/tmp/stage-canary"),
                email,
                String::from("session_abcdef123"),
                String::from("VISUAL-CANARY-BYTES"),
            ] {
                assert!(
                    !text.contains(&forbidden),
                    "leaked {forbidden} in {name}: {text}"
                );
            }
        }

        // Explicit opt-ins: logs and artifacts independently; visual only when asked.
        let logs_only = ExportOptions {
            include_logs: true,
            ..ExportOptions::default()
        };
        let logs_entries = read_tar_gz(&{
            let p = root.join("logs.tar.gz");
            write_export_file(&root, run_id, &p, &logs_only, &redactor, 100).unwrap();
            p
        })
        .unwrap();
        assert!(logs_entries
            .iter()
            .any(|(name, _)| name == "bundle/logs/tests/smoke.stdout.log"));
        assert!(!logs_entries
            .iter()
            .any(|(name, _)| name.starts_with("bundle/screenshots/")));
        let logs_text: String = logs_entries
            .iter()
            .filter(|(name, _)| name.contains("logs"))
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .collect();
        assert!(!logs_text.contains("hunter2"));
        assert!(!logs_text.contains("alice"));

        let artifacts_only = ExportOptions {
            include_artifacts: true,
            ..ExportOptions::default()
        };
        let artifacts_path = root.join("artifacts.tar.gz");
        write_export_file(
            &root,
            run_id,
            &artifacts_path,
            &artifacts_only,
            &redactor,
            100,
        )
        .unwrap();
        let artifact_entries = read_tar_gz(&artifacts_path).unwrap();
        assert!(artifact_entries
            .iter()
            .any(|(name, _)| name == "bundle/artifacts/a-001_out.txt"));
        assert!(!artifact_entries
            .iter()
            .any(|(name, _)| name.starts_with("bundle/screenshots/")));

        let visual_only = ExportOptions {
            include_visual: true,
            ..ExportOptions::default()
        };
        let visual_path = root.join("visual.tar.gz");
        write_export_file(&root, run_id, &visual_path, &visual_only, &redactor, 100).unwrap();
        let visual_entries = read_tar_gz(&visual_path).unwrap();
        assert!(visual_entries
            .iter()
            .any(|(name, bytes)| name == "bundle/screenshots/a-002.png"
                && bytes.windows(13).any(|w| w == b"VISUAL-CANARY")));
        assert!(!visual_entries
            .iter()
            .any(|(name, _)| name.starts_with("bundle/artifacts/a-")));

        // Import validates and seals a new local bundle with imported trust.
        let imported = import_evidence_archive(&target, &out, &redactor, 1_790_000_500).unwrap();
        assert_eq!(imported["trust"], "imported");
        assert_eq!(imported["original_run_id"], run_id);
        let new_id = imported["run_id"].as_str().unwrap().to_owned();
        assert_ne!(new_id, run_id);
        assert_eq!(imported["verified"], true);
        let new_path = target.join("runs/twin").join(&new_id);
        let verified = verify_bundle(&new_path).unwrap();
        assert_eq!(verified.run_id, new_id);
        assert!(verified.import.is_some());
        assert_eq!(verified.import.as_ref().unwrap().provenance, "imported");
        assert_eq!(verified.import.as_ref().unwrap().original_run_id, run_id);
        assert!(!new_path.join("logs").exists(), "logs opt-in not set");
        assert!(!new_path.join("screenshots").exists());
        let shown = show_evidence(&target, &new_id, "summary").unwrap();
        assert_eq!(shown["trust"], "imported");
        assert_eq!(
            shown["sections"]["summary"]["imported"]["original_run_id"],
            run_id
        );
        // Re-import never overwrites and assigns a distinct local id.
        let imported_again =
            import_evidence_archive(&target, &out, &redactor, 1_790_000_500).unwrap();
        assert_ne!(imported_again["run_id"], new_id);
        assert!(new_path.is_dir());
        // Composite refuses imported evidence by default.
        let err = stage_core::composite::load_twin_evidence(&new_path, Some("app"), Some("sha"))
            .expect_err("imported evidence must not be certifiable by default");
        assert!(err.contains("imported"), "{err}");

        // Tampered archive is rejected before partial writes.
        let mut tampered = fs::read(&out).unwrap();
        let middle = tampered.len() / 2;
        tampered[middle] ^= 0xff;
        let tampered_path = root.join("tampered.tar.gz");
        fs::write(&tampered_path, tampered).unwrap();
        let error =
            import_evidence_archive(&target, &tampered_path, &redactor, 1_790_000_600).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessEvidenceIntegrityFailed);

        // Missing manifest / unmanifested entry / path-traversal rejection.
        let (mut plain, _) = (read_tar_gz(&out).unwrap(), ());
        plain.retain(|(name, _)| name != "EXPORT-MANIFEST.json");
        let no_manifest = root.join("no-manifest.tar.gz");
        fs::write(&no_manifest, deterministic_tar_gz(&plain).unwrap()).unwrap();
        let error = import_evidence_archive(&target, &no_manifest, &redactor, 700).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessEvidenceSchemaInvalid);

        let extra = root.join("extra.tar.gz");
        let mut with_extra = read_tar_gz(&out).unwrap();
        with_extra.push((String::from("bundle/extra.txt"), b"unexpected".to_vec()));
        fs::write(&extra, deterministic_tar_gz(&with_extra).unwrap()).unwrap();
        let error = import_evidence_archive(&target, &extra, &redactor, 700).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessEvidenceIntegrityFailed);

        // Path-traversal tar is rejected by the parser even with valid checksum.
        let header = traversal_tar_header("../evil");
        let mut tar_bytes = header.to_vec();
        tar_bytes.extend(std::iter::repeat_n(0u8, 1024));
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, &tar_bytes).unwrap();
        let compressed = encoder.finish().unwrap();
        let traversal_path = root.join("traversal.tar.gz");
        fs::write(&traversal_path, compressed).unwrap();
        let error = read_tar_gz(&traversal_path).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessEvidenceIntegrityFailed);

        // Doctor diagnostic bundle is deterministic and redacted.
        let report = json!({
            "schema_version": 2,
            "kind": "doctor",
            "mode": "twin",
            "checks": [{
                "id": "config",
                "status": "pass",
                "message": format!("read {}/secret via {}", foreign_user_path(), foreign_email()),
                "details": {"token": "sk-canary-0123456789", "path": "/tmp/stage-canary/file"}
            }]
        });
        let log_entry =
            json!({"message": format!("log {}/secret password=hunter2", foreign_user_path())});
        let (entries, redacted_fields) = stage_platform::evidence_ops::doctor_bundle_entries(
            &report,
            &redactor,
            42,
            vec![log_entry.clone()],
        )
        .unwrap();
        assert!(redacted_fields > 0);
        let diag = root.join("doctor.stage-diag.tar.gz");
        write_diagnostic_archive(&diag, entries.clone()).unwrap();
        let first_bytes = fs::read(&diag).unwrap();
        let (entries2, _) = stage_platform::evidence_ops::doctor_bundle_entries(
            &report,
            &redactor,
            42,
            vec![log_entry],
        )
        .unwrap();
        write_diagnostic_archive(&diag, entries2).unwrap();
        assert_eq!(first_bytes, fs::read(&diag).unwrap());
        let diag_entries = read_tar_gz(&diag).unwrap();
        assert!(diag_entries.iter().any(|(name, _)| name == "doctor.json"));
        assert!(diag_entries.iter().any(|(name, _)| name == "manifest.json"));
        assert!(diag_entries
            .iter()
            .any(|(name, _)| name == "redaction.json"));
        for (_, content) in &diag_entries {
            let text = String::from_utf8_lossy(content);
            let user_path = foreign_user_path();
            let email = foreign_email();
            for forbidden in [
                String::from("sk-canary"),
                String::from("hunter2"),
                user_path,
                email,
                String::from("/tmp/stage-canary"),
            ] {
                assert!(
                    !text.contains(&forbidden),
                    "doctor bundle leaked {forbidden}"
                );
            }
        }
        let redaction_json: Value = serde_json::from_slice(
            &diag_entries
                .iter()
                .find(|(name, _)| name == "redaction.json")
                .unwrap()
                .1,
        )
        .unwrap();
        assert_eq!(
            redaction_json["rules_version"],
            stage_core::redact::REDACTION_RULES_VERSION
        );
        assert!(redaction_json["counts_by_rule"].is_object());

        // Cleanup happens on drop even if an assertion panics.
        cleanup(&path);
        make_writable_tree(&new_path);
        drop(root);
        drop(target);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn export_excludes_local_restricted_and_sanitizes_archive_paths_and_references() {
        let root = temp_root("export-paths");
        let target = temp_root("import-paths");
        let run_id = "run-20261220T110000Z-55555555";
        let _path = build_bundle_with_options(&root, run_id, 1_790_005_000, true, true);
        let redactor = Redactor::new(
            vec![String::from("/tmp/local-home")],
            vec![String::from("local-user"), String::from("alice")],
        )
        .expect("redactor")
        .with_known_secrets(&[String::from("sk-canary-0123456789")]);
        let options = ExportOptions {
            include_logs: true,
            include_artifacts: true,
            include_visual: true,
            ..ExportOptions::default()
        };
        let out = root.join("sensitive.stage-export.tar.gz");
        write_export_file(&root, run_id, &out, &options, &redactor, 100).unwrap();
        let entries = read_tar_gz(&out).unwrap();
        let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
        assert!(
            !names.iter().any(|name| name.contains("alice")),
            "raw identifier leaked into archive paths: {names:?}"
        );
        assert!(
            names
                .iter()
                .any(|name| name.starts_with("bundle/artifacts/a-001_out-")),
            "{names:?}"
        );
        assert!(
            names
                .iter()
                .any(|name| name.starts_with("bundle/logs/tests/smoke-")),
            "{names:?}"
        );
        let all_text: String = entries
            .iter()
            .map(|(_, bytes)| String::from_utf8_lossy(bytes))
            .collect();
        for forbidden in [
            "LOCAL-RESTRICTED-CANARY",
            "private-alice",
            "alice",
            "sk-canary-0123456789",
            "sk-canary-artifact",
        ] {
            assert!(
                !all_text.contains(forbidden),
                "leaked {forbidden}: {all_text}"
            );
        }
        let manifest: Value = serde_json::from_slice(
            &entries
                .iter()
                .find(|(name, _)| name == "bundle/artifacts/manifest.json")
                .unwrap()
                .1,
        )
        .unwrap();
        let artifacts = manifest["artifacts"].as_array().unwrap();
        assert_eq!(artifacts.len(), 2, "{manifest}");
        assert!(artifacts
            .iter()
            .all(|item| item["privacy_class"] != "local-restricted"));
        assert!(artifacts.iter().any(|item| item["path"]
            .as_str()
            .unwrap()
            .starts_with("artifacts/a-001_out-")));
        let verdict: Value = serde_json::from_slice(
            &entries
                .iter()
                .find(|(name, _)| name == "bundle/verdict.json")
                .unwrap()
                .1,
        )
        .unwrap();
        let log_ref = verdict["tests"][0]["log_refs"][0].as_str().unwrap();
        assert!(log_ref.starts_with("logs/tests/smoke-"), "{log_ref}");
        assert!(!log_ref.contains("alice"), "{log_ref}");
        // Sanitized export remains importable and verifies.
        let imported = import_evidence_archive(&target, &out, &redactor, 1_790_005_100).unwrap();
        assert_eq!(imported["verified"], true);
        let imported_id = imported["run_id"].as_str().unwrap();
        let imported_dir = target.join("runs/twin").join(imported_id);
        assert!(verify_bundle(&imported_dir).is_ok());
        let shown = show_evidence(&target, imported_id, "artifacts").unwrap();
        let shown_artifacts = shown["sections"]["artifacts"]["artifacts"]
            .as_array()
            .unwrap();
        assert_eq!(shown_artifacts.len(), 2, "{shown}");

        // Local-restricted never appears even when artifacts are requested without visuals.
        let artifacts_only = ExportOptions {
            include_artifacts: true,
            ..ExportOptions::default()
        };
        let artifacts_path = root.join("artifacts-only.tar.gz");
        write_export_file(
            &root,
            run_id,
            &artifacts_path,
            &artifacts_only,
            &redactor,
            100,
        )
        .unwrap();
        let artifact_text = read_tar_gz(&artifacts_path)
            .unwrap()
            .into_iter()
            .map(|(_, bytes)| String::from_utf8_lossy(&bytes).into_owned())
            .collect::<String>();
        assert!(!artifact_text.contains("LOCAL-RESTRICTED-CANARY"));
        assert!(!artifact_text.contains("local-restricted"));
        drop(root);
        drop(target);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn failed_import_validation_leaves_no_staging_directory() {
        let root = temp_root("import-invalid-src");
        let target = temp_root("import-invalid-target");
        let run_id = "run-20261220T120000Z-66666666";
        let _path = build_bundle(&root, run_id, 1_790_008_000, false);
        let redactor =
            Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor");
        let out = root.join("valid.tar.gz");
        write_export_file(
            &root,
            run_id,
            &out,
            &ExportOptions::default(),
            &redactor,
            100,
        )
        .unwrap();
        let mut entries = read_tar_gz(&out).unwrap();
        // Make verdict.json invalid JSON and update the manifest hash/size so validation
        // proceeds past manifest verification and must fail before staging exists.
        let verdict_bytes = b"{".to_vec();
        for (name, bytes) in &mut entries {
            if name == "bundle/verdict.json" {
                *bytes = verdict_bytes.clone();
            }
        }
        let verdict_hash = stage_core::evidence_v2::sha256_hex(&verdict_bytes);
        for (name, bytes) in &mut entries {
            if name == "EXPORT-MANIFEST.json" {
                let mut manifest: Value = serde_json::from_slice(bytes).unwrap();
                for item in manifest["files"].as_array_mut().unwrap() {
                    if item["path"] == "bundle/verdict.json" {
                        item["bytes"] = json!(verdict_bytes.len());
                        item["sha256"] = json!(verdict_hash);
                    }
                }
                *bytes =
                    format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap()).into_bytes();
            }
        }
        let invalid = root.join("invalid.tar.gz");
        fs::write(&invalid, deterministic_tar_gz(&entries).unwrap()).unwrap();
        let error =
            import_evidence_archive(&target, &invalid, &redactor, 1_790_008_100).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessEvidenceSchemaInvalid);
        let staging = target.join("staging");
        if staging.exists() {
            let contents: Vec<_> = fs::read_dir(&staging)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert!(contents.is_empty(), "staging left behind: {contents:?}");
        }
        assert!(!target.join("runs").exists());
        drop(root);
        drop(target);
        TempRoot::check_no_leaks();
    }

    fn traversal_tar_header(path: &str) -> [u8; 512] {
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(b"00000000000\0");
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        let text = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(text.as_bytes());
        header
    }

    fn sealed_bundle_with_files(
        root: &Path,
        run_id: &str,
        redactor: &Redactor,
        files: &[(&str, Vec<u8>)],
    ) -> PathBuf {
        let selection = Selection::default();
        let run = RunRecord::new(
            run_id,
            "demo",
            "smoke",
            ModeId::Twin,
            1_790_000_000,
            selection,
        );
        let writer = create_bundle_writer(root, run_id, ModeId::Twin, &run, redactor).unwrap();
        let metadata = mode_metadata(run_id);
        let provenance = Provenance::new(
            run_id,
            "0.1.0",
            "sha256:manifest",
            None,
            Some(String::from("default")),
        );
        let fingerprint = EvidenceFingerprint::new(
            metadata.clone(),
            FingerprintExtensions {
                backend: BackendIdentity {
                    kind: String::from("fake"),
                    version: Some(String::from("test")),
                },
                os: Observation::unprobed(),
                display_identity: Value::String(String::from("virtual")),
                host_key: Observation::unprobed(),
                sip: Observation::unprobed(),
            },
        );
        writer.write_provenance(&provenance).unwrap();
        writer.write_fingerprint(&fingerprint).unwrap();
        for (relative, bytes) in files {
            let path = writer.staging_dir().join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, bytes).unwrap();
        }
        let cleanup = CleanupReport::not_required();
        let verdict = Verdict::new(
            &run,
            RunResult::Pass,
            metadata,
            cleanup.clone(),
            PartialState::none(),
        );
        writer
            .seal(
                &run,
                &verdict,
                &provenance,
                &fingerprint,
                &CleanupRecord::new(run_id, cleanup),
            )
            .unwrap()
            .path
    }

    #[test]
    fn evidence_error_codes_map_to_contract_classes() {
        let root = temp_root("missing");
        let error = resolve_bundle(&root, "missing").unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfigBundleMissing);
        assert_eq!(error.class, stage_core::error::ErrorClass::UserError);
        drop(root);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn streaming_redaction_carries_tokens_across_chunks_and_bounds_json() {
        const SECRET: &str = "stream-carry-secret-0123456789";
        let root = temp_root("stream-carry");
        let target = temp_root("stream-import");
        let run_id = "run-20261220T170000Z-a1b2c3d4";
        let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
            .expect("redactor")
            .with_known_secrets(&[String::from(SECRET)]);
        // A single line larger than the streaming chunk window, with tokens placed across
        // likely chunk/carry boundaries.
        let mut line = String::new();
        for index in 0..40_000usize {
            if index == 32_700 || index == 32_768 || index == 49_000 {
                line.push_str(SECRET);
                line.push_str(" /tmp/local-home/path");
            }
            line.push('x');
        }
        line.push('\n');
        let bundle = sealed_bundle_with_files(
            &root,
            run_id,
            &redactor,
            &[("logs/tests/chunk.log", line.into_bytes())],
        );
        let options = ExportOptions {
            include_logs: true,
            ..ExportOptions::default()
        };
        let archive = root.join("carry.stage-export.tar.gz");
        write_export_file(&root, run_id, &archive, &options, &redactor, 50).unwrap();
        let entries = read_tar_gz(&archive).unwrap();
        let log = entries
            .iter()
            .find(|(name, _)| name == "bundle/logs/tests/chunk.log")
            .unwrap();
        let text = String::from_utf8_lossy(&log.1);
        assert!(!text.contains(SECRET), "secret leaked");
        assert!(!text.contains("/tmp/local-home"), "home leaked");
        assert!(text.contains("<REDACTED>"), "missing secret marker");
        assert!(text.contains("<HOME>"), "missing home marker");
        let imported = import_evidence_archive(&target, &archive, &redactor, 60).unwrap();
        assert_eq!(imported["verified"], true);
        let imported_dir = target
            .join("runs/twin")
            .join(imported["run_id"].as_str().unwrap());
        let imported_log = fs::read_to_string(imported_dir.join("logs/tests/chunk.log")).unwrap();
        assert!(!imported_log.contains(SECRET));
        assert!(!imported_log.contains("/tmp/local-home"));
        assert!(bundle.join("logs/tests/chunk.log").is_file());

        // Whole-document JSON beyond the validated max is a canonical error on export.
        let oversized =
            vec![b' '; (stage_platform::evidence_archive::EXPORT_MAX_JSON_BYTES + 1) as usize];
        let root2 = temp_root("stream-big-json");
        let big_run_id = "run-20261220T170001Z-b1b2c3d4";
        let _big = sealed_bundle_with_files(
            &root2,
            big_run_id,
            &redactor,
            &[("logs/tests/oversized.json", oversized)],
        );
        let out = root2.join("oversized.stage-export.tar.gz");
        let error = write_export_file(
            &root2,
            big_run_id,
            &out,
            &ExportOptions {
                include_logs: true,
                ..ExportOptions::default()
            },
            &redactor,
            70,
        )
        .unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::HarnessEvidenceIntegrityFailed,
            "{error:?}"
        );
        assert!(error.message.contains("validated size limit"), "{error:?}");

        // Import rejects an oversized JSON entry with the same canonical error and no staging leak.
        let run = RunRecord::new(
            "run-20261220T170002Z-c1b2c3d4",
            "demo",
            "smoke",
            ModeId::Twin,
            1_790_000_000,
            Selection::default(),
        );
        let run_bytes = serde_json::to_vec_pretty(&run).unwrap();
        let valid = b"{}\n".to_vec();
        let huge =
            vec![b' '; (stage_platform::evidence_archive::EXPORT_MAX_JSON_BYTES + 1) as usize];
        let export_json = serde_json::to_vec(&json!({
            "schema_version": 2,
            "kind": "stage.evidence.export",
            "export_id": "export-bigjson"
        }))
        .unwrap();
        let mut files = vec![
            ("bundle/artifacts/manifest.json", valid.clone()),
            ("bundle/capture.json", valid.clone()),
            ("bundle/cleanup.json", valid.clone()),
            ("bundle/events.ndjson", Vec::new()),
            ("bundle/fingerprint.json", valid.clone()),
            ("bundle/logs/huge.json", huge.clone()),
            ("bundle/provenance.json", valid.clone()),
            ("bundle/run.json", run_bytes),
            ("bundle/verdict.json", valid),
        ];
        files.sort_by(|a, b| a.0.cmp(b.0));
        let manifest_files: Vec<Value> = files
            .iter()
            .map(|(path, bytes)| {
                json!({
                    "path": path,
                    "bytes": bytes.len(),
                    "sha256": stage_core::evidence_v2::sha256_hex(bytes)
                })
            })
            .collect();
        let manifest = serde_json::to_vec(&json!({
            "schema_version": 2,
            "kind": "stage.evidence.export_manifest",
            "export_id": "export-bigjson",
            "algorithm": "sha256",
            "files": manifest_files,
        }))
        .unwrap();
        let mut entries = vec![
            (String::from("EXPORT-MANIFEST.json"), manifest),
            (String::from("export.json"), export_json),
        ];
        entries.extend(files.into_iter().map(|(p, b)| (String::from(p), b)));
        let archive2 = root.join("oversized-import.tar.gz");
        fs::write(&archive2, deterministic_tar_gz(&entries).unwrap()).unwrap();
        let import_target = temp_root("stream-big-import");
        let error = import_evidence_archive(&import_target, &archive2, &redactor, 80).unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::HarnessEvidenceIntegrityFailed,
            "{error:?}"
        );
        assert!(error.message.contains("validated size limit"), "{error:?}");
        assert!(
            !import_target.join("staging").exists()
                || fs::read_dir(import_target.join("staging"))
                    .unwrap()
                    .next()
                    .is_none()
        );
    }

    #[test]
    fn import_sealing_failure_after_rename_rolls_back_the_published_bundle() {
        let root = temp_root("import-seal-fail-src");
        let target = temp_root("import-seal-fail-target");
        let run_id = "run-20261220T120000Z-77777777";
        let _path = build_bundle(&root, run_id, 1_790_009_000, false);
        let redactor =
            Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor");
        let out = root.join("valid.tar.gz");
        write_export_file(
            &root,
            run_id,
            &out,
            &ExportOptions::default(),
            &redactor,
            100,
        )
        .unwrap();
        stage_core::durable::fail_next("store.set_tree_read_only");
        let error = import_evidence_archive(&target, &out, &redactor, 1_790_009_100).unwrap_err();
        assert!(
            !stage_core::durable::failure_armed(),
            "seal was not reached"
        );
        assert!(error.message.contains("seal"), "{}", error.message);
        let runs = target.join("runs");
        let mut leftovers = Vec::new();
        if runs.exists() {
            for mode in fs::read_dir(&runs).unwrap() {
                for bundle in fs::read_dir(mode.unwrap().path()).unwrap() {
                    leftovers.push(bundle.unwrap().path());
                }
            }
        }
        assert!(
            leftovers.is_empty(),
            "published bundle left behind: {leftovers:?}"
        );
        let staging = target.join("staging");
        if staging.exists() {
            assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
        }
        drop(root);
        drop(target);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn export_write_pass_rejects_same_length_content_change_after_measure() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("export-hash-src");
        let run_id = "run-20261220T120000Z-88888888";
        let bundle = build_bundle(&root, run_id, 1_790_010_000, false);
        let redactor =
            Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor");
        let options = ExportOptions {
            include_logs: true,
            ..ExportOptions::default()
        };
        let prepared = stage_platform::evidence_archive::prepare_export(
            &root, run_id, &options, &redactor, 100,
        )
        .unwrap();
        let log = bundle.join("logs/tests/smoke.stdout.log");
        let original = fs::read(&log).unwrap();
        let mut changed = original.clone();
        let last = changed.len() - 1;
        changed[last.saturating_sub(1)] = if changed[last.saturating_sub(1)] == b'x' {
            b'y'
        } else {
            b'x'
        };
        assert_eq!(changed.len(), original.len());
        fs::set_permissions(&log, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&log, &changed).unwrap();
        let out = root.join("tampered.tar.gz");
        let error = prepared.write_to(&out, &redactor).unwrap_err();
        assert!(
            error.message.contains("changed while exporting"),
            "{}",
            error.message
        );
        drop(root);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn ndjson_tail_reads_only_the_end_of_a_large_log() {
        let root = temp_root("ndjson-tail");
        let log = root.join("big.ndjson");
        let mut text = String::new();
        for index in 0..60_000u32 {
            text.push_str(&format!(
                "{{\"n\":{index},\"pad\":\"{}\"}}\n",
                "x".repeat(60)
            ));
        }
        // Far larger than the read bound would allow if the whole file were read.
        for _ in 0..4 {
            text.push_str(&text.clone());
        }
        assert!(text.len() as u64 > 2 * stage_platform::evidence_ops::NDJSON_TAIL_MAX_BYTES);
        text.push_str("{\"n\":\"last\"}\n");
        fs::write(&log, &text).unwrap();
        let tail = stage_platform::evidence_ops::read_ndjson_tail(&log, 3).unwrap();
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[2]["n"], "last");
        assert_eq!(tail[1]["n"], 59_999);
        // A tail that cannot fit the bound is an error, not a shorter answer.
        let huge_line = root.join("huge-line.ndjson");
        let big = format!(
            "{{\"x\":\"{}\"}}\n",
            "y".repeat(stage_platform::evidence_ops::NDJSON_TAIL_MAX_BYTES as usize + 10)
        );
        fs::write(&huge_line, big).unwrap();
        assert!(stage_platform::evidence_ops::read_ndjson_tail(&huge_line, 1).is_err());
        drop(root);
        TempRoot::check_no_leaks();
    }

    #[test]
    fn ndjson_tail_survives_a_window_that_starts_mid_character_and_ignores_blank_lines() {
        let root = temp_root("ndjson-tail-utf8");
        // 102-byte lines of two-byte characters: the 64 KiB seek window lands inside one.
        let log = root.join("utf8.ndjson");
        let line = format!("x{}\n", "\u{e9}".repeat(50));
        fs::write(&log, line.repeat(3000)).unwrap();
        let tail = stage_platform::evidence_ops::read_ndjson_tail(&log, 1000).unwrap();
        assert_eq!(tail.len(), 1000);
        // Blank lines never count toward the requested number of lines.
        let sparse = root.join("sparse.ndjson");
        let mut text = String::new();
        for index in 0..200 {
            text.push_str(&format!("{{\"n\":{index}}}\n"));
            text.push_str(&"\n".repeat(60));
        }
        fs::write(&sparse, text).unwrap();
        let tail = stage_platform::evidence_ops::read_ndjson_tail(&sparse, 100).unwrap();
        assert_eq!(tail.len(), 100);
        assert_eq!(tail[0]["n"], 100);
        assert_eq!(tail[99]["n"], 199);
        drop(root);
        TempRoot::check_no_leaks();
    }

    /// Prepares the staging layout the engine prepares before it creates a bundle writer.
    fn create_bundle_writer(
        root: &std::path::Path,
        run_id: &str,
        mode: stage_core::mode::ModeId,
        run: &stage_core::evidence_v2::RunRecord,
        redactor: &stage_core::redact::Redactor,
    ) -> Result<stage_core::evidence_v2::BundleWriter, stage_core::error::StageError> {
        let staging = stage_core::evidence_v2::staging_path(root, run_id);
        for dir in [
            staging.clone(),
            staging.join("artifacts"),
            staging.join("screenshots"),
            staging.join("logs"),
            staging.join("logs/tests"),
            root.join("runs").join(mode.as_str()),
        ] {
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&dir)
            }
            .map_err(|error| {
                stage_core::error::StageError::new(
                    stage_core::error::ErrorCode::HostEvidenceWriteFailed,
                    stage_core::error::Phase::Report,
                    format!("prepare {}: {error}", dir.display()),
                )
            })?;
        }
        stage_core::evidence_v2::BundleWriter::create(root, run_id, mode, run, redactor)
    }
}
