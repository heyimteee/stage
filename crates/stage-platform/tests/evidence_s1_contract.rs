//! Evidence contract S1 (docs/plan/areas/evidence-contract.md §4.4, §4.5, §5.3): the evidence
//! mutation lock, the no-follow rule for control paths, and the output leak gate that scans
//! the uncompressed entries and member names of an export. Every test here is red against the
//! code before S1.
#[cfg(test)]
mod tests {
    use serde_json::Value;
    use stage_core::error::{CleanupReport, ErrorCode, PartialState, RunContext, StageError};
    use stage_core::evidence_v2::{
        format_timestamp, ArtifactPrivacy, ArtifactWriteOptions, AttemptRecord, BackendIdentity,
        CleanupRecord, EvidenceFingerprint, FingerprintExtensions, Provenance, RunRecord,
        RunResult, Selection, TestResult, TestStatus, Verdict,
    };
    use stage_core::mode::{
        BuiltinModeContract, EnvironmentMetadata, HostFacts, ModeContract, ModeFacts, ModeId,
        SipPosture,
    };
    use stage_core::observe::{Observation, ObservationSource};
    use stage_core::redact::{LeakClass, LeakScanner, Redactor};
    use stage_platform::evidence_archive::{read_tar_gz, write_export_file, ExportOptions};
    use stage_platform::evidence_ops::{
        pin_evidence, prune_doctor_bundles, prune_evidence, safe_user_scope_fixes, unpin_evidence,
        PruneOptions,
    };
    use std::fs;
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    const NOW: u64 = 1_790_500_000;
    const HOST_KEY: &str = "HK-cnry-1234abcd";

    struct Tmp {
        path: PathBuf,
        _guard: stage_test_support::ShortTempRoot,
    }

    impl Tmp {
        fn new() -> Self {
            let guard = stage_test_support::short_temp_root().unwrap();
            Self {
                path: guard.path().to_path_buf(),
                _guard: guard,
            }
        }
    }

    impl std::ops::Deref for Tmp {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.path
        }
    }

    fn make_writable(path: &Path) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        let mode = if meta.is_dir() { 0o700 } else { 0o600 };
        let _ignored = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        if meta.is_dir() {
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    make_writable(&entry.path());
                }
            }
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            make_writable(&self.path);
        }
    }

    fn redactor() -> Redactor {
        Redactor::for_single_user("local-user", "/tmp/local-home")
            .expect("redactor")
            .with_hostnames(vec![String::from("build-host-01")])
            .with_known_secrets(&[String::from("cnry-known-secret-42")])
    }

    fn metadata(run_id: &str) -> stage_core::mode::ModeMetadata {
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

    fn make_dir(path: &Path) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .unwrap();
    }

    struct BundleCustom<'a> {
        visual: Option<&'a [u8]>,
        log_line: &'a str,
        artifact_rel: &'a str,
        artifact_bytes: &'a [u8],
        host_key: Observation<String>,
    }

    fn make_bundle(root: &Path, run_id: &str, created: u64, visual: Option<&[u8]>) -> PathBuf {
        make_bundle_custom(
            root,
            run_id,
            created,
            BundleCustom {
                visual,
                log_line: "plain log line\n",
                artifact_rel: "reports/out.txt",
                artifact_bytes: b"artifact body\n",
                host_key: Observation::observed(
                    String::from(HOST_KEY),
                    ObservationSource::HostProbe,
                    1_790_000_000,
                ),
            },
        )
    }

    /// A sealed Twin bundle with caller-supplied log text, public artifact name/body, `host_key`
    /// observation, and optional screenshot bytes.
    fn make_bundle_custom(
        root: &Path,
        run_id: &str,
        created: u64,
        custom: BundleCustom<'_>,
    ) -> PathBuf {
        let BundleCustom {
            visual,
            log_line,
            artifact_rel,
            artifact_bytes,
            host_key,
        } = custom;
        let staging = stage_core::evidence_v2::staging_path(root, run_id);
        for dir in [
            staging.clone(),
            staging.join("artifacts"),
            staging.join("screenshots"),
            staging.join("logs"),
            staging.join("logs/tests"),
            root.join("runs").join("twin"),
        ] {
            make_dir(&dir);
        }
        let run = RunRecord::new(
            run_id,
            "demo",
            "smoke",
            ModeId::Twin,
            created,
            Selection::default(),
        );
        let writer = stage_core::evidence_v2::BundleWriter::create(
            root,
            run_id,
            ModeId::Twin,
            &run,
            &Redactor::for_single_user("other-user", "/tmp/other-home").expect("redactor"),
        )
        .unwrap();
        let provenance = Provenance::new(run_id, "0.1.0", "sha256:manifest", None, None);
        let fingerprint = EvidenceFingerprint::new(
            metadata(run_id),
            FingerprintExtensions {
                backend: BackendIdentity::unknown(),
                os: Observation::unprobed(),
                display_identity: Value::String(String::from("virtual")),
                host_key,
                sip: Observation::unprobed(),
            },
        );
        writer.write_provenance(&provenance).unwrap();
        writer.write_fingerprint(&fingerprint).unwrap();
        writer
            .write_text("logs/tests/smoke.stdout.log", log_line)
            .unwrap();
        let mut artifact_ids = Vec::new();
        if let Some(bytes) = visual {
            let record = writer
                .add_visual_artifact(
                    Some("smoke"),
                    Some(1),
                    "screenshot",
                    "png",
                    "image/png",
                    bytes,
                )
                .unwrap();
            artifact_ids.push(record.artifact_id);
        }
        let artifact_name = artifact_rel.rsplit('/').next().unwrap_or(artifact_rel);
        let public = writer
            .add_artifact(
                Some("smoke"),
                Some(1),
                Some(artifact_rel),
                artifact_name,
                "text/plain",
                ArtifactPrivacy::Public,
                artifact_bytes,
                ArtifactWriteOptions::default(),
            )
            .unwrap();
        artifact_ids.push(public.artifact_id);
        let cleanup = CleanupReport::not_required();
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
            attempts: vec![AttemptRecord {
                attempt: 1,
                status: TestStatus::Pass,
                exit_code: Some(0),
                signal: None,
                duration_ms: 10,
                timed_out: false,
                cancelled: false,
                artifact_ids: artifact_ids.clone(),
                errors: Vec::new(),
                log_refs: vec![String::from("logs/tests/smoke.stdout.log")],
            }],
            flake: false,
            passed_after_retry: false,
            measurement_ids: Vec::new(),
            artifact_ids,
            log_refs: vec![String::from("logs/tests/smoke.stdout.log")],
            skipped_reason: None,
        };
        let verdict = Verdict::new(
            &run,
            RunResult::Pass,
            metadata(run_id),
            cleanup.clone(),
            PartialState::none(),
        )
        .with_tests(vec![test]);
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

    /// An outside directory a symlink will point at, with canaries and a non-default mode so a
    /// chmod-then-delete through the link is detectable.
    fn outside_with_canaries() -> Tmp {
        let outside = Tmp::new();
        fs::write(outside.join("canary.txt"), b"keep me").unwrap();
        make_dir(&outside.join("sub"));
        fs::write(outside.join("sub/deep.txt"), b"keep me too").unwrap();
        fs::set_permissions(&outside.path, fs::Permissions::from_mode(0o750)).unwrap();
        outside
    }

    fn assert_canaries_intact(outside: &Path) {
        assert_eq!(fs::read(outside.join("canary.txt")).unwrap(), b"keep me");
        assert_eq!(
            fs::read(outside.join("sub/deep.txt")).unwrap(),
            b"keep me too"
        );
        let mode = fs::metadata(outside).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750, "the target's permissions must not be changed");
    }

    fn assert_unsafe_control_path(error: &StageError) {
        assert_eq!(error.code, ErrorCode::HostIoError, "{error:?}");
        assert_eq!(
            error.details.get("reason").and_then(Value::as_str),
            Some("unsafe_control_path"),
            "{error:?}"
        );
    }

    // Corpus #61.
    #[test]
    fn fix_refuses_a_symlinked_trash_and_deletes_nothing_outside_the_root() {
        let root = Tmp::new();
        let outside = outside_with_canaries();
        symlink(&outside.path, root.join(".trash")).unwrap();
        let error = safe_user_scope_fixes(&root, NOW).unwrap_err();
        assert_unsafe_control_path(&error);
        assert_canaries_intact(&outside);
    }

    #[test]
    fn prune_apply_refuses_a_symlinked_trash_and_deletes_nothing_outside_the_root() {
        let root = Tmp::new();
        let outside = outside_with_canaries();
        symlink(&outside.path, root.join(".trash")).unwrap();
        let options = PruneOptions {
            dry_run: false,
            ..PruneOptions::default()
        };
        let error = prune_evidence(&root, &options, NOW).unwrap_err();
        assert_unsafe_control_path(&error);
        assert_canaries_intact(&outside);
    }

    #[test]
    fn fix_refuses_a_symlink_entry_inside_trash_and_never_recurses_through_it() {
        let root = Tmp::new();
        let outside = outside_with_canaries();
        make_dir(&root.join(".trash"));
        symlink(&outside.path, root.join(".trash/entry")).unwrap();
        let error = safe_user_scope_fixes(&root, NOW).unwrap_err();
        assert_unsafe_control_path(&error);
        assert_canaries_intact(&outside);
        assert!(
            fs::symlink_metadata(root.join(".trash/entry")).is_ok(),
            "the refused entry stays in place"
        );
    }

    #[test]
    fn fix_and_prune_refuse_a_dangling_trash_symlink() {
        let root = Tmp::new();
        let missing = root.join("does-not-exist");
        symlink(&missing, root.join(".trash")).unwrap();
        let error = safe_user_scope_fixes(&root, NOW).unwrap_err();
        assert_unsafe_control_path(&error);
        assert!(
            fs::symlink_metadata(root.join(".trash"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "dangling symlink stays untouched"
        );
        let options = PruneOptions {
            dry_run: false,
            ..PruneOptions::default()
        };
        let error = prune_evidence(&root, &options, NOW).unwrap_err();
        assert_unsafe_control_path(&error);
    }

    #[test]
    fn prune_doctor_bundles_refuses_a_symlinked_directory() {
        let root = Tmp::new();
        let outside = outside_with_canaries();
        fs::write(outside.join("0001.stage-diag.tar.gz"), b"keep").unwrap();
        symlink(&outside.path, root.join("doctor-bundles")).unwrap();
        let error = prune_doctor_bundles(&root, 0).unwrap_err();
        assert_unsafe_control_path(&error);
        assert_canaries_intact(&outside);
        assert_eq!(
            fs::read(outside.join("0001.stage-diag.tar.gz")).unwrap(),
            b"keep"
        );
    }

    #[test]
    fn recover_staging_refuses_a_symlinked_staging_root() {
        let root = Tmp::new();
        let outside = outside_with_canaries();
        symlink(&outside.path, root.join("staging")).unwrap();
        let error = stage_core::evidence_v2::recover_staging(&root, NOW, 1, &|dir| {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|error| {
                    StageError::new(
                        ErrorCode::HostIoError,
                        stage_core::error::Phase::Report,
                        error.to_string(),
                    )
                })
        })
        .unwrap_err();
        assert_unsafe_control_path(&error);
        assert_canaries_intact(&outside);
    }

    // Corpus #63 (lock file, pins.json, tombstones.jsonl, pending-cleanup/).
    #[test]
    fn a_symlinked_lock_file_or_pins_file_is_never_written_through() {
        let root = Tmp::new();
        make_bundle(&root, "run-20261114T100000Z-00000001", NOW - 100, None);
        let outside = Tmp::new();
        fs::write(outside.join("target"), b"").unwrap();
        symlink(outside.join("target"), root.join(".evidence.lock")).unwrap();
        let error = pin_evidence(&root, "run-20261114T100000Z-00000001", "audit", None, NOW)
            .expect_err("a symlinked lock file must be refused");
        assert_eq!(error.code, ErrorCode::HostIoError, "{error:?}");
        assert_eq!(
            error.details.get("reason").and_then(Value::as_str),
            Some("unsafe_lock"),
            "{error:?}"
        );
        assert_eq!(fs::read(outside.join("target")).unwrap(), b"");
        assert!(!root.join("pins.json").exists());

        fs::remove_file(root.join(".evidence.lock")).unwrap();
        symlink(outside.join("target"), root.join("pins.json")).unwrap();
        let error = pin_evidence(&root, "run-20261114T100000Z-00000001", "audit", None, NOW)
            .expect_err("a symlinked pins.json must be refused");
        assert_unsafe_control_path(&error);
        assert_eq!(fs::read(outside.join("target")).unwrap(), b"");
    }

    #[test]
    fn prune_refuses_symlinked_tombstones_or_pending_cleanup_dir() {
        let root = Tmp::new();
        let id = "run-20261114T100000Z-00000009";
        let bundle = make_bundle(&root, id, NOW - 10_000, None);
        let outside = outside_with_canaries();
        let target_file = outside.join("tomb.jsonl");
        fs::write(&target_file, b"untouched\n").unwrap();
        symlink(&target_file, root.join("tombstones.jsonl")).unwrap();
        let options = PruneOptions {
            dry_run: false,
            keep_completed: Some(1),
            keep_failed: Some(1),
            max_age_secs: Some(1),
            ..PruneOptions::default()
        };
        let error = prune_evidence(&root, &options, NOW).unwrap_err();
        assert_unsafe_control_path(&error);
        assert_eq!(fs::read(&target_file).unwrap(), b"untouched\n");
        assert!(bundle.exists());

        fs::remove_file(root.join("tombstones.jsonl")).unwrap();
        symlink(&outside.path, root.join("pending-cleanup")).unwrap();
        let error = prune_evidence(&root, &options, NOW).unwrap_err();
        assert_unsafe_control_path(&error);
        assert_canaries_intact(&outside);
        assert!(bundle.exists());
    }

    // Lock: another holder blocks every mutation within the operator budget (daemon.busy) and
    // nothing is mutated.
    #[test]
    fn a_held_evidence_lock_makes_pin_and_prune_fail_busy_without_mutating() {
        let root = Tmp::new();
        let id = "run-20261114T100000Z-00000002";
        let bundle = make_bundle(&root, id, NOW - 100, None);
        let _held = stage_platform::store::lock_exclusive(&root.join(".evidence.lock")).unwrap();

        let started = Instant::now();
        let error = pin_evidence(&root, id, "audit", None, NOW).unwrap_err();
        assert_eq!(error.code, ErrorCode::DaemonBusy, "{error:?}");
        assert_eq!(
            error.details.get("reason").and_then(Value::as_str),
            Some("evidence_lock")
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the wait is bounded"
        );
        assert!(!root.join("pins.json").exists());

        let options = PruneOptions {
            dry_run: false,
            keep_completed: Some(1),
            keep_failed: Some(1),
            max_age_secs: Some(1),
            ..PruneOptions::default()
        };
        let error = prune_evidence(&root, &options, NOW + 10_000).unwrap_err();
        assert_eq!(error.code, ErrorCode::DaemonBusy, "{error:?}");
        assert!(bundle.exists(), "a busy prune removes nothing");
        assert!(!root.join("tombstones.jsonl").exists());
    }

    // Corpus #65: host_key never leaves in an export, checked on the UNCOMPRESSED entries.
    #[test]
    fn export_never_carries_the_host_key_in_any_entry_or_name() {
        let root = Tmp::new();
        let id = "run-20261220T100000Z-00000003";
        make_bundle(&root, id, 1_790_000_000, None);
        let out = root.join("export.stage-export.tar.gz");
        write_export_file(&root, id, &out, &ExportOptions::default(), &redactor(), 100).unwrap();
        let entries = read_tar_gz(&out).unwrap();
        assert!(!entries.is_empty());
        let mut saw_fingerprint = false;
        for (name, bytes) in &entries {
            assert!(!name.contains(HOST_KEY), "member name {name}");
            assert!(
                !String::from_utf8_lossy(bytes).contains(HOST_KEY),
                "{name} carries the host key"
            );
            if name == "bundle/fingerprint.json" {
                saw_fingerprint = true;
                let value: Value = serde_json::from_slice(bytes).unwrap();
                assert_eq!(
                    value["extensions"]["host_key"]["state"], "unprobed",
                    "an export has no host key"
                );
            }
        }
        assert!(saw_fingerprint, "fingerprint.json is part of the export");
    }

    fn blob_with(needle: &[u8], at: usize, len: usize) -> Vec<u8> {
        let mut blob = vec![0x41u8; len];
        blob[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        blob[at..at + needle.len()].copy_from_slice(needle);
        blob
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn utf16be(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    fn export_visual(blob: &[u8]) -> (Tmp, PathBuf, Result<Value, StageError>) {
        let root = Tmp::new();
        let id = "run-20261220T100000Z-00000004";
        make_bundle(&root, id, 1_790_000_000, Some(blob));
        let out = root.join("export.stage-export.tar.gz");
        let options = ExportOptions {
            include_visual: true,
            ..ExportOptions::default()
        };
        let result = write_export_file(&root, id, &out, &options, &redactor(), 100);
        (root, out, result)
    }

    fn assert_gate_failure(error: &StageError, class: &str, needle: &str) {
        assert_eq!(
            error.code,
            ErrorCode::HarnessEvidenceRedactionFailed,
            "{error:?}"
        );
        assert_eq!(
            error.details.get("reason").and_then(Value::as_str),
            Some("canary_detected")
        );
        assert_eq!(
            error.details.get("class").and_then(Value::as_str),
            Some(class)
        );
        let rendered = format!("{error:?}");
        assert!(
            !rendered.contains(needle),
            "the failure must never carry the needle"
        );
    }

    // Corpus #65, §5.3: binary visuals stream raw (no text redaction), so the gate is the only
    // thing between a literal identity and the archive.
    #[test]
    fn the_leak_gate_stops_identity_literals_in_raw_streams() {
        let cases: [(&str, &[u8], &str); 6] = [
            ("home_path", b"/tmp/local-home/secret", "/tmp/local-home"),
            ("account", b" local-user ", "local-user"),
            ("hostname", b"-build-host-01.", "build-host-01"),
            ("host_key", HOST_KEY.as_bytes(), HOST_KEY),
            ("account", b" LOCAL-USER ", "LOCAL-USER"),
            (
                "known_secret",
                b"cnry-known-secret-42",
                "cnry-known-secret-42",
            ),
        ];
        for (class, needle, shown) in cases {
            let (root, out, result) = export_visual(&blob_with(needle, 100, 4096));
            let error = result.expect_err(&format!("{class} must fail the gate"));
            assert_gate_failure(&error, class, shown);
            assert!(!out.exists(), "no archive is published on a leak");
            let leftovers: Vec<_> = fs::read_dir(&*root)
                .unwrap()
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
                .collect();
            assert!(leftovers.is_empty(), "no temp file is left behind");
        }
        // Negative assertion: word-bounded matching must not trip when surrounded by ASCII word bytes.
        let (_root, out, result) = export_visual(&blob_with(b"AAAAALOCAL-USERAAAAA", 100, 4096));
        result.expect("word-embedded LOCAL-USER must not trip the gate");
        assert!(out.exists());
    }

    #[test]
    fn the_leak_gate_sees_a_needle_split_across_the_read_chunk_boundary() {
        let needle = b"/tmp/local-home/x";
        let (_root, out, result) = export_visual(&blob_with(needle, 64 * 1024 - 5, 200_000));
        let error = result.expect_err("a straddling needle must fail the gate");
        assert_gate_failure(&error, "home_path", "/tmp/local-home");
        assert!(!out.exists());

        // Encoded literal (\uXXXX) straddling the 64 KiB boundary by more than raw UTF-8 length (15).
        let escaped = b"\\u002f\\u0074\\u006d\\u0070\\u002f\\u006c\\u006f\\u0063\\u0061\\u006c\\u002d\\u0068\\u006f\\u006d\\u0065";
        let (_root, out, result) = export_visual(&blob_with(escaped, 64 * 1024 - 45, 200_000));
        let error = result.expect_err("a straddling \\uXXXX needle must fail the gate");
        assert_gate_failure(&error, "home_path", "/tmp/local-home");
        assert!(!out.exists());

        // Word needle ending exactly at the 64 KiB boundary followed by delimiter -> MUST trip.
        let (_root, out, result) =
            export_visual(&blob_with(b" local-user ", 64 * 1024 - 11, 200_000));
        let error = result.expect_err("a word needle ending at chunk boundary + space must trip");
        assert_gate_failure(&error, "account", "local-user");
        assert!(!out.exists());

        // Word needle ending exactly at the 64 KiB boundary followed by ASCII word byte -> MUST NOT trip.
        let (_root, out, result) =
            export_visual(&blob_with(b" local-users", 64 * 1024 - 11, 200_000));
        result.expect("a word needle ending at chunk boundary + 's' must not trip");
        assert!(out.exists());

        // Word needle ending at EOF -> MUST trip.
        let at_eof = b" local-user";
        let (_root, out, result) = export_visual(&blob_with(at_eof, 4096 - at_eof.len(), 4096));
        let error = result.expect_err("a word needle at EOF must trip");
        assert_gate_failure(&error, "account", "local-user");
        assert!(!out.exists());
    }

    #[test]
    fn the_leak_gate_sees_utf16_and_percent_and_unicode_escaped_literals() {
        let encoded: [Vec<u8>; 7] = [
            utf16le("/tmp/local-home/x"),
            utf16be("/tmp/local-home/x"),
            b"%2Ftmp%2Flocal-home%2Fx".to_vec(),
            b"%2ftmp%2flocal-home%2fx".to_vec(),
            b"%2F%74%6D%70%2F%6C%6F%63%61%6C%2D%68%6F%6D%65".to_vec(),
            b"%2f%74%6d%70%2f%6c%6f%63%61%6c%2d%68%6f%6d%65".to_vec(),
            b"\\u002f\\u0074\\u006d\\u0070\\u002f\\u006c\\u006f\\u0063\\u0061\\u006c\\u002d\\u0068\\u006f\\u006d\\u0065"
                .to_vec(),
        ];
        for needle in encoded {
            let (_root, out, result) = export_visual(&blob_with(&needle, 300, 4096));
            let error = result.expect_err("an encoded literal must fail the gate");
            assert_gate_failure(&error, "home_path", "/tmp/local-home");
            assert!(!out.exists());
        }
    }

    // Corpus #64: member-name leak gate catches unredacted name; sanitizer handles account name.
    #[test]
    fn the_leak_gate_stops_host_key_in_tar_member_name_and_sanitizes_account_names() {
        let root = Tmp::new();
        let id = "run-20261220T100000Z-00000005";
        make_bundle_custom(
            &root,
            id,
            1_790_000_000,
            BundleCustom {
                visual: None,
                log_line: "plain log\n",
                artifact_rel: &format!("reports/report-{HOST_KEY}.txt"),
                artifact_bytes: b"clean body\n",
                host_key: Observation::observed(
                    String::from(HOST_KEY),
                    ObservationSource::HostProbe,
                    1_790_000_000,
                ),
            },
        );
        let out = root.join("member-leak.stage-export.tar.gz");
        let options = ExportOptions {
            include_artifacts: true,
            ..ExportOptions::default()
        };
        let error = write_export_file(&root, id, &out, &options, &redactor(), 100)
            .expect_err("host_key in tar member name must fail the gate");
        assert_gate_failure(&error, "host_key", HOST_KEY);
        assert_eq!(
            error.details.get("entry").and_then(Value::as_str),
            Some("<member-name>")
        );
        assert!(!out.exists());

        let root2 = Tmp::new();
        let id2 = "run-20261220T100000Z-00000006";
        make_bundle_custom(
            &root2,
            id2,
            1_790_000_000,
            BundleCustom {
                visual: None,
                log_line: "plain log\n",
                artifact_rel: "reports/report-local-user.txt",
                artifact_bytes: b"clean body\n",
                host_key: Observation::observed(
                    String::from(HOST_KEY),
                    ObservationSource::HostProbe,
                    1_790_000_000,
                ),
            },
        );
        let out2 = root2.join("sanitized.stage-export.tar.gz");
        write_export_file(&root2, id2, &out2, &options, &redactor(), 100).unwrap();
        let entries = read_tar_gz(&out2).unwrap();
        assert!(entries.iter().all(|(name, _)| !name.contains("local-user")));
    }

    #[test]
    fn export_scrubs_host_key_from_non_fingerprint_text_entries() {
        let root = Tmp::new();
        let id = "run-20261220T100000Z-00000007";
        let log = format!("host_id={HOST_KEY}\n");
        let art = format!("artifact saw {HOST_KEY}\n");
        make_bundle_custom(
            &root,
            id,
            1_790_000_000,
            BundleCustom {
                visual: None,
                log_line: &log,
                artifact_rel: "reports/out.txt",
                artifact_bytes: art.as_bytes(),
                host_key: Observation::observed(
                    String::from(HOST_KEY),
                    ObservationSource::HostProbe,
                    1_790_000_000,
                ),
            },
        );
        let out = root.join("scrubbed.stage-export.tar.gz");
        let options = ExportOptions {
            include_logs: true,
            include_artifacts: true,
            ..ExportOptions::default()
        };
        write_export_file(&root, id, &out, &options, &redactor(), 100).unwrap();
        let entries = read_tar_gz(&out).unwrap();
        for (name, bytes) in &entries {
            assert!(
                !String::from_utf8_lossy(bytes).contains(HOST_KEY),
                "{name} leaked host_key"
            );
        }
        let log_entry = entries
            .iter()
            .find(|(name, _)| name.ends_with("smoke.stdout.log"))
            .expect("log entry present");
        assert!(String::from_utf8_lossy(&log_entry.1).contains("host_id=<REDACTED>"));
        let art_entry = entries
            .iter()
            .find(|(name, _)| name.ends_with("_out.txt"))
            .expect("artifact entry present");
        assert!(String::from_utf8_lossy(&art_entry.1).contains("artifact saw <REDACTED>"));
    }

    fn incompressible_blob(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut blob = Vec::with_capacity(len);
        blob.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        while blob.len() < len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let byte = (state >> 56) as u8;
            // Keep bytes outside ASCII printable delimiters/alpha so random data cannot accidentally
            // match our ASCII identity needles (or percent/unicode escapes).
            blob.push(byte | 0x80);
        }
        blob
    }

    #[test]
    fn leak_gate_handles_incompressible_short_writes_without_corrupting_carry() {
        // Incompressible >64 KiB payload forces flate2::GzEncoder::write to return short writes
        // (< 64 KiB); the gate must not re-push unwritten tail bytes into the scanner carry.
        let needle = b"/tmp/local-home/x";
        let mut leaking = incompressible_blob(160_000, 0x1234_5678_9abc_def0);
        let at = 64 * 1024 - 5;
        leaking[at..at + needle.len()].copy_from_slice(needle);
        let (_root, out, result) = export_visual(&leaking);
        let error = result.expect_err("straddling needle in incompressible stream must fail gate");
        assert_gate_failure(&error, "home_path", "/tmp/local-home");
        assert!(!out.exists());

        // Clean >128 KiB incompressible payload must pass with zero false positives.
        let clean = incompressible_blob(160_000, 0xfedc_ba98_7654_3210);
        let (_root, out, result) = export_visual(&clean);
        result.expect("clean incompressible stream must pass the gate");
        assert!(out.exists());
    }

    #[test]
    fn export_rejects_malformed_empty_or_whitespace_host_key() {
        for bad_value in [
            serde_json::json!({"state": "observed", "value": "", "source": "host_probe", "observed_at_unix": 1}),
            serde_json::json!({"state": "observed", "value": "   ", "source": "host_probe", "observed_at_unix": 1}),
            serde_json::json!({"state": "observed", "value": 123, "source": "host_probe", "observed_at_unix": 1}),
            serde_json::json!({"state": "unprobed", "value": "unexpected"}),
            serde_json::json!({"state": "unknown_state"}),
        ] {
            let root = Tmp::new();
            let id = "run-20261220T100000Z-00000008";
            let bundle = make_bundle(&root, id, 1_790_000_000, None);
            let fp_path = bundle.join("fingerprint.json");
            let mut fp: Value = serde_json::from_slice(&fs::read(&fp_path).unwrap()).unwrap();
            fp["extensions"]["host_key"] = bad_value.clone();
            let updated = serde_json::to_vec_pretty(&fp).unwrap();
            make_writable(&bundle);
            fs::write(&fp_path, &updated).unwrap();
            let integrity_path = bundle.join("integrity.json");
            let mut integrity: Value =
                serde_json::from_slice(&fs::read(&integrity_path).unwrap()).unwrap();
            if let Some(files) = integrity["files"].as_array_mut() {
                for entry in files {
                    if entry["path"] == "fingerprint.json" {
                        entry["bytes"] = serde_json::json!(updated.len());
                        entry["sha256"] =
                            serde_json::json!(stage_core::evidence_v2::sha256_hex(&updated));
                    }
                }
            }
            fs::write(
                &integrity_path,
                serde_json::to_vec_pretty(&integrity).unwrap(),
            )
            .unwrap();
            let out = root.join("bad-hk.stage-export.tar.gz");
            let error =
                write_export_file(&root, id, &out, &ExportOptions::default(), &redactor(), 100)
                    .expect_err(&format!("bad host_key {bad_value} must be rejected"));
            assert_eq!(
                error.code,
                ErrorCode::HarnessEvidenceSchemaInvalid,
                "{error:?}"
            );
            assert!(!out.exists());
        }
    }

    #[test]
    fn byte_level_find_leak_handles_high_bytes_and_chunk_boundaries() {
        let r = redactor();
        assert_eq!(
            r.find_leak(b"\xc3\xa9local-user\xc3\xa9"),
            Some(LeakClass::Account)
        );
        assert_eq!(r.find_leak(b"AAAAALOCAL-USERAAAAA"), None);
        assert_eq!(r.find_leak(b"LOCAL-USER"), Some(LeakClass::Account));
        assert_eq!(
            r.find_leak(&utf16be("/tmp/local-home")),
            Some(LeakClass::HomePath)
        );
        assert_eq!(
            r.find_leak_with_extra(HOST_KEY.as_bytes(), &[(LeakClass::HostKey, HOST_KEY)]),
            Some(LeakClass::HostKey)
        );
        let mut scanner = LeakScanner::new(&r, &[(LeakClass::HostKey, HOST_KEY)]);
        assert!(scanner.carry_len() >= 89);
        assert_eq!(scanner.push(b"prefix local-user"), None);
        assert_eq!(scanner.push(b" "), Some(LeakClass::Account));
        scanner.reset();
        assert_eq!(scanner.push(b"prefix local-user"), None);
        assert_eq!(scanner.push(b"s"), None);
        assert_eq!(scanner.finish(), None);
        scanner.reset();
        assert_eq!(scanner.push(b"prefix local-user"), None);
        assert_eq!(scanner.finish(), Some(LeakClass::Account));
    }

    // Corpus #37-#38: concurrent pin/prune and concurrent prune/prune serialize under the lock.
    #[test]
    fn concurrent_pin_and_prune_never_corrupts_or_deletes_pinned_bundle() {
        let root = Tmp::new();
        let target_id = "run-20261114T100000Z-00000010";
        let target_bundle = make_bundle(&root, target_id, NOW - 10_000, None);
        for i in 11..16 {
            let id = format!("run-20261114T100000Z-000000{i:02}");
            make_bundle(&root, &id, NOW - 10_000, None);
        }
        // Pin first inside concurrent contention: two threads racing pin/unpin and prune.
        let r1 = root.path.clone();
        let r2 = root.path.clone();
        let t_pin = std::thread::spawn(move || {
            let res = pin_evidence(&r1, target_id, "keep-me", None, NOW);
            match res {
                Ok(_) => true,
                Err(error) => {
                    assert!(
                        matches!(
                            error.code,
                            ErrorCode::DaemonBusy | ErrorCode::ConfigBundleMissing
                        ),
                        "{error:?}"
                    );
                    false
                }
            }
        });
        let t_prune = std::thread::spawn(move || {
            let options = PruneOptions {
                dry_run: false,
                keep_completed: Some(1),
                keep_failed: Some(1),
                max_age_secs: Some(1),
                ..PruneOptions::default()
            };
            let res = prune_evidence(&r2, &options, NOW);
            if let Err(error) = res {
                assert_eq!(error.code, ErrorCode::DaemonBusy, "{error:?}");
            }
        });
        let pinned = t_pin.join().unwrap();
        t_prune.join().unwrap();
        if pinned {
            assert!(
                target_bundle.exists(),
                "a bundle whose pin succeeded must not be deleted by concurrent prune"
            );
            unpin_evidence(&root, target_id).unwrap();
        }
        // Now two concurrent prunes on the remaining expired bundles.
        let r3 = root.path.clone();
        let r4 = root.path.clone();
        let run_prune = |p: PathBuf| {
            std::thread::spawn(move || {
                let options = PruneOptions {
                    dry_run: false,
                    keep_completed: Some(1),
                    keep_failed: Some(1),
                    max_age_secs: Some(1),
                    ..PruneOptions::default()
                };
                if let Err(error) = prune_evidence(&p, &options, NOW) {
                    assert_eq!(error.code, ErrorCode::DaemonBusy, "{error:?}");
                }
            })
        };
        let p1 = run_prune(r3);
        let p2 = run_prune(r4);
        p1.join().unwrap();
        p2.join().unwrap();
        if root.join("tombstones.jsonl").exists() {
            let text = fs::read_to_string(root.join("tombstones.jsonl")).unwrap();
            for line in text.lines() {
                if !line.trim().is_empty() {
                    let parsed: Value = serde_json::from_str(line)
                        .expect("every tombstone line must be valid JSON");
                    assert!(parsed.is_object());
                }
            }
        }
    }

    #[test]
    fn concurrent_trash_cleanup_never_fails_with_not_found() {
        let root = Tmp::new();
        for round in 0..8 {
            let trash = root.join(".trash");
            make_dir(&trash);
            for i in 0..16 {
                let dir = trash.join(format!("run-round{round}-item{i}"));
                let nested = dir.join("a/b/c");
                make_dir(&nested);
                for f in 0..4 {
                    let file = nested.join(format!("f{f}.txt"));
                    fs::write(&file, b"trash").unwrap();
                    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
                }
                fs::set_permissions(&nested, fs::Permissions::from_mode(0o500)).unwrap();
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
            }
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
            let mut handles = Vec::new();
            for _ in 0..4 {
                let r = root.path.clone();
                let b = std::sync::Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    match safe_user_scope_fixes(&r, NOW) {
                        Ok(_) => {}
                        Err(error) => assert_eq!(
                            error.code,
                            ErrorCode::DaemonBusy,
                            "concurrent trash cleanup must never fail with I/O error: {error:?}"
                        ),
                    }
                }));
            }
            for handle in handles {
                handle.join().unwrap();
            }
        }
    }

    #[test]
    fn a_clean_visual_export_and_the_default_export_still_pass_the_gate() {
        let (root, out, result) = export_visual(&blob_with(b"harmless", 100, 4096));
        result.expect("a clean export passes");
        assert!(out.exists());
        let entries = read_tar_gz(&out).unwrap();
        assert!(entries
            .iter()
            .any(|(name, _)| name.starts_with("bundle/screenshots/")));
        let out2 = root.join("default.stage-export.tar.gz");
        write_export_file(
            &root,
            "run-20261220T100000Z-00000004",
            &out2,
            &ExportOptions::default(),
            &redactor(),
            100,
        )
        .unwrap();
        assert!(out2.exists());
    }
}
