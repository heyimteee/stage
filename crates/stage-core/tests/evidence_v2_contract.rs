#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap fixture setup and recovery checks"
    )
)]

use serde_json::Value;
use stage_core::error::{
    CleanupReport, CleanupStep, EvidenceRef, PartialState, Phase, ResidualState, RunContext,
    StageError,
};
use stage_core::evidence_v2::{
    format_run_id, format_timestamp, list_bundles, recover_staging, verify_bundle, ArtifactPrivacy,
    BundleWriter, CaptureDecision, CaptureStatus, CleanupRecord, EventCategoryV2,
    EvidenceFingerprint, FingerprintExtensions, IntegrityEntry, OsFingerprint, Provenance,
    RunEvent, RunRecord, RunResult, RunSummary, Selection, TestResult, TestStatus, Verdict,
    EVIDENCE_SCHEMA_VERSION,
};
use stage_core::mode::{
    BuiltinModeContract, EnvironmentMetadata, HostFacts, ModeContract, ModeFacts, ModeId,
    SipPosture,
};
use stage_core::observe::{Observation, ObservationSource};
use stage_core::redact::Redactor;
use std::fs;
use std::path::{Path, PathBuf};

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

fn ensure_test_dir(path: &Path) -> Result<(), StageError> {
    fs::create_dir_all(path).map_err(|error| {
        StageError::new(
            stage_core::error::ErrorCode::HostEvidenceWriteFailed,
            Phase::Report,
            format!("create test directory: {error}"),
        )
    })
}

fn create_writer(root: &Path, run_id: &str, mode: ModeId, run: &RunRecord) -> BundleWriter {
    create_writer_with(
        root,
        run_id,
        mode,
        run,
        &Redactor::for_single_user("local-user", "/tmp/local-home").unwrap(),
    )
}

fn create_writer_with(
    root: &Path,
    run_id: &str,
    mode: ModeId,
    run: &RunRecord,
    redactor: &Redactor,
) -> BundleWriter {
    let staging = root.join("staging").join(run_id);
    for dir in [
        staging.clone(),
        staging.join("artifacts"),
        staging.join("screenshots"),
        staging.join("logs"),
        staging.join("logs/tests"),
        root.join("runs").join(mode.as_str()),
    ] {
        fs::create_dir_all(&dir).unwrap();
    }
    BundleWriter::create(root, run_id, mode, run, redactor).unwrap()
}

fn make_writable_tree(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
        let _ignored = fs::set_permissions(path, fs::Permissions::from_mode(mode));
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
    make_writable_tree(root);
    let _ignored = fs::remove_dir_all(root);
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

fn run_record(run_id: &str, created_unix: u64) -> RunRecord {
    RunRecord::new(
        run_id,
        "demo",
        "smoke",
        ModeId::Twin,
        created_unix,
        Selection {
            all: false,
            tests: vec![String::from("smoke")],
            plan_hash: Some(String::from("sha256:plan")),
            lockfile_sha256: None,
            profile: Some(String::from("default")),
        },
    )
}

fn provenance(run_id: &str) -> Provenance {
    Provenance::new(
        run_id,
        "0.1.0",
        "sha256:manifest",
        Some(String::from("sha256:plan")),
        Some(String::from("default")),
    )
}

fn fingerprint(run_id: &str) -> EvidenceFingerprint {
    EvidenceFingerprint::new(
        metadata(run_id),
        FingerprintExtensions {
            backend: stage_core::evidence_v2::BackendIdentity {
                kind: String::from("fake"),
                version: Some(String::from("test")),
            },
            os: Observation::observed(
                OsFingerprint {
                    name: Some(String::from("linux-fake")),
                    version: Some(String::from("test")),
                    build: Some(String::from("fake")),
                    arch: Some(String::from("x86_64")),
                },
                ObservationSource::HostProbe,
                1_790_000_000,
            ),
            display_identity: Value::String(String::from("virtual-display")),
            host_key: Observation::observed(
                String::from("fake-host-key"),
                ObservationSource::HostProbe,
                1_790_000_000,
            ),
            sip: Observation::observed(
                SipPosture::Full,
                ObservationSource::HostProbe,
                1_790_000_000,
            ),
        },
    )
}

fn verdict_pass(run: &RunRecord) -> Verdict {
    let attempt = stage_core::evidence_v2::AttemptRecord {
        attempt: 1,
        status: TestStatus::Pass,
        exit_code: Some(0),
        signal: None,
        duration_ms: 12,
        timed_out: false,
        cancelled: false,
        artifact_ids: Vec::new(),
        errors: Vec::new(),
        log_refs: Vec::new(),
    };
    let test = TestResult {
        test_id: String::from("smoke"),
        name: String::from("smoke"),
        adapter: String::from("shell"),
        status: TestStatus::Pass,
        exit_code: Some(0),
        signal: None,
        started_at: format_timestamp(1_790_000_000),
        ended_at: format_timestamp(1_790_000_001),
        duration_ms: 12,
        requirements: Vec::new(),
        capability_results: Vec::new(),
        attempts: vec![attempt],
        flake: false,
        passed_after_retry: false,
        measurement_ids: Vec::new(),
        artifact_ids: Vec::new(),
        log_refs: Vec::new(),
        skipped_reason: None,
    };
    let cleanup = CleanupReport::clean(
        vec![CleanupStep::ok("stop_jobs"), CleanupStep::ok("logout")],
        ResidualState::clean(),
    );
    Verdict::new(
        run,
        RunResult::Pass,
        metadata(&run.run_id),
        cleanup,
        PartialState::none(),
    )
    .with_tests(vec![test])
}

fn seal_basic(root: &Path, run_id: &str, created_unix: u64) -> PathBuf {
    let run = run_record(run_id, created_unix);
    let writer = create_writer(root, run_id, ModeId::Twin, &run);
    let mut event = RunEvent::new(
        run_id,
        "demo",
        ModeId::Twin,
        created_unix,
        "run.started",
        EventCategoryV2::Run,
        "run started",
    );
    writer.append_event(&mut event).unwrap();
    let sealed = writer
        .seal(
            &run,
            &verdict_pass(&run),
            &provenance(run_id),
            &fingerprint(run_id),
            &CleanupRecord::new(run_id, run_cleanup()),
        )
        .unwrap();
    sealed.path
}

fn run_cleanup() -> CleanupReport {
    CleanupReport::clean(vec![CleanupStep::ok("logout")], ResidualState::clean())
}

#[test]
fn configured_redactor_scrubs_event_provenance_and_run_correlation_at_writer_boundary() {
    let root = temp_root("configured-redactor");
    let run_id = "run-20261220T153010Z-a1b2c3d4";
    let secret = String::from("zebra-quartz-7788");
    let raw_correlation = String::from("corr-fixture-account-zebra-quartz-7788");
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
        .unwrap()
        .with_accounts(
            vec![format!("/{}/{}", "Users", "fixture-account")],
            vec![String::from("fixture-account")],
        )
        .with_known_secrets(std::slice::from_ref(&secret));
    let mut run = run_record(run_id, 1_790_000_010);
    run.correlation_id = Some(raw_correlation.clone());
    let writer = create_writer_with(&root, run_id, ModeId::Twin, &run, &redactor);
    let mut event = RunEvent::new(
        run_id,
        "demo",
        ModeId::Twin,
        1_790_000_010,
        "run.started",
        EventCategoryV2::Run,
        "run started",
    );
    event.correlation_id = Some(raw_correlation.clone());
    writer.append_event(&mut event).unwrap();
    writer
        .write_text(
            "logs/tests/smoke.stdout.log",
            &format!("corr={raw_correlation} token={secret}\n"),
        )
        .unwrap();
    let mut provenance = provenance(run_id);
    provenance.invocation.correlation_id = Some(raw_correlation.clone());
    writer.write_provenance(&provenance).unwrap();
    let sealed = writer
        .seal(
            &run,
            &verdict_pass(&run),
            &provenance,
            &fingerprint(run_id),
            &CleanupRecord::new(run_id, run_cleanup()),
        )
        .unwrap();
    let expected = "corr-<USER>-<REDACTED>";
    let events = fs::read_to_string(sealed.path.join("events.ndjson")).unwrap();
    for line in events.lines() {
        let value: Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["correlation_id"], expected);
        assert!(!line.contains("fixture-account"));
        assert!(!line.contains(&secret));
    }
    let provenance_json: Value =
        serde_json::from_str(&fs::read_to_string(sealed.path.join("provenance.json")).unwrap())
            .unwrap();
    assert_eq!(provenance_json["invocation"]["correlation_id"], expected);
    let run_json: Value =
        serde_json::from_str(&fs::read_to_string(sealed.path.join("run.json")).unwrap()).unwrap();
    assert_eq!(run_json["correlation_id"], expected);
    let log = fs::read_to_string(sealed.path.join("logs/tests/smoke.stdout.log")).unwrap();
    assert!(!log.contains("fixture-account"));
    assert!(!log.contains(&secret));
    assert!(log.contains(expected));
    assert_eq!(verify_bundle(&sealed.path).unwrap().result, RunResult::Pass);
    cleanup(&root);
}

#[test]
fn run_ids_and_timestamps_follow_contract_format() {
    assert_eq!(format_timestamp(0), "1970-01-01T00:00:00Z");
    let run_id = format_run_id(1_797_780_600, "a1b2c3d4");
    assert_eq!(run_id, "run-20261220T153000Z-a1b2c3d4");
    assert!(run_id.len() <= 64);
    let generated = format_run_id(1_797_780_600, "not-hex!");
    assert!(generated.starts_with("run-20261220T153000Z-"));
    assert_eq!(generated.len(), "run-20261220T153000Z-".len() + 8);
    assert!(generated["run-20261220T153000Z-".len()..]
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
}

#[test]
fn sealing_writes_complete_atomic_immutable_integrity_verified_bundle() {
    let root = temp_root("seal");
    let run_id = "run-20261220T153000Z-a1b2c3d4";
    let run = run_record(run_id, 1_790_000_000);
    let writer = create_writer(&root, run_id, ModeId::Twin, &run);
    assert!(root.join("staging").join(run_id).is_dir());
    writer
        .write_text("logs/tests/smoke.stdout.log", "hello\n")
        .unwrap();
    let artifact = writer
        .add_artifact(
            Some("smoke"),
            Some(1),
            Some("reports/out.txt"),
            "out.txt",
            "text/plain",
            ArtifactPrivacy::Public,
            b"artifact body\n",
            stage_core::evidence_v2::ArtifactWriteOptions::default(),
        )
        .unwrap();
    assert_eq!(artifact.artifact_id, "a-001");
    writer
        .add_capture(CaptureDecision {
            selector: String::from("screenshot"),
            test_id: Some(String::from("smoke")),
            attempt: Some(1),
            status: CaptureStatus::Captured,
            artifact_id: Some(String::from("a-002")),
            path: Some(String::from("screenshots/a-002.png")),
            reason: None,
            remediation: None,
        })
        .unwrap();
    let mut ev1 = RunEvent::new(
        run_id,
        "demo",
        ModeId::Twin,
        1_790_000_000,
        "run.started",
        EventCategoryV2::Run,
        "run started",
    );
    writer.append_event(&mut ev1).unwrap();
    assert_eq!(ev1.run_seq, 1);
    let mut ev2 = RunEvent::new(
        run_id,
        "demo",
        ModeId::Twin,
        1_790_000_001,
        "test.finished",
        EventCategoryV2::Run,
        "test finished",
    )
    .with_test("smoke")
    .with_ok(false)
    .with_data(serde_json::json!({"status": "pass"}));
    writer.append_event(&mut ev2).unwrap();
    assert_eq!(ev2.run_seq, 2);

    let sealed = writer
        .seal(
            &run,
            &verdict_pass(&run),
            &provenance(run_id),
            &fingerprint(run_id),
            &CleanupRecord::new(run_id, run_cleanup()),
        )
        .unwrap();
    assert_eq!(sealed.path, root.join("runs/twin").join(run_id));
    assert!(!root.join("staging").join(run_id).exists());
    assert!(!sealed.path.join(".mode").exists());
    for file in [
        "run.json",
        "verdict.json",
        "provenance.json",
        "fingerprint.json",
        "events.ndjson",
        "cleanup.json",
        "capture.json",
        "artifacts/manifest.json",
        "logs/tests/smoke.stdout.log",
        "integrity.json",
    ] {
        assert!(sealed.path.join(file).is_file(), "missing {file}");
    }
    let run_json: Value =
        serde_json::from_str(&fs::read_to_string(sealed.path.join("run.json")).unwrap()).unwrap();
    assert_eq!(run_json["schema_version"], 2);
    assert_eq!(run_json["kind"], "run");
    assert_eq!(run_json["state"], "completed");
    assert_eq!(run_json["files"]["integrity"], "integrity.json");
    let verdict: Value =
        serde_json::from_str(&fs::read_to_string(sealed.path.join("verdict.json")).unwrap())
            .unwrap();
    assert_eq!(verdict["schema_version"], 2);
    assert_eq!(verdict["kind"], "run_verdict");
    assert_eq!(verdict["result"], "pass");
    assert_eq!(verdict["cleanup"]["status"], "clean");
    assert_eq!(verdict["summary"]["total"], 1);
    assert_eq!(verdict["summary"]["passed"], 1);
    let integrity: Value =
        serde_json::from_str(&fs::read_to_string(sealed.path.join("integrity.json")).unwrap())
            .unwrap();
    assert_eq!(integrity["schema_version"], EVIDENCE_SCHEMA_VERSION);
    assert_eq!(integrity["algorithm"], "sha256");
    assert_eq!(integrity["signature"], Value::Null);
    let entries = integrity["files"].as_array().unwrap();
    let paths: Vec<&str> = entries
        .iter()
        .map(|entry| entry["path"].as_str().unwrap())
        .collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted);
    assert!(!paths.contains(&"integrity.json"));
    assert!(paths.contains(&"verdict.json"));
    for entry in entries {
        let path = sealed.path.join(entry["path"].as_str().unwrap());
        assert!(path.is_file(), "manifest references missing file");
        assert!(entry["sha256"].as_str().unwrap().len() == 64);
    }

    let verified = verify_bundle(&sealed.path).unwrap();
    assert_eq!(verified.run_id, run_id);
    assert_eq!(verified.mode, ModeId::Twin);
    assert_eq!(verified.result, RunResult::Pass);
    assert_eq!(verified.verdict.summary.passed, 1);
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(sealed.path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["artifacts"][0]["artifact_id"], "a-001");
    assert_eq!(manifest["artifacts"][0]["source_path"], "reports/out.txt");
    assert_eq!(
        fs::read(sealed.path.join("artifacts/a-001_out.txt")).unwrap(),
        b"artifact body\n"
    );
    let capture: Value =
        serde_json::from_str(&fs::read_to_string(sealed.path.join("capture.json")).unwrap())
            .unwrap();
    assert_eq!(capture["decisions"][0]["selector"], "screenshot");
    assert_eq!(capture["decisions"][0]["status"], "captured");
    let events = fs::read_to_string(sealed.path.join("events.ndjson")).unwrap();
    let seqs: Vec<u64> = events
        .lines()
        .map(|line| {
            let value: Value = serde_json::from_str(line).unwrap();
            value["run_seq"].as_u64().unwrap()
        })
        .collect();
    assert_eq!(seqs, vec![1, 2]);

    let items = list_bundles(&root).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].run_id, run_id);
    assert_eq!(items[0].result, Some(RunResult::Pass));
    assert!(!items[0].verified);
    assert_eq!(items[0].integrity, "not_checked");
    cleanup(&root);
}

#[test]
fn tamper_missing_extra_symlink_and_schema_corruption_are_rejected() {
    let root = temp_root("tamper");
    let run_id = "run-20261220T153001Z-b1b2c3d4";
    let path = seal_basic(&root, run_id, 1_790_000_001);
    assert!(verify_bundle(&path).is_ok());

    let verdict_path = path.join("verdict.json");
    let mut mode = fs::metadata(&verdict_path).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        mode.set_mode(0o644);
    }
    #[cfg(not(unix))]
    {
        mode.set_readonly(false);
    }
    fs::set_permissions(&verdict_path, mode).unwrap();
    let original = fs::read(&verdict_path).unwrap();
    let mut tampered = original.clone();
    let index = tampered.len() / 2;
    tampered[index] = if tampered[index] == b' ' { b'\t' } else { b' ' };
    fs::write(&verdict_path, &tampered).unwrap();
    let error = verify_bundle(&path).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed
    );
    fs::write(&verdict_path, &original).unwrap();
    assert!(verify_bundle(&path).is_ok());

    make_writable_tree(&path);
    fs::write(path.join("extra.txt"), "unexpected").unwrap();
    let error = verify_bundle(&path).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed
    );
    fs::remove_file(path.join("extra.txt")).unwrap();
    assert!(verify_bundle(&path).is_ok());

    fs::remove_file(path.join("events.ndjson")).unwrap();
    let error = verify_bundle(&path).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed
    );
    assert!(error.details["path"]
        .as_str()
        .unwrap_or_default()
        .contains("events.ndjson"));
    cleanup(&root);

    let root = temp_root("schema");
    let run_id = "run-20261220T153002Z-c1b2c3d4";
    let run = run_record(run_id, 1_790_000_002);
    let writer = create_writer(&root, run_id, ModeId::Twin, &run);
    let mut verdict = verdict_pass(&run);
    verdict.schema_version = 3;
    let sealed = writer
        .seal(
            &run,
            &verdict,
            &provenance(run_id),
            &fingerprint(run_id),
            &CleanupRecord::new(run_id, run_cleanup()),
        )
        .unwrap();
    let error = verify_bundle(&sealed.path).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HarnessEvidenceSchemaInvalid
    );
    cleanup(&root);
}

#[test]
fn staging_is_never_listed_and_stale_or_corrupt_staging_recovers_as_incomplete() {
    let root = temp_root("staging");
    let run_id = "run-20261220T153003Z-d1b2c3d4";
    let run = run_record(run_id, 1_790_000_003);
    let writer = create_writer(&root, run_id, ModeId::Twin, &run);
    writer
        .write_text("logs/partial.log", "partial output\n")
        .unwrap();
    // Simulate a crash: writer is dropped without sealing.
    drop(writer);
    assert!(root.join("staging").join(run_id).is_dir());
    assert!(list_bundles(&root).unwrap().is_empty());
    assert!(!root.join("runs/twin").join(run_id).exists());

    let fresh = recover_staging(&root, 1_790_000_003 + 10, 600, &ensure_test_dir).unwrap();
    assert!(fresh.is_empty());
    assert!(root.join("staging").join(run_id).is_dir());

    let recovered = recover_staging(&root, 1_790_000_003 + 601, 600, &ensure_test_dir).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].run_id, run_id);
    assert_eq!(recovered[0].mode, ModeId::Twin);
    assert!(!root.join("staging").join(run_id).exists());
    assert!(recovered[0].path.join("logs/partial.log").is_file());
    let verified = verify_bundle(&recovered[0].path).unwrap();
    assert_eq!(verified.result, RunResult::Incomplete);
    assert_eq!(verified.verdict.result, RunResult::Incomplete);
    assert!(verified.verdict.partial_state.present);
    assert!(!verified.verdict.partial_state.safe_to_retry);
    assert!(verified.verdict.recovery.is_some());
    assert_eq!(
        verified.verdict.errors[0].code,
        stage_core::error::ErrorCode::DaemonStateStale
    );
    assert_eq!(verified.verdict.summary.total, 0);
    let listed = list_bundles(&root).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].result, Some(RunResult::Incomplete));
    assert!(!listed[0].verified);
    assert_eq!(listed[0].integrity, "not_checked");
    cleanup(&root);

    let root = temp_root("corrupt-staging");
    let corrupt_id = "run-20261220T153004Z-e1b2c3d4";
    let staging = root.join("staging").join(corrupt_id);
    fs::create_dir_all(staging.join("logs")).unwrap();
    fs::write(staging.join(".mode"), "twin\n").unwrap();
    fs::write(
        staging.join("run.json"),
        "{\"schema_version\":2,\"kind\":\"run\"",
    )
    .unwrap();
    fs::write(staging.join("logs/partial.log"), "kept\n").unwrap();
    assert!(list_bundles(&root).unwrap().is_empty());
    let recovered = recover_staging(&root, u64::MAX / 2, 0, &ensure_test_dir).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].run_id, corrupt_id);
    let verified = verify_bundle(&recovered[0].path).unwrap();
    assert_eq!(verified.result, RunResult::Incomplete);
    assert!(recovered[0].path.join("logs/partial.log").is_file());

    // A truncated/corrupt sealed bundle is never listed as complete.
    let listed = list_bundles(&root).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].verified);
    assert_eq!(listed[0].integrity, "not_checked");
    cleanup(&root);
}

#[test]
fn verify_bundle_caches_verified_metadata_and_invalidates_on_tamper() {
    let root = temp_root("verify-cache");
    let run_id = "run-20261220T153004Z-c1a2b3c4";
    let path = seal_basic(&root, run_id, 1_790_000_004);
    let first = verify_bundle(&path).unwrap();
    let second = verify_bundle(&path).unwrap();
    assert_eq!(first.run_id, second.run_id);
    assert_eq!(first.verdict.result, second.verdict.result);

    let verdict = path.join("verdict.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&verdict, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let original = fs::read(&verdict).unwrap();
    let mut tampered = original.clone();
    let index = tampered
        .windows(4)
        .position(|window| window == b"pass")
        .unwrap_or(tampered.len() / 2);
    tampered[index] = if tampered[index] == b'p' { b'q' } else { b'p' };
    fs::write(&verdict, &tampered).unwrap();
    let error = verify_bundle(&path).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed,
        "{error:?}"
    );
    fs::write(&verdict, &original).unwrap();
    let restored = verify_bundle(&path).unwrap();
    assert_eq!(restored.run_id, run_id);
    cleanup(&root);
}

#[test]
fn corrupt_sealed_bundle_lists_as_unverified_and_incomplete_result_is_never_pass() {
    let root = temp_root("corrupt-sealed");
    let run_id = "run-20261220T153005Z-f1b2c3d4";
    let path = seal_basic(&root, run_id, 1_790_000_005);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path.join("verdict.json"), fs::Permissions::from_mode(0o644)).unwrap();
    }
    fs::write(path.join("verdict.json"), "{").unwrap();
    let listed = list_bundles(&root).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].verified);
    assert!(listed[0].result.is_none());
    let verified = verify_bundle(&path).unwrap_err();
    assert_eq!(
        verified.code,
        stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed
    );
    cleanup(&root);
}

#[test]
fn run_summary_and_evidence_refs_are_deterministic_and_serializable() {
    let summary = RunSummary::from_tests(&[]);
    assert_eq!(summary.total, 0);
    assert_eq!(summary.passed, 0);
    let evidence = EvidenceRef {
        bundle_id: Some(String::from("run-20261220T153000Z-a1b2c3d4")),
        redacted: true,
    };
    assert_eq!(serde_json::to_value(&evidence).unwrap()["redacted"], true);
    let integrity_entry = IntegrityEntry {
        path: String::from("verdict.json"),
        bytes: 3,
        sha256: String::from("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    };
    assert_eq!(
        serde_json::to_value(&integrity_entry).unwrap()["path"],
        "verdict.json"
    );
    let error = StageError::new(
        stage_core::error::ErrorCode::TestSetupFailed,
        Phase::Execute,
        "setup failed",
    );
    assert_eq!(error.code.as_str(), "test.setup_failed");
    assert_eq!(RunResult::NotRun.exit_code(), 2);
}

#[test]
fn sealed_bundle_tree_is_private_read_only_and_verify_flags_added_files() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let root = temp_root("immutable");
    let run_id = "run-20261220T153006Z-a1b2c3d4";
    let run = run_record(run_id, 1_790_000_006);
    let writer = create_writer(&root, run_id, ModeId::Twin, &run);
    writer
        .write_text("logs/tests/smoke.stdout.log", "bounded log\n")
        .unwrap();
    let sealed = writer
        .seal(
            &run,
            &verdict_pass(&run),
            &provenance(run_id),
            &fingerprint(run_id),
            &CleanupRecord::new(run_id, run_cleanup()),
        )
        .unwrap();
    let mut checked = 0;
    let mut stack = vec![sealed.path.clone()];
    while let Some(dir) = stack.pop() {
        let metadata = fs::symlink_metadata(&dir).unwrap();
        let mode = metadata.permissions().mode();
        assert_eq!(
            mode & 0o222,
            0,
            "writable sealed path {} ({mode:o})",
            dir.display()
        );
        assert_eq!(
            mode & 0o077,
            0,
            "non-private sealed path {} ({mode:o})",
            dir.display()
        );
        checked += 1;
        if metadata.is_dir() {
            for entry in fs::read_dir(&dir).unwrap() {
                stack.push(entry.unwrap().path());
            }
        }
    }
    assert!(checked >= 8);
    assert!(fs::OpenOptions::new()
        .write(true)
        .open(sealed.path.join("verdict.json"))
        .is_err());
    assert!(fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sealed.path.join("new-file.txt"))
        .is_err());
    assert!(fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sealed.path.join("logs/new-file.txt"))
        .is_err());
    assert!(fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sealed.path.join("logs/tests/new-file.txt"))
        .is_err());

    // Tamper only after restoring directory permissions to prove verify catches extra files.
    fn chmod_tree(path: &Path, mode: u32) {
        let metadata = fs::symlink_metadata(path).unwrap();
        let mut permissions = metadata.permissions();
        permissions.set_mode(mode);
        fs::set_permissions(path, permissions).unwrap();
        if metadata.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                chmod_tree(&entry.unwrap().path(), mode);
            }
        }
    }
    chmod_tree(&sealed.path, 0o700);
    let mut added = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sealed.path.join("injected.txt"))
        .unwrap();
    added.write_all(b"tamper").unwrap();
    drop(added);
    let error = verify_bundle(&sealed.path).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed
    );
    assert!(error.details["path"]
        .as_str()
        .unwrap_or_default()
        .contains("injected.txt"));
    chmod_tree(&sealed.path, 0o700);
    cleanup(&root);
}

#[test]
fn stale_staging_without_fingerprint_recovers_with_unknown_facts_and_never_guesses_missing_mode() {
    let root = temp_root("recovery-facts");
    let run_id = "run-20261220T153007Z-a1b2c3d4";
    let run = run_record(run_id, 1_790_000_007);
    let writer = create_writer(&root, run_id, ModeId::Twin, &run);
    drop(writer);
    let recovered = recover_staging(&root, 1_790_000_007 + 601, 600, &ensure_test_dir).unwrap();
    assert_eq!(recovered.len(), 1);
    let _verified = verify_bundle(&recovered[0].path).unwrap();
    let fingerprint: Value = serde_json::from_str(
        &fs::read_to_string(recovered[0].path.join("fingerprint.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(fingerprint["extensions"]["sip"]["state"], "unprobed");
    assert_eq!(fingerprint["extensions"]["backend"]["kind"], "unknown");
    assert_eq!(fingerprint["extensions"]["os"]["state"], "unprobed");
    assert_eq!(fingerprint["extensions"]["host_key"]["state"], "unprobed");
    assert_eq!(fingerprint["mode_metadata"]["sip"]["posture"], "unknown");
    assert_eq!(fingerprint["mode_metadata"]["sip"]["observed"], false);
    let provenance: Value = serde_json::from_str(
        &fs::read_to_string(recovered[0].path.join("provenance.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(provenance["backend"]["kind"], "unknown");
    assert_eq!(provenance["sip"]["state"], "unprobed");

    let missing_mode_id = "run-20261220T153008Z-b1b2c3d4";
    let staging = root.join("staging").join(missing_mode_id);
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("run.json"), "{\"schema_version\":2,").unwrap();
    let not_recovered = recover_staging(&root, u64::MAX / 2, 0, &ensure_test_dir).unwrap();
    assert!(not_recovered
        .iter()
        .all(|item| item.run_id != missing_mode_id));
    let listed = list_bundles(&root).unwrap();
    assert!(listed.iter().all(|item| item.run_id != missing_mode_id));
    cleanup(&root);
}

#[test]
fn bundle_writer_enforces_single_bundle_count_limits_for_all_artifact_kinds() {
    use stage_core::evidence_v2::{ArtifactLimits, ArtifactPrivacy, ArtifactWriteOptions};
    let root = temp_root("budgets");
    let run_id = "run-20261220T153010Z-a1b2c3d4";
    let run = run_record(run_id, 1_790_000_010);
    let writer = create_writer(&root, run_id, ModeId::Twin, &run);
    writer.set_artifact_limits(ArtifactLimits {
        single_bytes: 8,
        bundle_bytes: 14,
        max_artifacts: 3,
    });
    writer
        .write_text("logs/tests/smoke.stdout.log", "0123456789")
        .unwrap();
    let staging_log = writer.staging_dir().join("logs/tests/smoke.stdout.log");
    assert_eq!(fs::read(&staging_log).unwrap(), b"01234567");

    let visual = writer
        .add_visual_artifact(
            Some("smoke"),
            Some(1),
            "screenshot",
            "webp",
            "image/webp",
            b"ABCDEFGHIJ",
        )
        .unwrap();
    assert_eq!(visual.media_type, "image/webp");
    assert_eq!(visual.bytes, 6);
    assert!(visual.truncated);
    assert_eq!(
        fs::read(writer.staging_dir().join(&visual.path)).unwrap(),
        b"ABCDEF"
    );

    let declared = writer
        .add_artifact(
            Some("smoke"),
            Some(1),
            Some("reports/blob.bin"),
            "blob.bin",
            "application/octet-stream",
            ArtifactPrivacy::Public,
            b"12345",
            ArtifactWriteOptions::default(),
        )
        .unwrap();
    assert_eq!(declared.bytes, 0);
    assert!(declared.truncated);
    assert_eq!(
        fs::read(writer.staging_dir().join(&declared.path)).unwrap(),
        b""
    );

    let skipped = writer
        .add_artifact(
            Some("smoke"),
            Some(1),
            Some("reports/extra.bin"),
            "extra.bin",
            "application/octet-stream",
            ArtifactPrivacy::Public,
            b"x",
            ArtifactWriteOptions::default(),
        )
        .unwrap();
    assert!(skipped.path.is_empty(), "{skipped:?}");
    assert!(skipped.truncated);
    let overflows = writer.take_budget_overflows();
    let reasons: Vec<&str> = overflows.iter().map(|item| item.reason.as_str()).collect();
    assert!(reasons.contains(&"single_artifact_limit"), "{overflows:?}");
    assert!(reasons.contains(&"bundle_limit"), "{overflows:?}");
    assert!(reasons.contains(&"count_limit"), "{overflows:?}");

    let sealed = writer
        .seal(
            &run,
            &verdict_pass(&run),
            &provenance(run_id),
            &fingerprint(run_id),
            &CleanupRecord::new(run_id, run_cleanup()),
        )
        .unwrap();
    let manifest: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(sealed.path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    let artifacts = manifest["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 2, "{manifest}");
    let stored_total: u64 = artifacts
        .iter()
        .map(|artifact| artifact["bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(stored_total, 6);
    assert_eq!(verify_bundle(&sealed.path).unwrap().result, RunResult::Pass);
    cleanup(&root);
}

#[test]
fn recover_staging_read_errors_are_not_labeled_durable_writes() {
    let root = temp_root("recover-read-error");
    let run_id = "run-20261220T153011Z-a1b2c3d4";
    let staging = root.join("staging").join(run_id);
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join(".mode"), "twin\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        staging.join("missing-target"),
        staging.join("unexpected-link"),
    )
    .unwrap();
    let error = recover_staging(&root, u64::MAX / 2, 0, &ensure_test_dir).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed,
        "{error:?}"
    );
    assert!(
        error.durable_write.is_none(),
        "read errors must not be labeled durable writes: {error:?}"
    );
    cleanup(&root);
}
