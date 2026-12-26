use serde_json::{json, Value};
use stage_core::error::{CleanupReport, PartialState, RunContext};
use stage_core::evidence_v2::{
    verify_bundle, ArtifactPrivacy, ArtifactWriteOptions, CleanupRecord, EvidenceFingerprint,
    FingerprintExtensions, Provenance, RunRecord, RunResult, Selection, Verdict,
};
use stage_core::mode::{
    BuiltinModeContract, EnvironmentMetadata, HostFacts, ModeContract, ModeFacts, ModeId,
    SipPosture,
};
use stage_core::observe::{Observation, ObservationSource};
use stage_core::redact::Redactor;
use stage_platform::evidence_archive::{
    import_evidence_archive, write_export_file_counted, ExportOptions,
};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Process high-water resident set size in bytes. It only grows, so deltas taken around a
/// phase bound the memory that phase added over everything before it.
fn max_rss_bytes() -> TestResult<u64> {
    let usage = nix::sys::resource::getrusage(nix::sys::resource::UsageWho::RUSAGE_SELF)?;
    let raw = u64::try_from(usage.max_rss())?;
    // Linux reports KiB; macOS reports bytes.
    Ok(if cfg!(target_os = "macos") {
        raw
    } else {
        raw * 1024
    })
}

fn metadata(run_id: &str) -> TestResult<stage_core::mode::ModeMetadata> {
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
    Ok(contract.metadata(&ctx, &observation, &environment)?)
}

const SECRET: &str = "stream-secret-canary-0123456789";
const SPACED_SECRET: &str = "spaced secret canary phrase";

const ONE_LINE_BYTES: u64 = 32 * 1024 * 1024;

fn write_large_fixture(
    staging_dir: &Path,
    log_bytes: usize,
    ndjson_lines: usize,
) -> TestResult<(u64, u64)> {
    let logs_dir = staging_dir.join("logs/tests");
    fs::create_dir_all(&logs_dir)?;
    let log_path = logs_dir.join("huge.log");
    let mut log = BufWriter::new(File::create(&log_path)?);
    let mut log_written = 0u64;
    let mut line = 0u64;
    while (log_written as usize) < log_bytes {
        let text = format!(
            "log line {line:08} payload=abcdefghijklmnopqrstuvwxyz0123456789 token={SECRET} home=/tmp/local-home/docs/file.txt\n"
        );
        log.write_all(text.as_bytes())?;
        log_written += text.len() as u64;
        line += 1;
    }
    log.flush()?;
    drop(log);

    // One multi-MB line with no newline: the secrets recur at every kind of offset, so some
    // straddle every candidate cut.
    let one_path = logs_dir.join("oneline.log");
    let mut one = BufWriter::new(File::create(&one_path)?);
    let mut one_written = 0u64;
    let mut word = 0u64;
    while one_written < ONE_LINE_BYTES {
        let text = match word % 997 {
            0 => format!("token={SECRET} "),
            1 => format!("{SPACED_SECRET} "),
            _ => String::from("alpha beta gamma delta "),
        };
        one.write_all(text.as_bytes())?;
        one_written += text.len() as u64;
        word += 1;
    }
    one.flush()?;
    drop(one);
    log_written += one_written;

    let nd_path = staging_dir.join("logs/tests/huge.ndjson");
    let mut ndjson = BufWriter::new(File::create(&nd_path)?);
    let mut nd_written = 0u64;
    for index in 0..ndjson_lines {
        let value = json!({
            "level": "info",
            "index": index,
            "message": format!("payload data {index:08} token={SECRET} path=/tmp/local-home/data/{index}.json"),
            "fields": {"user": "stream-user", "note": "abcdefghijklmnopqrstuvwxyz0123456789".repeat(400)}
        });
        let line = format!("{}\n", serde_json::to_string(&value)?);
        ndjson.write_all(line.as_bytes())?;
        nd_written += line.len() as u64;
    }
    ndjson.flush()?;
    drop(ndjson);
    Ok((log_written, nd_written))
}

#[test]
fn export_and_import_stream_large_text_archive_with_bounded_peak_rss() {
    // The fixture holds a 32 MiB single line. A streaming implementation stays within a
    // pending buffer of about 1 MiB plus fixed overhead; buffering the line would add 32 MiB
    // several times over.
    const PEAK_BOUND_BYTES: u64 = 16 * 1024 * 1024;

    let root = stage_test_support::short_temp_root().unwrap();
    let target = stage_test_support::short_temp_root().unwrap();
    let run_id = "run-20261220T160000Z-abcdef01";
    let run = RunRecord::new(
        run_id,
        "demo",
        "smoke",
        ModeId::Twin,
        1_790_000_000,
        Selection::default(),
    );
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
        .expect("redactor")
        .with_known_secrets(&[String::from(SECRET), String::from(SPACED_SECRET)]);
    let writer = create_bundle_writer(root.path(), run_id, ModeId::Twin, &run, &redactor).unwrap();
    let meta = metadata(run_id).unwrap();
    let provenance = Provenance::new(run_id, "0.1.0", "sha256:manifest", None, None);
    let fingerprint = EvidenceFingerprint::new(
        meta.clone(),
        FingerprintExtensions {
            backend: stage_core::evidence_v2::BackendIdentity::unknown(),
            os: Observation::unprobed(),
            display_identity: Value::String(String::from("virtual")),
            host_key: Observation::unprobed(),
            sip: Observation::unprobed(),
        },
    );
    writer.write_provenance(&provenance).unwrap();
    writer.write_fingerprint(&fingerprint).unwrap();
    // Also exercise a public text artifact exported through the artifact path.
    let artifact_text = format!(
        "artifact header\n{}\n",
        "artifact payload line\n".repeat(512)
    );
    writer
        .add_artifact(
            Some("smoke"),
            Some(1),
            Some("reports/notes.log"),
            "notes.log",
            "text/plain",
            ArtifactPrivacy::Public,
            artifact_text.as_bytes(),
            ArtifactWriteOptions::default(),
        )
        .unwrap();
    let (log_bytes, ndjson_bytes) =
        write_large_fixture(writer.staging_dir(), 2 * 1024 * 1024, 300).unwrap();
    let total_text = log_bytes + ndjson_bytes;
    assert!(
        total_text >= 2 * PEAK_BOUND_BYTES,
        "fixture must be at least twice the peak bound: {total_text}"
    );
    let cleanup = CleanupReport::not_required();
    let verdict = Verdict::new(
        &run,
        RunResult::Pass,
        meta,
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
        .unwrap();

    let options = ExportOptions {
        include_logs: true,
        include_artifacts: true,
        ..ExportOptions::default()
    };
    let archive = root.join("large-text.stage-export.tar.gz");
    let baseline = max_rss_bytes().unwrap();
    let (_export, bytes) =
        write_export_file_counted(root.path(), run_id, &archive, &options, &redactor, 100).unwrap();
    let export_peak = max_rss_bytes().unwrap().saturating_sub(baseline);
    let archive_len = fs::metadata(&archive).unwrap().len();
    assert_eq!(bytes, archive_len);
    eprintln!(
        "STREAM PEAK export={} import=? bound={} text_bytes={} archive_bytes={}",
        export_peak, PEAK_BOUND_BYTES, total_text, archive_len
    );
    assert!(
        export_peak < PEAK_BOUND_BYTES,
        "export peak RSS growth {export_peak} bytes exceeds bound for archive of {total_text} text bytes"
    );

    let baseline = max_rss_bytes().unwrap();
    let imported = import_evidence_archive(target.path(), &archive, &redactor, 200).unwrap();
    let import_peak = max_rss_bytes().unwrap().saturating_sub(baseline);
    eprintln!(
        "STREAM PEAK export={} import={} bound={}",
        export_peak, import_peak, PEAK_BOUND_BYTES
    );
    assert!(
        import_peak < PEAK_BOUND_BYTES,
        "import peak RSS growth {import_peak} bytes exceeds bound"
    );
    assert_eq!(imported["verified"], true);
    let imported_dir = target
        .join("runs/twin")
        .join(imported["run_id"].as_str().unwrap());
    let verified = verify_bundle(&imported_dir).unwrap();
    assert_eq!(verified.result, RunResult::Pass);
    for relative in [
        "logs/tests/huge.log",
        "logs/tests/huge.ndjson",
        "logs/tests/oneline.log",
    ] {
        let file = File::open(imported_dir.join(relative)).unwrap();
        let reader = BufReader::new(file);
        let mut saw_redacted = false;
        for line in reader.lines() {
            let line = line.unwrap();
            assert!(!line.contains(SECRET), "leaked secret in {relative}");
            assert!(
                !line.contains(SPACED_SECRET),
                "leaked spaced secret in {relative}"
            );
            assert!(
                !line.contains("/tmp/local-home"),
                "leaked home in {relative}"
            );
            if line.contains("<REDACTED>") {
                saw_redacted = true;
            }
        }
        assert!(saw_redacted, "missing redaction marker in {relative}");
    }
    assert!(json!(bytes).is_u64());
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
