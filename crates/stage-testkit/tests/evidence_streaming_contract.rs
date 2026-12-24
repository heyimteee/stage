#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{json, Value};
use stage_core::error::{CleanupReport, PartialState, RunContext};
use stage_core::evidence_v2::{
    verify_bundle, ArtifactPrivacy, ArtifactWriteOptions, BundleWriter, CleanupRecord,
    EvidenceFingerprint, FingerprintExtensions, Provenance, RunRecord, RunResult, Selection,
    Verdict,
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
use std::fs;
use std::path::{Path, PathBuf};

struct TempRoot(PathBuf);

impl Drop for TempRoot {
    fn drop(&mut self) {
        make_writable(&self.0);
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

fn make_writable(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let mode = if meta.is_dir() { 0o700 } else { 0o600 };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ignored = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                make_writable(&entry.path());
            }
        }
    }
}

fn temp_root(name: &str) -> TempRoot {
    let root = std::env::temp_dir().join(format!(
        "stage-stream-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    TempRoot(root)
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

fn large_bytes(size: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut out = Vec::with_capacity(size);
    while out.len() < size {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(size);
    out
}

#[test]
fn export_and_import_stream_large_archives_with_bounded_peak_buffer() {
    let root = temp_root("export");
    let target = temp_root("import");
    let run_id = "run-20261220T160000Z-abcdef01";
    let run = RunRecord::new(
        run_id,
        "demo",
        "smoke",
        ModeId::Twin,
        1_790_000_000,
        Selection::default(),
    );
    let writer =
        BundleWriter::create(&root.0, run_id, ModeId::Twin, &run, &Redactor::from_env()).unwrap();
    let meta = metadata(run_id);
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
    let payload = large_bytes(8 * 1024 * 1024);
    writer
        .add_artifact(
            Some("smoke"),
            Some(1),
            Some("reports/big.bin"),
            "big.bin",
            "application/octet-stream",
            ArtifactPrivacy::Public,
            &payload,
            ArtifactWriteOptions::default(),
        )
        .unwrap();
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
        include_artifacts: true,
        ..ExportOptions::default()
    };
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
        .with_known_secrets(&[String::from("stream-secret-canary-0123456789")]);
    let archive = root.0.join("large.stage-export.tar.gz");
    stage_platform::test_io::reset();
    let (_export, bytes) =
        write_export_file_counted(&root.0, run_id, &archive, &options, &redactor, 100).unwrap();
    let export_peak = stage_platform::test_io::peak_buffered();
    let archive_len = fs::metadata(&archive).unwrap().len();
    assert_eq!(bytes, archive_len);
    assert!(
        archive_len > 4 * 1024 * 1024,
        "archive {archive_len} not large"
    );
    assert!(
        export_peak <= 512 * 1024,
        "export buffered {export_peak} bytes for an archive of {archive_len}"
    );

    stage_platform::test_io::reset();
    let imported = import_evidence_archive(&target.0, &archive, &redactor, 200).unwrap();
    let import_peak = stage_platform::test_io::peak_buffered();
    assert_eq!(imported["verified"], true);
    assert!(
        import_peak <= 512 * 1024,
        "import buffered {import_peak} bytes for an archive of {archive_len}"
    );
    let imported_dir = target
        .0
        .join("runs/twin")
        .join(imported["run_id"].as_str().unwrap());
    let verified = verify_bundle(&imported_dir).unwrap();
    assert_eq!(verified.result, RunResult::Pass);
    let manifest: Value =
        serde_json::from_slice(&fs::read(imported_dir.join("artifacts/manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["artifacts"].as_array().unwrap().len(), 1);
    let artifact_path = manifest["artifacts"][0]["path"].as_str().unwrap();
    assert_eq!(fs::read(imported_dir.join(artifact_path)).unwrap(), payload);
    assert!(json!(bytes).is_u64());
}
