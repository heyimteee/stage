#[cfg(test)]
mod tests {
    use serde_json::Value;
    use stage_core::error::{CleanupReport, PartialState};
    use stage_core::evidence_v2::{
        CleanupRecord, EvidenceFingerprint, FingerprintExtensions, Provenance, RunRecord,
        RunResult, Selection, Verdict,
    };
    use stage_core::mode::{
        BuiltinModeContract, EnvironmentMetadata, HostFacts, ModeContract, ModeFacts, ModeId,
        ModeMetadata, SipPosture,
    };
    use stage_core::redact::Redactor;
    use stage_platform::evidence_ops::{list_evidence, EvidenceQuery};
    use std::cell::Cell;
    use std::fs;
    use std::path::{Path, PathBuf};

    thread_local! {
        static LIVE: Cell<u64> = const { Cell::new(0) };
    }
    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new(name: &str) -> Self {
            let seq = LIVE.with(|c| c.get());
            let root = std::env::temp_dir()
                .join(format!("stage-evscale-{name}-{}-{seq}", std::process::id()));
            fs::create_dir_all(&root).unwrap();
            LIVE.with(|c| c.set(c.get() + 1));
            Self(root)
        }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) {
            make_writable(&self.0);
            let _ignored = fs::remove_dir_all(&self.0);
            LIVE.with(|c| c.set(c.get().saturating_sub(1)));
        }
    }

    fn make_writable(path: &Path) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if meta.is_dir() { 0o700 } else { 0o600 };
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

    fn metadata(run_id: &str) -> ModeMetadata {
        let contract = BuiltinModeContract::new(ModeId::Twin);
        let facts = HostFacts {
            sip_posture: stage_core::observe::Observation::observed(
                SipPosture::Full,
                stage_core::observe::ObservationSource::HostProbe,
                1_790_000_000,
            ),
            ..HostFacts::default()
        }
        .with_mode_facts(
            ModeId::Twin,
            ModeFacts {
                enabled: stage_core::observe::Observation::observed(
                    true,
                    stage_core::observe::ObservationSource::HostProbe,
                    1_790_000_000,
                ),
                consent_valid: stage_core::observe::Observation::unprobed(),
                login_safe_validated: stage_core::observe::Observation::unprobed(),
            },
        );
        let observation = contract.probe(&facts);
        let ctx = stage_core::error::RunContext::new(run_id, "stage.test");
        let environment = EnvironmentMetadata::for_run(run_id, "en_US.UTF-8", "UTC", "US");
        contract.metadata(&ctx, &observation, &environment).unwrap()
    }

    fn template_bundle(root: &Path) -> (Value, Value) {
        let run_id = "run-20261220T150000Z-aaaaaaaa";
        let run = RunRecord::new(
            run_id,
            "demo",
            "smoke",
            ModeId::Twin,
            1_790_000_000,
            Selection::default(),
        );
        let writer = create_bundle_writer(
            root,
            run_id,
            ModeId::Twin,
            &run,
            &Redactor::for_single_user("local-user", "/tmp/local-home").expect("redactor"),
        )
        .unwrap();
        let provenance = Provenance::new(run_id, "0.1.0", "sha256:manifest", None, None);
        let fingerprint = EvidenceFingerprint::new(
            metadata(run_id),
            FingerprintExtensions {
                backend: stage_core::evidence_v2::BackendIdentity::unknown(),
                os: stage_core::observe::Observation::unprobed(),
                display_identity: Value::String(String::from("virtual")),
                host_key: stage_core::observe::Observation::unprobed(),
                sip: stage_core::observe::Observation::unprobed(),
            },
        );
        writer.write_provenance(&provenance).unwrap();
        writer.write_fingerprint(&fingerprint).unwrap();
        let cleanup = CleanupReport::not_required();
        let verdict = Verdict::new(
            &run,
            RunResult::Pass,
            metadata(run_id),
            cleanup.clone(),
            PartialState::none(),
        );
        let sealed = writer
            .seal(
                &run,
                &verdict,
                &provenance,
                &fingerprint,
                &CleanupRecord::new(run_id, cleanup),
            )
            .unwrap();
        let run_value: Value =
            serde_json::from_slice(&fs::read(sealed.path.join("run.json")).unwrap()).unwrap();
        let verdict_value: Value =
            serde_json::from_slice(&fs::read(sealed.path.join("verdict.json")).unwrap()).unwrap();
        (run_value, verdict_value)
    }

    fn patch_run_id(value: &mut Value, old: &str, new: &str) {
        match value {
            Value::Object(map) => {
                for (key, item) in map.iter_mut() {
                    if key == "run_id" && item.as_str() == Some(old) {
                        *item = Value::String(new.to_owned());
                    } else {
                        patch_run_id(item, old, new);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    patch_run_id(item, old, new);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn list_of_five_hundred_bundles_never_reads_artifact_bytes() {
        let root = TempRoot::new("500");
        let evidence = root.0.join("evidence");
        let staging_template = evidence.join("staging").join("template");
        fs::create_dir_all(&staging_template).unwrap();
        let (template_run, template_verdict) = template_bundle(&staging_template);
        let old_id = "run-20261220T150000Z-aaaaaaaa";
        let count = 500u32;
        for index in 0..count {
            let id = format!("run-20261220T150000Z-{:08x}", index);
            let dir = evidence.join("runs/twin").join(&id);
            fs::create_dir_all(dir.join("artifacts")).unwrap();
            let mut run = template_run.clone();
            patch_run_id(&mut run, old_id, &id);
            let mut verdict = template_verdict.clone();
            patch_run_id(&mut verdict, old_id, &id);
            fs::write(
                dir.join("run.json"),
                serde_json::to_vec_pretty(&run).unwrap(),
            )
            .unwrap();
            fs::write(
                dir.join("verdict.json"),
                serde_json::to_vec_pretty(&verdict).unwrap(),
            )
            .unwrap();
            let artifact = dir.join("artifacts/big.bin");
            fs::write(&artifact, vec![b'x'; 4096]).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Unreadable artifacts prove listing never opens/reads artifact bytes.
                fs::set_permissions(&artifact, fs::Permissions::from_mode(0o000)).unwrap();
            }
        }
        stage_core::evidence_v2::reset_lightweight_read_count();
        let summaries = stage_core::evidence_v2::list_bundles(&evidence).unwrap();
        assert_eq!(summaries.len(), count as usize);
        assert!(summaries.iter().all(|summary| summary.error.is_none()));
        let metadata_reads = stage_core::evidence_v2::lightweight_read_count();
        assert!(
            metadata_reads <= count as u64 * 2,
            "list read {metadata_reads} files; expected at most {}",
            count * 2
        );
        assert_eq!(metadata_reads, count as u64 * 2);
        stage_core::evidence_v2::reset_lightweight_read_count();
        let query = list_evidence(
            &evidence,
            &EvidenceQuery {
                limit: 10,
                ..EvidenceQuery::default()
            },
        )
        .unwrap();
        assert_eq!(query["runs"].as_array().unwrap().len(), 10);
        assert_eq!(
            stage_core::evidence_v2::lightweight_read_count(),
            count as u64 * 2,
            "list_evidence must stay metadata-light"
        );

        // Doctor/status default audit uses the same lightweight metadata summaries and never
        // reads artifact bytes; unreadable artifacts are reported as unreadable, not counted.
        stage_core::evidence_v2::reset_lightweight_read_count();
        let audit = stage_platform::evidence_ops::audit_evidence_tree(&evidence, false).unwrap();
        assert_eq!(audit.bundles, count as usize);
        assert_eq!(audit.verified, 0);
        assert!(audit.invalid.is_empty(), "{:?}", audit.invalid);
        assert_eq!(audit.unreadable.len(), count as usize);
        assert_eq!(
            stage_core::evidence_v2::lightweight_read_count(),
            count as u64 * 2,
            "default audit must not verify/read bundle artifact bytes"
        );
        // Metrics/evidence byte accounting refuses unreadable content and names the path.
        let error = stage_platform::evidence_ops::evidence_dir_size(&evidence).unwrap_err();
        assert!(
            error.message.contains("artifacts/big.bin") && error.message.contains("not readable"),
            "{error:?}"
        );
        // cleanup template writable files before Drop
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
