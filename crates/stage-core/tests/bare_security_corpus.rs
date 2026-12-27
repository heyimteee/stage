//! Linux corpus for ticket #9 slice 1 (`docs/plan/areas/bare-security-contract.md` §10):
//! protected catalog single source, the `seed-golden-home` raw-label bypass and the interim
//! domain-bound seed rule.

#[cfg(test)]
mod tests {
    use stage_core::apply::{compile_apply_plan, compile_provision_plan, ApplyStep, LaunchdDomain};
    use stage_core::error::{from_legacy_error, ErrorCode};
    use stage_core::helper::{plan_helper_op, HelperOp};
    use stage_core::profile::{preset_profile, Preset, StageKind};
    use stage_core::security::protected::{is_protected, PROTECTED_CATALOG};

    fn seed(labels: &[&str]) -> HelperOp {
        HelperOp::SeedGoldenHome {
            account: String::from("stageaccount"),
            uid: 502,
            profile_hash: String::from("abc123"),
            prelogin_disable_labels: labels.iter().map(|label| (*label).to_owned()).collect(),
        }
    }

    fn seed_code(labels: &[&str]) -> Result<(), ErrorCode> {
        plan_helper_op(seed(labels), None, 100)
            .map(|_| ())
            .map_err(|error| from_legacy_error(&error).code)
    }

    #[test]
    fn seed_refuses_raw_labels_outside_the_compiled_catalog() {
        // Corpus 70: an owner-uid caller could disable any label for the stage uid with no catalog,
        // consent, journal or approval.
        assert_eq!(
            seed_code(&["com.example.anything"]),
            Err(ErrorCode::PolicyTrimEntryRefused)
        );
        let many: Vec<String> = (0..64)
            .map(|index| format!("com.example.raw{index}"))
            .collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(seed_code(&refs), Err(ErrorCode::PolicyTrimEntryRefused));
        // One raw label among valid ones still refuses the whole seed.
        assert_eq!(
            seed_code(&["com.apple.mediaremoteagent", "com.example.anything"]),
            Err(ErrorCode::PolicyTrimEntryRefused)
        );
    }

    #[test]
    fn seed_interim_rule_is_domain_bound_and_drops_uuid_labels() {
        // Corpus 87: `mdbulkimport` is a `user`-domain catalog label but seed emits `gui/` only.
        assert_eq!(
            seed_code(&["com.apple.metadata.mdbulkimport"]),
            Err(ErrorCode::PolicyTrimEntryRefused)
        );
        assert_eq!(
            seed_code(&["com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9"]),
            Err(ErrorCode::PolicyTrimEntryRefused)
        );
        assert_eq!(seed_code(&["com.apple.mediaremoteagent"]), Ok(()));
        assert_eq!(seed_code(&[]), Ok(()));
    }

    #[test]
    fn seed_refuses_every_protected_label_as_protected() {
        // Corpus 1 & 2 (seed path, case folding, prefix & legacy runner suffix).
        for label in [
            "com.apple.SystemUIServer.agent",
            "COM.APPLE.SystemUIServer.agent",
            "com.apple.lsd",
            "com.apple.cfprefsd.xpc.agent",
            "com.apple.cfprefsd.xpc.daemon",
            "com.apple.distnoted.xpc.agent",
            "com.apple.fontd.useragent",
            "com.apple.FontWorker.sub",
            "com.apple.WindowManager.agent",
            "com.apple.UserEventAgent-Aqua",
            "dev.stage.runner.anything",
            "dev.glance.lab.twin-runner",
        ] {
            assert_eq!(
                seed_code(&[label]),
                Err(ErrorCode::PolicyProtectedLabel),
                "{label}"
            );
            assert!(
                stage_core::helper::is_protected_label(label),
                "helper::is_protected_label({label})"
            );
            assert!(
                stage_core::helper::ensure_protected_labels_enabled(&[label.to_owned()]).is_err(),
                "ensure_protected_labels_enabled({label})"
            );
        }
    }

    #[test]
    fn restore_enable_allows_every_protected_label_while_disable_refuses_it() {
        // Corpus 1 (restore half) & Corpus 34: enable never refuses protected labels, disable always does.
        use stage_core::security::protected::{ProtectedKind, ProtectedMatch};
        use stage_core::security::trim_argv::validate_trim_argv;

        let allow_all = |_: &str, _: &str| true;
        for entry in PROTECTED_CATALOG {
            if entry.kind != ProtectedKind::LaunchdLabel {
                continue;
            }
            let sample = match entry.matcher {
                ProtectedMatch::Exact(label) => label.to_owned(),
                ProtectedMatch::Prefix(prefix) => format!("{prefix}sample"),
                ProtectedMatch::Suffix(suffix) => format!("dev.glance.lab{suffix}"),
            };
            let disable_argv = vec![
                String::from("/bin/launchctl"),
                String::from("disable"),
                format!("gui/502/{sample}"),
            ];
            let err = validate_trim_argv(&disable_argv, 502, &allow_all).unwrap_err();
            assert_eq!(err.code, ErrorCode::PolicyProtectedLabel, "{sample}");

            let enable_argv = vec![
                String::from("/bin/launchctl"),
                String::from("enable"),
                format!("gui/502/{sample}"),
            ];
            validate_trim_argv(&enable_argv, 502, &allow_all)
                .unwrap_or_else(|e| panic!("restore enable must allow {sample}: {e:?}"));
        }
    }

    #[test]
    fn fuzz_10k_random_label_lists_never_emit_protected_or_out_of_set_disable() {
        // Corpus 3: 10,000 deterministic random label lists across catalog, protected and random sets.
        use stage_core::apply::{interim_seed_gui_labels, is_allowed_interim_seed_label};
        use stage_core::security::trim_argv::validate_trim_argv;

        let mut pool: Vec<String> = interim_seed_gui_labels()
            .iter()
            .map(|label| (*label).to_owned())
            .collect();
        for extra in [
            "com.apple.SystemUIServer.agent",
            "COM.APPLE.SystemUIServer.agent",
            "com.apple.Finder",
            "com.apple.cfprefsd.xpc.daemon",
            "com.apple.distnoted.xpc.agent",
            "com.apple.fontd.agent",
            "dev.stage.runner.fuzz",
            "dev.glance.lab.twin-runner",
            "com.apple.metadata.mdbulkimport",
            "com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9",
            "com.example.random.a",
            "com.example.random.b",
            "com.apple.*",
            "../escape",
            "",
        ] {
            pool.push(extra.to_owned());
        }

        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let mut accepted = 0usize;
        let mut refused = 0usize;
        for _ in 0..10_000 {
            let len = (next_u64() % 6) as usize;
            let mut chosen = Vec::with_capacity(len);
            for _ in 0..len {
                let idx = (next_u64() as usize) % pool.len();
                chosen.push(pool[idx].clone());
            }
            let has_protected = chosen.iter().any(|l| is_protected(l));
            let all_allowed = chosen
                .iter()
                .all(|l| is_allowed_interim_seed_label(LaunchdDomain::Gui, l));
            let op = HelperOp::SeedGoldenHome {
                account: String::from("stageaccount"),
                uid: 502,
                profile_hash: String::from("fuzzhash"),
                prelogin_disable_labels: chosen.clone(),
            };
            match plan_helper_op(op, None, 100) {
                Ok(plan) => {
                    accepted += 1;
                    assert!(!has_protected, "accepted protected label in {chosen:?}");
                    assert!(all_allowed, "accepted non-catalog label in {chosen:?}");
                    let allow = |domain: &str, label: &str| {
                        domain == "gui"
                            && chosen.iter().any(|item| item == label)
                            && is_allowed_interim_seed_label(LaunchdDomain::Gui, label)
                    };
                    for cmd in &plan.details.commands {
                        if cmd.first().map(String::as_str) == Some("/bin/launchctl") {
                            validate_trim_argv(cmd, 502, &allow)
                                .unwrap_or_else(|e| panic!("invalid emitted cmd {cmd:?}: {e:?}"));
                            assert_eq!(cmd.get(1).map(String::as_str), Some("disable"));
                            let label = cmd[2].strip_prefix("gui/502/").expect("gui/502 target");
                            assert!(!is_protected(label), "emitted protected {label}");
                        }
                    }
                }
                Err(error) => {
                    refused += 1;
                    let code = from_legacy_error(&error).code;
                    if has_protected {
                        assert!(
                            matches!(
                                code,
                                ErrorCode::PolicyProtectedLabel | ErrorCode::PolicyTrimEntryRefused
                            ),
                            "unexpected error code {code:?} for {chosen:?}"
                        );
                    } else {
                        assert!(!all_allowed, "refused valid set {chosen:?}: {error:?}");
                        assert_eq!(code, ErrorCode::PolicyTrimEntryRefused, "{chosen:?}");
                    }
                }
            }
        }
        assert!(
            accepted > 0 && refused > 0,
            "accepted={accepted} refused={refused}"
        );
    }

    #[test]
    fn helper_policy_digest_pins_protected_catalog_sha256() {
        // Corpus 5 (core half): helper_policy_digest changes whenever protected_catalog_sha256 changes.
        let digest = stage_core::helper::helper_policy_digest();
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, stage_core::helper::helper_policy_digest());
        // Legacy format used comma-joined 14-label list instead of protected_catalog_sha256.
        let legacy_material = format!(
            "{}|uid_min=502|reserved=root,admin,administrator,daemon,nobody,guest,shared|protected=legacy|tcc_services=accessibility,listen_event,screen_capture",
            stage_core::helper::HELPER_POLICY_VERSION
        );
        let legacy_digest = stage_core::evidence_v2::sha256_hex(legacy_material.as_bytes());
        assert_ne!(digest, legacy_digest);
    }

    #[test]
    fn trim_argv_allowlist_refuses_all_corpus_34_shapes() {
        // Corpus 34: path-prefixed shells, env, bootout, system domain, wrong uid, out-of-set, newline, relative path.
        use stage_core::security::trim_argv::validate_trim_argv;

        let allow =
            |domain: &str, label: &str| domain == "gui" && label == "com.apple.mediaremoteagent";
        for parts in [
            &["/bin/sh", "/tmp/script"][..],
            &["/bin/zsh"],
            &["/bin/bash", "x"],
            &[
                "/usr/bin/env",
                "launchctl",
                "disable",
                "gui/502/com.apple.mediaremoteagent",
            ],
            &["/bin/sh", "-c", "launchctl disable gui/502/x"],
            &["/bin/launchctl", "bootout", "gui/502"],
            &[
                "/bin/launchctl",
                "disable",
                "system/com.apple.mediaremoteagent",
            ],
            &[
                "/bin/launchctl",
                "disable",
                "gui/501/com.apple.mediaremoteagent",
            ],
            &[
                "/bin/launchctl",
                "disable",
                "gui/502/com.apple.corespotlightd",
            ],
            &[
                "/bin/launchctl",
                "disable",
                "gui/502/com.apple.mediaremoteagent\n",
            ],
            &["launchctl", "disable", "gui/502/com.apple.mediaremoteagent"],
        ] {
            let owned: Vec<String> = parts.iter().map(|s| (*s).to_owned()).collect();
            let err = validate_trim_argv(&owned, 502, &allow).expect_err(&format!("{parts:?}"));
            assert_eq!(err.code, ErrorCode::PolicyHelperOpUnapproved, "{parts:?}");
        }
    }

    #[test]
    fn trim_state_fence_distinguishes_active_twin_from_pending_and_blocks_legacy_baselines() {
        // Corpus 72 (core unit): active Twin tx is exempt for general fence, but blocks legacy baseline ops.
        use stage_core::security::trim_state::{
            ensure_legacy_baseline_allowed, ensure_no_pending_trim, trim_dir,
        };

        let root = stage_test_support::short_temp_root().expect("temp root");
        let dir = trim_dir(root.path());
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join("tx-502.json"),
            br#"{"mode":"twin","state":"active"}"#,
        )
        .unwrap();

        assert!(ensure_no_pending_trim(root.path(), "remove-account").is_ok());
        let err = ensure_legacy_baseline_allowed(root.path(), "snapshot-baseline").unwrap_err();
        assert_eq!(err.code, ErrorCode::DaemonRecoveryRequired);
        assert_eq!(err.details["reason"], "twin_tx_active");

        std::fs::write(
            dir.join("tx-502.json"),
            br#"{"mode":"bare","state":"active"}"#,
        )
        .unwrap();
        let err = ensure_no_pending_trim(root.path(), "remove-account").unwrap_err();
        assert_eq!(err.code, ErrorCode::DaemonRecoveryRequired);
        assert_eq!(err.details["reason"], "bare_tx_pending");
        let err = ensure_legacy_baseline_allowed(root.path(), "snapshot-baseline").unwrap_err();
        assert_eq!(err.code, ErrorCode::DaemonRecoveryRequired);
        assert_eq!(err.details["reason"], "bare_tx_pending");
    }

    #[test]
    fn provisioning_metadata_and_parser_refuse_owner_owned_mode_symlink_and_malformed() {
        // Corpus 89 (metadata & schema checks): owner-owned, 0644, symlink, wrong uid, unknown field.
        use stage_core::security::trim_state::{
            parse_provisioning_record, validate_provisioning_metadata, validate_trim_dir_metadata,
        };

        assert!(validate_trim_dir_metadata(0, 0o700, true, false, 0).is_ok());
        assert_eq!(
            validate_trim_dir_metadata(501, 0o700, true, false, 0)
                .unwrap_err()
                .code,
            ErrorCode::LifecycleInvalidTransition
        );
        assert_eq!(
            validate_trim_dir_metadata(0, 0o755, true, false, 0)
                .unwrap_err()
                .code,
            ErrorCode::LifecycleInvalidTransition
        );
        assert_eq!(
            validate_trim_dir_metadata(0, 0o700, true, true, 0)
                .unwrap_err()
                .code,
            ErrorCode::LifecycleInvalidTransition
        );

        assert!(validate_provisioning_metadata(0, 0o600, true, false, 0).is_ok());
        for (label, uid, mode, is_regular, is_symlink) in [
            ("owner-owned", 501, 0o600, true, false),
            ("mode-0644", 0, 0o644, true, false),
            ("symlink", 0, 0o600, true, true),
            ("directory", 0, 0o600, false, false),
        ] {
            let err =
                validate_provisioning_metadata(uid, mode, is_regular, is_symlink, 0).unwrap_err();
            assert_eq!(err.code, ErrorCode::LifecycleInvalidTransition, "{label}");
        }

        assert!(parse_provisioning_record(
            r#"{"schema_version":1,"uid":502,"created_at":100,"seeded":false}"#,
            502
        )
        .is_ok());
        for (label, bad) in [
            ("garbage", "not json"),
            (
                "unknown-field",
                r#"{"schema_version":1,"uid":502,"created_at":100,"seeded":false,"extra":1}"#,
            ),
            (
                "wrong-schema",
                r#"{"schema_version":2,"uid":502,"created_at":100,"seeded":false}"#,
            ),
            (
                "wrong-uid",
                r#"{"schema_version":1,"uid":503,"created_at":100,"seeded":false}"#,
            ),
        ] {
            let err = parse_provisioning_record(bad, 502).unwrap_err();
            assert_eq!(err.code, ErrorCode::LifecycleInvalidTransition, "{label}");
        }
    }

    #[test]
    fn provision_plan_seeds_only_gui_domain_non_uuid_catalog_labels() {
        let profile = preset_profile("glance", StageKind::Twin, Preset::Lean);
        let provision =
            compile_provision_plan(&profile, "glance-stage", 502, "Glance Stage", None, 100)
                .expect("provision plan");
        let HelperOp::SeedGoldenHome {
            prelogin_disable_labels,
            ..
        } = &provision.helper_plans[1].op
        else {
            panic!("seed op expected");
        };
        assert!(!prelogin_disable_labels
            .iter()
            .any(|label| label == "com.apple.metadata.mdbulkimport"));
        assert!(!prelogin_disable_labels
            .iter()
            .any(|label| stage_core::security::has_uuid_segment(label)));
        let gui_disables: Vec<&str> = provision
            .apply_plan
            .steps
            .iter()
            .filter_map(|step| match step {
                ApplyStep::LaunchctlDisable {
                    domain: LaunchdDomain::Gui,
                    label,
                    ..
                } if !stage_core::security::has_uuid_segment(label) => Some(label.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            prelogin_disable_labels
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            gui_disables
        );
    }

    #[test]
    fn every_protected_label_is_refused_by_profile_compilation_and_helper_validation() {
        // P2 points available in slice 1: apply compilation never emits a protected disable, and
        // the helper refuses every exact protected label on the seed path.
        let plan = compile_apply_plan(
            &preset_profile("glance", StageKind::Twin, Preset::Lean),
            502,
        )
        .expect("plan");
        for label in &plan.disable_labels {
            assert!(!is_protected(label), "{label}");
        }
        for entry in PROTECTED_CATALOG {
            if let stage_core::security::protected::ProtectedMatch::Exact(label) = entry.matcher {
                if entry.kind == stage_core::security::protected::ProtectedKind::LaunchdLabel {
                    assert_eq!(
                        seed_code(&[label]),
                        Err(ErrorCode::PolicyProtectedLabel),
                        "{label}"
                    );
                }
            }
        }
    }

    #[test]
    fn system_ui_server_label_appears_only_in_the_protected_catalog() {
        // Corpus 4 (P1): no second protected list may exist in production code.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .to_path_buf();
        let mut offenders = Vec::new();
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read dir") {
                let path = entry.expect("entry").path();
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                if path.is_dir() {
                    if !name.starts_with("target") && name != "tests" {
                        stack.push(path);
                    }
                    continue;
                }
                if path.extension().and_then(|ext| ext.to_str()) != Some("rs")
                    || path.ends_with("security/protected.rs")
                {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read source");
                let production = text.split("#[cfg(test)]").next().unwrap_or("");
                if production.contains("SystemUIServer.agent") {
                    offenders.push(path.display().to_string());
                }
            }
        }
        assert!(offenders.is_empty(), "second protected list: {offenders:?}");
    }

    #[test]
    fn trim_state_absent_dir_bookkeeping_pending_corrupt_symlink_and_unreadable_cases() {
        use stage_core::security::trim_state::{
            ensure_no_pending_trim, pending_trim_entries, trim_dir,
        };
        use std::os::unix::fs::PermissionsExt;

        let reasons = |state_dir: &std::path::Path| -> Vec<(String, &'static str)> {
            pending_trim_entries(state_dir)
                .into_iter()
                .map(|entry| (entry.entry, entry.reason))
                .collect()
        };

        let root = stage_test_support::short_temp_root().expect("temp root");
        assert!(reasons(root.path()).is_empty());
        let dir = trim_dir(root.path());
        std::fs::create_dir(&dir).unwrap();
        for name in [
            "tx-502.lock",
            "provisioning-502.json",
            "baseline-502.json",
            "trim-history.jsonl",
        ] {
            std::fs::write(dir.join(name), b"{}").unwrap();
        }
        std::fs::write(
            dir.join("tx-502.json"),
            br#"{"mode":"twin","state":"active"}"#,
        )
        .unwrap();
        assert!(reasons(root.path()).is_empty());
        std::fs::write(
            dir.join("tx-503.json"),
            br#"{"mode":"bare","state":"restored"}"#,
        )
        .unwrap();
        assert!(ensure_no_pending_trim(root.path(), "test").is_ok());

        let cases: &[(&str, &[u8], &str)] = &[
            (
                "tx-502.json",
                br#"{"mode":"bare","state":"active"}"#,
                "tx_pending",
            ),
            (
                "tx-502.json",
                br#"{"mode":"bare","state":"failed"}"#,
                "tx_pending",
            ),
            (
                "tx-502.json",
                br#"{"mode":"twin","state":"applying"}"#,
                "tx_pending",
            ),
            (
                "tx-502.json",
                br#"{"mode":"twin","state":"failed"}"#,
                "tx_pending",
            ),
            ("tx-502.json", b"", "tx_corrupt"),
            ("tx-502.json", b"garbage", "tx_corrupt"),
            ("tx-502.json", br#"{"state":"restored"}"#, "tx_corrupt"),
            (
                "tx-502.json",
                br#"{"mode":"other","state":"restored"}"#,
                "tx_corrupt",
            ),
            ("tx-502.corrupt-1700000000", b"x", "corrupt_unacknowledged"),
            (".tx-502.json.tmp-1-2", b"x", "unknown_entry"),
            ("stray", b"x", "unknown_entry"),
        ];
        for (name, bytes, reason) in cases {
            let root = stage_test_support::short_temp_root().expect("temp root");
            let dir = trim_dir(root.path());
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join(name), bytes).unwrap();
            assert_eq!(
                reasons(root.path()),
                vec![((*name).to_owned(), *reason)],
                "{name} {:?}",
                String::from_utf8_lossy(bytes)
            );
            let error = ensure_no_pending_trim(root.path(), "restore-baseline").unwrap_err();
            assert_eq!(error.code, ErrorCode::DaemonRecoveryRequired);
            assert_eq!(error.details["reason"], "bare_tx_pending");
        }

        let root = stage_test_support::short_temp_root().expect("temp root");
        std::fs::write(trim_dir(root.path()), b"x").unwrap();
        assert_eq!(
            reasons(root.path()),
            vec![(String::from("trim"), "trim_not_directory")]
        );

        let root = stage_test_support::short_temp_root().expect("temp root");
        let target = root.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, trim_dir(root.path())).unwrap();
        assert_eq!(
            reasons(root.path()),
            vec![(String::from("trim"), "trim_not_directory")]
        );

        let root = stage_test_support::short_temp_root().expect("temp root");
        let dir = trim_dir(root.path());
        std::fs::create_dir_all(dir.join("tx-502.json")).unwrap();
        assert_eq!(
            reasons(root.path()),
            vec![(String::from("tx-502.json"), "tx_not_regular_file")]
        );

        let root = stage_test_support::short_temp_root().expect("temp root");
        let dir = trim_dir(root.path());
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::read_dir(&dir).is_ok();
        let observed = reasons(root.path());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        if !readable {
            assert_eq!(observed, vec![(String::from("trim"), "trim_unreadable")]);
        }
    }
}
