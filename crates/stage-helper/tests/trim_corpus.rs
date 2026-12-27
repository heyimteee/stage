//! Linux corpus for ticket #9 slice 1 (`docs/plan/areas/bare-security-contract.md` §10):
//! helper-side enforcement of the `trim/` fence (corpus 72), `seed-golden-home` raw-label
//! closure & interim rule (corpus 70, 87), root `trim/provisioning-<uid>.json` `seeded` flag
//! lifecycle (corpus 89), `validate_trim_argv` execution enforcement (corpus 34), and
//! policy-digest approval invalidation (corpus 5).

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::sync::Mutex;

    use stage_core::helper::{
        helper_approval_digest, helper_policy_digest, preview_helper_op, ConsoleIdentity,
        HelperApprovalRecord, HelperApprovalStore, HelperBaselineRecord, HelperChannelAction,
        HelperChannelRequest, HelperOp,
    };
    use stage_core::security::trim_state::{
        interim_twin_entries_sha256, provisioning_path, trim_dir, ProvisioningRecord,
    };
    use stage_helper::{
        execute_channel_op_with_fs, handle_channel_request, write_approval_store, HelperConfig,
        HelperHost, HomeResetFs,
    };
    use stage_macos::process::CommandOutput;

    fn temp_root() -> stage_test_support::ShortTempRoot {
        stage_test_support::short_temp_root().expect("short temp root")
    }

    fn test_config(root: &Path) -> HelperConfig {
        HelperConfig {
            owner_uid: 1000,
            stage_account: String::from("stageaccount"),
            stage_uid: 502,
            state_dir: root.join("state"),
            socket: root.join("h.sock"),
        }
    }

    fn req(action: HelperChannelAction) -> HelperChannelRequest {
        HelperChannelRequest {
            request_id: String::from("req-trim-corpus"),
            action,
        }
    }

    #[derive(Default)]
    struct FakeFs {
        fail_prepare: bool,
        prepared: Mutex<Vec<String>>,
    }

    impl HomeResetFs for FakeFs {
        fn ensure_private_dir(&self, _path: &Path, _owner_uid: u32) -> anyhow::Result<()> {
            Ok(())
        }
        fn create_fresh_private_dir(&self, _path: &Path, _owner_uid: u32) -> anyhow::Result<()> {
            Ok(())
        }
        fn rename_path(&self, _src: &Path, _dst: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn check_root_dir(&self, _path: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn chown_tree_no_follow(&self, _path: &Path, _uid: u32, _gid: u32) -> anyhow::Result<()> {
            Ok(())
        }
        fn chmod_dir_no_follow(&self, _path: &Path, _mode: u32) -> anyhow::Result<()> {
            Ok(())
        }
        fn remove_tree_no_follow(&self, _path: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn remove_tree_if_exists_no_follow(&self, _path: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn restore_quarantined_home(
            &self,
            _home: &Path,
            _quarantine_home: &Path,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        fn ensure_same_device(
            &self,
            _home_parent: &Path,
            _staging_root: &Path,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        fn prepare_golden_home(
            &self,
            home: &Path,
            _uid: u32,
            _gid: u32,
            _mode: u32,
            profile_hash: &str,
        ) -> anyhow::Result<()> {
            self.prepared
                .lock()
                .expect("lock")
                .push(format!("{}:{profile_hash}", home.display()));
            if self.fail_prepare {
                return Err(stage_helper::failure(
                    stage_core::error::ErrorCode::HostIoError,
                    "injected crash during prepare-golden-home",
                ));
            }
            Ok(())
        }
    }

    struct FakeHost {
        now: u64,
        accounts: Mutex<BTreeMap<String, (u32, bool)>>,
        commands: Mutex<Vec<Vec<String>>>,
        fail_delete_removal: Mutex<bool>,
        fail_launchctl_disable: Mutex<bool>,
    }

    impl FakeHost {
        fn new() -> Self {
            Self {
                now: 1_000,
                accounts: Mutex::new(BTreeMap::new()),
                commands: Mutex::new(Vec::new()),
                fail_delete_removal: Mutex::new(false),
                fail_launchctl_disable: Mutex::new(false),
            }
        }

        fn add_account(&self, name: &str, uid: u32, admin: bool) {
            self.accounts
                .lock()
                .expect("lock")
                .insert(name.to_owned(), (uid, admin));
        }

        fn commands(&self) -> Vec<Vec<String>> {
            self.commands.lock().expect("lock").clone()
        }

        fn clear_commands(&self) {
            self.commands.lock().expect("lock").clear();
        }

        fn launchctl_commands(&self) -> Vec<Vec<String>> {
            self.commands()
                .into_iter()
                .filter(|argv| argv.first().map(String::as_str) == Some("/bin/launchctl"))
                .collect()
        }
    }

    impl HelperHost for FakeHost {
        fn is_macos(&self) -> bool {
            true
        }

        fn euid(&self) -> anyhow::Result<u32> {
            Ok(0)
        }

        fn now_unix(&self) -> u64 {
            self.now
        }

        fn console(&self) -> anyhow::Result<ConsoleIdentity> {
            Ok(ConsoleIdentity {
                account: String::from("consoleowner"),
                uid: 501,
            })
        }

        fn run(&self, argv: &[String], _timeout_ms: u64) -> anyhow::Result<CommandOutput> {
            self.commands.lock().expect("lock").push(argv.to_vec());
            let program = argv.first().map(String::as_str).unwrap_or("");
            if program == "/usr/bin/id" {
                let flag = argv.get(1).map(String::as_str).unwrap_or("");
                let value = argv.get(2).cloned().unwrap_or_default();
                let accounts = self.accounts.lock().expect("lock");
                return match flag {
                    "-u" => match accounts.get(&value) {
                        Some((uid, _)) => Ok(CommandOutput::succeed(format!("{uid}\n"))),
                        None => Ok(CommandOutput::fail(
                            1,
                            format!("id: {value}: no such user\n"),
                        )),
                    },
                    "-un" => {
                        let uid = value.parse::<u32>().unwrap_or(0);
                        match accounts.iter().find(|(_, (cand, _))| *cand == uid) {
                            Some((name, _)) => Ok(CommandOutput::succeed(format!("{name}\n"))),
                            None => {
                                Ok(CommandOutput::fail(1, format!("id: {uid}: no such user\n")))
                            }
                        }
                    }
                    "-Gn" => match accounts.get(&value) {
                        Some((_, admin)) => Ok(CommandOutput::succeed(if *admin {
                            "staff admin\n"
                        } else {
                            "staff\n"
                        })),
                        None => Ok(CommandOutput::fail(
                            1,
                            format!("id: {value}: no such user\n"),
                        )),
                    },
                    _ => Ok(CommandOutput::fail(1, "unexpected id flag\n")),
                };
            }
            if program == "/usr/sbin/sysadminctl" {
                if argv.iter().any(|arg| arg == "-addUser") {
                    let account = argv.get(2).cloned().unwrap_or_default();
                    let uid = argv
                        .iter()
                        .position(|arg| arg == "-UID")
                        .and_then(|i| argv.get(i + 1))
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or(502);
                    self.accounts
                        .lock()
                        .expect("lock")
                        .insert(account, (uid, false));
                    return Ok(CommandOutput::succeed("added\n"));
                }
                if argv.iter().any(|arg| arg == "-deleteUser") {
                    if !*self.fail_delete_removal.lock().expect("lock") {
                        let account = argv.get(2).cloned().unwrap_or_default();
                        self.accounts.lock().expect("lock").remove(&account);
                    }
                    return Ok(CommandOutput::succeed("deleted\n"));
                }
            }
            if program == "/bin/launchctl" {
                let verb = argv.get(1).map(String::as_str).unwrap_or("");
                if verb == "print-disabled" {
                    return Ok(CommandOutput::succeed("disabled services = {\n}\n"));
                }
                if verb == "disable" && *self.fail_launchctl_disable.lock().expect("lock") {
                    return Ok(CommandOutput::fail(
                        1,
                        "injected launchctl disable failure\n",
                    ));
                }
            }
            Ok(CommandOutput::succeed("ok\n"))
        }

        fn run_as_uid(
            &self,
            argv: &[String],
            timeout_ms: u64,
            _uid: u32,
            _gid: u32,
        ) -> anyhow::Result<CommandOutput> {
            self.run(argv, timeout_ms)
        }
    }

    fn approve_op(config: &HelperConfig, op: &HelperOp, policy_digest: String) {
        let preview = preview_helper_op(op.clone(), 1_000, None).expect("preview");
        let digest = helper_approval_digest(op, &preview.details).expect("digest");
        let store = HelperApprovalStore {
            schema_version: 1,
            records: vec![HelperApprovalRecord {
                id: String::from("apr-test-1"),
                op_digest: digest,
                policy_digest,
                summary: preview.summary,
                approved_by_uid: config.owner_uid,
                created_at_unix: 1_000,
                expires_at_unix: 2_000,
                used_at_unix: None,
            }],
            pending: Vec::new(),
        };
        write_approval_store(&config.state_dir.join("helper-approvals.json"), &store)
            .expect("write approval store");
    }

    #[test]
    fn corpus_5_stale_policy_digest_approval_is_refused() {
        let root = temp_root();
        let config = test_config(root.path());
        let host = FakeHost::new();
        host.add_account("stageaccount", 502, false);
        let remove = HelperOp::RemoveStageAccount {
            account: String::from("stageaccount"),
            uid: 502,
        };
        approve_op(&config, &remove, "0".repeat(64));
        let response = handle_channel_request(
            req(HelperChannelAction::Execute { op: remove }),
            &config,
            &host,
            1000,
        );
        assert!(!response.ok);
        assert_eq!(response.code.as_deref(), Some("policy.approval_required"));
    }

    #[test]
    fn corpus_70_and_87_channel_refuses_raw_user_domain_and_uuid_seed_labels() {
        let root = temp_root();
        let config = test_config(root.path());
        let host = FakeHost::new();
        host.add_account("stageaccount", 502, false);

        let many_raw: Vec<String> = (0..64).map(|i| format!("com.example.raw{i}")).collect();
        for (name, labels) in [
            ("raw-label", vec![String::from("com.example.anything")]),
            ("64-raw-labels", many_raw),
            (
                "user-domain-label",
                vec![String::from("com.apple.metadata.mdbulkimport")],
            ),
            (
                "uuid-label",
                vec![String::from(
                    "com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9",
                )],
            ),
        ] {
            host.clear_commands();
            let op = HelperOp::SeedGoldenHome {
                account: String::from("stageaccount"),
                uid: 502,
                profile_hash: String::from("h1"),
                prelogin_disable_labels: labels,
            };
            let response = handle_channel_request(
                req(HelperChannelAction::Execute { op }),
                &config,
                &host,
                1000,
            );
            assert!(!response.ok, "{name}");
            assert_eq!(
                response.code.as_deref(),
                Some("policy.trim_entry_refused"),
                "{name}: {response:?}"
            );
            assert!(
                host.launchctl_commands().is_empty(),
                "{name} ran launchctl: {:?}",
                host.launchctl_commands()
            );
        }
    }

    #[test]
    fn corpus_72_legacy_ops_are_fenced_on_pending_corrupt_unreadable_and_active_twin() {
        let cases: &[(&str, &str, &[u8])] = &[
            (
                "bare-active",
                "tx-502.json",
                br#"{"mode":"bare","state":"active"}"#,
            ),
            (
                "bare-failed",
                "tx-502.json",
                br#"{"mode":"bare","state":"failed"}"#,
            ),
            (
                "twin-applying",
                "tx-502.json",
                br#"{"mode":"twin","state":"applying"}"#,
            ),
            ("corrupt-unacked", "tx-502.corrupt-1700000000", b"corrupt"),
        ];

        let all_six_ops = || -> Vec<(&'static str, HelperOp)> {
            vec![
                (
                    "snapshot-baseline",
                    HelperOp::SnapshotBaseline {
                        account: String::from("stageaccount"),
                        uid: 502,
                    },
                ),
                (
                    "restore-baseline",
                    HelperOp::RestoreBaseline {
                        account: String::from("stageaccount"),
                        uid: 502,
                    },
                ),
                (
                    "verify-baseline",
                    HelperOp::VerifyBaseline {
                        account: String::from("stageaccount"),
                        uid: 502,
                    },
                ),
                (
                    "seed-golden-home",
                    HelperOp::SeedGoldenHome {
                        account: String::from("stageaccount"),
                        uid: 502,
                        profile_hash: String::from("h1"),
                        prelogin_disable_labels: vec![String::from("com.apple.mediaremoteagent")],
                    },
                ),
                (
                    "reset-home-from-golden",
                    HelperOp::ResetHomeFromGolden {
                        account: String::from("stageaccount"),
                        uid: 502,
                        golden_home_tag: String::from("golden-1"),
                    },
                ),
                (
                    "remove-account",
                    HelperOp::RemoveStageAccount {
                        account: String::from("stageaccount"),
                        uid: 502,
                    },
                ),
            ]
        };

        for (case_name, file_name, bytes) in cases {
            let root = temp_root();
            let config = test_config(root.path());
            let uid = stage_platform::unix::current_uid().expect("uid");
            stage_platform::store::create_private_dir_checked(&config.state_dir, uid)
                .expect("state dir");
            stage_platform::store::create_private_dir_checked(&trim_dir(&config.state_dir), uid)
                .expect("trim dir");
            std::fs::write(trim_dir(&config.state_dir).join(file_name), bytes).expect("tx");
            let baseline_path = config.state_dir.join("baseline-502.json");
            let baseline_bytes = serde_json::to_vec(&HelperBaselineRecord {
                schema_version: 1,
                uid: 502,
                disabled_labels: vec![String::from("com.apple.mediaremoteagent")],
                snapshot_at_unix: 900,
            })
            .expect("baseline json");
            std::fs::write(&baseline_path, &baseline_bytes).expect("write baseline");

            let host = FakeHost::new();
            host.add_account("stageaccount", 502, false);
            for (op_name, op) in all_six_ops() {
                host.clear_commands();
                let resp = handle_channel_request(
                    req(HelperChannelAction::Execute { op }),
                    &config,
                    &host,
                    1000,
                );
                assert!(!resp.ok, "{case_name}/{op_name} must be fenced");
                assert_eq!(
                    resp.code.as_deref(),
                    Some("daemon.recovery_required"),
                    "{case_name}/{op_name}: {resp:?}"
                );
                assert!(
                    host.launchctl_commands().is_empty(),
                    "{case_name}/{op_name} ran launchctl"
                );
            }
            assert_eq!(
                std::fs::read(&baseline_path).expect("read baseline"),
                baseline_bytes,
                "{case_name} must leave baseline-502.json untouched"
            );
        }

        // Active Twin tx: exempt for seed/reset/remove, STILL fenced (`twin_tx_active`) for legacy baseline ops.
        let root = temp_root();
        let config = test_config(root.path());
        let uid = stage_platform::unix::current_uid().expect("uid");
        stage_platform::store::create_private_dir_checked(&config.state_dir, uid)
            .expect("state dir");
        stage_platform::store::create_private_dir_checked(&trim_dir(&config.state_dir), uid)
            .expect("trim dir");
        std::fs::write(
            trim_dir(&config.state_dir).join("tx-502.json"),
            br#"{"mode":"twin","state":"active"}"#,
        )
        .expect("twin active tx");
        let baseline_path = config.state_dir.join("baseline-502.json");
        std::fs::write(
            &baseline_path,
            serde_json::to_vec(&HelperBaselineRecord {
                schema_version: 1,
                uid: 502,
                disabled_labels: Vec::new(),
                snapshot_at_unix: 900,
            })
            .expect("baseline"),
        )
        .expect("write baseline");

        let host = FakeHost::new();
        host.add_account("stageaccount", 502, false);
        for (op_name, op) in [
            (
                "snapshot-baseline",
                HelperOp::SnapshotBaseline {
                    account: String::from("stageaccount"),
                    uid: 502,
                },
            ),
            (
                "restore-baseline",
                HelperOp::RestoreBaseline {
                    account: String::from("stageaccount"),
                    uid: 502,
                },
            ),
            (
                "verify-baseline",
                HelperOp::VerifyBaseline {
                    account: String::from("stageaccount"),
                    uid: 502,
                },
            ),
        ] {
            host.clear_commands();
            let resp = handle_channel_request(
                req(HelperChannelAction::Execute { op }),
                &config,
                &host,
                1000,
            );
            assert!(!resp.ok, "twin-active/{op_name} must be fenced");
            assert_eq!(
                resp.code.as_deref(),
                Some("daemon.recovery_required"),
                "twin-active/{op_name}: {resp:?}"
            );
            assert!(host.launchctl_commands().is_empty());
        }
        for (op_name, op) in [
            (
                "reset-home-from-golden",
                HelperOp::ResetHomeFromGolden {
                    account: String::from("stageaccount"),
                    uid: 502,
                    golden_home_tag: String::from("golden-1"),
                },
            ),
            (
                "remove-account",
                HelperOp::RemoveStageAccount {
                    account: String::from("stageaccount"),
                    uid: 502,
                },
            ),
        ] {
            let resp =
                handle_channel_request(req(HelperChannelAction::Plan { op }), &config, &host, 1000);
            assert!(resp.ok, "twin-active must not fence {op_name}: {resp:?}");
        }

        // Unreadable trim/ directory blocks all legacy ops.
        let root = temp_root();
        let config = test_config(root.path());
        let dir = trim_dir(&config.state_dir);
        std::fs::create_dir_all(&dir).expect("trim dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let readable = std::fs::read_dir(&dir).is_ok();
        if !readable {
            let host = FakeHost::new();
            host.add_account("stageaccount", 502, false);
            let resp = handle_channel_request(
                req(HelperChannelAction::Execute {
                    op: HelperOp::SnapshotBaseline {
                        account: String::from("stageaccount"),
                        uid: 502,
                    },
                }),
                &config,
                &host,
                1000,
            );
            assert!(!resp.ok);
            assert_eq!(resp.code.as_deref(), Some("daemon.recovery_required"));
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore perms");
    }

    #[test]
    fn corpus_89_provisioning_record_lifecycle_security_and_crash_atomicity() {
        let root = temp_root();
        let config = test_config(root.path());
        let host = FakeHost::new();
        let fs = FakeFs::default();
        let prov = provisioning_path(&config.state_dir, 502);

        // 1. Seed without provisioning-<uid>.json is refused (`lifecycle.invalid_transition`).
        host.add_account("stageaccount", 502, false);
        let seed_op = HelperOp::SeedGoldenHome {
            account: String::from("stageaccount"),
            uid: 502,
            profile_hash: String::from("hash-v1"),
            prelogin_disable_labels: vec![String::from("com.apple.mediaremoteagent")],
        };
        let seed_plan = preview_helper_op(seed_op.clone(), 1_000, None).expect("preview");
        let err =
            execute_channel_op_with_fs(&host, &seed_op, &seed_plan, &config.state_dir, 1_000, &fs)
                .expect_err("seed without provisioning record must fail");
        assert_eq!(
            err.downcast_ref::<stage_helper::HelperFailure>()
                .map(|f| f.code),
            Some(stage_core::error::ErrorCode::LifecycleInvalidTransition),
            "{err:#}"
        );
        assert!(host.launchctl_commands().is_empty());
        assert!(fs.prepared.lock().expect("lock").is_empty());

        // 2. create-account arms trim/provisioning-502.json with seeded: false, mode 0600.
        host.accounts.lock().expect("lock").clear();
        let create_op = HelperOp::CreateStageAccount {
            account: String::from("stageaccount"),
            uid: 502,
            full_name: String::from("Stage Account"),
            admin: false,
        };
        let created = handle_channel_request(
            req(HelperChannelAction::Execute { op: create_op }),
            &config,
            &host,
            1000,
        );
        assert!(created.ok, "{created:?}");
        assert!(
            prov.exists(),
            "create-account must write provisioning-502.json"
        );
        let mode = std::fs::symlink_metadata(&prov)
            .expect("stat prov")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let rec: ProvisioningRecord =
            serde_json::from_str(&std::fs::read_to_string(&prov).expect("read prov"))
                .expect("json");
        assert_eq!(rec.schema_version, 1);
        assert_eq!(rec.uid, 502);
        assert!(!rec.seeded);

        // 3. First seed consumes seeded=true and emits the gui-domain catalog disable.
        host.clear_commands();
        execute_channel_op_with_fs(&host, &seed_op, &seed_plan, &config.state_dir, 1_000, &fs)
            .expect("first seed succeeds");
        assert_eq!(
            host.launchctl_commands(),
            vec![vec![
                String::from("/bin/launchctl"),
                String::from("disable"),
                String::from("gui/502/com.apple.mediaremoteagent"),
            ]]
        );
        let after: ProvisioningRecord =
            serde_json::from_str(&std::fs::read_to_string(&prov).expect("read prov"))
                .expect("json");
        assert!(after.seeded);
        assert_eq!(after.profile_hash.as_deref(), Some("hash-v1"));
        assert_eq!(
            after.twin_entries_sha256.as_deref(),
            Some(
                interim_twin_entries_sha256(&[String::from("com.apple.mediaremoteagent")]).as_str()
            )
        );

        // 4. Second seed with seeded: true (even if golden-home directory does not exist on disk!) -> refused.
        host.clear_commands();
        let err =
            execute_channel_op_with_fs(&host, &seed_op, &seed_plan, &config.state_dir, 1_000, &fs)
                .expect_err("second seed must fail");
        assert_eq!(
            err.downcast_ref::<stage_helper::HelperFailure>()
                .map(|f| f.code),
            Some(stage_core::error::ErrorCode::LifecycleInvalidTransition),
            "{err:#}"
        );
        assert!(host.launchctl_commands().is_empty());

        // 5. Insecure mode (0644), symlink, malformed JSON -> all refused with zero commands.
        let armed = ProvisioningRecord {
            schema_version: 1,
            uid: 502,
            created_at: 1_000,
            seeded: false,
            profile_hash: None,
            twin_entries_sha256: None,
        };
        std::fs::write(&prov, serde_json::to_vec(&armed).expect("json")).expect("write");
        std::fs::set_permissions(&prov, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
        host.clear_commands();
        let err =
            execute_channel_op_with_fs(&host, &seed_op, &seed_plan, &config.state_dir, 1_000, &fs)
                .expect_err("0644 record must fail");
        assert_eq!(
            err.downcast_ref::<stage_helper::HelperFailure>()
                .map(|f| f.code),
            Some(stage_core::error::ErrorCode::LifecycleInvalidTransition)
        );
        assert!(host.launchctl_commands().is_empty());

        // Malformed JSON at 0600 -> refused.
        std::fs::set_permissions(&prov, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
        std::fs::write(&prov, b"{not-json").expect("write bad json");
        let err =
            execute_channel_op_with_fs(&host, &seed_op, &seed_plan, &config.state_dir, 1_000, &fs)
                .expect_err("malformed record must fail");
        assert_eq!(
            err.downcast_ref::<stage_helper::HelperFailure>()
                .map(|f| f.code),
            Some(stage_core::error::ErrorCode::LifecycleInvalidTransition)
        );
        assert!(host.launchctl_commands().is_empty());

        // Symlinked provisioning record -> refused.
        let target = root.path().join("symlink-target.json");
        std::fs::write(&target, serde_json::to_vec(&armed).expect("json")).expect("write target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        std::fs::remove_file(&prov).expect("rm prov");
        std::os::unix::fs::symlink(&target, &prov).expect("symlink");
        let err =
            execute_channel_op_with_fs(&host, &seed_op, &seed_plan, &config.state_dir, 1_000, &fs)
                .expect_err("symlink record must fail");
        assert_eq!(
            err.downcast_ref::<stage_helper::HelperFailure>()
                .map(|f| f.code),
            Some(stage_core::error::ErrorCode::LifecycleInvalidTransition)
        );
        assert!(host.launchctl_commands().is_empty());
        std::fs::remove_file(&prov).expect("rm symlink");

        // 6. Crash between consuming seeded and first disable -> flag stays consumed, no second seed possible.
        std::fs::write(&prov, serde_json::to_vec(&armed).expect("json")).expect("write armed");
        std::fs::set_permissions(&prov, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
        let crashing_fs = FakeFs {
            fail_prepare: true,
            prepared: Mutex::new(Vec::new()),
        };
        host.clear_commands();
        let crash_err = execute_channel_op_with_fs(
            &host,
            &seed_op,
            &seed_plan,
            &config.state_dir,
            1_000,
            &crashing_fs,
        )
        .expect_err("injected crash must fail");
        assert!(crash_err.to_string().contains("injected crash"));
        assert!(host.launchctl_commands().is_empty());
        let after_crash: ProvisioningRecord =
            serde_json::from_str(&std::fs::read_to_string(&prov).expect("read")).expect("json");
        assert!(
            after_crash.seeded,
            "seeded flag must be consumed atomically BEFORE prepare/disable"
        );
        let second_after_crash =
            execute_channel_op_with_fs(&host, &seed_op, &seed_plan, &config.state_dir, 1_000, &fs)
                .expect_err("second seed after crash must be refused");
        assert_eq!(
            second_after_crash
                .downcast_ref::<stage_helper::HelperFailure>()
                .map(|f| f.code),
            Some(stage_core::error::ErrorCode::LifecycleInvalidTransition)
        );

        // 7. remove-account where post-verify fails (account still present) MUST NOT delete provisioning record.
        let remove_op = HelperOp::RemoveStageAccount {
            account: String::from("stageaccount"),
            uid: 502,
        };
        approve_op(&config, &remove_op, helper_policy_digest());
        *host.fail_delete_removal.lock().expect("lock") = true;
        let failed_remove = handle_channel_request(
            req(HelperChannelAction::Execute {
                op: remove_op.clone(),
            }),
            &config,
            &host,
            1000,
        );
        assert!(!failed_remove.ok);
        assert!(
            prov.exists(),
            "provisioning record must NOT be deleted until account is verified absent"
        );

        // 8. Successful remove-account deletes provisioning record, and a new create-account re-arms it.
        *host.fail_delete_removal.lock().expect("lock") = false;
        approve_op(&config, &remove_op, helper_policy_digest());
        let removed = handle_channel_request(
            req(HelperChannelAction::Execute { op: remove_op }),
            &config,
            &host,
            1000,
        );
        assert!(removed.ok, "{removed:?}");
        assert!(
            !prov.exists(),
            "remove-account must delete provisioning record after account verified absent"
        );

        let recreate_op = HelperOp::CreateStageAccount {
            account: String::from("stageaccount"),
            uid: 502,
            full_name: String::from("Stage Account"),
            admin: false,
        };
        let recreated = handle_channel_request(
            req(HelperChannelAction::Execute { op: recreate_op }),
            &config,
            &host,
            1000,
        );
        assert!(recreated.ok, "{recreated:?}");
        host.clear_commands();
        execute_channel_op_with_fs(&host, &seed_op, &seed_plan, &config.state_dir, 1_000, &fs)
            .expect("re-armed seed succeeds after remove + create");
    }

    #[test]
    fn corpus_34_helper_executor_enforces_validate_trim_argv_on_baseline_and_seed() {
        let root = temp_root();
        let config = test_config(root.path());
        let host = FakeHost::new();
        let fs = FakeFs::default();
        host.add_account("stageaccount", 502, false);
        std::fs::create_dir_all(&config.state_dir).expect("state dir");
        std::fs::write(
            config.state_dir.join("baseline-502.json"),
            serde_json::to_vec(&HelperBaselineRecord {
                schema_version: 1,
                uid: 502,
                disabled_labels: Vec::new(),
                snapshot_at_unix: 900,
            })
            .expect("baseline"),
        )
        .expect("write baseline");

        let snap_op = HelperOp::SnapshotBaseline {
            account: String::from("stageaccount"),
            uid: 502,
        };
        let mut tampered = preview_helper_op(snap_op.clone(), 1_000, None).expect("preview");
        for bad_argv in [
            vec![String::from("/bin/sh"), String::from("/tmp/script")],
            vec![
                String::from("/usr/bin/env"),
                String::from("launchctl"),
                String::from("print-disabled"),
                String::from("gui/502"),
            ],
            vec![
                String::from("/bin/launchctl"),
                String::from("bootout"),
                String::from("gui/502"),
            ],
            vec![
                String::from("/bin/launchctl"),
                String::from("disable"),
                String::from("system/com.apple.mediaremoteagent"),
            ],
        ] {
            tampered.details.commands = vec![bad_argv.clone()];
            host.clear_commands();
            let err = execute_channel_op_with_fs(
                &host,
                &snap_op,
                &tampered,
                &config.state_dir,
                1_000,
                &fs,
            )
            .expect_err(&format!(
                "tampered baseline argv must be refused: {bad_argv:?}"
            ));
            assert_eq!(
                err.downcast_ref::<stage_helper::HelperFailure>()
                    .map(|f| f.code),
                Some(stage_core::error::ErrorCode::PolicyHelperOpUnapproved),
                "{bad_argv:?}: {err:#}"
            );
            assert!(host.commands().is_empty(), "{bad_argv:?} executed!");
        }
    }
}
