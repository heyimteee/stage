#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        reason = "integration test helpers expect fixture files and command output"
    )
)]

use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "macos")]
use std::time::{SystemTime, UNIX_EPOCH};

use stage_core::helper::{
    helper_approval_digest, helper_op_binding_digest, helper_policy_digest, HelperApprovalRecord,
    HelperApprovalStore, HelperChannelAction, HelperChannelRequest, HelperOp,
};
use stage_helper::{
    bind_helper_socket, handle_channel_request, read_channel_request_bounded, HelperConfig,
    HelperHost,
};
use stage_macos::process::CommandOutput;
use std::collections::BTreeMap;
use std::sync::Mutex;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_stage-helper")
}

#[cfg(target_os = "macos")]
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

static SHORT_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().expect("short temp root")
}

fn cleanup(root: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test cleanup of the temporary directory is best-effort and has no error channel"
    )]
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(target_os = "macos")]
fn shell_free_commands(value: &Value) -> Vec<Vec<String>> {
    value["commands"]
        .as_array()
        .expect("commands array")
        .iter()
        .map(|command| {
            command
                .as_array()
                .expect("command argv")
                .iter()
                .map(|arg| arg.as_str().expect("string arg").to_owned())
                .collect::<Vec<String>>()
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn assert_shell_free(commands: &[Vec<String>]) {
    assert!(!commands.is_empty());
    for argv in commands {
        assert!(!argv.is_empty());
        assert!(
            argv[0].starts_with('/'),
            "absolute program expected: {argv:?}"
        );
        for arg in argv {
            assert!(
                !matches!(arg.as_str(), "sh" | "bash" | "zsh" | "dash" | "-c"),
                "shell token in argv: {argv:?}"
            );
            assert!(!arg.contains('\n') && !arg.contains('\r'));
        }
    }
}

#[test]
fn uid_below_502_exits_97() {
    let output = Command::new(binary())
        .args([
            "--json",
            "create-account",
            "--account",
            "smoke",
            "--uid",
            "501",
            "--full-name",
            "Smoke",
        ])
        .output()
        .expect("run stage-helper");
    assert_eq!(output.status.code(), Some(97));
    let value: Value = serde_json::from_slice(&output.stdout).expect("json output");
    assert_eq!(value["ok"], false);
    assert_eq!(value["error_code"], "refused");
    assert!(value["error"].as_str().unwrap_or("").contains("below 502"));
}

// Runs the real binary, which observes the console session through `ioreg` (macOS only).
#[cfg(target_os = "macos")]
#[test]
fn dry_run_remove_account_and_tcc_plan_without_caller_approvals_path() {
    let output = Command::new(binary())
        .args([
            "--json",
            "--dry-run",
            "remove-account",
            "--account",
            "smoke",
            "--uid",
            "502",
        ])
        .output()
        .expect("run stage-helper");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(value["ok"], true);
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["approval_id"], Value::Null);
    assert_eq!(value["requires_approval"], true);
    assert_eq!(value["op"]["op"], "remove_stage_account");
    let commands = shell_free_commands(&value);
    assert_shell_free(&commands);
    let flat: Vec<&str> = commands
        .iter()
        .flat_map(|argv| argv.iter().map(String::as_str))
        .collect();
    assert!(flat.contains(&"/usr/sbin/sysadminctl"));
    assert!(flat.contains(&"/usr/bin/dscl"));
    assert!(flat.contains(&"smoke"));
    let helper_argv: Vec<String> = value["helper_argv"]
        .as_array()
        .expect("helper_argv")
        .iter()
        .map(|arg| arg.as_str().expect("string").to_owned())
        .collect();
    assert_shell_free(&[helper_argv]);

    let human = Command::new(binary())
        .args([
            "--dry-run",
            "remove-account",
            "--account",
            "smoke",
            "--uid",
            "502",
        ])
        .output()
        .expect("run stage-helper human");
    assert_eq!(human.status.code(), Some(0));
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("dry-run:"), "{text}");
    assert!(text.contains("sysadminctl"), "{text}");

    let tcc = Command::new(binary())
        .args([
            "--json",
            "--plan",
            "seed-tcc",
            "--account",
            "smoke",
            "--uid",
            "502",
            "--service",
            "screen_capture",
            "--bundle-id",
            "com.example.app",
        ])
        .output()
        .expect("seed tcc plan");
    assert_eq!(tcc.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&tcc.stdout).expect("json");
    assert_eq!(value["requires_approval"], true);
    let commands = shell_free_commands(&value);
    assert_shell_free(&commands);
    let flat: Vec<&str> = commands
        .iter()
        .flat_map(|argv| argv.iter().map(String::as_str))
        .collect();
    assert!(!flat.contains(&"tccutil"));
    assert!(flat
        .iter()
        .any(|token| token.starts_with("/Users/") && token.ends_with("TCC.db")));
    assert_eq!(
        value["privileges"].as_array().expect("test fixture").len(),
        1
    );
}

#[test]
fn execute_on_linux_exits_97_and_caller_approval_flags_are_gone() {
    if !cfg!(target_os = "macos") {
        let output = Command::new(binary())
            .args([
                "--json",
                "--execute",
                "remove-account",
                "--account",
                "smoke",
                "--uid",
                "502",
            ])
            .output()
            .expect("run stage-helper");
        assert_eq!(output.status.code(), Some(97));
        let value: Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(value["ok"], false);
        assert_eq!(value["error_code"], "refused");
        assert!(value["error"].as_str().unwrap_or("").contains("non-macOS"));
    }

    for removed in [
        vec![
            "--json",
            "--approvals-file",
            "/tmp/a.json",
            "verify-account",
        ],
        vec!["--json", "--approval-id", "apr-1", "verify-account"],
    ] {
        let output = Command::new(binary())
            .args(&removed)
            .output()
            .expect("test fixture");
        assert_eq!(
            output.status.code(),
            Some(2),
            "removed flag must be rejected by the parser: {removed:?}"
        );
    }
}

#[test]
fn refuses_reserved_account_protected_tcc_console_overrides_and_protected_labels() {
    let reserved = Command::new(binary())
        .args([
            "--json",
            "remove-account",
            "--account",
            "root",
            "--uid",
            "502",
        ])
        .output()
        .expect("reserved");
    assert_eq!(reserved.status.code(), Some(97));

    let protected = Command::new(binary())
        .args([
            "--json",
            "seed-tcc",
            "--account",
            "smoke",
            "--uid",
            "502",
            "--service",
            "accessibility",
            "--bundle-id",
            "com.heyimteee.glance",
        ])
        .output()
        .expect("protected bundle");
    assert_eq!(protected.status.code(), Some(97));

    let protected_label = Command::new(binary())
        .args([
            "--json",
            "--plan",
            "seed-golden-home",
            "--account",
            "smoke",
            "--uid",
            "502",
            "--profile-hash",
            "h",
            "--disable-label",
            "com.apple.SystemUIServer.agent",
        ])
        .output()
        .expect("protected label");
    assert_eq!(protected_label.status.code(), Some(97));
    let value: Value = serde_json::from_slice(&protected_label.stdout).expect("json");
    assert_eq!(value["ok"], false);
    assert!(value["error"].as_str().unwrap_or("").contains("protected"));

    let console = Command::new(binary())
        .args([
            "--json",
            "--plan",
            "--console-account",
            "owner",
            "create-account",
            "--account",
            "owner",
            "--uid",
            "502",
        ])
        .output()
        .expect("console override");
    assert_eq!(console.status.code(), Some(2));
    let console_uid = Command::new(binary())
        .args([
            "--json",
            "--plan",
            "--console-uid",
            "501",
            "verify-account",
            "--account",
            "smoke",
            "--uid",
            "502",
        ])
        .output()
        .expect("console uid override");
    assert_eq!(console_uid.status.code(), Some(2));

    let source = include_str!("../src/main.rs");
    assert!(
        !source.contains("tccutil"),
        "helper must not use global tccutil"
    );
}

// Runs the real binary, which observes the console session through `ioreg` (macOS only).
#[cfg(target_os = "macos")]
#[test]
fn plan_alias_renders_verify_and_baseline_ops_shell_free_with_details() {
    let root = temp_root("plan-alias");
    let state_dir = root.join("state");
    stage_platform::store::create_private_dir_checked(
        &state_dir,
        stage_platform::unix::current_uid().expect("test fixture"),
    )
    .expect("test fixture");
    let baseline = stage_core::helper::HelperBaselineRecord {
        schema_version: 1,
        uid: 502,
        disabled_labels: Vec::new(),
        snapshot_at_unix: 1_000,
    };
    std::fs::write(
        state_dir.join("baseline-502.json"),
        serde_json::to_string_pretty(&baseline).expect("test fixture"),
    )
    .expect("test fixture");
    for (op, args, expected_op) in [
        (
            "verify-account",
            vec!["--account", "smoke", "--uid", "502"],
            "verify_stage_account",
        ),
        (
            "verify-golden-home",
            vec![
                "--account",
                "smoke",
                "--uid",
                "502",
                "--golden-tag",
                "golden-1",
            ],
            "verify_golden_home",
        ),
        (
            "snapshot-baseline",
            vec!["--account", "smoke", "--uid", "502"],
            "snapshot_baseline",
        ),
        (
            "verify-baseline",
            vec!["--account", "smoke", "--uid", "502"],
            "verify_baseline",
        ),
    ] {
        let mut argv: Vec<String> = vec![String::from("--json"), String::from("--plan")];
        if op == "restore-baseline" {
            argv.push(String::from("--state-dir"));
            argv.push(state_dir.to_string_lossy().into_owned());
        }
        argv.push(String::from(op));
        argv.extend(args.into_iter().map(String::from));
        let output = Command::new(binary())
            .args(&argv)
            .output()
            .expect("run helper");
        assert_eq!(output.status.code(), Some(0), "{op}");
        let value: Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(value["ok"], true, "{op}");
        assert_eq!(value["dry_run"], true, "{op}");
        assert_eq!(value["op"]["op"], expected_op, "{op}");
        assert_shell_free(&shell_free_commands(&value));
        assert!(value["users"].is_array(), "{op}");
        assert!(value["files"].is_array(), "{op}");
        assert!(value["launchd_labels"].is_array(), "{op}");
        assert!(value["privileges"].is_array(), "{op}");
        assert!(
            !value["privileges"]
                .as_array()
                .expect("test fixture")
                .is_empty(),
            "{op}"
        );
    }
    if !cfg!(target_os = "macos") {
        let output = Command::new(binary())
            .args([
                "--json",
                "--plan",
                "--state-dir",
                &state_dir.to_string_lossy(),
                "restore-baseline",
                "--account",
                "smoke",
                "--uid",
                "502",
            ])
            .output()
            .expect("run helper restore preview");
        assert_eq!(output.status.code(), Some(97));
        let value: Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(value["ok"], false);
        assert!(
            value["error"]
                .as_str()
                .unwrap_or("")
                .contains("unavailable"),
            "{value}"
        );
    }
    cleanup(&root);
}

// Runs the real binary, which observes the console session through `ioreg` (macOS only).
#[cfg(target_os = "macos")]
#[test]
fn every_planned_helper_argv_round_trips_through_real_helper_parser() {
    use stage_core::helper::{
        helper_op_argv_tail, preview_helper_op_with_baseline, preview_helper_op_with_context,
        HelperBaselineRecord,
    };

    let now = now_secs();
    let restore_root = temp_root("roundtrip-baseline");
    let restore_state = restore_root.join("state");
    stage_platform::store::create_private_dir_checked(
        &restore_state,
        stage_platform::unix::current_uid().expect("test fixture"),
    )
    .expect("test fixture");
    let baseline = HelperBaselineRecord {
        schema_version: 1,
        uid: 502,
        disabled_labels: Vec::new(),
        snapshot_at_unix: 1_000,
    };
    std::fs::write(
        restore_state.join("baseline-502.json"),
        serde_json::to_string_pretty(&baseline).expect("test fixture"),
    )
    .expect("test fixture");
    let account = String::from("smoke");
    let ops = vec![
        HelperOp::CreateStageAccount {
            account: account.clone(),
            uid: 502,
            full_name: String::from("Stage Smoke"),
            admin: false,
        },
        HelperOp::CreateStageAccount {
            account: account.clone(),
            uid: 502,
            full_name: String::from("Stage Smoke"),
            admin: true,
        },
        HelperOp::RemoveStageAccount {
            account: account.clone(),
            uid: 502,
        },
        HelperOp::SeedGoldenHome {
            account: account.clone(),
            uid: 502,
            profile_hash: String::from("abc123"),
            prelogin_disable_labels: vec![String::from("com.apple.mediaremoteagent")],
        },
        HelperOp::ResetHomeFromGolden {
            account: account.clone(),
            uid: 502,
            golden_home_tag: String::from("golden-1"),
        },
        HelperOp::VerifyStageAccount {
            account: account.clone(),
            uid: 502,
        },
        HelperOp::VerifyStageAccountAbsent {
            account: account.clone(),
            uid: 502,
        },
        HelperOp::VerifyGoldenHome {
            account: account.clone(),
            uid: 502,
            golden_home_tag: String::from("golden-1"),
        },
        HelperOp::SnapshotBaseline {
            account: account.clone(),
            uid: 502,
        },
        HelperOp::RestoreBaseline {
            account: account.clone(),
            uid: 502,
        },
        HelperOp::VerifyBaseline {
            account: account.clone(),
            uid: 502,
        },
        HelperOp::LogoutStageSession {
            account: account.clone(),
            uid: 502,
        },
        HelperOp::ApplyFirewallRules {
            uid: 502,
            allow_localhost_only: true,
        },
        HelperOp::SeedTccApproval {
            account: account.clone(),
            uid: 502,
            service: String::from("screen_capture"),
            bundle_id: String::from("com.example.app"),
        },
    ];
    for op in &ops {
        let operation_baseline =
            matches!(op, HelperOp::RestoreBaseline { .. }).then_some(&baseline);
        let plan = if operation_baseline.is_some() {
            preview_helper_op_with_context(
                op.clone(),
                now,
                None,
                operation_baseline,
                &restore_state,
                Some(&[]),
            )
        } else {
            preview_helper_op_with_baseline(op.clone(), now, None, operation_baseline)
        }
        .expect("plan render");
        assert_eq!(&plan.argv[1..], helper_op_argv_tail(op).as_slice());
        let tail = &plan.argv[1..];
        let mut argv = vec![String::from("--json"), String::from("--plan")];
        if operation_baseline.is_some() {
            argv.push(String::from("--state-dir"));
            argv.push(restore_state.to_string_lossy().into_owned());
        }
        argv.extend(tail.iter().cloned());
        let output = Command::new(binary())
            .args(&argv)
            .output()
            .expect("run helper");
        if operation_baseline.is_some() && cfg!(target_os = "macos") {
            // Planning restore-baseline on macOS runs the real `launchctl print-disabled
            // gui/<uid>`, which depends on the host having that user domain; the plan itself
            // is covered by the fake-host executor tests, so this CLI smoke skips it here.
            continue;
        }
        if operation_baseline.is_some() && !cfg!(target_os = "macos") {
            assert_eq!(output.status.code(), Some(97), "op {op:?}");
            let value: Value = serde_json::from_slice(&output.stdout).expect("json");
            assert_eq!(value["ok"], false);
            assert!(
                value["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("unavailable"),
                "{value}"
            );
            continue;
        }
        assert_eq!(
            output.status.code(),
            Some(0),
            "op {op:?} argv {tail:?} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(
            value["op"],
            serde_json::to_value(op).expect("op json"),
            "op {op:?}"
        );
    }
    cleanup(&restore_root);
}

#[derive(Default)]
struct FakeHomeResetFs {
    events: std::sync::Arc<Mutex<Vec<String>>>,
    planted_touched: Mutex<Vec<String>>,
    /// First `ensure_private_dir` reports on `.0`, then parks until `.1` fires.
    gate: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
}

impl FakeHomeResetFs {
    fn record(&self, verb: &str, args: &[String]) {
        let old_home = format!("/{}/{}", "Users", "stageaccount");
        for arg in args {
            if arg.starts_with(&format!("{old_home}/")) {
                self.planted_touched
                    .lock()
                    .expect("test fixture")
                    .push(arg.clone());
            }
        }
        self.events
            .lock()
            .expect("test fixture")
            .push(format!("fs:{} {}", verb, args.join(" ")));
    }
}

impl stage_helper::HomeResetFs for FakeHomeResetFs {
    fn ensure_private_dir(&self, path: &Path, owner_uid: u32) -> anyhow::Result<()> {
        if let Some((entered, release)) = self.gate.lock().expect("test fixture").take() {
            entered.send(()).expect("test fixture");
            release.recv().expect("test fixture");
        }
        self.record(
            "ensure-private-dir",
            &[
                String::from("--path"),
                path.display().to_string(),
                String::from("--owner-uid"),
                owner_uid.to_string(),
            ],
        );
        Ok(())
    }

    fn create_fresh_private_dir(&self, path: &Path, owner_uid: u32) -> anyhow::Result<()> {
        self.record(
            "create-fresh-private-dir",
            &[
                String::from("--path"),
                path.display().to_string(),
                String::from("--owner-uid"),
                owner_uid.to_string(),
            ],
        );
        Ok(())
    }

    fn rename_path(&self, src: &Path, dst: &Path) -> anyhow::Result<()> {
        self.record(
            "rename",
            &[
                String::from("--from"),
                src.display().to_string(),
                String::from("--to"),
                dst.display().to_string(),
            ],
        );
        Ok(())
    }

    fn check_root_dir(&self, path: &Path) -> anyhow::Result<()> {
        self.record(
            "verify-root-trusted-dir",
            &[String::from("--path"), path.display().to_string()],
        );
        Ok(())
    }

    fn chown_tree_no_follow(&self, path: &Path, uid: u32, gid: u32) -> anyhow::Result<()> {
        self.record(
            "chown-tree-no-follow",
            &[
                String::from("--path"),
                path.display().to_string(),
                String::from("--uid"),
                uid.to_string(),
                String::from("--gid"),
                gid.to_string(),
            ],
        );
        Ok(())
    }

    fn chmod_dir_no_follow(&self, path: &Path, mode: u32) -> anyhow::Result<()> {
        self.record(
            "chmod-dir-no-follow",
            &[
                String::from("--path"),
                path.display().to_string(),
                String::from("--mode"),
                format!("{mode:04o}"),
            ],
        );
        Ok(())
    }

    fn remove_tree_no_follow(&self, path: &Path) -> anyhow::Result<()> {
        self.record(
            "remove-tree-no-follow",
            &[String::from("--path"), path.display().to_string()],
        );
        Ok(())
    }

    fn remove_tree_if_exists_no_follow(&self, path: &Path) -> anyhow::Result<()> {
        self.record(
            "remove-tree-if-exists-no-follow",
            &[String::from("--path"), path.display().to_string()],
        );
        Ok(())
    }

    fn restore_quarantined_home(&self, home: &Path, quarantine_home: &Path) -> anyhow::Result<()> {
        self.record(
            "restore-quarantined-home",
            &[
                String::from("--home"),
                home.display().to_string(),
                String::from("--quarantine-home"),
                quarantine_home.display().to_string(),
            ],
        );
        Ok(())
    }

    fn ensure_same_device(&self, home_parent: &Path, staging_root: &Path) -> anyhow::Result<()> {
        self.record(
            "verify-same-device",
            &[
                String::from("--home-parent"),
                home_parent.display().to_string(),
                String::from("--staging-root"),
                staging_root.display().to_string(),
            ],
        );
        Ok(())
    }

    fn prepare_golden_home(
        &self,
        home: &Path,
        uid: u32,
        gid: u32,
        mode: u32,
        profile_hash: &str,
    ) -> anyhow::Result<()> {
        self.record(
            "prepare-golden-home",
            &[
                String::from("--path"),
                home.display().to_string(),
                String::from("--uid"),
                uid.to_string(),
                String::from("--gid"),
                gid.to_string(),
                String::from("--mode"),
                format!("{mode:04o}"),
                String::from("--profile-hash"),
                profile_hash.to_owned(),
            ],
        );
        Ok(())
    }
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

#[derive(Default)]
struct FakeHost {
    macos: bool,
    euid: u32,
    now: u64,
    console: Option<(String, u32)>,
    /// name -> (uid, admin)
    accounts: Mutex<BTreeMap<String, (u32, bool)>>,
    commands: Mutex<Vec<Vec<String>>>,
    disabled: Mutex<BTreeMap<u32, String>>,
    overrides: Mutex<BTreeMap<String, CommandOutput>>,
    events: Option<std::sync::Arc<Mutex<Vec<String>>>>,
    fail_euid: bool,
}

impl FakeHost {
    fn new(macos: bool, euid: u32) -> Self {
        Self {
            macos,
            euid,
            now: 1_000,
            console: Some((String::from("consoleowner"), 501)),
            accounts: Mutex::new(BTreeMap::new()),
            commands: Mutex::new(Vec::new()),
            disabled: Mutex::new(BTreeMap::new()),
            overrides: Mutex::new(BTreeMap::new()),
            events: None,
            fail_euid: false,
        }
    }

    fn with_euid_error(mut self) -> Self {
        self.fail_euid = true;
        self
    }

    fn with_events(mut self, events: std::sync::Arc<Mutex<Vec<String>>>) -> Self {
        self.events = Some(events);
        self
    }

    fn override_command(&self, program: &str, flag: &str, output: CommandOutput) {
        self.overrides
            .lock()
            .expect("test fixture")
            .insert(format!("{program} {flag}"), output);
    }

    fn add_account(&self, name: &str, uid: u32, admin: bool) {
        self.accounts
            .lock()
            .expect("test fixture")
            .insert(name.to_owned(), (uid, admin));
    }

    fn commands(&self) -> Vec<Vec<String>> {
        self.commands.lock().expect("test fixture").clone()
    }
}

impl HelperHost for FakeHost {
    fn is_macos(&self) -> bool {
        self.macos
    }

    fn euid(&self) -> anyhow::Result<u32> {
        if self.fail_euid {
            return Err(stage_helper::failure(
                stage_core::error::ErrorCode::HostIoError,
                "effective uid observation failed",
            ));
        }
        Ok(self.euid)
    }

    fn now_unix(&self) -> u64 {
        self.now
    }

    fn console(&self) -> anyhow::Result<stage_core::helper::ConsoleIdentity> {
        let (account, uid) = self
            .console
            .clone()
            .ok_or_else(|| anyhow::anyhow!("console unobserved"))?;
        Ok(stage_core::helper::ConsoleIdentity { account, uid })
    }

    fn run(&self, argv: &[String], _timeout_ms: u64) -> anyhow::Result<CommandOutput> {
        self.commands
            .lock()
            .expect("test fixture")
            .push(argv.to_vec());
        if let Some(events) = &self.events {
            events
                .lock()
                .expect("test fixture")
                .push(format!("run:{}", argv.join(" ")));
        }
        let program = argv.first().map(String::as_str).unwrap_or("");
        let matched_override = self
            .overrides
            .lock()
            .expect("test fixture")
            .iter()
            .find_map(|(key, output)| {
                let mut parts = key.split_whitespace();
                if parts.next() != Some(program) {
                    return None;
                }
                parts
                    .all(|token| argv.iter().any(|arg| arg == token))
                    .then(|| output.clone())
            });
        if let Some(output) = matched_override {
            return Ok(output);
        }
        if program == "/usr/bin/id" {
            let flag = argv.get(1).map(String::as_str).unwrap_or("");
            let value = argv.get(2).cloned().unwrap_or_default();
            let accounts = self.accounts.lock().expect("test fixture");
            match flag {
                "-u" => match accounts.get(&value) {
                    Some((uid, _)) => return Ok(CommandOutput::succeed(format!("{uid}\n"))),
                    None => {
                        return Ok(CommandOutput::fail(
                            1,
                            format!("id: {value}: no such user\n"),
                        ))
                    }
                },
                "-un" => {
                    let uid = value.parse::<u32>().unwrap_or(0);
                    match accounts
                        .iter()
                        .find(|(_, (candidate, _))| *candidate == uid)
                    {
                        Some((name, _)) => return Ok(CommandOutput::succeed(format!("{name}\n"))),
                        None => {
                            return Ok(CommandOutput::fail(1, format!("id: {uid}: no such user\n")))
                        }
                    }
                }
                "-Gn" => match accounts.get(&value) {
                    Some((_, admin)) => {
                        return Ok(CommandOutput::succeed(if *admin {
                            "staff admin\n"
                        } else {
                            "staff\n"
                        }))
                    }
                    None => {
                        return Ok(CommandOutput::fail(
                            1,
                            format!("id: {value}: no such user\n"),
                        ))
                    }
                },
                _ => {}
            }
        }
        if program == "/usr/sbin/sysadminctl" {
            let add = argv.iter().any(|arg| arg == "-addUser");
            let delete = argv.iter().any(|arg| arg == "-deleteUser");
            if add {
                let account = argv.get(2).cloned().unwrap_or_default();
                let uid = argv
                    .iter()
                    .position(|arg| arg == "-UID")
                    .and_then(|index| argv.get(index + 1))
                    .and_then(|value| value.parse::<u32>().ok())
                    .unwrap_or(0);
                self.accounts
                    .lock()
                    .expect("test fixture")
                    .insert(account, (uid, false));
            } else if delete {
                let account = argv.get(2).cloned().unwrap_or_default();
                self.accounts.lock().expect("test fixture").remove(&account);
            }
            return Ok(CommandOutput::succeed(""));
        }
        if program == "/usr/sbin/dseditgroup" {
            if let Some(account) = argv
                .iter()
                .position(|arg| arg == "-a")
                .and_then(|index| argv.get(index + 1))
            {
                if let Some(entry) = self.accounts.lock().expect("test fixture").get_mut(account) {
                    entry.1 = true;
                }
            }
            return Ok(CommandOutput::succeed(""));
        }
        if program == "/bin/launchctl" {
            let flag = argv.get(1).map(String::as_str).unwrap_or("");
            if flag == "print-disabled" {
                let uid = argv
                    .get(2)
                    .and_then(|value| value.strip_prefix("gui/"))
                    .and_then(|value| value.parse::<u32>().ok())
                    .unwrap_or(0);
                let text = self
                    .disabled
                    .lock()
                    .expect("test fixture")
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| String::from("disabled services = {\n}\n"));
                return Ok(CommandOutput::succeed(text));
            }
            if flag == "disable" || flag == "enable" {
                return Ok(CommandOutput::succeed(""));
            }
        }
        if program == "/bin/ps" {
            return Ok(CommandOutput::succeed(
                "0 /sbin/init\n501 /System/Library/CoreServices/loginwindow\n",
            ));
        }
        if program == "/usr/bin/dscl" {
            if argv.iter().any(|arg| arg == "-list") {
                let mut lines = String::new();
                for (name, (uid, _)) in self.accounts.lock().expect("test fixture").iter() {
                    lines.push_str(&format!("{name} {uid}\n"));
                }
                return Ok(CommandOutput::succeed(lines));
            }
            if argv.iter().any(|arg| arg == "UniqueID") {
                if let Some(path) = argv.iter().find(|arg| arg.starts_with("/Users/")) {
                    let name = path.trim_start_matches("/Users/");
                    if let Some((uid, _)) = self.accounts.lock().expect("test fixture").get(name) {
                        return Ok(CommandOutput::succeed(format!("UniqueID: {uid}\n")));
                    }
                }
                return Ok(CommandOutput::fail(1, "dscl: no such record\n"));
            }
            if argv.iter().any(|arg| arg == "GroupMembership") {
                let members = self
                    .accounts
                    .lock()
                    .expect("test fixture")
                    .iter()
                    .filter(|(_, (_, admin))| *admin)
                    .map(|(name, _)| name.clone())
                    .collect::<Vec<_>>()
                    .join(" ");
                return Ok(CommandOutput::succeed(format!(
                    "GroupMembership: {members}\n"
                )));
            }
            return Ok(CommandOutput::succeed(""));
        }
        if program == "/usr/bin/find" {
            let name = argv.last().cloned().unwrap_or_default();
            let exists = self
                .accounts
                .lock()
                .expect("test fixture")
                .contains_key(&name);
            return Ok(CommandOutput::succeed(if exists {
                format!("/Users/{name}\n")
            } else {
                String::new()
            }));
        }
        Ok(CommandOutput::succeed(""))
    }

    fn run_as_uid(
        &self,
        argv: &[String],
        _timeout_ms: u64,
        uid: u32,
        gid: u32,
    ) -> anyhow::Result<CommandOutput> {
        self.commands
            .lock()
            .expect("test fixture")
            .push(argv.to_vec());
        if let Some(events) = &self.events {
            events
                .lock()
                .expect("test fixture")
                .push(format!("run-as-uid:{uid}:{gid}:{}", argv.join(" ")));
        }
        Ok(CommandOutput::succeed(""))
    }
}

fn request(action: HelperChannelAction) -> HelperChannelRequest {
    HelperChannelRequest {
        request_id: format!("test-{}", SHORT_COUNTER.fetch_add(1, Ordering::SeqCst)),
        action,
    }
}

#[test]
fn channel_binds_account_targets_and_rechecks_directory_identity() {
    let root = temp_root("bind");
    let config = test_config(&root);
    let host = FakeHost::new(true, 0);
    host.add_account("stageaccount", 502, false);
    host.add_account("other", 503, false);

    // Other account/uid target is refused without running any side effect.
    let other = HelperOp::CreateStageAccount {
        account: String::from("other"),
        uid: 503,
        full_name: String::from("Other"),
        admin: false,
    };
    let response = handle_channel_request(
        request(HelperChannelAction::Execute { op: other }),
        &config,
        &host,
        1000,
    );
    assert!(!response.ok);
    assert!(
        matches!(
            response.code.as_deref(),
            Some("policy.helper_op_unapproved")
        ),
        "{response:?}"
    );
    let side_effects = host
        .commands()
        .into_iter()
        .filter(|argv| argv.first().map(String::as_str) != Some("/usr/bin/id"))
        .count();
    assert_eq!(side_effects, 0, "refused target must not execute commands");

    // Same uid but wrong configured account name is refused.
    let wrong_name = HelperOp::SeedGoldenHome {
        account: String::from("other"),
        uid: 502,
        profile_hash: String::from("h"),
        prelogin_disable_labels: Vec::new(),
    };
    let response = handle_channel_request(
        request(HelperChannelAction::Plan { op: wrong_name }),
        &config,
        &host,
        1000,
    );
    assert!(!response.ok);
    assert_eq!(
        response.code.as_deref(),
        Some("policy.helper_op_unapproved")
    );
    assert!(host
        .commands()
        .iter()
        .all(|argv| argv.first().map(String::as_str) == Some("/usr/bin/id")));

    // Directory-service mismatch name<->uid is refused.
    let mismatch_host = FakeHost::new(true, 0);
    mismatch_host.add_account("stageaccount", 599, false);
    let op = HelperOp::SeedGoldenHome {
        account: String::from("stageaccount"),
        uid: 502,
        profile_hash: String::from("h"),
        prelogin_disable_labels: Vec::new(),
    };
    let response = handle_channel_request(
        request(HelperChannelAction::Execute { op }),
        &config,
        &mismatch_host,
        1000,
    );
    assert!(!response.ok);
    assert_eq!(response.code.as_deref(), Some("session.account_locked"));
    assert!(mismatch_host
        .commands()
        .iter()
        .all(|argv| argv.first().map(String::as_str) == Some("/usr/bin/id")));

    // Admin membership is refused for a non-admin operation.
    let admin_host = FakeHost::new(true, 0);
    admin_host.add_account("stageaccount", 502, true);
    let op = HelperOp::VerifyStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
    };
    let response = handle_channel_request(
        request(HelperChannelAction::Plan { op }),
        &config,
        &admin_host,
        1000,
    );
    assert!(!response.ok);
    assert_eq!(
        response.code.as_deref(),
        Some("policy.helper_op_unapproved")
    );

    // Console target is refused even when config validation was bypassed.
    let console_host = FakeHost::new(true, 0);
    console_host.add_account("consoleowner", 502, false);
    let mut console_config = config.clone();
    console_config.stage_account = String::from("consoleowner");
    let op = HelperOp::SeedGoldenHome {
        account: String::from("consoleowner"),
        uid: 502,
        profile_hash: String::from("h"),
        prelogin_disable_labels: Vec::new(),
    };
    let response = handle_channel_request(
        request(HelperChannelAction::Execute { op }),
        &console_config,
        &console_host,
        1000,
    );
    assert!(!response.ok);
    assert_eq!(response.code.as_deref(), Some("policy.console_user_target"));
    cleanup(&root);
}

#[test]
fn channel_never_approves_and_executes_only_with_bound_single_use_approval() {
    let root = temp_root("approval");
    let config = test_config(&root);
    let host = FakeHost::new(true, 0);
    host.add_account("stageaccount", 502, false);

    // The channel protocol has no approve action at all.
    let approve_json = serde_json::json!({
        "request_id": "x",
        "action": {"kind": "approve", "op": {"op": "remove_stage_account", "account": "stageaccount", "uid": 502}, "ttl_secs": 60, "confirmation": "yes"}
    });
    assert!(serde_json::from_value::<HelperChannelRequest>(approve_json).is_err());

    let remove = HelperOp::RemoveStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
    };
    let expected_op_digest = helper_op_binding_digest(&remove).expect("digest");
    let preview =
        stage_core::helper::preview_helper_op(remove.clone(), 1_000, None).expect("test fixture");
    let digest = helper_approval_digest(&remove, &preview.details).expect("digest");
    let plan = handle_channel_request(
        request(HelperChannelAction::Plan { op: remove.clone() }),
        &config,
        &host,
        1000,
    );
    assert!(plan.ok, "{plan:?}");
    assert_eq!(plan.approval_digest.as_deref(), Some(digest.as_str()));
    let pending_store_path = config.state_dir.join("helper-approvals.json");
    let pending_store: HelperApprovalStore =
        serde_json::from_str(&std::fs::read_to_string(&pending_store_path).expect("test fixture"))
            .expect("test fixture");
    assert_eq!(pending_store.pending.len(), 1);
    let pending = &pending_store.pending[0];
    assert_eq!(pending.digest, digest);
    assert_eq!(pending.op, remove);
    assert_eq!(pending.op_kind, "remove-account");
    assert_eq!(pending.target_account.as_deref(), Some("stageaccount"));
    assert_eq!(pending.target_uid, 502);
    assert_eq!(
        pending.policy_version,
        stage_core::helper::HELPER_POLICY_VERSION
    );
    assert_eq!(pending.policy_digest, helper_policy_digest());
    assert_eq!(
        pending.expires_at_unix,
        1_000 + stage_core::helper::HELPER_APPROVAL_TTL_SECS
    );
    assert!(pending.argv.iter().any(|arg| arg == "remove-account"));
    assert_eq!(plan.approval_request.as_ref(), Some(pending));
    let summary = pending.render_summary();
    for expected in [
        digest.as_str(),
        "remove-account",
        "stageaccount",
        "502",
        "argv:",
        stage_core::helper::HELPER_POLICY_VERSION,
        "expires_at_unix: 1600",
    ] {
        assert!(
            summary.contains(expected),
            "summary missing {expected}: {summary}"
        );
    }

    // No approval record: refused before any side effect.
    let refused = handle_channel_request(
        request(HelperChannelAction::Execute { op: remove.clone() }),
        &config,
        &host,
        1000,
    );
    assert!(!refused.ok);
    assert_eq!(refused.code.as_deref(), Some("policy.approval_required"));
    assert!(host
        .commands()
        .iter()
        .all(|argv| argv.first().map(String::as_str) == Some("/usr/bin/id")));

    // Write a root-store approval bound to digest + policy, then execute.
    std::fs::create_dir_all(&config.state_dir).expect("test fixture");
    #[cfg(unix)]
    {
        std::fs::set_permissions(&config.state_dir, std::fs::Permissions::from_mode(0o700))
            .expect("test fixture");
    }
    let store_path = config.state_dir.join("helper-approvals.json");
    let mut store = HelperApprovalStore {
        schema_version: 1,
        records: vec![HelperApprovalRecord {
            id: String::from("apr-approve-1"),
            op_digest: digest.clone(),
            policy_digest: helper_policy_digest(),
            summary: String::from("test approval"),
            approved_by_uid: 1000,
            created_at_unix: 900,
            expires_at_unix: 2_000,
            used_at_unix: None,
        }],
        pending: Vec::new(),
    };
    std::fs::write(
        &store_path,
        serde_json::to_string_pretty(&store).expect("test fixture"),
    )
    .expect("test fixture");
    let executed = handle_channel_request(
        request(HelperChannelAction::Execute { op: remove.clone() }),
        &config,
        &host,
        1000,
    );
    assert!(executed.ok, "{executed:?}");
    let receipt = executed.receipt.as_ref().expect("receipt");
    assert!(receipt.executed && receipt.verified);
    assert_eq!(receipt.op_digest, expected_op_digest);
    assert!(!host
        .accounts
        .lock()
        .expect("test fixture")
        .contains_key("stageaccount"));
    let persisted: HelperApprovalStore =
        serde_json::from_str(&std::fs::read_to_string(&store_path).expect("test fixture"))
            .expect("test fixture");
    assert!(persisted.records[0].used_at_unix.is_some());

    // Single-use: replay is refused.
    host.add_account("stageaccount", 502, false);
    let replay = handle_channel_request(
        request(HelperChannelAction::Execute { op: remove }),
        &config,
        &host,
        1000,
    );
    assert!(!replay.ok);
    assert_eq!(replay.code.as_deref(), Some("policy.approval_required"));

    // Approval bound to one operation/digest does not authorize another op.
    store.records[0].used_at_unix = None;
    let other_op = HelperOp::RemoveStageAccount {
        account: String::from("stageaccount"),
        uid: 503,
    };
    let other_preview =
        stage_core::helper::preview_helper_op(other_op.clone(), 1_000, None).expect("test fixture");
    store.records[0].op_digest =
        helper_approval_digest(&other_op, &other_preview.details).expect("digest");
    std::fs::write(
        &store_path,
        serde_json::to_string_pretty(&store).expect("test fixture"),
    )
    .expect("test fixture");
    let mismatch = handle_channel_request(
        request(HelperChannelAction::Execute {
            op: HelperOp::RemoveStageAccount {
                account: String::from("stageaccount"),
                uid: 502,
            },
        }),
        &config,
        &host,
        1000,
    );
    assert!(!mismatch.ok);
    assert_eq!(mismatch.code.as_deref(), Some("policy.approval_required"));

    // Wrong peer uid is denied; root/owner ping works and carries binding receipt data.
    let denied = handle_channel_request(request(HelperChannelAction::Ping), &config, &host, 1001);
    assert!(!denied.ok);
    assert_eq!(denied.code.as_deref(), Some("policy.peer_denied"));
    let ping = handle_channel_request(request(HelperChannelAction::Ping), &config, &host, 0);
    assert!(ping.ok, "{ping:?}");
    assert_eq!(
        ping.policy_digest.as_deref(),
        Some(helper_policy_digest().as_str())
    );
    assert_eq!(ping.stage_account.as_deref(), Some("stageaccount"));
    assert_eq!(ping.stage_uid, Some(502));
    cleanup(&root);
}

#[test]
fn channel_create_admin_grant_requires_approval_root_and_verifies_admin() {
    let root = temp_root("admin");
    let config = test_config(&root);
    let host = FakeHost::new(true, 0);
    let create_admin = HelperOp::CreateStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
        full_name: String::from("Stage Account"),
        admin: true,
    };
    let refused = handle_channel_request(
        request(HelperChannelAction::Execute {
            op: create_admin.clone(),
        }),
        &config,
        &host,
        1000,
    );
    assert!(!refused.ok);
    assert_eq!(refused.code.as_deref(), Some("policy.approval_required"));

    std::fs::create_dir_all(&config.state_dir).expect("test fixture");
    #[cfg(unix)]
    {
        std::fs::set_permissions(&config.state_dir, std::fs::Permissions::from_mode(0o700))
            .expect("test fixture");
    }
    let store_path = config.state_dir.join("helper-approvals.json");
    let create_admin_preview =
        stage_core::helper::preview_helper_op(create_admin.clone(), 1_000, None)
            .expect("test fixture");
    let store = HelperApprovalStore {
        schema_version: 1,
        records: vec![HelperApprovalRecord {
            id: String::from("apr-admin"),
            op_digest: helper_approval_digest(&create_admin, &create_admin_preview.details)
                .expect("digest"),
            policy_digest: helper_policy_digest(),
            summary: String::from("approved admin grant"),
            approved_by_uid: 1000,
            created_at_unix: 900,
            expires_at_unix: 2_000,
            used_at_unix: None,
        }],
        pending: Vec::new(),
    };
    std::fs::write(
        &store_path,
        serde_json::to_string_pretty(&store).expect("test fixture"),
    )
    .expect("test fixture");

    // Non-root euid cannot run mutating operations even with an approval record.
    let non_root = FakeHost::new(true, 501);
    let refused_root = handle_channel_request(
        request(HelperChannelAction::Execute {
            op: create_admin.clone(),
        }),
        &config,
        &non_root,
        1000,
    );
    assert!(!refused_root.ok);
    assert_eq!(
        refused_root.code.as_deref(),
        Some("policy.helper_op_unapproved")
    );
    assert!(non_root.accounts.lock().expect("test fixture").is_empty());

    // Approved admin create grants admin (approved admin grant) and is verified.
    let created = handle_channel_request(
        request(HelperChannelAction::Execute { op: create_admin }),
        &config,
        &host,
        1000,
    );
    assert!(created.ok, "{created:?}");
    assert_eq!(
        host.accounts
            .lock()
            .expect("test fixture")
            .get("stageaccount")
            .copied(),
        Some((502, true))
    );

    // A non-admin create cannot leave an admin account behind.
    let host2 = FakeHost::new(true, 0);
    host2.add_account("stageaccount", 502, true);
    let create_nonadmin = HelperOp::CreateStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
        full_name: String::from("Stage Account"),
        admin: false,
    };
    let refused_existing = handle_channel_request(
        request(HelperChannelAction::Execute {
            op: create_nonadmin.clone(),
        }),
        &config,
        &host2,
        1000,
    );
    assert!(!refused_existing.ok);
    assert_eq!(
        refused_existing.code.as_deref(),
        Some("session.account_locked")
    );
    cleanup(&root);
}

#[test]
fn channel_absence_operation_round_trips_without_side_effects() {
    let root = temp_root("absent");
    let config = test_config(&root);
    let host = FakeHost::new(true, 501);
    host.add_account("consoleowner", 501, false);
    let op = HelperOp::VerifyStageAccountAbsent {
        account: String::from("stageaccount"),
        uid: 502,
    };
    let response = handle_channel_request(
        request(HelperChannelAction::Execute { op }),
        &config,
        &host,
        1000,
    );
    assert!(response.ok, "{response:?}");
    let receipt = response.receipt.expect("receipt");
    assert!(receipt.executed && receipt.verified);
    assert!(host.commands().iter().all(|argv| !matches!(
        argv.first().map(String::as_str),
        Some("/usr/sbin/sysadminctl" | "/bin/rm")
    )));
    cleanup(&root);
}

#[test]
fn channel_absence_verification_pre_observes_configured_account_and_bound_uid() {
    let root = temp_root("absentbind");
    let config = test_config(&root);
    let host = FakeHost::new(true, 0);
    host.add_account("consoleowner", 501, false);
    host.add_account("stageaccount", 502, false);
    let present = handle_channel_request(
        request(HelperChannelAction::Plan {
            op: HelperOp::VerifyStageAccountAbsent {
                account: String::from("stageaccount"),
                uid: 502,
            },
        }),
        &config,
        &host,
        1000,
    );
    assert!(
        !present.ok,
        "present stage account must fail pre-observation"
    );
    assert_eq!(present.code.as_deref(), Some("session.account_locked"));
    let wrong_target = handle_channel_request(
        request(HelperChannelAction::Plan {
            op: HelperOp::VerifyStageAccountAbsent {
                account: String::from("other"),
                uid: 502,
            },
        }),
        &config,
        &host,
        1000,
    );
    assert!(!wrong_target.ok);
    assert_eq!(
        wrong_target.code.as_deref(),
        Some("policy.helper_op_unapproved")
    );
    cleanup(&root);
}

#[test]
fn helper_channel_plan_and_execute_updates_flock_the_approval_store() {
    let root = temp_root("approval-lock");
    let config = test_config(&root);
    let host = FakeHost::new(true, 0);
    host.add_account("stageaccount", 502, false);
    let op = HelperOp::RemoveStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
    };
    let lock_path = stage_core::helper::helper_approval_lock_path(&config.state_dir);
    if let Some(parent) = lock_path.parent() {
        stage_platform::store::create_private_dir_checked(
            parent,
            stage_platform::unix::current_uid().expect("test fixture"),
        )
        .expect("test fixture");
    }
    let held = stage_platform::store::lock_exclusive(&lock_path).expect("test fixture");
    let config_thread = config.clone();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let host = FakeHost::new(true, 0);
        host.add_account("stageaccount", 502, false);
        started_tx.send(()).expect("test fixture");
        let result = handle_channel_request(
            request(HelperChannelAction::Plan { op }),
            &config_thread,
            &host,
            1000,
        );
        result_tx.send(result).expect("test fixture");
    });
    started_rx.recv().expect("test fixture");
    assert!(
        matches!(
            result_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ),
        "approval store update must block while the store flock is held"
    );
    drop(held);
    let response = result_rx.recv().expect("plan completes after lock release");
    assert!(response.ok, "{response:?}");
    handle.join().expect("test fixture");
    let store: HelperApprovalStore = serde_json::from_str(
        &std::fs::read_to_string(stage_core::helper::helper_approval_store_path(
            &config.state_dir,
        ))
        .expect("test fixture"),
    )
    .expect("test fixture");
    assert_eq!(store.pending.len(), 1);
    assert!(lock_path.exists(), "approval lock file is never unlinked");
    cleanup(&root);
}

#[test]
fn helper_tool_output_parsers_reject_empty_malformed_and_truncated_outputs() {
    for (name, payload) in [
        ("empty", ""),
        ("malformed", "not launchctl output\n"),
        (
            "truncated",
            "disabled services = {\n\t\"com.example.x\" => true\n",
        ),
        (
            "bad-state",
            "disabled services = {\n\t\"com.example.x\" => maybe\n}\n",
        ),
    ] {
        let root = temp_root("parse");
        let config = test_config(&root);
        let host = FakeHost::new(true, 0);
        host.add_account("stageaccount", 502, false);
        host.override_command(
            "/bin/launchctl",
            "print-disabled",
            CommandOutput::succeed(payload),
        );
        let response = handle_channel_request(
            request(HelperChannelAction::Execute {
                op: HelperOp::SnapshotBaseline {
                    account: String::from("stageaccount"),
                    uid: 502,
                },
            }),
            &config,
            &host,
            1000,
        );
        assert!(!response.ok, "launchctl {name} must fail: {response:?}");
        assert_eq!(response.code.as_deref(), Some("host.command_failed"));
        assert!(
            !config.state_dir.join("baseline-502.json").exists(),
            "malformed launchctl output must not persist a zero-label baseline"
        );
        cleanup(&root);
    }
    for (name, groups) in [("empty", ""), ("malformed", "staff bad/group\n")] {
        let root = temp_root("idparse");
        let config = test_config(&root);
        let host = FakeHost::new(true, 0);
        host.add_account("stageaccount", 502, false);
        host.override_command("/usr/bin/id", "-Gn", CommandOutput::succeed(groups));
        let response = handle_channel_request(
            request(HelperChannelAction::Plan {
                op: HelperOp::SnapshotBaseline {
                    account: String::from("stageaccount"),
                    uid: 502,
                },
            }),
            &config,
            &host,
            1000,
        );
        assert!(!response.ok, "id -Gn {name} must fail: {response:?}");
        assert_eq!(response.code.as_deref(), Some("host.command_failed"));
        cleanup(&root);
    }
    for (name, payload) in [("empty", ""), ("truncated", "not-a-uid /bin/x\n")] {
        let root = temp_root("psparse");
        let config = test_config(&root);
        let host = FakeHost::new(true, 0);
        host.add_account("stageaccount", 502, false);
        host.override_command("/bin/ps", "-axo", CommandOutput::succeed(payload));
        let response = handle_channel_request(
            request(HelperChannelAction::Execute {
                op: HelperOp::LogoutStageSession {
                    account: String::from("stageaccount"),
                    uid: 502,
                },
            }),
            &config,
            &host,
            1000,
        );
        assert!(!response.ok, "ps {name} must fail: {response:?}");
        assert_eq!(response.code.as_deref(), Some("host.command_failed"));
        cleanup(&root);
    }
    for (name, payload) in [("empty", ""), ("malformed", "bad record line\n")] {
        let root = temp_root("dsclparse");
        let config = test_config(&root);
        let host = FakeHost::new(true, 0);
        host.add_account("consoleowner", 501, false);
        host.override_command("/usr/bin/dscl", "-list", CommandOutput::succeed(payload));
        let response = handle_channel_request(
            request(HelperChannelAction::Execute {
                op: HelperOp::VerifyStageAccountAbsent {
                    account: String::from("stageaccount"),
                    uid: 502,
                },
            }),
            &config,
            &host,
            1000,
        );
        assert!(!response.ok, "dscl {name} must fail: {response:?}");
        assert_eq!(response.code.as_deref(), Some("host.command_failed"));
        cleanup(&root);
    }
}

#[test]
fn bounded_channel_reads_reject_oversize_and_socket_is_owner_only() {
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    let root = temp_root("bounded");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).expect("test fixture");
    let uid = stage_platform::unix::current_uid().expect("test fixture");
    let socket = root.join("h.sock");
    let listener = bind_helper_socket(&socket, uid, uid).expect("bind helper socket");
    let metadata = std::fs::symlink_metadata(&socket).expect("test fixture");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let leftovers: Vec<_> = std::fs::read_dir(&root)
        .expect("test fixture")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name() != "h.sock")
        .map(|entry| entry.file_name())
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary socket names leaked: {leftovers:?}"
    );
    let _ = listener;

    // Socket buffers are kernel-sized (a few KB on macOS), so the oversize frame is written
    // from its own thread while the bounded reader drains it.
    let (mut writer, reader) = UnixStream::pair().expect("test fixture");
    let oversize = vec![b'x'; stage_helper::MAX_CHANNEL_LINE_BYTES + 64];
    let sender = std::thread::spawn(move || {
        writer.write_all(&oversize)?;
        writer.write_all(b"\n")?;
        writer.flush()
    });
    let error = read_channel_request_bounded(&reader).unwrap_err();
    assert!(format!("{error:#}").contains("size limit"));
    // The reader stops at the limit; closing it releases a writer still holding bytes.
    drop(reader);
    let _sent = sender.join().expect("writer thread");
    cleanup(&root);
}

#[test]
fn every_op_rendered_actions_equal_executor_commands_and_approval_render() {
    use stage_core::helper::{HelperApprovalRequest, HelperBaselineRecord};

    let account = String::from("stageaccount");
    let uid = 502u32;
    let now = 1_000u64;
    let ops = vec![
        HelperOp::CreateStageAccount {
            account: account.clone(),
            uid,
            full_name: String::from("Stage Account"),
            admin: false,
        },
        HelperOp::CreateStageAccount {
            account: account.clone(),
            uid,
            full_name: String::from("Stage Account"),
            admin: true,
        },
        HelperOp::RemoveStageAccount {
            account: account.clone(),
            uid,
        },
        HelperOp::SeedGoldenHome {
            account: account.clone(),
            uid,
            profile_hash: String::from("abc123"),
            prelogin_disable_labels: vec![String::from("com.apple.mediaremoteagent")],
        },
        HelperOp::ResetHomeFromGolden {
            account: account.clone(),
            uid,
            golden_home_tag: String::from("golden-1"),
        },
        HelperOp::VerifyStageAccount {
            account: account.clone(),
            uid,
        },
        HelperOp::VerifyStageAccountAbsent {
            account: account.clone(),
            uid,
        },
        HelperOp::VerifyGoldenHome {
            account: account.clone(),
            uid,
            golden_home_tag: String::from("golden-1"),
        },
        HelperOp::SnapshotBaseline {
            account: account.clone(),
            uid,
        },
        HelperOp::RestoreBaseline {
            account: account.clone(),
            uid,
        },
        HelperOp::VerifyBaseline {
            account: account.clone(),
            uid,
        },
        HelperOp::LogoutStageSession {
            account: account.clone(),
            uid,
        },
        HelperOp::ApplyFirewallRules {
            uid,
            allow_localhost_only: true,
        },
        HelperOp::ApplyFirewallRules {
            uid,
            allow_localhost_only: false,
        },
        HelperOp::SeedTccApproval {
            account: account.clone(),
            uid,
            service: String::from("screen_capture"),
            bundle_id: String::from("com.example.app"),
        },
    ];
    let root = temp_root("actions-match");
    for (index, op) in ops.into_iter().enumerate() {
        let baseline_record =
            matches!(op, HelperOp::RestoreBaseline { .. }).then(|| HelperBaselineRecord {
                schema_version: 1,
                uid,
                disabled_labels: Vec::new(),
                snapshot_at_unix: now,
            });
        let state_dir_placeholder = root.join(format!("case-{index}-state-pre"));
        let state_dir = root.join(format!("case-{index}-state"));
        let observed_owned =
            matches!(op, HelperOp::RestoreBaseline { .. }).then(Vec::<String>::new);
        let observed = observed_owned.as_deref();
        let plan = stage_core::helper::preview_helper_op_with_context(
            op.clone(),
            now,
            None,
            baseline_record.as_ref(),
            &state_dir,
            observed,
        )
        .expect("preview");
        let actions = stage_core::helper::helper_actions_with_context(
            &op,
            baseline_record.as_ref(),
            &state_dir,
            observed,
        )
        .expect("actions");
        assert_eq!(
            plan.details, actions,
            "details must be the shared action list: {op:?}"
        );
        match &op {
            HelperOp::SeedGoldenHome { uid, .. } => {
                assert_eq!(
                    plan.details.launchd_labels,
                    vec![format!("gui/{uid}/com.apple.mediaremoteagent")],
                    "seed labels must render the executed uid domain"
                );
            }
            HelperOp::ApplyFirewallRules {
                uid,
                allow_localhost_only,
            } => {
                let suffix = if *allow_localhost_only {
                    "localhost"
                } else {
                    "open"
                };
                assert_eq!(
                    plan.details.files,
                    vec![format!("/etc/stage/pf/{uid}-{suffix}.conf")]
                );
            }
            _ => {}
        }

        std::fs::remove_dir_all(&state_dir_placeholder).ok();
        stage_platform::store::create_private_dir_checked(
            &state_dir,
            stage_platform::unix::current_uid().expect("test fixture"),
        )
        .expect("test fixture");
        let host = FakeHost::new(true, 0);
        host.add_account("consoleowner", 501, false);
        if matches!(op, HelperOp::VerifyStageAccount { .. }) {
            host.add_account(&account, uid, false);
        }
        host.override_command(
            "/bin/ls",
            "-ld",
            CommandOutput::succeed("-rwxr-xr-x 1 root wheel 0 Jan 1 00:00 /path\n"),
        );
        host.override_command("/bin/ps", "-axo", CommandOutput::succeed("0 /sbin/init\n"));
        if matches!(
            op,
            HelperOp::RestoreBaseline { .. } | HelperOp::VerifyBaseline { .. }
        ) {
            let record = HelperBaselineRecord {
                schema_version: 1,
                uid,
                disabled_labels: Vec::new(),
                snapshot_at_unix: now,
            };
            std::fs::write(
                state_dir.join(format!("baseline-{uid}.json")),
                serde_json::to_string_pretty(&record).expect("test fixture"),
            )
            .expect("test fixture");
        }
        if matches!(op, HelperOp::SeedGoldenHome { .. }) {
            let trim = stage_core::security::trim_state::trim_dir(&state_dir);
            stage_platform::store::create_private_dir_checked(
                &trim,
                stage_platform::unix::current_uid().expect("test fixture"),
            )
            .expect("test fixture");
            let prov = stage_core::security::trim_state::ProvisioningRecord {
                schema_version: stage_core::security::trim_state::PROVISIONING_SCHEMA_VERSION,
                uid,
                created_at: now,
                seeded: false,
                profile_hash: None,
                twin_entries_sha256: None,
            };
            let prov_path = stage_core::security::trim_state::provisioning_path(&state_dir, uid);
            stage_platform::store::write_atomic_private(
                &prov_path,
                serde_json::to_vec(&prov).expect("test fixture").as_slice(),
                0o600,
            )
            .expect("test fixture");
        }
        let fake_fs = FakeHomeResetFs::default();
        stage_helper::execute_channel_op_with_fs(&host, &op, &plan, &state_dir, now, &fake_fs)
            .unwrap_or_else(|error| panic!("execute {op:?}: {error:#}"));
        let executed = host.commands();
        if matches!(op, HelperOp::ResetHomeFromGolden { .. }) {
            let fs_events = fake_fs.events.lock().expect("test fixture").clone();
            assert!(
                fs_events.iter().any(|event| event.starts_with("fs:rename")),
                "{fs_events:?}"
            );
            assert!(
                executed
                    .iter()
                    .any(|argv| argv.first().map(String::as_str) == Some("/usr/bin/ditto")),
                "{executed:?}"
            );
            assert!(
                fake_fs
                    .planted_touched
                    .lock()
                    .expect("test fixture")
                    .is_empty(),
                "home reset touched planted old-home paths"
            );
        } else {
            if matches!(op, HelperOp::SeedGoldenHome { .. }) {
                let fs_events = fake_fs.events.lock().expect("test fixture").clone();
                assert!(
                    fs_events
                        .iter()
                        .any(|event| event.starts_with("fs:prepare-golden-home")),
                    "seed golden home must route through secure_fs: {fs_events:?}"
                );
            }
            let expected_executed: Vec<Vec<String>> = plan
                .details
                .commands
                .iter()
                .filter(|argv| {
                    !(matches!(op, HelperOp::SeedGoldenHome { .. })
                        && argv.first().map(String::as_str)
                            == Some(stage_core::helper::HELPER_INTERNAL_PROGRAM)
                        && argv.get(1).map(String::as_str) == Some("prepare-golden-home"))
                })
                .map(|argv| {
                    if argv.first().map(String::as_str)
                        == Some(stage_core::helper::HELPER_INTERNAL_PROGRAM)
                        && argv.get(1).map(String::as_str) == Some("run-as-uid")
                    {
                        argv[7..].to_vec()
                    } else {
                        argv.clone()
                    }
                })
                .collect();
            assert_eq!(
                executed, expected_executed,
                "rendered command actions must equal executor commands for {op:?}"
            );
        }
        let request = HelperApprovalRequest::from_plan(&op, &plan, now).expect("approval request");
        let rendered = request.render_summary();
        for file in &plan.details.files {
            assert!(
                rendered.contains(file),
                "approval render missing file {file} for {op:?}: {rendered}"
            );
        }
        for label in &plan.details.launchd_labels {
            assert!(
                rendered.contains(label),
                "approval render missing label {label} for {op:?}: {rendered}"
            );
        }
    }
    cleanup(&root);
}

#[test]
fn restore_baseline_actions_are_concrete_from_snapshot_and_executor_uses_only_them() {
    use stage_core::helper::{helper_actions_with_context, HelperBaselineRecord};

    let root = temp_root("restore-concrete");
    let config = test_config(&root);
    let uid = 502u32;
    let now = 1_000u64;
    let baseline = HelperBaselineRecord {
        schema_version: 1,
        uid,
        disabled_labels: vec![
            String::from("com.example.two"),
            String::from("com.example.one"),
        ],
        snapshot_at_unix: now,
    };
    let state_dir = config.state_dir.clone();
    stage_platform::store::create_private_dir_checked(
        &state_dir,
        stage_platform::unix::current_uid().expect("test fixture"),
    )
    .expect("test fixture");
    std::fs::write(
        state_dir.join(format!("baseline-{uid}.json")),
        serde_json::to_string_pretty(&baseline).expect("test fixture"),
    )
    .expect("test fixture");
    let op = HelperOp::RestoreBaseline {
        account: String::from("stageaccount"),
        uid,
    };
    let actions =
        helper_actions_with_context(&op, Some(&baseline), &state_dir, Some(&[])).expect("actions");
    let expected_commands = vec![
        vec![
            String::from("/bin/launchctl"),
            String::from("disable"),
            format!("gui/{uid}/com.example.one"),
        ],
        vec![
            String::from("/bin/launchctl"),
            String::from("disable"),
            format!("gui/{uid}/com.example.two"),
        ],
        vec![
            String::from("/bin/launchctl"),
            String::from("print-disabled"),
            format!("gui/{uid}"),
        ],
    ];
    assert_eq!(actions.commands, expected_commands);
    assert_eq!(
        actions.launchd_labels,
        vec![
            format!("gui/{uid}/com.example.one"),
            format!("gui/{uid}/com.example.two"),
            format!("gui/{uid}"),
        ]
    );

    let host = FakeHost::new(true, 0);
    host.add_account("stageaccount", uid, false);
    host.add_account("consoleowner", 501, false);
    let plan_response = handle_channel_request(
        request(HelperChannelAction::Plan { op: op.clone() }),
        &config,
        &host,
        1000,
    );
    assert!(plan_response.ok, "{plan_response:?}");
    let plan = plan_response.plan.expect("plan");
    assert_eq!(plan.details.commands, expected_commands);
    let rendered = plan_response
        .approval_request
        .as_ref()
        .map(|request| request.render_summary())
        .unwrap_or_else(|| plan.details.launchd_labels.join(","));
    assert!(
        rendered.contains(&format!("gui/{uid}/com.example.one")),
        "{rendered}"
    );
    assert!(
        rendered.contains(&format!("gui/{uid}/com.example.two")),
        "{rendered}"
    );

    host.commands.lock().expect("test fixture").clear();
    host.override_command(
        "/bin/launchctl",
        "print-disabled",
        CommandOutput::succeed(
            "disabled services = {\n\t\"com.example.one\" => true\n\t\"com.example.two\" => true\n}\n",
        ),
    );
    stage_helper::execute_channel_op(&host, &op, &plan, &state_dir, now).expect("execute restore");
    assert_eq!(
        host.commands(),
        expected_commands,
        "executor must run only the rendered concrete action list"
    );

    // Invalid and protected baseline labels are refused while building actions/plans.
    for labels in [
        vec![String::from("bad label")],
        vec![String::from("com.apple.Finder")],
    ] {
        let bad = HelperBaselineRecord {
            schema_version: 1,
            uid,
            disabled_labels: labels,
            snapshot_at_unix: now,
        };
        assert!(
            helper_actions_with_context(&op, Some(&bad), &state_dir, Some(&[])).is_err(),
            "invalid baseline labels must be refused"
        );
        assert!(stage_core::helper::preview_helper_op_with_context(
            op.clone(),
            now,
            None,
            Some(&bad),
            &state_dir,
            Some(&[])
        )
        .is_err());
    }
    cleanup(&root);
}

#[test]
fn changed_action_builder_output_refuses_existing_approval() {
    let op = HelperOp::CreateStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
        full_name: String::from("Stage Account"),
        admin: true,
    };
    let plan =
        stage_core::helper::preview_helper_op(op.clone(), 1_000, None).expect("test fixture");
    let request =
        stage_core::helper::HelperApprovalRequest::from_plan(&op, &plan, 1_000).expect("pending");
    let mut store = HelperApprovalStore {
        schema_version: 1,
        records: vec![HelperApprovalRecord {
            id: String::from("apr-action-digest"),
            op_digest: request.digest.clone(),
            policy_digest: helper_policy_digest(),
            summary: String::from("approved"),
            approved_by_uid: 1000,
            created_at_unix: 900,
            expires_at_unix: 2_000,
            used_at_unix: None,
        }],
        pending: Vec::new(),
    };
    let mut changed = plan.details.clone();
    changed.commands.push(vec![
        String::from("/usr/sbin/dseditgroup"),
        String::from("extra"),
    ]);
    let (code, message) =
        stage_helper::consume_matching_approval(&mut store, &op, &changed, 1_000).unwrap_err();
    assert_eq!(code, stage_core::error::ErrorCode::PolicyApprovalRequired);
    assert!(message.contains("no unused approval"), "{message}");
    assert!(store.records[0].used_at_unix.is_none());
    stage_helper::consume_matching_approval(&mut store, &op, &plan.details, 1_000)
        .expect("unchanged action list still matches approval");
}

#[test]
fn helper_plan_and_execute_work_over_inprocess_channel_without_spawning_server() {
    let root = temp_root("inproc");
    let config = test_config(&root);
    let host = FakeHost::new(true, 0);
    host.add_account("stageaccount", 502, false);
    let op = HelperOp::VerifyStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
    };
    let response = handle_channel_request(
        request(HelperChannelAction::Execute { op }),
        &config,
        &host,
        1000,
    );
    assert!(response.ok, "{response:?}");
    assert!(response
        .receipt
        .as_ref()
        .is_some_and(|receipt| receipt.verified));
    cleanup(&root);
}

#[test]
fn home_reset_executor_runs_exact_canonical_order_and_never_touches_planted_old_home_entries() {
    use stage_core::helper::{preview_helper_op_with_context, HelperOp, HELPER_INTERNAL_PROGRAM};

    let root = temp_root("reset-order");
    let state_dir = root.join("state");
    stage_platform::store::create_private_dir_checked(
        &state_dir,
        stage_platform::unix::current_uid().expect("test fixture"),
    )
    .expect("test fixture");
    let op = HelperOp::ResetHomeFromGolden {
        account: String::from("stageaccount"),
        uid: 502,
        golden_home_tag: String::from("golden-1"),
    };
    let plan = preview_helper_op_with_context(op.clone(), 1_000, None, None, &state_dir, None)
        .expect("plan");
    let events = std::sync::Arc::new(Mutex::new(Vec::new()));
    let host = FakeHost::new(true, 0).with_events(events.clone());
    host.add_account("stageaccount", 502, false);
    host.add_account("consoleowner", 501, false);
    let fs = FakeHomeResetFs {
        events: events.clone(),
        planted_touched: Mutex::new(Vec::new()),
        gate: Mutex::new(None),
    };
    stage_helper::execute_channel_op_with_fs(&host, &op, &plan, &state_dir, 1_000, &fs)
        .expect("execute reset");
    assert!(
        fs.planted_touched.lock().expect("test fixture").is_empty(),
        "chown/chmod/ditto/delete must never target planted old-home entries"
    );
    let expected: Vec<String> = plan
        .details
        .commands
        .iter()
        .map(|argv| {
            if argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM) {
                if argv.get(1).map(String::as_str) == Some("verify-session-logged-out") {
                    String::from("run:/bin/ps -axo uid=,comm=")
                } else {
                    format!("fs:{}", argv[1..].join(" "))
                }
            } else {
                format!("run:{}", argv.join(" "))
            }
        })
        .collect();
    // Fake chown logs the resolved gid, so compare every step except the gid value in order.
    let actual = events.lock().expect("test fixture").clone();
    let old_home = format!("/{}/{}", "Users", "stageaccount");
    assert_eq!(actual.len(), expected.len(), "{actual:?}\n{expected:?}");
    for (got, want) in actual.iter().zip(expected.iter()) {
        if want.starts_with("fs:chown-tree-no-follow") {
            assert!(
                got.starts_with("fs:chown-tree-no-follow --path ")
                    && got.contains("--uid 502 --gid "),
                "got={got} want={want}"
            );
            assert!(
                !got.contains(&old_home),
                "chown must target staging only: {got}"
            );
        } else {
            assert_eq!(got, want);
        }
    }
    // Quarantine rename precedes fresh copy, no-follow chown precedes install rename, delete last.
    let index = |needle: &str| {
        actual
            .iter()
            .position(|event| event.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}: {actual:?}"))
    };
    assert!(index("--to ") < index("run:/usr/bin/ditto"));
    let quarantine_rename = actual
        .iter()
        .position(|event| event.starts_with(&format!("fs:rename --from {old_home}")))
        .expect("quarantine rename");
    let copy = index("run:/usr/bin/ditto");
    let chown = index("fs:chown-tree-no-follow");
    let install = actual
        .iter()
        .position(|event| event.ends_with(&format!("--to {old_home}")))
        .expect("install rename");
    let delete = index("fs:remove-tree-no-follow");
    assert!(quarantine_rename < copy, "{actual:?}");
    assert!(copy < chown, "{actual:?}");
    assert!(chown < install, "{actual:?}");
    assert!(install < delete, "{actual:?}");
    assert!(
        !actual
            .iter()
            .any(|event| event.starts_with("fs:chmod") && event.contains(&old_home)),
        "{actual:?}"
    );
    cleanup(&root);
}

#[test]
fn seed_tcc_executor_drops_to_stage_uid_and_rejects_root_inner_program() {
    let root = temp_root("tcc-uid");
    let config = test_config(&root);
    let op = stage_core::helper::HelperOp::SeedTccApproval {
        account: String::from("stageaccount"),
        uid: 502,
        service: String::from("screen_capture"),
        bundle_id: String::from("com.example.app"),
    };
    let preview = stage_core::helper::preview_helper_op_with_context(
        op.clone(),
        1_000,
        None,
        None,
        &config.state_dir,
        None,
    )
    .expect("preview tcc");
    let events = std::sync::Arc::new(Mutex::new(Vec::new()));
    let host = FakeHost::new(true, 0).with_events(events.clone());
    host.add_account("stageaccount", 502, false);
    let plan = handle_channel_request(
        request(HelperChannelAction::Plan { op: op.clone() }),
        &config,
        &host,
        1_000,
    );
    assert!(plan.ok, "{plan:?}");
    let plan = plan.plan.expect("plan");
    assert_eq!(plan.details, preview.details);
    let response = {
        let preview = stage_core::helper::preview_helper_op_with_context(
            op.clone(),
            1_000,
            None,
            None,
            &config.state_dir,
            None,
        )
        .expect("preview");
        let approval_request =
            stage_core::helper::HelperApprovalRequest::from_plan(&op, &preview, 1_000)
                .expect("approval request");
        let state_dir = config.state_dir.clone();
        stage_platform::store::create_private_dir_checked(
            &state_dir,
            stage_platform::unix::current_uid().expect("test fixture"),
        )
        .expect("test fixture");
        let mut store = stage_core::helper::HelperApprovalStore::default();
        store
            .records
            .push(stage_core::helper::HelperApprovalRecord {
                id: String::from("apr-tcc"),
                op_digest: approval_request.digest.clone(),
                policy_digest: stage_core::helper::helper_policy_digest(),
                summary: approval_request.summary.clone(),
                approved_by_uid: 1000,
                created_at_unix: 900,
                expires_at_unix: 2_000,
                used_at_unix: None,
            });
        std::fs::write(
            config.state_dir.join("helper-approvals.json"),
            serde_json::to_string_pretty(&store).expect("test fixture"),
        )
        .expect("test fixture");
        handle_channel_request(
            request(HelperChannelAction::Execute { op: op.clone() }),
            &config,
            &host,
            1_000,
        )
    };
    assert!(response.ok, "{response:?}");
    let recorded = events.lock().expect("test fixture").clone();
    assert!(
        recorded.iter().any(|event| event.starts_with("run-as-uid:502:")
            && event.contains("/usr/bin/sqlite3")),
        "sqlite3 must run through the stage-uid drop: {recorded:?}"
    );

    // A tampered action list naming a different executable is refused before spawn.
    let mut tampered = plan.clone();
    for argv in &mut tampered.details.commands {
        if argv.first().map(String::as_str) == Some(stage_core::helper::HELPER_INTERNAL_PROGRAM) {
            let program_index = argv
                .iter()
                .position(|arg| arg == "/usr/bin/sqlite3")
                .expect("sqlite3 arg");
            argv[program_index] = String::from("/usr/bin/id");
        }
    }
    let error = stage_helper::execute_channel_op(&host, &op, &tampered, &config.state_dir, 1_000)
        .expect_err("tampered internal command must be refused");
    assert!(
        format!("{error:#}").contains("only allows /usr/bin/sqlite3"),
        "{error:#}"
    );
    cleanup(&root);
}

#[test]
fn restore_baseline_plan_observes_current_disabled_and_enables_post_snapshot_labels() {
    use stage_core::helper::{
        helper_actions_with_context, helper_approval_digest, HelperBaselineRecord, HelperOp,
    };

    let root = temp_root("restore-observed");
    let config = test_config(&root);
    let uid = 502u32;
    let baseline = HelperBaselineRecord {
        schema_version: 1,
        uid,
        disabled_labels: vec![String::from("com.example.baseline")],
        snapshot_at_unix: 1_000,
    };
    stage_platform::store::create_private_dir_checked(
        &config.state_dir,
        stage_platform::unix::current_uid().expect("test fixture"),
    )
    .expect("test fixture");
    std::fs::write(
        config.state_dir.join(format!("baseline-{uid}.json")),
        serde_json::to_string_pretty(&baseline).expect("test fixture"),
    )
    .expect("test fixture");
    let host = FakeHost::new(true, 0);
    host.add_account("stageaccount", uid, false);
    host.add_account("consoleowner", 501, false);
    host.override_command(
        "/bin/launchctl",
        "print-disabled",
        CommandOutput::succeed(
            "disabled services = {\n  \"com.example.baseline\" => true\n  \"com.example.after\" => true\n  \"com.apple.Finder\" => false\n}\n",
        ),
    );
    let op = HelperOp::RestoreBaseline {
        account: String::from("stageaccount"),
        uid,
    };
    let response = handle_channel_request(
        request(HelperChannelAction::Plan { op: op.clone() }),
        &config,
        &host,
        1_000,
    );
    assert!(response.ok, "{response:?}");
    let plan = response.plan.expect("plan");
    let expected_commands = vec![
        vec![
            String::from("/bin/launchctl"),
            String::from("disable"),
            format!("gui/{uid}/com.example.baseline"),
        ],
        vec![
            String::from("/bin/launchctl"),
            String::from("enable"),
            format!("gui/{uid}/com.example.after"),
        ],
        vec![
            String::from("/bin/launchctl"),
            String::from("print-disabled"),
            format!("gui/{uid}"),
        ],
    ];
    assert_eq!(plan.details.commands, expected_commands);
    assert_eq!(
        plan.details.launchd_labels,
        vec![
            format!("gui/{uid}/com.example.baseline"),
            format!("gui/{uid}/com.example.after"),
            format!("gui/{uid}"),
        ]
    );
    let digest = helper_approval_digest(&op, &plan.details).expect("digest");
    assert_eq!(
        response.approval_digest, None,
        "restore-baseline is not approval-gated; its action digest is still computed and bound"
    );
    // The plan-time observation is part of the digest: a plan with no post-snapshot labels
    // differs, and omitting the observation entirely is refused rather than treated as empty.
    let without_post_snapshot_enables =
        helper_actions_with_context(&op, Some(&baseline), &config.state_dir, Some(&[]))
            .expect("observed-empty actions");
    assert_ne!(
        digest,
        helper_approval_digest(&op, &without_post_snapshot_enables).expect("digest")
    );
    assert!(helper_actions_with_context(&op, Some(&baseline), &config.state_dir, None).is_err());

    // Executor consumes the exact plan including the enable command.
    let override_host = FakeHost::new(true, 0);
    override_host.add_account("stageaccount", uid, false);
    override_host.add_account("consoleowner", 501, false);
    override_host.override_command(
        "/bin/launchctl",
        "print-disabled",
        CommandOutput::succeed("disabled services = {\n  \"com.example.baseline\" => true\n}\n"),
    );
    let observed_plan = stage_core::helper::preview_helper_op_with_context(
        op.clone(),
        1_000,
        None,
        Some(&baseline),
        &config.state_dir,
        Some(&[String::from("com.example.after")]),
    )
    .expect("plan with observed");
    stage_helper::execute_channel_op(
        &override_host,
        &op,
        &observed_plan,
        &config.state_dir,
        1_000,
    )
    .expect("execute restore");
    assert_eq!(override_host.commands(), expected_commands);
    cleanup(&root);
}

#[test]
fn restore_baseline_plan_refuses_malformed_print_disabled_observation() {
    use stage_core::helper::{HelperBaselineRecord, HelperOp};
    let root = temp_root("restore-malformed");
    let config = test_config(&root);
    let uid = 502u32;
    stage_platform::store::create_private_dir_checked(
        &config.state_dir,
        stage_platform::unix::current_uid().expect("test fixture"),
    )
    .expect("test fixture");
    let baseline = HelperBaselineRecord {
        schema_version: 1,
        uid,
        disabled_labels: Vec::new(),
        snapshot_at_unix: 1_000,
    };
    std::fs::write(
        config.state_dir.join(format!("baseline-{uid}.json")),
        serde_json::to_string_pretty(&baseline).expect("test fixture"),
    )
    .expect("test fixture");
    let host = FakeHost::new(true, 0);
    host.add_account("stageaccount", uid, false);
    host.override_command(
        "/bin/launchctl",
        "print-disabled",
        CommandOutput::succeed("not launchctl disabled output\n"),
    );
    let response = handle_channel_request(
        request(HelperChannelAction::Plan {
            op: HelperOp::RestoreBaseline {
                account: String::from("stageaccount"),
                uid,
            },
        }),
        &config,
        &host,
        1_000,
    );
    assert!(!response.ok, "{response:?}");
    assert_eq!(response.code.as_deref(), Some("host.command_failed"));
    cleanup(&root);
}

#[derive(Clone)]
struct SimResetState {
    home: PathBuf,
    quarantine_dir: PathBuf,
    quarantine_home: PathBuf,
    staging_dir: PathBuf,
    home_exists: bool,
    home_fresh: bool,
    staging_dir_exists: bool,
    staging_populated: bool,
    staging_owned: bool,
    staging_mode_set: bool,
    quarantine_dir_exists: bool,
    quarantine_home_exists: bool,
    steps: usize,
    fail_after: Option<usize>,
}

impl SimResetState {
    fn record(&mut self) -> anyhow::Result<()> {
        let current = self.steps;
        self.steps += 1;
        if self.fail_after == Some(current) {
            return Err(anyhow::anyhow!("injected crash after step {current}"));
        }
        Ok(())
    }
}

struct SimResetHost {
    state: std::sync::Arc<Mutex<SimResetState>>,
}

impl HelperHost for SimResetHost {
    fn is_macos(&self) -> bool {
        true
    }

    fn euid(&self) -> anyhow::Result<u32> {
        Ok(0)
    }

    fn now_unix(&self) -> u64 {
        1_000
    }

    fn console(&self) -> anyhow::Result<stage_core::helper::ConsoleIdentity> {
        Ok(stage_core::helper::ConsoleIdentity {
            account: String::from("consoleowner"),
            uid: 501,
        })
    }

    fn run(&self, argv: &[String], _timeout_ms: u64) -> anyhow::Result<CommandOutput> {
        let mut state = self.state.lock().expect("test fixture");
        match argv.first().map(String::as_str) {
            Some("/bin/ps") => {
                state.record()?;
                Ok(CommandOutput::succeed("0 /sbin/init\n"))
            }
            Some("/usr/bin/ditto") => {
                if !state.staging_dir_exists {
                    return Err(anyhow::anyhow!("ditto target staging dir missing"));
                }
                state.staging_populated = true;
                state.record()?;
                Ok(CommandOutput::succeed(String::new()))
            }
            other => Err(anyhow::anyhow!("unexpected sim command {other:?}")),
        }
    }

    fn run_as_uid(
        &self,
        _argv: &[String],
        _timeout_ms: u64,
        _uid: u32,
        _gid: u32,
    ) -> anyhow::Result<CommandOutput> {
        Err(anyhow::anyhow!("run_as_uid not part of home reset"))
    }
}

struct SimResetFs {
    state: std::sync::Arc<Mutex<SimResetState>>,
}

impl stage_helper::HomeResetFs for SimResetFs {
    fn ensure_private_dir(&self, _path: &Path, _owner_uid: u32) -> anyhow::Result<()> {
        self.state.lock().expect("test fixture").record()
    }

    fn create_fresh_private_dir(&self, path: &Path, _owner_uid: u32) -> anyhow::Result<()> {
        let mut state = self.state.lock().expect("test fixture");
        if path == state.quarantine_dir {
            if state.quarantine_dir_exists {
                return Err(anyhow::anyhow!("quarantine dir already exists"));
            }
            state.quarantine_dir_exists = true;
            state.quarantine_home_exists = false;
        } else if path == state.staging_dir {
            if state.staging_dir_exists {
                return Err(anyhow::anyhow!("staging dir already exists"));
            }
            state.staging_dir_exists = true;
            state.staging_populated = false;
            state.staging_owned = false;
            state.staging_mode_set = false;
        } else {
            return Err(anyhow::anyhow!("unexpected create dir {}", path.display()));
        }
        state.record()
    }

    fn rename_path(&self, src: &Path, dst: &Path) -> anyhow::Result<()> {
        let mut state = self.state.lock().expect("test fixture");
        if src == state.home && dst == state.quarantine_home {
            if !state.home_exists || !state.quarantine_dir_exists {
                return Err(anyhow::anyhow!("cannot quarantine missing home"));
            }
            state.home_exists = false;
            state.home_fresh = false;
            state.quarantine_home_exists = true;
        } else if src == state.staging_dir && dst == state.home {
            if !state.staging_dir_exists
                || !state.staging_populated
                || !state.staging_owned
                || !state.staging_mode_set
            {
                return Err(anyhow::anyhow!("staging not ready for install"));
            }
            if state.home_exists {
                return Err(anyhow::anyhow!("home already exists before install"));
            }
            state.staging_dir_exists = false;
            state.staging_populated = false;
            state.staging_owned = false;
            state.staging_mode_set = false;
            state.home_exists = true;
            state.home_fresh = true;
        } else {
            return Err(anyhow::anyhow!(
                "unexpected rename {} -> {}",
                src.display(),
                dst.display()
            ));
        }
        state.record()
    }

    fn check_root_dir(&self, _path: &Path) -> anyhow::Result<()> {
        self.state.lock().expect("test fixture").record()
    }

    fn chown_tree_no_follow(&self, path: &Path, _uid: u32, _gid: u32) -> anyhow::Result<()> {
        let mut state = self.state.lock().expect("test fixture");
        if path != state.staging_dir || !state.staging_dir_exists || !state.staging_populated {
            return Err(anyhow::anyhow!("chown outside populated staging"));
        }
        state.staging_owned = true;
        state.record()
    }

    fn chmod_dir_no_follow(&self, path: &Path, _mode: u32) -> anyhow::Result<()> {
        let mut state = self.state.lock().expect("test fixture");
        if path != state.staging_dir || !state.staging_dir_exists || !state.staging_owned {
            return Err(anyhow::anyhow!("chmod before staging ownership"));
        }
        state.staging_mode_set = true;
        state.record()
    }

    fn remove_tree_no_follow(&self, path: &Path) -> anyhow::Result<()> {
        let mut state = self.state.lock().expect("test fixture");
        if path != state.quarantine_dir || !state.quarantine_dir_exists {
            return Err(anyhow::anyhow!("final remove of missing quarantine"));
        }
        state.quarantine_dir_exists = false;
        state.quarantine_home_exists = false;
        state.record()
    }

    fn remove_tree_if_exists_no_follow(&self, path: &Path) -> anyhow::Result<()> {
        let mut state = self.state.lock().expect("test fixture");
        if path == state.staging_dir {
            state.staging_dir_exists = false;
            state.staging_populated = false;
            state.staging_owned = false;
            state.staging_mode_set = false;
        } else if path == state.quarantine_dir {
            state.quarantine_dir_exists = false;
            state.quarantine_home_exists = false;
        } else {
            return Err(anyhow::anyhow!(
                "unexpected stale cleanup {}",
                path.display()
            ));
        }
        state.record()
    }

    fn restore_quarantined_home(&self, home: &Path, quarantine_home: &Path) -> anyhow::Result<()> {
        let mut state = self.state.lock().expect("test fixture");
        if home != state.home || quarantine_home != state.quarantine_home {
            return Err(anyhow::anyhow!("unexpected recovery paths"));
        }
        if !state.home_exists && state.quarantine_home_exists {
            state.home_exists = true;
            state.home_fresh = false;
            state.quarantine_home_exists = false;
        }
        state.record()
    }

    fn ensure_same_device(&self, home_parent: &Path, staging_root: &Path) -> anyhow::Result<()> {
        if home_parent != Path::new("/Users")
            || staging_root != Path::new(stage_core::helper::HELPER_HOME_RESET_ROOT)
        {
            return Err(anyhow::anyhow!("unexpected same-device paths"));
        }
        self.state.lock().expect("test fixture").record()
    }

    fn prepare_golden_home(
        &self,
        _home: &Path,
        _uid: u32,
        _gid: u32,
        _mode: u32,
        _profile_hash: &str,
    ) -> anyhow::Result<()> {
        Err(anyhow::anyhow!(
            "prepare golden home not part of home reset"
        ))
    }
}

#[test]
fn home_reset_recovers_after_a_crash_after_every_planned_step() {
    use stage_core::helper::{preview_helper_op_with_context, HelperOp, HELPER_INTERNAL_PROGRAM};
    use std::sync::Arc;

    let root = temp_root("reset-crash");
    let state_dir = root.join("state");
    stage_platform::store::create_private_dir_checked(
        &state_dir,
        stage_platform::unix::current_uid().expect("test fixture"),
    )
    .expect("test fixture");
    let op = HelperOp::ResetHomeFromGolden {
        account: String::from("stageaccount"),
        uid: 502,
        golden_home_tag: String::from("golden-1"),
    };
    let plan = preview_helper_op_with_context(op.clone(), 1_000, None, None, &state_dir, None)
        .expect("plan");
    let flag = |argv: &[String], name: &str| -> String {
        let index = argv
            .iter()
            .position(|arg| arg == name)
            .expect("flag present");
        argv[index + 1].clone()
    };
    let mut quarantine_dir = None;
    let mut staging_dir = None;
    for argv in &plan.details.commands {
        if argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM)
            && argv.get(1).map(String::as_str) == Some("create-fresh-private-dir")
        {
            let path = PathBuf::from(flag(argv, "--path"));
            if quarantine_dir.is_none() {
                quarantine_dir = Some(path);
            } else {
                staging_dir = Some(path);
            }
        }
    }
    let restore = plan
        .details
        .commands
        .iter()
        .find(|argv| {
            argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM)
                && argv.get(1).map(String::as_str) == Some("restore-quarantined-home")
        })
        .expect("restore action");
    let home = PathBuf::from(flag(restore, "--home"));
    let quarantine_home = PathBuf::from(flag(restore, "--quarantine-home"));
    let quarantine_dir = quarantine_dir.expect("quarantine dir");
    let staging_dir = staging_dir.expect("staging dir");
    let total_steps = plan.details.commands.len();
    assert!(total_steps > 10);
    for fail_after in 0..total_steps {
        let state = Arc::new(Mutex::new(SimResetState {
            home: home.clone(),
            quarantine_dir: quarantine_dir.clone(),
            quarantine_home: quarantine_home.clone(),
            staging_dir: staging_dir.clone(),
            home_exists: true,
            home_fresh: false,
            staging_dir_exists: false,
            staging_populated: false,
            staging_owned: false,
            staging_mode_set: false,
            quarantine_dir_exists: false,
            quarantine_home_exists: false,
            steps: 0,
            fail_after: Some(fail_after),
        }));
        let host = SimResetHost {
            state: state.clone(),
        };
        let fs = SimResetFs {
            state: state.clone(),
        };
        let first =
            stage_helper::execute_channel_op_with_fs(&host, &op, &plan, &state_dir, 1_000, &fs);
        assert!(
            first.is_err(),
            "injected crash after step {fail_after} did not fail"
        );
        {
            let mut guard = state.lock().expect("test fixture");
            guard.steps = 0;
            guard.fail_after = None;
        }
        stage_helper::execute_channel_op_with_fs(&host, &op, &plan, &state_dir, 1_000, &fs)
            .unwrap_or_else(|error| {
                panic!("rerun after crash at step {fail_after} failed: {error:#}")
            });
        let final_state = state.lock().expect("test fixture").clone();
        assert!(
            final_state.home_exists && final_state.home_fresh,
            "crash at {fail_after}: missing fresh home: home_exists={} home_fresh={}",
            final_state.home_exists,
            final_state.home_fresh
        );
        assert!(
            !final_state.staging_dir_exists
                && !final_state.staging_populated
                && !final_state.quarantine_dir_exists
                && !final_state.quarantine_home_exists,
            "crash at {fail_after}: leftovers staging={} qdir={} qhome={}",
            final_state.staging_dir_exists,
            final_state.quarantine_dir_exists,
            final_state.quarantine_home_exists
        );
    }
    cleanup(&root);
}

#[test]
fn helper_channel_propagates_effective_uid_observation_failure() {
    let root = temp_root("euid-failure");
    let config = test_config(&root);
    let host = FakeHost::new(true, 0).with_euid_error();
    host.add_account("stageaccount", 502, false);
    let op = HelperOp::ApplyFirewallRules {
        uid: 502,
        allow_localhost_only: true,
    };
    let response = handle_channel_request(
        request(HelperChannelAction::Execute { op }),
        &config,
        &host,
        1000,
    );
    assert!(!response.ok, "{response:?}");
    assert_eq!(response.code.as_deref(), Some("host.io_error"));
    assert!(
        response
            .error
            .as_deref()
            .is_some_and(|message| message.contains("effective uid observation failed")),
        "{response:?}"
    );
    assert!(host.commands().iter().all(|argv| {
        argv.first().map(String::as_str) == Some("/usr/bin/id")
            || argv.first().map(String::as_str) == Some("/usr/bin/dscl")
    }));
    cleanup(&root);
}

#[test]
fn approval_matching_skips_expired_record_to_use_valid_newer_one() {
    use stage_core::helper::HelperApprovalRecord;
    let op = HelperOp::CreateStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
        full_name: String::from("Stage Account"),
        admin: true,
    };
    let plan = stage_core::helper::preview_helper_op(op.clone(), 1_000, None).expect("plan");
    let request =
        stage_core::helper::HelperApprovalRequest::from_plan(&op, &plan, 1_000).expect("pending");
    let record = |id: &str, expires_at_unix: u64| HelperApprovalRecord {
        id: id.to_owned(),
        op_digest: request.digest.clone(),
        policy_digest: helper_policy_digest(),
        summary: String::from("approved"),
        approved_by_uid: 1000,
        created_at_unix: 900,
        expires_at_unix,
        used_at_unix: None,
    };
    let mut store = HelperApprovalStore {
        schema_version: 1,
        records: vec![record("expired-first", 950), record("valid-second", 2_000)],
        pending: Vec::new(),
    };
    stage_helper::consume_matching_approval(&mut store, &op, &plan.details, 1_000)
        .expect("unexpired matching approval must not be hidden by an older expired one");
    assert_eq!(store.records[0].used_at_unix, None);
    assert_eq!(store.records[1].used_at_unix, Some(1_000));
}

#[test]
fn home_reset_refuses_any_process_running_with_stage_uid() {
    use stage_core::helper::{preview_helper_op_with_context, HelperOp};
    let root = temp_root("reset-process");
    let state_dir = root.join("state");
    stage_platform::store::create_private_dir_checked(
        &state_dir,
        stage_platform::unix::current_uid().expect("test fixture"),
    )
    .expect("test fixture");
    let op = HelperOp::ResetHomeFromGolden {
        account: String::from("stageaccount"),
        uid: 502,
        golden_home_tag: String::from("golden-1"),
    };
    let plan = preview_helper_op_with_context(op.clone(), 1_000, None, None, &state_dir, None)
        .expect("plan");
    let host = FakeHost::new(true, 0);
    host.override_command(
        "/bin/ps",
        "-axo",
        CommandOutput::succeed("502 /usr/bin/some-stage-agent\n"),
    );
    let fs = FakeHomeResetFs::default();
    let error = stage_helper::execute_channel_op_with_fs(&host, &op, &plan, &state_dir, 1_000, &fs)
        .expect_err("any process with the stage uid must block home reset");
    let failure = error
        .downcast_ref::<stage_helper::HelperFailure>()
        .expect("helper failure");
    assert_eq!(
        failure.code,
        stage_core::error::ErrorCode::SessionLogoutFailed
    );
    assert!(
        failure.message.contains("502") && failure.message.contains("some-stage-agent")
            || failure.message.contains("still has process"),
        "{}",
        failure.message
    );
    assert!(fs.events.lock().expect("test fixture").is_empty());
    cleanup(&root);
}

#[test]
fn concurrent_home_reset_for_one_account_refuses_the_second_caller() {
    use stage_core::helper::preview_helper_op_with_context;
    let root = temp_root("reset-lock-race");
    let state_dir = root.join("state");
    stage_platform::store::create_private_dir_checked(
        &state_dir,
        stage_platform::unix::current_uid().expect("test fixture"),
    )
    .expect("test fixture");
    let op = HelperOp::ResetHomeFromGolden {
        account: String::from("stageaccount"),
        uid: 502,
        golden_home_tag: String::from("golden-1"),
    };
    let plan = preview_helper_op_with_context(op.clone(), 1_000, None, None, &state_dir, None)
        .expect("plan");
    let make_host = || {
        let host = FakeHost::new(true, 0);
        host.override_command("/bin/ps", "-axo", CommandOutput::succeed("0 /sbin/init\n"));
        host
    };
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let first_fs = FakeHomeResetFs::default();
    *first_fs.gate.lock().expect("test fixture") = Some((entered_tx, release_rx));
    std::thread::scope(|scope| {
        // Moved in so a failing assertion drops it and unparks the first thread.
        let release_tx = release_tx;
        let first = scope.spawn(|| {
            let host = make_host();
            stage_helper::execute_channel_op_with_fs(
                &host, &op, &plan, &state_dir, 1_000, &first_fs,
            )
        });
        entered_rx.recv().expect("first reset reached the fs");
        let host = make_host();
        let second_fs = FakeHomeResetFs::default();
        let error = stage_helper::execute_channel_op_with_fs(
            &host, &op, &plan, &state_dir, 1_000, &second_fs,
        )
        .expect_err("second reset for the same account must be refused");
        let failure = error
            .downcast_ref::<stage_helper::HelperFailure>()
            .expect("helper failure");
        assert_eq!(failure.code, stage_core::error::ErrorCode::DaemonBusy);
        assert!(failure.message.contains("retry"), "{}", failure.message);
        assert!(
            second_fs.events.lock().expect("test fixture").is_empty(),
            "refused caller must not touch the filesystem"
        );
        release_tx.send(()).expect("test fixture");
        first
            .join()
            .expect("first thread")
            .expect("first reset completes");
        // The lock is released with the first operation: a retry now succeeds.
        let host = make_host();
        stage_helper::execute_channel_op_with_fs(
            &host,
            &op,
            &plan,
            &state_dir,
            1_000,
            &FakeHomeResetFs::default(),
        )
        .expect("retry after release");
    });
}

#[test]
fn ops_targeting_the_configured_owner_are_refused_whatever_the_console_observation_says() {
    let root = temp_root("owner-protected");
    let config = test_config(&root);
    // The console observation names a third account; the configured owner is uid 1000.
    let mut host = FakeHost::new(true, 0);
    host.console = Some((String::from("someoneelse"), 777));
    let console = stage_helper::HelperHost::console(&host).expect("console");
    for op in [
        HelperOp::VerifyStageAccount {
            account: String::from("ownername"),
            uid: config.owner_uid,
        },
        HelperOp::RemoveStageAccount {
            account: String::from("ownername"),
            uid: config.owner_uid,
        },
    ] {
        let error = stage_helper::preflight_stage_target(&op, &config, &host, &console)
            .expect_err("owner must be protected");
        let failure = error
            .downcast_ref::<stage_helper::HelperFailure>()
            .expect("helper failure");
        assert_eq!(
            failure.code,
            stage_core::error::ErrorCode::PolicyConsoleUserTarget,
            "{op:?}"
        );
    }
}

/// Without `ioreg` the console session cannot be observed: the real binary refuses instead of
/// guessing (`/dev/console` is never consulted).
#[cfg(not(target_os = "macos"))]
#[test]
fn real_binary_refuses_when_the_console_session_is_unobserved() {
    let output = Command::new(binary())
        .args([
            "--json",
            "--dry-run",
            "remove-account",
            "--account",
            "smoke",
            "--uid",
            "502",
        ])
        .output()
        .expect("run stage-helper");
    assert_ne!(output.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&output.stdout).expect("json output");
    assert_eq!(value["ok"], false);
}

#[test]
fn a_busy_account_lock_refuses_before_the_approval_is_consumed() {
    let root = temp_root("busy-approval");
    let config = test_config(&root);
    let host = FakeHost::new(true, 0);
    host.add_account("stageaccount", 502, false);
    let remove = HelperOp::RemoveStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
    };
    let preview =
        stage_core::helper::preview_helper_op(remove.clone(), 1_000, None).expect("preview");
    let digest = helper_approval_digest(&remove, &preview.details).expect("digest");
    stage_platform::store::create_private_dir_checked(
        &config.state_dir,
        stage_platform::unix::current_uid().expect("uid"),
    )
    .expect("state dir");
    let store_path = config.state_dir.join("helper-approvals.json");
    let store = HelperApprovalStore {
        schema_version: 1,
        records: vec![HelperApprovalRecord {
            id: String::from("apr-busy-1"),
            op_digest: digest,
            policy_digest: helper_policy_digest(),
            summary: String::from("test approval"),
            approved_by_uid: 1000,
            created_at_unix: 900,
            expires_at_unix: 2_000,
            used_at_unix: None,
        }],
        pending: Vec::new(),
    };
    std::fs::write(
        &store_path,
        serde_json::to_string_pretty(&store).expect("store"),
    )
    .expect("write store");
    let held = stage_platform::store::try_lock_exclusive(
        &config.state_dir.join("helper-account-502.lock"),
    )
    .expect("lock")
    .expect("free");
    let busy = handle_channel_request(
        request(HelperChannelAction::Execute { op: remove.clone() }),
        &config,
        &host,
        1000,
    );
    assert!(!busy.ok);
    assert_eq!(busy.code.as_deref(), Some("daemon.busy"), "{busy:?}");
    let after: HelperApprovalStore =
        serde_json::from_str(&std::fs::read_to_string(&store_path).expect("read")).expect("parse");
    assert_eq!(
        after.records[0].used_at_unix, None,
        "a busy lock must not burn the approval"
    );
    drop(held);
    let executed = handle_channel_request(
        request(HelperChannelAction::Execute { op: remove }),
        &config,
        &host,
        1000,
    );
    assert!(executed.ok, "{executed:?}");
}
