#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use stage_core::approvals::{create_request, decide_request, ApprovalKind};
use stage_core::helper::HelperOp;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_stage-helper")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn temp_root(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "stage-helper-test-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&root).expect("temp dir");
    root
}

fn cleanup(root: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test cleanup of the temporary directory is best-effort and has no error channel"
    )]
    let _ = std::fs::remove_dir_all(root);
}

fn approved_request(root: &Path, stage: &str) -> (PathBuf, String) {
    let path = root.join("approvals.json");
    let now = now_secs();
    let request = create_request(
        &path,
        stage,
        ApprovalKind::HelperAction,
        "agent-a",
        "approved helper action",
        "remove test stage account",
        300,
        now,
    )
    .expect("create approval");
    let approved =
        decide_request(&path, &request.id, true, "owner-human", "ok", now).expect("approve");
    assert_eq!(
        approved.status,
        stage_core::approvals::ApprovalStatus::Approved
    );
    (path, request.id)
}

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

#[test]
fn unapproved_remove_account_exits_97() {
    let root = temp_root("unapproved");
    let plain = Command::new(binary())
        .args([
            "--json",
            "remove-account",
            "--account",
            "smoke",
            "--uid",
            "502",
        ])
        .output()
        .expect("run stage-helper");
    assert_eq!(plain.status.code(), Some(97));
    let value: Value = serde_json::from_slice(&plain.stdout).expect("json");
    assert_eq!(value["error_code"], "refused");

    let path = root.join("approvals.json");
    let now = now_secs();
    let pending = create_request(
        &path,
        "smoke",
        ApprovalKind::HelperAction,
        "agent-a",
        "pending remove",
        "remove-account",
        300,
        now,
    )
    .expect("create pending");
    let with_pending = Command::new(binary())
        .args([
            "--json",
            "--approvals-file",
            &path.to_string_lossy(),
            "--approval-id",
            &pending.id,
            "remove-account",
            "--account",
            "smoke",
            "--uid",
            "502",
        ])
        .output()
        .expect("run stage-helper");
    assert_eq!(with_pending.status.code(), Some(97));
    let value: Value = serde_json::from_slice(&with_pending.stdout).expect("json");
    assert_eq!(value["error_code"], "refused");
    cleanup(&root);
}

#[test]
fn approved_remove_account_dry_run_exits_0_with_shell_free_argv() {
    let root = temp_root("approved-dry-run");
    let (approval_file, approval_id) = approved_request(&root, "smoke");
    let output = Command::new(binary())
        .args([
            "--json",
            "--approvals-file",
            &approval_file.to_string_lossy(),
            "--approval-id",
            &approval_id,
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
    assert_eq!(value["approval_id"], approval_id);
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
            "--approvals-file",
            &approval_file.to_string_lossy(),
            "--approval-id",
            &approval_id,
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
    cleanup(&root);
}

#[test]
fn execute_on_linux_exits_97() {
    if cfg!(target_os = "macos") {
        return;
    }
    let root = temp_root("execute-linux");
    let (approval_file, approval_id) = approved_request(&root, "smoke");
    let output = Command::new(binary())
        .args([
            "--json",
            "--approvals-file",
            &approval_file.to_string_lossy(),
            "--approval-id",
            &approval_id,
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
    cleanup(&root);
}

#[test]
fn refuses_reserved_account_protected_tcc_wrong_stage_and_expired_approvals() {
    let root = temp_root("policy");
    let (approval_file, approval_id) = approved_request(&root, "smoke");

    // Reserved account:
    let reserved = Command::new(binary())
        .args([
            "--json",
            "--approvals-file",
            &approval_file.to_string_lossy(),
            "--approval-id",
            &approval_id,
            "remove-account",
            "--account",
            "root",
            "--uid",
            "502",
        ])
        .output()
        .expect("reserved");
    assert_eq!(reserved.status.code(), Some(97));

    // Protected bundle:
    let protected = Command::new(binary())
        .args([
            "--json",
            "--approvals-file",
            &approval_file.to_string_lossy(),
            "--approval-id",
            &approval_id,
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

    // Wrong-stage approval:
    let (other_file, other_id) = approved_request(&root, "other-stage");
    let wrong_stage = Command::new(binary())
        .args([
            "--json",
            "--approvals-file",
            &other_file.to_string_lossy(),
            "--approval-id",
            &other_id,
            "remove-account",
            "--account",
            "smoke",
            "--uid",
            "502",
        ])
        .output()
        .expect("wrong stage");
    assert_eq!(wrong_stage.status.code(), Some(97));

    // Expired approved request:
    let expired_path = root.join("expired.json");
    let now = now_secs();
    let old = now.saturating_sub(1000);
    let request = create_request(
        &expired_path,
        "smoke",
        ApprovalKind::HelperAction,
        "agent-a",
        "old request",
        "remove-account",
        10,
        old,
    )
    .expect("create old");
    decide_request(&expired_path, &request.id, true, "owner", "ok", old).expect("approve old");
    let expired = Command::new(binary())
        .args([
            "--json",
            "--approvals-file",
            &expired_path.to_string_lossy(),
            "--approval-id",
            &request.id,
            "remove-account",
            "--account",
            "smoke",
            "--uid",
            "502",
        ])
        .output()
        .expect("expired");
    assert_eq!(expired.status.code(), Some(97));

    // A valid approved non-admin create-account dry-run also works.
    let create = Command::new(binary())
        .args([
            "--json",
            "--dry-run",
            "create-account",
            "--account",
            "smoke",
            "--uid",
            "502",
            "--full-name",
            "Smoke Stage",
        ])
        .output()
        .expect("create");
    assert_eq!(create.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&create.stdout).expect("json");
    assert_eq!(value["op"]["op"], "create_stage_account");
    assert_shell_free(&shell_free_commands(&value));
    let _ = HelperOp::RemoveStageAccount {
        account: String::from("smoke"),
        uid: 502,
    };
    cleanup(&root);
}

#[test]
fn plan_alias_renders_verify_and_baseline_ops_shell_free_with_details() {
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
            "restore-baseline",
            vec!["--account", "smoke", "--uid", "502"],
            "restore_baseline",
        ),
        (
            "verify-baseline",
            vec!["--account", "smoke", "--uid", "502"],
            "verify_baseline",
        ),
    ] {
        let mut argv = vec!["--json", "--plan", op];
        argv.extend(args);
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
        assert!(!value["privileges"].as_array().unwrap().is_empty(), "{op}");
    }
}

#[test]
fn protected_labels_console_user_and_sip_are_refused_by_helper() {
    let protected = Command::new(binary())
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
        .expect("protected");
    assert_eq!(protected.status.code(), Some(97));
    let value: Value = serde_json::from_slice(&protected.stdout).expect("json");
    assert_eq!(value["ok"], false);
    assert!(value["error"].as_str().unwrap_or("").contains("protected"));

    // Caller-supplied console overrides are rejected by the parser (exit 2).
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

#[test]
fn seed_tcc_plan_targets_only_stage_user_db_without_global_tccutil() {
    let root = temp_root("tcc-plan");
    let (approval_file, approval_id) = approved_request(&root, "smoke");
    let output = Command::new(binary())
        .args([
            "--json",
            "--plan",
            "--approvals-file",
            &approval_file.to_string_lossy(),
            "--approval-id",
            &approval_id,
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
        .expect("seed tcc");
    assert_eq!(output.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&output.stdout).expect("json");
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
    assert_eq!(value["privileges"].as_array().unwrap().len(), 1);
    cleanup(&root);
}

#[test]
fn every_planned_helper_argv_round_trips_through_real_helper_parser() {
    use stage_core::helper::{helper_op_argv_tail, preview_helper_op, HelperOp};

    let root = temp_root("round-trip");
    let (approval_file, approval_id) = approved_request(&root, "smoke");
    let _ = (&approval_file, &approval_id);
    let now = now_secs();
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
            prelogin_disable_labels: vec![String::from("com.example.stage.prelogin")],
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
        let approval = if matches!(
            op,
            HelperOp::RemoveStageAccount { .. }
                | HelperOp::SeedTccApproval { .. }
                | HelperOp::CreateStageAccount { admin: true, .. }
        ) {
            approved_request(&root, "smoke")
        } else {
            (approval_file.clone(), approval_id.clone())
        };
        let plan = preview_helper_op(op.clone(), now, None).expect("plan render");
        assert_eq!(&plan.argv[1..], helper_op_argv_tail(op).as_slice());
        let tail = &plan.argv[1..];
        let mut argv = vec![
            String::from("--json"),
            String::from("--plan"),
            String::from("--approvals-file"),
            approval.0.to_string_lossy().into_owned(),
            String::from("--approval-id"),
            approval.1,
        ];
        argv.extend(tail.iter().cloned());
        let output = Command::new(binary())
            .args(&argv)
            .output()
            .expect("run helper");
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
    cleanup(&root);
}
