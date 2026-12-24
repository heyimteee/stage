#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use stage_core::helper::{
    approval_confirmation_phrase, helper_op_binding_digest, helper_policy_digest,
    HelperApprovalStore, HelperChannelAction, HelperChannelRequest, HelperChannelResponse,
    HelperOp,
};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_stage-helper")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

static SHORT_COUNTER: AtomicU64 = AtomicU64::new(1);

fn short_root(tag: &str) -> PathBuf {
    let base = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let counter = SHORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = base.join(format!("sth-{tag}-{}-{counter}", std::process::id()));
    std::fs::create_dir_all(&root).expect("short temp dir");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755))
        .expect("socket parent permissions");
    root
}

fn cleanup(root: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test cleanup of the temporary directory is best-effort and has no error channel"
    )]
    let _ = std::fs::remove_dir_all(root);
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
    assert_eq!(value["privileges"].as_array().unwrap().len(), 1);
}

#[test]
fn execute_on_linux_exits_97_and_caller_approval_flags_are_gone() {
    if cfg!(target_os = "macos") {
        return;
    }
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

    for removed in [
        vec![
            "--json",
            "--approvals-file",
            "/tmp/a.json",
            "verify-account",
        ],
        vec!["--json", "--approval-id", "apr-1", "verify-account"],
    ] {
        let output = Command::new(binary()).args(&removed).output().unwrap();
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
fn every_planned_helper_argv_round_trips_through_real_helper_parser() {
    use stage_core::helper::{helper_op_argv_tail, preview_helper_op};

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
        let plan = preview_helper_op(op.clone(), now, None).expect("plan render");
        assert_eq!(&plan.argv[1..], helper_op_argv_tail(op).as_slice());
        let tail = &plan.argv[1..];
        let mut argv = vec![String::from("--json"), String::from("--plan")];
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
}

struct ServerGuard {
    child: Child,
    root: PathBuf,
    socket: PathBuf,
    state_dir: PathBuf,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ignored = self.child.kill();
        let _ignored = self.child.wait();
        cleanup(&self.root);
    }
}

fn start_channel_server(tag: &str, owner_uid: u32) -> ServerGuard {
    let root = short_root(tag);
    let socket = root.join("h.sock");
    let state_dir = root.join("state");
    assert!(
        socket.to_string_lossy().len() < 100,
        "test socket path must stay short: {}",
        socket.display()
    );
    let mut child = Command::new(binary())
        .args([
            "--serve",
            "--socket",
            &socket.to_string_lossy(),
            "--owner-uid",
            &owner_uid.to_string(),
            "--state-dir",
            &state_dir.to_string_lossy(),
        ])
        .spawn()
        .expect("spawn helper channel");
    let mut ready = false;
    for _ in 0..50_000 {
        if socket.exists() {
            ready = true;
            break;
        }
        std::thread::yield_now();
    }
    if !ready {
        let _ignored = child.kill();
        let _ignored = child.wait();
        panic!(
            "helper channel socket did not appear at {}",
            socket.display()
        );
    }
    ServerGuard {
        child,
        root,
        socket,
        state_dir,
    }
}

fn channel_call(socket: &Path, action: HelperChannelAction) -> HelperChannelResponse {
    let mut stream = UnixStream::connect(socket).expect("connect helper channel");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let request = HelperChannelRequest {
        request_id: format!("test-{}", SHORT_COUNTER.fetch_add(1, Ordering::SeqCst)),
        action,
    };
    let text = serde_json::to_string(&request).unwrap();
    stream.write_all(text.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).expect("channel response json")
}

#[test]
fn channel_plan_approval_store_binding_and_wrong_peer() {
    let owner_uid = stage_platform::unix::current_uid().expect("current uid");
    let server = start_channel_server("chan", owner_uid);
    let op = HelperOp::RemoveStageAccount {
        account: String::from("smoke"),
        uid: 502,
    };
    let plan = channel_call(&server.socket, HelperChannelAction::Plan { op: op.clone() });
    assert!(plan.ok, "{plan:?}");
    let expected_phrase = approval_confirmation_phrase(&op);
    assert_eq!(
        plan.confirmation_phrase.as_deref(),
        Some(expected_phrase.as_str())
    );
    assert!(plan.plan.as_ref().unwrap().requires_approval);

    let wrong = channel_call(
        &server.socket,
        HelperChannelAction::Approve {
            op: op.clone(),
            ttl_secs: 300,
            confirmation: String::from("APPROVE wrong"),
        },
    );
    assert!(!wrong.ok);
    assert_eq!(wrong.code.as_deref(), Some("policy.approval_denied"));

    let approvals_path = server.state_dir.join("helper-approvals.json");
    assert!(!approvals_path.exists());
    let approved = channel_call(
        &server.socket,
        HelperChannelAction::Approve {
            op: op.clone(),
            ttl_secs: 300,
            confirmation: expected_phrase.clone(),
        },
    );
    assert!(approved.ok, "{approved:?}");
    let approval_id = approved.approval_id.clone().expect("approval id");
    assert!(
        approvals_path.exists(),
        "approval must persist in root store"
    );
    let metadata = std::fs::metadata(&approvals_path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let parent_metadata = std::fs::metadata(&server.state_dir).unwrap();
    assert_eq!(parent_metadata.permissions().mode() & 0o777, 0o700);
    let store: HelperApprovalStore =
        serde_json::from_str(&std::fs::read_to_string(&approvals_path).unwrap()).unwrap();
    let record = store
        .records
        .iter()
        .find(|record| record.id == approval_id)
        .expect("approval record");
    assert_eq!(record.op_digest, helper_op_binding_digest(&op));
    assert_eq!(record.policy_digest, helper_policy_digest());
    assert_eq!(record.approved_by_uid, owner_uid);
    assert_eq!(record.used_at_unix, None);
    assert!(record.expires_at_unix > record.created_at_unix);

    let other_args = HelperOp::RemoveStageAccount {
        account: String::from("smoke"),
        uid: 503,
    };
    assert_ne!(
        approval_confirmation_phrase(&op),
        approval_confirmation_phrase(&other_args)
    );
    let other_plan = channel_call(&server.socket, HelperChannelAction::Plan { op: other_args });
    assert_ne!(
        other_plan.confirmation_phrase.as_deref(),
        Some(expected_phrase.as_str())
    );

    if !cfg!(target_os = "macos") {
        let refused = channel_call(
            &server.socket,
            HelperChannelAction::Execute {
                op: op.clone(),
                approval_id: Some(approval_id),
            },
        );
        assert!(!refused.ok);
        assert_eq!(refused.code.as_deref(), Some("capability.mode_unavailable"));
    }
    drop(server);

    // Wrong peer uid: server configured for another uid refuses before reading the request.
    let wrong_peer = start_channel_server("peer", owner_uid.saturating_add(1));
    let stream = UnixStream::connect(&wrong_peer.socket).expect("connect wrong-peer");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    let response: HelperChannelResponse =
        serde_json::from_str(line.trim()).expect("peer refusal json");
    assert!(!response.ok);
    assert_eq!(response.code.as_deref(), Some("policy.peer_denied"));
    assert!(response
        .error
        .as_deref()
        .unwrap_or("")
        .contains("does not match configured owner uid"));
}
