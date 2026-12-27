use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use stage_core::error::ErrorCode;
use stage_install::{
    check_privileged_invocation, plan_for_verb, IdentityConfig, InstallConfig, InstallVerb,
};
use stage_macos::signing::TrustAnchor;

const CERT: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const REQUIREMENT: &str = "identifier \"stage-helper\" and certificate leaf = H\"cccc\"";

struct TempRoot {
    root: stage_test_support::ShortTempRoot,
}

impl TempRoot {
    #[cfg(test)]
    fn new(_name: &str) -> Self {
        Self {
            root: stage_test_support::short_temp_root().expect("short temp root"),
        }
    }
}

impl std::ops::Deref for TempRoot {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        self.root.path()
    }
}

#[cfg(test)]
fn fixture_config(root: &Path) -> InstallConfig {
    let helper_source = root.join("built/stage-helper");
    std::fs::create_dir_all(helper_source.parent().unwrap()).unwrap();
    if !helper_source.exists() {
        std::fs::write(&helper_source, b"helper-binary").unwrap();
    }
    let config = InstallConfig {
        schema_version: 1,
        owner: String::from("operator"),
        owner_uid: 502,
        installer_path: PathBuf::from("/Library/PrivilegedHelperTools/io.stage/stage-install"),
        helper_source,
        helper_dest: PathBuf::from("/Library/PrivilegedHelperTools/io.stage/stage-helper"),
        helper_label: String::from("io.stage.helper"),
        helper_plist_path: PathBuf::from("/Library/LaunchDaemons/io.stage.helper.plist"),
        helper_socket_path: PathBuf::from("/Library/PrivilegedHelperTools/io.stage/helper.sock"),
        helper_state_dir: PathBuf::from("/Library/Application Support/Stage/helper"),
        stage_account: String::from("stageaccount"),
        stage_uid: 503,
        // macOS /etc is a symlink to /private/etc; ancestor trust checks require the real path.
        sudoers_path: PathBuf::from("/private/etc/sudoers.d/stage-install"),
        trust_anchor_path: PathBuf::from("/Library/PrivilegedHelperTools/io.stage/trust.json"),
        installer_identifier: String::from("stage-install"),
        helper_identifier: String::from("stage-helper"),
        identity: IdentityConfig {
            name: String::from("Stage Local Signing"),
            certificate_sha256: CERT.to_owned(),
            designated_requirement: REQUIREMENT.to_owned(),
        },
    };
    assert!(config.validate().is_ok(), "{:?}", config.validate());
    config
}

#[cfg(test)]
fn run_bin(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_stage-install"))
        .args(args)
        .output()
        .expect("run stage-install");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[cfg(test)]
fn write_config(root: &TempRoot, config: &InstallConfig) -> PathBuf {
    let path = root.join("install-config.json");
    std::fs::write(&path, serde_json::to_string_pretty(config).unwrap()).unwrap();
    path
}

#[test]
fn install_plan_renders_files_modes_owners_labels_sudoers_and_shell_free_steps() {
    let root = TempRoot::new("plan-install");
    let config = fixture_config(&root);
    let installer_source = root.join("built/stage-install");
    std::fs::write(&installer_source, b"installer-binary").unwrap();
    let plan = plan_for_verb(&config, &installer_source, InstallVerb::InstallHelper, true).unwrap();
    assert_eq!(plan.verb, "install-helper");
    assert_eq!(plan.owner, "operator");
    assert_eq!(plan.owner_uid, 502);
    assert_eq!(plan.launchd_labels, vec![String::from("io.stage.helper")]);
    assert_eq!(plan.files.len(), 6);
    let sudoers = plan.sudoers_drop_in.as_ref().unwrap();
    assert!(sudoers.contains(
        "operator ALL=(root) NOPASSWD: /Library/PrivilegedHelperTools/io.stage/stage-install install-helper, /Library/PrivilegedHelperTools/io.stage/stage-install uninstall-helper, /Library/PrivilegedHelperTools/io.stage/stage-install status"
    ));
    assert!(!sudoers.contains("ALL=(root) ALL"));
    assert!(!sudoers.contains("NOPASSWD: ALL"));
    for spec in &plan.files {
        assert!(spec.owner == "root");
        assert!(spec.group == "wheel");
        assert!(spec.mode.starts_with('0'));
        if spec.path == config.sudoers_path {
            assert_eq!(spec.mode, "0440");
            assert_eq!(spec.contents.as_deref(), Some(sudoers.as_str()));
        }
        if spec.path == config.helper_plist_path {
            assert_eq!(spec.mode, "0644");
            let plist = spec.contents.as_ref().unwrap();
            assert!(plist.contains("<string>io.stage.helper</string>"));
            assert!(plist.contains("<string>--serve</string>"));
            assert!(plist.contains("<string>--socket</string>"));
            assert!(plist
                .contains("<string>/Library/PrivilegedHelperTools/io.stage/helper.sock</string>"));
            assert!(plist.contains("<string>--owner-uid</string>"));
            assert!(plist
                .contains("<string>/Library/PrivilegedHelperTools/io.stage/stage-helper</string>"));
        }
        if spec.path == config.helper_dest || spec.path == config.installer_path {
            assert_eq!(spec.mode, "0555");
        }
    }
    let step_ids: Vec<&str> = plan.steps.iter().map(|step| step.id.as_str()).collect();
    for required in [
        "verify-helper-signature",
        "verify-installer-signature",
        "write-trust-anchor",
        "write-installer",
        "write-helper",
        "write-sudoers-temp",
        "validate-sudoers",
        "install-sudoers",
        "bootstrap-launch-daemon",
        "verify-installed",
    ] {
        assert!(
            step_ids.contains(&required),
            "missing step {required}: {step_ids:?}"
        );
    }
    for step in &plan.steps {
        for arg in &step.argv {
            assert!(
                !matches!(arg.as_str(), "sh" | "bash" | "zsh" | "-c"),
                "shell token in {}: {:?}",
                step.id,
                step.argv
            );
            assert!(!arg.contains('\n'));
        }
        if !step.argv.is_empty() {
            assert!(
                step.argv[0].starts_with('/'),
                "relative tool path in {}",
                step.id
            );
        }
    }
    let visudo = plan
        .steps
        .iter()
        .find(|step| step.id == "validate-sudoers")
        .unwrap();
    assert_eq!(visudo.argv[0], "/usr/sbin/visudo");
    assert_eq!(visudo.argv[1], "-cf");
    assert!(visudo.argv[2].contains("sudoers.d") && visudo.argv[2].contains(".tmp"));
    let bootstrap = plan
        .steps
        .iter()
        .find(|step| step.id == "bootstrap-launch-daemon")
        .unwrap();
    assert_eq!(bootstrap.argv[0], "/bin/launchctl");
    assert_eq!(bootstrap.argv[1], "bootstrap");
    assert_eq!(bootstrap.launchd_label.as_deref(), Some("io.stage.helper"));
}

#[test]
fn uninstall_and_status_plans_render_scoped_removal_and_checks() {
    let root = TempRoot::new("plan-other");
    let config = fixture_config(&root);
    let installer_source = root.join("built/stage-install");
    std::fs::write(&installer_source, b"installer-binary").unwrap();
    let uninstall = plan_for_verb(
        &config,
        &installer_source,
        InstallVerb::UninstallHelper,
        true,
    )
    .unwrap();
    assert_eq!(uninstall.verb, "uninstall-helper");
    assert_eq!(uninstall.removed_files.len(), 7);
    assert!(uninstall.removed_files.contains(&config.helper_socket_path));
    assert!(uninstall.removed_files.contains(&config.sudoers_path));
    assert!(uninstall.removed_files.contains(&config.helper_dest));
    assert!(uninstall.removed_files.contains(&config.helper_plist_path));
    assert!(uninstall.removed_files.contains(&config.installer_path));
    let bootout = uninstall
        .steps
        .iter()
        .find(|step| step.id == "bootout-launch-daemon")
        .unwrap();
    assert_eq!(
        bootout.argv,
        vec![
            "/bin/launchctl".to_owned(),
            "bootout".to_owned(),
            "system/io.stage.helper".to_owned()
        ]
    );
    assert!(uninstall
        .steps
        .iter()
        .any(|step| step.id == "verify-removed" && step.kind == "verify"));

    let status = plan_for_verb(&config, &installer_source, InstallVerb::Status, true).unwrap();
    assert_eq!(status.verb, "status");
    assert!(status
        .steps
        .iter()
        .any(|step| step.id == "check-installer-binary"));
    assert!(status
        .steps
        .iter()
        .any(|step| step.id == "check-sudoers-drop-in"));
    assert!(status
        .steps
        .iter()
        .any(|step| step.id == "check-helper-signature"));
    assert!(status
        .steps
        .iter()
        .any(|step| step.id == "check-launchd-label"));
    assert!(status
        .files
        .iter()
        .any(|spec| { spec.path == config.sudoers_path && spec.mode == "0440" }));
}

#[test]
fn installer_cli_plan_works_unprivileged_and_execute_refuses_non_root() {
    let root = TempRoot::new("cli");
    let config = fixture_config(&root);
    let config_path = write_config(&root, &config);
    let (code, stdout, stderr) = run_bin(&[
        "--json",
        "--config",
        &config_path.to_string_lossy(),
        "--plan",
        "install-helper",
    ]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let envelope: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(envelope["ok"], true, "{envelope}");
    assert_eq!(envelope["operation"], "stage.install");
    assert_eq!(envelope["result"]["verb"], "install-helper");
    assert_eq!(envelope["result"]["dry_run"], true);
    assert_eq!(envelope["result"]["files"].as_array().unwrap().len(), 6);
    assert_eq!(envelope["result"]["launchd_labels"][0], "io.stage.helper");
    assert!(envelope["result"]["sudoers_drop_in"]
        .as_str()
        .unwrap()
        .contains(
            "NOPASSWD: /Library/PrivilegedHelperTools/io.stage/stage-install install-helper"
        ));
    assert!(envelope["result"]["bootstrap_command"]
        .as_str()
        .unwrap()
        .contains("sudo "));

    let (code, stdout, stderr) = run_bin(&[
        "--json",
        "--config",
        &config_path.to_string_lossy(),
        "install-helper",
    ]);
    assert_eq!(code, 97, "stdout={stdout} stderr={stderr}");
    let refused: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["errors"][0]["code"], "policy.approval_required");
    assert!(refused["errors"][0]["message"]
        .as_str()
        .unwrap()
        .contains("root via sudo"));

    let (code, _stdout, _stderr) =
        run_bin(&["--config", &config_path.to_string_lossy(), "run-shell"]);
    assert_eq!(code, 2, "unknown verb must be refused by clap");

    let (code, stdout, _stderr) = run_bin(&[
        "--json",
        "--config",
        &config_path.to_string_lossy(),
        "status",
    ]);
    assert_eq!(code, 97, "{stdout}");
    let refused: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(refused["errors"][0]["code"], "policy.approval_required");
}

#[test]
fn config_validation_identity_and_root_owned_binary_checks_fail_closed() {
    let root = TempRoot::new("validation");
    let config = fixture_config(&root);
    let mut bad_owner = config.clone();
    bad_owner.owner = String::from("bad owner");
    assert_eq!(
        bad_owner.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut root_owner = config.clone();
    root_owner.owner_uid = 0;
    assert_eq!(
        root_owner.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut credential_in_path = config.clone();
    credential_in_path.installer_path = PathBuf::from("/usr/local/bin/stage install");
    assert_eq!(
        credential_in_path.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut duplicate = config.clone();
    duplicate.helper_dest = duplicate.installer_path.clone();
    assert_eq!(
        duplicate.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut usr_local = config.clone();
    usr_local.installer_path = PathBuf::from("/usr/local/bin/stage-install");
    assert_eq!(
        usr_local.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut bad_cert = config.clone();
    bad_cert.identity.certificate_sha256 = String::from("deadbeef");
    assert_eq!(
        bad_cert.validate().unwrap_err().code,
        ErrorCode::PolicyHelperIdentityMismatch
    );
    assert!(TrustAnchor::new("Stage Local Signing", CERT, REQUIREMENT).is_ok());

    assert_eq!(
        check_privileged_invocation(&config, 502, Some(502), Some("operator"))
            .unwrap_err()
            .code,
        ErrorCode::PolicyApprovalRequired
    );
    assert_eq!(
        check_privileged_invocation(&config, 0, Some(999), Some("other"))
            .unwrap_err()
            .code,
        ErrorCode::PolicyPeerDenied
    );
    assert!(check_privileged_invocation(&config, 0, Some(502), Some("operator")).is_ok());
}

#[test]
fn plan_refuses_unreadable_sources_layout_digest_and_unsafe_ancestors() {
    let root = TempRoot::new("source-errors");
    let config = fixture_config(&root);
    let installer_source = root.join("built/stage-install");
    std::fs::write(&installer_source, b"installer-binary").unwrap();
    let plan = plan_for_verb(&config, &installer_source, InstallVerb::InstallHelper, true).unwrap();
    let layout_text = config.layout_json().unwrap();
    let layout_digest = stage_core::evidence_v2::sha256_hex(layout_text.as_bytes());
    assert_eq!(
        plan.trust_anchor.layout_sha256.as_deref(),
        Some(layout_digest.as_str()),
        "trust anchor pins the layout digest"
    );
    assert_eq!(plan.trust_anchor.certificate_sha256, CERT);

    let mut missing_helper = config.clone();
    missing_helper.helper_source = root.join("built/missing-helper");
    assert_eq!(
        plan_for_verb(
            &missing_helper,
            &installer_source,
            InstallVerb::InstallHelper,
            true,
        )
        .unwrap_err()
        .code,
        ErrorCode::HostIoError
    );
    let missing_installer = config.clone();
    let missing_installer_path = root.join("built/missing-installer");
    assert_eq!(
        plan_for_verb(
            &missing_installer,
            &missing_installer_path,
            InstallVerb::InstallHelper,
            true,
        )
        .unwrap_err()
        .code,
        ErrorCode::HostIoError
    );
    let mut usr_local = config.clone();
    usr_local.helper_dest = PathBuf::from("/usr/local/libexec/io.stage/stage-helper");
    assert_eq!(
        usr_local.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
}

#[test]
fn ancestor_checks_reject_non_root_writable_symlinked_and_missing_ancestors() {
    use stage_install::config::verify_path_ancestors;

    let root = TempRoot::new("ancestors");
    let under_temp = root.join("io.stage/stage-install");
    // Temp root is owned by the test uid (not root): refused even when the leaf is missing.
    assert_eq!(
        verify_path_ancestors("installer_path", &under_temp, false)
            .unwrap_err()
            .code,
        ErrorCode::ConfigUsageInvalid
    );
    assert_eq!(
        verify_path_ancestors("installer_path", &under_temp, true)
            .unwrap_err()
            .code,
        ErrorCode::ConfigUsageInvalid
    );
    // Real metadata checks still reject non-root ancestors.
    let through_symlink = root.join("linked/stage-install");
    assert_eq!(
        verify_path_ancestors("installer_path", &through_symlink, false)
            .unwrap_err()
            .code,
        ErrorCode::ConfigUsageInvalid
    );
    // Missing root-owned ancestry is refused when ancestors are required.
    assert_eq!(
        verify_path_ancestors(
            "installer_path",
            Path::new("/nonexistent-stage-root-7f2c/stage-install/io.stage/stage-install"),
            true
        )
        .unwrap_err()
        .code,
        ErrorCode::ConfigUsageInvalid
    );
    // /usr/local is explicitly rejected for any artifact path.
    for path in [
        Path::new("/usr/local/bin/stage-install"),
        Path::new("/usr/local/libexec/io.stage/stage-helper"),
    ] {
        assert_eq!(
            verify_path_ancestors("installer_path", path, false)
                .unwrap_err()
                .code,
            ErrorCode::ConfigUsageInvalid
        );
    }
}

#[test]
fn staged_plan_pins_single_read_hashes_while_plan_rereads_sources() {
    let root = TempRoot::new("toctou-hash");
    let config = fixture_config(&root);
    let installer_source = root.join("built/stage-install");
    std::fs::write(&installer_source, b"installer-original").unwrap();
    let helper_bytes = std::fs::read(&config.helper_source).unwrap();
    let installer_sha = stage_core::evidence_v2::sha256_hex(b"installer-original");
    let helper_sha = stage_core::evidence_v2::sha256_hex(&helper_bytes);
    let staged_plan = stage_install::plan_install_with_hashes(
        &config,
        &installer_source,
        &installer_sha,
        &helper_sha,
        false,
    )
    .unwrap();
    let installer_spec = staged_plan
        .files
        .iter()
        .find(|spec| spec.path == config.installer_path)
        .unwrap();
    assert_eq!(
        installer_spec.sha256.as_deref(),
        Some(installer_sha.as_str())
    );

    // Replacing the source after bytes were staged cannot change the pinned install digest.
    std::fs::write(&installer_source, b"installer-replaced").unwrap();
    let still_staged = stage_install::plan_install_with_hashes(
        &config,
        &installer_source,
        &installer_sha,
        &helper_sha,
        false,
    )
    .unwrap();
    assert_eq!(
        still_staged
            .files
            .iter()
            .find(|spec| spec.path == config.installer_path)
            .and_then(|spec| spec.sha256.as_deref()),
        Some(installer_sha.as_str())
    );
    // A fresh plan re-reads and would install different bytes only after re-verifying signatures.
    let reread =
        plan_for_verb(&config, &installer_source, InstallVerb::InstallHelper, true).unwrap();
    assert_ne!(
        reread
            .files
            .iter()
            .find(|spec| spec.path == config.installer_path)
            .and_then(|spec| spec.sha256.as_deref()),
        Some(installer_sha.as_str())
    );
}

#[test]
fn identifiers_must_be_non_empty_safe_signing_names() {
    let root = TempRoot::new("identifiers");
    let config = fixture_config(&root);
    for mutate in [
        |config: &mut InstallConfig| config.installer_identifier.clear(),
        |config: &mut InstallConfig| config.helper_identifier = String::from("bad identifier"),
        |config: &mut InstallConfig| config.helper_identifier = String::from("bad/slash"),
        |config: &mut InstallConfig| config.installer_identifier = "x".repeat(129),
    ] {
        let mut bad = config.clone();
        mutate(&mut bad);
        assert_eq!(
            bad.validate().unwrap_err().code,
            ErrorCode::ConfigUsageInvalid
        );
    }
}

#[test]
fn target_distinctness_is_case_folded_for_default_apfs_hosts() {
    let root = TempRoot::new("case-distinct");
    let config = fixture_config(&root);
    let mut path_collision = config.clone();
    path_collision.helper_dest =
        PathBuf::from(config.installer_path.to_string_lossy().to_uppercase());
    let error = path_collision.validate().unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigUsageInvalid);
    assert!(
        error.message.contains("install paths must be distinct"),
        "{error:?}"
    );
    let mut owner_collision = config.clone();
    owner_collision.owner = String::from("STAGEACCOUNT");
    let error = owner_collision.validate().unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigUsageInvalid);
    assert!(error.message.contains("console owner"), "{error:?}");
}

#[test]
fn sudoers_drop_in_stays_scoped_to_three_verbs_and_never_lists_approve() {
    let root = TempRoot::new("sudoers-scope");
    let config = fixture_config(&root);
    let sudoers = config.sudoers_content().unwrap();
    assert!(sudoers.contains(&format!(
        "operator ALL=(root) NOPASSWD: {} install-helper, {} uninstall-helper, {} status",
        config.installer_path.display(),
        config.installer_path.display(),
        config.installer_path.display()
    )));
    assert!(!sudoers.contains("approve"));
    assert!(!sudoers.contains("NOPASSWD: ALL"));
    assert!(!sudoers.contains("stage-helper"));
    assert!(
        sudoers.contains(&format!(
            "Defaults!{} timestamp_timeout=0",
            config.installer_path.display()
        )),
        "approve must always ask for the sudo password: {sudoers}"
    );
}

#[test]
fn install_paths_reject_case_insensitive_writable_roots_and_private_aliases() {
    let root = TempRoot::new("denied-roots");
    let config = fixture_config(&root);
    for denied in [
        "/tmp/stage-install",
        "/private/tmp/stage-install",
        "/var/folders/ab/cd/T/stage-install",
        "/private/var/folders/ab/cd/T/stage-install",
        "/var/tmp/stage-install",
        "/private/var/tmp/stage-install",
        "/VAR/TMP/stage-install",
        "/Private/Var/Folders/ab/cd/T/stage-install",
        concat!("/", "Users/Operator/stage-install"),
        concat!("/", "home/operator/stage-install"),
        "/usr/local/bin/stage-install",
    ] {
        let mut bad = config.clone();
        bad.installer_path = PathBuf::from(denied);
        let error = bad.validate().unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfigUsageInvalid, "{denied}");
        assert!(
            error.message.contains("root-only system tree"),
            "{denied}: {error:?}"
        );
    }
}

#[test]
fn approve_digest_store_is_bound_single_use_and_plan_describes_password_gate() {
    let root = TempRoot::new("approve-plan");
    let config = fixture_config(&root);
    let config_path = write_config(&root, &config);
    let digest = "a".repeat(64);
    let (code, stdout, stderr) = run_bin(&[
        "--json",
        "--config",
        &config_path.to_string_lossy(),
        "--plan",
        "approve",
        &digest,
    ]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let envelope: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(envelope["ok"], true, "{envelope}");
    assert_eq!(envelope["result"]["verb"], "approve");
    assert_eq!(envelope["result"]["digest"], digest);
    assert_eq!(envelope["result"]["nopasswd_sudoers"], false);
    assert_eq!(envelope["result"]["requires_human_password"], true);
    assert_eq!(envelope["result"]["root_required"], true);
    assert!(envelope["result"]["bootstrap_command"]
        .as_str()
        .unwrap()
        .contains("approve"));

    let state_dir = root.join("helper-state");
    let uid = stage_platform::unix::current_uid().unwrap();
    let remove = stage_core::helper::HelperOp::RemoveStageAccount {
        account: String::from("stageaccount"),
        uid: 503,
    };
    let preview = stage_core::helper::preview_helper_op(remove.clone(), 1_000, None).unwrap();
    let pending = stage_core::helper::HelperApprovalRequest::from_plan(&remove, &preview, 1_000)
        .expect("pending");
    let digest = pending.digest.clone();
    let store_path = state_dir.join("helper-approvals.json");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pending_store = stage_core::helper::HelperApprovalStore {
        schema_version: 1,
        records: Vec::new(),
        pending: vec![pending],
    };
    std::fs::write(
        &store_path,
        serde_json::to_string_pretty(&pending_store).unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let first = stage_install::runtime::approve_digest_in_state_dir_for_uid(
        &state_dir, &digest, 501, 1_000, uid,
    )
    .unwrap();
    assert_eq!(first["verb"], "approve");
    assert_eq!(first["digest"], digest);
    assert_eq!(first["expires_at_unix"], 1_600);
    let metadata = std::fs::metadata(&store_path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let dir_meta = std::fs::metadata(&state_dir).unwrap();
    assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
    let store: stage_core::helper::HelperApprovalStore =
        serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
    assert_eq!(store.records.len(), 1);
    assert_eq!(store.records[0].op_digest, digest);
    assert_eq!(
        store.records[0].policy_digest,
        stage_core::helper::helper_policy_digest()
    );
    assert_eq!(store.records[0].approved_by_uid, 501);
    assert_eq!(store.records[0].used_at_unix, None);
    assert!(stage_install::runtime::approve_digest_in_state_dir_for_uid(
        &state_dir,
        "not-a-digest",
        501,
        1_000,
        uid
    )
    .is_err());
}

#[test]
fn approve_loads_pending_plan_requires_tty_digest_and_consumes_pending() {
    let root = TempRoot::new("approve-confirm");
    let state_dir = root.join("state");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = stage_platform::unix::current_uid().unwrap();
    let op = stage_core::helper::HelperOp::CreateStageAccount {
        account: String::from("stageaccount"),
        uid: 503,
        full_name: String::from("Stage Account"),
        admin: true,
    };
    let preview = stage_core::helper::preview_helper_op(op.clone(), 1_000, None).unwrap();
    let pending = stage_core::helper::HelperApprovalRequest::from_plan(&op, &preview, 1_000)
        .expect("pending");
    let digest = pending.digest.clone();
    let store_path = state_dir.join("helper-approvals.json");
    let store = stage_core::helper::HelperApprovalStore {
        schema_version: 1,
        records: Vec::new(),
        pending: vec![pending.clone()],
    };
    std::fs::write(&store_path, serde_json::to_string_pretty(&store).unwrap()).unwrap();
    std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let loaded = stage_install::runtime::load_pending_approval_request_in_state_dir_for_uid(
        &state_dir, &digest, 1_000, uid,
    )
    .unwrap();
    assert_eq!(loaded, pending);
    let summary = loaded.render_summary();
    for expected in [
        "create-account",
        "stageaccount",
        "503",
        "argv:",
        stage_core::helper::HELPER_POLICY_VERSION,
        "expires_at_unix: 1600",
        "effects:",
    ] {
        assert!(
            summary.contains(expected),
            "summary missing {expected}: {summary}"
        );
    }

    // No controlling TTY path: refuse without writing an approval.
    let missing_tty = root.join("no-such-tty");
    let no_tty = stage_install::confirm_approval_at_path(&loaded, &missing_tty).unwrap_err();
    assert_eq!(no_tty.code, ErrorCode::PolicyApprovalRequired);
    assert_eq!(no_tty.details["reason"], "tty_required");
    let untouched: stage_core::helper::HelperApprovalStore =
        serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
    assert!(untouched.records.is_empty());
    assert_eq!(untouched.pending.len(), 1);

    // Wrong or empty typed input is refused; the exact digest confirms.
    let mut wrong_reader = std::io::Cursor::new(b"yes\n".to_vec());
    let mut prompt_out = Vec::new();
    let wrong =
        stage_install::confirm_approval_with_io(&loaded, &mut wrong_reader, &mut prompt_out)
            .unwrap_err();
    assert_eq!(wrong.code, ErrorCode::PolicyApprovalDenied);
    assert!(String::from_utf8_lossy(&prompt_out).contains(&digest));
    let mut empty_reader = std::io::Cursor::new(b"\n".to_vec());
    let mut prompt_out = Vec::new();
    assert_eq!(
        stage_install::confirm_approval_with_io(&loaded, &mut empty_reader, &mut prompt_out)
            .unwrap_err()
            .code,
        ErrorCode::PolicyApprovalDenied
    );
    let mut right_reader = std::io::Cursor::new(format!("{digest}\n").into_bytes());
    let mut prompt_out = Vec::new();
    stage_install::confirm_approval_with_io(&loaded, &mut right_reader, &mut prompt_out).unwrap();
    assert!(String::from_utf8_lossy(&prompt_out).contains(&digest));

    // Missing pending request and expiry are refused before writing.
    let missing = "b".repeat(64);
    assert_eq!(
        stage_install::runtime::load_pending_approval_request_in_state_dir_for_uid(
            &state_dir, &missing, 1_000, uid
        )
        .unwrap_err()
        .code,
        ErrorCode::PolicyApprovalRequired
    );
    assert_eq!(
        stage_install::runtime::load_pending_approval_request_in_state_dir_for_uid(
            &state_dir, &digest, 1_600, uid
        )
        .unwrap_err()
        .code,
        ErrorCode::PolicyApprovalExpired
    );

    let approved = stage_install::runtime::approve_digest_in_state_dir_for_uid(
        &state_dir, &digest, 501, 1_000, uid,
    )
    .unwrap();
    assert_eq!(approved["approval_id"], "apr-approve-1000-1");
    let after: stage_core::helper::HelperApprovalStore =
        serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
    assert!(after.pending.is_empty());
    assert_eq!(after.records.len(), 1);
    assert_eq!(after.records[0].op_digest, digest);
    assert_eq!(after.records[0].summary, pending.summary);
}

#[test]
fn approve_refuses_tampered_stored_summary_effects_argv_or_expiry() {
    let root = TempRoot::new("approve-tamper");
    let state_dir = root.join("state");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = stage_platform::unix::current_uid().unwrap();
    let op = stage_core::helper::HelperOp::CreateStageAccount {
        account: String::from("stageaccount"),
        uid: 503,
        full_name: String::from("Stage Account"),
        admin: true,
    };
    let preview = stage_core::helper::preview_helper_op(op.clone(), 1_000, None).unwrap();
    let pending = stage_core::helper::HelperApprovalRequest::from_plan(&op, &preview, 1_000)
        .expect("pending");
    let digest = pending.digest.clone();
    let store_path = state_dir.join("helper-approvals.json");
    for (name, mutate) in [
        (
            "summary",
            (|request: &mut stage_core::helper::HelperApprovalRequest| {
                request.summary = String::from("tampered summary");
            }) as fn(&mut stage_core::helper::HelperApprovalRequest),
        ),
        ("effects", |request| {
            request.effects.users.push(String::from("other"));
        }),
        ("argv", |request| {
            request.argv.push(String::from("--extra"));
        }),
        ("expiry", |request| {
            request.expires_at_unix = 9_999;
        }),
        ("op-kind", |request| {
            request.op_kind = String::from("other-op");
        }),
    ] {
        let mut tampered = pending.clone();
        mutate(&mut tampered);
        let store = stage_core::helper::HelperApprovalStore {
            schema_version: 1,
            records: Vec::new(),
            pending: vec![tampered],
        };
        std::fs::write(&store_path, serde_json::to_string_pretty(&store).unwrap()).unwrap();
        std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = stage_install::runtime::load_pending_approval_request_in_state_dir_for_uid(
            &state_dir, &digest, 1_000, uid,
        )
        .unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::PolicyApprovalRequired,
            "{name}: {error:?}"
        );
        assert_eq!(
            error.details["reason"], "pending_approval_drift",
            "{name}: {error:?}"
        );
        let error = stage_install::runtime::approve_digest_in_state_dir_for_uid(
            &state_dir, &digest, 501, 1_000, uid,
        )
        .unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::PolicyApprovalRequired,
            "{name}: {error:?}"
        );
        let after: stage_core::helper::HelperApprovalStore =
            serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
        assert!(after.records.is_empty(), "{name} must not write approval");
    }
}

#[test]
fn approve_flocks_store_across_root_read_modify_write_and_never_unlinks_lock() {
    let root = TempRoot::new("approve-lock");
    let state_dir = root.join("state");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = stage_platform::unix::current_uid().unwrap();
    let op = stage_core::helper::HelperOp::RemoveStageAccount {
        account: String::from("stageaccount"),
        uid: 503,
    };
    let plan = stage_core::helper::preview_helper_op(op.clone(), 1_000, None).unwrap();
    let pending =
        stage_core::helper::HelperApprovalRequest::from_plan(&op, &plan, 1_000).expect("pending");
    let digest = pending.digest.clone();
    let store_path = state_dir.join("helper-approvals.json");
    let store = stage_core::helper::HelperApprovalStore {
        schema_version: 1,
        records: Vec::new(),
        pending: vec![pending],
    };
    std::fs::write(&store_path, serde_json::to_string_pretty(&store).unwrap()).unwrap();
    std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let lock_path = stage_core::helper::helper_approval_lock_path(&state_dir);
    let held = stage_platform::store::lock_exclusive(&lock_path).unwrap();
    let state_thread = state_dir.clone();
    let digest_thread = digest.clone();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        let result = stage_install::runtime::approve_digest_in_state_dir_for_uid(
            &state_thread,
            &digest_thread,
            501,
            1_000,
            uid,
        );
        result_tx.send(result).unwrap();
    });
    started_rx.recv().unwrap();
    assert!(
        matches!(
            result_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ),
        "root approve must block while the approval store flock is held"
    );
    drop(held);
    let result = result_rx
        .recv()
        .expect("approve completes after lock release")
        .unwrap();
    assert_eq!(result["verb"], "approve");
    handle.join().unwrap();
    let after: stage_core::helper::HelperApprovalStore =
        serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
    assert_eq!(after.records.len(), 1);
    assert!(after.pending.is_empty());
    assert!(lock_path.exists(), "approval lock file is never unlinked");
}

#[test]
fn explicit_config_layout_check_requires_root_owned_read_only_metadata() {
    let root = TempRoot::new("explicit-layout");
    let config = fixture_config(&root);
    let config_path = write_config(&root, &config);
    // Temp ancestors are not root-owned, so layout ancestry verification refuses first.
    let error = stage_install::check_layout_file(&config_path).unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigUsageInvalid);
    let metadata_error =
        stage_install::config::layout_file_metadata_trust(&config_path).unwrap_err();
    assert_eq!(metadata_error.code, ErrorCode::PolicyHelperIdentityMismatch);
    assert_eq!(metadata_error.details["reason"], "untrusted_install_layout");
    // Plan dry-run remains unprivileged parse/validation only; execution checks root+layout first.
    let (code, stdout, stderr) = run_bin(&[
        "--json",
        "--config",
        &config_path.to_string_lossy(),
        "--plan",
        "install-helper",
    ]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
}

#[test]
fn install_and_status_plans_create_state_dir_bind_stage_identity_and_verify_serving() {
    let root = TempRoot::new("fresh-host");
    let config = fixture_config(&root);
    let installer_source = root.join("built/stage-install");
    std::fs::write(&installer_source, b"installer-binary").unwrap();
    let install =
        plan_for_verb(&config, &installer_source, InstallVerb::InstallHelper, true).unwrap();
    for required in [
        "create-helper-state-dir",
        "verify-helper-state-dir",
        "write-launch-daemon",
    ] {
        assert!(
            install.steps.iter().any(|step| step.id == required),
            "missing install step {required}"
        );
    }
    let state_step = install
        .steps
        .iter()
        .find(|step| step.id == "create-helper-state-dir")
        .unwrap();
    assert!(state_step.argv.windows(5).any(|window| window
        == [
            "/bin/mkdir",
            "-p",
            "-m",
            "0700",
            "/Library/Application Support/Stage/helper"
        ]));
    let plist = install
        .files
        .iter()
        .find(|spec| spec.path == config.helper_plist_path)
        .and_then(|spec| spec.contents.as_deref())
        .unwrap();
    assert!(plist.contains("<string>--state-dir</string>"));
    assert!(plist.contains("<string>/Library/Application Support/Stage/helper</string>"));
    assert!(plist.contains("<string>--stage-account</string>"));
    assert!(plist.contains("<string>stageaccount</string>"));
    assert!(plist.contains("<string>--stage-uid</string>"));
    assert!(plist.contains("<string>503</string>"));
    assert!(plist.contains("<key>KeepAlive</key><true/>"));
    assert!(plist.contains("<key>RunAtLoad</key><true/>"));

    let status = plan_for_verb(&config, &installer_source, InstallVerb::Status, true).unwrap();
    assert!(status
        .steps
        .iter()
        .any(|step| step.id == "check-helper-serving"));
}

#[test]
fn stage_binding_validation_rejects_missing_fields_and_reserved_or_owner_identity() {
    let root = TempRoot::new("binding-validation");
    let config = fixture_config(&root);
    let mut missing_state = config.clone();
    missing_state.helper_state_dir = PathBuf::from("relative/state");
    assert_eq!(
        missing_state.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut reserved = config.clone();
    reserved.stage_account = String::from("root");
    assert_eq!(
        reserved.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut owner_match = config.clone();
    owner_match.stage_uid = owner_match.owner_uid;
    assert_eq!(
        owner_match.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut low_uid = config.clone();
    low_uid.stage_uid = 501;
    assert_eq!(
        low_uid.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
}

#[test]
fn staged_bytes_tampered_after_signature_verification_are_refused() {
    let root = TempRoot::new("staged-tamper");
    let config = fixture_config(&root);
    let installer_source = root.join("built/stage-install");
    std::fs::write(&installer_source, b"installer-binary").unwrap();
    let plan = plan_for_verb(&config, &installer_source, InstallVerb::InstallHelper, true).unwrap();
    let installer_spec = plan
        .files
        .iter()
        .find(|spec| spec.path == config.installer_path)
        .unwrap();
    stage_install::verify_staged_bytes(installer_spec, b"installer-binary").unwrap();
    let error =
        stage_install::verify_staged_bytes(installer_spec, b"tampered-after-verify").unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyHelperIdentityMismatch);
    assert_eq!(error.details["reason"], "staged_bytes_changed");

    // Swapping the source after the single read/stage cannot alter the plan's pinned digest or
    // bypass the staged-byte check.
    let pinned_sha = installer_spec.sha256.clone().unwrap();
    std::fs::write(&installer_source, b"swapped-source-after-stage").unwrap();
    let replanned =
        plan_for_verb(&config, &installer_source, InstallVerb::InstallHelper, true).unwrap();
    let swapped_sha = replanned
        .files
        .iter()
        .find(|spec| spec.path == config.installer_path)
        .and_then(|spec| spec.sha256.clone())
        .unwrap();
    assert_ne!(pinned_sha, swapped_sha);
    assert_eq!(
        stage_install::verify_staged_bytes(installer_spec, b"swapped-source-after-stage")
            .unwrap_err()
            .details["reason"],
        "staged_bytes_changed"
    );

    // Missing layout beside a non-installed executable is rejected before trusting it.
    let fake_exe = root.join("not-installed-stage-install");
    std::fs::write(&fake_exe, b"x").unwrap();
    assert!(stage_install::load_pinned_layout(&fake_exe).is_err());
}

#[test]
fn helper_status_ping_receipt_must_match_policy_and_configured_stage_binding() {
    let root = TempRoot::new("ping");
    let config = fixture_config(&root);
    let good = serde_json::json!({
        "ok": true,
        "summary": "helper channel serving",
        "policy_digest": stage_core::helper::helper_policy_digest(),
        "stage_account": "stageaccount",
        "stage_uid": 503,
    });
    let response: stage_core::helper::HelperChannelResponse = serde_json::from_value(good).unwrap();
    assert!(
        stage_install::validate_helper_ping_response(&response, &config)
            .unwrap()
            .contains("stageaccount")
    );
    let mut wrong_account = response.clone();
    wrong_account.stage_account = Some(String::from("other"));
    assert_eq!(
        stage_install::validate_helper_ping_response(&wrong_account, &config)
            .unwrap_err()
            .details["reason"],
        "helper_channel_binding_mismatch"
    );
    let mut wrong_policy = response.clone();
    wrong_policy.policy_digest = Some(String::from("different"));
    assert_eq!(
        stage_install::validate_helper_ping_response(&wrong_policy, &config)
            .unwrap_err()
            .details["reason"],
        "helper_channel_binding_mismatch"
    );
    let mut unhealthy = response;
    unhealthy.ok = false;
    unhealthy.error = Some(String::from("not serving"));
    assert_eq!(
        stage_install::validate_helper_ping_response(&unhealthy, &config)
            .unwrap_err()
            .details["reason"],
        "helper_channel_unhealthy"
    );
}

#[test]
fn printed_bootstrap_command_is_shell_quoted_and_round_trips_to_the_argv() {
    let root = TempRoot::new("quoting");
    let config = fixture_config(&root);
    let source =
        PathBuf::from("/Volumes/some owner/Library/Application Support/it's $HOME/stage-install");
    let hash = "0".repeat(64);
    let plan = stage_install::plan::plan_install_with_hashes(&config, &source, &hash, &hash, true)
        .expect("plan");
    let command = plan
        .bootstrap_command
        .replace("<install-config.json>", "'/cfg dir/install-config.json'");
    let script = ["printf '%s\\n' ", &command].concat();
    let output = Command::new("sh")
        .args(["-c", &script])
        .output()
        .expect("run sh");
    let text = String::from_utf8(output.stdout).unwrap();
    let echoed: Vec<&str> = text.lines().collect();
    assert_eq!(
        echoed,
        [
            "sudo",
            "/Volumes/some owner/Library/Application Support/it's $HOME/stage-install",
            "--config",
            "/cfg dir/install-config.json",
            "install-helper"
        ],
        "{}",
        plan.bootstrap_command
    );
}

#[test]
fn corpus_74_75_install_and_uninstall_plans_fence_trim_state_first_and_preserve_trim_and_consent() {
    let root = TempRoot::new("plan-trim-fence");
    let config = fixture_config(&root);
    let installer_source = root.join("built/stage-install");
    std::fs::write(&installer_source, b"installer-binary").unwrap();

    let install =
        plan_for_verb(&config, &installer_source, InstallVerb::InstallHelper, true).unwrap();
    assert_eq!(
        install.steps.first().map(|step| step.id.as_str()),
        Some("check-trim-state"),
        "install-helper must check/fence trim state before any mutation: {:?}",
        install
            .steps
            .iter()
            .map(|step| step.id.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        install.steps[0].in_process.as_deref(),
        Some("check_trim_state")
    );
    let trim_path = config.helper_state_dir.join("trim");
    let consent_path = config.helper_state_dir.join("bare-consent.json");
    for spec in &install.files {
        assert!(!spec.path.starts_with(&trim_path));
        assert_ne!(spec.path, consent_path);
    }

    let uninstall = plan_for_verb(
        &config,
        &installer_source,
        InstallVerb::UninstallHelper,
        true,
    )
    .unwrap();
    assert_eq!(
        uninstall.steps.first().map(|step| step.id.as_str()),
        Some("check-trim-state"),
        "uninstall-helper must check/fence trim state before bootout or file removal: {:?}",
        uninstall
            .steps
            .iter()
            .map(|step| step.id.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        uninstall.steps[0].in_process.as_deref(),
        Some("check_trim_state")
    );
    for removed in &uninstall.removed_files {
        assert!(!removed.starts_with(&trim_path));
        assert_ne!(removed, &consent_path);
    }
}

#[test]
fn corpus_79_sudoers_drop_in_enforces_zero_timestamp_timeout_and_passwords_consent_bare() {
    let root = TempRoot::new("sudoers-consent");
    let config = fixture_config(&root);
    let drop_in = config.sudoers_content().unwrap();
    let installer = config.installer_path.to_string_lossy();

    let expected_defaults = format!("Defaults!{installer} timestamp_timeout=0");
    assert!(
        drop_in.lines().any(|line| line.trim() == expected_defaults),
        "missing timestamp_timeout=0 line in:\n{drop_in}"
    );
    assert!(
        !drop_in.contains("consent-bare"),
        "consent-bare must never appear in NOPASSWD drop-in:\n{drop_in}"
    );
    assert!(
        !drop_in.contains("approve"),
        "approve must never appear in NOPASSWD drop-in:\n{drop_in}"
    );

    // Fake sudo policy evaluator over the rendered drop-in: parses Defaults! and NOPASSWD rules.
    let mut timestamp_timeout_zero = false;
    let mut nopasswd_commands: Vec<String> = Vec::new();
    for line in drop_in.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == expected_defaults {
            timestamp_timeout_zero = true;
        } else if let Some(rest) =
            line.strip_prefix(&format!("{} ALL=(root) NOPASSWD:", config.owner))
        {
            for cmd in rest.split(',') {
                nopasswd_commands.push(cmd.trim().to_owned());
            }
        }
    }
    assert!(timestamp_timeout_zero);

    let requires_password = |invoked_cmd: &str| -> bool {
        let is_nopasswd = nopasswd_commands
            .iter()
            .any(|allowed| allowed == invoked_cmd);
        !is_nopasswd
    };
    let can_reuse_cached_credential = || -> bool { !timestamp_timeout_zero };

    assert!(!requires_password(&format!("{installer} install-helper")));
    assert!(!requires_password(&format!("{installer} uninstall-helper")));
    assert!(!requires_password(&format!("{installer} status")));
    assert!(requires_password(&format!("{installer} consent-bare")));
    assert!(requires_password(&format!(
        "{installer} --config /etc/stage.json consent-bare --disclosure-sha256 a --trim-set-sha256 b"
    )));
    assert!(requires_password(&format!(
        "{installer} approve {}",
        "a".repeat(64)
    )));
    assert!(!can_reuse_cached_credential());
}

#[test]
fn corpus_74_75_76_installer_trim_fence_refuses_pending_failed_corrupt_unreadable_and_preserves_state(
) {
    use std::os::unix::fs::PermissionsExt as _;

    let blocking_cases: &[(&str, &str, &[u8])] = &[
        (
            "bare-awaiting-login-proof",
            "tx-503.json",
            br#"{"mode":"bare","state":"awaiting_login_proof"}"#,
        ),
        (
            "bare-active",
            "tx-503.json",
            br#"{"mode":"bare","state":"active"}"#,
        ),
        (
            "bare-failed",
            "tx-503.json",
            br#"{"mode":"bare","state":"failed"}"#,
        ),
        (
            "twin-applying",
            "tx-503.json",
            br#"{"mode":"twin","state":"applying"}"#,
        ),
        (
            "twin-failed",
            "tx-503.json",
            br#"{"mode":"twin","state":"failed"}"#,
        ),
        ("corrupt-unacked", "tx-503.corrupt-1700000000", b"corrupt"),
    ];

    for (name, file_name, bytes) in blocking_cases {
        let root = TempRoot::new("install-fence-block");
        let state_dir = root.join("state");
        let trim = state_dir.join("trim");
        std::fs::create_dir_all(&trim).unwrap();
        let entry_path = trim.join(file_name);
        std::fs::write(&entry_path, bytes).unwrap();
        let consent_path = state_dir.join("bare-consent.json");
        let consent_bytes = br#"{"schema_version":1,"consent_id":"bc-0123456789abcdef"}"#;
        std::fs::write(&consent_path, consent_bytes).unwrap();

        for verb in [InstallVerb::InstallHelper, InstallVerb::UninstallHelper] {
            let err = stage_install::enforce_trim_fence_for_verb(&state_dir, verb).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::DaemonRecoveryRequired,
                "{name}/{verb:?}: {err:?}"
            );
            assert_eq!(err.details["reason"], "bare_tx_pending");
        }
        assert_eq!(std::fs::read(&entry_path).unwrap(), *bytes);
        assert_eq!(std::fs::read(&consent_path).unwrap(), consent_bytes);
    }

    // Corpus 76: unreadable trim/ refuses both install-helper and uninstall-helper (never "no tx").
    let root = TempRoot::new("install-fence-unreadable");
    let state_dir = root.join("state");
    let trim = state_dir.join("trim");
    std::fs::create_dir_all(&trim).unwrap();
    std::fs::set_permissions(&trim, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_dir(&trim).is_ok();
    if !readable {
        for verb in [InstallVerb::InstallHelper, InstallVerb::UninstallHelper] {
            let err = stage_install::enforce_trim_fence_for_verb(&state_dir, verb).unwrap_err();
            assert_eq!(err.code, ErrorCode::DaemonRecoveryRequired);
            assert_eq!(err.details["reason"], "bare_tx_pending");
        }
    }
    std::fs::set_permissions(&trim, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Clean trim/ (with provisioning-<uid>.json, active Twin tx, and bare-consent.json) passes and
    // leaves every byte untouched.
    let root = TempRoot::new("install-fence-clean");
    let state_dir = root.join("state");
    let trim = state_dir.join("trim");
    std::fs::create_dir_all(&trim).unwrap();
    let prov = trim.join("provisioning-503.json");
    let prov_bytes = br#"{"schema_version":1,"uid":503,"created_at":100,"seeded":true}"#;
    std::fs::write(&prov, prov_bytes).unwrap();
    let twin_tx = trim.join("tx-503.json");
    let twin_bytes = br#"{"mode":"twin","state":"active"}"#;
    std::fs::write(&twin_tx, twin_bytes).unwrap();
    let consent = state_dir.join("bare-consent.json");
    let consent_bytes = br#"{"schema_version":1,"consent_id":"bc-0123456789abcdef"}"#;
    std::fs::write(&consent, consent_bytes).unwrap();

    for verb in [InstallVerb::InstallHelper, InstallVerb::UninstallHelper] {
        stage_install::enforce_trim_fence_for_verb(&state_dir, verb).unwrap();
    }
    assert_eq!(std::fs::read(&prov).unwrap(), prov_bytes);
    assert_eq!(std::fs::read(&twin_tx).unwrap(), twin_bytes);
    assert_eq!(std::fs::read(&consent).unwrap(), consent_bytes);
}
