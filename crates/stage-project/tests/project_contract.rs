#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        reason = "integration test helpers expect fixture project paths"
    )
)]

use serde_json::Value;
use stage_core::error::ErrorCode;
use stage_core::mode::{AppCooperation, CapabilityFidelity, HostFacts, ModeId, SipPosture};
use stage_core::observe::{Observation, ObservationSource};
use stage_core::stagefile::lock::LockStatus;
use stage_core::stagefile::{validate_source, PlanOptions, StagefileError};
use stage_project::{
    build_plan, collect_files, discover_with, load_file, load_source, lock_path, lock_plan,
    read_lockfile, write_lockfile,
};
use std::fs;
use std::path::Path;

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().expect("short temp root")
}

fn cleanup(root: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test cleanup of the temporary directory is best-effort and has no error channel"
    )]
    let _ = fs::remove_dir_all(root);
}

#[test]
fn strict_yaml_rejects_duplicates_aliases_tags_non_string_keys_and_large_input() {
    for yaml in [
        "version: 1\nname: demo\nname: other\ntests: []\n",
        "version: 1\nname: demo\nx-a: &a foo\nx-b: *a\ntests: []\n",
        "version: 1\nname: demo\nx-a: !custom foo\ntests: []\n",
        "version: 1\nname: demo\n1: value\ntests: []\n",
        "version: 1\nname: demo\ntests: []\n---\nversion: 1\nname: x\ntests: []\n",
    ] {
        let report = validate_source(yaml);
        assert!(!report.valid());
        assert_eq!(
            report.diagnostics[0].code,
            ErrorCode::ConfigManifestParseError
        );
    }
    let too_large = format!("# {}\n", "x".repeat(1024 * 1024));
    let report = validate_source(&too_large);
    assert!(!report.valid());
    assert_eq!(
        report.diagnostics[0].code,
        ErrorCode::ConfigManifestParseError
    );
}

#[test]
fn validation_collects_all_diagnostics_sorted_by_pointer() {
    let yaml = r#"
version: 2
name: Bad_Name
unknown_field: true
modes:
  allowed: [shadow, nope, shadow]
  default: bare
profiles:
  default:
    permissions: [bogus]
environment:
  display: huge
  fixture_home: ../escape
secrets:
  TOKEN:
    from: vault
workspace:
  exclude: [/abs, "a/../b"]
hooks:
  setup:
    - name: bad_hook
      run: "echo shell"
      timeout: 10s
tests:
  - name: smoke
    run: /absolute/script.sh
    timeout: 999h
    requires: [gui, input-targeted]
    depends_on: [missing]
    retries:
      max: 3
      on: [999]
      backoff: 45s
    artifacts:
      - path: ../out
        required: true
    on_failure: [screenshot, bogus]
  - name: smoke
    run: ./tests/a.sh
"#;
    let report = validate_source(yaml);
    assert!(!report.valid());
    let diagnostics = report.diagnostics_sorted();
    assert!(diagnostics.len() >= 12, "{diagnostics:#?}");
    let pointers: Vec<&str> = diagnostics.iter().map(|d| d.pointer.as_str()).collect();
    let mut sorted = pointers.clone();
    sorted.sort();
    assert_eq!(pointers, sorted);
    for code in [
        ErrorCode::ConfigManifestVersionUnsupported,
        ErrorCode::ConfigManifestSchemaInvalid,
        ErrorCode::ConfigModeUnknown,
        ErrorCode::ConfigModeNotAllowed,
        ErrorCode::ConfigManifestPathEscape,
        ErrorCode::ConfigSecretProviderUnsupported,
        ErrorCode::ConfigTimeoutOutOfRange,
        ErrorCode::ConfigDependencyUnknown,
        ErrorCode::ConfigDuplicateTestName,
        ErrorCode::ConfigRetryPolicyInvalid,
    ] {
        assert!(
            diagnostics.iter().any(|d| d.code == code),
            "missing diagnostic {code}: {diagnostics:#?}"
        );
    }
    let error = StagefileError::from_diagnostics(diagnostics);
    assert!(error
        .errors
        .iter()
        .all(|e| e.code.class() == stage_core::error::ErrorClass::UserError));
    let result = error.result.expect("diagnostics result");
    let codes: Vec<&str> = result["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"config.manifest_path_escape"));
}

#[test]
fn glob_patterns_whose_components_can_match_dot_or_dotdot_are_rejected() {
    let valid = r#"
version: 1
name: demo
workspace:
  exclude: [.git, ".stage", "*.xcuserstate"]
tests:
  - name: smoke
    run: ./tests/a.sh
    artifacts:
      - path: reports/
      - path: screenshots/*.png
"#;
    assert!(validate_source(valid).valid());
    for (label, pattern) in [
        ("exclude bracket dotdot", "[.][.]/secret"),
        ("exclude bracket dot", "[.]/secret"),
        ("exclude brace alternatives", "{.,..}/secret"),
        ("exclude nested bracket dotdot", "a/[.][.]/secret"),
    ] {
        let yaml =
            format!("version: 1\nname: demo\nworkspace:\n  exclude: [\"{pattern}\"]\ntests: []\n");
        let report = validate_source(&yaml);
        assert!(!report.valid(), "exclude accepted {label}: {pattern}");
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == ErrorCode::ConfigManifestPathEscape),
            "{label}: {:#?}",
            report.diagnostics
        );
    }
    for (label, pattern) in [
        ("artifact bracket dotdot", "[.][.]/secret"),
        ("artifact bracket dot", "[.]/secret"),
        ("artifact brace alternatives", "{..,reports}/secret"),
    ] {
        let yaml = format!(
            "version: 1\nname: demo\ntests:\n  - name: smoke\n    run: ./tests/a.sh\n    artifacts:\n      - path: \"{pattern}\"\n"
        );
        let report = validate_source(&yaml);
        assert!(!report.valid(), "artifact accepted {label}: {pattern}");
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == ErrorCode::ConfigManifestPathEscape),
            "{label}: {:#?}",
            report.diagnostics
        );
    }
}

#[test]
fn glob_confinement_accepts_ordinary_wildcards_and_rejects_dot_components() {
    let accept = ["**", "*", "**/*.tmp", "reports/*", ".cache/**"];
    let accept_exclude = accept
        .iter()
        .map(|pattern| format!("\"{pattern}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let valid_exclude = format!(
        "version: 1\nname: demo\nworkspace:\n  exclude: [{accept_exclude}]\ntests:\n  - name: smoke\n    run: ./tests/a.sh\n"
    );
    let report = validate_source(&valid_exclude);
    assert!(report.valid(), "{:#?}", report.diagnostics);
    let accept_artifacts = accept
        .iter()
        .map(|pattern| format!("      - path: \"{pattern}\"\n"))
        .collect::<String>();
    let valid_artifacts = format!(
        "version: 1\nname: demo\ntests:\n  - name: smoke\n    run: ./tests/a.sh\n    artifacts:\n{accept_artifacts}"
    );
    let report = validate_source(&valid_artifacts);
    assert!(report.valid(), "{:#?}", report.diagnostics);

    for pattern in ["..", "[.][.]/x", "{.,..}/x", "a/../b", ".?", ".*"] {
        for (surface, yaml) in [
            (
                "exclude",
                format!(
                    "version: 1\nname: demo\nworkspace:\n  exclude: [\"{pattern}\"]\ntests: []\n"
                ),
            ),
            (
                "artifact",
                format!(
                    "version: 1\nname: demo\ntests:\n  - name: smoke\n    run: ./tests/a.sh\n    artifacts:\n      - path: \"{pattern}\"\n"
                ),
            ),
        ] {
            let report = validate_source(&yaml);
            assert!(!report.valid(), "{surface} accepted {pattern}");
            assert!(
                report
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == ErrorCode::ConfigManifestPathEscape),
                "{surface} {pattern}: {:#?}",
                report.diagnostics
            );
        }
    }
}

#[test]
fn block_scalars_are_opaque_to_alias_tag_and_document_markers() {
    let root = temp_root("block-scalar");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("tests/a.sh"), "#!/bin/sh\n").unwrap();
    let yaml = r#"
version: 1
name: demo
description: |-
  literal text with *alias-like !tag-like &anchor-like tokens
  ---
  nested: [still, "literal * text"]
workspace:
  source: .
  exclude:
    - "*.tmp"
tests:
  - name: smoke
    run: ./tests/a.sh
    args:
      - |+
        line one
        !not-a-tag *not-an-alias
        ---
      - >-
        folded text with & and * and ! and ---
      - |2
        explicitly indented block
"#;
    let report = validate_source(yaml);
    assert!(
        report.valid(),
        "block scalar rejected: {:#?}",
        report.diagnostics_sorted()
    );
    cleanup(&root);
}

#[test]
fn aliases_tags_and_second_documents_still_fail_outside_block_scalars() {
    for (label, yaml, needle) in [
        (
            "alias",
            "version: 1\nname: demo\nx-base: &a value\nx-copy: *a\ntests: []\n",
            "alias",
        ),
        (
            "anchor",
            "version: 1\nname: demo\nx-base: &a value\ntests: []\n",
            "anchor",
        ),
        (
            "tag",
            "version: 1\nname: demo\nx-tagged: !custom value\ntests: []\n",
            "tag",
        ),
        (
            "second-document",
            "version: 1\nname: demo\ntests: []\n---\nversion: 1\nname: second\ntests: []\n",
            "document",
        ),
    ] {
        let report = validate_source(yaml);
        assert!(!report.valid(), "{label}");
        assert_eq!(
            report.diagnostics[0].code,
            ErrorCode::ConfigManifestParseError
        );
        let message = report.diagnostics[0].message.to_ascii_lowercase();
        assert!(
            message.contains(needle),
            "{label}: message {message:?} did not mention {needle}"
        );
    }
}

#[test]
fn validates_full_feature_stagefile_and_rejects_unknown_capability() {
    let root = temp_root("full");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("fixtures/home")).unwrap();
    fs::create_dir_all(root.join("profiles")).unwrap();
    fs::write(root.join("tests/settings.sh"), "#!/bin/sh\n").unwrap();
    fs::write(
        root.join("profiles/twin.toml"),
        "name = 'twin-profile'\nkind = 'twin'\n",
    )
    .unwrap();
    let yaml = r#"
version: 1
name: my-app
description: generic app
app:
  bundle: ./build/My App.app
  bundle_id: com.example.myapp
  executable: My App
  launch_args: [--reset]
  install: copy
  expected_sha256: null
modes:
  allowed: [shadow, twin, bare]
  default: twin
  matrix: [twin, bare]
default_profile: default
profiles:
  default:
    requires: [gui]
    stage_profile:
      preset: lean
    golden_home: true
    permissions: [accessibility, screen_recording]
    env:
      FEATURE_FLAG: "1"
  alt:
    stage_profile:
      file: ./profiles/twin.toml
environment:
  display: 1800x1169@120
  locale: en_US.UTF-8
  timezone: UTC
  keyboard_layout: US
  fixture_home: ./fixtures/home
  env:
    APP_ENV: test
secrets:
  API_TOKEN:
    from: host-env
    name: STAGE_API_TOKEN
  FILE_TOKEN:
    from: file
    path: ./local/token
    mode: "0600"
  KEYCHAIN_TOKEN:
    from: keychain
    service: com.example.myapp
    account: test
workspace:
  source: .
  exclude: [.git, ".stage", "*.xcuserstate"]
hooks:
  setup:
    - name: install-app
      run: ./scripts/install-app.sh
      args: ["--bundle", "x"]
      timeout: 2m
      requires: [gui]
  teardown:
    - name: stop-app
      run: ./scripts/stop-app.sh
      timeout: 30s
tests:
  - name: settings-flow
    run: ./tests/settings.sh
    args: ["--suite", "settings"]
    timeout: 5m
    requires: [gui, clipboard]
    depends_on: [launch-smoke]
    retries:
      max: 2
      on: [75, timeout]
      backoff: 2s
      reset_home: true
    env:
      SETTINGS_SCREEN: general
    artifacts:
      - path: reports/
        required: true
      - path: screenshots/*.png
    on_success: [screenshot]
    on_failure: [screenshot, windows, processes, logs]
    continue_on_failure: false
    fail_fast: false
  - name: launch-smoke
    run: ./tests/settings.sh
    on_failure: [screen-recording]
"#;
    let loaded = load_source(yaml, &root, "Stagefile.yaml").expect("valid manifest");
    assert_eq!(loaded.manifest.modes.allowed.len(), 3);
    assert_eq!(loaded.manifest.tests.len(), 2);
    assert_eq!(loaded.manifest.secrets.len(), 3);
    assert_eq!(
        loaded.manifest.environment.fixture_home.as_deref(),
        Some("fixtures/home")
    );
    let bad = yaml.replace(
        "requires: [gui, clipboard]",
        "requires: [gui, input-targeted]",
    );
    let error = load_source(&bad, &root, "Stagefile.yaml").unwrap_err();
    assert!(error
        .errors
        .iter()
        .any(|e| e.code == ErrorCode::ConfigManifestSchemaInvalid));
    assert!(error.result.unwrap()["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["pointer"] == "/tests/0/requires/1"));

    let native = load_source(
        &yaml.replace(
            "requires: [gui, clipboard]",
            "requires: [gui, {capability: physical-panel, fidelity: native}]",
        ),
        &root,
        "Stagefile.yaml",
    )
    .expect("native fidelity requirement");
    let test = &native.manifest.tests[0];
    assert_eq!(test.requires.len(), 2);
    assert_eq!(test.requires[0].fidelity(), None);
    assert_eq!(
        test.requires[1].fidelity(),
        Some(CapabilityFidelity::Native)
    );
    let cooperating_yaml = yaml.replace(
        "  executable: My App\n",
        "  executable: My App\n  in_app_adapter: true\n",
    );
    let cooperating =
        load_source(&cooperating_yaml, &root, "Stagefile.yaml").expect("cooperating app manifest");
    assert_eq!(
        cooperating.manifest.app.expect("app").cooperation,
        AppCooperation::InAppAdapter
    );
    let bad_cooperation = yaml.replace(
        "  executable: My App\n",
        "  executable: My App\n  cooperation: bogus\n",
    );
    let error = load_source(&bad_cooperation, &root, "Stagefile.yaml").unwrap_err();
    assert!(error
        .errors
        .iter()
        .any(|e| e.code == ErrorCode::ConfigManifestSchemaInvalid));
    for fidelity in ["strong", "emulated", "none"] {
        let bad_fidelity = yaml.replace(
            "requires: [gui, clipboard]",
            &format!("requires: [gui, {{capability: physical-panel, fidelity: {fidelity}}}]"),
        );
        let error = load_source(&bad_fidelity, &root, "Stagefile.yaml").unwrap_err();
        assert!(error
            .errors
            .iter()
            .any(|e| e.code == ErrorCode::ConfigManifestSchemaInvalid));
        assert!(error.result.unwrap()["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["pointer"] == "/tests/0/requires/1/fidelity"));
    }
    let bad_key = yaml.replace(
        "requires: [gui, clipboard]",
        "requires: [{capability: gui, fidelity: native, extra: 1}]",
    );
    let error = load_source(&bad_key, &root, "Stagefile.yaml").unwrap_err();
    assert!(error.result.unwrap()["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["pointer"] == "/tests/0/requires/0/extra"));
    cleanup(&root);
}

#[test]
fn validation_diagnostic_reports_reason_without_echoing_absolute_input_path() {
    let foreign = format!("/{}/{}/secret.sh", "Users", "foreign-reviewer");
    let yaml = format!("version: 1\nname: demo\ntests:\n  - name: smoke\n    run: {foreign}\n");
    let report = validate_source(&yaml);
    assert!(!report.valid());
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, ErrorCode::ConfigManifestPathEscape);
    assert_eq!(diagnostic.pointer, "/tests/0/run");
    assert!(!diagnostic.message.contains(&foreign));
    assert!(!diagnostic.message.contains("foreign-reviewer"));
    assert!(diagnostic.message.contains("absolute"));
}

#[test]
fn path_confinement_rejects_absolute_parent_backslash_and_symlink_escape() {
    let root = temp_root("paths");
    let outside = temp_root("outside");
    fs::write(outside.join("secret.sh"), "#!/bin/sh\n").unwrap();
    std::os::unix::fs::symlink(outside.join("secret.sh"), root.join("evil.sh")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("outside-dir")).unwrap();
    let yaml = "version: 1\nname: demo\ntests:\n  - name: smoke\n    run: ./evil.sh\n";
    let error = load_source(yaml, &root, "Stagefile.yaml").unwrap_err();
    assert_eq!(error.errors[0].code, ErrorCode::ConfigManifestPathEscape);
    for path in ["../escape.sh", "/bin/sh", "..\\escape.sh"] {
        let yaml = format!("version: 1\nname: demo\ntests:\n  - name: smoke\n    run: {path}\n");
        let report = validate_source(&yaml);
        assert!(!report.valid(), "{path}");
        assert_eq!(
            report.diagnostics[0].code,
            ErrorCode::ConfigManifestPathEscape
        );
    }
    let nested = "version: 1\nname: demo\ntests:\n  - name: smoke\n    run: ./outside-dir/new.sh\n";
    let error = load_source(nested, &root, "Stagefile.yaml").unwrap_err();
    assert_eq!(error.errors[0].code, ErrorCode::ConfigManifestPathEscape);
    cleanup(&root);
    cleanup(&outside);
}

#[test]
fn profile_file_validation_reports_invalid_profiles_without_host_paths() {
    let root = temp_root("profile");
    fs::write(
        root.join("bad.toml"),
        "name = 'bad'\nkind = 'twin'\nenabled_toggles = ['not_a_toggle']\n",
    )
    .unwrap();
    let yaml = r#"
version: 1
name: demo
profiles:
  default:
    stage_profile:
      file: ./bad.toml
tests:
  - name: smoke
    run: ./tests/a.sh
"#;
    let error = load_source(yaml, &root, "Stagefile.yaml").unwrap_err();
    assert!(error
        .errors
        .iter()
        .any(|e| e.code == ErrorCode::ConfigProfileInvalid));
    let text = serde_json::to_string(&error.result).unwrap();
    assert!(!text.contains(&root.to_string_lossy().into_owned()));
    cleanup(&root);
}

#[test]
fn discovery_respects_explicit_env_precedence_ambiguity_and_git_root() {
    let root = temp_root("discover");
    let repo = root.join("repo");
    let nested = repo.join("a/b");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(
        repo.join("Stagefile.yaml"),
        "version: 1\nname: demo\ntests: []\n",
    )
    .unwrap();
    let found = discover_with(None, None, &nested).unwrap();
    assert_eq!(found.root, repo);
    assert_eq!(found.display_path, "Stagefile.yaml");
    let explicit = root.join("custom.yaml");
    fs::write(&explicit, "version: 1\nname: demo\ntests: []\n").unwrap();
    let found = discover_with(Some(&explicit), None, &nested).unwrap();
    assert_eq!(found.display_path, "custom.yaml");
    let found_env = discover_with(None, Some(&explicit), &nested).unwrap();
    assert_eq!(found_env.path, explicit);
    let found_both =
        discover_with(Some(&repo.join("Stagefile.yaml")), Some(&explicit), &nested).unwrap();
    assert_eq!(found_both.path, repo.join("Stagefile.yaml"));
    if fs::hard_link(repo.join("Stagefile.yaml"), repo.join("stagefile.yaml")).is_ok() {
        let same_file = discover_with(None, None, &nested).unwrap();
        assert_eq!(same_file.path, repo.join("Stagefile.yaml"));
    }
    fs::write(
        repo.join("Stagefile.yml"),
        "version: 1\nname: demo\ntests: []\n",
    )
    .unwrap();
    let ambiguous = discover_with(None, None, &nested).unwrap_err();
    assert_eq!(ambiguous.errors[0].code, ErrorCode::ConfigManifestAmbiguous);
    let outside = root.join("outside/sub");
    fs::create_dir_all(&outside).unwrap();
    let missing = discover_with(None, None, &outside).unwrap_err();
    assert_eq!(missing.errors[0].code, ErrorCode::ConfigManifestNotFound);
    cleanup(&root);
}

#[test]
fn load_file_hashes_manifest_and_never_leaks_secret_values_or_paths() {
    let root = temp_root("load");
    let manifest_path = root.join("Stagefile.yaml");
    fs::write(
        &manifest_path,
        "version: 1\nname: demo\nsecrets:\n  API_TOKEN:\n    from: host-env\n    name: STAGE_API_TOKEN\ntests: []\n",
    )
    .unwrap();
    let loaded = load_file(&manifest_path).unwrap();
    assert_eq!(loaded.manifest.name, "demo");
    assert_eq!(loaded.manifest_sha256.len(), 64);
    let value: Value = serde_json::to_value(&loaded.manifest).unwrap();
    let text = serde_json::to_string(&value).unwrap();
    assert!(value.get("secrets").is_some());
    assert!(!text.contains("STAGE_API_TOKEN="));
    assert!(!text.contains(&root.to_string_lossy().into_owned()));
    cleanup(&root);
}

#[test]
fn collect_files_hashes_scripts_fixture_tree_and_missing_is_stable() {
    let root = temp_root("collect");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("fixtures/home")).unwrap();
    fs::write(root.join("tests/a.sh"), "#!/bin/sh\nexit 0\n").unwrap();
    fs::write(
        root.join("fixtures").join("home").join("prefs.txt"),
        "seed\n",
    )
    .unwrap();
    let yaml = r#"
version: 1
name: demo
environment:
  fixture_home: ./fixtures/home
tests:
  - name: smoke
    run: ./tests/a.sh
"#;
    let loaded = load_source(yaml, &root, "Stagefile.yaml").unwrap();
    let (files, required) = collect_files(&loaded.manifest, &root).unwrap();
    assert!(required);
    assert!(files["tests/a.sh"].starts_with("sha256:"));
    assert!(files["fixtures/home"].starts_with("sha256:"));
    assert_eq!(files["tests/a.sh"].len(), 7 + 64);
    fs::write(root.join("tests/a.sh"), "#!/bin/sh\necho changed\n").unwrap();
    let (files2, _) = collect_files(&loaded.manifest, &root).unwrap();
    assert_ne!(files["tests/a.sh"], files2["tests/a.sh"]);
    fs::remove_file(root.join("tests/a.sh")).unwrap();
    let (files3, _) = collect_files(&loaded.manifest, &root).unwrap();
    assert_eq!(
        files3["tests/a.sh"],
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    cleanup(&root);
}

#[test]
fn collect_files_propagates_io_errors_instead_of_empty_hashes() {
    use std::os::unix::fs::PermissionsExt;
    let root = temp_root("io-errors");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("fixtures").join("home")).unwrap();
    fs::write(root.join("tests/a.sh"), "#!/bin/sh\n").unwrap();
    fs::write(
        root.join("fixtures").join("home").join("prefs.txt"),
        "seed\n",
    )
    .unwrap();
    let yaml = r#"
version: 1
name: demo
environment:
  fixture_home: ./fixtures/home
tests:
  - name: smoke
    run: ./tests/a.sh
"#;
    let loaded = load_source(yaml, &root, "Stagefile.yaml").unwrap();
    let script = root.join("tests/a.sh");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&script).is_err() {
        let error = collect_files(&loaded.manifest, &root).unwrap_err();
        assert_eq!(error.errors[0].code, ErrorCode::HostIoError);
    }
    fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();

    let fixture = root.join("fixtures").join("home");
    fs::set_permissions(&fixture, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&fixture).is_err() {
        let error = collect_files(&loaded.manifest, &root).unwrap_err();
        assert_eq!(error.errors[0].code, ErrorCode::HostIoError);
    }
    fs::set_permissions(&fixture, fs::Permissions::from_mode(0o755)).unwrap();
    cleanup(&root);
}

#[test]
fn lockfile_roundtrip_status_and_frozen_probe_plan_hashes() {
    let root = temp_root("lockplan");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("fixtures/home")).unwrap();
    fs::write(root.join("tests/a.sh"), "#!/bin/sh\nexit 0\n").unwrap();
    fs::write(
        root.join("fixtures").join("home").join("prefs.txt"),
        "seed\n",
    )
    .unwrap();
    let manifest_path = root.join("Stagefile.yaml");
    fs::write(
        &manifest_path,
        r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin, bare]
  default: twin
environment:
  fixture_home: ./fixtures/home
tests:
  - name: smoke
    run: ./tests/a.sh
    timeout: 2m
"#,
    )
    .unwrap();
    let loaded = load_file(&manifest_path).unwrap();
    let options = PlanOptions {
        modes: Some(vec![ModeId::Twin]),
        ..PlanOptions::default()
    };
    let first = build_plan(&loaded, &options).unwrap();
    let second = build_plan(&loaded, &options).unwrap();
    assert_eq!(first.plan.plan_hash, second.plan.plan_hash);
    assert_eq!(first.plan.lock.status, LockStatus::Missing);
    assert!(first.plan.plan_hash.starts_with("sha256:"));
    assert!(!serde_json::to_string(&first.plan)
        .unwrap()
        .contains(&root.to_string_lossy().into_owned()));

    let lock = lock_plan(
        &loaded,
        &PlanOptions {
            modes: Some(vec![ModeId::Twin]),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let path = lock_path(&root);
    write_lockfile(&path, &lock).unwrap();
    let read = read_lockfile(&path).unwrap().unwrap();
    assert_eq!(read.lockfile_version, 1);
    assert_eq!(read.manifest_sha256, loaded.manifest_sha256);
    assert_eq!(read.capability_catalog_version, "1");
    assert_eq!(read.plan_hash, first.plan.plan_hash);
    assert!(read.files["tests/a.sh"].starts_with("sha256:"));
    let lock_text = fs::read_to_string(&path).unwrap();
    assert!(!lock_text.contains(&root.to_string_lossy().into_owned()));

    let frozen = PlanOptions {
        modes: Some(vec![ModeId::Twin]),
        frozen: true,
        ..PlanOptions::default()
    };
    let current = build_plan(&loaded, &frozen).unwrap();
    assert_eq!(current.exit_code(), 0, "{:?}", current.plan.refusals);
    assert_eq!(current.plan.lock.status, LockStatus::Current);
    assert_eq!(current.plan.plan_hash, first.plan.plan_hash);

    let probed = build_plan(
        &loaded,
        &PlanOptions {
            modes: Some(vec![ModeId::Twin]),
            frozen: true,
            probe: Some(HostFacts {
                sip_posture: Observation::observed(
                    SipPosture::Full,
                    ObservationSource::HostProbe,
                    1,
                ),
                ..HostFacts::default()
            }),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(probed.plan.plan_hash, first.plan.plan_hash);
    assert!(probed.plan.probe.is_some());
    assert!(probed.errors.is_empty());

    fs::write(root.join("tests/a.sh"), "#!/bin/sh\necho changed\n").unwrap();
    let stale = build_plan(&loaded, &frozen).unwrap();
    assert_eq!(stale.exit_code(), 2);
    assert!(stale
        .errors
        .iter()
        .any(|e| e.code == ErrorCode::ConfigPlanStale));
    let stale_status = build_plan(&loaded, &options).unwrap();
    assert_eq!(stale_status.plan.lock.status, LockStatus::Stale);
    assert_ne!(stale_status.plan.plan_hash, first.plan.plan_hash);

    let leftovers: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty());
    cleanup(&root);
}

#[test]
fn project_plan_refuses_capability_and_stage_profile_toggles_without_side_effects() {
    let root = temp_root("refuse");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("tests/a.sh"), "#!/bin/sh\n").unwrap();
    fs::write(
        root.join("profile.toml"),
        "name='toggled'\nkind='twin'\npreset='custom'\nenabled_toggles=['spotlight']\n",
    )
    .unwrap();
    let manifest_path = root.join("Stagefile.yaml");
    fs::write(
        &manifest_path,
        r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: shadow
profiles:
  default:
    stage_profile:
      file: ./profile.toml
tests:
  - name: smoke
    run: ./tests/a.sh
    requires: [external-network]
"#,
    )
    .unwrap();
    let loaded = load_file(&manifest_path).unwrap();
    let shadow = build_plan(
        &loaded,
        &PlanOptions {
            modes: Some(vec![ModeId::Shadow]),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(shadow.exit_code(), 7);
    assert!(shadow
        .errors
        .iter()
        .any(|e| e.code == ErrorCode::CapabilityMissing));

    let manifest_path = root.join("Stagefile.yaml");
    fs::write(
        &manifest_path,
        r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: shadow
profiles:
  default:
    stage_profile:
      file: ./profile.toml
tests:
  - name: smoke
    run: ./tests/a.sh
"#,
    )
    .unwrap();
    let loaded = load_file(&manifest_path).unwrap();
    let incompatible = build_plan(
        &loaded,
        &PlanOptions {
            modes: Some(vec![ModeId::Shadow]),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(incompatible.exit_code(), 2);
    assert!(incompatible
        .errors
        .iter()
        .all(|e| e.code == ErrorCode::ConfigModeIncompatibleOption));
    cleanup(&root);
}

/// An unreadable Stagefile is an I/O error that names the operation and the file, with no
/// document pointer (`(/)`) appended: there is no field to fix.
#[cfg(unix)]
#[test]
fn an_unreadable_stagefile_is_an_io_error_naming_the_file() {
    use std::os::unix::fs::PermissionsExt;
    let root = stage_test_support::ShortTempRoot::new().expect("temp root");
    let path = root.path().join("Stagefile.yaml");
    fs::write(&path, "version: 1\n").expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("chmod");
    let result = load_file(&path);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("restore");
    let error = result.expect_err("unreadable Stagefile must fail");
    let first = error.errors.first().expect("one error");
    assert_eq!(first.code, ErrorCode::HostIoError, "{}", first.message);
    assert!(
        first.message.starts_with("cannot read Stagefile ")
            && first.message.contains("Stagefile.yaml: ")
            && !first.message.ends_with("(/)"),
        "{}",
        first.message
    );
}
