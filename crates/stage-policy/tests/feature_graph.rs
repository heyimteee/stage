#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        reason = "integration test helpers expect cargo metadata and fixture paths"
    )
)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crate lives under crates/")
        .to_path_buf()
}

fn run_cargo(root: &Path, args: &[String]) -> String {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| std::ffi::OsString::from("cargo"));
    let output = Command::new(cargo)
        .current_dir(root)
        .args(args)
        .output()
        .expect("run cargo");
    assert!(
        output.status.success(),
        "cargo {:?} failed:\n{}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("cargo output must be UTF-8")
}

#[test]
fn resolved_feature_graph_has_no_fault_injection_for_non_test_binaries() {
    let root = workspace_root();
    let metadata = run_cargo(
        &root,
        &[
            String::from("metadata"),
            String::from("--no-deps"),
            String::from("--format-version"),
            String::from("1"),
            String::from("--offline"),
        ],
    );
    let metadata: serde_json::Value = serde_json::from_str(&metadata).expect("parse metadata");
    let mut configurations: Vec<(String, Option<String>)> = Vec::new();
    for package in metadata["packages"].as_array().expect("packages array") {
        let name = package["name"].as_str().expect("package name");
        let has_binary = package["targets"]
            .as_array()
            .expect("targets array")
            .iter()
            .any(|target| {
                target["kind"]
                    .as_array()
                    .expect("target kinds")
                    .iter()
                    .any(|kind| kind == "bin")
            });
        if !has_binary {
            continue;
        }
        configurations.push((name.to_owned(), None));
        if package["features"]
            .as_object()
            .expect("features object")
            .contains_key("fake-backend")
        {
            configurations.push((name.to_owned(), Some(String::from("fake-backend"))));
        }
    }
    assert!(configurations
        .iter()
        .any(|(package, feature)| package == "stage" && feature.is_none()));
    assert!(
        configurations
            .iter()
            .any(|(package, feature)| package == "stage"
                && feature.as_deref() == Some("fake-backend"))
    );

    for (package, feature) in configurations {
        let mut args = vec![
            String::from("tree"),
            String::from("-p"),
            package.clone(),
            String::from("-e"),
            String::from("features"),
            // Production binaries only resolve normal/build edges; self dev-dependencies
            // enable test-only features without entering the release feature graph.
            String::from("--edges"),
            String::from("normal"),
            String::from("--offline"),
        ];
        if let Some(feature) = &feature {
            args.push(String::from("--features"));
            args.push(feature.clone());
        }
        let output = run_cargo(&root, &args);
        for forbidden in ["fault-injection", "test-seams"] {
            let hits: Vec<&str> = output
                .lines()
                .filter(|line| line.contains(forbidden))
                .collect();
            assert!(
                hits.is_empty(),
                "resolved graph for package '{package}' feature {feature:?} enables {forbidden}:\n{}",
                hits.join("\n")
            );
        }
    }

    // Explicit release graphs for the production binaries: test-seams must never enter even
    // with the fake-backend feature enabled on stage/staged.
    let stage_macos = metadata["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .find(|package| package["name"] == "stage-macos")
        .expect("stage-macos package");
    assert!(
        stage_macos["features"]
            .as_object()
            .expect("features object")
            .contains_key("test-seams"),
        "stage-macos must define the non-default test-seams feature"
    );
    assert!(
        !stage_macos["features"]["default"]
            .as_array()
            .expect("default features array")
            .iter()
            .any(|feature| feature == "test-seams"),
        "test-seams must not be a default stage-macos feature"
    );

    for (label, features) in [
        ("default", None),
        (
            "fake-backend",
            Some(String::from("stage/fake-backend,staged/fake-backend")),
        ),
    ] {
        let mut args = vec![
            String::from("tree"),
            String::from("-p"),
            String::from("stage"),
            String::from("-p"),
            String::from("staged"),
            String::from("-p"),
            String::from("stage-helper"),
            String::from("-p"),
            String::from("stage-install"),
            String::from("-e"),
            String::from("features"),
            String::from("--edges"),
            String::from("normal"),
            String::from("--offline"),
        ];
        if let Some(features) = &features {
            args.push(String::from("--features"));
            args.push(features.clone());
        }
        let output = run_cargo(&root, &args);
        let hits: Vec<&str> = output
            .lines()
            .filter(|line| {
                line.contains("test-seams")
                    || line.contains("fault-injection")
                    || line.contains("test-hooks")
            })
            .collect();
        assert!(
            hits.is_empty(),
            "{label} release graphs for staged/stage/stage-helper/stage-install enabled test-only hooks:\n{}",
            hits.join("\n")
        );
    }
}
