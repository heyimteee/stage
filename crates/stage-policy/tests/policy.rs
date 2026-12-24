#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::Path;

use stage_policy::{diff_baseline, parse_baseline, scan_rule, Repo, RepoFile, RULES};

fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crate lives under crates/")
}

#[test]
fn repository_complies_with_policy_baseline() {
    let root = workspace_root();
    let repo = match Repo::load_git(root) {
        Ok(repo) => repo,
        Err(error) => panic!("load git files: {error}"),
    };
    let baseline_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("baseline");

    let mut ids = BTreeSet::new();
    let mut problems = Vec::new();
    for rule in RULES {
        if !ids.insert(rule.id) {
            problems.push(format!("duplicate rule id: {}", rule.id));
        }
        let path = baseline_dir.join(format!("{}.toml", rule.id));
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                problems.push(format!(
                    "[{}] read baseline {}: {error}",
                    rule.id,
                    path.display()
                ));
                continue;
            }
        };
        let baseline = match parse_baseline(rule.id, &text) {
            Ok(baseline) => baseline,
            Err(error) => {
                problems.push(format!("[{}] {error}", rule.id));
                continue;
            }
        };
        let current = scan_rule(rule, &repo);
        for problem in diff_baseline(&current, &baseline) {
            problems.push(format!("[{}] {problem}", rule.id));
        }
    }

    match std::fs::read_dir(&baseline_dir) {
        Ok(entries) => {
            let mut names: Vec<String> = entries
                .filter_map(std::result::Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect();
            names.sort();
            for name in names {
                let Some(id) = name.strip_suffix(".toml") else {
                    problems.push(format!("unexpected baseline file: {name}"));
                    continue;
                };
                if !ids.contains(id) {
                    problems.push(format!("baseline for unknown rule: {name}"));
                }
            }
        }
        Err(error) => problems.push(format!("read baseline dir: {error}")),
    }

    assert!(
        problems.is_empty(),
        "policy baseline violations:\n{}",
        problems.join("\n")
    );
}

#[test]
fn production_test_seam_rule_catches_security_overrides_and_doc_hidden_pub_items() {
    let rule = RULES
        .iter()
        .find(|rule| rule.id == "production-test-seams")
        .expect("production-test-seams rule registered");
    let repo = Repo {
        files: vec![RepoFile {
            path: String::from("crates/demo/src/lib.rs"),
            text: String::from(
                r#"
pub fn with_expected_server_uid(uid: u32) {}
pub fn skip_verify_peer() {}
pub fn allow_insecure_tls() {}
pub fn trust_override() {}
pub fn fixture_for_tests() {}
pub struct Config {
    pub expected_peer_uid: u32,
    pub trusted_root: bool,
    pub ordinary: u32,
}
#[doc(hidden)]
pub fn hidden_helper() {}
"#,
            ),
        }],
        paths: BTreeSet::new(),
    };
    let findings = scan_rule(rule, &repo);
    assert_eq!(
        findings
            .get(&(
                String::from("crates/demo/src/lib.rs"),
                String::from("public-security-expectation-override")
            ))
            .copied(),
        Some(7),
        "expected all public override fixtures flagged: {findings:?}"
    );
    assert_eq!(
        findings
            .get(&(
                String::from("crates/demo/src/lib.rs"),
                String::from("doc-hidden-pub-item")
            ))
            .copied(),
        Some(1),
        "expected doc(hidden) pub fn flagged: {findings:?}"
    );

    let allowed_repo = Repo {
        files: vec![RepoFile {
            path: String::from("crates/stage-platform/src/store.rs"),
            text: String::from(
                r#"
#[cfg(test)]
pub fn with_expected_server_uid_for_tests() {}
#[cfg(feature = "test-seams")]
pub fn allow_insecure_tls() {}
#[cfg(feature = "test-seams")]
pub struct TestConfig {
    pub trusted_root: bool,
}
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[&str] = &[];
"#,
            ),
        }],
        paths: BTreeSet::new(),
    };
    let allowed = scan_rule(rule, &allowed_repo);
    assert!(
        allowed.is_empty(),
        "cfg(test)/test-seams seams and allowlisted DURABLE_PRIMITIVES must pass: {allowed:?}"
    );
}
