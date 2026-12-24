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
fn production_test_seam_rule_catches_for_tests_and_doc_hidden_trust_fixtures() {
    let rule = RULES
        .iter()
        .find(|rule| rule.id == "production-test-seams")
        .expect("production-test-seams rule registered");
    let repo = Repo {
        files: vec![RepoFile {
            path: String::from("crates/demo/src/lib.rs"),
            text: String::from(
                "pub fn verify_fixture_for_tests() {}\n#[doc(hidden)]\npub fn verify_with_trusted_root() {}\n",
            ),
        }],
        paths: BTreeSet::new(),
    };
    let findings = scan_rule(rule, &repo);
    assert!(
        findings
            .keys()
            .any(|(_, pattern)| pattern == "pub-fn-for-tests"),
        "pub fn ...for_tests fixture must be flagged: {findings:?}"
    );
    assert!(
        findings
            .keys()
            .any(|(_, pattern)| pattern == "doc-hidden-trust-or-verification-pub-fn"),
        "#[doc(hidden)] trust/verification fixture must be flagged: {findings:?}"
    );
}
