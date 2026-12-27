#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        reason = "integration test helper expects the workspace root layout"
    )
)]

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
    for item in [
        "with_expected_server_uid",
        "skip_verify_peer",
        "allow_insecure_tls",
        "trust_override",
        "fixture_for_tests",
        "Config.expected_peer_uid",
        "Config.trusted_root",
    ] {
        assert_eq!(
            findings
                .get(&(
                    String::from("crates/demo/src/lib.rs"),
                    format!("public-security-expectation-override:{item}")
                ))
                .copied(),
            Some(1),
            "expected public override fixture {item} flagged: {findings:?}"
        );
    }
    assert_eq!(
        findings
            .get(&(
                String::from("crates/demo/src/lib.rs"),
                String::from("doc-hidden-pub-item:hidden_helper")
            ))
            .copied(),
        Some(1),
        "expected doc(hidden) pub fn flagged by item: {findings:?}"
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

#[test]
fn production_test_seams_cfg_exemption_requires_positive_test_only_predicates() {
    use stage_policy::match_production_test_seams;
    let path = "crates/stage-install/src/lib.rs";
    let text = r#"
#[cfg(not(test))]
pub fn with_server_uid() {}
#[cfg(any(test, unix))]
pub fn with_server_uid_any() {}
#[cfg(all(test, unix))]
pub fn with_server_uid_all() {}
#[cfg(feature = "test-seams")]
pub fn with_server_uid_feature() {}
#[cfg(all(feature = "test-seams", unix))]
pub fn with_server_uid_feature_all() {}
#[cfg(test)]
pub fn with_expected_server_uid_for_tests() {}
#[cfg(feature = "test-seams")]
pub struct TestConfig {
    pub trusted_root: bool,
}
"#;
    let findings = match_production_test_seams(path, text);
    assert!(
        findings
            .iter()
            .any(|finding| finding.contains("with_server_uid")),
        "cfg(not(test)) still carries test token in its cfg and must not exempt: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.contains("with_server_uid_any")),
        "cfg(any(test, unix)) is true on unix production builds and must not exempt: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding.contains("with_server_uid_all")),
        "all(test, unix) is test-only: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding.contains("with_server_uid_feature")),
        "feature test-seams is test-only: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding.contains("with_expected_server_uid_for_tests")),
        "cfg(test) is test-only: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding.contains("trusted_root")),
        "test-seams-gated fields are test-only: {findings:?}"
    );

    // Broad security-crate heuristic catches renamed setters/builders/fields by keyword.
    for name in [
        "pub fn with_server_uid() {}",
        "pub fn set_server_uid() {}",
        "pub fn builder_trust() {}",
        "pub fn verify_peer() {}",
        "pub fn make_insecure() {}",
        "pub fn add_seam() {}",
        "pub struct Settings { pub uid: u32 }",
    ] {
        let findings = match_production_test_seams("crates/stage-helper/src/lib.rs", name);
        assert!(
            !findings.is_empty(),
            "security crate item must be flagged: {name}"
        );
    }
    assert!(
        match_production_test_seams("crates/demo/src/lib.rs", "pub fn with_server_uid() {}")
            .is_empty(),
        "broad keyword heuristic applies only to security crates"
    );
}

#[test]
fn production_test_seams_baseline_identifies_items_not_only_counts() {
    use stage_policy::{
        diff_baseline, match_production_test_seams, parse_baseline, render_baseline, Findings,
    };
    let rule = RULES
        .iter()
        .find(|rule| rule.id == "production-test-seams")
        .expect("rule");
    let first = Repo {
        files: vec![RepoFile {
            path: String::from("crates/stage-install/src/lib.rs"),
            text: String::from("pub fn with_server_uid() {}\n"),
        }],
        paths: BTreeSet::new(),
    };
    let current = scan_rule(rule, &first);
    let pattern = current
        .keys()
        .find(|(path, _)| path == "crates/stage-install/src/lib.rs")
        .map(|(_, pattern)| pattern.clone())
        .expect("finding for fixture");
    assert!(
        pattern.contains("with_server_uid"),
        "finding pattern must identify item: {pattern}"
    );
    let mut manual: Findings = std::collections::BTreeMap::new();
    manual.insert(
        (
            String::from("crates/stage-install/src/lib.rs"),
            pattern.clone(),
        ),
        1,
    );
    let rendered = render_baseline("production-test-seams", &manual);
    assert!(rendered.contains("with_server_uid"), "{rendered}");
    let parsed = parse_baseline("production-test-seams", &rendered).expect("parse baseline");
    assert_eq!(parsed, manual);
    assert!(diff_baseline(&current, &parsed).is_empty());

    let second = Repo {
        files: vec![RepoFile {
            path: String::from("crates/stage-install/src/lib.rs"),
            text: String::from("pub fn with_server_uid_renamed() {}\n"),
        }],
        paths: BTreeSet::new(),
    };
    let changed = scan_rule(rule, &second);
    let problems = diff_baseline(&changed, &parsed);
    assert!(
        problems.len() >= 2,
        "renamed item at same path must be new+stale, not same count: {problems:?}"
    );
    assert_eq!(
        match_production_test_seams(
            "crates/stage-install/src/lib.rs",
            "pub fn with_server_uid_renamed() {}"
        )
        .len(),
        1
    );
}
