//! Evidence audit findings name the operation and the cause, never a bare `path mode=0`.

use std::fs;

#[cfg(unix)]
#[test]
fn audit_names_the_operation_and_cause_of_an_unreadable_entry() {
    use std::os::unix::fs::PermissionsExt;
    let root = stage_test_support::ShortTempRoot::new().unwrap();
    let staging = root.path().join("staging");
    fs::create_dir_all(&staging).unwrap();
    let file = staging.join("keep.txt");
    fs::write(&file, b"x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let audit = stage_platform::evidence_ops::audit_evidence_tree(root.path(), false);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let audit = audit.unwrap();
    let entry = audit
        .unreadable
        .iter()
        .find(|entry| entry.contains("keep.txt"))
        .cloned()
        .unwrap();
    assert!(
        entry.starts_with("evidence entry ")
            && entry.contains("is not readable (permission mode 000)"),
        "{entry:?} in {:?}",
        audit.unreadable
    );
}
