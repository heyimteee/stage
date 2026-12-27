use std::os::unix::net::{UnixListener, UnixStream};

/// A connected pair over a real listener: macOS gives `socketpair` no peer credentials, so
/// credential tests connect to a bound socket under a short canonical root.
#[cfg(test)]
fn connected_pair() -> (UnixStream, UnixStream, stage_test_support::ShortTempRoot) {
    let root = stage_test_support::short_temp_root().unwrap();
    let listener = UnixListener::bind(root.path().join("p.sock")).unwrap();
    let client = UnixStream::connect(root.path().join("p.sock")).unwrap();
    let (server, _) = listener.accept().unwrap();
    (client, server, root)
}

#[test]
fn peer_auth_accepts_only_same_uid_and_reads_real_socket_credentials() {
    let (left, _right, _root) = connected_pair();
    let uid = stage_platform::unix::current_uid().unwrap();
    let peer = stage_platform::unix::peer_uid(&left).unwrap();
    assert_eq!(peer, uid);
    assert!(stage_platform::unix::peer_allowed(peer, uid));
    assert!(!stage_platform::unix::peer_allowed(
        uid.wrapping_add(1),
        uid
    ));
    assert!(!stage_platform::unix::peer_allowed(
        uid,
        uid.wrapping_add(1)
    ));
}

#[test]
fn client_peer_verification_accepts_own_uid_and_rejects_mismatch() {
    let (left, _right, _root) = connected_pair();
    let uid = stage_platform::unix::peer_uid(&left).unwrap();
    let socket_path = std::path::Path::new("/tmp/stage-control-test.sock");
    assert!(stage_platform::unix::verify_peer_uid(&left, uid, socket_path).is_ok());
    let mismatched = uid.wrapping_add(1);
    let error = stage_platform::unix::verify_peer_uid(&left, mismatched, socket_path)
        .expect_err("mismatched daemon peer must be refused");
    assert_eq!(error.code, stage_core::error::ErrorCode::PolicyPeerDenied);
    let message = &error.message;
    assert!(
        message.contains("/tmp/stage-control-test.sock"),
        "{message}"
    );
    assert!(message.contains(&format!("peer uid {uid}")), "{message}");
    assert!(
        message.contains(&format!("expected uid {mismatched}")),
        "{message}"
    );
}

#[test]
fn private_secret_requires_nofollow_owner_and_no_group_other_bits() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    let root = stage_test_support::short_temp_root().expect("short temp root");
    let fixture = |name: &str, mode: u32, contents: &str| -> PathBuf {
        let path = root.join(name);
        std::fs::write(&path, contents).expect("write secret fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("chmod secret fixture");
        path
    };

    let uid = stage_platform::unix::current_uid().expect("current uid");
    let good = fixture("good", 0o600, "secret\n");
    assert_eq!(
        stage_platform::unix::read_private_secret_file(&good, uid).expect("valid secret"),
        "secret\n"
    );

    let link = root.join("good-link");
    symlink(&good, &link).expect("symlink secret");
    assert!(
        stage_platform::unix::read_private_secret_file(&link, uid).is_err(),
        "symlink must be refused"
    );
    std::fs::remove_file(&link).expect("remove link");

    for mode in [0o640, 0o604, 0o660, 0o644] {
        let loose = fixture(&format!("loose-{mode:o}"), mode, "secret\n");
        assert!(
            stage_platform::unix::read_private_secret_file(&loose, uid).is_err(),
            "mode {mode:o} must be refused"
        );
        std::fs::remove_file(&loose).expect("remove loose fixture");
    }

    assert!(
        stage_platform::unix::read_private_secret_file(&good, uid.wrapping_add(1)).is_err(),
        "owner mismatch must be refused"
    );
}
