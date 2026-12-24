use std::os::unix::net::UnixStream;

#[test]
fn peer_auth_accepts_only_same_uid_and_reads_real_socket_credentials() {
    let (left, _right) = UnixStream::pair().unwrap();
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
    let (left, _right) = UnixStream::pair().unwrap();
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
