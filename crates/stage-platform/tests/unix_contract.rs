#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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
