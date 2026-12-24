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

#[test]
fn private_secret_requires_nofollow_owner_and_no_group_other_bits() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn fixture(name: &str, mode: u32, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "stage-private-secret-{}-{}-{name}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&path, contents).expect("write secret fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("chmod secret fixture");
        path
    }

    let uid = stage_platform::unix::current_uid().expect("current uid");
    let good = fixture("good", 0o600, "secret\n");
    assert_eq!(
        stage_platform::unix::read_private_secret_file(&good, uid).expect("valid secret"),
        "secret\n"
    );

    let link = good.with_extension("link");
    symlink(&good, &link).expect("symlink secret");
    assert!(
        stage_platform::unix::read_private_secret_file(&link, uid).is_err(),
        "symlink must be refused"
    );
    std::fs::remove_file(&link).expect("remove link");

    for mode in [0o640, 0o604, 0o660, 0o644] {
        let loose = fixture("loose", mode, "secret\n");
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
    std::fs::remove_file(&good).expect("remove good fixture");
}
