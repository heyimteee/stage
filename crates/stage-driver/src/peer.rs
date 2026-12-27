//! Peer authorization decisions (contract §2.3 step 4 and §2.4 step 1), pure so they can be
//! tested with synthetic credentials.

use stage_platform::process::identity_matches;
use stage_platform::unix::PeerCred;

/// Agent side: the client must be the agent's own uid and its pid must be readable (it is
/// journaled). A failed or unsupported credential read never reaches this function as an allow.
pub fn authorize_client(cred: &PeerCred, euid: u32) -> Result<u32, &'static str> {
    if cred.uid != euid {
        return Err("peer uid differs from the agent's");
    }
    cred.pid.ok_or("peer pid is unreadable")
}

/// Client side, before the token is sent: the server must run as this uid, be the pid named in
/// `ready.json`, and still be the same process (start identity) that wrote it.
pub fn verify_server(
    cred: &PeerCred,
    euid: u32,
    ready_pid: u32,
    ready_identity: &str,
    actual_identity: Option<&str>,
) -> Result<(), &'static str> {
    if cred.uid != euid {
        return Err("server uid differs from this user's");
    }
    if cred.pid != Some(ready_pid) {
        return Err("server pid is not the pid recorded in ready.json");
    }
    if !identity_matches(Some(ready_identity), actual_identity) {
        return Err("server start identity does not match ready.json");
    }
    Ok(())
}
