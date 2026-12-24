//! R18 generalized Mac lease: one JSON lease file under the evidence root that serialises
//! long-running Mac use between agents. Acquiring is atomic (temp file + rename); active leases
//! held by another owner are refused unless forced, same-owner acquisitions renew, expired
//! leases are reclaimed.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::{Config, Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub owner: String,
    pub reason: String,
    pub acquired_at_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Active,
    Expired,
}

/// The Mac lease file lives beside evidence bundles under this host's evidence root.
pub fn lease_path(cfg: &Config) -> PathBuf {
    cfg.evidence_root().join("mac.lease.json")
}

fn read_lease(path: &Path) -> Result<Option<Lease>> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<Lease>(&text)
            .map(Some)
            .map_err(|error| Error::Config(format!("lease {}: {error}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Io(error)),
    }
}

/// Read the lease file (if any) and classify it at `now_unix`. Missing file is `Ok(None)`.
pub fn status(path: &Path, now_unix: u64) -> Result<Option<(Lease, LeaseState)>> {
    let Some(lease) = read_lease(path)? else {
        return Ok(None);
    };
    let state = if now_unix < lease.expires_at_unix {
        LeaseState::Active
    } else {
        LeaseState::Expired
    };
    Ok(Some((lease, state)))
}

fn write_atomic(path: &Path, lease: &Lease) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_else(|| std::borrow::Cow::Borrowed("lease")),
        std::process::id(),
        nanos
    ));
    let json = serde_json::to_string_pretty(lease)
        .map_err(|error| Error::Config(format!("lease json: {error}")))?;
    std::fs::write(&tmp, json)?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "returns the rename error; failing to clean up the temp file is secondary and cannot displace it"
        )]
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::Io(error));
    }
    Ok(())
}

/// Acquire or renew the lease. An active lease held by a different owner is refused with
/// [`Error::Refused`] unless `force`; a same-owner active lease is renewed (its original
/// `acquired_at_unix` is kept, reason/expiry update); expired or absent leases are reclaimed.
pub fn acquire(
    path: &Path,
    owner: &str,
    reason: &str,
    ttl_secs: u64,
    now_unix: u64,
    force: bool,
) -> Result<Lease> {
    let owner = owner.trim();
    let reason = reason.trim();
    if owner.is_empty() {
        return Err(Error::Config(String::from("lease owner must not be empty")));
    }
    if reason.is_empty() {
        return Err(Error::Config(String::from(
            "lease reason must not be empty",
        )));
    }
    let existing = status(path, now_unix)?;
    let acquired_at_unix = match &existing {
        Some((lease, LeaseState::Active)) if lease.owner == owner && !force => {
            lease.acquired_at_unix
        }
        Some((lease, LeaseState::Active)) if lease.owner != owner && !force => {
            return Err(Error::Refused(vec![format!(
                "Mac lease held by {} until {} ({}); use --force to take it over",
                lease.owner, lease.expires_at_unix, lease.reason
            )]));
        }
        _ => now_unix,
    };
    let lease = Lease {
        owner: owner.to_owned(),
        reason: reason.to_owned(),
        acquired_at_unix,
        expires_at_unix: now_unix.saturating_add(ttl_secs),
    };
    write_atomic(path, &lease)?;
    Ok(lease)
}

/// Release the lease file. Refuses with [`Error::Refused`] if the file is held by a different
/// owner unless `force`; a missing file is already released (`Ok(())`).
pub fn release(path: &Path, owner: &str, force: bool) -> Result<()> {
    let owner = owner.trim();
    if owner.is_empty() {
        return Err(Error::Config(String::from("lease owner must not be empty")));
    }
    if let Some(lease) = read_lease(path)? {
        if lease.owner != owner && !force {
            return Err(Error::Refused(vec![format!(
                "Mac lease is held by {} ({}); use --force to release it",
                lease.owner, lease.reason
            )]));
        }
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::Io(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "stage-lease-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        root.join("mac.lease.json")
    }

    fn cleanup(path: &Path) {
        if let Some(parent) = path.parent() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test cleanup of the temporary directory is best-effort and has no error channel"
            )]
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn acquire_creates_active_lease_and_status_reports_active_then_expired() {
        let path = temp_path("status");
        assert_eq!(status(&path, 100).expect("status"), None);
        let lease = acquire(&path, "stage-a", "away gate", 60, 100, false).expect("acquire");
        assert_eq!(lease.owner, "stage-a");
        assert_eq!(lease.reason, "away gate");
        assert_eq!(lease.acquired_at_unix, 100);
        assert_eq!(lease.expires_at_unix, 160);
        let (read, state) = status(&path, 130).expect("status").expect("present");
        assert_eq!(read, lease);
        assert_eq!(state, LeaseState::Active);
        let (_, state) = status(&path, 159).expect("status").expect("present");
        assert_eq!(state, LeaseState::Active);
        let (_, state) = status(&path, 160).expect("status").expect("present");
        assert_eq!(state, LeaseState::Expired);
        cleanup(&path);
    }

    #[test]
    fn active_other_owner_is_refused_without_force_and_force_takes_over() {
        let path = temp_path("conflict");
        acquire(&path, "stage-a", "gate", 300, 1000, false).expect("first");
        let error = acquire(&path, "stage-b", "other", 300, 1100, false).expect_err("conflict");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        assert!(error.to_string().contains("stage-a"));
        let taken = acquire(&path, "stage-b", "takeover", 300, 1100, true).expect("force");
        assert_eq!(taken.owner, "stage-b");
        assert_eq!(taken.acquired_at_unix, 1100);
        assert_eq!(taken.expires_at_unix, 1400);
        let (current, state) = status(&path, 1150).expect("status").expect("lease");
        assert_eq!(current, taken);
        assert_eq!(state, LeaseState::Active);
        cleanup(&path);
    }

    #[test]
    fn same_owner_renews_expiry_and_keeps_acquired_at() {
        let path = temp_path("renew");
        let first = acquire(&path, "stage-a", "first", 60, 100, false).expect("first");
        let renewed = acquire(&path, "stage-a", "renewed", 120, 150, false).expect("renew");
        assert_eq!(renewed.acquired_at_unix, first.acquired_at_unix);
        assert_eq!(renewed.expires_at_unix, 270);
        assert_eq!(renewed.reason, "renewed");
        cleanup(&path);
    }

    #[test]
    fn expired_lease_is_reclaimed_by_another_owner() {
        let path = temp_path("expired");
        acquire(&path, "stage-a", "old", 60, 100, false).expect("old");
        let reclaimed = acquire(&path, "stage-b", "new", 60, 500, false).expect("reclaim");
        assert_eq!(reclaimed.owner, "stage-b");
        assert_eq!(reclaimed.acquired_at_unix, 500);
        assert_eq!(reclaimed.expires_at_unix, 560);
        cleanup(&path);
    }

    #[test]
    fn release_requires_owner_or_force_and_missing_is_ok() {
        let path = temp_path("release");
        release(&path, "anyone", false).expect("missing is ok");
        acquire(&path, "stage-a", "gate", 300, 100, false).expect("acquire");
        let error = release(&path, "stage-b", false).expect_err("wrong owner");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        assert!(path.exists());
        release(&path, "stage-a", false).expect("owner release");
        assert_eq!(status(&path, 100).expect("status"), None);
        acquire(&path, "stage-a", "gate", 300, 100, false).expect("acquire again");
        release(&path, "stage-b", true).expect("force release");
        assert!(!path.exists());
        cleanup(&path);
    }

    #[test]
    fn empty_owner_or_reason_is_rejected() {
        let path = temp_path("invalid");
        assert!(acquire(&path, "  ", "reason", 60, 100, false).is_err());
        assert!(acquire(&path, "owner", " ", 60, 100, false).is_err());
        assert!(release(&path, " ", false).is_err());
        cleanup(&path);
    }

    #[test]
    fn malformed_lease_file_is_a_config_error_and_no_temp_files_remain() {
        let path = temp_path("malformed");
        std::fs::write(&path, "not json").expect("write malformed");
        let error = status(&path, 1).expect_err("malformed");
        assert!(matches!(error, Error::Config(_)), "{error:?}");
        cleanup(&path);

        let path = temp_path("atomic");
        acquire(&path, "stage-a", "gate", 60, 1, false).expect("acquire");
        let entries: Vec<_> = std::fs::read_dir(path.parent().expect("parent"))
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["mac.lease.json"]);
        cleanup(&path);
    }

    #[test]
    fn lease_path_is_under_the_evidence_root() {
        let root = std::env::temp_dir().join(format!("stage-lease-cfg-{}", std::process::id()));
        let cfg = Config {
            mac: crate::config::Mac {
                ssh_host: Some(String::from("macbook")),
                vnc_host: String::from("127.0.0.1"),
                vnc_port: 5900,
                console_user: String::from("alice"),
                lab_dir: String::from("dev/stage-lab"),
            },
            local: crate::config::Local::default(),
            stage: crate::config::Stage {
                name: String::from("glance"),
                account: String::from("glance-stage"),
                uid: 502,
                secret_file: String::from("~/.secret"),
                shared: String::from("/Users/Shared/glance-lab"),
                evidence: root.to_string_lossy().into_owned(),
                idle_down_minutes: None,
                helper_bin: None,
                viewerd_bin: None,
                panel_probe: None,
                golden_home_tag: None,
                profile_hash: None,
                prelogin_disable_labels: Vec::new(),
                viewer_grace_ms: None,
                install_layout: None,
            },
            shadow: crate::config::ShadowConfig::default(),
        };
        assert_eq!(lease_path(&cfg), root.join("mac.lease.json"));
    }
}
