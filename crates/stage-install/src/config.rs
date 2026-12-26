use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_macos::signing::{TrustAnchor, TRUST_ANCHOR_SCHEMA_VERSION};

pub const INSTALL_CONFIG_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityConfig {
    pub name: String,
    pub certificate_sha256: String,
    pub designated_requirement: String,
}

impl IdentityConfig {
    pub fn trust_anchor(&self) -> Result<TrustAnchor, StageError> {
        TrustAnchor::new(
            self.name.clone(),
            self.certificate_sha256.clone(),
            self.designated_requirement.clone(),
        )
    }
}

/// Packaging-supplied install layout and identity pin. No privileged path is hardcoded in the
/// installer logic; all files, modes, owner and launchd label come from this config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallConfig {
    pub schema_version: u32,
    pub owner: String,
    pub owner_uid: u32,
    pub installer_path: PathBuf,
    pub helper_source: PathBuf,
    pub helper_dest: PathBuf,
    pub helper_label: String,
    pub helper_plist_path: PathBuf,
    pub helper_socket_path: PathBuf,
    pub helper_state_dir: PathBuf,
    pub stage_account: String,
    pub stage_uid: u32,
    pub sudoers_path: PathBuf,
    pub trust_anchor_path: PathBuf,
    pub installer_identifier: String,
    pub helper_identifier: String,
    pub identity: IdentityConfig,
}

fn config_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::ConfigUsageInvalid, Phase::Parse, message)
}

fn validate_absolute_path(name: &str, path: &Path) -> Result<String, StageError> {
    let text = path.to_string_lossy().into_owned();
    if !path.is_absolute() {
        return Err(config_error(format!(
            "{name} must be an absolute path, got '{text}'"
        )));
    }
    if text.contains('\n') || text.contains('\r') || text.contains('\0') {
        return Err(config_error(format!(
            "{name} must not contain control characters"
        )));
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir | Component::CurDir) {
            return Err(config_error(format!(
                "{name} must be normalized without '.' or '..'"
            )));
        }
    }
    if path == Path::new("/") {
        return Err(config_error(format!(
            "{name} must name a file or directory, not '/'"
        )));
    }
    Ok(text)
}

fn validate_owner(owner: &str) -> Result<(), StageError> {
    if owner.is_empty()
        || !owner
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
        || owner.starts_with('-')
    {
        return Err(config_error(format!(
            "owner must be a simple local account name, got '{owner}'"
        )));
    }
    Ok(())
}

fn validate_label(label: &str) -> Result<(), StageError> {
    if label.is_empty()
        || !label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        || label.starts_with('.')
    {
        return Err(config_error(format!(
            "helper launchd label '{label}' is invalid"
        )));
    }
    Ok(())
}

fn sudoers_safe_path(path: &str) -> bool {
    !path.is_empty()
        && path
            .chars()
            .all(|ch| ch.is_ascii_graphic() && !matches!(ch, ',' | ':' | '=' | '\\' | '#' | '"'))
}

fn validate_identifier(name: &str, value: &str) -> Result<(), StageError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
    {
        return Err(config_error(format!(
            "{name} must be a non-empty signing identifier ([A-Za-z0-9._-]+)"
        )));
    }
    Ok(())
}

fn reject_non_root_install_root(name: &str, path: &Path) -> Result<(), StageError> {
    let text = path.to_string_lossy();
    let folded = text.to_ascii_lowercase();
    for denied in [
        "/usr/local",
        "/usr/local/",
        "/users/",
        "/home/",
        "/tmp/",
        "/private/tmp/",
        "/var/folders/",
        "/private/var/folders/",
        "/var/tmp/",
        "/private/var/tmp/",
    ] {
        if folded == denied.trim_end_matches('/') || folded.starts_with(denied) {
            return Err(config_error(format!(
                "{name} must live under a root-only system tree, not '{text}'"
            )));
        }
    }
    Ok(())
}

/// Pure metadata observation for an artifact ancestor (injectable for tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathAncestorMetadata {
    pub(crate) uid: u32,
    pub(crate) mode: u32,
    pub(crate) is_dir: bool,
    pub(crate) is_symlink: bool,
}

/// Pure ancestor/symlink checker over observed metadata. It does not reject path prefixes or
/// touch the filesystem; [`verify_path_ancestors`] adds the system-tree policy and real lstat.
pub(crate) fn check_path_ancestors_with(
    name: &str,
    path: &Path,
    require_ancestors: bool,
    mut observe: impl FnMut(&Path) -> std::io::Result<PathAncestorMetadata>,
) -> Result<(), StageError> {
    let parent = path
        .parent()
        .ok_or_else(|| config_error(format!("{name} must have a parent directory")))?;
    let mut ancestors: Vec<PathBuf> = Vec::new();
    let mut current = Some(parent.to_path_buf());
    while let Some(dir) = current {
        ancestors.push(dir.clone());
        if dir == Path::new("/") {
            break;
        }
        let Some(next) = dir.parent() else { break };
        if next == dir {
            break;
        }
        current = Some(next.to_path_buf());
    }
    ancestors.reverse();
    for dir in ancestors {
        match observe(&dir) {
            Ok(metadata) => {
                if metadata.is_symlink || !metadata.is_dir {
                    return Err(config_error(format!(
                        "{name} ancestor '{}' must be a real directory (symlink refused)",
                        dir.display()
                    )));
                }
                if metadata.uid != 0 || metadata.mode & 0o022 != 0 {
                    return Err(config_error(format!(
                        "{name} ancestor '{}' must be root-owned and not group/world writable (uid {}, mode {:04o})",
                        dir.display(),
                        metadata.uid,
                        metadata.mode & 0o777
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if require_ancestors {
                    return Err(config_error(format!(
                        "{name} ancestor '{}' is missing",
                        dir.display()
                    )));
                }
                break;
            }
            Err(error) => {
                return Err(config_error(format!(
                    "stat {name} ancestor '{}': {error}",
                    dir.display()
                )));
            }
        }
    }
    Ok(())
}

fn observe_real_ancestor(dir: &Path) -> std::io::Result<PathAncestorMetadata> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = std::fs::symlink_metadata(dir)?;
        Ok(PathAncestorMetadata {
            uid: metadata.uid(),
            mode: metadata.permissions().mode(),
            is_dir: metadata.is_dir(),
            is_symlink: metadata.file_type().is_symlink(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "ancestor metadata checks require a Unix host",
        ))
    }
}

/// Validate every existing component of an artifact's ancestry: system-tree path policy,
/// real directories (symlinks refused), root-owned, and not group/other writable. Missing
/// trailing components are allowed only when `require_ancestors` is false.
pub fn verify_path_ancestors(
    name: &str,
    path: &Path,
    require_ancestors: bool,
) -> Result<(), StageError> {
    reject_non_root_install_root(name, path)?;
    check_path_ancestors_with(name, path, require_ancestors, observe_real_ancestor)
}
fn validate_stage_account(name: &str) -> Result<(), StageError> {
    if name.is_empty()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
        || matches!(
            name,
            "root" | "admin" | "administrator" | "daemon" | "nobody" | "guest" | "shared"
        )
    {
        return Err(config_error(format!(
            "stage_account must be a non-reserved lowercase account name, got '{name}'"
        )));
    }
    Ok(())
}

impl InstallConfig {
    pub fn validate(&self) -> Result<(), StageError> {
        if self.schema_version != INSTALL_CONFIG_SCHEMA_VERSION {
            return Err(config_error(format!(
                "install config schema version {} is not supported",
                self.schema_version
            )));
        }
        validate_owner(&self.owner)?;
        if self.owner_uid == 0 {
            return Err(config_error("configured owner_uid must not be root"));
        }
        let installer = validate_absolute_path("installer_path", &self.installer_path)?;
        if !sudoers_safe_path(&installer) {
            return Err(config_error(
                "installer_path must not contain whitespace or sudoers metacharacters",
            ));
        }
        validate_absolute_path("helper_source", &self.helper_source)?;
        let helper = validate_absolute_path("helper_dest", &self.helper_dest)?;
        validate_label(&self.helper_label)?;
        validate_absolute_path("helper_plist_path", &self.helper_plist_path)?;
        validate_absolute_path("helper_socket_path", &self.helper_socket_path)?;
        validate_absolute_path("helper_state_dir", &self.helper_state_dir)?;
        validate_absolute_path("sudoers_path", &self.sudoers_path)?;
        validate_stage_account(&self.stage_account)?;
        if self.stage_uid < 502 {
            return Err(config_error(format!(
                "stage_uid {} is below 502 (console/system accounts are protected)",
                self.stage_uid
            )));
        }
        if self.stage_uid == self.owner_uid || self.stage_account.eq_ignore_ascii_case(&self.owner)
        {
            return Err(config_error(
                "stage_account/stage_uid must differ from the console owner",
            ));
        }
        validate_absolute_path("trust_anchor_path", &self.trust_anchor_path)?;
        validate_identifier("installer_identifier", &self.installer_identifier)?;
        validate_identifier("helper_identifier", &self.helper_identifier)?;
        for (name, path) in [
            ("installer_path", &self.installer_path),
            ("helper_dest", &self.helper_dest),
            ("helper_plist_path", &self.helper_plist_path),
            ("helper_socket_path", &self.helper_socket_path),
            ("helper_state_dir", &self.helper_state_dir),
            ("sudoers_path", &self.sudoers_path),
            ("trust_anchor_path", &self.trust_anchor_path),
        ] {
            verify_path_ancestors(name, path, false)?;
        }
        if let Some(parent) = self.helper_state_dir.parent() {
            verify_path_ancestors("helper_state_dir_parent", parent, false)?;
        }
        let targets = [
            self.installer_path.as_path(),
            self.helper_dest.as_path(),
            self.helper_plist_path.as_path(),
            self.helper_socket_path.as_path(),
            self.helper_state_dir.as_path(),
            self.sudoers_path.as_path(),
            self.trust_anchor_path.as_path(),
            &layout_path_for_installer(&self.installer_path),
        ];
        for (index, left) in targets.iter().enumerate() {
            for right in targets.iter().skip(index + 1) {
                // Default macOS APFS is case-insensitive: compare folded targets so configs that
                // only differ by case cannot overwrite each other.
                if left == right
                    || left.to_string_lossy().to_lowercase()
                        == right.to_string_lossy().to_lowercase()
                {
                    return Err(config_error(format!(
                        "install paths must be distinct: collision at '{}'",
                        left.display()
                    )));
                }
            }
        }
        if self.helper_label.trim().is_empty() {
            return Err(config_error("helper_label must not be empty"));
        }
        if helper.is_empty() {
            return Err(config_error("helper_dest must not be empty"));
        }
        self.identity.trust_anchor()?;
        Ok(())
    }

    pub fn trust_anchor(&self) -> Result<TrustAnchor, StageError> {
        self.identity.trust_anchor()
    }

    pub fn layout_path(&self) -> PathBuf {
        layout_path_for_installer(&self.installer_path)
    }

    pub fn sudoers_content(&self) -> Result<String, StageError> {
        self.validate()?;
        let installer = self.installer_path.to_string_lossy();
        Ok(format!(
            "# Managed by stage-install; scoped passwordless sudo for Stage helper maintenance.\n\
             Defaults!{installer} timestamp_timeout=0\n\
             {owner} ALL=(root) NOPASSWD: {installer} install-helper, {installer} uninstall-helper, {installer} status\n",
            owner = self.owner
        ))
    }

    pub fn sudoers_temp_path(&self) -> Result<PathBuf, StageError> {
        self.validate()?;
        let name = self
            .sudoers_path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .ok_or_else(|| config_error("sudoers_path must name a file"))?;
        let parent = self
            .sudoers_path
            .parent()
            .ok_or_else(|| config_error("sudoers_path must have a parent directory"))?;
        Ok(parent.join(format!(".{name}.stage-install.tmp")))
    }

    pub fn layout_json(&self) -> Result<String, StageError> {
        self.validate()?;
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|error| config_error(format!("serialize install layout: {error}")))?;
        text.push('\n');
        Ok(text)
    }

    pub fn load(path: &Path) -> Result<Self, StageError> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            StageError::new(
                ErrorCode::ConfigManifestNotFound,
                Phase::Parse,
                format!("read install config {}: {error}", path.display()),
            )
        })?;
        let config: Self = serde_json::from_str(&text).map_err(|error| {
            config_error(format!("parse install config {}: {error}", path.display()))
        })?;
        config.validate()?;
        Ok(config)
    }
}

pub fn layout_path_for_installer(installer_path: &Path) -> PathBuf {
    let file_name = installer_path
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("stage-install"));
    installer_path.with_file_name(format!("{file_name}.layout.json"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RootFileMetadata {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
    pub(crate) is_regular_file: bool,
    pub(crate) is_symlink: bool,
}

pub(crate) fn read_root_file_metadata(path: &Path) -> Result<RootFileMetadata, StageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Preflight,
                format!("stat {}: {error}", path.display()),
            )
        })?;
        Ok(RootFileMetadata {
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode() & 0o7777,
            is_regular_file: metadata.file_type().is_file(),
            is_symlink: metadata.file_type().is_symlink(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(StageError::new(
            ErrorCode::CapabilityModeUnavailable,
            Phase::Preflight,
            "root file metadata checks are unsupported on this platform",
        ))
    }
}

/// Pure trust check for a root-owned binary with no write bits (mode 0555 in plans).
/// Returns `policy.helper_identity_mismatch` so a tampered installer fails closed before sudo
/// passwordless execution can become root.
pub(crate) fn check_root_owned_file(
    path: &Path,
    metadata: &RootFileMetadata,
    expected_mode: Option<u32>,
) -> Result<(), StageError> {
    let reason = if metadata.is_symlink {
        Some("symlink_not_allowed")
    } else if !metadata.is_regular_file {
        Some("not_regular_file")
    } else if metadata.uid != 0 {
        Some("not_root_owned")
    } else if metadata.mode & 0o022 != 0 {
        Some("group_or_world_writable")
    } else if expected_mode.is_some_and(|mode| metadata.mode & 0o777 != mode) {
        Some("mode_mismatch")
    } else if expected_mode.is_none() && metadata.mode & 0o222 != 0 {
        Some("owner_or_group_writable")
    } else {
        None
    };
    if let Some(reason) = reason {
        let mut error = StageError::new(
            ErrorCode::PolicyHelperIdentityMismatch,
            Phase::Preflight,
            format!(
                "untrusted privileged binary '{}': {reason} (uid {}, mode {:04o})",
                path.display(),
                metadata.uid,
                metadata.mode
            ),
        );
        error.details = serde_json::json!({
            "reason": reason,
            "path": path.display().to_string(),
            "uid": metadata.uid,
            "mode": metadata.mode,
        });
        return Err(error);
    }
    Ok(())
}

pub fn check_root_owned_path(path: &Path, expected_mode: Option<u32>) -> Result<(), StageError> {
    let metadata = read_root_file_metadata(path)?;
    check_root_owned_file(path, &metadata, expected_mode)
}

pub fn layout_file_metadata_trust(layout_path: &Path) -> Result<(), StageError> {
    let metadata = read_root_file_metadata(layout_path)?;
    if metadata.is_symlink
        || !metadata.is_regular_file
        || metadata.uid != 0
        || metadata.mode & 0o222 != 0
    {
        let mut error = StageError::new(
            ErrorCode::PolicyHelperIdentityMismatch,
            Phase::Preflight,
            format!(
                "install layout '{}' must be a root-owned read-only regular file",
                layout_path.display()
            ),
        );
        error.details = serde_json::json!({"reason": "untrusted_install_layout"});
        return Err(error);
    }
    Ok(())
}

pub fn schema_version() -> u32 {
    TRUST_ANCHOR_SCHEMA_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_lstat_symlink_is_refused_before_ownership_on_fixture() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir();
        let link = dir.join(format!(
            "stage-install-real-lstat-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        symlink(&dir, &link).expect("symlink fixture");
        let link_metadata = observe_real_ancestor(&link).expect("real lstat");
        assert!(link_metadata.is_symlink);
        assert_ne!(
            link_metadata.uid, 0,
            "fixture is non-root owned, proving symlink check must win ordering"
        );
        let leaf = link.join("io.stage/stage-install");
        let trusted_root = PathAncestorMetadata {
            uid: 0,
            mode: 0o755,
            is_dir: true,
            is_symlink: false,
        };
        let error = check_path_ancestors_with("installer_path", &leaf, false, |dir| {
            if dir == link {
                observe_real_ancestor(dir)
            } else {
                Ok(trusted_root)
            }
        })
        .expect_err("real symlink ancestor must be refused");
        assert_eq!(error.code, ErrorCode::ConfigUsageInvalid);
        assert!(
            error.message.contains("symlink refused"),
            "symlink must be detected before ownership/mode: {error:?}"
        );
        assert!(!error.message.contains("root-owned"), "{error:?}");
        stage_platform::store::remove_file_if_exists(&link).expect("remove fixture symlink");
    }
    #[test]
    fn metadata_checks_require_root_owned_regular_files_and_modes() {
        let good = RootFileMetadata {
            uid: 0,
            gid: 0,
            mode: 0o555,
            is_regular_file: true,
            is_symlink: false,
        };
        let path = Path::new("/Library/PrivilegedHelperTools/io.stage/stage-install");
        assert!(check_root_owned_file(path, &good, Some(0o555)).is_ok());
        let not_root = RootFileMetadata {
            uid: 502,
            ..good.clone()
        };
        assert_eq!(
            check_root_owned_file(path, &not_root, Some(0o555))
                .unwrap_err()
                .code,
            ErrorCode::PolicyHelperIdentityMismatch
        );
        let writable = RootFileMetadata {
            mode: 0o575,
            ..good.clone()
        };
        assert!(check_root_owned_file(path, &writable, Some(0o555)).is_err());
        let symlink = RootFileMetadata {
            is_symlink: true,
            ..good.clone()
        };
        assert!(check_root_owned_file(path, &symlink, Some(0o555)).is_err());
        let owner_writable = RootFileMetadata {
            mode: 0o755,
            ..good
        };
        assert!(check_root_owned_file(path, &owner_writable, Some(0o555)).is_err());
        let plist = RootFileMetadata {
            uid: 0,
            gid: 0,
            mode: 0o644,
            is_regular_file: true,
            is_symlink: false,
        };
        assert!(check_root_owned_file(
            Path::new("/Library/LaunchDaemons/io.stage.helper.plist"),
            &plist,
            Some(0o644)
        )
        .is_ok());
    }

    #[test]
    fn pure_ancestor_checker_rejects_injected_symlink_and_metadata_errors_directly() {
        use std::io::{Error, ErrorKind};

        let root_dir = PathAncestorMetadata {
            uid: 0,
            mode: 0o755,
            is_dir: true,
            is_symlink: false,
        };
        let symlink = PathAncestorMetadata {
            uid: 0,
            mode: 0o777,
            is_dir: false,
            is_symlink: true,
        };
        let path = Path::new("/tmp/linked-ancestor/stage-install");
        let error = check_path_ancestors_with("installer_path", path, false, |dir| {
            if dir == Path::new("/tmp/linked-ancestor") {
                Ok(symlink)
            } else {
                Ok(root_dir)
            }
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfigUsageInvalid);
        assert!(
            error.message.contains("symlink refused"),
            "expected direct symlink refusal, got: {error:?}"
        );

        let writable = PathAncestorMetadata {
            uid: 0,
            mode: 0o775,
            is_dir: true,
            is_symlink: false,
        };
        let error = check_path_ancestors_with("installer_path", path, false, |dir| {
            if dir == Path::new("/tmp") {
                Ok(writable)
            } else {
                Ok(root_dir)
            }
        })
        .unwrap_err();
        assert!(error.message.contains("root-owned"), "{error:?}");

        let non_root = PathAncestorMetadata {
            uid: 501,
            mode: 0o755,
            is_dir: true,
            is_symlink: false,
        };
        let error = check_path_ancestors_with("installer_path", path, false, |dir| {
            if dir == Path::new("/tmp") {
                Ok(non_root)
            } else {
                Ok(root_dir)
            }
        })
        .unwrap_err();
        assert!(error.message.contains("uid 501"), "{error:?}");

        let error = check_path_ancestors_with(
            "installer_path",
            Path::new("/missing-root/child/stage-install"),
            true,
            |dir| {
                if dir == Path::new("/missing-root") {
                    Err(Error::new(ErrorKind::NotFound, "missing"))
                } else {
                    Ok(root_dir)
                }
            },
        )
        .unwrap_err();
        assert!(error.message.contains("missing"), "{error:?}");
    }
}
