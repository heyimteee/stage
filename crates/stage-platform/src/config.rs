//! Host environment and filesystem loading for the legacy Stage config model.

use std::path::{Path, PathBuf};

use stage_core::error::{from_legacy_error, ErrorCode, Phase, StageError};
use stage_core::redact::Redactor;
use stage_core::stagefile::schema::{NormalizedManifest, SecretRef};
use stage_core::{Config, Error, Result};

pub fn expand(p: &str) -> PathBuf {
    stage_core::config::expand_path(p)
}

pub fn default_path() -> PathBuf {
    if let Some(x) = std::env::var_os("STAGE_CONFIG") {
        return PathBuf::from(x);
    }
    expand("~/.config/stage/stage.toml")
}

pub fn load(path: Option<&Path>) -> Result<Config> {
    let path = path.map(Path::to_path_buf).unwrap_or_else(default_path);
    // A file that cannot be read is an I/O failure, not a configuration (TOML) problem.
    // A named file that does not exist is a config problem about the path; any other failure
    // to read it is an I/O failure. Neither is a TOML problem.
    let text = std::fs::read_to_string(&path).map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorCode::ConfigNotInitialized
        } else {
            ErrorCode::HostIoError
        };
        Error::Stage(Box::new(StageError::new(
            code,
            Phase::Parse,
            format!("read stage config {}: {e}", path.display()),
        )))
    })?;
    let mut cfg: Config =
        toml::from_str(&text).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    cfg.stage.evidence = expand(&cfg.stage.evidence).to_string_lossy().into_owned();
    cfg.stage.secret_file = expand(&cfg.stage.secret_file)
        .to_string_lossy()
        .into_owned();
    if let Some(path) = cfg.stage.helper_bin.as_deref() {
        cfg.stage.helper_bin = Some(expand(path).to_string_lossy().into_owned());
    }
    if let Some(path) = cfg.stage.viewerd_bin.as_deref() {
        cfg.stage.viewerd_bin = Some(expand(path).to_string_lossy().into_owned());
    }
    if let Some(path) = cfg.stage.install_layout.as_deref() {
        cfg.stage.install_layout = Some(expand(path).to_string_lossy().into_owned());
    }
    cfg.validate()?;
    Ok(cfg)
}

pub fn password(cfg: &Config) -> Result<String> {
    let p = expand(&cfg.stage.secret_file);
    std::fs::read_to_string(&p).map_err(|e| Error::Config(format!("secret {}: {e}", p.display())))
}

pub fn socket_path(cfg: &Config) -> PathBuf {
    crate::paths::default_runtime_root().join(format!("{}.sock", cfg.stage.name))
}

/// Build the one configured boundary redactor from the loaded Stage config.
///
/// A secret file that does not exist yet (stage not provisioned) contributes no secret; a
/// configured secret file that exists but cannot be read is an error, never a silently
/// weaker redactor.
pub fn redactor_for_config(cfg: &Config) -> std::result::Result<Redactor, StageError> {
    let mut homes = Vec::new();
    let mut users = Vec::new();
    if !cfg.mac.console_user.trim().is_empty() {
        homes.push(format!(
            "{}/{}",
            stage_core::helper::MACOS_USERS_ROOT,
            cfg.mac.console_user
        ));
        users.push(cfg.mac.console_user.clone());
    }
    if !cfg.stage.account.trim().is_empty() {
        homes.push(format!(
            "{}/{}",
            stage_core::helper::MACOS_USERS_ROOT,
            cfg.stage.account
        ));
        users.push(cfg.stage.account.clone());
    }
    homes.push(cfg.stage.shared.clone());
    homes.push(cfg.stage.evidence.clone());
    homes.push(cfg.stage.secret_file.clone());
    let mut secrets = Vec::new();
    let secret_path = expand(&cfg.stage.secret_file);
    match std::fs::read_to_string(&secret_path) {
        Ok(secret) => {
            let trimmed = secret.trim();
            if !trimmed.is_empty() {
                secrets.push(trimmed.to_owned());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(from_legacy_error(&Error::Config(format!(
                "configured secret file {} is unreadable: {error}",
                secret_path.display()
            ))));
        }
    }
    // An unset host (local v2 topology has an empty `vnc_host`) is not a hostname to scrub: an
    // empty needle would match everywhere.
    let hosts: Vec<String> = std::iter::once(&cfg.mac.vnc_host)
        .chain(cfg.mac.ssh_host.as_ref())
        .filter(|host| !host.trim().is_empty())
        .cloned()
        .collect();
    Ok(Redactor::new(homes, users)?
        .with_hostnames(hosts)
        .with_known_secrets(&secrets))
}

/// Generic redaction rules with no configured identities. Used only where no config exists
/// (canonical config-load error envelopes) and by legacy test constructors; never reads the
/// process environment.
/// Fails (never weakens) when a redaction rule does not compile.
pub fn neutral_redactor() -> std::result::Result<Redactor, StageError> {
    Redactor::new(Vec::new(), Vec::new())
}

/// Load the configured redactor at process start. Config load failure is a canonical error,
/// never a weaker fallback redactor.
pub fn load_redactor(path: Option<&Path>) -> std::result::Result<Redactor, StageError> {
    let cfg = load(path).map_err(|error| from_legacy_error(&error))?;
    redactor_for_config(&cfg)
}

/// Like [`load_with_redactor`], but a fresh install yields `None`: read-only commands run
/// without a configured stage. That is only the case when neither `--config` nor
/// `STAGE_CONFIG` names a path and the default `~/.config/stage/stage.toml` does not exist.
/// A path named by the flag or the environment that is missing, and any config that exists but
/// cannot be read or parsed, are errors.
pub fn load_optional_with_redactor(
    path: Option<&Path>,
) -> std::result::Result<Option<(Config, Redactor)>, StageError> {
    load_optional_from_sources(
        path,
        std::env::var_os("STAGE_CONFIG").map(PathBuf::from),
        &expand("~/.config/stage/stage.toml"),
    )
}

/// [`load_optional_with_redactor`] with its three config sources passed in (flag, environment
/// override, default location), so each can be exercised without touching the process
/// environment.
pub fn load_optional_from_sources(
    flag: Option<&Path>,
    env_override: Option<PathBuf>,
    default_location: &Path,
) -> std::result::Result<Option<(Config, Redactor)>, StageError> {
    let named = flag.map(Path::to_path_buf).or(env_override);
    if let Some(path) = named {
        return load_with_redactor(Some(&path)).map(Some);
    }
    match std::fs::symlink_metadata(default_location) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // Present (or not inspectable): load it and report any real problem.
        _ => load_with_redactor(Some(default_location)).map(Some),
    }
}

/// Load config and its one configured redactor together at process start.
pub fn load_with_redactor(
    path: Option<&Path>,
) -> std::result::Result<(Config, Redactor), StageError> {
    let cfg = load(path).map_err(|error| from_legacy_error(&error))?;
    let redactor = redactor_for_config(&cfg)?;
    Ok((cfg, redactor))
}

/// Resolve the manifest's host-env and file secrets to values for redaction.
///
/// An unset variable or a file that does not exist contributes nothing (not provisioned
/// yet). Anything else (a non-Unicode variable, a file that exists but cannot be read) is an
/// error: dropping it would silently build a weaker redactor.
pub fn manifest_secret_values(
    secrets: &std::collections::BTreeMap<String, SecretRef>,
    root: &Path,
    env_lookup: &dyn Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> std::result::Result<Vec<String>, StageError> {
    let mut values = Vec::new();
    for (env_name, reference) in secrets {
        match reference {
            SecretRef::HostEnv { name } => match env_lookup(name) {
                Ok(value) => {
                    if !value.trim().is_empty() {
                        values.push(value);
                    }
                }
                Err(std::env::VarError::NotPresent) => {}
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(from_legacy_error(&Error::Config(format!(
                        "host environment secret '{name}' (for {env_name}) is not valid Unicode"
                    ))));
                }
            },
            SecretRef::File { path, .. } => {
                let candidate = if Path::new(path).is_absolute() {
                    PathBuf::from(path)
                } else {
                    root.join(path)
                };
                match std::fs::read_to_string(&candidate) {
                    Ok(text) => {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            values.push(trimmed.to_owned());
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(from_legacy_error(&Error::Config(format!(
                            "configured secret file {} (for {env_name}) is unreadable: {error}",
                            candidate.display()
                        ))));
                    }
                }
            }
            SecretRef::Keychain { .. } => {}
        }
    }
    Ok(values)
}

/// Layer configured Stagefile/fixture identities and resolvable secret values onto a redactor.
pub fn redactor_with_manifest(
    redactor: Redactor,
    manifest: &NormalizedManifest,
    root: &Path,
) -> std::result::Result<Redactor, StageError> {
    let value = serde_json::to_value(manifest).map_err(|error| {
        from_legacy_error(&Error::Config(format!(
            "cannot inspect Stagefile identities for redaction: {error}"
        )))
    })?;
    let (mut homes, users) = stage_core::redact::extract_identities(&value)?;
    homes.push(root.to_string_lossy().into_owned());
    if let Some(fixture_home) = &manifest.environment.fixture_home {
        if !fixture_home.trim().is_empty() {
            homes.push(root.join(fixture_home).to_string_lossy().into_owned());
        }
    }
    let secrets = manifest_secret_values(&manifest.secrets, root, &|name| std::env::var(name))?;
    Ok(redactor
        .with_accounts(homes, users)
        .with_known_secrets(&secrets))
}
