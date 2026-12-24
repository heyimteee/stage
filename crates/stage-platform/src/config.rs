//! Host environment and filesystem loading for the legacy Stage config model.

use std::path::{Path, PathBuf};

use stage_core::redact::Redactor;
use stage_core::stagefile::schema::{NormalizedManifest, SecretRef};
use stage_core::{Config, Error, Result};

pub fn expand(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return Path::new(&home).join(rest);
        }
    }
    PathBuf::from(p)
}

pub fn default_path() -> PathBuf {
    if let Some(x) = std::env::var_os("STAGE_CONFIG") {
        return PathBuf::from(x);
    }
    expand("~/.config/stage/stage.toml")
}

pub fn load(path: Option<&Path>) -> Result<Config> {
    let path = path.map(Path::to_path_buf).unwrap_or_else(default_path);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    let mut cfg: Config =
        toml::from_str(&text).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    cfg.stage.evidence = expand(&cfg.stage.evidence).to_string_lossy().into_owned();
    cfg.stage.secret_file = expand(&cfg.stage.secret_file)
        .to_string_lossy()
        .into_owned();
    cfg.validate()?;
    Ok(cfg)
}

pub fn password(cfg: &Config) -> Result<String> {
    let p = expand(&cfg.stage.secret_file);
    std::fs::read_to_string(&p).map_err(|e| Error::Config(format!("secret {}: {e}", p.display())))
}

pub fn socket_path(cfg: &Config) -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("stage").join(format!("{}.sock", cfg.stage.name))
}

/// Build a boundary redactor from the legacy Stage config (console/stage accounts, homes,
/// configured secret-file contents) layered over the process environment.
pub fn redactor_for_config(cfg: &Config) -> Redactor {
    let mut homes = vec![
        format!("/Users/{}", cfg.mac.console_user),
        format!("/Users/{}", cfg.stage.account),
        cfg.stage.shared.clone(),
        cfg.stage.evidence.clone(),
        cfg.stage.secret_file.clone(),
    ];
    homes.push(format!("/Users/{}", cfg.mac.console_user));
    let users = vec![cfg.mac.console_user.clone(), cfg.stage.account.clone()];
    let mut secrets = Vec::new();
    if let Ok(secret) = password(cfg) {
        let trimmed = secret.trim();
        if !trimmed.is_empty() {
            secrets.push(trimmed.to_owned());
        }
    }
    Redactor::from_env()
        .with_accounts(homes, users)
        .with_known_secrets(&secrets)
}

/// Boundary redactor for platform writes/reads: configured accounts/secrets when a config is
/// present, otherwise environment-derived defaults.
pub fn boundary_redactor() -> Redactor {
    match load(None) {
        Ok(cfg) => redactor_for_config(&cfg),
        Err(_) => Redactor::from_env(),
    }
}

/// Layer configured Stagefile/fixture identities and resolvable secret values onto a redactor.
pub fn redactor_with_manifest(
    redactor: Redactor,
    manifest: &NormalizedManifest,
    root: &Path,
) -> Redactor {
    let value = serde_json::to_value(manifest).unwrap_or(serde_json::Value::Null);
    let (mut homes, users) = stage_core::redact::extract_identities(&value);
    homes.push(root.to_string_lossy().into_owned());
    if let Some(fixture_home) = &manifest.environment.fixture_home {
        if !fixture_home.trim().is_empty() {
            homes.push(root.join(fixture_home).to_string_lossy().into_owned());
        }
    }
    let mut secrets = Vec::new();
    for reference in manifest.secrets.values() {
        match reference {
            SecretRef::HostEnv { name } => {
                if let Ok(value) = std::env::var(name) {
                    if !value.trim().is_empty() {
                        secrets.push(value);
                    }
                }
            }
            SecretRef::File { path, .. } => {
                let candidate = if Path::new(path).is_absolute() {
                    PathBuf::from(path)
                } else {
                    root.join(path)
                };
                if let Ok(text) = std::fs::read_to_string(&candidate) {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        secrets.push(trimmed.to_owned());
                    }
                }
            }
            SecretRef::Keychain { .. } => {}
        }
    }
    redactor
        .with_accounts(homes, users)
        .with_known_secrets(&secrets)
}
