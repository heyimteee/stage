//! Host environment and filesystem loading for the legacy Stage config model.

use std::path::{Path, PathBuf};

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
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("stage").join(format!("{}.sock", cfg.stage.name))
}
