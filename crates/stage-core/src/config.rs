use serde::Deserialize;
use std::path::{Path, PathBuf};

use crate::{Error, Result};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub mac: Mac,
    pub stage: Stage,
    /// Shadow stage policy (off by default). Older stage.toml files without a `[shadow]`
    /// section still load through serde's default.
    #[serde(default)]
    pub shadow: ShadowConfig,
}

/// Shadow stage policy. Shadow is off until both `enabled = true` and a per-run consent of at
/// least four non-whitespace characters are supplied. Defaults keep existing configs working.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ShadowConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_shadow_protected_apps")]
    pub protected_apps: Vec<String>,
    #[serde(default = "default_compose_max_age_hours")]
    pub compose_max_age_hours: u64,
    #[serde(default = "default_heartbeat_timeout_secs")]
    pub heartbeat_timeout_secs: u64,
}

impl Default for ShadowConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protected_apps: default_shadow_protected_apps(),
            compose_max_age_hours: default_compose_max_age_hours(),
            heartbeat_timeout_secs: default_heartbeat_timeout_secs(),
        }
    }
}

fn default_shadow_protected_apps() -> Vec<String> {
    vec![String::from("Discord"), String::from("Glance")]
}
fn default_compose_max_age_hours() -> u64 {
    24
}
fn default_heartbeat_timeout_secs() -> u64 {
    15
}

#[derive(Debug, Clone, Deserialize)]
pub struct Mac {
    pub ssh_host: String,
    pub vnc_host: String,
    #[serde(default = "default_vnc_port")]
    pub vnc_port: u16,
    pub console_user: String,
    /// Relative to the console user's home on the Mac.
    #[serde(default = "default_lab_dir")]
    pub lab_dir: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Stage {
    pub name: String,
    pub account: String,
    pub uid: u32,
    pub secret_file: String,
    pub shared: String,
    pub evidence: String,
    /// Opt-in: log the stage out after this many minutes with no `stage` activity and no job
    /// running. Unset (the default) means never: the gate flow owns up/down.
    #[serde(default)]
    pub idle_down_minutes: Option<u64>,
}

fn default_vnc_port() -> u16 {
    5900
}
fn default_lab_dir() -> String {
    "dev/stage-lab".into()
}

pub fn expand(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return Path::new(&home).join(rest);
        }
    }
    PathBuf::from(p)
}

impl Config {
    pub fn default_path() -> PathBuf {
        if let Some(x) = std::env::var_os("STAGE_CONFIG") {
            return PathBuf::from(x);
        }
        expand("~/.config/stage/stage.toml")
    }

    pub fn load(path: Option<&Path>) -> Result<Config> {
        let path = path
            .map(Path::to_path_buf)
            .unwrap_or_else(Self::default_path);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        let cfg: Config =
            toml::from_str(&text).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.stage.account == self.mac.console_user {
            return Err(Error::Config(
                "stage.account must differ from mac.console_user".into(),
            ));
        }
        if self.stage.uid < 502 {
            return Err(Error::Config(
                "stage.uid must be >= 502 (never the console or system users)".into(),
            ));
        }
        if !self.stage.shared.starts_with("/Users/Shared/") {
            return Err(Error::Config(
                "stage.shared must live under /Users/Shared/".into(),
            ));
        }
        Ok(())
    }

    pub fn jobs_dir(&self) -> String {
        format!("{}/jobs", self.stage.shared)
    }
    pub fn results_dir(&self) -> String {
        format!("{}/results", self.stage.shared)
    }
    pub fn apps_dir(&self) -> String {
        format!("{}/apps", self.stage.shared)
    }
    pub fn evidence_root(&self) -> PathBuf {
        expand(&self.stage.evidence)
    }
    pub fn password(&self) -> Result<String> {
        let p = expand(&self.stage.secret_file);
        std::fs::read_to_string(&p)
            .map_err(|e| Error::Config(format!("secret {}: {e}", p.display())))
    }
    pub fn socket_path(&self) -> PathBuf {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("stage").join(format!("{}.sock", self.stage.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = r#"
[mac]
ssh_host = "macbook"
vnc_host = "192.0.2.10"
console_user = "consoleuser"
[stage]
name = "glance"
account = "glance-stage"
uid = 502
secret_file = "~/.secret"
shared = "/Users/Shared/glance-lab"
evidence = "~/.stage/evidence"
"#;

    #[test]
    fn existing_config_without_shadow_defaults_off_and_preserves_everything() {
        let cfg: Config = toml::from_str(OLD).expect("old config");
        assert_eq!(cfg.shadow, ShadowConfig::default());
        assert!(!cfg.shadow.enabled);
        assert_eq!(cfg.shadow.protected_apps, vec!["Discord", "Glance"]);
        assert_eq!(cfg.shadow.compose_max_age_hours, 24);
        assert_eq!(cfg.shadow.heartbeat_timeout_secs, 15);
    }

    #[test]
    fn shadow_section_is_read() {
        let text = format!(
            "{OLD}\n[shadow]\nenabled = true\nprotected_apps = [\"Discord\"]\ncompose_max_age_hours = 6\nheartbeat_timeout_secs = 5\n"
        );
        let cfg: Config = toml::from_str(&text).expect("shadow config");
        assert!(cfg.shadow.enabled);
        assert_eq!(cfg.shadow.protected_apps, vec!["Discord"]);
        assert_eq!(cfg.shadow.compose_max_age_hours, 6);
        assert_eq!(cfg.shadow.heartbeat_timeout_secs, 5);
    }
}
