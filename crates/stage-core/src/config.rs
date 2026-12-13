use serde::Deserialize;
use std::path::{Path, PathBuf};

use crate::{Error, Result};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub mac: Mac,
    pub stage: Stage,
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
