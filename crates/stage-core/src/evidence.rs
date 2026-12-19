//! Evidence bundles: one directory per `stage run`, newest N kept per stage.

use serde_json::Value;
use std::path::PathBuf;

use crate::{stamp, Config, Result};

pub struct Bundle {
    pub dir: PathBuf,
}

impl Bundle {
    pub fn create(cfg: &Config, name: &str) -> Result<Bundle> {
        let root = cfg.evidence_root().join("runs");
        std::fs::create_dir_all(&root)?;
        let dir = root.join(format!("{}-{}", stamp(), name));
        std::fs::create_dir_all(&dir)?;
        Ok(Bundle { dir })
    }

    /// Shadow bundles live under `evidence_root/shadow/`, separate from Twin `runs/`.
    pub fn create_shadow(cfg: &Config, name: &str) -> Result<Bundle> {
        let root = cfg.evidence_root().join("shadow");
        std::fs::create_dir_all(&root)?;
        let dir = root.join(format!("{}-{}", stamp(), name));
        std::fs::create_dir_all(&dir)?;
        Ok(Bundle { dir })
    }

    pub fn write(&self, file: &str, contents: &str) -> Result<()> {
        std::fs::write(self.dir.join(file), contents)?;
        Ok(())
    }

    pub fn write_json(&self, file: &str, v: &Value) -> Result<()> {
        self.write(file, &serde_json::to_string_pretty(v).unwrap_or_default())
    }

    /// Keep the newest `keep` run bundles.
    pub fn prune(cfg: &Config, keep: usize) -> Result<usize> {
        let root = cfg.evidence_root().join("runs");
        let mut dirs: Vec<_> = std::fs::read_dir(&root)?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .map(|e| e.path())
            .collect();
        dirs.sort();
        let n = dirs.len().saturating_sub(keep);
        for d in dirs.iter().take(n) {
            std::fs::remove_dir_all(d)?;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_root(root: &std::path::Path) -> Config {
        Config {
            mac: crate::config::Mac {
                ssh_host: String::from("macbook"),
                vnc_host: String::from("127.0.0.1"),
                vnc_port: 5900,
                console_user: String::from("consoleuser"),
                lab_dir: String::from("dev/stage-lab"),
            },
            stage: crate::config::Stage {
                name: String::from("glance"),
                account: String::from("glance-stage"),
                uid: 502,
                secret_file: String::from("~/.secret"),
                shared: String::from("/Users/Shared/glance-lab"),
                evidence: root.to_string_lossy().into_owned(),
                idle_down_minutes: None,
            },
            shadow: crate::config::ShadowConfig::default(),
        }
    }

    #[test]
    fn shadow_bundles_are_created_under_shadow_not_runs() {
        let root = std::env::temp_dir().join(format!(
            "stage-evidence-shadow-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let cfg = cfg_with_root(&root);
        let shadow = Bundle::create_shadow(&cfg, "shadow-1").expect("shadow bundle");
        assert_eq!(
            shadow.dir.parent().and_then(|p| p.file_name()),
            Some(std::ffi::OsStr::new("shadow"))
        );
        assert!(shadow.dir.is_dir());
        assert!(!root.join("runs").exists());
        Bundle::create_shadow(&cfg, "shadow-2").expect("shadow bundle 2");
        let _ = std::fs::remove_dir_all(&root);
    }
}
