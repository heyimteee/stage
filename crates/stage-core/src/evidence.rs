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
