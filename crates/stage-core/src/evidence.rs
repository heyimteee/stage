//! Evidence bundles and evidence discovery: one directory per `stage run`, Shadow bundles under
//! `shadow/`, and composite verdicts at the evidence root. Lists are newest-first and missing
//! subdirectories are treated as empty.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::{stamp, Config, Error, Result};

pub struct Bundle {
    pub dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Twin,
    Shadow,
    Composite,
}

impl EvidenceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EvidenceKind::Twin => "twin",
            EvidenceKind::Shadow => "shadow",
            EvidenceKind::Composite => "composite",
        }
    }
}

impl fmt::Display for EvidenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EvidenceKind {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "twin" => Ok(EvidenceKind::Twin),
            "shadow" => Ok(EvidenceKind::Shadow),
            "composite" => Ok(EvidenceKind::Composite),
            other => Err(format!(
                "unknown evidence kind '{other}' (expected twin, shadow or composite)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSummary {
    pub id: String,
    pub kind: EvidenceKind,
    pub path: PathBuf,
    pub stamp: String,
    pub rc: Option<i64>,
    pub console_verdict: Option<String>,
    pub overall: Option<String>,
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

    /// Keep the newest `keep` entries of one evidence kind. Missing directories return `Ok(0)`.
    pub fn prune_kind(cfg: &Config, kind: EvidenceKind, keep: usize) -> Result<usize> {
        let root = cfg.evidence_root();
        match kind {
            EvidenceKind::Twin => prune_dirs(&root.join("runs"), keep),
            EvidenceKind::Shadow => prune_dirs(&root.join("shadow"), keep),
            EvidenceKind::Composite => prune_composite_files(&root, keep),
        }
    }
}

fn read_dir_if_present(root: &Path) -> Result<Option<std::fs::ReadDir>> {
    match std::fs::read_dir(root) {
        Ok(entries) => Ok(Some(entries)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Io(error)),
    }
}

fn prune_dirs(root: &Path, keep: usize) -> Result<usize> {
    let Some(entries) = read_dir_if_present(root)? else {
        return Ok(0);
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.path())
        .collect();
    dirs.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    let remove = dirs.len().saturating_sub(keep);
    for dir in dirs.iter().take(remove) {
        std::fs::remove_dir_all(dir)?;
    }
    Ok(remove)
}

fn composite_file_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    if name.starts_with("composite-") && name.ends_with(".json") {
        Some(name.into_owned())
    } else {
        None
    }
}

fn prune_composite_files(root: &Path, keep: usize) -> Result<usize> {
    let Some(entries) = read_dir_if_present(root)? else {
        return Ok(0);
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && composite_file_name(path).is_some())
        .collect();
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    let remove = files.len().saturating_sub(keep);
    for file in files.iter().take(remove) {
        std::fs::remove_file(file)?;
    }
    Ok(remove)
}

fn stamp_from_dir_name(name: &str) -> String {
    let bytes = name.as_bytes();
    if bytes.len() >= 15
        && bytes[8] == b'-'
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[9..15].iter().all(u8::is_ascii_digit)
    {
        name[..15].to_owned()
    } else {
        name.to_owned()
    }
}

fn stamp_from_composite_stem(stem: &str) -> String {
    stem.strip_prefix("composite-").unwrap_or(stem).to_owned()
}

fn read_json_value(path: &Path) -> Result<Value> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| Error::Config(format!("evidence {}: {error}", path.display())))?;
    serde_json::from_str(&text)
        .map_err(|error| Error::Config(format!("evidence {}: {error}", path.display())))
}

fn summary_from_verdict(
    id: String,
    kind: EvidenceKind,
    path: PathBuf,
    stamp: String,
    value: &Value,
) -> EvidenceSummary {
    EvidenceSummary {
        id,
        kind,
        path,
        stamp,
        rc: value.get("rc").and_then(Value::as_i64),
        console_verdict: value
            .get("console_verdict")
            .and_then(Value::as_str)
            .map(str::to_owned),
        overall: value
            .get("overall")
            .and_then(Value::as_str)
            .map(str::to_owned),
    }
}

fn collect_bundle_dir_summaries(
    root: &Path,
    kind: EvidenceKind,
    out: &mut Vec<EvidenceSummary>,
) -> Result<()> {
    let Some(entries) = read_dir_if_present(root)? else {
        return Ok(());
    };
    for entry in entries.filter_map(|entry| entry.ok()) {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let verdict_path = dir.join("verdict.json");
        let Ok(text) = std::fs::read_to_string(&verdict_path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if !value.is_object() {
            continue;
        }
        let id = entry.file_name().to_string_lossy().into_owned();
        let stamp = stamp_from_dir_name(&id);
        out.push(summary_from_verdict(id, kind, verdict_path, stamp, &value));
    }
    Ok(())
}

fn collect_composite_summaries(root: &Path, out: &mut Vec<EvidenceSummary>) -> Result<()> {
    let Some(entries) = read_dir_if_present(root)? else {
        return Ok(());
    };
    for entry in entries.filter_map(|entry| entry.ok()) {
        let path = entry.path();
        if !path.is_file() || composite_file_name(&path).is_none() {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if !value.is_object() {
            continue;
        }
        let stem = path
            .file_stem()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stamp = stamp_from_composite_stem(&stem);
        out.push(summary_from_verdict(
            stem,
            EvidenceKind::Composite,
            path,
            stamp,
            &value,
        ));
    }
    Ok(())
}

/// List evidence summaries newest-first. `kind_filter` limits to one kind when set; `limit`
/// truncates the sorted list when set. Missing evidence directories are skipped gracefully.
pub fn list_evidence(
    cfg: &Config,
    kind_filter: Option<EvidenceKind>,
    limit: Option<usize>,
) -> Result<Vec<EvidenceSummary>> {
    let root = cfg.evidence_root();
    let mut summaries = Vec::new();
    if kind_filter.is_none() || kind_filter == Some(EvidenceKind::Twin) {
        collect_bundle_dir_summaries(&root.join("runs"), EvidenceKind::Twin, &mut summaries)?;
    }
    if kind_filter.is_none() || kind_filter == Some(EvidenceKind::Shadow) {
        collect_bundle_dir_summaries(&root.join("shadow"), EvidenceKind::Shadow, &mut summaries)?;
    }
    if kind_filter.is_none() || kind_filter == Some(EvidenceKind::Composite) {
        collect_composite_summaries(&root, &mut summaries)?;
    }
    summaries.sort_by(|a, b| {
        b.stamp
            .cmp(&a.stamp)
            .then_with(|| b.id.cmp(&a.id))
            .then_with(|| b.path.cmp(&a.path))
    });
    if let Some(limit) = limit {
        summaries.truncate(limit);
    }
    Ok(summaries)
}

/// Read a verdict JSON by file path, bundle directory, or listed evidence id.
pub fn read_evidence_verdict(cfg: &Config, id_or_path: &str) -> Result<Value> {
    let path = Path::new(id_or_path);
    if path.is_file() {
        return read_json_value(path);
    }
    if path.is_dir() {
        let verdict = path.join("verdict.json");
        if verdict.is_file() {
            return read_json_value(&verdict);
        }
        return Err(Error::Config(format!(
            "evidence directory {} has no verdict.json",
            path.display()
        )));
    }

    let root = cfg.evidence_root();
    let root_relative = root.join(id_or_path);
    if root_relative.is_file() {
        return read_json_value(&root_relative);
    }
    if root_relative.is_dir() {
        let verdict = root_relative.join("verdict.json");
        if verdict.is_file() {
            return read_json_value(&verdict);
        }
    }
    let mut candidates = vec![
        root.join("runs").join(id_or_path).join("verdict.json"),
        root.join("shadow").join(id_or_path).join("verdict.json"),
    ];
    if id_or_path.ends_with(".json") {
        candidates.push(root.join(id_or_path));
    } else {
        candidates.push(root.join(format!("{id_or_path}.json")));
    }
    for candidate in candidates {
        if candidate.is_file() {
            return read_json_value(&candidate);
        }
    }

    let summaries = list_evidence(cfg, None, None)?;
    if let Some(summary) = summaries
        .into_iter()
        .find(|summary| summary.id == id_or_path)
    {
        return read_json_value(&summary.path);
    }
    Err(Error::Config(format!("evidence not found: {id_or_path}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_root(root: &std::path::Path) -> Config {
        Config {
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
        }
    }

    fn temp_root(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "stage-evidence-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0)
        ))
    }

    fn write_file(path: &Path, value: &Value) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parent dir");
        }
        std::fs::write(path, serde_json::to_string_pretty(value).expect("json")).expect("write");
    }

    #[test]
    fn shadow_bundles_are_created_under_shadow_not_runs() {
        let root = temp_root("shadow-bundles");
        let cfg = cfg_with_root(&root);
        let shadow = Bundle::create_shadow(&cfg, "shadow-1").expect("shadow bundle");
        assert_eq!(
            shadow.dir.parent().and_then(|p| p.file_name()),
            Some(std::ffi::OsStr::new("shadow"))
        );
        assert!(shadow.dir.is_dir());
        assert!(!root.join("runs").exists());
        Bundle::create_shadow(&cfg, "shadow-2").expect("shadow bundle 2");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn list_evidence_is_newest_first_filters_and_limits_and_skips_missing_dirs() {
        let root = temp_root("list");
        let cfg = cfg_with_root(&root);
        assert!(list_evidence(&cfg, None, None)
            .expect("missing dirs")
            .is_empty());

        write_file(
            &root.join("runs/20261219-100000-a/verdict.json"),
            &serde_json::json!({"rc": 0, "console_verdict": "clean"}),
        );
        write_file(
            &root.join("runs/20261219-110000-b/verdict.json"),
            &serde_json::json!({"rc": 1, "console_verdict": "attention"}),
        );
        write_file(
            &root.join("shadow/20261219-103000-s/verdict.json"),
            &serde_json::json!({"rc": 0, "console_verdict": "clean"}),
        );
        write_file(
            &root.join("runs/20261219-120000-broken/verdict.json"),
            &serde_json::json!("not an object"),
        );
        write_file(
            &root.join("composite-20261219-120000-abc.json"),
            &serde_json::json!({"overall": "certified"}),
        );
        write_file(
            &root.join("composite-20261219-090000-old.json"),
            &serde_json::json!({"overall": "failed"}),
        );
        std::fs::create_dir_all(root.join("runs/20261219-130000-no-verdict")).expect("dir");
        std::fs::write(root.join("other.json"), "{}").expect("stray");

        let all = list_evidence(&cfg, None, None).expect("list");
        let ids: Vec<&str> = all.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "composite-20261219-120000-abc",
                "20261219-110000-b",
                "20261219-103000-s",
                "20261219-100000-a",
                "composite-20261219-090000-old",
            ]
        );
        let composite = &all[0];
        assert_eq!(composite.kind, EvidenceKind::Composite);
        assert_eq!(composite.stamp, "20261219-120000-abc");
        assert_eq!(composite.overall.as_deref(), Some("certified"));
        assert_eq!(composite.rc, None);
        assert_eq!(composite.console_verdict, None);
        assert_eq!(
            composite.path,
            root.join("composite-20261219-120000-abc.json")
        );

        let twin = &all[1];
        assert_eq!(twin.kind, EvidenceKind::Twin);
        assert_eq!(twin.stamp, "20261219-110000");
        assert_eq!(twin.rc, Some(1));
        assert_eq!(twin.console_verdict.as_deref(), Some("attention"));
        assert_eq!(twin.overall, None);
        assert_eq!(twin.path, root.join("runs/20261219-110000-b/verdict.json"));

        let shadow = &all[2];
        assert_eq!(shadow.kind, EvidenceKind::Shadow);
        assert_eq!(shadow.stamp, "20261219-103000");

        let only_shadow = list_evidence(&cfg, Some(EvidenceKind::Shadow), None).expect("shadow");
        assert_eq!(only_shadow.len(), 1);
        assert_eq!(only_shadow[0].id, "20261219-103000-s");
        let only_composite =
            list_evidence(&cfg, Some(EvidenceKind::Composite), None).expect("composite");
        assert_eq!(only_composite.len(), 2);
        let limited = list_evidence(&cfg, None, Some(2)).expect("limit");
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].id, "composite-20261219-120000-abc");
        assert_eq!(limited[1].id, "20261219-110000-b");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn read_evidence_verdict_accepts_file_dir_id_and_reports_missing() {
        let root = temp_root("read");
        let cfg = cfg_with_root(&root);
        let run_value = serde_json::json!({"rc": 0, "console_verdict": "clean", "job_id": "j1"});
        let run_dir = root.join("runs/20261219-100000-a");
        write_file(&run_dir.join("verdict.json"), &run_value);
        let shadow_value = serde_json::json!({"rc": 1, "console_verdict": "clean"});
        let shadow_dir = root.join("shadow/20261219-103000-s");
        write_file(&shadow_dir.join("verdict.json"), &shadow_value);
        let composite_value = serde_json::json!({"overall": "failed"});
        let composite_path = root.join("composite-20261219-120000-abc.json");
        write_file(&composite_path, &composite_value);

        assert_eq!(
            read_evidence_verdict(&cfg, &run_dir.join("verdict.json").to_string_lossy())
                .expect("file"),
            run_value
        );
        assert_eq!(
            read_evidence_verdict(&cfg, &run_dir.to_string_lossy()).expect("dir"),
            run_value
        );
        assert_eq!(
            read_evidence_verdict(&cfg, "20261219-100000-a").expect("id"),
            run_value
        );
        assert_eq!(
            read_evidence_verdict(&cfg, "20261219-103000-s").expect("shadow id"),
            shadow_value
        );
        assert_eq!(
            read_evidence_verdict(&cfg, "composite-20261219-120000-abc").expect("composite id"),
            composite_value
        );
        assert!(read_evidence_verdict(&cfg, "missing-id").is_err());
        let no_verdict = root.join("runs/20261219-140000-empty");
        std::fs::create_dir_all(&no_verdict).expect("dir");
        assert!(read_evidence_verdict(&cfg, &no_verdict.to_string_lossy()).is_err());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prune_kind_prunes_each_kind_and_missing_dirs_are_ok() {
        let root = temp_root("prune");
        let cfg = cfg_with_root(&root);
        assert_eq!(
            Bundle::prune_kind(&cfg, EvidenceKind::Twin, 2).expect("missing twin"),
            0
        );
        assert_eq!(
            Bundle::prune_kind(&cfg, EvidenceKind::Shadow, 2).expect("missing shadow"),
            0
        );
        assert_eq!(
            Bundle::prune_kind(&cfg, EvidenceKind::Composite, 2).expect("missing composite"),
            0
        );

        for (name, rc) in [
            ("20261219-100000-a", 0),
            ("20261219-110000-b", 1),
            ("20261219-120000-c", 0),
        ] {
            write_file(
                &root.join("runs").join(name).join("verdict.json"),
                &serde_json::json!({"rc": rc}),
            );
        }
        for name in [
            "20261219-100000-a",
            "20261219-110000-b",
            "20261219-120000-c",
        ] {
            write_file(
                &root.join("shadow").join(name).join("verdict.json"),
                &serde_json::json!({"rc": 0}),
            );
        }
        for name in [
            "composite-20261219-100000-aaa.json",
            "composite-20261219-110000-bbb.json",
            "composite-20261219-120000-ccc.json",
        ] {
            write_file(&root.join(name), &serde_json::json!({"overall": "failed"}));
        }
        std::fs::write(root.join("keep-me.json"), "{}").expect("stray");

        assert_eq!(
            Bundle::prune_kind(&cfg, EvidenceKind::Twin, 2).expect("prune twin"),
            1
        );
        assert!(!root.join("runs/20261219-100000-a").exists());
        assert!(root.join("runs/20261219-110000-b").exists());
        assert!(root.join("runs/20261219-120000-c").exists());

        assert_eq!(
            Bundle::prune_kind(&cfg, EvidenceKind::Shadow, 5).expect("prune shadow keep all"),
            0
        );
        assert_eq!(
            Bundle::prune_kind(&cfg, EvidenceKind::Shadow, 1).expect("prune shadow"),
            2
        );
        assert!(root.join("shadow/20261219-120000-c/verdict.json").exists());

        assert_eq!(
            Bundle::prune_kind(&cfg, EvidenceKind::Composite, 2).expect("prune composite"),
            1
        );
        assert!(!root.join("composite-20261219-100000-aaa.json").exists());
        assert!(root.join("composite-20261219-120000-ccc.json").exists());
        assert!(root.join("keep-me.json").exists(), "other files stay");

        // Existing Bundle::prune still prunes the newest-aware runs directory.
        assert_eq!(Bundle::prune(&cfg, 1).expect("legacy prune"), 1);
        assert!(root.join("runs/20261219-120000-c").exists());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }
}
