#![forbid(unsafe_code)]

pub mod lock;
pub mod paths;

use std::path::{Path, PathBuf};

use stage_core::stagefile::validate::validate_source as core_validate_source;
use stage_core::stagefile::{
    canonical, validate::ValidationResult, LoadedStagefile, Lockfile, PlanOptions, PlanOutcome,
    StagefileError,
};

pub use lock::{
    build_lockfile_for, collect_files, lock_path, lockfile_sha256, plan_inputs, read_lockfile,
    write_lockfile, LOCKFILE_NAME,
};
pub use paths::{discover, discover_with, load, load_discovered, load_file, load_file_in_root};

#[derive(Debug, Clone)]
pub struct DiscoveredStagefile {
    pub root: PathBuf,
    pub path: PathBuf,
    pub display_path: String,
}

const DISCOVERY_NAMES: [&str; 3] = ["Stagefile.yaml", "Stagefile.yml", "stagefile.yaml"];

pub(crate) fn discover_impl(
    explicit: Option<&Path>,
    env_file: Option<&Path>,
    start_dir: &Path,
) -> Result<DiscoveredStagefile, StagefileError> {
    let start = if start_dir.is_file() {
        start_dir.parent().unwrap_or(start_dir)
    } else {
        start_dir
    };
    if let Some(path) = explicit {
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            start.join(path)
        };
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                return Err(StagefileError::single(
                    stage_core::error::ErrorCode::ConfigManifestNotFound,
                    "/",
                    format!(
                        "Stagefile path {} is not a regular file",
                        candidate.display()
                    ),
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(StagefileError::single(
                    stage_core::error::ErrorCode::ConfigManifestNotFound,
                    "/",
                    format!(
                        "Stagefile not found: {}",
                        path.file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_else(|| String::from("Stagefile.yaml"))
                    ),
                ))
            }
            Err(error) => {
                return Err(StagefileError::single(
                    stage_core::error::ErrorCode::HostIoError,
                    "/",
                    format!("cannot inspect Stagefile {}: {error}", candidate.display()),
                ))
            }
        }
        let root = candidate
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let display_path = candidate
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("Stagefile.yaml"));
        return Ok(DiscoveredStagefile {
            root,
            path: candidate,
            display_path,
        });
    }
    if let Some(path) = env_file {
        return discover_impl(Some(path), None, start_dir);
    }
    fn same_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            left.dev() == right.dev() && left.ino() == right.ino()
        }
        #[cfg(not(unix))]
        {
            let _ = (left, right);
            false
        }
    }
    let mut current = std::fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    loop {
        let mut candidates = Vec::new();
        for name in DISCOVERY_NAMES {
            let candidate = current.join(name);
            let metadata = match std::fs::metadata(&candidate) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(StagefileError::single(
                        stage_core::error::ErrorCode::HostIoError,
                        "/",
                        format!("cannot inspect Stagefile {}: {error}", candidate.display()),
                    ))
                }
            };
            if !metadata.is_file() {
                continue;
            }
            let already_seen =
                candidates
                    .iter()
                    .any(|(_, _, seen): &(&str, PathBuf, std::fs::Metadata)| {
                        same_file(seen, &metadata)
                    });
            if !already_seen {
                candidates.push((name, candidate, metadata));
            }
        }
        if candidates.len() > 1 {
            let names: Vec<&str> = candidates.iter().map(|(name, _, _)| *name).collect();
            return Err(StagefileError::single(
                stage_core::error::ErrorCode::ConfigManifestAmbiguous,
                "/",
                format!(
                    "multiple Stagefiles found in one directory: {}",
                    names.join(", ")
                ),
            ));
        }
        if let Some((name, path, _)) = candidates.into_iter().next() {
            return Ok(DiscoveredStagefile {
                root: current,
                path,
                display_path: name.to_owned(),
            });
        }
        if current.join(".git").exists() {
            break;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if parent == current {
            break;
        }
        current = parent.to_path_buf();
    }
    Err(StagefileError::single(
        stage_core::error::ErrorCode::ConfigManifestNotFound,
        "/",
        "no Stagefile.yaml found from the working directory up to the repository root",
    ))
}

pub fn validate_source_with_paths(source: &str, root: &Path) -> ValidationResult {
    let mut result = core_validate_source(source);
    if let Some(manifest) = &result.manifest {
        let mut fs_diagnostics = paths::validate_project_paths(manifest, root);
        if !fs_diagnostics.is_empty() {
            result.diagnostics.append(&mut fs_diagnostics);
            result.diagnostics.sort_by(|a, b| {
                (a.pointer.as_str(), a.code.as_str(), a.message.as_str()).cmp(&(
                    b.pointer.as_str(),
                    b.code.as_str(),
                    b.message.as_str(),
                ))
            });
        }
    }
    result
}

pub fn load_source(
    source: &str,
    root: &Path,
    display_path: &str,
) -> Result<LoadedStagefile, StagefileError> {
    let validation = validate_source_with_paths(source, root);
    let Some(manifest) = validation.manifest else {
        return Err(StagefileError::from_diagnostics(validation.diagnostics));
    };
    if !validation.diagnostics.is_empty() {
        return Err(StagefileError::from_diagnostics(validation.diagnostics));
    }
    let manifest_sha256 = canonical::manifest_sha256(&manifest);
    Ok(LoadedStagefile {
        root: root.to_path_buf(),
        path: root.join(display_path),
        display_path: display_path.to_owned(),
        manifest,
        manifest_sha256,
    })
}

pub fn build_plan(
    loaded: &LoadedStagefile,
    options: &PlanOptions,
) -> Result<PlanOutcome, StagefileError> {
    let inputs = plan_inputs(loaded)?;
    stage_core::stagefile::build_plan(loaded, options, &inputs)
}

pub fn lock_plan(
    loaded: &LoadedStagefile,
    options: &PlanOptions,
) -> Result<Lockfile, StagefileError> {
    let inputs = plan_inputs(loaded)?;
    let outcome = stage_core::stagefile::build_plan(loaded, options, &inputs)?;
    if !outcome.errors.is_empty() {
        return Err(StagefileError {
            errors: outcome.errors,
            result: Some(serde_json::to_value(&outcome.plan).unwrap_or(serde_json::Value::Null)),
        });
    }
    Ok(build_lockfile_for(
        loaded,
        inputs.files,
        inputs.scripts_required,
        outcome.plan.plan_hash,
    ))
}
