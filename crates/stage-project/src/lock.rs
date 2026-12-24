use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use stage_core::error::ErrorCode;
use stage_core::profile::{load_profile, Preset};
use stage_core::stagefile::canonical::{sha256_hex, sha256_tag};
use stage_core::stagefile::schema::{Diagnostic, NormalizedManifest};
use stage_core::stagefile::{
    build_lockfile, LoadedStagefile, Lockfile, PlanInputs, StagefileError,
};

pub const LOCKFILE_NAME: &str = "Stagefile.lock";

pub fn lock_path(root: &Path) -> PathBuf {
    root.join(LOCKFILE_NAME)
}

fn escape_error(pointer: &str, message: String) -> StagefileError {
    StagefileError::from_diagnostics(vec![Diagnostic::new(
        ErrorCode::ConfigManifestPathEscape,
        pointer,
        message,
    )])
}

fn io_error(pointer: &str, action: &str, error: &std::io::Error) -> StagefileError {
    StagefileError::from_diagnostics(vec![Diagnostic::new(
        ErrorCode::HostIoError,
        pointer,
        format!("{action}: {error}"),
    )])
}

fn digest_tree(root: &Path, relative: &str, pointer: &str) -> Result<String, StagefileError> {
    let target = if relative == "." {
        root.to_path_buf()
    } else {
        root.join(relative)
    };
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let metadata = match std::fs::symlink_metadata(&target) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(sha256_tag(b""));
        }
        Err(error) => {
            return Err(io_error(
                pointer,
                &format!("cannot inspect pinned input {}", target.display()),
                &error,
            ))
        }
        Ok(metadata) => metadata,
    };
    if metadata.file_type().is_symlink() {
        let resolved = std::fs::canonicalize(&target).map_err(|error| {
            io_error(
                pointer,
                &format!("cannot resolve symlink inside project {}", target.display()),
                &error,
            )
        })?;
        if !resolved.starts_with(&canon_root) {
            return Err(escape_error(
                pointer,
                format!("symlink '{relative}' resolves outside the project root"),
            ));
        }
    }
    if metadata.is_dir() {
        let mut entries = Vec::new();
        collect_tree_entries(&target, &target, &canon_root, pointer, &mut entries)?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut hasher = Sha256::new();
        for (relative_path, path) in entries {
            let bytes = std::fs::read(&path).map_err(|error| {
                io_error(
                    pointer,
                    &format!("cannot read pinned input {}", path.display()),
                    &error,
                )
            })?;
            hasher.update(relative_path.as_bytes());
            hasher.update(b"\0");
            hasher.update(sha256_hex(&bytes).as_bytes());
            hasher.update(b"\n");
        }
        let digest: String = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(format!("sha256:{digest}"))
    } else {
        let bytes = std::fs::read(&target).map_err(|error| {
            io_error(
                pointer,
                &format!("cannot read pinned input {}", target.display()),
                &error,
            )
        })?;
        Ok(sha256_tag(&bytes))
    }
}

fn collect_tree_entries(
    base: &Path,
    current: &Path,
    canon_root: &Path,
    pointer: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), StagefileError> {
    let read_dir = std::fs::read_dir(current).map_err(|error| {
        io_error(
            pointer,
            &format!("cannot read pinned directory {}", current.display()),
            &error,
        )
    })?;
    for entry in read_dir {
        let entry = entry.map_err(|error| {
            io_error(
                pointer,
                &format!("cannot read pinned directory entry {}", current.display()),
                &error,
            )
        })?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            io_error(
                pointer,
                &format!("cannot inspect pinned input {}", path.display()),
                &error,
            )
        })?;
        if metadata.file_type().is_symlink() {
            let resolved = std::fs::canonicalize(&path).map_err(|error| {
                io_error(
                    pointer,
                    &format!("cannot resolve symlink in pinned input {}", path.display()),
                    &error,
                )
            })?;
            if !resolved.starts_with(canon_root) {
                return Err(escape_error(
                    pointer,
                    String::from("symlink inside pinned input resolves outside project root"),
                ));
            }
        }
        if metadata.is_dir() {
            collect_tree_entries(base, &path, canon_root, pointer, out)?;
        } else {
            let relative = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((relative, path));
        }
    }
    Ok(())
}

pub fn collect_files(
    manifest: &NormalizedManifest,
    root: &Path,
) -> Result<(BTreeMap<String, String>, bool), StagefileError> {
    let mut files = BTreeMap::new();
    let mut scripts_required = false;
    let mut add_file = |relative: &str, pointer: &str| -> Result<(), StagefileError> {
        let digest = digest_tree(root, relative, pointer)?;
        files.insert(relative.to_owned(), digest);
        Ok(())
    };
    for (index, test) in manifest.tests.iter().enumerate() {
        scripts_required = true;
        add_file(&test.run, &format!("/tests/{index}/run"))?;
    }
    for (field, hooks) in [
        ("setup", &manifest.hooks.setup),
        ("teardown", &manifest.hooks.teardown),
    ] {
        for (index, hook) in hooks.iter().enumerate() {
            scripts_required = true;
            add_file(&hook.run, &format!("/hooks/{field}/{index}/run"))?;
        }
    }
    for (name, profile) in &manifest.profiles {
        if let Some(stage_profile) = &profile.stage_profile {
            if let Some(file) = &stage_profile.file {
                add_file(file, &format!("/profiles/{name}/stage_profile/file"))?;
            }
        }
    }
    if let Some(fixture_home) = &manifest.environment.fixture_home {
        add_file(fixture_home, "/environment/fixture_home")?;
    }
    if let Some(app) = &manifest.app {
        if app.expected_sha256.is_some() {
            add_file(&app.bundle, "/app/bundle")?;
        }
    }
    Ok((files, scripts_required))
}

fn stage_profile_toggles(manifest: &NormalizedManifest, root: &Path) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for (name, profile) in &manifest.profiles {
        let Some(reference) = &profile.stage_profile else {
            continue;
        };
        let has_toggles = if let Some(preset) = reference.preset {
            !matches!(preset, Preset::Lean | Preset::Custom)
        } else if let Some(file) = &reference.file {
            let full = root.join(file);
            if full.is_file() {
                load_profile(&full)
                    .map(|loaded| !loaded.enabled_toggles.is_empty())
                    .unwrap_or(true)
            } else {
                true
            }
        } else {
            false
        };
        out.insert(name.clone(), has_toggles);
    }
    out
}

pub fn build_lockfile_for(
    loaded: &LoadedStagefile,
    files: BTreeMap<String, String>,
    scripts_required: bool,
    plan_hash: String,
) -> Lockfile {
    build_lockfile(&loaded.manifest, files, scripts_required, plan_hash)
}

pub fn read_lockfile(path: &Path) -> Result<Option<Lockfile>, StagefileError> {
    match std::fs::read_to_string(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(StagefileError::single(
            ErrorCode::HostIoError,
            "/Stagefile.lock",
            format!("cannot read lockfile: {error}"),
        )),
        Ok(text) => serde_json::from_str::<Lockfile>(&text)
            .map(Some)
            .map_err(|error| {
                StagefileError::single(
                    ErrorCode::ConfigPlanStale,
                    "/Stagefile.lock",
                    format!("lockfile is malformed: {error}; rerun `stage lock`"),
                )
            }),
    }
}

pub fn lockfile_sha256(path: &Path) -> Result<Option<String>, StagefileError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(sha256_tag(&bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(StagefileError::single(
            ErrorCode::HostIoError,
            "/Stagefile.lock",
            format!("cannot read lockfile: {error}"),
        )),
    }
}

pub fn write_lockfile(path: &Path, lock: &Lockfile) -> Result<(), StagefileError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| {
                StagefileError::single(
                    ErrorCode::HostIoError,
                    "/Stagefile.lock",
                    format!("cannot create lockfile directory: {error}"),
                )
            })?;
        }
    }
    let value = serde_json::to_value(lock).map_err(|error| {
        StagefileError::single(
            ErrorCode::ConfigStagefileInvalid,
            "/Stagefile.lock",
            format!("cannot serialize lockfile: {error}"),
        )
    })?;
    let text = serde_json::to_string_pretty(&value).map_err(|error| {
        StagefileError::single(
            ErrorCode::ConfigStagefileInvalid,
            "/Stagefile.lock",
            format!("cannot render lockfile: {error}"),
        )
    })?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(
        ".{LOCKFILE_NAME}.tmp-{}-{nanos}",
        std::process::id()
    ));
    std::fs::write(&tmp, format!("{text}\n")).map_err(|error| {
        StagefileError::single(
            ErrorCode::HostIoError,
            "/Stagefile.lock",
            format!("cannot write lockfile: {error}"),
        )
    })?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "returns the rename error; failing to clean up the temp file is secondary and cannot displace it"
        )]
        let _ = std::fs::remove_file(&tmp);
        return Err(StagefileError::single(
            ErrorCode::HostIoError,
            "/Stagefile.lock",
            format!("cannot replace lockfile atomically: {error}"),
        ));
    }
    Ok(())
}

pub fn plan_inputs(loaded: &LoadedStagefile) -> Result<PlanInputs, StagefileError> {
    let (files, scripts_required) = collect_files(&loaded.manifest, &loaded.root)?;
    let lock_file = lock_path(&loaded.root);
    let lockfile = read_lockfile(&lock_file)?;
    let lock_sha256 = lockfile_sha256(&lock_file)?;
    let stage_profile_toggles = stage_profile_toggles(&loaded.manifest, &loaded.root);
    Ok(PlanInputs {
        files,
        lockfile,
        lock_sha256,
        scripts_required,
        stage_profile_toggles,
    })
}
