use std::path::{Path, PathBuf};

use stage_core::error::ErrorCode;
use stage_core::stagefile::schema::STAGEFILE_MAX_BYTES;
use stage_core::stagefile::{LoadedStagefile, StagefileError};

use crate::{discover_impl, load_source, DiscoveredStagefile};

pub fn discover_with(
    explicit: Option<&Path>,
    env_file: Option<&Path>,
    start_dir: &Path,
) -> Result<DiscoveredStagefile, StagefileError> {
    discover_impl(explicit, env_file, start_dir)
}

pub fn discover(
    explicit: Option<&Path>,
    start_dir: &Path,
) -> Result<DiscoveredStagefile, StagefileError> {
    discover_with(explicit, None, start_dir)
}

pub fn load_file_in_root(
    path: &Path,
    root: &Path,
    display_path: &str,
) -> Result<LoadedStagefile, StagefileError> {
    // Missing is a not-found; any other failure to read the file is an I/O error.
    let io_code = |error: &std::io::Error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ErrorCode::ConfigManifestNotFound
        } else {
            ErrorCode::HostIoError
        }
    };
    let metadata = std::fs::metadata(path).map_err(|error| {
        StagefileError::single(
            io_code(&error),
            "/",
            format!("cannot read Stagefile {}: {error}", path.display()),
        )
    })?;
    if metadata.len() as usize > STAGEFILE_MAX_BYTES {
        return Err(StagefileError::single(
            ErrorCode::ConfigManifestParseError,
            "/",
            format!("Stagefile exceeds {STAGEFILE_MAX_BYTES} byte limit"),
        ));
    }
    let source = std::fs::read_to_string(path).map_err(|error| {
        StagefileError::single(
            io_code(&error),
            "/",
            format!("cannot read Stagefile {}: {error}", path.display()),
        )
    })?;
    load_source(&source, root, display_path)
}

pub fn load_file(path: &Path) -> Result<LoadedStagefile, StagefileError> {
    let root = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let display_path = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("Stagefile.yaml"));
    load_file_in_root(path, &root, &display_path)
}

pub fn load_discovered(discovered: DiscoveredStagefile) -> Result<LoadedStagefile, StagefileError> {
    load_file_in_root(&discovered.path, &discovered.root, &discovered.display_path)
}

pub fn load(explicit: Option<&Path>, start_dir: &Path) -> Result<LoadedStagefile, StagefileError> {
    let discovered = discover(explicit, start_dir)?;
    load_discovered(discovered)
}
use stage_core::profile::{load_profile, validate_profile};
use stage_core::stagefile::schema::{Diagnostic, NormalizedManifest, SecretRef};

fn canonical_root(root: &Path) -> std::path::PathBuf {
    std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
}

fn path_escapes(root: &Path, relative: &str) -> bool {
    if relative == "." {
        return false;
    }
    let canon_root = canonical_root(root);
    let mut current = root.to_path_buf();
    for component in relative.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    match std::fs::canonicalize(&current) {
                        Ok(resolved) => {
                            if !resolved.starts_with(&canon_root) {
                                return true;
                            }
                        }
                        Err(_) => return true,
                    }
                } else if let Ok(resolved) = std::fs::canonicalize(&current) {
                    if !resolved.starts_with(&canon_root) {
                        return true;
                    }
                }
            }
            Err(_) => break,
        }
    }
    false
}

pub fn validate_project_paths(manifest: &NormalizedManifest, root: &Path) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let check_path =
        |diagnostics: &mut Vec<Diagnostic>, relative: Option<&str>, pointer: String| {
            if let Some(relative) = relative {
                if path_escapes(root, relative) {
                    diagnostics.push(Diagnostic::new(
                        ErrorCode::ConfigManifestPathEscape,
                        pointer,
                        format!("path '{relative}' resolves outside the project root"),
                    ));
                }
            }
        };
    if let Some(app) = &manifest.app {
        check_path(
            &mut diagnostics,
            Some(&app.bundle),
            String::from("/app/bundle"),
        );
    }
    check_path(
        &mut diagnostics,
        manifest.environment.fixture_home.as_deref(),
        String::from("/environment/fixture_home"),
    );
    check_path(
        &mut diagnostics,
        (manifest.workspace.source != ".").then_some(manifest.workspace.source.as_str()),
        String::from("/workspace/source"),
    );
    for (index, test) in manifest.tests.iter().enumerate() {
        check_path(
            &mut diagnostics,
            Some(&test.run),
            format!("/tests/{index}/run"),
        );
    }
    for (field, hooks) in [
        ("setup", &manifest.hooks.setup),
        ("teardown", &manifest.hooks.teardown),
    ] {
        for (index, hook) in hooks.iter().enumerate() {
            check_path(
                &mut diagnostics,
                Some(&hook.run),
                format!("/hooks/{field}/{index}/run"),
            );
        }
    }
    for (name, profile) in &manifest.profiles {
        if let Some(stage_profile) = &profile.stage_profile {
            if let Some(file) = &stage_profile.file {
                let pointer = format!("/profiles/{name}/stage_profile/file");
                check_path(&mut diagnostics, Some(file), pointer.clone());
                let full = root.join(file);
                if full.is_file() && !path_escapes(root, file) {
                    match load_profile(&full) {
                        Ok(loaded) => {
                            let validation = validate_profile(&loaded);
                            if !validation.ok {
                                diagnostics.push(Diagnostic::new(
                                    ErrorCode::ConfigProfileInvalid,
                                    pointer,
                                    format!(
                                        "profile validation failed: {}",
                                        validation.errors.join("; ")
                                    ),
                                ));
                            }
                        }
                        Err(_) => diagnostics.push(Diagnostic::new(
                            ErrorCode::ConfigProfileInvalid,
                            pointer,
                            format!("profile file {} is unreadable or malformed", full.display()),
                        )),
                    }
                }
            }
        }
    }
    for (env, reference) in &manifest.secrets {
        if let SecretRef::File { path, .. } = reference {
            check_path(&mut diagnostics, Some(path), format!("/secrets/{env}/path"));
        }
    }
    diagnostics.sort_by(|a, b| {
        (a.pointer.as_str(), a.code.as_str(), a.message.as_str()).cmp(&(
            b.pointer.as_str(),
            b.code.as_str(),
            b.message.as_str(),
        ))
    });
    diagnostics
}
