use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::mode::ModeMetadata;
use stage_core::stagefile::schema::NormalizedManifest;
use stage_core::stagefile::LoadedStagefile;

use crate::roots::EngineRoots;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPaths {
    pub root: PathBuf,
    pub workspace: PathBuf,
    pub artifacts: PathBuf,
    pub home: PathBuf,
    pub tmp: PathBuf,
    pub app_data: PathBuf,
    pub fixtures: PathBuf,
    pub driver: PathBuf,
    pub meta: PathBuf,
}

impl RunPaths {
    pub fn new(root: PathBuf) -> Self {
        let workspace = root.join("workspace");
        let artifacts = root.join("artifacts");
        let home = root.join("home");
        let tmp = root.join("tmp");
        let app_data = root.join("app-data");
        let fixtures = root.join("fixtures");
        let driver = root.join("driver");
        let meta = root.join("meta");
        Self {
            root,
            workspace,
            artifacts,
            home,
            tmp,
            app_data,
            fixtures,
            driver,
            meta,
        }
    }

    pub fn driver_sock(&self) -> PathBuf {
        self.driver.join("driver.sock")
    }

    pub fn driver_token_file(&self) -> PathBuf {
        self.driver.join("token")
    }

    pub fn driver_cli(&self) -> PathBuf {
        self.driver.join("stage-driver")
    }
}

fn workspace_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Preflight, message)
}

fn build_exclude_set(patterns: &[String]) -> Result<GlobSet, StageError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern)
            .map_err(|error| workspace_error(format!("invalid workspace exclude glob: {error}")))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|error| workspace_error(format!("compile workspace excludes: {error}")))
}

fn is_excluded(relative: &str, file_name: &str, set: &GlobSet) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.is_match(relative) || set.is_match(file_name) {
        return true;
    }
    relative.split('/').any(|component| set.is_match(component))
}

fn canonical_or_lexical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn copy_tree(
    base: &Path,
    current: &Path,
    destination: &Path,
    excludes: &GlobSet,
    skip_names: &[&str],
    excluded_roots: &[PathBuf],
    destination_root: &Path,
) -> Result<bool, StageError> {
    let entries = fs::read_dir(current)
        .map_err(|error| workspace_error(format!("read source directory: {error}")))?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    let mut copied_any = false;
    for path in paths {
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| workspace_error(format!("stat source file: {error}")))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        let canonical = canonical_or_lexical(&path);
        if excluded_roots
            .iter()
            .any(|root| canonical.starts_with(root))
        {
            continue;
        }
        if destination_root.starts_with(&canonical) {
            continue;
        }
        let name = path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default();
        if skip_names.contains(&name.as_str()) {
            continue;
        }
        let relative = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .components()
            .map(|component| component.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if is_excluded(&relative, &name, excludes) {
            continue;
        }
        let target = destination.join(&relative);
        if metadata.is_dir() {
            if copy_tree(
                base,
                &path,
                destination,
                excludes,
                skip_names,
                excluded_roots,
                destination_root,
            )? {
                copied_any = true;
            }
        } else if metadata.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|error| {
                    workspace_error(format!("create workspace parent directory: {error}"))
                })?;
            }
            fs::copy(&path, &target)
                .map_err(|error| workspace_error(format!("copy workspace file: {error}")))?;
            copied_any = true;
        }
    }
    Ok(copied_any)
}

fn write_environment_metadata(paths: &RunPaths, metadata: &ModeMetadata) -> Result<(), StageError> {
    let mut text = serde_json::to_string_pretty(metadata)
        .map_err(|error| workspace_error(format!("serialize environment metadata: {error}")))?;
    text.push('\n');
    let path = paths.meta.join("environment.json");
    fs::write(&path, text)
        .map_err(|error| workspace_error(format!("write environment metadata: {error}")))
}

pub fn prepare_workspace(
    roots: &EngineRoots,
    run_id: &str,
    loaded: &LoadedStagefile,
    metadata: &ModeMetadata,
) -> Result<RunPaths, StageError> {
    let root = roots.run_root(run_id)?;
    let paths = RunPaths::new(root);
    if paths.root.exists() {
        return Err(workspace_error(format!(
            "run root already exists for {run_id}"
        )));
    }
    for dir in [
        &paths.workspace,
        &paths.artifacts,
        &paths.home,
        &paths.tmp,
        &paths.app_data,
        &paths.fixtures,
        &paths.driver,
        &paths.meta,
    ] {
        fs::create_dir_all(dir)
            .map_err(|error| workspace_error(format!("create run root directory: {error}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&paths.root, fs::Permissions::from_mode(0o700)).map_err(|error| {
            workspace_error(format!("set private run root permissions: {error}"))
        })?;
    }
    let manifest = &loaded.manifest;
    let excludes = build_exclude_set(&manifest.workspace.exclude)?;
    let source_relative = manifest.workspace.source.trim_start_matches("./");
    let source_root = if source_relative.is_empty() || source_relative == "." {
        loaded.root.clone()
    } else {
        loaded.root.join(source_relative)
    };
    if !source_root.is_dir() {
        return Err(workspace_error(format!(
            "workspace source directory '{}' does not exist",
            manifest.workspace.source
        )));
    }
    let source_canon = canonical_or_lexical(&source_root);
    let destination_canon = canonical_or_lexical(&paths.workspace);
    let excluded_roots: Vec<PathBuf> = [
        &roots.state_root,
        &roots.runtime_root,
        &roots.evidence_root,
        &roots.run_root_base,
    ]
    .iter()
    .map(|path| canonical_or_lexical(path))
    .collect();
    if excluded_roots
        .iter()
        .any(|root| source_canon.starts_with(root))
    {
        return Err(workspace_error(
            "workspace source is inside a Stage-owned state/evidence/run root",
        ));
    }
    if destination_canon == source_canon {
        return Err(workspace_error(
            "workspace destination must not equal the source directory",
        ));
    }
    if destination_canon.starts_with(&source_canon)
        && !excluded_roots
            .iter()
            .any(|root| destination_canon.starts_with(root))
    {
        return Err(workspace_error(
            "workspace destination is inside the source directory",
        ));
    }
    copy_tree(
        &source_root,
        &source_root,
        &paths.workspace,
        &excludes,
        &["Stagefile.lock"],
        &excluded_roots,
        &destination_canon,
    )?;
    if let Some(fixture_home) = &manifest.environment.fixture_home {
        let fixture_source = loaded.root.join(fixture_home);
        if fixture_source.is_dir() {
            let home_destination = canonical_or_lexical(&paths.home);
            copy_tree(
                &fixture_source,
                &fixture_source,
                &paths.home,
                &GlobSet::empty(),
                &[],
                &[],
                &home_destination,
            )?;
        }
    }
    write_environment_metadata(&paths, metadata)?;
    Ok(paths)
}

pub fn reseed_fixture_home(loaded: &LoadedStagefile, paths: &RunPaths) -> Result<(), StageError> {
    if paths.home.exists() {
        fs::remove_dir_all(&paths.home).map_err(|error| {
            workspace_error(format!("clear run fixture home before reset: {error}"))
        })?;
    }
    fs::create_dir_all(&paths.home)
        .map_err(|error| workspace_error(format!("recreate run fixture home: {error}")))?;
    let Some(fixture_home) = &loaded.manifest.environment.fixture_home else {
        return Ok(());
    };
    let fixture_source = loaded.root.join(fixture_home);
    if !fixture_source.is_dir() {
        return Ok(());
    }
    let destination = canonical_or_lexical(&paths.home);
    copy_tree(
        &fixture_source,
        &fixture_source,
        &paths.home,
        &GlobSet::empty(),
        &[],
        &[],
        &destination,
    )?;
    Ok(())
}

pub struct EnvInputs<'a> {
    pub manifest: &'a NormalizedManifest,
    pub profile_env: &'a BTreeMap<String, String>,
    pub test_env: &'a BTreeMap<String, String>,
    pub secrets: &'a BTreeMap<String, String>,
    pub paths: &'a RunPaths,
    pub run_id: &'a str,
    pub correlation_id: &'a str,
    pub test_name: &'a str,
    pub timeout_secs: u64,
    pub locale: &'a str,
    pub timezone: &'a str,
    pub metadata: &'a ModeMetadata,
}

fn is_forbidden_test_env(key: &str) -> bool {
    key == "STAGE_MODE" || key.starts_with("STAGE_SHADOW")
}

pub fn build_test_env(inputs: &EnvInputs<'_>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for source in [
        &inputs.manifest.environment.env,
        inputs.profile_env,
        inputs.test_env,
        inputs.secrets,
    ] {
        for (key, value) in source {
            if !is_forbidden_test_env(key) {
                env.insert(key.clone(), value.clone());
            }
        }
    }
    let locale = if inputs.locale.is_empty() {
        "en_US.UTF-8"
    } else {
        inputs.locale
    };
    let timezone = if inputs.timezone.is_empty() {
        "UTC"
    } else {
        inputs.timezone
    };
    let display = &inputs.metadata.display;
    let canonical = [
        (String::from("STAGE_RUN_ID"), inputs.run_id.to_owned()),
        (
            String::from("STAGE_CORRELATION_ID"),
            inputs.correlation_id.to_owned(),
        ),
        (String::from("STAGE_TEST_NAME"), inputs.test_name.to_owned()),
        (
            String::from("STAGE_TIMEOUT_SECS"),
            inputs.timeout_secs.to_string(),
        ),
        (
            String::from("STAGE_WORKSPACE"),
            inputs.paths.workspace.to_string_lossy().into_owned(),
        ),
        (
            String::from("STAGE_ARTIFACTS"),
            inputs.paths.artifacts.to_string_lossy().into_owned(),
        ),
        (
            String::from("STAGE_FIXTURE_HOME"),
            inputs.paths.home.to_string_lossy().into_owned(),
        ),
        (
            String::from("STAGE_APP_DATA"),
            inputs.paths.app_data.to_string_lossy().into_owned(),
        ),
        (
            String::from("STAGE_TMPDIR"),
            inputs.paths.tmp.to_string_lossy().into_owned(),
        ),
        (String::from("STAGE_LOCALE"), locale.to_owned()),
        (
            String::from("STAGE_DISPLAY_WIDTH_PT"),
            display.width_pt.unwrap_or(0).to_string(),
        ),
        (
            String::from("STAGE_DISPLAY_HEIGHT_PT"),
            display.height_pt.unwrap_or(0).to_string(),
        ),
        (
            String::from("STAGE_DISPLAY_SCALE"),
            display.backing_scale.unwrap_or(1).to_string(),
        ),
        (
            String::from("STAGE_DISPLAY_REFRESH_HZ"),
            display.refresh_hz.unwrap_or(60).to_string(),
        ),
        (
            String::from("STAGE_DRIVER"),
            inputs.paths.driver_cli().to_string_lossy().into_owned(),
        ),
        (
            String::from("STAGE_DRIVER_SOCK"),
            inputs.paths.driver_sock().to_string_lossy().into_owned(),
        ),
        (
            String::from("STAGE_DRIVER_TOKEN_FILE"),
            inputs
                .paths
                .driver_token_file()
                .to_string_lossy()
                .into_owned(),
        ),
        (
            String::from("HOME"),
            inputs.paths.home.to_string_lossy().into_owned(),
        ),
        (
            String::from("TMPDIR"),
            inputs.paths.tmp.to_string_lossy().into_owned(),
        ),
        (String::from("LANG"), locale.to_owned()),
        (String::from("LC_ALL"), locale.to_owned()),
        (String::from("TZ"), timezone.to_owned()),
    ];
    for (key, value) in canonical {
        env.insert(key, value);
    }
    if !env.contains_key("PATH") {
        let inherited = std::env::var("PATH")
            .unwrap_or_else(|_| String::from("/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"));
        env.insert(String::from("PATH"), inherited);
    }
    env
}
