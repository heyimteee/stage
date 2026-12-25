use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use stage_core::durable::{self, DurableWriteClass};
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::lifecycle::{StageRuntime, STAGE_RUNTIME_SCHEMA_VERSION};

fn state_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Preflight, message)
}

fn fsync_parent_dir(parent: &Path) -> Result<(), StageError> {
    #[cfg(unix)]
    {
        let dir = fs::File::open(parent)
            .map_err(|error| state_error(format!("open state directory for sync: {error}")))?;
        dir.sync_all()
            .map_err(|error| state_error(format!("sync state directory: {error}")))?;
    }
    #[cfg(not(unix))]
    {
        let _path = parent;
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct RuntimeStore {
    path: PathBuf,
}

impl RuntimeStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self, stage: &str, now_unix: u64) -> Result<StageRuntime, StageError> {
        match fs::read_to_string(&self.path) {
            Ok(text) => {
                let runtime: StageRuntime = serde_json::from_str(&text).map_err(|error| {
                    StageError::new(
                        ErrorCode::DaemonStateStale,
                        Phase::Preflight,
                        format!(
                            "stage runtime state {} is corrupt: {error}",
                            self.path.display()
                        ),
                    )
                })?;
                if runtime.schema_version != STAGE_RUNTIME_SCHEMA_VERSION {
                    return Err(StageError::new(
                        ErrorCode::DaemonStateStale,
                        Phase::Preflight,
                        format!(
                            "unsupported runtime schema version {} in {}",
                            runtime.schema_version,
                            self.path.display()
                        ),
                    ));
                }
                if runtime.stage != stage {
                    return Err(StageError::new(
                        ErrorCode::DaemonStateStale,
                        Phase::Preflight,
                        format!(
                            "runtime state {} belongs to stage '{}', not '{}'",
                            self.path.display(),
                            runtime.stage,
                            stage
                        ),
                    ));
                }
                Ok(runtime)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(StageRuntime::new(stage, now_unix))
            }
            Err(error) => Err(state_error(format!(
                "read stage runtime state {}: {error}",
                self.path.display()
            ))),
        }
    }

    pub fn save(&self, runtime: &StageRuntime) -> Result<(), StageError> {
        durable::tag(
            "runtime.view.save",
            DurableWriteClass::DerivedView,
            self.save_inner(runtime),
        )
    }

    fn save_inner(&self, runtime: &StageRuntime) -> Result<(), StageError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        stage_platform::store::ensure_private_dir(parent)?;
        if let Some(grandparent) = parent.parent() {
            if grandparent.exists() {
                fsync_parent_dir(grandparent)?;
            }
        }
        let mut text = serde_json::to_string_pretty(runtime).map_err(|error| {
            state_error(format!(
                "serialize runtime state {}: {error}",
                self.path.display()
            ))
        })?;
        text.push('\n');
        let tmp = parent.join(format!(
            ".{}.tmp-{}-{}",
            self.path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| String::from("runtime")),
            std::process::id(),
            runtime.epoch
        ));
        {
            let mut options = fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp).map_err(|error| {
                state_error(format!(
                    "create runtime temp file for {}: {error}",
                    self.path.display()
                ))
            })?;
            file.write_all(text.as_bytes()).map_err(|error| {
                state_error(format!(
                    "write runtime state {}: {error}",
                    self.path.display()
                ))
            })?;
            file.sync_all().map_err(|error| {
                state_error(format!(
                    "sync runtime state {}: {error}",
                    self.path.display()
                ))
            })?;
        }
        if let Err(error) = fs::rename(&tmp, &self.path) {
            if let Err(cleanup_error) = fs::remove_file(&tmp) {
                if cleanup_error.kind() != std::io::ErrorKind::NotFound {
                    return Err(state_error(format!(
                        "replace runtime state {}: {error}; clean temp: {cleanup_error}",
                        self.path.display()
                    )));
                }
            }
            return Err(state_error(format!(
                "replace runtime state {}: {error}",
                self.path.display()
            )));
        }
        fsync_parent_dir(parent)?;
        durable::observe("runtime.view.save", DurableWriteClass::DerivedView).map_err(|error| {
            state_error(format!(
                "save runtime state {}: {error}",
                self.path.display()
            ))
        })?;
        Ok(())
    }
}

/// Functions in this module that own durable writes and emit exactly one observation per write.
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[&str] = &["save_inner"];
