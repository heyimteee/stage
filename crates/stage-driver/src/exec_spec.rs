//! `exec-spec` trampoline: validate an engine-written spec, then `execve` (contract §5.1).
//! No shell parses any byte of it; the kernel alone decides whether a `#!` line applies.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::unistd::{access, execve, setpgid, AccessFlags, Pid};
use serde::Deserialize;
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_platform::store;

use crate::hex;

pub const SPEC_SCHEMA_VERSION: u32 = 1;
const PID_FILE_MODE: u32 = 0o600;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecSpec {
    pub schema_version: u32,
    pub path: PathBuf,
    /// Each argv entry hex-encoded, so arbitrary bytes survive JSON.
    pub argv_hex: Vec<String>,
    pub cwd: PathBuf,
    pub workspace: PathBuf,
    pub env: BTreeMap<String, String>,
    pub pid_file: PathBuf,
}

fn refused(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::PolicyGuardRefused, Phase::Execute, message)
}

fn invalid(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::DriverInvalidArgument, Phase::Parse, message)
}

fn real_path(path: &Path, what: &str) -> Result<PathBuf, StageError> {
    std::fs::canonicalize(path).map_err(|error| {
        refused(format!(
            "{what} {} cannot be resolved: {error}",
            path.display()
        ))
    })
}

fn c_string(bytes: &[u8], what: &str) -> Result<CString, StageError> {
    CString::new(bytes).map_err(|_| invalid(format!("{what} contains a NUL byte")))
}

/// Validate the spec at `spec_path` and replace this process with the test. Only returns on error.
pub fn run(spec_path: &Path) -> StageError {
    match prepare_and_exec(spec_path) {
        Ok(never) => match never {},
        Err(error) => error,
    }
}

fn prepare_and_exec(spec_path: &Path) -> Result<std::convert::Infallible, StageError> {
    let bytes = std::fs::read(spec_path)
        .map_err(|error| invalid(format!("read exec spec {}: {error}", spec_path.display())))?;
    let spec: ExecSpec = serde_json::from_slice(&bytes)
        .map_err(|error| invalid(format!("exec spec is malformed: {error}")))?;
    if spec.schema_version != SPEC_SCHEMA_VERSION {
        return Err(invalid(format!(
            "exec spec schema {} is not supported",
            spec.schema_version
        )));
    }
    let workspace = real_path(&spec.workspace, "workspace")?;
    let program = real_path(&spec.path, "test path")?;
    if program == workspace || !program.starts_with(&workspace) {
        return Err(refused(format!(
            "test path {} resolves outside the workspace",
            spec.path.display()
        )));
    }
    let cwd = real_path(&spec.cwd, "working directory")?;
    if !cwd.starts_with(&workspace) {
        return Err(refused("working directory resolves outside the workspace"));
    }
    let metadata =
        std::fs::metadata(&program).map_err(|error| refused(format!("stat test file: {error}")))?;
    if !metadata.is_file() || access(&program, AccessFlags::X_OK).is_err() {
        return Err(refused("test path is not an executable regular file"));
    }
    let argv: Vec<CString> = spec
        .argv_hex
        .iter()
        .map(|entry| {
            let raw =
                hex::decode(entry).ok_or_else(|| invalid("argv entry is not lowercase hex"))?;
            c_string(&raw, "argv entry")
        })
        .collect::<Result<_, _>>()?;
    if argv.is_empty() {
        return Err(invalid("argv must contain at least argv[0]"));
    }
    let env: Vec<CString> = spec
        .env
        .iter()
        .map(|(key, value)| {
            if key.is_empty() || key.contains('=') {
                return Err(invalid(format!("environment key `{key}` is invalid")));
            }
            c_string(format!("{key}={value}").as_bytes(), "environment entry")
        })
        .collect::<Result<_, _>>()?;
    let program_c = c_string(program.as_os_str().as_bytes(), "test path")?;
    std::env::set_current_dir(&cwd)
        .map_err(|error| refused(format!("enter working directory: {error}")))?;
    setpgid(Pid::from_raw(0), Pid::from_raw(0)).map_err(|error| {
        StageError::new(
            ErrorCode::TestAdapterFailed,
            Phase::Execute,
            format!("create process group: {error}"),
        )
    })?;
    store::write_atomic_private(
        &spec.pid_file,
        format!("{}\n", std::process::id()).as_bytes(),
        PID_FILE_MODE,
    )?;
    let failure = match execve(&program_c, &argv, &env) {
        Err(errno) => errno,
        Ok(never) => match never {},
    };
    let reason = if failure == Errno::ENOEXEC {
        String::from("the test file is neither a binary nor starts with a #! line (ENOEXEC)")
    } else {
        format!("execve failed: {failure}")
    };
    Err(StageError::new(
        ErrorCode::TestAdapterFailed,
        Phase::Execute,
        reason,
    ))
}
