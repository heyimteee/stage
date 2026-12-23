use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use stage_core::error::{ErrorCode, Phase, StageError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSpec {
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub kill_grace_ms: u64,
    pub stdout_path: PathBuf,
    pub stderr_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessResult {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u64,
}

pub trait ProcessSupervisor: Send + Sync {
    fn run(
        &self,
        spec: &ProcessSpec,
        cancel: &dyn Fn() -> bool,
    ) -> Result<ProcessResult, StageError>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LocalSupervisor;

impl LocalSupervisor {
    pub fn new() -> Self {
        Self
    }
}

fn command_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostCommandFailed, Phase::Execute, message)
}

fn prepare_output(path: &PathBuf) -> Result<File, StageError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| command_error(format!("create process log directory: {error}")))?;
    }
    File::create(path).map_err(|error| command_error(format!("create process log file: {error}")))
}

fn send_group_signal(pid: u32, signal: &str) {
    let _ = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg("--")
        .arg(format!("-{pid}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn terminate_group(child: &mut Child, grace_ms: u64) -> Result<ExitStatus, StageError> {
    let pid = child.id();
    send_group_signal(pid, "TERM");
    let grace = Duration::from_millis(grace_ms);
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(error) => return Err(command_error(format!("wait for process: {error}"))),
        }
        if start.elapsed() >= grace {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    send_group_signal(pid, "KILL");
    let kill_start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(error) => return Err(command_error(format!("wait for killed process: {error}"))),
        }
        if kill_start.elapsed() >= Duration::from_secs(3) {
            let _ = child.kill();
            return child
                .wait()
                .map_err(|error| command_error(format!("reap killed process: {error}")));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(unix)]
fn status_parts(status: &ExitStatus) -> (Option<i32>, Option<i32>) {
    use std::os::unix::process::ExitStatusExt;
    (status.code(), status.signal())
}

#[cfg(not(unix))]
fn status_parts(status: &ExitStatus) -> (Option<i32>, Option<i32>) {
    (status.code(), None)
}

impl ProcessSupervisor for LocalSupervisor {
    fn run(
        &self,
        spec: &ProcessSpec,
        cancel: &dyn Fn() -> bool,
    ) -> Result<ProcessResult, StageError> {
        let Some((program, args)) = spec.argv.split_first() else {
            return Err(command_error("process argv must not be empty"));
        };
        let stdout = prepare_output(&spec.stdout_path)?;
        let stderr = prepare_output(&spec.stderr_path)?;
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .env_clear();
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        if let Some(cwd) = &spec.cwd {
            command.current_dir(cwd);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let started = Instant::now();
        let mut child = command
            .spawn()
            .map_err(|error| command_error(format!("spawn process '{program}': {error}")))?;
        let timeout = Duration::from_millis(spec.timeout_ms);
        let mut timed_out = false;
        let mut cancelled = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => return Err(command_error(format!("wait for process: {error}"))),
            }
            if cancel() {
                cancelled = true;
                break terminate_group(&mut child, spec.kill_grace_ms)?;
            }
            if started.elapsed() >= timeout {
                timed_out = true;
                break terminate_group(&mut child, spec.kill_grace_ms)?;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let (exit_code, signal) = status_parts(&status);
        Ok(ProcessResult {
            exit_code,
            signal,
            timed_out,
            cancelled,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }
}
