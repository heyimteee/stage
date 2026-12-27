use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::Arc;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_engine::platform::Clock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn succeed(stdout: impl Into<String>) -> Self {
        Self {
            success: true,
            exit_code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn fail(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            success: false,
            exit_code: Some(exit_code),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

/// Shell-free process invocation seam with an explicit bounded timeout.
pub trait ProcessRunner: Send + Sync {
    fn run(&self, argv: &[String], timeout_ms: u64) -> Result<CommandOutput, StageError>;
}

pub struct SystemProcessRunner {
    clock: Arc<dyn Clock>,
}

impl SystemProcessRunner {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self { clock }
    }
}

fn command_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostCommandFailed, Phase::Execute, message)
}

impl SystemProcessRunner {
    /// Run one shell-free argv after dropping the child to `uid:gid` before exec. Used for
    /// helper actions touching stage-owned trees. Note: `CommandExt::gid`/`uid` does not call
    /// `setgroups`; callers must not assume supplemental groups are cleared.
    pub fn run_as_uid(
        &self,
        argv: &[String],
        timeout_ms: u64,
        uid: u32,
        gid: u32,
    ) -> Result<CommandOutput, StageError> {
        self.run_with_identity(argv, timeout_ms, Some((uid, gid)))
    }

    fn run_with_identity(
        &self,
        argv: &[String],
        timeout_ms: u64,
        identity: Option<(u32, u32)>,
    ) -> Result<CommandOutput, StageError> {
        use std::os::unix::process::CommandExt;
        let Some(program) = argv.first() else {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Execute,
                "empty process argv",
            ));
        };
        let mut command = Command::new(program);
        command
            .args(&argv[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some((uid, gid)) = identity {
            command.gid(gid).uid(uid);
        }
        let mut child = command
            .spawn()
            .map_err(|error| command_error(format!("spawn {program}: {error}")))?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let stdout_reader = std::thread::spawn(move || read_pipe(stdout));
        let stderr_reader = std::thread::spawn(move || read_pipe(stderr));
        let start_ms = self.clock.now_unix_ms();
        let deadline = start_ms.saturating_add(timeout_ms.max(1));
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if self.clock.now_unix_ms() >= deadline {
                        timed_out = true;
                        stage_core::error::best_effort(child.kill(), "macos.runner.kill_timeout");
                        break child.wait().ok();
                    }
                    self.clock.sleep_ms(5);
                }
                Err(error) => {
                    stage_core::error::best_effort(child.kill(), "macos.runner.kill_error");
                    return Err(command_error(format!("wait {program}: {error}")));
                }
            }
        };
        let stdout_text = stdout_reader
            .join()
            .map_err(|_| command_error(format!("stdout reader for {program} panicked")))?
            .map_err(|error| command_error(format!("read stdout for {program}: {error}")))?;
        let stderr_text = stderr_reader
            .join()
            .map_err(|_| command_error(format!("stderr reader for {program} panicked")))?
            .map_err(|error| command_error(format!("read stderr for {program}: {error}")))?;
        if timed_out {
            let mut error = StageError::new(
                ErrorCode::TimeoutOperation,
                Phase::Execute,
                format!("command timed out after {timeout_ms} ms: {program}"),
            );
            error.details = serde_json::json!({
                "timeout_ms": timeout_ms,
                "program": program,
            });
            return Err(error);
        }
        let Some(status) = status else {
            return Err(command_error(format!("{program} exited without status")));
        };
        Ok(CommandOutput {
            success: status.success(),
            exit_code: status.code(),
            stdout: stdout_text,
            stderr: stderr_text,
        })
    }
}

impl ProcessRunner for SystemProcessRunner {
    fn run(&self, argv: &[String], timeout_ms: u64) -> Result<CommandOutput, StageError> {
        self.run_with_identity(argv, timeout_ms, None)
    }
}

fn read_pipe(pipe: Option<impl Read>) -> std::io::Result<String> {
    let Some(mut pipe) = pipe else {
        return Ok(String::new());
    };
    let mut bytes = Vec::new();
    pipe.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::SystemProcessRunner;
    use stage_engine::platform::SystemClock;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;

    #[test]
    fn run_as_uid_executes_child_as_requested_identity() {
        let runner = SystemProcessRunner::new(Arc::new(SystemClock));
        let metadata = std::fs::metadata(".").expect("cwd metadata");
        let uid = metadata.uid();
        let gid = metadata.gid();
        let output = runner
            .run_as_uid(
                &[String::from("/usr/bin/id"), String::from("-u")],
                5_000,
                uid,
                gid,
            )
            .expect("run id as current uid");
        assert!(output.success, "stderr: {}", output.stderr);
        assert_eq!(output.stdout.trim(), uid.to_string());
    }
}
