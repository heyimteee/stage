use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_engine::platform::{
    CaptureRequest, CapturedBytes, Clock, InputDelivery, InputRequest, OpContext, SessionBinding,
    ViewerBinding, ViewerDriver,
};
use stage_engine::roots::{safe_component, EngineRoots};
use stage_viewerd::{ViewerClient, ViewerStateFile};

use crate::backend::MacHostConfig;
use crate::process::ProcessRunner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewerReceipt {
    pub generation: u64,
    pub transport_ok: bool,
    pub capture_ok: bool,
    pub input_ok: bool,
    pub observed_at_unix: u64,
}

#[derive(Debug, Default)]
struct ReceiptState {
    stage: String,
    generation: Option<u64>,
    transport_ok: bool,
    capture_ok: bool,
    input_ok: bool,
    observed_at_unix: u64,
}

/// Authenticated viewer receipts proven over the peer-verified control socket. Capabilities
/// transition from unprobed only when these receipts exist for the current viewer generation.
#[derive(Debug, Default)]
pub struct ViewerReceipts {
    inner: Mutex<ReceiptState>,
}

impl ViewerReceipts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        *guard = ReceiptState::default();
    }

    fn entry<'a>(
        &self,
        guard: &'a mut ReceiptState,
        stage: &str,
        generation: u64,
    ) -> &'a mut ReceiptState {
        if guard.stage != stage || guard.generation != Some(generation) {
            *guard = ReceiptState {
                stage: stage.to_owned(),
                generation: Some(generation),
                ..ReceiptState::default()
            };
        }
        guard
    }

    fn record_transport(&self, stage: &str, generation: u64, now_unix: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let entry = self.entry(&mut guard, stage, generation);
        entry.transport_ok = true;
        entry.observed_at_unix = now_unix;
    }

    fn record_capture(&self, stage: &str, generation: u64, now_unix: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let entry = self.entry(&mut guard, stage, generation);
        entry.capture_ok = true;
        entry.observed_at_unix = now_unix;
    }

    fn record_input(&self, stage: &str, generation: u64, now_unix: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let entry = self.entry(&mut guard, stage, generation);
        entry.input_ok = true;
        entry.observed_at_unix = now_unix;
    }

    pub fn snapshot(&self) -> Option<ViewerReceipt> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let generation = guard.generation?;
        Some(ViewerReceipt {
            generation,
            transport_ok: guard.transport_ok,
            capture_ok: guard.capture_ok,
            input_ok: guard.input_ok,
            observed_at_unix: guard.observed_at_unix,
        })
    }

    /// Dispatch is allowed only with an authenticated transport/capture receipt for the current
    /// viewer generation; input capabilities themselves transition only after a delivered input.
    pub fn dispatch_ready(&self, stage: &str, generation: u64) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.stage == stage
            && guard.generation == Some(generation)
            && (guard.transport_ok || guard.capture_ok)
    }

    pub fn input_ready(&self, stage: &str, generation: u64) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.stage == stage && guard.generation == Some(generation) && guard.input_ok
    }

    pub fn capture_ready(&self, stage: &str, generation: u64) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.stage == stage && guard.generation == Some(generation) && guard.capture_ok
    }
}

/// One bounded clock-driven wait helper for viewer lifecycle polling; no bare wall-clock sleeps.
fn wait_bounded<T>(
    clock: &dyn Clock,
    timeout_ms: u64,
    mut attempt: impl FnMut() -> Result<Option<T>, StageError>,
) -> Result<Option<T>, StageError> {
    let deadline = clock.now_unix_ms().saturating_add(timeout_ms);
    loop {
        if let Some(value) = attempt()? {
            return Ok(Some(value));
        }
        let now = clock.now_unix_ms();
        if now >= deadline {
            return Ok(None);
        }
        clock.sleep_ms(deadline.saturating_sub(now).clamp(1, 25));
    }
}

/// Handle to a spawned viewer process; lets the driver reap or kill only its own child.
pub trait ViewerChild: Send {
    fn pid(&self) -> u32;
    fn try_wait(&mut self) -> Option<Option<i32>>;
    fn kill(&mut self);
}

/// Process spawn seam for `stage-viewerd`.
pub trait ViewerSpawner: Send + Sync {
    fn spawn(&self, argv: &[String]) -> Result<Box<dyn ViewerChild>, StageError>;
}

struct SystemViewerChild {
    child: Child,
}

impl ViewerChild for SystemViewerChild {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Option<Option<i32>> {
        self.child
            .try_wait()
            .ok()
            .map(|status| status.map(|status| status.code().unwrap_or(-1)))
    }

    fn kill(&mut self) {
        stage_core::error::best_effort(self.child.kill(), "viewer.kill_child");
        if let Err(error) = self.child.wait() {
            eprintln!("stage-viewerd: reaping killed child failed: {error}");
        }
    }
}

pub struct SystemViewerSpawner;

impl ViewerSpawner for SystemViewerSpawner {
    fn spawn(&self, argv: &[String]) -> Result<Box<dyn ViewerChild>, StageError> {
        let Some(program) = argv.first() else {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Viewer,
                "stage-viewerd argv is empty",
            ));
        };
        let child = Command::new(program)
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| {
                StageError::new(
                    ErrorCode::HostCommandFailed,
                    Phase::Viewer,
                    format!("spawn stage-viewerd {program}: {error}"),
                )
            })?;
        Ok(Box::new(SystemViewerChild { child }))
    }
}

fn viewer_error(code: ErrorCode, phase: Phase, message: impl Into<String>) -> StageError {
    StageError::new(code, phase, message)
}

/// Persistent viewer driver backed by a `stage-viewerd` child process and its private control
/// socket. Daemon restarts can re-attach to the same viewer generation within the grace window.
pub struct MacViewerDriver {
    config: Arc<MacHostConfig>,
    roots: EngineRoots,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn ProcessRunner>,
    spawner: Arc<dyn ViewerSpawner>,
    backing_scale: u32,
    children: Mutex<Vec<Box<dyn ViewerChild>>>,
    receipts: Arc<ViewerReceipts>,
}

impl MacViewerDriver {
    pub fn new(
        config: Arc<MacHostConfig>,
        roots: EngineRoots,
        clock: Arc<dyn Clock>,
        runner: Arc<dyn ProcessRunner>,
        spawner: Arc<dyn ViewerSpawner>,
        backing_scale: u32,
    ) -> Self {
        Self {
            config,
            roots,
            clock,
            runner,
            spawner,
            backing_scale: backing_scale.max(1),
            children: Mutex::new(Vec::new()),
            receipts: Arc::new(ViewerReceipts::new()),
        }
    }

    pub fn receipts(&self) -> Arc<ViewerReceipts> {
        self.receipts.clone()
    }

    fn process_alive(&self, pid: u32) -> Result<bool, StageError> {
        let argv = vec![
            String::from("/bin/kill"),
            String::from("-0"),
            pid.to_string(),
        ];
        let output = self.runner.run(&argv, 5_000)?;
        Ok(output.success)
    }

    fn remove_artifact(&self, path: &Path, what: &str) -> Result<(), StageError> {
        stage_platform::store::remove_file_if_exists(path).map_err(|error| {
            viewer_error(
                ErrorCode::CleanupViewerDisconnectFailed,
                Phase::Cleanup,
                format!("remove viewer {what} {}: {}", path.display(), error.message),
            )
        })
    }

    fn orphan_viewer_pids(&self, ctx: &OpContext) -> Result<Vec<u32>, StageError> {
        let socket = self.socket_path(&ctx.stage)?;
        let argv = vec![
            String::from("/bin/ps"),
            String::from("-axo"),
            String::from("uid=,pid=,args="),
        ];
        let output = self.runner.run(&argv, 5_000)?;
        if !output.success {
            return Err(viewer_error(
                ErrorCode::HostCommandFailed,
                Phase::Cleanup,
                "viewer process probe failed while verifying absence",
            ));
        }
        let expected_socket = socket.to_string_lossy().into_owned();
        let processes = crate::probe::parse_ps_processes(&output.stdout).map_err(|error| {
            viewer_error(
                ErrorCode::HostCommandFailed,
                Phase::Cleanup,
                format!("parse viewer process probe output: {}", error.message),
            )
        })?;
        let mut orphans = Vec::new();
        for process in processes {
            let args = process.args;
            if !args.contains("stage-viewerd") {
                continue;
            }
            let stage_match = args
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|pair| pair == ["--stage", ctx.stage.as_str()]);
            let socket_match = args.contains(&expected_socket);
            if stage_match && socket_match && process.pid != std::process::id() {
                orphans.push(process.pid);
            }
        }
        orphans.sort_unstable();
        orphans.dedup();
        Ok(orphans)
    }

    fn verify_artifacts_absent(&self, socket: &Path, metadata: &Path) -> Result<(), StageError> {
        for (path, what) in [(socket, "socket"), (metadata, "metadata")] {
            match std::fs::symlink_metadata(path) {
                Ok(_) => {
                    return Err(viewer_error(
                        ErrorCode::CleanupViewerDisconnectFailed,
                        Phase::Cleanup,
                        format!("viewer {what} {} is still present", path.display()),
                    ))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(viewer_error(
                        ErrorCode::CleanupViewerDisconnectFailed,
                        Phase::Cleanup,
                        format!("stat viewer {what} {}: {error}", path.display()),
                    ))
                }
            }
        }
        Ok(())
    }

    pub fn socket_path(&self, stage: &str) -> Result<PathBuf, StageError> {
        if !safe_component(stage) {
            return Err(viewer_error(
                ErrorCode::ConfigUsageInvalid,
                Phase::Viewer,
                format!("invalid stage name '{stage}'"),
            ));
        }
        Ok(self
            .roots
            .runtime_root
            .join("viewers")
            .join(format!("{stage}.sock")))
    }

    pub fn metadata_path(&self, stage: &str) -> Result<PathBuf, StageError> {
        if !safe_component(stage) {
            return Err(viewer_error(
                ErrorCode::ConfigUsageInvalid,
                Phase::Viewer,
                format!("invalid stage name '{stage}'"),
            ));
        }
        Ok(self
            .roots
            .state_root
            .join("viewers")
            .join(format!("{stage}.json")))
    }

    pub fn client(&self, stage: &str) -> Result<ViewerClient, StageError> {
        let socket = self.socket_path(stage)?;
        Ok(ViewerClient::new(socket).with_timeout_ms(self.config.viewer_timeout_ms.max(1_000)))
    }

    fn next_generation(&self, stage: &str) -> Result<u64, StageError> {
        let path = self.metadata_path(stage)?;
        if !path.exists() {
            return Ok(1);
        }
        let state = ViewerStateFile::load(&path)?;
        state.status.generation.checked_add(1).ok_or_else(|| {
            viewer_error(
                ErrorCode::HarnessInvariantViolation,
                Phase::Viewer,
                "viewer generation overflow",
            )
        })
    }

    fn taint_error(code: ErrorCode, stage: &str, tainted: Option<&str>) -> StageError {
        let code = if code == ErrorCode::ViewerDropped {
            ErrorCode::ViewerDropped
        } else {
            ErrorCode::ViewerCaptureBroken
        };
        let mut error = viewer_error(
            code,
            Phase::Viewer,
            format!(
                "viewer for stage '{stage}' is tainted ({}); reset the session",
                tainted.unwrap_or("viewer fault")
            ),
        );
        error.details = serde_json::json!({"stage": stage, "tainted": tainted});
        error
    }

    fn binding_from_status(status: &stage_viewerd::ViewerStatus) -> ViewerBinding {
        ViewerBinding {
            generation: status.generation,
            owner_pid: status.owner_pid,
            connected_since: status.connected_since,
        }
    }

    fn existing_viewer(
        &self,
        ctx: &OpContext,
    ) -> Result<Option<(ViewerBinding, ViewerClient)>, StageError> {
        let client = self.client(&ctx.stage)?;
        let socket = self.socket_path(&ctx.stage)?;
        if !socket.exists() {
            return Ok(None);
        }
        match client.status() {
            Ok(status) => {
                if status.stage != ctx.stage {
                    return Err(viewer_error(
                        ErrorCode::DaemonStateStale,
                        Phase::Viewer,
                        format!(
                            "viewer socket for stage '{}' reports stage '{}'",
                            ctx.stage, status.stage
                        ),
                    ));
                }
                if let Some(tainted) = status.tainted.as_deref() {
                    self.receipts.clear();
                    let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                        ErrorCode::ViewerDropped
                    } else {
                        ErrorCode::ViewerCaptureBroken
                    };
                    return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
                }
                if !status.connected {
                    self.receipts.clear();
                    return Err(Self::taint_error(
                        ErrorCode::ViewerDropped,
                        &ctx.stage,
                        None,
                    ));
                }
                self.receipts.record_transport(
                    &ctx.stage,
                    status.generation,
                    self.clock.now_unix(),
                );
                Ok(Some((Self::binding_from_status(&status), client)))
            }
            Err(_error) if !socket.exists() => Ok(None),
            Err(error) => {
                self.receipts.clear();
                Err(error)
            }
        }
    }

    /// Ensure a persistent viewer is running for this stage (used during login and start).
    pub fn ensure_running(
        &self,
        ctx: &OpContext,
    ) -> Result<(ViewerBinding, ViewerClient), StageError> {
        if let Some(existing) = self.existing_viewer(ctx)? {
            return Ok(existing);
        }
        self.receipts.clear();
        let generation = self.next_generation(&ctx.stage)?;
        let socket = self.socket_path(&ctx.stage)?;
        let metadata = self.metadata_path(&ctx.stage)?;
        let argv: Vec<String> = vec![
            self.config.viewerd_bin.to_string_lossy().into_owned(),
            String::from("--socket"),
            socket.to_string_lossy().into_owned(),
            String::from("--state"),
            metadata.to_string_lossy().into_owned(),
            String::from("--generation"),
            generation.to_string(),
            String::from("--stage"),
            ctx.stage.clone(),
            String::from("--rfb-host"),
            self.config.rfb_host.clone(),
            String::from("--rfb-port"),
            self.config.rfb_port.to_string(),
            String::from("--user"),
            self.config.account.clone(),
            String::from("--password-file"),
            self.config.password_file.to_string_lossy().into_owned(),
            String::from("--capture-timeout-ms"),
            self.config.viewer_capture_timeout_ms.to_string(),
            String::from("--backing-scale"),
            self.backing_scale.to_string(),
        ];
        let mut child = self.spawner.spawn(&argv)?;
        let child_pid = child.pid();
        let client = self.client(&ctx.stage)?;
        let mut last_error: Option<StageError> = None;
        let started = wait_bounded(&*self.clock, self.config.viewer_start_timeout_ms, || {
            match client.status() {
                Ok(status) if status.generation == generation && status.connected => {
                    if let Some(tainted) = status.tainted.as_deref() {
                        let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                            ErrorCode::ViewerDropped
                        } else {
                            ErrorCode::ViewerCaptureBroken
                        };
                        return Ok(Some(Err(Self::taint_error(
                            code,
                            &ctx.stage,
                            Some(tainted),
                        ))));
                    }
                    return Ok(Some(Ok(Self::binding_from_status(&status))));
                }
                Ok(status) => {
                    last_error = Some(viewer_error(
                        ErrorCode::ViewerDisconnected,
                        Phase::Viewer,
                        format!(
                            "viewer pid {child_pid} not ready (generation {}, connected={})",
                            status.generation, status.connected
                        ),
                    ));
                }
                Err(error) if error.code == ErrorCode::ViewerCaptureBroken => {
                    return Ok(Some(Err(error)));
                }
                Err(error) => {
                    last_error = Some(error);
                }
            }
            if let Some(code) = child.try_wait().and_then(|status| status) {
                return Ok(Some(Err(viewer_error(
                    ErrorCode::ViewerDropped,
                    Phase::Viewer,
                    format!("stage-viewerd exited with {code} before readiness"),
                ))));
            }
            Ok(None)
        })?;
        let started = match started {
            Some(result) => result,
            None => Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                None,
            )),
        };
        match started {
            Ok(binding) => {
                self.receipts.record_transport(
                    &ctx.stage,
                    binding.generation,
                    self.clock.now_unix(),
                );
                self.children
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(child);
                Ok((binding, client))
            }
            Err(error) => {
                child.kill();
                self.receipts.clear();
                let mut cleanup_errors = Vec::new();
                for (path, what) in [(&socket, "socket"), (&metadata, "metadata")] {
                    if let Err(cleanup) = self.remove_artifact(path, what) {
                        cleanup_errors.push(cleanup.message.clone());
                    }
                }
                if cleanup_errors.is_empty() {
                    if let Err(cleanup) = self.verify_artifacts_absent(&socket, &metadata) {
                        cleanup_errors.push(cleanup.message.clone());
                    }
                }
                let mut details = serde_json::json!({
                    "last_probe_error": last_error.as_ref().map(|item| item.code.as_str()),
                    "last_probe_message": last_error.as_ref().map(|item| item.message.clone()),
                });
                if !cleanup_errors.is_empty() {
                    details["cleanup_errors"] = serde_json::json!(cleanup_errors);
                }
                let mut combined = error;
                combined.details = details;
                Err(combined)
            }
        }
    }

    fn reap_children(&self) {
        let mut children = self
            .children
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut alive = Vec::new();
        for mut child in children.drain(..) {
            if child.try_wait().is_none() {
                alive.push(child);
            }
        }
        *children = alive;
    }

    pub fn kill_spawned_children(&self) {
        let mut children = self
            .children
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for mut child in children.drain(..) {
            if child.try_wait().is_none() {
                child.kill();
            }
        }
    }
}

impl ViewerDriver for MacViewerDriver {
    fn start(
        &self,
        ctx: &OpContext,
        session: &SessionBinding,
    ) -> Result<ViewerBinding, StageError> {
        let (binding, client) = self.ensure_running(ctx)?;
        let status = client.status()?;
        if status.login_epoch != Some(session.login_epoch) {
            client.set_session(session.login_epoch)?;
        }
        Ok(binding)
    }

    fn verify_ready(&self, ctx: &OpContext, viewer: &ViewerBinding) -> Result<(), StageError> {
        let client = self.client(&ctx.stage)?;
        let status = client.status()?;
        if status.generation != viewer.generation {
            self.receipts.clear();
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                Some("viewer generation changed"),
            ));
        }
        if let Some(tainted) = status.tainted.as_deref() {
            self.receipts.clear();
            let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                ErrorCode::ViewerDropped
            } else {
                ErrorCode::ViewerCaptureBroken
            };
            return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
        }
        if !status.connected {
            self.receipts.clear();
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                None,
            ));
        }
        let capture = match client.capture("readiness", 1) {
            Ok(capture) => capture,
            Err(error) => {
                if matches!(
                    error.code,
                    ErrorCode::ViewerDropped | ErrorCode::ViewerCaptureBroken
                ) {
                    self.receipts.clear();
                }
                return Err(error);
            }
        };
        if capture.bytes.is_empty() {
            self.receipts.clear();
            return Err(Self::taint_error(
                ErrorCode::ViewerCaptureBroken,
                &ctx.stage,
                Some("empty readiness capture"),
            ));
        }
        let now = self.clock.now_unix();
        self.receipts
            .record_transport(&ctx.stage, viewer.generation, now);
        self.receipts
            .record_capture(&ctx.stage, viewer.generation, now);
        Ok(())
    }

    fn reattach(
        &self,
        ctx: &OpContext,
        viewer: &ViewerBinding,
        grace_ms: u64,
    ) -> Result<bool, StageError> {
        let client = self.client(&ctx.stage)?;
        let ready = wait_bounded(&*self.clock, grace_ms, || {
            match client.status() {
                Ok(status) => {
                    if status.generation != viewer.generation {
                        self.receipts.clear();
                        return Err(Self::taint_error(
                            ErrorCode::ViewerDropped,
                            &ctx.stage,
                            Some("viewer generation changed"),
                        ));
                    }
                    if let Some(tainted) = status.tainted.as_deref() {
                        self.receipts.clear();
                        let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                            ErrorCode::ViewerDropped
                        } else {
                            ErrorCode::ViewerCaptureBroken
                        };
                        return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
                    }
                    if status.connected {
                        match client.capture("reattach", 1) {
                            Ok(capture) if !capture.bytes.is_empty() => {
                                let now = self.clock.now_unix();
                                self.receipts
                                    .record_transport(&ctx.stage, viewer.generation, now);
                                self.receipts
                                    .record_capture(&ctx.stage, viewer.generation, now);
                                return Ok(Some(true));
                            }
                            Ok(_) => {
                                self.receipts.clear();
                                return Err(Self::taint_error(
                                    ErrorCode::ViewerCaptureBroken,
                                    &ctx.stage,
                                    Some("empty reattach capture"),
                                ));
                            }
                            Err(error)
                                if matches!(
                                    error.code,
                                    ErrorCode::ViewerDropped | ErrorCode::ViewerCaptureBroken
                                ) =>
                            {
                                self.receipts.clear();
                                return Err(error);
                            }
                            Err(_) => {}
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.code,
                        ErrorCode::ViewerDropped | ErrorCode::ViewerCaptureBroken
                    ) =>
                {
                    if error.code == ErrorCode::ViewerCaptureBroken {
                        self.receipts.clear();
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
            Ok(None)
        })?;
        match ready {
            Some(true) => Ok(true),
            _ => {
                self.receipts.clear();
                Err(Self::taint_error(
                    ErrorCode::ViewerDropped,
                    &ctx.stage,
                    Some("reattach grace expired"),
                ))
            }
        }
    }

    fn capture(
        &self,
        ctx: &OpContext,
        viewer: &ViewerBinding,
        request: &CaptureRequest,
    ) -> Result<CapturedBytes, StageError> {
        let client = self.client(&ctx.stage)?;
        let status = client.status()?;
        if status.generation != viewer.generation {
            self.receipts.clear();
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                Some("viewer generation changed"),
            ));
        }
        if let Some(tainted) = status.tainted.as_deref() {
            self.receipts.clear();
            let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                ErrorCode::ViewerDropped
            } else {
                ErrorCode::ViewerCaptureBroken
            };
            return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
        }
        if !status.connected {
            self.receipts.clear();
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                None,
            ));
        }
        let capture = match client.capture(&request.selector, 1) {
            Ok(capture) => capture,
            Err(error) => {
                if matches!(
                    error.code,
                    ErrorCode::ViewerDropped | ErrorCode::ViewerCaptureBroken
                ) {
                    self.receipts.clear();
                }
                return Err(error);
            }
        };
        if capture.bytes.is_empty() {
            self.receipts.clear();
            return Err(Self::taint_error(
                ErrorCode::ViewerCaptureBroken,
                &ctx.stage,
                Some("empty capture"),
            ));
        }
        self.receipts
            .record_capture(&ctx.stage, viewer.generation, self.clock.now_unix());
        Ok(CapturedBytes {
            media_type: capture.media_type,
            extension: capture.extension,
            bytes: capture.bytes,
        })
    }

    fn input(
        &self,
        ctx: &OpContext,
        viewer: &ViewerBinding,
        request: &InputRequest,
    ) -> Result<InputDelivery, StageError> {
        let client = self.client(&ctx.stage)?;
        let status = client.status()?;
        if status.generation != viewer.generation {
            self.receipts.clear();
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                Some("viewer generation changed"),
            ));
        }
        if let Some(tainted) = status.tainted.as_deref() {
            self.receipts.clear();
            let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                ErrorCode::ViewerDropped
            } else {
                ErrorCode::ViewerCaptureBroken
            };
            return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
        }
        if !status.connected {
            self.receipts.clear();
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                None,
            ));
        }
        if !self.receipts.dispatch_ready(&ctx.stage, viewer.generation) {
            return Err(viewer_error(
                ErrorCode::ViewerInputNotLive,
                Phase::Execute,
                "viewer input requires an authenticated connected viewer receipt",
            ));
        }
        let delivery = match client.input(&request.operation, &request.action) {
            Ok(delivery) => delivery,
            Err(error) => {
                if matches!(
                    error.code,
                    ErrorCode::ViewerDropped | ErrorCode::ViewerCaptureBroken
                ) {
                    self.receipts.clear();
                }
                return Err(error);
            }
        };
        self.receipts
            .record_input(&ctx.stage, viewer.generation, self.clock.now_unix());
        Ok(InputDelivery {
            operation: request.operation.clone(),
            action: request.action.clone(),
            mechanism: delivery.mechanism,
            observation_source: delivery.observation_source,
            events: delivery.events,
        })
    }

    fn stop(&self, ctx: &OpContext, _viewer: &ViewerBinding) -> Result<(), StageError> {
        let socket = self.socket_path(&ctx.stage)?;
        let metadata = self.metadata_path(&ctx.stage)?;
        self.receipts.clear();
        let owner_pid = match stage_viewerd::ViewerStateFile::load(&metadata) {
            Ok(state) => Some(state.status.owner_pid),
            Err(_) => None,
        };
        if socket.exists() {
            let client = self.client(&ctx.stage)?;
            match client.shutdown() {
                Ok(()) => {}
                Err(error) if error.code == ErrorCode::ViewerDropped => {}
                Err(error) => {
                    return Err(viewer_error(
                        ErrorCode::CleanupViewerDisconnectFailed,
                        Phase::Cleanup,
                        format!(
                            "viewer shutdown failed for stage '{}': {}",
                            ctx.stage, error.message
                        ),
                    ))
                }
            }
            let gone = wait_bounded(&*self.clock, self.config.viewer_start_timeout_ms, || {
                Ok(if socket.exists() { None } else { Some(()) })
            })?;
            if gone.is_none() {
                return Err(viewer_error(
                    ErrorCode::CleanupViewerDisconnectFailed,
                    Phase::Cleanup,
                    format!("viewer socket {} remained after shutdown", socket.display()),
                ));
            }
        }
        let drained = wait_bounded(&*self.clock, self.config.viewer_start_timeout_ms, || {
            self.reap_children();
            let alive = self
                .children
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len();
            Ok(if alive == 0 { Some(()) } else { None })
        })?;
        if drained.is_none() {
            self.kill_spawned_children();
            self.reap_children();
            let alive = self
                .children
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len();
            if alive != 0 {
                return Err(viewer_error(
                    ErrorCode::CleanupViewerDisconnectFailed,
                    Phase::Cleanup,
                    format!("{alive} spawned viewer process(es) remained after stop"),
                ));
            }
        }
        if let Some(pid) = owner_pid.filter(|pid| *pid != std::process::id()) {
            let gone = wait_bounded(&*self.clock, self.config.viewer_start_timeout_ms, || {
                Ok(if self.process_alive(pid)? {
                    None
                } else {
                    Some(())
                })
            })?;
            if gone.is_none() {
                return Err(viewer_error(
                    ErrorCode::CleanupViewerDisconnectFailed,
                    Phase::Cleanup,
                    format!("viewer process {pid} remained after stop"),
                ));
            }
        }
        self.remove_artifact(&socket, "socket")?;
        self.remove_artifact(&metadata, "metadata")?;
        self.verify_artifacts_absent(&socket, &metadata)?;
        let orphans = self.orphan_viewer_pids(ctx)?;
        if !orphans.is_empty() {
            return Err(viewer_error(
                ErrorCode::CleanupViewerDisconnectFailed,
                Phase::Cleanup,
                format!("orphan viewer process(es) still present: {orphans:?}"),
            ));
        }
        Ok(())
    }

    fn verify_absent(&self, ctx: &OpContext) -> Result<bool, StageError> {
        let socket = self.socket_path(&ctx.stage)?;
        let metadata = self.metadata_path(&ctx.stage)?;
        self.reap_children();
        let alive = self
            .children
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        if alive != 0 {
            return Ok(false);
        }
        for path in [&socket, &metadata] {
            match std::fs::symlink_metadata(path) {
                Ok(_) => return Ok(false),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(viewer_error(
                        ErrorCode::HostIoError,
                        Phase::Cleanup,
                        format!("stat viewer artifact {}: {error}", path.display()),
                    ))
                }
            }
        }
        if !self.orphan_viewer_pids(ctx)?.is_empty() {
            return Ok(false);
        }
        Ok(true)
    }
}
