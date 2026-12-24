use std::path::PathBuf;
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
    spawner: Arc<dyn ViewerSpawner>,
    backing_scale: u32,
    children: Mutex<Vec<Box<dyn ViewerChild>>>,
}

impl MacViewerDriver {
    pub fn new(
        config: Arc<MacHostConfig>,
        roots: EngineRoots,
        clock: Arc<dyn Clock>,
        spawner: Arc<dyn ViewerSpawner>,
        backing_scale: u32,
    ) -> Self {
        Self {
            config,
            roots,
            clock,
            spawner,
            backing_scale: backing_scale.max(1),
            children: Mutex::new(Vec::new()),
        }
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
                    let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                        ErrorCode::ViewerDropped
                    } else {
                        ErrorCode::ViewerCaptureBroken
                    };
                    return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
                }
                if !status.connected {
                    return Err(Self::taint_error(
                        ErrorCode::ViewerDropped,
                        &ctx.stage,
                        None,
                    ));
                }
                Ok(Some((Self::binding_from_status(&status), client)))
            }
            Err(error) if error.code == ErrorCode::ViewerDropped => Ok(None),
            Err(error) => Err(error),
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
        let deadline = self
            .clock
            .now_unix_ms()
            .saturating_add(self.config.viewer_start_timeout_ms);
        let mut last_error: Option<StageError> = None;
        let started = loop {
            match client.status() {
                Ok(status) if status.generation == generation && status.connected => {
                    if let Some(tainted) = status.tainted.as_deref() {
                        let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                            ErrorCode::ViewerDropped
                        } else {
                            ErrorCode::ViewerCaptureBroken
                        };
                        break Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
                    }
                    break Ok(Self::binding_from_status(&status));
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
                    break Err(error);
                }
                Err(error) => {
                    last_error = Some(error);
                }
            }
            if let Some(code) = child.try_wait().flatten() {
                break Err(viewer_error(
                    ErrorCode::ViewerDropped,
                    Phase::Viewer,
                    format!("stage-viewerd exited with {code} before readiness"),
                ));
            }
            if self.clock.now_unix_ms() >= deadline {
                break Err(Self::taint_error(
                    ErrorCode::ViewerDropped,
                    &ctx.stage,
                    None,
                ));
            }
            self.clock.sleep_ms(50);
        };
        match started {
            Ok(binding) => {
                self.children
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(child);
                Ok((binding, client))
            }
            Err(error) => {
                child.kill();
                let cleanup = stage_platform::store::remove_file_if_exists(&socket);
                let mut combined = error;
                let mut details = serde_json::json!({
                    "last_probe_error": last_error.as_ref().map(|item| item.code.as_str()),
                    "last_probe_message": last_error.as_ref().map(|item| item.message.clone()),
                });
                if let Err(cleanup_error) = cleanup {
                    details["cleanup_error"] = serde_json::json!({
                        "code": cleanup_error.code.as_str(),
                        "message": cleanup_error.message,
                    });
                }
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
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                Some("viewer generation changed"),
            ));
        }
        if let Some(tainted) = status.tainted.as_deref() {
            let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                ErrorCode::ViewerDropped
            } else {
                ErrorCode::ViewerCaptureBroken
            };
            return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
        }
        if !status.connected {
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                None,
            ));
        }
        let capture = client.capture("readiness", 1)?;
        if capture.bytes.is_empty() {
            return Err(Self::taint_error(
                ErrorCode::ViewerCaptureBroken,
                &ctx.stage,
                Some("empty readiness capture"),
            ));
        }
        Ok(())
    }

    fn reattach(
        &self,
        ctx: &OpContext,
        viewer: &ViewerBinding,
        grace_ms: u64,
    ) -> Result<bool, StageError> {
        let client = self.client(&ctx.stage)?;
        let deadline = self.clock.now_unix_ms().saturating_add(grace_ms);
        loop {
            match client.status() {
                Ok(status) => {
                    if status.generation != viewer.generation {
                        return Err(Self::taint_error(
                            ErrorCode::ViewerDropped,
                            &ctx.stage,
                            Some("viewer generation changed"),
                        ));
                    }
                    if let Some(tainted) = status.tainted.as_deref() {
                        let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                            ErrorCode::ViewerDropped
                        } else {
                            ErrorCode::ViewerCaptureBroken
                        };
                        return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
                    }
                    if status.connected {
                        match client.capture("reattach", 1) {
                            Ok(capture) if !capture.bytes.is_empty() => return Ok(true),
                            Ok(_) => {
                                return Err(Self::taint_error(
                                    ErrorCode::ViewerCaptureBroken,
                                    &ctx.stage,
                                    Some("empty reattach capture"),
                                ))
                            }
                            Err(error)
                                if matches!(
                                    error.code,
                                    ErrorCode::ViewerDropped | ErrorCode::ViewerCaptureBroken
                                ) =>
                            {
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
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
            if self.clock.now_unix_ms() >= deadline {
                return Err(Self::taint_error(
                    ErrorCode::ViewerDropped,
                    &ctx.stage,
                    Some("reattach grace expired"),
                ));
            }
            self.clock.sleep_ms(100);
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
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                Some("viewer generation changed"),
            ));
        }
        if let Some(tainted) = status.tainted.as_deref() {
            let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                ErrorCode::ViewerDropped
            } else {
                ErrorCode::ViewerCaptureBroken
            };
            return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
        }
        let capture = client.capture(&request.selector, 1)?;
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
            return Err(Self::taint_error(
                ErrorCode::ViewerDropped,
                &ctx.stage,
                Some("viewer generation changed"),
            ));
        }
        if let Some(tainted) = status.tainted.as_deref() {
            let code = if tainted == ErrorCode::ViewerDropped.as_str() {
                ErrorCode::ViewerDropped
            } else {
                ErrorCode::ViewerCaptureBroken
            };
            return Err(Self::taint_error(code, &ctx.stage, Some(tainted)));
        }
        let delivery = client.input(&request.operation, &request.action)?;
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
            let deadline = self
                .clock
                .now_unix_ms()
                .saturating_add(self.config.viewer_start_timeout_ms);
            while socket.exists() {
                if self.clock.now_unix_ms() >= deadline {
                    return Err(viewer_error(
                        ErrorCode::CleanupViewerDisconnectFailed,
                        Phase::Cleanup,
                        format!("viewer socket {} remained after shutdown", socket.display()),
                    ));
                }
                self.clock.sleep_ms(25);
            }
        }
        // Give spawned children a bounded chance to exit, then reap/kill only our own children.
        let deadline = self
            .clock
            .now_unix_ms()
            .saturating_add(self.config.viewer_start_timeout_ms);
        loop {
            self.reap_children();
            let alive = self
                .children
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len();
            if alive == 0 {
                break;
            }
            if self.clock.now_unix_ms() >= deadline {
                self.kill_spawned_children();
                break;
            }
            self.clock.sleep_ms(25);
        }
        Ok(())
    }

    fn verify_absent(&self, ctx: &OpContext) -> Result<bool, StageError> {
        let socket = self.socket_path(&ctx.stage)?;
        Ok(!socket.exists())
    }
}
