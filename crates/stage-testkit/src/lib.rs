#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use stage_core::error::{ErrorCode, Phase, RunContext, StageError};
use stage_core::evidence_v2::{BackendIdentity, OsFingerprint};
use stage_core::mode::{
    self, BuiltinModeContract, EnvironmentMetadata, HostFacts, ModeContract, ModeFacts, ModeId,
    ModeMetadata, ModeObservation, ModePlan, RuleViolation, SipPosture,
};
use stage_core::observe::{Observation, ObservationPolicy, ObservationSource};
use stage_core::stagefile::schema::SecretRef;
use stage_engine::platform::{
    AccountProvider, AccountStatus, CaptureRequest, CapturedBytes, CleanVerify, Clock, FaultInfo,
    HelperClient, HelperOperation, HelperRequest, HelperResult, InputDelivery, InputRequest,
    ModeBackend, OpContext, PlatformBundle, PlatformInfo, PreparedMode, ProcessProbe, Readiness,
    RecoveryPlan, SecretsProvider, SessionBinding, SessionProvider, SystemClock, TeardownReport,
    ViewerBinding, ViewerDriver,
};
use stage_engine::spawn_gate::SpawnGate;
use stage_engine::supervisor::{LocalSupervisor, ProcessSupervisor};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FakeFaults {
    pub fail_account_verify: bool,
    pub fail_session_login: bool,
    pub fail_session_ready: bool,
    pub fail_session_logout: bool,
    pub fail_verify_session_absent: bool,
    pub fail_viewer_start: bool,
    pub fail_viewer_ready: bool,
    pub fail_viewer_capture: bool,
    pub fail_viewer_stop: bool,
    pub fail_verify_viewer_absent: bool,
    pub fail_helper_snapshot: bool,
    pub fail_helper_restore: bool,
    pub fail_helper_verify: bool,
    pub fail_reset_home: bool,
    pub fail_prepare: bool,
    pub fail_secret_resolve: bool,
    pub fail_verify_clean: bool,
    pub unsupported_input: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FakeInputEvent {
    pub operation: String,
    pub action: serde_json::Value,
}

impl Eq for FakeInputEvent {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakeSnapshot {
    pub account_present: bool,
    pub account_verified: bool,
    pub session_present: bool,
    pub viewer_connected: bool,
    pub baseline_snapshotted: bool,
    pub baseline_restored: bool,
    pub home_reset_count: u64,
    pub capture_count: u64,
    pub session_login_count: u64,
    pub viewer_start_count: u64,
    pub helper_invocations: Vec<HelperOperation>,
    pub input_events: Vec<FakeInputEvent>,
}

#[derive(Debug)]
struct FakeState {
    account_present: bool,
    account_verified: bool,
    session_present: bool,
    viewer_connected: bool,
    baseline_snapshotted: bool,
    baseline_restored: bool,
    home_reset_count: u64,
    capture_count: u64,
    session_login_count: u64,
    session_epoch: u64,
    viewer_generation: u64,
    viewer_start_count: u64,
    helper_invocations: Vec<HelperOperation>,
    input_events: Vec<FakeInputEvent>,
    faults: FakeFaults,
}

impl Default for FakeState {
    fn default() -> Self {
        Self {
            account_present: true,
            account_verified: false,
            session_present: false,
            viewer_connected: false,
            baseline_snapshotted: false,
            baseline_restored: true,
            home_reset_count: 0,
            capture_count: 0,
            session_login_count: 0,
            session_epoch: 0,
            viewer_generation: 0,
            viewer_start_count: 0,
            helper_invocations: Vec::new(),
            input_events: Vec::new(),
            faults: FakeFaults::default(),
        }
    }
}

#[derive(Debug)]
pub struct FakeClock {
    state: Mutex<(u64, u64)>,
}

impl FakeClock {
    pub fn new(start_unix: u64) -> Self {
        Self {
            state: Mutex::new((start_unix, start_unix.saturating_mul(1000))),
        }
    }

    pub fn advance_ms(&self, ms: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.1 = state.1.saturating_add(ms);
            state.0 = state.1 / 1000;
        }
    }

    pub fn set_unix(&self, unix: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.0 = unix;
            state.1 = unix.saturating_mul(1000);
        }
    }
}

impl Clock for FakeClock {
    fn now_unix(&self) -> u64 {
        self.state.lock().map(|state| state.0).unwrap_or(0)
    }

    fn now_unix_ms(&self) -> u64 {
        self.state.lock().map(|state| state.1).unwrap_or(0)
    }

    fn sleep_ms(&self, ms: u64) {
        self.advance_ms(ms);
    }
}

struct FakeInner {
    state: Mutex<FakeState>,
    clock: Arc<dyn Clock>,
    observation_policy: ObservationPolicy,
    metadata_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    driver: Mutex<FakeDriver>,
}

/// Starts a fake in-session driver agent for a run. The agent owns `<run_root>/driver`.
pub trait FakeDriverLauncher: Send + Sync {
    fn launch(&self, ctx: &OpContext) -> Result<Box<dyn FakeDriverAgent>, StageError>;
}

/// A running fake agent; closed when the viewer stops.
pub trait FakeDriverAgent: Send {
    fn close(self: Box<Self>) -> Result<(), StageError>;
}

#[derive(Default)]
struct FakeDriver {
    launcher: Option<Arc<dyn FakeDriverLauncher>>,
    agent: Option<Box<dyn FakeDriverAgent>>,
}

impl FakeInner {
    fn with_state<T>(&self, f: impl FnOnce(&mut FakeState) -> T) -> T {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut guard)
    }

    fn snapshot_state(&self) -> FakeState {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        FakeState {
            account_present: guard.account_present,
            account_verified: guard.account_verified,
            session_present: guard.session_present,
            viewer_connected: guard.viewer_connected,
            baseline_snapshotted: guard.baseline_snapshotted,
            baseline_restored: guard.baseline_restored,
            home_reset_count: guard.home_reset_count,
            capture_count: guard.capture_count,
            session_login_count: guard.session_login_count,
            session_epoch: guard.session_epoch,
            viewer_generation: guard.viewer_generation,
            viewer_start_count: guard.viewer_start_count,
            helper_invocations: guard.helper_invocations.clone(),
            input_events: guard.input_events.clone(),
            faults: guard.faults,
        }
    }
}

fn fake_error(code: ErrorCode, phase: Phase, message: impl Into<String>) -> StageError {
    StageError::new(code, phase, message)
}

#[derive(Clone)]
struct FakeAccount {
    inner: Arc<FakeInner>,
}

impl AccountProvider for FakeAccount {
    fn verify_account(&self, _ctx: &OpContext) -> Result<AccountStatus, StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_account_verify || !state.account_present {
                return Err(fake_error(
                    ErrorCode::SessionAccountLocked,
                    Phase::Preflight,
                    "fake account is locked or absent",
                ));
            }
            state.account_verified = true;
            Ok(AccountStatus {
                account: String::from("stage-test"),
                uid: 502,
                verified: true,
            })
        })
    }

    fn reset_home(&self, _ctx: &OpContext) -> Result<(), StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_reset_home {
                return Err(fake_error(
                    ErrorCode::TestFixtureFailed,
                    Phase::Execute,
                    "fake golden home reset failed",
                ));
            }
            state.home_reset_count = state.home_reset_count.saturating_add(1);
            Ok(())
        })
    }
}

#[derive(Clone)]
struct FakeSession {
    inner: Arc<FakeInner>,
}

impl SessionProvider for FakeSession {
    fn login(&self, _ctx: &OpContext) -> Result<SessionBinding, StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_session_login {
                return Err(fake_error(
                    ErrorCode::SessionStartFailed,
                    Phase::SessionStart,
                    "fake session login failed",
                ));
            }
            state.session_present = true;
            state.session_login_count = state.session_login_count.saturating_add(1);
            state.session_epoch = state.session_epoch.saturating_add(1);
            Ok(SessionBinding {
                session_id: format!("fake-session-{}", state.session_epoch),
                login_epoch: state.session_epoch,
            })
        })
    }

    fn verify_ready(
        &self,
        _ctx: &OpContext,
        session: &SessionBinding,
    ) -> Result<Readiness, StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_session_ready || !state.session_present {
                return Ok(Readiness {
                    ready: false,
                    detail: format!("session {} is not ready", session.session_id),
                });
            }
            Ok(Readiness {
                ready: true,
                detail: format!("session {} ready", session.session_id),
            })
        })
    }

    fn logout(&self, _ctx: &OpContext, _session: &SessionBinding) -> Result<(), StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_session_logout {
                return Err(fake_error(
                    ErrorCode::CleanupLogoutFailed,
                    Phase::Cleanup,
                    "fake logout failed",
                ));
            }
            state.session_present = false;
            Ok(())
        })
    }

    fn verify_absent(&self, _ctx: &OpContext) -> Result<bool, StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_verify_session_absent {
                return Ok(!state.session_present && false);
            }
            Ok(!state.session_present)
        })
    }
}

#[derive(Clone)]
struct FakeViewer {
    inner: Arc<FakeInner>,
}

impl ViewerDriver for FakeViewer {
    fn start(
        &self,
        ctx: &OpContext,
        session: &SessionBinding,
    ) -> Result<ViewerBinding, StageError> {
        if session.login_epoch == 0 {
            return Err(fake_error(
                ErrorCode::ViewerDisconnected,
                Phase::Viewer,
                "viewer requires a live session",
            ));
        }
        let binding = self.inner.with_state(|state| {
            if state.faults.fail_viewer_start || !state.session_present {
                return Err(fake_error(
                    ErrorCode::ViewerDisconnected,
                    Phase::Viewer,
                    "fake viewer failed to attach",
                ));
            }
            state.viewer_connected = true;
            state.viewer_generation = state.viewer_generation.saturating_add(1);
            state.viewer_start_count = state.viewer_start_count.saturating_add(1);
            Ok(ViewerBinding {
                generation: state.viewer_generation,
                owner_pid: 9100,
                connected_since: self.inner.clock.now_unix(),
            })
        })?;
        let mut driver = self.inner.driver.lock().map_err(|_| {
            fake_error(
                ErrorCode::HarnessInternalError,
                Phase::Viewer,
                "fake driver lock poisoned",
            )
        })?;
        if let Some(launcher) = driver.launcher.clone() {
            driver.agent = Some(launcher.launch(ctx)?);
        }
        Ok(binding)
    }

    fn verify_ready(&self, _ctx: &OpContext, viewer: &ViewerBinding) -> Result<(), StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_viewer_ready {
                return Err(fake_error(
                    ErrorCode::ViewerCaptureBroken,
                    Phase::Viewer,
                    "fake viewer black frame",
                ));
            }
            if !state.viewer_connected || viewer.generation == 0 {
                return Err(fake_error(
                    ErrorCode::ViewerDisconnected,
                    Phase::Viewer,
                    "fake viewer is not connected",
                ));
            }
            Ok(())
        })
    }

    fn capture(
        &self,
        _ctx: &OpContext,
        viewer: &ViewerBinding,
        request: &CaptureRequest,
    ) -> Result<CapturedBytes, StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_viewer_capture || !state.viewer_connected {
                return Err(fake_error(
                    ErrorCode::ViewerCaptureBroken,
                    Phase::Artifact,
                    format!("fake capture failed for {}", request.selector),
                ));
            }
            if viewer.generation == 0 {
                return Err(fake_error(
                    ErrorCode::ViewerDisconnected,
                    Phase::Artifact,
                    "viewer generation is zero",
                ));
            }
            state.capture_count = state.capture_count.saturating_add(1);
            Ok(CapturedBytes {
                media_type: String::from("image/png"),
                extension: String::from("png"),
                bytes: b"\x89PNG\r\n\x1a\nfake-capture".to_vec(),
            })
        })
    }

    fn input(
        &self,
        _ctx: &OpContext,
        viewer: &ViewerBinding,
        request: &InputRequest,
    ) -> Result<InputDelivery, StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_viewer_ready || !state.viewer_connected {
                return Err(fake_error(
                    ErrorCode::ViewerDisconnected,
                    Phase::Viewer,
                    "fake viewer is not connected for input delivery",
                ));
            }
            if viewer.generation == 0 {
                return Err(fake_error(
                    ErrorCode::ViewerDisconnected,
                    Phase::Viewer,
                    "viewer generation is zero",
                ));
            }
            state.input_events.push(FakeInputEvent {
                operation: request.operation.clone(),
                action: request.action.clone(),
            });
            Ok(InputDelivery {
                operation: request.operation.clone(),
                action: request.action.clone(),
                mechanism: String::from("fake-viewer-delivery"),
                observation_source: String::from("simulated"),
                events: 1,
            })
        })
    }

    fn stop(&self, _ctx: &OpContext, _viewer: &ViewerBinding) -> Result<(), StageError> {
        let agent = self
            .inner
            .driver
            .lock()
            .map_err(|_| {
                fake_error(
                    ErrorCode::HarnessInternalError,
                    Phase::Cleanup,
                    "fake driver lock poisoned",
                )
            })?
            .agent
            .take();
        if let Some(agent) = agent {
            agent.close()?;
        }
        self.inner.with_state(|state| {
            if state.faults.fail_viewer_stop {
                return Err(fake_error(
                    ErrorCode::CleanupViewerDisconnectFailed,
                    Phase::Cleanup,
                    "fake viewer disconnect failed",
                ));
            }
            state.viewer_connected = false;
            Ok(())
        })
    }

    fn verify_absent(&self, _ctx: &OpContext) -> Result<bool, StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_verify_viewer_absent {
                return Ok(!state.viewer_connected && false);
            }
            Ok(!state.viewer_connected)
        })
    }
}

#[derive(Clone)]
struct FakeHelper {
    inner: Arc<FakeInner>,
}

impl HelperClient for FakeHelper {
    fn invoke(&self, request: &HelperRequest) -> Result<HelperResult, StageError> {
        self.inner.with_state(|state| {
            state.helper_invocations.push(request.operation);
            match request.operation {
                HelperOperation::SnapshotBaseline => {
                    if state.faults.fail_helper_snapshot {
                        return Err(fake_error(
                            ErrorCode::HostHelperUnavailable,
                            Phase::SessionStart,
                            "fake helper snapshot-baseline failed",
                        ));
                    }
                    state.baseline_snapshotted = true;
                    Ok(HelperResult {
                        operation: request.operation,
                        ok: true,
                        detail: String::from("baseline captured"),
                    })
                }
                HelperOperation::RestoreBaseline => {
                    if state.faults.fail_helper_restore {
                        state.baseline_restored = false;
                        return Err(fake_error(
                            ErrorCode::CleanupLabelRestoreFailed,
                            Phase::Cleanup,
                            "fake helper restore-baseline failed",
                        ));
                    }
                    state.baseline_restored = true;
                    Ok(HelperResult {
                        operation: request.operation,
                        ok: true,
                        detail: String::from("baseline restored"),
                    })
                }
                HelperOperation::VerifyBaseline => {
                    if state.faults.fail_helper_verify {
                        return Ok(HelperResult {
                            operation: request.operation,
                            ok: false,
                            detail: String::from("fake baseline verification failed"),
                        });
                    }
                    let ok = state.baseline_restored;
                    Ok(HelperResult {
                        operation: request.operation,
                        ok,
                        detail: if ok {
                            String::from("baseline verified")
                        } else {
                            String::from("baseline differs from snapshot")
                        },
                    })
                }
            }
        })
    }
}

fn matrix_host_facts(now_unix: u64) -> HostFacts {
    let display = stage_core::mode::DisplayDescriptor {
        kind: stage_core::mode::DisplayKind::PhysicalPanel,
        physical: true,
        width_pt: Some(1800),
        height_pt: Some(1169),
        backing_scale: Some(2),
        refresh_hz: Some(120),
        safe_area_top_pt: Some(32),
        notch: Some(true),
    };
    let mut facts = HostFacts {
        sip_posture: Observation::observed(
            SipPosture::CustomWithoutFs,
            ObservationSource::Simulated,
            now_unix,
        ),
        physical_panel: Observation::observed(
            stage_core::mode::PhysicalPanelFacts {
                physical: true,
                builtin: true,
                notch: Some(true),
                display: Some(display),
            },
            ObservationSource::Simulated,
            now_unix,
        ),
        gui_session: Observation::observed(true, ObservationSource::Simulated, now_unix),
        launch_services: Observation::observed(true, ObservationSource::Simulated, now_unix),
        screenshot_capture: Observation::observed(true, ObservationSource::Simulated, now_unix),
        recording_capture: Observation::observed(true, ObservationSource::Simulated, now_unix),
        accessibility: Observation::observed(true, ObservationSource::Simulated, now_unix),
        pointer_input: Observation::observed(true, ObservationSource::Simulated, now_unix),
        keyboard_input: Observation::observed(true, ObservationSource::Simulated, now_unix),
        text_input: Observation::observed(true, ObservationSource::Simulated, now_unix),
        cursor_readback: Observation::observed(true, ObservationSource::Simulated, now_unix),
        pasteboard: Observation::observed(true, ObservationSource::Simulated, now_unix),
        notifications: Observation::observed(true, ObservationSource::Simulated, now_unix),
        locale_support: Observation::observed(true, ObservationSource::Simulated, now_unix),
        loopback_network: Observation::observed(true, ObservationSource::Simulated, now_unix),
        virtual_display_support: Observation::observed(
            true,
            ObservationSource::Simulated,
            now_unix,
        ),
        isolated_account: Observation::observed(true, ObservationSource::Simulated, now_unix),
        external_network: Observation::observed(false, ObservationSource::Simulated, now_unix),
        audio_output: Observation::observed(false, ObservationSource::Simulated, now_unix),
        adapter_handshake: Observation::observed(true, ObservationSource::Simulated, now_unix),
        tcc: Observation::observed(
            stage_core::mode::TccFacts {
                owner_approved_grants: true,
                helper_seeding: true,
            },
            ObservationSource::Simulated,
            now_unix,
        ),
        ..HostFacts::default()
    };
    for mode_id in ModeId::ALL {
        facts = facts.with_mode_facts(
            *mode_id,
            ModeFacts {
                enabled: Observation::observed(true, ObservationSource::Simulated, now_unix),
                consent_valid: Observation::observed(true, ObservationSource::Simulated, now_unix),
                login_safe_validated: Observation::observed(
                    true,
                    ObservationSource::Simulated,
                    now_unix,
                ),
            },
        );
    }
    facts
}

fn fake_host_facts(now_unix: u64) -> HostFacts {
    let mut facts = HostFacts {
        sip_posture: Observation::observed(
            SipPosture::Full,
            ObservationSource::Simulated,
            now_unix,
        ),
        gui_session: Observation::observed(true, ObservationSource::Simulated, now_unix),
        launch_services: Observation::observed(true, ObservationSource::Simulated, now_unix),
        screenshot_capture: Observation::observed(true, ObservationSource::Simulated, now_unix),
        recording_capture: Observation::observed(true, ObservationSource::Simulated, now_unix),
        accessibility: Observation::observed(true, ObservationSource::Simulated, now_unix),
        pointer_input: Observation::observed(true, ObservationSource::Simulated, now_unix),
        keyboard_input: Observation::observed(true, ObservationSource::Simulated, now_unix),
        text_input: Observation::observed(true, ObservationSource::Simulated, now_unix),
        cursor_readback: Observation::observed(true, ObservationSource::Simulated, now_unix),
        pasteboard: Observation::observed(true, ObservationSource::Simulated, now_unix),
        notifications: Observation::observed(true, ObservationSource::Simulated, now_unix),
        locale_support: Observation::observed(true, ObservationSource::Simulated, now_unix),
        loopback_network: Observation::observed(true, ObservationSource::Simulated, now_unix),
        virtual_display_support: Observation::observed(
            true,
            ObservationSource::Simulated,
            now_unix,
        ),
        isolated_account: Observation::observed(true, ObservationSource::Simulated, now_unix),
        external_network: Observation::observed(false, ObservationSource::Simulated, now_unix),
        audio_output: Observation::observed(false, ObservationSource::Simulated, now_unix),
        adapter_handshake: Observation::observed(true, ObservationSource::Simulated, now_unix),
        tcc: Observation::observed(
            stage_core::mode::TccFacts {
                owner_approved_grants: true,
                helper_seeding: true,
            },
            ObservationSource::Simulated,
            now_unix,
        ),
        ..HostFacts::default()
    };
    for mode_id in ModeId::ALL {
        let enabled = *mode_id == ModeId::Twin;
        facts = facts.with_mode_facts(
            *mode_id,
            ModeFacts {
                enabled: Observation::observed(enabled, ObservationSource::Simulated, now_unix),
                consent_valid: Observation::observed(
                    enabled,
                    ObservationSource::Simulated,
                    now_unix,
                ),
                login_safe_validated: Observation::observed(
                    enabled,
                    ObservationSource::Simulated,
                    now_unix,
                ),
            },
        );
    }
    facts
}

#[derive(Clone)]
struct FakeInfo {
    inner: Arc<FakeInner>,
    matrix: bool,
}

impl PlatformInfo for FakeInfo {
    fn backend(&self) -> BackendIdentity {
        BackendIdentity {
            kind: String::from("fake"),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        }
    }

    fn os_facts(&self) -> Observation<OsFingerprint> {
        Observation::unprobed()
    }

    fn host_key(&self) -> Observation<String> {
        Observation::unprobed()
    }

    fn host_facts(&self) -> HostFacts {
        if self.matrix {
            matrix_host_facts(self.inner.clock.now_unix())
        } else {
            fake_host_facts(self.inner.clock.now_unix())
        }
    }

    fn observation_policy(&self) -> ObservationPolicy {
        self.inner.observation_policy
    }

    fn observed_identities(&self) -> Result<stage_core::redact::ObservedIdentities, StageError> {
        stage_core::redact::ObservedIdentities::new("fake-console-user", "fake-stage-user").map_err(
            |message| {
                fake_error(
                    ErrorCode::HarnessInvariantViolation,
                    Phase::Preflight,
                    message,
                )
            },
        )
    }
}

#[derive(Clone)]
struct FakeSecrets {
    inner: Arc<FakeInner>,
}

impl SecretsProvider for FakeSecrets {
    fn resolve(
        &self,
        reference: &SecretRef,
        project_root: &std::path::Path,
    ) -> Result<String, StageError> {
        if self.inner.snapshot_state().faults.fail_secret_resolve {
            return Err(fake_error(
                ErrorCode::ConfigSecretMissing,
                Phase::Preflight,
                "fake secret provider refused resolution",
            ));
        }
        match reference {
            SecretRef::HostEnv { name } => std::env::var(name).map_err(|_| {
                fake_error(
                    ErrorCode::ConfigSecretMissing,
                    Phase::Preflight,
                    format!("secret references missing host env var '{name}'"),
                )
            }),
            SecretRef::File { path, .. } => {
                let full = project_root.join(path);
                let bytes = fs::read(&full).map_err(|_| {
                    fake_error(
                        ErrorCode::ConfigSecretMissing,
                        Phase::Preflight,
                        format!("secret references unreadable file '{path}'"),
                    )
                })?;
                Ok(String::from_utf8_lossy(&bytes)
                    .trim_end_matches(['\r', '\n'])
                    .to_owned())
            }
            SecretRef::Keychain { .. } => Err(fake_error(
                ErrorCode::ConfigSecretProviderUnsupported,
                Phase::Preflight,
                "keychain secret provider is not available in the fake backend",
            )),
        }
    }
}

#[derive(Clone)]
struct FakeModeBackend {
    inner: Arc<FakeInner>,
    session: Arc<dyn SessionProvider>,
    viewer: Arc<dyn ViewerDriver>,
    mode: ModeId,
    matrix: bool,
}

impl FakeModeBackend {
    fn facts(&self) -> HostFacts {
        fake_host_facts(self.inner.clock.now_unix())
    }
}

fn simulated_observation(
    mode: ModeId,
    facts: &HostFacts,
    policy: ObservationPolicy,
) -> ModeObservation {
    mode::observe(mode, facts, policy)
}

impl ModeBackend for FakeModeBackend {
    fn mode(&self) -> ModeId {
        self.mode
    }

    fn observation(&self) -> ModeObservation {
        let facts = if self.matrix {
            matrix_host_facts(self.inner.clock.now_unix())
        } else {
            self.facts()
        };
        simulated_observation(self.mode, &facts, self.inner.observation_policy)
    }

    fn check_plan(&self, plan: &ModePlan) -> Result<(), Vec<RuleViolation>> {
        BuiltinModeContract::new(self.mode).validate_plan(plan)
    }

    fn prepare(&self, _ctx: &OpContext) -> Result<PreparedMode, StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_prepare {
                return Err(fake_error(
                    ErrorCode::SessionStartFailed,
                    Phase::SessionStart,
                    "fake mode prepare failed",
                ));
            }
            Ok(PreparedMode {
                detail: String::from("fake prepared"),
            })
        })
    }

    fn acquire_session(
        &self,
        ctx: &OpContext,
        _prepared: &PreparedMode,
    ) -> Result<SessionBinding, StageError> {
        self.session.login(ctx)
    }

    fn verify_ready(
        &self,
        ctx: &OpContext,
        session: &SessionBinding,
    ) -> Result<Readiness, StageError> {
        self.session.verify_ready(ctx, session)
    }

    fn start_viewer(
        &self,
        ctx: &OpContext,
        session: &SessionBinding,
    ) -> Result<ViewerBinding, StageError> {
        self.viewer.start(ctx, session)
    }

    fn deliver_input(
        &self,
        ctx: &OpContext,
        viewer: &ViewerBinding,
        request: &InputRequest,
    ) -> Result<InputDelivery, StageError> {
        if self
            .inner
            .with_state(|state| state.faults.unsupported_input)
        {
            return Err(stage_engine::platform::unsupported_input_error(request));
        }
        let capability = stage_engine::platform::input_capability_for_operation(&request.operation);
        let observation = self.observation();
        let Some(result) = observation.capability(capability) else {
            return Err(stage_engine::platform::unsupported_input_error(request));
        };
        if result.status() != stage_core::mode::CapabilityStatus::Available {
            return Err(stage_engine::platform::unsupported_input_error(request));
        }
        self.viewer.input(ctx, viewer, request)
    }

    fn teardown(
        &self,
        ctx: &OpContext,
        session: Option<&SessionBinding>,
    ) -> Result<TeardownReport, StageError> {
        if let Some(session) = session {
            self.session.logout(ctx, session)?;
        } else {
            self.inner.with_state(|state| {
                if state.faults.fail_session_logout {
                    return Err(fake_error(
                        ErrorCode::CleanupLogoutFailed,
                        Phase::Cleanup,
                        "fake logout failed",
                    ));
                }
                state.session_present = false;
                if !state.faults.fail_viewer_stop {
                    state.viewer_connected = false;
                }
                Ok(())
            })?;
        }
        Ok(TeardownReport {
            detail: String::from("fake teardown complete"),
        })
    }

    fn recover(&self, _ctx: &OpContext, fault: &FaultInfo) -> Result<RecoveryPlan, StageError> {
        Ok(RecoveryPlan {
            actions: vec![
                String::from("restore_baseline"),
                String::from("stop_viewer"),
                String::from("logout"),
                format!("code:{}", fault.code.as_str()),
            ],
        })
    }

    fn verify_clean(&self, _ctx: &OpContext) -> Result<CleanVerify, StageError> {
        self.inner.with_state(|state| {
            if state.faults.fail_verify_clean {
                return Err(fake_error(
                    ErrorCode::CleanupVerificationFailed,
                    Phase::Cleanup,
                    "fake residual probe failed",
                ));
            }
            let mut residual = Vec::new();
            if state.session_present {
                residual.push(String::from("session_present"));
            }
            if state.viewer_connected {
                residual.push(String::from("viewer_connected"));
            }
            if !state.baseline_restored {
                residual.push(String::from("labels_not_restored"));
            }
            Ok(CleanVerify {
                clean: residual.is_empty(),
                session_absent: !state.session_present,
                viewer_absent: !state.viewer_connected,
                baseline_restored: state.baseline_restored,
                residual,
            })
        })
    }

    fn metadata(
        &self,
        ctx: &RunContext,
        environment: &EnvironmentMetadata,
    ) -> Result<ModeMetadata, StageError> {
        let hook = self
            .inner
            .metadata_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook();
        }
        let observation = self.observation();
        BuiltinModeContract::new(self.mode).metadata(ctx, &observation, environment)
    }
}

#[derive(Clone)]
pub struct FakePlatform {
    inner: Arc<FakeInner>,
    bundle: PlatformBundle,
    fake_clock: Option<Arc<FakeClock>>,
}

/// The fake platform runs real processes through the real supervisor, so it needs a real gate
/// host: the running executable if it hosts the gate (`staged`, `stage`), else the
/// `stage-spawn-gate` binary built next to the test executables. Nothing found is a typed error
/// on every ledgered spawn; there is no ungated fallback.
fn resolve_spawn_gate() -> Result<SpawnGate, StageError> {
    static RESOLVED: std::sync::OnceLock<Result<SpawnGate, StageError>> =
        std::sync::OnceLock::new();
    RESOLVED.get_or_init(find_spawn_gate).clone()
}

fn find_spawn_gate() -> Result<SpawnGate, StageError> {
    let exe = std::env::current_exe().map_err(|error| {
        fake_error(
            ErrorCode::ConfigUsageInvalid,
            Phase::Preflight,
            format!("cannot locate the running executable for the spawn gate: {error}"),
        )
    })?;
    let mut candidates = vec![exe.clone()];
    // Test executables live under `target/<profile>/deps` or a build-script `out` dir; the gate
    // host is built in `target/<profile>`. Search every ancestor so either layout is found.
    for dir in exe.ancestors().skip(1) {
        candidates.push(dir.join("stage-spawn-gate"));
    }
    for candidate in candidates {
        if SpawnGate::hosts_gate(&candidate) {
            return SpawnGate::new(candidate);
        }
    }
    Err(fake_error(
        ErrorCode::ConfigUsageInvalid,
        Phase::Preflight,
        format!(
            "no spawn gate host found for '{}': build `stage-spawn-gate` (cargo build -p stage-engine --bins)",
            exe.display()
        ),
    ))
}

impl FakePlatform {
    /// Start a fake driver agent for every run that brings the viewer up.
    pub fn with_driver_launcher(
        self,
        launcher: Arc<dyn FakeDriverLauncher>,
    ) -> Result<Self, StageError> {
        self.inner
            .driver
            .lock()
            .map_err(|_| {
                fake_error(
                    ErrorCode::HarnessInternalError,
                    Phase::Preflight,
                    "fake driver lock poisoned",
                )
            })?
            .launcher = Some(launcher);
        Ok(self)
    }

    pub fn new(start_unix: u64) -> Self {
        let clock = Arc::new(FakeClock::new(start_unix));
        let fake_clock = Some(clock.clone());
        Self::build(clock, fake_clock, ModeId::Twin, false)
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self::build(clock, None, ModeId::Twin, false)
    }

    pub fn with_system_clock() -> Self {
        Self::build(Arc::new(SystemClock), None, ModeId::Twin, false)
    }

    /// Matrix-capable fake backend for one mode using observed host facts.
    pub fn matrix_mode(mode: ModeId, start_unix: u64) -> Self {
        let clock = Arc::new(FakeClock::new(start_unix));
        let fake_clock = Some(clock.clone());
        Self::build(clock, fake_clock, mode, true)
    }

    /// Matrix-capable fake backend with an injected shared clock.
    pub fn matrix_with_clock(mode: ModeId, clock: Arc<dyn Clock>) -> Self {
        Self::build(clock, None, mode, true)
    }

    pub fn twin(start_unix: u64) -> Self {
        Self::new(start_unix)
    }

    pub fn for_mode(mode: ModeId, start_unix: u64) -> Result<Self, StageError> {
        if mode != ModeId::Twin {
            let mut error = fake_error(
                ErrorCode::CapabilityModeUnavailable,
                Phase::Preflight,
                format!("fake platform backend supports only twin, not '{mode}'"),
            );
            error.details = serde_json::json!({
                "backend": "fake",
                "requested_mode": mode,
                "supported_modes": ["twin"],
            });
            return Err(error);
        }
        Ok(Self::new(start_unix))
    }

    fn build(
        clock: Arc<dyn Clock>,
        fake_clock: Option<Arc<FakeClock>>,
        mode_id: ModeId,
        matrix: bool,
    ) -> Self {
        let inner = Arc::new(FakeInner {
            state: Mutex::new(FakeState::default()),
            clock: clock.clone(),
            observation_policy: ObservationPolicy::Simulated,
            metadata_hook: Mutex::new(None),
            driver: Mutex::new(FakeDriver::default()),
        });
        let session: Arc<dyn SessionProvider> = Arc::new(FakeSession {
            inner: inner.clone(),
        });
        let viewer: Arc<dyn ViewerDriver> = Arc::new(FakeViewer {
            inner: inner.clone(),
        });
        let account: Arc<dyn AccountProvider> = Arc::new(FakeAccount {
            inner: inner.clone(),
        });
        let helper: Arc<dyn HelperClient> = Arc::new(FakeHelper {
            inner: inner.clone(),
        });
        let mode: Arc<dyn ModeBackend> = Arc::new(FakeModeBackend {
            inner: inner.clone(),
            session: session.clone(),
            viewer: viewer.clone(),
            mode: mode_id,
            matrix,
        });
        let probe: Arc<dyn ProcessProbe> = Arc::new(stage_engine::platform::SystemProcessProbe);
        let processes: Arc<dyn ProcessSupervisor> = Arc::new(match resolve_spawn_gate() {
            Ok(gate) => LocalSupervisor::with_probe(probe.clone(), gate),
            Err(error) => LocalSupervisor::misconfigured(probe.clone(), error),
        });
        let info: Arc<dyn PlatformInfo> = Arc::new(FakeInfo {
            inner: inner.clone(),
            matrix,
        });
        let secrets: Arc<dyn SecretsProvider> = Arc::new(FakeSecrets {
            inner: inner.clone(),
        });
        let bundle = PlatformBundle {
            mode,
            account,
            session,
            viewer,
            helper,
            clock,
            processes,
            probe,
            info,
            secrets,
        };
        Self {
            inner,
            bundle,
            fake_clock,
        }
    }

    /// Test hook invoked when mode metadata is resolved (after preflight before execute).
    pub fn set_metadata_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self
            .inner
            .metadata_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = hook;
    }

    pub fn bundle(&self) -> PlatformBundle {
        self.bundle.clone()
    }

    pub fn clock(&self) -> Arc<dyn Clock> {
        self.bundle.clock.clone()
    }

    pub fn fake_clock(&self) -> Option<Arc<FakeClock>> {
        self.fake_clock.clone()
    }

    pub fn advance_ms(&self, ms: u64) {
        if let Some(clock) = &self.fake_clock {
            clock.advance_ms(ms);
        }
    }

    pub fn set_faults(&self, faults: FakeFaults) {
        self.inner.with_state(|state| {
            state.faults = faults;
        });
    }

    pub fn faults(&self) -> FakeFaults {
        self.inner.snapshot_state().faults
    }

    pub fn snapshot(&self) -> FakeSnapshot {
        let state = self.inner.snapshot_state();
        FakeSnapshot {
            account_present: state.account_present,
            account_verified: state.account_verified,
            session_present: state.session_present,
            viewer_connected: state.viewer_connected,
            baseline_snapshotted: state.baseline_snapshotted,
            baseline_restored: state.baseline_restored,
            home_reset_count: state.home_reset_count,
            capture_count: state.capture_count,
            session_login_count: state.session_login_count,
            viewer_start_count: state.viewer_start_count,
            helper_invocations: state.helper_invocations,
            input_events: state.input_events,
        }
    }

    pub fn force_residual(&self, session: bool, viewer: bool, baseline: bool) {
        self.inner.with_state(|state| {
            state.session_present = session;
            state.viewer_connected = viewer;
            state.baseline_restored = baseline;
        });
    }

    pub fn set_account_present(&self, present: bool) {
        self.inner.with_state(|state| {
            state.account_present = present;
        });
    }
}

/// Assert a Unix socket path stays below the portable 104-byte sockaddr_un limit.
pub fn assert_short_socket_path(path: &std::path::Path) {
    let text = path.to_string_lossy();
    assert!(
        text.len() < 104,
        "Unix socket path is too long for macOS/sun_path ({} bytes, must be <104): {text}",
        text.len()
    );
}

/// Best-effort recursive removal for test roots that may contain sealed read-only bundles.
pub fn cleanup_temp_root(root: &std::path::Path) {
    fn make_writable(path: &std::path::Path) {
        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            return;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.file_type().is_symlink() {
                return;
            }
            let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
            stage_core::error::best_effort(
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)),
                "testkit.cleanup_permissions",
            );
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
        }
        if metadata.is_dir() {
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    make_writable(&entry.path());
                }
            }
        }
    }
    make_writable(root);
    stage_core::error::best_effort(std::fs::remove_dir_all(root), "testkit.cleanup_remove_root");
}

/// RAII test-root owner that removes the root on drop and optionally tracks leaks.
pub struct TempRootGuard {
    path: PathBuf,
    tracker: Option<Arc<AtomicUsize>>,
}

impl TempRootGuard {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            tracker: None,
        }
    }

    pub fn tracked(path: impl Into<PathBuf>, tracker: Arc<AtomicUsize>) -> Self {
        tracker.fetch_add(1, Ordering::SeqCst);
        Self {
            path: path.into(),
            tracker: Some(tracker),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRootGuard {
    fn drop(&mut self) {
        cleanup_temp_root(&self.path);
        if !self.path.exists() {
            if let Some(tracker) = &self.tracker {
                tracker.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

/// Fake driver backend: fixed display facts plus a handful of `fake.*` ops, counting every
/// backend call so tests can assert that a refused request never reached the platform, holding
/// calls at a gate so tests can observe an op in flight, and recording button state.
pub struct FakeDriverBackend {
    info: stage_driver::backend::SessionInfo,
    calls: std::sync::atomic::AtomicU64,
    state: Mutex<DriverFakeState>,
    changed: std::sync::Condvar,
    sink: Mutex<Option<stage_driver::events::EventSink>>,
}

#[derive(Default)]
struct DriverFakeState {
    closed: bool,
    entered: u64,
    log: Vec<String>,
    buttons: std::collections::BTreeSet<String>,
    button_ups: u64,
    release_blocked: bool,
}

impl FakeDriverBackend {
    pub fn new(display: stage_driver::backend::DisplayDescriptor) -> Self {
        Self {
            info: stage_driver::backend::SessionInfo { display },
            calls: std::sync::atomic::AtomicU64::new(0),
            state: Mutex::new(DriverFakeState::default()),
            changed: std::sync::Condvar::new(),
            sink: Mutex::new(None),
        }
    }

    pub fn calls(&self) -> u64 {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, DriverFakeState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Hold every later gated backend call until `open_gate`.
    pub fn close_gate(&self) {
        self.state().closed = true;
    }

    pub fn open_gate(&self) {
        self.state().closed = false;
        self.changed.notify_all();
    }

    /// Block until `count` gated backend calls have been entered (no timing involved).
    pub fn wait_entered(&self, count: u64) {
        let mut state = self.state();
        while state.entered < count {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    /// Make `release` hang until `unblock_release` (a platform that will not let go).
    pub fn block_release(&self) {
        self.state().release_blocked = true;
    }

    pub fn unblock_release(&self) {
        self.state().release_blocked = false;
        self.changed.notify_all();
    }

    /// The enter/exit log of `fake.mutate` and `fake.read` calls, in order.
    pub fn log(&self) -> Vec<String> {
        self.state().log.clone()
    }

    pub fn button_ups(&self) -> u64 {
        self.state().button_ups
    }

    /// Block until `count` button-ups were recorded.
    pub fn wait_button_ups(&self, count: u64) {
        let mut state = self.state();
        while state.button_ups < count {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn pass(&self, ctx: &stage_driver::op::OpCtx) -> Result<(), StageError> {
        {
            let mut state = self.state();
            state.entered += 1;
            self.changed.notify_all();
        }
        loop {
            ctx.check()?;
            if !self.state().closed {
                return Ok(());
            }
            ctx.park(std::time::Duration::from_millis(
                stage_driver::limits::MIN_POLL_MS,
            ));
        }
    }

    fn text_arg<'a>(
        args: &'a serde_json::Map<String, serde_json::Value>,
        key: &str,
    ) -> Result<&'a str, StageError> {
        args.get(key)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                fake_error(
                    ErrorCode::DriverInvalidArgument,
                    Phase::Execute,
                    format!("`{key}` must be a string"),
                )
            })
    }
}

impl stage_driver::backend::DriverBackend for FakeDriverBackend {
    fn session_info(
        &self,
        ctx: &stage_driver::op::OpCtx,
    ) -> Result<stage_driver::backend::SessionInfo, StageError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.pass(ctx)?;
        Ok(self.info.clone())
    }

    fn op_class(&self, op: &str) -> Option<stage_driver::backend::OpClass> {
        use stage_driver::backend::OpClass;
        match op {
            "fake.mutate" | "fake.hold" => Some(OpClass::Mutation),
            "fake.read" | "fake.held" | "fake.echo" | "fake.emit" => Some(OpClass::Read),
            _ => None,
        }
    }

    fn call(
        &self,
        op: &str,
        args: &serde_json::Map<String, serde_json::Value>,
        ctx: &stage_driver::op::OpCtx,
    ) -> Result<serde_json::Value, StageError> {
        use serde_json::json;
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match op {
            "fake.mutate" | "fake.read" => {
                let tag = Self::text_arg(args, "tag")?.to_owned();
                self.state().log.push(format!("enter {tag}"));
                let passed = self.pass(ctx);
                self.state().log.push(format!("exit {tag}"));
                passed?;
                Ok(json!({"tag": tag}))
            }
            "fake.hold" => {
                let button = Self::text_arg(args, "button")?.to_owned();
                self.state().buttons.insert(button.clone());
                ctx.held().hold("mouse_button", &button)?;
                // Wait at the gate with the button down, so a test can cancel or time out the op.
                self.pass(ctx)?;
                Ok(json!({}))
            }
            "fake.held" => {
                let buttons: Vec<String> = self.state().buttons.iter().cloned().collect();
                Ok(json!({"buttons": buttons}))
            }
            "fake.echo" => Ok(json!({"text": Self::text_arg(args, "text")?})),
            "fake.emit" => {
                let count = args
                    .get("count")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| {
                        fake_error(
                            ErrorCode::DriverInvalidArgument,
                            Phase::Execute,
                            "`count` must be a number",
                        )
                    })?;
                let sink = self
                    .sink
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone()
                    .ok_or_else(|| {
                        fake_error(
                            ErrorCode::HarnessInvariantViolation,
                            Phase::Execute,
                            "events were never bound",
                        )
                    })?;
                for index in 0..count {
                    sink.emit(
                        stage_driver::events::EventKind::AppRunning,
                        Some(ctx.id()),
                        json!({"i": index}),
                    )?;
                }
                Ok(json!({}))
            }
            _ => Err(fake_error(
                ErrorCode::RequestUnknownOp,
                Phase::Parse,
                format!("fake backend has no op `{op}`"),
            )),
        }
    }

    fn release(&self, held: &stage_driver::backend::Held) -> Result<(), StageError> {
        let mut state = self.state();
        while state.release_blocked {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        if state.buttons.remove(&held.key) {
            state.button_ups += 1;
        }
        self.changed.notify_all();
        Ok(())
    }

    fn bind_events(&self, sink: stage_driver::events::EventSink) {
        *self
            .sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sink);
    }
}

/// Fake broker link: `ready` dials instantly; `gated` blocks the dial until released, so tests can
/// connect while the agent is up but not yet brokered; `failing` refuses.
pub struct FakeBroker {
    state: Mutex<FakeBrokerState>,
    changed: std::sync::Condvar,
}

#[derive(Default)]
struct FakeBrokerState {
    dialing: bool,
    released: bool,
    refuse: bool,
}

impl FakeBroker {
    fn with(released: bool, refuse: bool) -> Self {
        Self {
            state: Mutex::new(FakeBrokerState {
                dialing: false,
                released,
                refuse,
            }),
            changed: std::sync::Condvar::new(),
        }
    }

    pub fn ready() -> Self {
        Self::with(true, false)
    }

    pub fn gated() -> Self {
        Self::with(false, false)
    }

    pub fn failing() -> Self {
        Self::with(true, true)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeBrokerState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn release(&self) {
        self.lock().released = true;
        self.changed.notify_all();
    }

    /// Block until the agent has started dialing (no timing involved).
    pub fn wait_dialing(&self) {
        let mut state = self.lock();
        while !state.dialing {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

impl stage_driver::agent::BrokerLink for FakeBroker {
    fn dial(&self) -> Result<(), StageError> {
        let mut state = self.lock();
        state.dialing = true;
        self.changed.notify_all();
        while !state.released {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        if state.refuse {
            return Err(fake_error(
                ErrorCode::SessionNotUp,
                Phase::SessionStart,
                "fake broker refused the agent",
            ));
        }
        Ok(())
    }
}
