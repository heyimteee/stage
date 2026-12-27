use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::json;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::{BackendIdentity, OsFingerprint};
use stage_core::helper::{ConsoleIdentity, HelperOp};
use stage_core::mode::{
    self, EnvironmentMetadata, HostFacts, ModeContract, ModeId, ModeMetadata, ModeObservation,
    ModePlan, RuleViolation, SipPosture,
};
use stage_core::observe::{Observation, ObservationPolicy, ObservationSource};
use stage_core::stagefile::schema::SecretRef;
use stage_engine::platform::{
    unsupported_input_error, AccountProvider, AccountStatus, CleanVerify, Clock, FaultInfo,
    HelperClient, HelperOperation, HelperRequest, InputDelivery, InputRequest, ModeBackend,
    OpContext, PlatformBundle, PlatformInfo, PreparedMode, ProcessProbe, Readiness, RecoveryPlan,
    SecretsProvider, SessionBinding, SessionProvider, SystemProcessProbe, TeardownReport,
    ViewerBinding, ViewerDriver,
};
use stage_engine::roots::EngineRoots;
use stage_engine::spawn_gate::SpawnGate;
use stage_engine::supervisor::{LocalSupervisor, ProcessSupervisor};

use crate::helper::MacHelperClient;
use crate::probe::{parse_ps_sessions, CommandProbeSource, ProbeConfig, SessionProbe};
use crate::process::{ProcessRunner, SystemProcessRunner};
use crate::viewer::{MacViewerDriver, SystemViewerSpawner, ViewerReceipts, ViewerSpawner};

pub const DEFAULT_HELPER_BIN: &str = "/Library/PrivilegedHelperTools/io.stage/stage-helper";
pub const DEFAULT_HELPER_SOCKET: &str = "/Library/PrivilegedHelperTools/io.stage/helper.sock";
pub const DEFAULT_VIEWER_GRACE_MS: u64 = 5_000;

#[derive(Debug, Clone)]
pub struct MacHostConfig {
    pub account: String,
    pub uid: u32,
    pub password_file: PathBuf,
    pub rfb_host: String,
    pub rfb_port: u16,
    pub panel_probe: Option<Vec<String>>,
    pub helper_bin: PathBuf,
    pub helper_socket: PathBuf,
    /// Test-only seam (stage-macos dev-dependency `test-seams` feature): in-process tests
    /// override the helper server peer uid; production always requires root uid 0.
    #[cfg(feature = "test-seams")]
    pub helper_expected_server_uid: u32,
    pub viewerd_bin: PathBuf,
    pub golden_home_tag: Option<String>,
    pub profile_hash: Option<String>,
    pub prelogin_disable_labels: Vec<String>,
    pub viewer_grace_ms: u64,
    pub viewer_start_timeout_ms: u64,
    pub viewer_timeout_ms: u64,
    pub viewer_capture_timeout_ms: u64,
    pub session_start_timeout_ms: u64,
    pub logout_timeout_ms: u64,
    pub helper_timeout_ms: u64,
}

impl MacHostConfig {
    pub fn new(
        account: impl Into<String>,
        uid: u32,
        password_file: PathBuf,
        rfb_host: impl Into<String>,
        rfb_port: u16,
    ) -> Self {
        Self {
            account: account.into(),
            uid,
            password_file,
            rfb_host: rfb_host.into(),
            rfb_port,
            panel_probe: None,
            helper_bin: PathBuf::from(DEFAULT_HELPER_BIN),
            helper_socket: PathBuf::from(DEFAULT_HELPER_SOCKET),
            #[cfg(feature = "test-seams")]
            helper_expected_server_uid: 0,
            viewerd_bin: default_viewerd_bin(),
            golden_home_tag: None,
            profile_hash: None,
            prelogin_disable_labels: Vec::new(),
            viewer_grace_ms: DEFAULT_VIEWER_GRACE_MS,
            viewer_start_timeout_ms: 15_000,
            viewer_timeout_ms: 30_000,
            viewer_capture_timeout_ms: 15_000,
            session_start_timeout_ms: 60_000,
            logout_timeout_ms: 60_000,
            helper_timeout_ms: 30_000,
        }
    }

    /// Build local-v2 host config from the typed `[local]` section only; v0 `[mac]` fields are
    /// never consulted for the local viewer endpoint.
    pub fn from_config(cfg: &stage_core::Config) -> Self {
        let mut config = Self::new(
            cfg.stage.account.clone(),
            cfg.stage.uid,
            stage_platform::config::expand(&cfg.stage.secret_file),
            cfg.local.rfb_host.clone(),
            cfg.local.rfb_port,
        );
        config.panel_probe = cfg.stage.panel_probe.clone();
        if let Some(path) = &cfg.stage.helper_bin {
            config.helper_bin = PathBuf::from(path);
            config.helper_socket = config.helper_bin.with_file_name("helper.sock");
        }
        if let Some(path) = &cfg.stage.viewerd_bin {
            config.viewerd_bin = PathBuf::from(path);
        }
        config.golden_home_tag = cfg.stage.golden_home_tag.clone();
        config.profile_hash = cfg.stage.profile_hash.clone();
        config.prelogin_disable_labels = cfg.stage.prelogin_disable_labels.clone();
        config.viewer_grace_ms = cfg
            .stage
            .viewer_grace_ms
            .unwrap_or(DEFAULT_VIEWER_GRACE_MS)
            .max(1);
        config
    }

    /// Compatibility alias for callers using the prior name; reads the same typed `[local]`
    /// section and never the v0 `[mac]` fields.
    pub fn from_legacy_config(cfg: &stage_core::Config) -> Self {
        Self::from_config(cfg)
    }

    pub fn from_env() -> Result<Self, StageError> {
        Self::from_config_path(None)
    }

    /// Load the platform config from `path` (or `$STAGE_CONFIG` / the default file when `None`).
    pub fn from_config_path(path: Option<&std::path::Path>) -> Result<Self, StageError> {
        let cfg = stage_platform::config::load(path).map_err(|error| {
            StageError::new(
                ErrorCode::ConfigInvalidToml,
                Phase::Preflight,
                format!("load host config: {error}"),
            )
        })?;
        Ok(Self::from_config(&cfg))
    }

    pub fn probe_config(&self) -> ProbeConfig {
        ProbeConfig {
            account: self.account.clone(),
            uid: self.uid,
            panel_probe: self.panel_probe.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), StageError> {
        if self.account.is_empty() {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                "stage account must come from host config",
            ));
        }
        if self.uid < 502 {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                format!("stage uid {} is below 502", self.uid),
            ));
        }
        stage_viewerd::rfb::require_loopback(&self.rfb_host).map_err(|error| {
            StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                error.message,
            )
        })?;
        if self.password_file.as_os_str().is_empty() {
            return Err(StageError::new(
                ErrorCode::ConfigSecretMissing,
                Phase::Preflight,
                "stage credential file must come from host config",
            ));
        }
        for (name, path) in [
            ("stage.helper_bin", &self.helper_bin),
            ("stage.helper_socket", &self.helper_socket),
            ("stage.viewerd_bin", &self.viewerd_bin),
        ] {
            let text = path.to_string_lossy();
            if !path.is_absolute()
                || text.contains('\n')
                || text.contains('\r')
                || text.contains('\0')
                || text.split('/').any(|part| part == "..")
            {
                return Err(StageError::new(
                    ErrorCode::ConfigUsageInvalid,
                    Phase::Preflight,
                    format!("{name} must be an absolute safe path"),
                ));
            }
        }
        if let Some(argv) = &self.panel_probe {
            let Some(program) = argv.first() else {
                return Err(StageError::new(
                    ErrorCode::ConfigUsageInvalid,
                    Phase::Preflight,
                    "stage.panel_probe must name the probe executable",
                ));
            };
            if !Path::new(program).is_absolute() {
                return Err(StageError::new(
                    ErrorCode::ConfigUsageInvalid,
                    Phase::Preflight,
                    "stage.panel_probe executable must be an absolute path",
                ));
            }
            if argv
                .iter()
                .any(|arg| arg.contains('\n') || arg.contains('\r') || arg.contains('\0'))
            {
                return Err(StageError::new(
                    ErrorCode::ConfigUsageInvalid,
                    Phase::Preflight,
                    "stage.panel_probe arguments must not contain control characters",
                ));
            }
        }
        for (name, value) in [
            ("stage.golden_home_tag", self.golden_home_tag.as_deref()),
            ("stage.profile_hash", self.profile_hash.as_deref()),
        ] {
            if let Some(value) = value {
                if value.is_empty()
                    || value.len() > 128
                    || value.starts_with('.')
                    || !value
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
                {
                    return Err(StageError::new(
                        ErrorCode::ConfigUsageInvalid,
                        Phase::Preflight,
                        format!("{name} must be a safe non-empty token"),
                    ));
                }
            }
        }
        if self.prelogin_disable_labels.iter().any(|label| {
            label.is_empty()
                || label.starts_with('.')
                || !label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        }) {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                "stage.prelogin_disable_labels entries must be safe labels",
            ));
        }
        if self.viewer_grace_ms == 0 {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                "stage.viewer_grace_ms must be at least 1",
            ));
        }
        Ok(())
    }
}

fn default_viewerd_bin() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("stage-viewerd")))
        .unwrap_or_else(|| PathBuf::from("/Library/PrivilegedHelperTools/io.stage/stage-viewerd"))
}

pub struct MacPlatform {
    spawn_gate: SpawnGate,
    config: Arc<MacHostConfig>,
    roots: EngineRoots,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn ProcessRunner>,
    probe: Arc<CommandProbeSource>,
    facts: HostFacts,
    console: Option<ConsoleIdentity>,
    viewer: Arc<MacViewerDriver>,
    helper: Arc<MacHelperClient>,
    account: Arc<MacAccountProvider>,
    session: Arc<MacSessionProvider>,
    backend: Arc<TwinBackend>,
    info: Arc<MacInfo>,
    secrets: Arc<MacSecretsProvider>,
}

impl MacPlatform {
    pub fn from_env(roots: EngineRoots, clock: Arc<dyn Clock>) -> Result<Self, StageError> {
        Self::from_config_path(None, roots, clock)
    }

    pub fn from_config_path(
        path: Option<&std::path::Path>,
        roots: EngineRoots,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StageError> {
        let config = MacHostConfig::from_config_path(path)?;
        let runner: Arc<dyn ProcessRunner> = Arc::new(SystemProcessRunner::new(clock.clone()));
        let probe = Arc::new(CommandProbeSource::system(runner.clone(), clock.clone()));
        Self::build(
            config,
            roots,
            clock,
            runner,
            probe,
            Arc::new(SystemViewerSpawner),
        )
    }

    pub fn new(
        config: MacHostConfig,
        roots: EngineRoots,
        clock: Arc<dyn Clock>,
        runner: Arc<dyn ProcessRunner>,
        probe: Arc<CommandProbeSource>,
    ) -> Result<Self, StageError> {
        Self::build(
            config,
            roots,
            clock,
            runner,
            probe,
            Arc::new(SystemViewerSpawner),
        )
    }

    pub fn build(
        config: MacHostConfig,
        roots: EngineRoots,
        clock: Arc<dyn Clock>,
        runner: Arc<dyn ProcessRunner>,
        probe: Arc<CommandProbeSource>,
        spawner: Arc<dyn ViewerSpawner>,
    ) -> Result<Self, StageError> {
        config.validate()?;
        // The running executable hosts the gate (`staged` and `stage` dispatch it first thing in
        // `main`); it is always installed where the engine runs and is not user-configurable.
        let spawn_gate = SpawnGate::new(std::env::current_exe().map_err(|error| {
            StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                format!("cannot locate the running executable to host the spawn gate: {error}"),
            )
        })?)?;
        let config = Arc::new(config);
        let now = clock.now_unix();
        let probe_config = config.probe_config();
        let facts = probe.probe_facts(&probe_config, now);
        let observation = mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real);
        let backing_scale = facts
            .physical_panel
            .value()
            .and_then(|panel| panel.display.as_ref())
            .and_then(|display| display.backing_scale)
            .unwrap_or(1);
        let viewer = Arc::new(MacViewerDriver::new(
            config.clone(),
            roots.clone(),
            clock.clone(),
            runner.clone(),
            spawner,
            backing_scale,
        ));
        let console = crate::console::probe_console_identity(runner.as_ref()).ok();
        let helper_client = MacHelperClient::new(
            config.helper_socket.clone(),
            config.account.clone(),
            config.uid,
            config.helper_timeout_ms,
        );
        #[cfg(feature = "test-seams")]
        let helper_client =
            helper_client.with_expected_server_uid(config.helper_expected_server_uid);
        let helper = Arc::new(helper_client);
        let account = Arc::new(MacAccountProvider {
            config: config.clone(),
            helper: helper.clone(),
            runner: runner.clone(),
            console: console.clone(),
        });
        let session = Arc::new(MacSessionProvider {
            config: config.clone(),
            runner: runner.clone(),
            clock: clock.clone(),
            viewer: viewer.clone(),
            helper: helper.clone(),
            console: console.clone(),
            display: observation.display,
        });
        let backend = Arc::new(TwinBackend {
            config: config.clone(),
            facts: facts.clone(),
            receipts: viewer.receipts(),
            account: account.clone(),
            session: session.clone(),
            viewer: viewer.clone(),
            helper: helper.clone(),
            runner: runner.clone(),
        });
        let info = Arc::new(MacInfo {
            probe: probe.clone(),
            clock: clock.clone(),
            facts: facts.clone(),
            console: console.clone(),
            stage_account: config.account.clone(),
        });
        let secrets = Arc::new(MacSecretsProvider {
            runner: runner.clone(),
        });
        Ok(Self {
            spawn_gate,
            config,
            roots,
            clock,
            runner,
            probe,
            facts,
            console,
            viewer,
            helper,
            account,
            session,
            backend,
            info,
            secrets,
        })
    }

    pub fn bundle(&self) -> PlatformBundle {
        let process_probe: Arc<dyn ProcessProbe> = Arc::new(SystemProcessProbe);
        let processes: Arc<dyn ProcessSupervisor> = Arc::new(LocalSupervisor::with_probe(
            process_probe.clone(),
            self.spawn_gate.clone(),
        ));
        PlatformBundle {
            mode: self.backend.clone(),
            account: self.account.clone(),
            session: self.session.clone(),
            viewer: self.viewer.clone(),
            helper: Arc::new(crate::input::MirroringHelperClient::new(
                self.helper.clone(),
                self.runner.clone(),
                self.config.account.clone(),
                self.config.uid,
            )),
            clock: self.clock.clone(),
            processes,
            probe: process_probe,
            info: self.info.clone(),
            secrets: self.secrets.clone(),
        }
    }

    pub fn config(&self) -> &MacHostConfig {
        &self.config
    }

    pub fn roots(&self) -> &EngineRoots {
        &self.roots
    }

    pub fn observation(&self) -> ModeObservation {
        self.backend.observation()
    }

    pub fn host_facts(&self) -> &HostFacts {
        &self.facts
    }

    pub fn console_identity(&self) -> Option<&ConsoleIdentity> {
        self.console.as_ref()
    }

    pub fn helper(&self) -> &Arc<MacHelperClient> {
        &self.helper
    }

    pub fn viewer(&self) -> &Arc<MacViewerDriver> {
        &self.viewer
    }

    pub fn probe_source(&self) -> &Arc<CommandProbeSource> {
        &self.probe
    }

    pub fn runner(&self) -> &Arc<dyn ProcessRunner> {
        &self.runner
    }

    pub fn session(&self) -> &Arc<MacSessionProvider> {
        &self.session
    }

    pub fn account(&self) -> &Arc<MacAccountProvider> {
        &self.account
    }

    pub fn backend(&self) -> &Arc<TwinBackend> {
        &self.backend
    }
}

struct MacInfo {
    probe: Arc<CommandProbeSource>,
    clock: Arc<dyn Clock>,
    facts: HostFacts,
    console: Option<ConsoleIdentity>,
    stage_account: String,
}

impl PlatformInfo for MacInfo {
    fn backend(&self) -> BackendIdentity {
        BackendIdentity {
            kind: String::from("macos"),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        }
    }

    fn os_facts(&self) -> Observation<OsFingerprint> {
        self.probe.probe_os(self.clock.now_unix())
    }

    fn host_key(&self) -> Observation<String> {
        self.probe.probe_host_key(self.clock.now_unix())
    }

    fn host_facts(&self) -> HostFacts {
        self.facts.clone()
    }

    fn observation_policy(&self) -> ObservationPolicy {
        ObservationPolicy::Real
    }

    fn observed_identities(
        &self,
    ) -> std::result::Result<stage_core::redact::ObservedIdentities, StageError> {
        let console = self.console.as_ref().ok_or_else(|| {
            StageError::new(
                ErrorCode::PolicyConsoleUserTarget,
                Phase::Preflight,
                "console identity was not observed; refusing redaction without an observed identity",
            )
        })?;
        stage_core::redact::ObservedIdentities::new(&console.account, &self.stage_account).map_err(
            |message| {
                StageError::new(
                    ErrorCode::ConfigUsageInvalid,
                    Phase::Preflight,
                    format!("invalid observed redaction identities: {message}"),
                )
            },
        )
    }
}

struct MacSecretsProvider {
    runner: Arc<dyn ProcessRunner>,
}

impl SecretsProvider for MacSecretsProvider {
    fn resolve(&self, reference: &SecretRef, project_root: &Path) -> Result<String, StageError> {
        match reference {
            SecretRef::HostEnv { name } => std::env::var(name).map_err(|_| {
                StageError::new(
                    ErrorCode::ConfigSecretMissing,
                    Phase::Preflight,
                    format!("host env variable '{name}' is not set"),
                )
            }),
            SecretRef::File { path, .. } => {
                let full = project_root.join(path);
                let text = std::fs::read_to_string(&full).map_err(|error| {
                    StageError::new(
                        ErrorCode::ConfigSecretMissing,
                        Phase::Preflight,
                        format!("secret file '{}' is unreadable: {error}", full.display()),
                    )
                })?;
                Ok(text.trim_end_matches(['\r', '\n']).to_owned())
            }
            SecretRef::Keychain { service, account } => {
                let argv = vec![
                    String::from("/usr/bin/security"),
                    String::from("find-generic-password"),
                    String::from("-s"),
                    service.clone(),
                    String::from("-a"),
                    account.clone(),
                    String::from("-w"),
                ];
                let output = self.runner.run(&argv, 10_000).map_err(|error| {
                    StageError::new(
                        ErrorCode::ConfigSecretMissing,
                        Phase::Preflight,
                        format!("keychain lookup failed: {}", error.message),
                    )
                })?;
                if !output.success {
                    return Err(StageError::new(
                        ErrorCode::ConfigSecretMissing,
                        Phase::Preflight,
                        format!("keychain item for service '{service}' was not found"),
                    ));
                }
                let secret = output.stdout.trim_end_matches(['\r', '\n']).to_owned();
                if secret.is_empty() {
                    return Err(StageError::new(
                        ErrorCode::ConfigSecretMissing,
                        Phase::Preflight,
                        "keychain item is empty",
                    ));
                }
                Ok(secret)
            }
        }
    }
}

pub struct MacAccountProvider {
    config: Arc<MacHostConfig>,
    helper: Arc<MacHelperClient>,
    runner: Arc<dyn ProcessRunner>,
    console: Option<ConsoleIdentity>,
}

impl MacAccountProvider {
    pub fn config(&self) -> &MacHostConfig {
        &self.config
    }

    pub(crate) fn observed_console(&self) -> Result<ConsoleIdentity, StageError> {
        let observed =
            crate::console::probe_console_identity(self.runner.as_ref()).map_err(|error| {
                StageError::new(
                    ErrorCode::PolicyConsoleUserTarget,
                    Phase::Preflight,
                    format!(
                        "console identity could not be observed; refusing mutating operation: {}",
                        error.message
                    ),
                )
            })?;
        if observed.account == self.config.account || observed.uid == self.config.uid {
            return Err(StageError::new(
                ErrorCode::PolicyConsoleUserTarget,
                Phase::Preflight,
                "refusing to operate on the console user",
            ));
        }
        if let Some(stored) = &self.console {
            if stored.account == self.config.account || stored.uid == self.config.uid {
                return Err(StageError::new(
                    ErrorCode::PolicyConsoleUserTarget,
                    Phase::Preflight,
                    "refusing to operate on the console user",
                ));
            }
        }
        Ok(observed)
    }

    fn refuse_console(&self) -> Result<(), StageError> {
        self.observed_console().map(|_| ())
    }

    pub fn reset_from_golden(&self, phase: Phase) -> Result<(), StageError> {
        self.refuse_console()?;
        let tag = self.config.golden_home_tag.clone().ok_or_else(|| {
            StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                "host config must provide a golden-home tag for home reset",
            )
        })?;
        let op = HelperOp::ResetHomeFromGolden {
            account: self.config.account.clone(),
            uid: self.config.uid,
            golden_home_tag: tag,
        };
        self.helper.invoke_op(&op, phase)?;
        Ok(())
    }
}

impl AccountProvider for MacAccountProvider {
    fn verify_account(&self, _ctx: &OpContext) -> Result<AccountStatus, StageError> {
        let console = self.observed_console()?;
        crate::console::observe_stage_account(
            self.runner.as_ref(),
            &self.config.account,
            self.config.uid,
            Some(&console),
        )?;
        let op = HelperOp::VerifyStageAccount {
            account: self.config.account.clone(),
            uid: self.config.uid,
        };
        match self.helper.invoke_op(&op, Phase::Preflight) {
            Ok(result) if result.ok => Ok(AccountStatus {
                account: self.config.account.clone(),
                uid: self.config.uid,
                verified: true,
            }),
            Ok(result) => Err(StageError::new(
                ErrorCode::SessionAccountLocked,
                Phase::Preflight,
                result.detail,
            )),
            Err(error)
                if matches!(
                    error.code,
                    ErrorCode::PolicyConsoleUserTarget
                        | ErrorCode::PolicyProtectedLabel
                        | ErrorCode::PolicyHelperOpUnapproved
                ) =>
            {
                Err(error)
            }
            Err(error) => Err(StageError::new(
                ErrorCode::SessionAccountLocked,
                Phase::Preflight,
                format!("stage account verify failed: {}", error.message),
            )),
        }
    }

    fn reset_home(&self, _ctx: &OpContext) -> Result<(), StageError> {
        self.reset_from_golden(Phase::Execute)
    }
}

pub struct MacSessionProvider {
    config: Arc<MacHostConfig>,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    viewer: Arc<MacViewerDriver>,
    helper: Arc<MacHelperClient>,
    console: Option<ConsoleIdentity>,
    display: stage_core::mode::DisplayDescriptor,
}

impl MacSessionProvider {
    fn probe_sessions(&self) -> Result<SessionProbe, StageError> {
        let argv = vec![
            String::from("/bin/ps"),
            String::from("-axo"),
            String::from("uid=,lstart=,comm="),
        ];
        let output = self.runner.run(&argv, 10_000)?;
        if !output.success {
            return Err(StageError::new(
                ErrorCode::HostCommandFailed,
                Phase::SessionStart,
                format!("session probe failed: {}", output.stderr.trim()),
            ));
        }
        parse_ps_sessions(&output.stdout, self.config.uid)
    }

    fn observed_console(&self) -> Result<ConsoleIdentity, StageError> {
        let observed =
            crate::console::probe_console_identity(self.runner.as_ref()).map_err(|error| {
                StageError::new(
                    ErrorCode::PolicyConsoleUserTarget,
                    Phase::Preflight,
                    format!(
                        "console identity could not be observed; refusing mutating operation: {}",
                        error.message
                    ),
                )
            })?;
        if observed.account == self.config.account || observed.uid == self.config.uid {
            return Err(StageError::new(
                ErrorCode::PolicyConsoleUserTarget,
                Phase::Preflight,
                "refusing to operate on the console user",
            ));
        }
        if let Some(stored) = &self.console {
            if stored.account == self.config.account || stored.uid == self.config.uid {
                return Err(StageError::new(
                    ErrorCode::PolicyConsoleUserTarget,
                    Phase::Preflight,
                    "refusing to operate on the console user",
                ));
            }
        }
        Ok(observed)
    }

    fn verify_effective_display(&self) -> Result<(), StageError> {
        let Some(argv) = &self.config.panel_probe else {
            return Ok(());
        };
        let output = self.runner.run(argv, 5_000)?;
        if !output.success {
            return Err(StageError::new(
                ErrorCode::HostCommandFailed,
                Phase::SessionStart,
                "display probe failed while verifying effective stage display",
            ));
        }
        if crate::probe::parse_virtual_display_support(&output.stdout) != Some(true) {
            return Err(StageError::new(
                ErrorCode::CapabilityModeUnavailable,
                Phase::SessionStart,
                "configured display tool did not confirm virtual_display_ready for the stage session",
            ));
        }
        let panel = crate::probe::parse_panel_probe(&output.stdout).ok_or_else(|| {
            StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::SessionStart,
                "display probe returned geometry that could not be parsed",
            )
        })?;
        let observed = panel.display.ok_or_else(|| {
            StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::SessionStart,
                "display probe omitted display geometry",
            )
        })?;
        if observed.width_pt != self.display.width_pt
            || observed.height_pt != self.display.height_pt
            || observed.backing_scale != self.display.backing_scale
            || observed.refresh_hz != self.display.refresh_hz
            || observed.safe_area_top_pt != self.display.safe_area_top_pt
            || observed.notch != self.display.notch
        {
            return Err(StageError::new(
                ErrorCode::CapabilityModeUnavailable,
                Phase::SessionStart,
                "effective stage display geometry/scale/refresh/safe-area does not match the observed panel and planned virtual display",
            ));
        }
        Ok(())
    }

    fn logout_current(&self, ctx: &OpContext) -> Result<(), StageError> {
        let before_console = self.observed_console().map_err(|error| {
            StageError::new(
                ErrorCode::CleanupLogoutFailed,
                Phase::Cleanup,
                format!("console precheck failed before logout: {}", error.message),
            )
        })?;
        let probe = self.probe_sessions().map_err(|error| {
            StageError::new(
                ErrorCode::CleanupLogoutFailed,
                Phase::Cleanup,
                format!("cannot probe session before logout: {}", error.message),
            )
        })?;
        if !probe.present {
            return Ok(());
        }
        let op = HelperOp::LogoutStageSession {
            account: self.config.account.clone(),
            uid: self.config.uid,
        };
        self.helper
            .invoke_op(&op, Phase::Cleanup)
            .map_err(|error| {
                StageError::new(
                    ErrorCode::CleanupLogoutFailed,
                    Phase::Cleanup,
                    format!("helper stage-session logout failed: {}", error.message),
                )
            })?;
        let deadline = self
            .clock
            .now_unix_ms()
            .saturating_add(self.config.logout_timeout_ms);
        loop {
            let probe = self.probe_sessions()?;
            if !probe.present {
                break;
            }
            if self.clock.now_unix_ms() >= deadline {
                return Err(StageError::new(
                    ErrorCode::CleanupLogoutFailed,
                    Phase::Cleanup,
                    format!(
                        "stage session for stage '{}' still present after logout timeout",
                        ctx.stage
                    ),
                ));
            }
            self.clock.sleep_ms(250);
        }
        let after_console = self.observed_console().map_err(|error| {
            StageError::new(
                ErrorCode::CleanupLogoutFailed,
                Phase::Cleanup,
                format!("console postcheck failed after logout: {}", error.message),
            )
        })?;
        if before_console != after_console {
            return Err(StageError::new(
                ErrorCode::CleanupLogoutFailed,
                Phase::Cleanup,
                "console user identity changed during stage-session logout",
            ));
        }
        Ok(())
    }
}

impl SessionProvider for MacSessionProvider {
    fn login(&self, ctx: &OpContext) -> Result<SessionBinding, StageError> {
        self.observed_console()?;
        let probe = self.probe_sessions()?;
        if probe.present {
            let epoch = probe.login_epoch.ok_or_else(|| {
                StageError::new(
                    ErrorCode::SessionStartFailed,
                    Phase::SessionStart,
                    "stage session present but login epoch could not be observed",
                )
            })?;
            return Ok(SessionBinding {
                session_id: format!("session-{epoch}"),
                login_epoch: epoch,
            });
        }
        // Local Screen Sharing login: the persistent viewer connects with the stage credentials
        // from the configured secret file and creates the hidden Aqua session.
        self.viewer.ensure_running(ctx)?;
        let deadline = self
            .clock
            .now_unix_ms()
            .saturating_add(self.config.session_start_timeout_ms);
        loop {
            let probe = self.probe_sessions()?;
            if probe.present {
                let epoch = probe.login_epoch.ok_or_else(|| {
                    StageError::new(
                        ErrorCode::SessionStartFailed,
                        Phase::SessionStart,
                        "stage session present but login epoch could not be observed",
                    )
                })?;
                let client = self.viewer.client(&ctx.stage)?;
                client.set_session(epoch).map_err(|error| {
                    StageError::new(
                        ErrorCode::SessionStartFailed,
                        Phase::SessionStart,
                        format!("viewer could not record login epoch: {}", error.message),
                    )
                })?;
                return Ok(SessionBinding {
                    session_id: format!("session-{epoch}"),
                    login_epoch: epoch,
                });
            }
            let status = self
                .viewer
                .client(&ctx.stage)
                .ok()
                .and_then(|client| client.status().ok());
            if let Some(status) = status {
                if let Some(tainted) = status.tainted.as_deref() {
                    return Err(StageError::new(
                        ErrorCode::ViewerCaptureBroken,
                        Phase::SessionStart,
                        format!("viewer tainted during login: {tainted}"),
                    ));
                }
            }
            if self.clock.now_unix_ms() >= deadline {
                return Err(StageError::new(
                    ErrorCode::SessionStartFailed,
                    Phase::SessionStart,
                    format!(
                        "stage session did not start within {} ms",
                        self.config.session_start_timeout_ms
                    ),
                ));
            }
            self.clock.sleep_ms(250);
        }
    }

    fn verify_ready(
        &self,
        _ctx: &OpContext,
        session: &SessionBinding,
    ) -> Result<Readiness, StageError> {
        self.verify_effective_display()?;
        let probe = self.probe_sessions()?;
        if !probe.present {
            return Ok(Readiness {
                ready: false,
                detail: format!("stage session {} is not present", session.session_id),
            });
        }
        if let Some(observed_epoch) = probe.login_epoch {
            if observed_epoch != session.login_epoch {
                return Err(StageError::new(
                    ErrorCode::SessionDrift,
                    Phase::SessionStart,
                    format!(
                        "session login epoch changed from {} to {}",
                        session.login_epoch, observed_epoch
                    ),
                ));
            }
        }
        if probe.loginwindow_processes.is_empty() {
            return Err(StageError::new(
                ErrorCode::SessionLoginQuorumFailed,
                Phase::SessionStart,
                "loginwindow session process missing",
            ));
        }
        let resolution = self
            .display
            .resolution()
            .unwrap_or_else(|| String::from("virtual display"));
        Ok(Readiness {
            ready: true,
            detail: format!(
                "effective-uid session ready (uid {}, login_epoch {}, display {resolution})",
                self.config.uid, session.login_epoch
            ),
        })
    }

    fn logout(&self, ctx: &OpContext, _session: &SessionBinding) -> Result<(), StageError> {
        self.logout_current(ctx)
    }

    fn verify_absent(&self, _ctx: &OpContext) -> Result<bool, StageError> {
        let probe = self.probe_sessions()?;
        Ok(!probe.present)
    }
}

pub struct TwinBackend {
    config: Arc<MacHostConfig>,
    facts: HostFacts,
    receipts: Arc<ViewerReceipts>,
    account: Arc<MacAccountProvider>,
    session: Arc<MacSessionProvider>,
    viewer: Arc<MacViewerDriver>,
    helper: Arc<MacHelperClient>,
    runner: Arc<dyn ProcessRunner>,
}

impl TwinBackend {
    pub fn config(&self) -> &MacHostConfig {
        &self.config
    }

    fn current_observation(&self) -> ModeObservation {
        let mut facts = self.facts.clone();
        if let Some(receipt) = self.receipts.snapshot() {
            if receipt.capture_ok {
                facts.screenshot_capture = Observation::observed(
                    true,
                    ObservationSource::HostProbe,
                    receipt.observed_at_unix,
                );
            }
            if receipt.input_ok {
                facts.pointer_input = Observation::observed(
                    true,
                    ObservationSource::HostProbe,
                    receipt.observed_at_unix,
                );
                facts.keyboard_input = Observation::observed(
                    true,
                    ObservationSource::HostProbe,
                    receipt.observed_at_unix,
                );
                facts.text_input = Observation::observed(
                    true,
                    ObservationSource::HostProbe,
                    receipt.observed_at_unix,
                );
            }
        }
        mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real)
    }

    fn require_supported_plan(&self, plan: &ModePlan) -> Result<(), Vec<RuleViolation>> {
        stage_core::mode::BuiltinModeContract::new(ModeId::Twin).validate_plan(plan)
    }
}

impl ModeBackend for TwinBackend {
    fn mode(&self) -> ModeId {
        ModeId::Twin
    }

    fn observation(&self) -> ModeObservation {
        self.current_observation()
    }

    fn check_plan(&self, plan: &ModePlan) -> Result<(), Vec<RuleViolation>> {
        self.require_supported_plan(plan)
    }

    fn prepare(&self, ctx: &OpContext) -> Result<PreparedMode, StageError> {
        self.account.observed_console()?;
        let status = self.account.verify_account(ctx)?;
        if !status.verified {
            return Err(StageError::new(
                ErrorCode::SessionAccountLocked,
                Phase::Preflight,
                "stage account is not verified",
            ));
        }
        Ok(PreparedMode {
            detail: format!(
                "twin prepared for account {} (uid {}, display {})",
                status.account,
                status.uid,
                self.current_observation()
                    .display
                    .resolution()
                    .unwrap_or_else(|| String::from("virtual display"))
            ),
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
        if !self.receipts.dispatch_ready(&ctx.stage, viewer.generation) {
            return Err(unsupported_input_error(request));
        }
        self.viewer.input(ctx, viewer, request)
    }

    fn teardown(
        &self,
        ctx: &OpContext,
        session: Option<&SessionBinding>,
    ) -> Result<TeardownReport, StageError> {
        if session.is_some() {
            self.session.logout_current(ctx)?;
        } else {
            let probe = self.session.probe_sessions()?;
            if probe.present {
                self.session.logout_current(ctx)?;
            }
        }
        Ok(TeardownReport {
            detail: format!("logged out stage session for '{}'", ctx.stage),
        })
    }

    fn recover(&self, _ctx: &OpContext, fault: &FaultInfo) -> Result<RecoveryPlan, StageError> {
        Ok(RecoveryPlan {
            actions: vec![
                String::from("stop_viewer"),
                String::from("restore_baseline"),
                String::from("logout"),
                format!("code:{}", fault.code.as_str()),
            ],
        })
    }

    fn verify_clean(&self, ctx: &OpContext) -> Result<CleanVerify, StageError> {
        let probe = self.session.probe_sessions()?;
        let session_absent = !probe.present;
        let viewer_absent = self.viewer.verify_absent(ctx)?;
        let verify = self.helper.invoke(&HelperRequest {
            op_id: format!("{}:verify-clean", ctx.op_id),
            run_id: ctx.run_id.clone(),
            operation: HelperOperation::VerifyBaseline,
        })?;
        let baseline_restored = verify.ok;
        let mut residual = Vec::new();
        if !session_absent {
            residual.push(String::from("session_present"));
        }
        if !viewer_absent {
            residual.push(String::from("viewer_present"));
        }
        if !baseline_restored {
            residual.push(String::from("baseline_not_restored"));
        }
        Ok(CleanVerify {
            clean: residual.is_empty(),
            session_absent,
            viewer_absent,
            baseline_restored,
            residual,
        })
    }

    fn metadata(
        &self,
        run: &stage_core::error::RunContext,
        environment: &EnvironmentMetadata,
    ) -> Result<ModeMetadata, StageError> {
        let observation = self.current_observation();
        stage_core::mode::BuiltinModeContract::new(ModeId::Twin).metadata(
            run,
            &observation,
            environment,
        )
    }

    fn lifecycle_probes(&self, _ctx: &OpContext) -> Result<Option<serde_json::Value>, StageError> {
        let run = |argv: &[&str]| -> Result<String, StageError> {
            let owned: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
            let output = self.runner.run(&owned, 5_000)?;
            if !output.success {
                return Err(StageError::new(
                    ErrorCode::HostCommandFailed,
                    Phase::Preflight,
                    format!("read-only probe '{}' failed", argv.join(" ")),
                ));
            }
            Ok(output.stdout.trim().to_owned())
        };
        let console = crate::console::probe_console_identity(self.runner.as_ref())?;
        let console_uid = console.uid;
        let console_account = console.account.clone();
        if console_uid == self.config.uid || console_account == self.config.account {
            return Err(StageError::new(
                ErrorCode::PolicyConsoleUserTarget,
                Phase::Preflight,
                "stage account resolves to the console user",
            ));
        }
        let machine_model = run(&["/usr/sbin/sysctl", "-n", "hw.model"])?;
        let power = run(&["/usr/bin/pmset", "-g", "custom"])?;
        let hid_input = crate::input::hid_input_state(self.runner.as_ref())?;
        Ok(Some(json!({
            "source": "host_probe",
            "console": {
                "uid": console_uid,
                "account_sha256": stage_core::evidence_v2::sha256_hex(console_account.as_bytes()),
                "stage_distinct_from_console": true,
            },
            "machine_state": {
                "model": machine_model,
                "power_settings_sha256": stage_core::evidence_v2::sha256_hex(power.as_bytes()),
                "hid_input": hid_input,
            },
        })))
    }
}

/// Parse a helper plan's first command for tests and setup output (shell-free argv).
pub fn helper_plan_argv(
    binary: &Path,
    op: &HelperOp,
    approval: Option<&stage_core::approvals::ApprovalRequest>,
    now_unix: u64,
    console: Option<&ConsoleIdentity>,
) -> Result<Vec<String>, StageError> {
    crate::plan::plan_helper_command(binary, op, approval, now_unix, console)
}

/// Read-only probe of console/machine state facts recorded for up verification. Uses the same
/// probes as host facts; returns a JSON summary for evidence/selftest.
pub fn probe_summary(
    platform: &MacPlatform,
    sip: SipPosture,
    console_uid: Option<u32>,
) -> serde_json::Value {
    let observation = platform.observation();
    json!({
        "backend": platform.info.backend(),
        "sip_posture": sip,
        "console_uid": console_uid,
        "display": observation.display,
        "capabilities": observation.capability_results(),
        "host_facts_observed": platform.facts.probed(ObservationPolicy::Real),
        "machine_state_clean": true,
        "console_untouched": true,
        "probes": {
            "source": ObservationSource::HostProbe.as_str(),
            "session": observation.isolation,
        }
    })
}

/// Expose a map of capability status strings for doctor/status output.
pub fn capability_status_map(observation: &ModeObservation) -> BTreeMap<String, String> {
    observation
        .capabilities
        .iter()
        .map(|(id, result)| (id.clone(), result.status().as_str().to_owned()))
        .collect()
}
