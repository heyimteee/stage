#![forbid(unsafe_code)]

use clap::Parser;
#[cfg(feature = "fake-backend")]
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use stage_core::api::Limits;
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::mode::ModeId;
#[cfg(feature = "fake-backend")]
use stage_engine::platform::PlatformBundle;
use stage_engine::platform::{Clock, SystemClock};
use stage_engine::roots::EngineRoots;
use stage_platform::events_v2::EventLogConfig;
use staged::daemon::{Daemon, DaemonConfig, PlatformFactory};

#[derive(Parser)]
#[command(name = "staged", about = "Stage local per-user daemon (protocol v2)")]
struct Cli {
    /// Optional Stage host config file (default $STAGE_CONFIG or ~/.config/stage/stage.toml)
    #[arg(long)]
    config: Option<PathBuf>,
    /// Control socket path (default $XDG_RUNTIME_DIR/stage/control.sock)
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Explicit platform backend selection (fail closed when omitted)
    #[arg(long)]
    backend: Option<String>,
    /// Override subscription heartbeat interval in milliseconds (bounded <= 30000)
    #[arg(long)]
    heartbeat_ms: Option<u64>,
    /// Override maximum concurrent subscriptions for testing/configuration
    #[arg(long)]
    max_subscriptions: Option<usize>,
    /// Override subscriber queue frame bound
    #[arg(long)]
    subscriber_queue: Option<usize>,
    /// Override maximum wait_ms bound
    #[arg(long)]
    max_wait_ms: Option<u64>,
    /// Override input ops/sec rate limit
    #[arg(long)]
    max_input_ops_per_sec: Option<u32>,
    /// Root-owned install layout JSON for doctor installer-trust checks
    #[arg(long)]
    install_layout: Option<PathBuf>,
}

fn startup_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Preflight, message)
}

fn fake_factory(clock: Arc<dyn Clock>) -> Result<PlatformFactory, StageError> {
    #[cfg(feature = "fake-backend")]
    {
        let mut bundles: BTreeMap<ModeId, PlatformBundle> = BTreeMap::new();
        for mode in ModeId::ALL {
            let platform = stage_testkit::FakePlatform::matrix_with_clock(*mode, clock.clone());
            bundles.insert(*mode, platform.bundle());
        }
        let bundles = Arc::new(bundles);
        Ok(Arc::new(move |mode| {
            bundles.get(&mode).cloned().ok_or_else(|| {
                startup_error(
                    ErrorCode::CapabilityModeUnavailable,
                    format!("fake backend does not provide mode '{mode}'"),
                )
            })
        }))
    }
    #[cfg(not(feature = "fake-backend"))]
    {
        let _ = clock;
        Err(startup_error(
            ErrorCode::CapabilityModeUnavailable,
            "fake backend is not compiled into this build; rebuild staged with --features fake-backend",
        ))
    }
}

fn macos_factory(
    clock: Arc<dyn Clock>,
    config: Option<&std::path::Path>,
) -> Result<PlatformFactory, StageError> {
    if !cfg!(target_os = "macos") {
        return Err(startup_error(
            ErrorCode::CapabilityModeUnavailable,
            "the macOS platform backend is only available on macOS; Linux uses the deterministic fake backend",
        ));
    }
    let roots = EngineRoots::from_env();
    let platform = Arc::new(stage_macos::MacPlatform::from_config_path(
        config, roots, clock,
    )?);
    Ok(Arc::new(move |mode| {
        if mode != ModeId::Twin {
            return Err(startup_error(
                ErrorCode::CapabilityModeUnavailable,
                format!("macOS backend currently provides the twin mode, not '{mode}'"),
            ));
        }
        Ok(platform.bundle())
    }))
}

fn build_config(cli: &Cli) -> DaemonConfig {
    let mut config = DaemonConfig::default();
    config.limits = Limits {
        heartbeat_interval_ms: cli
            .heartbeat_ms
            .unwrap_or(config.limits.heartbeat_interval_ms)
            .clamp(1, 30_000),
        max_subscriptions: cli
            .max_subscriptions
            .unwrap_or(config.limits.max_subscriptions)
            .max(1),
        subscriber_queue_frames: cli
            .subscriber_queue
            .unwrap_or(config.limits.subscriber_queue_frames)
            .max(1),
        max_wait_ms: cli
            .max_wait_ms
            .unwrap_or(config.limits.max_wait_ms)
            .clamp(1, 30_000),
        max_input_ops_per_sec: cli
            .max_input_ops_per_sec
            .unwrap_or(config.limits.max_input_ops_per_sec)
            .max(1),
        ..config.limits
    };
    config.event_log = EventLogConfig {
        subscriber_queue_frames: config.limits.subscriber_queue_frames,
        ..EventLogConfig::default()
    };
    config.install_layout = cli.install_layout.clone();
    config
}

fn run(cli: Cli) -> Result<(), StageError> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let backend = cli.backend.as_deref().unwrap_or("");
    let factory = match backend {
        "fake" => fake_factory(clock.clone())?,
        "macos" => macos_factory(clock.clone(), cli.config.as_deref())?,
        "" => {
            return Err(startup_error(
                ErrorCode::CapabilityModeUnavailable,
                "no platform backend selected; pass --backend explicitly (fail closed)",
            ))
        }
        other => {
            return Err(startup_error(
                ErrorCode::CapabilityModeUnavailable,
                format!("unknown or unavailable platform backend '{other}'"),
            ))
        }
    };
    let mut config = build_config(&cli);
    let (_, redactor) = stage_platform::config::load_with_redactor(cli.config.as_deref())?;
    config.redactor = Some(redactor);
    let roots = EngineRoots::from_env();
    let daemon = Daemon::new(roots, factory, clock, config)?;
    let running = daemon.start(cli.socket)?;
    {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        drop(writeln!(
            stdout,
            "staged ready socket={}",
            running.socket_path().display()
        ));
        drop(stdout.flush());
    }
    running.join().map_err(|_| {
        startup_error(
            ErrorCode::HarnessInternalError,
            "daemon accept thread panicked",
        )
    })?;
    Ok(())
}

fn main() -> ExitCode {
    stage_engine::spawn_gate::dispatch_if_gate_invocation();
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Without a working redactor only the code is printed (fail closed).
            match stage_platform::config::neutral_redactor() {
                Ok(redactor) => eprintln!(
                    "staged: {}: {}",
                    error.code,
                    redactor.scrub_str(&error.message)
                ),
                Err(_) => eprintln!("staged: {}", error.code),
            }
            ExitCode::from(error.code.exit())
        }
    }
}
