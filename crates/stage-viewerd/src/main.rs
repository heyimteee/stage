//! `stage-viewerd`: persistent local RFB/Screen Sharing viewer per stage.

#![forbid(unsafe_code)]

use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use stage_viewerd::{RfbTransport, ViewerConfig, ViewerServer};

#[derive(Parser, Debug)]
#[command(
    name = "stage-viewerd",
    about = "Stage persistent local RFB/Screen Sharing viewer"
)]
struct Cli {
    /// Private control socket path (0600)
    #[arg(long)]
    socket: PathBuf,
    /// Durable viewer state file path
    #[arg(long)]
    state: PathBuf,
    /// Viewer generation recorded by the daemon
    #[arg(long)]
    generation: u64,
    /// Stage name this viewer belongs to
    #[arg(long)]
    stage: String,
    /// Session login epoch, when already known
    #[arg(long)]
    login_epoch: Option<u64>,
    /// Local loopback Screen Sharing/RFB host
    #[arg(long)]
    rfb_host: String,
    /// Local Screen Sharing/RFB port
    #[arg(long)]
    rfb_port: u16,
    /// Stage account name used for ARD authentication
    #[arg(long)]
    user: String,
    /// File containing the stage account password (never logged)
    #[arg(long)]
    password_file: PathBuf,
    /// RGB capture timeout in milliseconds
    #[arg(long, default_value_t = 15_000)]
    capture_timeout_ms: u64,
    /// Input coordinate scale (points to framebuffer pixels)
    #[arg(long, default_value_t = 1)]
    backing_scale: u32,
    /// Connect timeout in milliseconds
    #[arg(long, default_value_t = 10_000)]
    connect_timeout_ms: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[expect(clippy::result_large_err, reason = "stage error envelope is shared")]
fn run(cli: Cli) -> Result<(), stage_core::error::StageError> {
    let euid = stage_platform::unix::current_uid().map_err(|error| {
        stage_core::error::StageError::new(
            stage_core::error::ErrorCode::ConfigSecretMissing,
            stage_core::error::Phase::Viewer,
            format!("observe viewer effective uid: {}", error.message),
        )
    })?;
    let password = stage_platform::unix::read_private_secret_file(&cli.password_file, euid)
        .map_err(|error| {
            stage_core::error::StageError::new(
                stage_core::error::ErrorCode::ConfigSecretMissing,
                stage_core::error::Phase::Viewer,
                format!(
                    "read stage credential file {}: {}",
                    cli.password_file.display(),
                    error.message
                ),
            )
        })?;
    let password = password.trim_end_matches(['\r', '\n']).to_owned();
    let transport = RfbTransport::connect(
        &cli.rfb_host,
        cli.rfb_port,
        &cli.user,
        &password,
        cli.connect_timeout_ms,
        cli.backing_scale,
    )
    .map_err(|error| {
        let code = match error.kind {
            stage_viewerd::ViewerTransportErrorKind::Closed => {
                stage_core::error::ErrorCode::ViewerDropped
            }
            _ => stage_core::error::ErrorCode::ViewerDisconnected,
        };
        stage_core::error::StageError::new(code, stage_core::error::Phase::Viewer, error.message)
    })?;
    let config = ViewerConfig {
        socket_path: cli.socket,
        metadata_path: cli.state,
        generation: cli.generation,
        stage: cli.stage,
        login_epoch: cli.login_epoch,
        capture_timeout_ms: cli.capture_timeout_ms,
        black_fraction_threshold: 0.0005,
        connected_since: now_unix(),
    };
    let running = ViewerServer::new(config, Box::new(transport)).start()?;
    running.wait();
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("stage-viewerd: {}: {}", error.code, error.message);
            ExitCode::from(error.code.exit())
        }
    }
}
