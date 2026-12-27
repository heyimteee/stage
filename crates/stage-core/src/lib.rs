//! Stage core: configuration, guarded job transport, console snapshots, evidence bundles.
//! Everything here talks to the Mac over `ssh <mac.ssh_host>` as the console user; jobs reach the
//! stage account only through the shared jobs folder and the in-stage runner.
#![forbid(unsafe_code)]

pub mod api;
pub mod apply;
pub mod approvals;
pub mod composite;
pub mod config;
pub mod doctor;
pub mod durable;
pub mod error;
pub mod events;
pub mod evidence;
pub mod evidence_v2;
pub mod export;
pub mod guard;
pub mod helper;
pub mod io_retry;
pub mod job;
pub mod lease;
pub mod lifecycle;
pub mod mac;
pub mod metrics;
pub mod mode;
pub mod observe;
pub mod profile;
pub mod redact;
pub mod registry;
pub mod security;
pub mod shadow;
pub mod shellquote;
pub mod sip;
pub mod stagefile;

pub use config::Config;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("config: {0}")]
    Config(String),
    #[error("guard refused:\n  {}", .0.join("\n  "))]
    Refused(Vec<String>),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("ssh/command failed: {0}")]
    Command(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Stage(Box<crate::error::StageError>),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Local timestamp used in ids and logs: 20261212-191500.
pub fn stamp() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
}
