//! The spawn gate: a Stage-owned executable mode (no interpreter, no shell, safe Rust only) that
//! sits between the supervisor's `started` ledger record and the program's `exec`.
//!
//! Protocol over the gate's stdin, which is one end of a Unix socket pair (the parent keeps the
//! other end):
//!
//! 1. the gate dups fd 0 to a close-on-exec fd (the *status fd*) and writes `READY`;
//! 2. the parent records the ledger entry, then writes `GO`; parent death closes the socket, so
//!    the gate sees EOF and exits without ever running the program;
//! 3. the gate `exec`s the exact program and argv with `stdin` on `/dev/null`, the environment,
//!    cwd and process group it was started with. `exec` replaces the process; the status fd
//!    closes with it, so the parent reads EOF on success;
//! 4. only if `exec` fails, the gate writes the raw errno (`i32`, little endian) on the status
//!    fd and exits. The program therefore never sees the socket, and no program output or exit
//!    status can be mistaken for an exec failure.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use stage_core::error::{ErrorCode, Phase, StageError};

/// First argument that selects gate mode in a host binary.
pub const SPAWN_GATE_ARG: &str = "__stage-spawn-gate";
/// Second argument that makes a gate host identify itself instead of gating.
pub const SPAWN_GATE_PROBE_ARG: &str = "--probe";
/// What a gate host prints for `--probe`.
pub const SPAWN_GATE_IDENTITY: &str = "stage-spawn-gate/1";
const EIO: i32 = 5;
pub(crate) const READY: u8 = b'R';
pub(crate) const GO: u8 = b'G';
/// Go, and remove the variable macOS adds to every process that loads libSystem's CoreFoundation
/// support, so that the program sees exactly the environment it was given.
pub(crate) const GO_WITHOUT_CF_ENCODING: u8 = b'S';
const CF_ENCODING_VAR: &str = "__CF_USER_TEXT_ENCODING";

/// A validated path to an executable that hosts the spawn gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnGate {
    path: PathBuf,
}

impl SpawnGate {
    /// Absolute, regular, executable. Anything else is a typed config error.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, StageError> {
        use std::os::unix::fs::PermissionsExt;
        let path = path.into();
        let invalid = |reason: &str| {
            StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                format!("spawn gate '{}' {reason}", path.display()),
            )
        };
        if !path.is_absolute() {
            return Err(invalid("must be an absolute path"));
        }
        let metadata = std::fs::metadata(&path)
            .map_err(|error| invalid(&format!("cannot be read ({error})")))?;
        if !metadata.is_file() {
            return Err(invalid("must be a regular file"));
        }
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(invalid("must be executable"));
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Does `path` identify itself as a gate host? (Used by test fixtures that search for one.)
    pub fn hosts_gate(path: &Path) -> bool {
        Command::new(path)
            .args([SPAWN_GATE_ARG, SPAWN_GATE_PROBE_ARG])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .is_ok_and(|output| {
                output.status.success() && output.stdout.starts_with(SPAWN_GATE_IDENTITY.as_bytes())
            })
    }
}

/// Call first thing in `main` of every binary that can host the gate. Returns normally when this
/// is not a gate invocation; otherwise it never returns.
pub fn dispatch_if_gate_invocation() {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(SPAWN_GATE_ARG)) {
        return;
    }
    std::process::exit(run_spawn_gate(args.collect()));
}

fn run_spawn_gate(args: Vec<OsString>) -> i32 {
    if args.first().map(OsString::as_os_str) == Some(std::ffi::OsStr::new(SPAWN_GATE_PROBE_ARG)) {
        return i32::from(
            std::io::stdout()
                .write_all(SPAWN_GATE_IDENTITY.as_bytes())
                .is_err(),
        );
    }
    let mut args = args.into_iter();
    let (Some(program), Some(argv0)) = (args.next(), args.next()) else {
        return 125;
    };
    let rest: Vec<OsString> = args.collect();
    let Ok(status_fd) = std::io::stdin().as_fd().try_clone_to_owned() else {
        return 125;
    };
    let mut channel = UnixStream::from(status_fd);
    if channel.write_all(&[READY]).is_err() {
        return 125;
    }
    let mut go = [0_u8; 1];
    let strip = match channel.read_exact(&mut go) {
        Ok(()) if go[0] == GO => false,
        Ok(()) if go[0] == GO_WITHOUT_CF_ENCODING => true,
        // EOF (the parent died or gave up) or garbage: never run the program.
        _ => return 125,
    };
    let mut command = Command::new(program);
    command.arg0(argv0).args(rest).stdin(Stdio::null());
    if strip {
        command.env_remove(CF_ENCODING_VAR);
    }
    let error = command.exec();
    // An exec error always carries an errno; EIO stands in for the impossible case so that the
    // parent still sees a failure rather than a success.
    let errno = match error.raw_os_error() {
        Some(errno) => errno,
        None => EIO,
    };
    drop(channel.write_all(&errno.to_le_bytes()));
    126
}
