//! Server core: bring-up (contract §2.2), per-connection auth and dispatch (§2.4).

use std::collections::BTreeMap;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;

use nix::errno::Errno;
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use serde_json::json;
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::redact::Redactor;
use stage_platform::process::ProcessIdentity;
use stage_platform::{paths, secure_fs, store, unix};

use crate::backend::DriverBackend;
use crate::conn;
use crate::journal::Journal;
use crate::limits::{self, Timeouts};
use crate::token::{DriverToken, Entropy};

pub const READY_SCHEMA_VERSION: u32 = 1;
const READY_FILE: &str = "ready.json";
const TOKEN_FILE: &str = "token";
const SOCKET_FILE: &str = "driver.sock";
const DRIVER_DIR_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;

/// The agent's channel to the engine. Until it is up no client is served (§2.2 step 8); the
/// production dial lands with the engine broker in slice 3.
pub trait BrokerLink: Send + Sync {
    fn dial(&self) -> Result<(), StageError>;
}

pub struct AgentConfig {
    pub run_id: String,
    pub session_id: String,
    pub driver_dir: PathBuf,
    pub journal_path: PathBuf,
    pub euid: u32,
    pub redactor: Redactor,
    pub timeouts: Timeouts,
    pub broker: Arc<dyn BrokerLink>,
    /// The test deadline as a monotonic instant; no op runs past it (§1.4).
    pub run_deadline: std::time::Instant,
}

pub(crate) struct Shared {
    pub(crate) run_id: String,
    pub(crate) session_id: String,
    pub(crate) euid: u32,
    pub(crate) token: DriverToken,
    pub(crate) backend: Arc<dyn DriverBackend>,
    pub(crate) journal: Journal,
    pub(crate) redactor: Redactor,
    pub(crate) timeouts: Timeouts,
    pub(crate) shutdown: AtomicBool,
    pub(crate) accept_failed: AtomicBool,
    pub(crate) next_conn: AtomicU64,
    pub(crate) streams: Mutex<BTreeMap<u64, UnixStream>>,
    pub(crate) workers: Mutex<Vec<JoinHandle<()>>>,
    pub(crate) active: AtomicUsize,
    pub(crate) held: Arc<crate::held::HeldRegistry>,
    pub(crate) events: Arc<crate::events::EventRing>,
    pub(crate) lane: crate::lane::Lane,
    pub(crate) meter: Arc<crate::conn::Meter>,
    pub(crate) parse_gate: Mutex<()>,
    pub(crate) run_deadline: std::time::Instant,
    pub(crate) release_failed: AtomicBool,
    idle: Mutex<()>,
    idle_changed: std::sync::Condvar,
    wake: std::os::fd::OwnedFd,
}

pub struct Agent {
    shared: Arc<Shared>,
    driver_dir: PathBuf,
    accept: Option<JoinHandle<()>>,
}

pub(crate) fn invariant(message: impl Into<String>) -> StageError {
    StageError::new(
        ErrorCode::HarnessInvariantViolation,
        Phase::Execute,
        message,
    )
}

pub(crate) fn io_failure(context: &str, error: impl std::fmt::Display) -> StageError {
    StageError::new(
        ErrorCode::HostIoError,
        Phase::Execute,
        format!("{context}: {error}"),
    )
}

impl Agent {
    /// Bring up the agent in the exact order of contract §2.2. Anything it created is removed
    /// again if a later step fails; an existing `driver/` is a conflict and is never touched.
    pub fn start(
        config: AgentConfig,
        backend: Arc<dyn DriverBackend>,
        entropy: &dyn Entropy,
    ) -> Result<Agent, StageError> {
        let driver_dir = config.driver_dir.clone();
        // Creation is exclusive: whatever already holds the name, planted or raced, is a
        // conflict and is left untouched. Nothing is removed unless this call created it.
        if let Err(error) = secure_fs::create_fresh_private_dir(&driver_dir, config.euid) {
            return Err(if error.message.ends_with("already exists") {
                StageError::new(
                    ErrorCode::DriverConflict,
                    Phase::SessionStart,
                    format!("driver directory {} already exists", driver_dir.display()),
                )
            } else {
                error
            });
        }
        match Self::bring_up(config, backend, entropy) {
            Ok(agent) => Ok(agent),
            Err(error) => {
                secure_fs::remove_tree_no_follow(&driver_dir)?;
                Err(error)
            }
        }
    }

    fn bring_up(
        config: AgentConfig,
        backend: Arc<dyn DriverBackend>,
        entropy: &dyn Entropy,
    ) -> Result<Agent, StageError> {
        let dir_fd = secure_fs::open_dir_path_nofollow(&config.driver_dir)?;
        let metadata =
            std::fs::File::from(dir_fd.try_clone().map_err(|e| io_failure("dup dir", e))?)
                .metadata()
                .map_err(|error| io_failure("stat driver directory", error))?;
        if metadata.uid() != config.euid || metadata.mode() & 0o7777 != DRIVER_DIR_MODE {
            return Err(StageError::new(
                ErrorCode::PolicyGuardRefused,
                Phase::SessionStart,
                "driver directory is not a private directory owned by the agent",
            ));
        }
        let token = DriverToken::mint(entropy)?;
        let file_text = token.file_text();
        let written =
            store::create_exclusive_private_file_at(&dir_fd, TOKEN_FILE, file_text.as_bytes());
        crate::token::wipe_string(file_text);
        written?;
        let socket = config.driver_dir.join(SOCKET_FILE);
        if socket.as_os_str().len() > paths::MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::SessionStart,
                format!(
                    "driver socket path {} exceeds the {} byte limit",
                    socket.display(),
                    paths::MAX_UNIX_SOCKET_PATH_BYTES
                ),
            ));
        }
        let listener =
            UnixListener::bind(&socket).map_err(|error| io_failure("bind driver socket", error))?;
        unix::set_file_permissions(&socket, PRIVATE_FILE_MODE)?;
        config.broker.dial()?;
        let (wake_read, wake_write) =
            nix::unistd::pipe().map_err(|error| io_failure("create accept wake pipe", error))?;
        let identity = unix::socket_identity(&socket)?
            .ok_or_else(|| invariant("driver socket vanished after bind"))?;
        let start_identity = ProcessIdentity::of(std::process::id())
            .ok_or_else(|| invariant("cannot read the agent's own process identity"))?;
        let ready = json!({
            "schema_version": READY_SCHEMA_VERSION,
            "run_id": config.run_id,
            "protocol": {"min": limits::PROTOCOL_MIN, "max": limits::PROTOCOL_MAX},
            "pid": std::process::id(),
            "start_identity": start_identity.as_str(),
            "euid": config.euid,
            "socket": {"dev": identity.dev, "ino": identity.ino},
        });
        let ready_bytes = serde_json::to_vec(&ready)
            .map_err(|error| invariant(format!("encode ready file: {error}")))?;
        store::write_atomic_private(
            &config.driver_dir.join(READY_FILE),
            &ready_bytes,
            PRIVATE_FILE_MODE,
        )?;
        let secrets = [token.hex()];
        // The redactor keeps its own copy of the secret for the agent's life (not wipeable here).
        let redactor = config.redactor.with_known_secrets(&secrets);
        for secret in secrets {
            crate::token::wipe_string(secret);
        }
        let events = crate::events::EventRing::new();
        backend.bind_events(crate::events::EventSink::new(Arc::clone(&events)));
        let shared = Arc::new(Shared {
            redactor,
            timeouts: config.timeouts.validate()?,
            run_id: config.run_id,
            session_id: config.session_id,
            euid: config.euid,
            token,
            backend,
            journal: Journal::new(config.journal_path),
            shutdown: AtomicBool::new(false),
            accept_failed: AtomicBool::new(false),
            next_conn: AtomicU64::new(1),
            streams: Mutex::new(BTreeMap::new()),
            workers: Mutex::new(Vec::new()),
            active: AtomicUsize::new(0),
            held: crate::held::HeldRegistry::new(),
            events,
            lane: crate::lane::Lane::default(),
            meter: Arc::new(crate::conn::Meter::default()),
            parse_gate: Mutex::new(()),
            run_deadline: config.run_deadline,
            release_failed: AtomicBool::new(false),
            idle: Mutex::new(()),
            idle_changed: std::sync::Condvar::new(),
            wake: wake_write,
        });
        let accept_shared = Arc::clone(&shared);
        let accept = std::thread::spawn(move || accept_loop(&accept_shared, &listener, &wake_read));
        Ok(Agent {
            shared,
            driver_dir: config.driver_dir,
            accept: Some(accept),
        })
    }

    /// Block until every connection has ended and its held state has been released.
    pub fn wait_idle(&self) -> Result<(), StageError> {
        let mut guard = lock(&self.shared.idle)?;
        while self.shared.active.load(Ordering::SeqCst) > 0 {
            guard = self
                .shared
                .idle_changed
                .wait(guard)
                .map_err(|_| invariant("driver idle lock poisoned"))?;
        }
        Ok(())
    }

    /// The most request memory (queued plus in-flight, estimated) held at once so far.
    pub fn request_memory_high_water(&self) -> usize {
        self.shared.meter.high_water()
    }

    /// Connection threads the agent still holds a handle to (running, or finished but not yet
    /// reaped by the next accept).
    pub fn tracked_workers(&self) -> Result<usize, StageError> {
        Ok(lock(&self.shared.workers)?.len())
    }

    /// Stop serving, drop every connection and remove `driver/` (the agent created all of it).
    pub fn close(mut self) -> Result<(), StageError> {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        nix::unistd::write(&self.shared.wake, &[1])
            .map_err(|error| io_failure("wake the accept loop", error))?;
        if let Some(accept) = self.accept.take() {
            accept
                .join()
                .map_err(|_| invariant("driver accept thread panicked"))?;
        }
        for stream in lock(&self.shared.streams)?.values() {
            drop(stream.shutdown(std::net::Shutdown::Both));
        }
        let workers = std::mem::take(&mut *lock(&self.shared.workers)?);
        for worker in workers {
            worker
                .join()
                .map_err(|_| invariant("driver connection thread panicked"))?;
        }
        secure_fs::remove_tree_no_follow(&self.driver_dir)
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, StageError> {
    mutex
        .lock()
        .map_err(|_| invariant("driver state lock poisoned"))
}

fn accept_loop(shared: &Arc<Shared>, listener: &UnixListener, wake: &std::os::fd::OwnedFd) {
    if listener.set_nonblocking(true).is_err() {
        shared.accept_failed.store(true, Ordering::SeqCst);
        drop(shared.journal.record("accept.failed", json!({})));
        return;
    }
    while !shared.shutdown.load(Ordering::SeqCst) {
        // Blocks until a client connects or `close` writes to the wake pipe: no polling interval.
        let mut fds = [
            PollFd::new(listener.as_fd(), PollFlags::POLLIN),
            PollFd::new(wake.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, PollTimeout::NONE) {
            Err(Errno::EINTR) => continue,
            Ok(_) => {}
            Err(_) => {
                shared.accept_failed.store(true, Ordering::SeqCst);
                drop(shared.journal.record("accept.failed", json!({})));
                return;
            }
        }
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => {
                // Fail closed and visibly: the session is tainted and the journal says why.
                shared.accept_failed.store(true, Ordering::SeqCst);
                drop(shared.journal.record("accept.failed", json!({})));
                return;
            }
        };
        if stream.set_nonblocking(false).is_err() {
            continue;
        }
        let conn_id = shared.next_conn.fetch_add(1, Ordering::SeqCst);
        if shared.active.fetch_add(1, Ordering::SeqCst) >= limits::MAX_CONNECTIONS {
            shared.active.fetch_sub(1, Ordering::SeqCst);
            conn::refuse_full(shared, &stream, conn_id);
            continue;
        }
        let worker_shared = Arc::clone(shared);
        let worker = std::thread::spawn(move || conn::serve(&worker_shared, stream, conn_id));
        let Ok(mut workers) = shared.workers.lock() else {
            return;
        };
        // Reap finished workers so handles stay bounded by the live connections.
        let (finished, running): (Vec<_>, Vec<_>) =
            workers.drain(..).partition(JoinHandle::is_finished);
        *workers = running;
        workers.push(worker);
        drop(workers);
        for done in finished {
            if done.join().is_err() {
                shared.accept_failed.store(true, Ordering::SeqCst);
                drop(shared.journal.record("worker.panicked", json!({})));
            }
        }
    }
}

impl Shared {
    /// A connection is fully gone (its held state released): free its slot and wake `wait_idle`.
    pub(crate) fn connection_done(&self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
        // Taking the lock after the decrement means a waiter cannot miss this wake-up.
        drop(
            self.idle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        self.idle_changed.notify_all();
    }

    pub(crate) fn tainted(&self) -> bool {
        self.accept_failed.load(Ordering::SeqCst)
            || self.release_failed.load(Ordering::SeqCst)
            || self.journal.failed()
    }
}
