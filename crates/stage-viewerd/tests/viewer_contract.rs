#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::json;
use stage_core::error::ErrorCode;
use stage_rfb::Frame;
use stage_viewerd::{
    InputCommand, RfbTransport, ViewerClient, ViewerConfig, ViewerServer, ViewerTransport,
    ViewerTransportError, ViewerTransportErrorKind,
};

struct FakeTransport {
    black: bool,
    closed: bool,
    alive: Arc<AtomicBool>,
    inputs: Arc<Mutex<Vec<InputCommand>>>,
}

impl ViewerTransport for FakeTransport {
    fn capture(&mut self, _timeout_ms: u64) -> Result<Frame, ViewerTransportError> {
        if self.closed || !self.alive.load(Ordering::SeqCst) {
            return Err(ViewerTransportError::closed("fake RFB connection dropped"));
        }
        let rgb = if self.black {
            vec![0u8; 4 * 2 * 3]
        } else {
            let mut rgb = vec![0u8; 4 * 2 * 3];
            rgb[0] = 200;
            rgb[3] = 120;
            rgb[6] = 30;
            rgb
        };
        Ok(Frame {
            width: 4,
            height: 2,
            rgb,
        })
    }

    fn input(&mut self, command: &InputCommand) -> Result<u64, ViewerTransportError> {
        if self.closed || !self.alive.load(Ordering::SeqCst) {
            return Err(ViewerTransportError::closed("fake RFB connection dropped"));
        }
        self.inputs.lock().unwrap().push(command.clone());
        Ok(1)
    }

    fn size(&self) -> (u32, u32) {
        (4, 2)
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst) && !self.closed
    }
}

struct TempRoot {
    path: PathBuf,
}

static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl TempRoot {
    fn new(name: &str) -> Self {
        let base = if Path::new("/tmp").is_dir() {
            std::fs::canonicalize("/tmp").unwrap_or_else(|_| PathBuf::from("/tmp"))
        } else {
            std::env::temp_dir()
        };
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let short = &name.chars().take(8).collect::<String>();
        let path = base.join(format!("vwr-{short}-{}-{counter}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { path }
    }
}

impl std::ops::Deref for TempRoot {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            fn make_writable(path: &Path) {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(metadata) = std::fs::symlink_metadata(path) {
                    if metadata.is_dir() {
                        let _ignored =
                            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
                        if let Ok(entries) = std::fs::read_dir(path) {
                            for entry in entries.flatten() {
                                make_writable(&entry.path());
                            }
                        }
                    }
                }
            }
            make_writable(&self.path);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort"
        )]
        let _ = std::fs::remove_dir_all(&self.path);
        if self.path.exists() && !std::thread::panicking() {
            panic!("leaked temp root {}", self.path.display());
        }
    }
}

fn start_viewer(
    root: &Path,
    black: bool,
    generation: u64,
) -> (
    stage_viewerd::server::RunningViewer,
    ViewerClient,
    Arc<AtomicBool>,
    Arc<Mutex<Vec<InputCommand>>>,
) {
    let alive = Arc::new(AtomicBool::new(true));
    let inputs = Arc::new(Mutex::new(Vec::new()));
    let config = ViewerConfig {
        socket_path: root.join("run/viewers/demo.sock"),
        metadata_path: root.join("state/viewers/demo.json"),
        generation,
        stage: String::from("demo"),
        login_epoch: Some(11),
        capture_timeout_ms: 1_000,
        black_fraction_threshold: 0.001,
        connected_since: 100,
    };
    let transport = FakeTransport {
        black,
        closed: false,
        alive: alive.clone(),
        inputs: inputs.clone(),
    };
    let running = ViewerServer::new(config, Box::new(transport))
        .start()
        .unwrap();
    let client = ViewerClient::new(running.socket_path()).with_timeout_ms(2_000);
    (running, client, alive, inputs)
}

#[test]
fn viewer_serves_private_socket_status_capture_and_input() {
    let root = TempRoot::new("basic");
    let (running, client, _alive, inputs) = start_viewer(&root, false, 7);
    let socket = running.socket_path().to_path_buf();
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(socket.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let status = client.status().unwrap();
    assert_eq!(status.generation, 7);
    assert_eq!(status.stage, "demo");
    assert_eq!(status.login_epoch, Some(11));
    assert!(status.connected);
    assert!(status.tainted.is_none());

    let capture = client.capture("screenshot", 1).unwrap();
    assert_eq!(capture.media_type, "image/png");
    assert_eq!(capture.extension, "png");
    assert!(capture.bytes.starts_with(b"\x89PNG"));
    assert_eq!(capture.width, 4);
    assert_eq!(capture.height, 2);

    let delivery = client
        .input("input.click", &json!({"x": 10, "y": 20}))
        .unwrap();
    assert_eq!(delivery.events, 1);
    assert_eq!(delivery.mechanism, "viewer RFB HID");
    assert_eq!(delivery.observation_source, "host_probe");
    let recorded = inputs.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].operation, "input.click");
    assert_eq!(recorded[0].action, json!({"x": 10, "y": 20}));

    client.set_session(42).unwrap();
    assert_eq!(client.status().unwrap().login_epoch, Some(42));

    let state = stage_viewerd::ViewerStateFile::load(&running.metadata_path()).unwrap();
    assert_eq!(state.schema_version, 1);
    assert_eq!(state.status.generation, 7);
    assert_eq!(state.status.login_epoch, Some(42));

    let metadata = running.metadata_path();
    client.shutdown().unwrap();
    running.wait();
    assert!(!socket.exists(), "viewer shutdown must remove its socket");
    assert!(
        !metadata.exists(),
        "viewer shutdown must remove its state metadata"
    );
    let after = client.status().unwrap_err();
    assert_eq!(after.code, ErrorCode::ViewerDropped);
}

#[test]
fn black_frame_taints_viewer_and_requires_reset() {
    let root = TempRoot::new("black");
    let (running, client, _alive, _inputs) = start_viewer(&root, true, 3);
    let error = client.capture("screenshot", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::ViewerCaptureBroken);
    assert_eq!(error.details["requires_reset"], true);
    let status = client.status().unwrap();
    assert_eq!(status.tainted.as_deref(), Some("viewer.capture_broken"));
    assert!(!status.capture_ok);
    let again = client.capture("screenshot", 1).unwrap_err();
    assert_eq!(again.code, ErrorCode::ViewerCaptureBroken);
    let input = client
        .input("input.click", &json!({"x": 1, "y": 1}))
        .unwrap_err();
    assert_eq!(input.code, ErrorCode::ViewerCaptureBroken);
    client.shutdown().unwrap();
    running.wait();
}

#[test]
fn dropped_connection_taints_viewer_and_blocks_capture_and_input() {
    let root = TempRoot::new("drop");
    let (running, client, alive, _inputs) = start_viewer(&root, false, 4);
    alive.store(false, Ordering::SeqCst);
    let error = client.capture("screenshot", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::ViewerDropped);
    let status = client.status().unwrap();
    assert_eq!(status.tainted.as_deref(), Some("viewer.dropped"));
    assert!(!status.connected);
    let input = client
        .input("input.move", &json!({"x": 1, "y": 1}))
        .unwrap_err();
    assert_eq!(input.code, ErrorCode::ViewerDropped);
    client.shutdown().unwrap();
    running.wait();
}

#[test]
fn rfb_transport_refuses_non_loopback_endpoints() {
    for host in [
        "192.0.2.1",
        "example.com",
        "[::1",
        "[[::1]]",
        "[127.0.0.1]",
        "::1]",
        "[::1]:5900",
        " 127.0.0.1 ",
        "localhost:5900",
    ] {
        let error = RfbTransport::connect(host, 5900, "user", "secret", 100, 1)
            .err()
            .expect("non-loopback refused");
        assert_eq!(error.kind, ViewerTransportErrorKind::Protocol, "{host}");
        assert!(
            error.message.contains("loopback"),
            "{host}: {}",
            error.message
        );
    }
    for host in ["localhost", "127.0.0.1", "::1", "[::1]"] {
        stage_viewerd::rfb::require_loopback(host).unwrap_or_else(|error| {
            panic!("loopback {host:?} must be accepted: {}", error.message)
        });
    }
}

#[test]
fn viewer_refuses_existing_live_socket_and_unsafe_paths() {
    let root = TempRoot::new("dupe");
    let (running, _client, _alive, _inputs) = start_viewer(&root, false, 5);
    let alive = Arc::new(AtomicBool::new(true));
    let transport = FakeTransport {
        black: false,
        closed: false,
        alive,
        inputs: Arc::new(Mutex::new(Vec::new())),
    };
    let config = ViewerConfig {
        socket_path: running.socket_path().to_path_buf(),
        metadata_path: root.join("state/viewers/other.json"),
        generation: 6,
        stage: String::from("demo"),
        login_epoch: None,
        capture_timeout_ms: 1_000,
        black_fraction_threshold: 0.001,
        connected_since: 100,
    };
    let error = ViewerServer::new(config, Box::new(transport))
        .start()
        .err()
        .expect("live socket refused");
    assert_eq!(error.code, ErrorCode::DaemonBusy);
    // Shut the live server down via the protocol so the thread exits cleanly.
    ViewerClient::new(running.socket_path()).shutdown().unwrap();
    running.wait();
}

#[test]
fn viewer_serves_concurrent_clients_and_enforces_connection_limit() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let root = TempRoot::new("concurrent");
    let (running, client, _alive, _inputs) = start_viewer(&root, false, 9);
    let socket = running.socket_path().to_path_buf();
    let mut held = Vec::new();
    for _ in 0..8 {
        let mut stream = UnixStream::connect(&socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(b"{\"op\":\"status\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(
            line.contains("\"ok\":true"),
            "concurrent status reply: {line}"
        );
        held.push(stream);
    }
    let mut ninth = UnixStream::connect(&socket).unwrap();
    ninth
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    if ninth.write_all(b"{\"op\":\"status\"}\n").is_ok() {
        let mut line = String::new();
        let read = BufReader::new(ninth.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(read > 0 || line.is_empty());
        assert!(
            line.contains("daemon.busy")
                || line.contains("DaemonBusy")
                || line.contains("\"ok\":false")
                || line.is_empty(),
            "over-limit connection must be refused: {line}"
        );
    }
    drop(ninth);
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match client.status() {
            Ok(status) => {
                assert_eq!(status.generation, 9);
                break;
            }
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "viewer did not recover after clients disconnected: {}",
                    error.message
                );
                std::thread::yield_now();
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match client.shutdown() {
            Ok(()) => break,
            Err(error) if error.code == ErrorCode::DaemonBusy && Instant::now() < deadline => {
                std::thread::yield_now();
            }
            Err(error) => panic!("viewer shutdown failed: {}", error.message),
        }
    }
    running.wait();
    assert!(!socket.exists());
}

#[test]
fn viewer_rejects_oversize_control_frame_before_allocating_unbounded_input() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let root = TempRoot::new("oversize");
    let (running, _client, _alive, _inputs) = start_viewer(&root, false, 11);
    let socket = running.socket_path().to_path_buf();
    let mut stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut payload = vec![b'x'; 70 * 1024];
    payload.push(b'\n');
    if stream.write_all(&payload).is_ok() {
        let mut line = String::new();
        let read = BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(read > 0, "oversize frame must get a refusal reply");
        assert!(
            line.contains("request.invalid") || line.contains("\"ok\":false"),
            "oversize frame must be rejected: {line}"
        );
    }
    drop(stream);
    ViewerClient::new(socket).shutdown().unwrap();
    running.wait();
}

#[test]
fn viewer_client_rejects_oversize_and_truncated_reply_lines() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let root = TempRoot::new("reply-bound");
    for (name, reply) in [
        (
            "oversize",
            format!(
                "{}\n",
                "x".repeat(stage_viewerd::MAX_VIEWER_REPLY_BYTES + 64)
            ),
        ),
        ("truncated", String::from("{\"ok\":true")),
    ] {
        let socket = root.join(format!("{name}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let join = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            drop(stream.write_all(reply.as_bytes()));
            drop(stream.flush());
        });
        let error = ViewerClient::new(&socket)
            .with_timeout_ms(2_000)
            .status()
            .unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::HarnessInvariantViolation,
            "{name}: {error:?}"
        );
        join.join().unwrap();
    }
}
