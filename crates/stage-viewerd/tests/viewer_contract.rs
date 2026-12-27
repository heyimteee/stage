use std::os::unix::fs::PermissionsExt;
use std::path::Path;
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

    #[cfg(test)]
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
    root: stage_test_support::ShortTempRoot,
}

impl TempRoot {
    #[cfg(test)]
    fn new(_name: &str) -> Self {
        Self {
            root: stage_test_support::short_temp_root().expect("short temp root"),
        }
    }
}

impl std::ops::Deref for TempRoot {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        self.root.path()
    }
}

#[cfg(test)]
fn connect_with_read_timeout(
    path: &std::path::Path,
    timeout: std::time::Duration,
) -> std::os::unix::net::UnixStream {
    let stream = std::os::unix::net::UnixStream::connect(path).expect("connect viewer");
    stream
        .set_read_timeout(Some(timeout))
        .expect("set read timeout");
    stream
}

#[cfg(test)]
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
    use std::time::{Duration, Instant};

    let root = TempRoot::new("concurrent");
    let (running, client, _alive, _inputs) = start_viewer(&root, false, 9);
    let socket = running.socket_path().to_path_buf();
    let mut held = Vec::new();
    for _ in 0..8 {
        let mut stream = connect_with_read_timeout(&socket, Duration::from_secs(2));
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
    let mut ninth = connect_with_read_timeout(&socket, Duration::from_secs(2));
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
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match client.shutdown() {
            Ok(()) => break,
            Err(error) if error.code == ErrorCode::DaemonBusy && Instant::now() < deadline => {
                std::thread::park_timeout(Duration::from_millis(5));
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

    let root = TempRoot::new("oversize");
    let (running, _client, _alive, _inputs) = start_viewer(&root, false, 11);
    let socket = running.socket_path().to_path_buf();
    let mut stream = connect_with_read_timeout(&socket, std::time::Duration::from_secs(3));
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

/// The shutdown acknowledgement is the completion signal: once the client has it, the socket
/// is already unlinked, with no waiting on the server thread.
#[test]
fn shutdown_ack_is_sent_only_after_the_socket_is_unlinked() {
    let root = TempRoot::new("shutdown-ack");
    for round in 0..200 {
        let (running, client, _alive, _inputs) = start_viewer(&root, false, round);
        let socket = running.socket_path().to_path_buf();
        client.shutdown().unwrap();
        assert!(
            !socket.exists(),
            "round {round}: socket still present after the shutdown ack"
        );
        running.wait();
    }
}
