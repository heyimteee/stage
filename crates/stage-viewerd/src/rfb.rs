use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use stage_rfb::{Credentials, Viewer};

use crate::protocol::InputCommand;
use crate::transport::{ViewerTransport, ViewerTransportError, ViewerTransportErrorKind};

/// Local Screen Sharing / RFB transport. The endpoint must be a loopback address: the v1 runtime
/// is macOS-local and never opens a remote viewer connection.
pub struct RfbTransport {
    viewer: Viewer,
    backing_scale: u32,
    keepalive: bool,
}

impl RfbTransport {
    pub fn connect(
        host: &str,
        port: u16,
        user: &str,
        password: &str,
        timeout_ms: u64,
        backing_scale: u32,
    ) -> Result<Self, ViewerTransportError> {
        let parsed = loopback_address(host)?;
        let addr = SocketAddr::new(parsed, port);
        let creds = Credentials {
            user: user.to_owned(),
            password: password.to_owned(),
        };
        let timeout = Duration::from_millis(timeout_ms.max(1));
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|error| {
            if matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) {
                ViewerTransportError::timeout("RFB operation timed out")
            } else {
                ViewerTransportError::protocol(format!("RFB I/O error: {error}"))
            }
        })?;
        let viewer = Viewer::from_tcp_stream(stream, &creds, timeout).map_err(map_rfb_error)?;
        Ok(Self {
            viewer,
            backing_scale: backing_scale.max(1),
            keepalive: true,
        })
    }

    fn scaled(&self, value: i64) -> Result<u16, ViewerTransportError> {
        if value < 0 {
            return Err(ViewerTransportError::input(
                "negative input coordinate is invalid",
            ));
        }
        let scaled = value.saturating_mul(i64::from(self.backing_scale));
        u16::try_from(scaled)
            .map_err(|_| ViewerTransportError::input(format!("coordinate {value} out of range")))
    }

    fn coordinate(
        &self,
        action: &serde_json::Value,
        key: &str,
    ) -> Result<u16, ViewerTransportError> {
        let value = action
            .get(key)
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| {
                ViewerTransportError::input(format!("input action requires integer '{key}'"))
            })?;
        self.scaled(value)
    }
}

fn loopback_address(host: &str) -> Result<std::net::IpAddr, ViewerTransportError> {
    stage_core::config::parse_loopback_host(host).ok_or_else(|| {
        ViewerTransportError::protocol(format!(
            "refusing non-loopback RFB endpoint '{host}'; the v1 viewer only connects to a local Screen Sharing endpoint"
        ))
    })
}

pub fn require_loopback(host: &str) -> Result<(), ViewerTransportError> {
    loopback_address(host).map(|_| ())
}

fn map_rfb_error(error: stage_rfb::Error) -> ViewerTransportError {
    match error {
        stage_rfb::Error::Closed => ViewerTransportError::closed("RFB connection closed"),
        stage_rfb::Error::Timeout(_) => ViewerTransportError::timeout("RFB operation timed out"),
        stage_rfb::Error::Io(io) => {
            if matches!(
                io.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
            ) {
                ViewerTransportError::closed(format!("RFB connection dropped: {io}"))
            } else {
                ViewerTransportError::protocol(format!("RFB I/O error: {io}"))
            }
        }
        stage_rfb::Error::Protocol(message) => ViewerTransportError::protocol(message),
        stage_rfb::Error::AuthFailed(message) => ViewerTransportError::protocol(message),
        stage_rfb::Error::Refused(message) => ViewerTransportError::protocol(message),
    }
}

impl ViewerTransport for RfbTransport {
    fn capture(&mut self, timeout_ms: u64) -> Result<stage_rfb::Frame, ViewerTransportError> {
        let frame = self
            .viewer
            .capture(Duration::from_millis(timeout_ms.max(1)))
            .map_err(map_rfb_error)?;
        if self.keepalive {
            let keepalive = self.viewer.keepalive();
            if let Err(error) = keepalive {
                return Err(map_rfb_error(error));
            }
        }
        Ok(frame)
    }

    fn input(&mut self, command: &InputCommand) -> Result<u64, ViewerTransportError> {
        let action = &command.action;
        let result = match command.operation.as_str() {
            "input.move" => {
                let x = self.coordinate(action, "x")?;
                let y = self.coordinate(action, "y")?;
                self.viewer.move_to(x, y)
            }
            "input.click" => {
                let x = self.coordinate(action, "x")?;
                let y = self.coordinate(action, "y")?;
                self.viewer.click(x, y)
            }
            "input.drag" => {
                let x1 = self.coordinate(action, "x1")?;
                let y1 = self.coordinate(action, "y1")?;
                let x2 = self.coordinate(action, "x2")?;
                let y2 = self.coordinate(action, "y2")?;
                self.viewer.drag(x1, y1, x2, y2, 8)
            }
            "input.type" => {
                let text = action
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| ViewerTransportError::input("input.type requires text"))?;
                self.viewer.type_text(text)
            }
            "input.key" => {
                let key = action
                    .get("key")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| ViewerTransportError::input("input.key requires key"))?;
                let keysym = stage_rfb::keysym(key)
                    .ok_or_else(|| ViewerTransportError::input(format!("unknown key '{key}'")))?;
                self.viewer.key(keysym)
            }
            "input.combo" => {
                let keys = action
                    .get("keys")
                    .and_then(serde_json::Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                            .join("+")
                    })
                    .unwrap_or_default();
                if keys.is_empty() {
                    return Err(ViewerTransportError::input(
                        "input.combo requires non-empty keys",
                    ));
                }
                self.viewer.combo(&keys)
            }
            other => {
                return Err(ViewerTransportError::input(format!(
                    "unsupported viewer input operation '{other}'"
                )))
            }
        };
        result.map_err(map_rfb_error)?;
        Ok(1)
    }

    fn size(&self) -> (u32, u32) {
        self.viewer.size()
    }

    fn is_alive(&self) -> bool {
        self.viewer.is_alive()
    }
}

impl From<stage_rfb::Error> for ViewerTransportError {
    fn from(error: stage_rfb::Error) -> Self {
        map_rfb_error(error)
    }
}

/// Convert a transport error kind to the canonical error code for the given context.
pub fn error_code_for(
    kind: ViewerTransportErrorKind,
    capture: bool,
) -> stage_core::error::ErrorCode {
    use stage_core::error::ErrorCode;
    match kind {
        ViewerTransportErrorKind::Closed => ErrorCode::ViewerDropped,
        ViewerTransportErrorKind::Timeout | ViewerTransportErrorKind::Protocol => {
            if capture {
                ErrorCode::ViewerCaptureBroken
            } else {
                ErrorCode::ViewerInputNotLive
            }
        }
        ViewerTransportErrorKind::Input => ErrorCode::ViewerInputNotLive,
    }
}
