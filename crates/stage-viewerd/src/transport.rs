use std::fmt;

use stage_rfb::Frame;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewerTransportErrorKind {
    Closed,
    Timeout,
    Protocol,
    Input,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerTransportError {
    pub kind: ViewerTransportErrorKind,
    pub message: String,
}

impl ViewerTransportError {
    pub fn closed(message: impl Into<String>) -> Self {
        Self {
            kind: ViewerTransportErrorKind::Closed,
            message: message.into(),
        }
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self {
            kind: ViewerTransportErrorKind::Timeout,
            message: message.into(),
        }
    }

    pub fn protocol(message: impl Into<String>) -> Self {
        Self {
            kind: ViewerTransportErrorKind::Protocol,
            message: message.into(),
        }
    }

    pub fn input(message: impl Into<String>) -> Self {
        Self {
            kind: ViewerTransportErrorKind::Input,
            message: message.into(),
        }
    }
}

impl fmt::Display for ViewerTransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// Seam between the viewer process and the actual RFB/Screen Sharing connection.
pub trait ViewerTransport: Send {
    fn capture(&mut self, timeout_ms: u64) -> Result<Frame, ViewerTransportError>;
    fn input(
        &mut self,
        command: &crate::protocol::InputCommand,
    ) -> Result<u64, ViewerTransportError>;
    fn size(&self) -> (u32, u32);
    fn is_alive(&self) -> bool;
}
