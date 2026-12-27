use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::helper::{
    helper_op_binding_digest, HelperChannelAction, HelperChannelRequest, HelperChannelResponse,
    HelperOp,
};
use stage_engine::platform::{
    Clock, HelperClient, HelperOperation, HelperRequest, HelperResult, SystemClock,
};

/// Maximum accepted helper channel reply line (64 KiB); oversized replies are refused without
/// allocating an unbounded line buffer.
pub const MAX_HELPER_REPLY_BYTES: usize = 64 * 1024;

/// Production helper server peer uid requirement: the root-owned helper always runs as root.
const HELPER_SERVER_PEER_UID: u32 = 0;

/// Send one typed request to the root-owned helper channel socket and parse its response.
/// The server authenticates the peer uid; the client requires a real Unix socket (no symlink).
pub fn send_helper_request(
    socket: &Path,
    request: &HelperChannelRequest,
    timeout_ms: u64,
) -> Result<HelperChannelResponse, StageError> {
    send_helper_request_with_expected_peer(socket, request, timeout_ms, HELPER_SERVER_PEER_UID)
}

fn send_helper_request_with_expected_peer(
    socket: &Path,
    request: &HelperChannelRequest,
    timeout_ms: u64,
    expected_peer_uid: u32,
) -> Result<HelperChannelResponse, StageError> {
    let metadata = std::fs::symlink_metadata(socket).map_err(|error| {
        StageError::new(
            ErrorCode::HostHelperUnavailable,
            Phase::Preflight,
            format!(
                "helper channel socket {} unavailable: {error}",
                socket.display()
            ),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
        return Err(StageError::new(
            ErrorCode::PolicyPeerDenied,
            Phase::Preflight,
            format!(
                "helper channel endpoint {} is not a Unix socket",
                socket.display()
            ),
        ));
    }
    let mut stream = UnixStream::connect(socket).map_err(|error| {
        StageError::new(
            ErrorCode::HostHelperUnavailable,
            Phase::Preflight,
            format!("connect helper channel {}: {error}", socket.display()),
        )
    })?;
    let server_uid = stage_platform::unix::peer_uid(&stream)?;
    if server_uid != expected_peer_uid {
        return Err(StageError::new(
            ErrorCode::PolicyPeerDenied,
            Phase::Preflight,
            format!(
                "helper channel server uid {server_uid} does not match expected peer uid {expected_peer_uid}"
            ),
        ));
    }
    let timeout = Duration::from_millis(timeout_ms.max(1));
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| helper_io_error("set helper channel read timeout", error))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| helper_io_error("set helper channel write timeout", error))?;
    let text = serde_json::to_string(request).map_err(|error| {
        StageError::new(
            ErrorCode::HarnessInvariantViolation,
            Phase::Preflight,
            format!("serialize helper channel request: {error}"),
        )
    })?;
    stream
        .write_all(text.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|error| helper_timeout_or_io("write helper channel request", error, timeout_ms))?;
    let read_stream = stream
        .try_clone()
        .map_err(|error| helper_io_error("clone helper channel socket", error))?;
    let mut reader = BufReader::new(read_stream);
    let mut line = String::new();
    let read = (&mut reader)
        .take((MAX_HELPER_REPLY_BYTES + 1) as u64)
        .read_line(&mut line)
        .map_err(|error| helper_timeout_or_io("read helper channel reply", error, timeout_ms))?;
    if read == 0 {
        return Err(StageError::new(
            ErrorCode::HostHelperUnavailable,
            Phase::Preflight,
            "helper channel closed without a reply",
        ));
    }
    if line.len() > MAX_HELPER_REPLY_BYTES || !line.ends_with('\n') {
        return Err(StageError::new(
            ErrorCode::HarnessInvariantViolation,
            Phase::Preflight,
            format!("helper channel reply exceeds {MAX_HELPER_REPLY_BYTES} bytes or is truncated"),
        ));
    }
    serde_json::from_str::<HelperChannelResponse>(line.trim()).map_err(|error| {
        StageError::new(
            ErrorCode::HarnessInvariantViolation,
            Phase::Preflight,
            format!("helper channel reply is not valid JSON: {error}"),
        )
    })
}

fn helper_io_error(context: &str, error: std::io::Error) -> StageError {
    StageError::new(
        ErrorCode::HostHelperUnavailable,
        Phase::Preflight,
        format!("{context}: {error}"),
    )
}

fn helper_timeout_or_io(context: &str, error: std::io::Error, timeout_ms: u64) -> StageError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        let mut timeout = StageError::new(
            ErrorCode::TimeoutOperation,
            Phase::Preflight,
            format!("helper channel timed out after {timeout_ms} ms"),
        );
        timeout.details = serde_json::json!({"timeout_ms": timeout_ms});
        timeout
    } else {
        helper_io_error(context, error)
    }
}

/// Test-only seam for in-process helper servers running as the test uid.
#[cfg(feature = "test-seams")]
pub fn send_helper_request_expecting_peer(
    socket: &Path,
    request: &HelperChannelRequest,
    timeout_ms: u64,
    expected_peer_uid: u32,
) -> Result<HelperChannelResponse, StageError> {
    send_helper_request_with_expected_peer(socket, request, timeout_ms, expected_peer_uid)
}

/// Shell-free channel client for the allowlisted root `stage-helper` LaunchDaemon. The helper
/// independently validates the typed operation, console identity and root approval store.
pub struct MacHelperClient {
    socket: std::path::PathBuf,
    account: String,
    uid: u32,
    timeout_ms: u64,
    #[cfg(feature = "test-seams")]
    expected_server_uid: u32,
}

impl std::fmt::Debug for MacHelperClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MacHelperClient")
            .field("socket", &self.socket)
            .field("account", &self.account)
            .field("uid", &self.uid)
            .finish_non_exhaustive()
    }
}

impl MacHelperClient {
    pub fn new(socket: std::path::PathBuf, account: String, uid: u32, timeout_ms: u64) -> Self {
        Self {
            socket,
            account,
            uid,
            timeout_ms,
            #[cfg(feature = "test-seams")]
            expected_server_uid: 0,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// Test-only seam for in-process fake helper servers running as the test uid; production
    /// clients always require the helper server peer uid to be root (0).
    #[cfg(feature = "test-seams")]
    pub fn with_expected_server_uid(mut self, uid: u32) -> Self {
        self.expected_server_uid = uid;
        self
    }

    fn map_operation(&self, operation: HelperOperation) -> Result<HelperOp, StageError> {
        Ok(match operation {
            HelperOperation::SnapshotBaseline => HelperOp::SnapshotBaseline {
                account: self.account.clone(),
                uid: self.uid,
            },
            HelperOperation::RestoreBaseline => HelperOp::RestoreBaseline {
                account: self.account.clone(),
                uid: self.uid,
            },
            HelperOperation::VerifyBaseline => HelperOp::VerifyBaseline {
                account: self.account.clone(),
                uid: self.uid,
            },
            HelperOperation::MirrorInputSettings => {
                return Err(StageError::new(
                    ErrorCode::HarnessInvariantViolation,
                    Phase::SessionStart,
                    "the input mirror needs the console's preferences; use MirroringHelperClient",
                ))
            }
        })
    }

    pub fn invoke_op(
        &self,
        operation: &HelperOp,
        phase: Phase,
    ) -> Result<HelperResult, StageError> {
        let request = HelperChannelRequest {
            request_id: format!(
                "helper-op-{}-{}",
                std::process::id(),
                SystemClock.now_unix()
            ),
            action: HelperChannelAction::Execute {
                op: operation.clone(),
            },
        };
        #[cfg(feature = "test-seams")]
        let expected_peer_uid = self.expected_server_uid;
        #[cfg(not(feature = "test-seams"))]
        let expected_peer_uid = HELPER_SERVER_PEER_UID;
        let response = send_helper_request_with_expected_peer(
            &self.socket,
            &request,
            self.timeout_ms,
            expected_peer_uid,
        )
        .map_err(|error| remap_phase(error, phase))?;
        if !response.ok {
            let code = response
                .code
                .as_deref()
                .and_then(ErrorCode::from_code)
                .unwrap_or(ErrorCode::PolicyHelperOpUnapproved);
            let message = response
                .error
                .unwrap_or_else(|| String::from("helper channel refused the operation"));
            let mut error = StageError::new(code, phase, message.clone());
            error.details = serde_json::json!({
                "operation": stage_core::helper::helper_op_kind(operation),
                "helper_message": message,
            });
            return Err(error);
        }
        let receipt = response.receipt.ok_or_else(|| {
            StageError::new(
                ErrorCode::HarnessInvariantViolation,
                phase,
                "helper channel success response is missing a platform receipt",
            )
        })?;
        let expected_digest = helper_op_binding_digest(operation).map_err(|error| {
            StageError::new(
                ErrorCode::HarnessInternalError,
                phase,
                format!("compute helper operation binding digest: {error}"),
            )
        })?;
        if !receipt.executed || !receipt.verified || receipt.op_digest != expected_digest {
            return Err(StageError::new(
                ErrorCode::HarnessInvariantViolation,
                phase,
                "helper channel receipt does not match the requested typed operation",
            ));
        }
        Ok(HelperResult {
            operation: operation_for_result(operation),
            ok: true,
            detail: receipt.detail,
        })
    }

    pub fn provision_account_op(&self) -> HelperOp {
        HelperOp::CreateStageAccount {
            account: self.account.clone(),
            uid: self.uid,
            full_name: String::from("Stage Test Account"),
            admin: false,
        }
    }
}

fn remap_phase(mut error: StageError, phase: Phase) -> StageError {
    error.phase = phase;
    error
}

impl HelperClient for MacHelperClient {
    fn invoke(&self, request: &HelperRequest) -> Result<HelperResult, StageError> {
        let operation = self.map_operation(request.operation)?;
        self.invoke_op(&operation, Phase::Restore)
    }
}

fn operation_for_result(operation: &HelperOp) -> HelperOperation {
    match operation {
        HelperOp::SnapshotBaseline { .. } => HelperOperation::SnapshotBaseline,
        HelperOp::RestoreBaseline { .. } => HelperOperation::RestoreBaseline,
        HelperOp::MirrorInputSettings { .. } => HelperOperation::MirrorInputSettings,
        _ => HelperOperation::VerifyBaseline,
    }
}

/// Send a `Plan` action for an operation to the helper channel (read-only plan preview).
pub fn helper_channel_plan(
    socket: &Path,
    op: &HelperOp,
    timeout_ms: u64,
) -> Result<HelperChannelResponse, StageError> {
    send_helper_request_with_expected_peer(
        socket,
        &HelperChannelRequest {
            request_id: format!(
                "helper-plan-{}-{}",
                std::process::id(),
                SystemClock.now_unix()
            ),
            action: HelperChannelAction::Plan { op: op.clone() },
        },
        timeout_ms,
        HELPER_SERVER_PEER_UID,
    )
}

/// Test-only seam for in-process helper plan servers running as the test uid.
#[cfg(feature = "test-seams")]
pub fn helper_channel_plan_expecting_peer(
    socket: &Path,
    op: &HelperOp,
    timeout_ms: u64,
    expected_peer_uid: u32,
) -> Result<HelperChannelResponse, StageError> {
    send_helper_request_with_expected_peer(
        socket,
        &HelperChannelRequest {
            request_id: format!(
                "helper-plan-{}-{}",
                std::process::id(),
                SystemClock.now_unix()
            ),
            action: HelperChannelAction::Plan { op: op.clone() },
        },
        timeout_ms,
        expected_peer_uid,
    )
}

/// Execute one typed helper operation through the root channel. Approval for high-risk
/// operations must already be written to the root approval store by `sudo stage-install approve
/// <digest>`; the channel never grants approvals.
pub fn helper_channel_execute(
    socket: &Path,
    op: &HelperOp,
    timeout_ms: u64,
) -> Result<HelperChannelResponse, StageError> {
    send_helper_request_with_expected_peer(
        socket,
        &HelperChannelRequest {
            request_id: format!(
                "helper-exec-{}-{}",
                std::process::id(),
                SystemClock.now_unix()
            ),
            action: HelperChannelAction::Execute { op: op.clone() },
        },
        timeout_ms,
        HELPER_SERVER_PEER_UID,
    )
}

/// Test-only seam for in-process helper execute servers running as the test uid.
#[cfg(feature = "test-seams")]
pub fn helper_channel_execute_expecting_peer(
    socket: &Path,
    op: &HelperOp,
    timeout_ms: u64,
    expected_peer_uid: u32,
) -> Result<HelperChannelResponse, StageError> {
    send_helper_request_with_expected_peer(
        socket,
        &HelperChannelRequest {
            request_id: format!(
                "helper-exec-{}-{}",
                std::process::id(),
                SystemClock.now_unix()
            ),
            action: HelperChannelAction::Execute { op: op.clone() },
        },
        timeout_ms,
        expected_peer_uid,
    )
}
