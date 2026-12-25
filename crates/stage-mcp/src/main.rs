#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use stage_core::api::{self, OperationDescriptor};
use stage_core::error::{
    CleanupReport, ErrorCode, ErrorEnvelope, PartialState, Phase, RunContext, StageError,
};
use stage_core::redact::Redactor;

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);
const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

#[cfg(test)]
std::thread_local! {
    static EXPECTED_UID_OVERRIDE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn set_expected_uid_override(uid: Option<u32>) {
    EXPECTED_UID_OVERRIDE.with(|slot| slot.set(uid));
}

fn expected_peer_uid() -> Result<u32, StageError> {
    #[cfg(test)]
    if let Some(uid) = EXPECTED_UID_OVERRIDE.with(std::cell::Cell::get) {
        return Ok(uid);
    }
    stage_platform::unix::current_uid()
}
const DEFAULT_TOOL_PAGE_SIZE: usize = 10;

#[derive(Parser)]
#[command(
    name = "stage-mcp",
    about = "Stdio-only MCP server for the Stage daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve JSON-RPC 2.0 MCP over stdin/stdout only
    Serve {
        #[arg(long)]
        stdio: bool,
        /// Daemon control socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional MCP tools/list page size (1..=200)
        #[arg(long)]
        page_size: Option<usize>,
        /// Optional Stage host config file
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Clone)]
struct McpServer {
    socket_path: PathBuf,
    owner: String,
    page_size: usize,
    redactor: Redactor,
}

fn daemon_error(op: &str, error: StageError) -> Value {
    let envelope = ErrorEnvelope::failure(
        RunContext::new("", op),
        vec![error],
        CleanupReport::not_required(),
        PartialState::none(),
    );
    serde_json::to_value(&envelope).unwrap_or(Value::Null)
}

fn next_request_id() -> String {
    let seq = REQUEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!("mcp-{}-{seq}", std::process::id())
}

impl McpServer {
    fn call_daemon(
        &self,
        op: &str,
        params: Value,
        owner: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Value {
        let Ok(mut stream) = UnixStream::connect(&self.socket_path) else {
            return daemon_error(
                op,
                StageError::new(
                    ErrorCode::DaemonUnavailable,
                    Phase::Preflight,
                    format!("daemon not reachable at {}", self.socket_path.display()),
                ),
            );
        };
        let expected_uid = match expected_peer_uid() {
            Ok(uid) => uid,
            Err(error) => return daemon_error(op, error),
        };
        if let Err(error) =
            stage_platform::unix::verify_peer_uid(&stream, expected_uid, &self.socket_path)
        {
            return daemon_error(op, error);
        }
        if let Err(error) = stream.set_read_timeout(Some(Duration::from_secs(35))) {
            return daemon_error(
                op,
                StageError::new(
                    ErrorCode::DaemonUnavailable,
                    Phase::Preflight,
                    format!("cannot set daemon read timeout: {error}"),
                ),
            );
        }
        if let Err(error) = stream.set_write_timeout(Some(Duration::from_secs(10))) {
            return daemon_error(
                op,
                StageError::new(
                    ErrorCode::DaemonUnavailable,
                    Phase::Preflight,
                    format!("cannot set daemon write timeout: {error}"),
                ),
            );
        }
        let Ok(read_stream) = stream.try_clone() else {
            return daemon_error(
                op,
                StageError::new(
                    ErrorCode::DaemonUnavailable,
                    Phase::Preflight,
                    "cannot clone daemon socket",
                ),
            );
        };
        let mut reader = BufReader::new(read_stream);
        let hello = json!({
            "op": "hello",
            "protocol": 2,
            "client": {"name": "stage-mcp", "version": env!("CARGO_PKG_VERSION")},
        });
        if send_json(&mut stream, &hello).is_err() {
            return daemon_error(
                op,
                StageError::new(
                    ErrorCode::DaemonUnavailable,
                    Phase::Preflight,
                    "cannot send hello to daemon",
                ),
            );
        }
        match read_json(&mut reader) {
            Ok(value) if value.get("ok").and_then(Value::as_bool) == Some(true) => {}
            Ok(value) => return value,
            Err(message) => {
                return daemon_error(
                    op,
                    StageError::new(ErrorCode::DaemonUnavailable, Phase::Preflight, message),
                )
            }
        }
        let mut request = json!({
            "op": op,
            "id": next_request_id(),
            "protocol": 2,
            "owner": owner.unwrap_or(&self.owner),
            "params": params,
        });
        if let Some(object) = request.as_object_mut() {
            if let Some(key) = idempotency_key {
                object.insert(String::from("idempotency_key"), json!(key));
            }
        }
        if send_json(&mut stream, &request).is_err() {
            return daemon_error(
                op,
                StageError::new(
                    ErrorCode::DaemonUnavailable,
                    Phase::Preflight,
                    "cannot send request to daemon",
                ),
            );
        }
        match read_json(&mut reader) {
            Ok(value) => value,
            Err(message) => daemon_error(
                op,
                StageError::new(ErrorCode::DaemonUnavailable, Phase::Preflight, message),
            ),
        }
    }

    fn tools_page(&self, cursor: Option<&str>, limit: Option<usize>) -> Result<Value, RpcError> {
        let mut descriptors: Vec<&OperationDescriptor> = api::mcp_operations();
        descriptors.sort_by(|a, b| {
            a.mcp
                .map(|spec| spec.name)
                .cmp(&b.mcp.map(|spec| spec.name))
        });
        let page_size = limit.unwrap_or(self.page_size).clamp(1, 200);
        let start = match cursor {
            None => 0,
            Some(token) => parse_cursor(token).ok_or_else(|| RpcError {
                code: -32602,
                message: format!("invalid tools/list cursor '{token}'"),
            })?,
        };
        if start > descriptors.len() {
            return Err(RpcError {
                code: -32602,
                message: String::from("tools/list cursor is out of range"),
            });
        }
        let end = (start + page_size).min(descriptors.len());
        let tools: Vec<Value> = descriptors[start..end]
            .iter()
            .filter_map(|descriptor| tool_definition(descriptor))
            .collect();
        let mut result = Map::new();
        result.insert(String::from("tools"), Value::Array(tools));
        if end < descriptors.len() {
            result.insert(
                String::from("nextCursor"),
                Value::String(format!("cursor-{end:x}")),
            );
        }
        Ok(Value::Object(result))
    }

    fn call_tool(&mut self, params: &Value) -> Result<Value, RpcError> {
        let Some(object) = params.as_object() else {
            return Err(RpcError {
                code: -32602,
                message: String::from("tools/call params must be an object"),
            });
        };
        let Some(name) = object.get("name").and_then(Value::as_str) else {
            return Err(RpcError {
                code: -32602,
                message: String::from("tools/call requires a string tool name"),
            });
        };
        let Some(descriptor) = api::mcp_operation_by_tool(name) else {
            return Err(RpcError {
                code: -32601,
                message: format!(
                    "tool '{name}' is not exposed by stage-mcp (exec, force, approval decisions, helper and SIP operations are excluded)"
                ),
            });
        };
        let mut arguments = match object.get("arguments") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(map)) => map.clone(),
            Some(_) => {
                return Err(RpcError {
                    code: -32602,
                    message: String::from("tools/call arguments must be an object"),
                })
            }
        };
        if arguments.contains_key("owner") {
            return Err(RpcError {
                code: -32602,
                message: String::from(
                    "argument 'owner' is derived server-side as mcp:<client> and cannot be supplied",
                ),
            });
        }
        for excluded in ["force", "exec", "apply", "approve", "decision"] {
            if arguments.contains_key(excluded) {
                return Err(RpcError {
                    code: -32602,
                    message: format!(
                        "argument '{excluded}' is excluded from MCP tools (human-only/local-TTY operations never run through MCP)"
                    ),
                });
            }
        }
        if descriptor.name == "doctor" {
            for excluded in ["fix", "bundle"] {
                if arguments.contains_key(excluded) {
                    return Err(RpcError {
                        code: -32602,
                        message: format!(
                            "argument '{excluded}' is excluded from stage_doctor (use the separate mutating doctor.{excluded} operation locally)"
                        ),
                    });
                }
            }
        }
        let schema = descriptor.mcp_input_schema();
        let args_value = Value::Object(arguments.clone());
        if let Err(reason) = api::validate_schema(&schema, &args_value, "arguments") {
            return Err(RpcError {
                code: -32602,
                message: reason,
            });
        }
        let idempotency_key = arguments
            .remove("idempotency_key")
            .and_then(|value| value.as_str().map(str::to_owned));
        if descriptor.name == "tests.run" && !arguments.contains_key("wait") {
            arguments.insert(String::from("wait"), json!(false));
        }
        let mut params = Value::Object(arguments);
        if api::manifest_operation(descriptor.name) {
            let cwd = match std::env::current_dir() {
                Ok(cwd) => cwd,
                Err(error) => {
                    return Err(RpcError {
                        code: -32602,
                        message: format!("cannot determine MCP client cwd: {error}"),
                    })
                }
            };
            let env_file = std::env::var_os("STAGE_FILE")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from);
            if let Err(error) = api::attach_manifest_request(
                descriptor.name,
                &mut params,
                &cwd,
                env_file.as_deref(),
            ) {
                return Err(RpcError {
                    code: -32602,
                    message: error.message.clone(),
                });
            }
        }
        let response = self.call_daemon(
            descriptor.name,
            params,
            Some(&self.owner),
            idempotency_key.as_deref(),
        );
        let response = stage_core::redact::redact_envelope_value(&self.redactor, response);
        let ok = response.get("ok").and_then(Value::as_bool) == Some(true);
        let text = if ok {
            summarize_success(name, &response)
        } else {
            summarize_failure(name, &response)
        };
        Ok(json!({
            "content": [{"type": "text", "text": text}],
            "structuredContent": response,
            "isError": !ok,
        }))
    }

    fn handle_request(&mut self, request: &Value) -> Option<Value> {
        let id = request.get("id").cloned();
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        let is_notification = id.is_none() && method.starts_with("notifications/");
        let reply = |result: Value| -> Option<Value> {
            id.as_ref().map(|id| {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result,
                })
            })
        };
        let error_reply = |code: i64, message: String| -> Option<Value> {
            id.as_ref().map(|id| {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": code, "message": message},
                })
            })
        };
        if is_notification {
            return None;
        }
        match method {
            "initialize" => {
                if let Some(client_name) = params
                    .get("clientInfo")
                    .and_then(|info| info.get("name"))
                    .and_then(Value::as_str)
                    .filter(|name| !name.trim().is_empty())
                {
                    self.owner = format!("mcp:{client_name}");
                } else {
                    self.owner = String::from("mcp:unknown");
                }
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(MCP_PROTOCOL_VERSION);
                let protocol_version =
                    if requested == "2024-11-05" || requested == MCP_PROTOCOL_VERSION {
                        requested
                    } else {
                        MCP_PROTOCOL_VERSION
                    };
                reply(json!({
                    "protocolVersion": protocol_version,
                    "serverInfo": {"name": "stage-mcp", "version": env!("CARGO_PKG_VERSION")},
                    "capabilities": {"tools": {"listChanged": false}},
                    "instructions": "Use stage_* tools to discover modes, plan, run managed tests, inspect events/evidence and clean up. Machine mode never prompts; human-only approvals/force/exec/helper/SIP operations are excluded."
                }))
            }
            "notifications/initialized" | "initialized" => None,
            "ping" => reply(json!({})),
            "tools/list" => {
                let cursor = params.get("cursor").and_then(Value::as_str);
                let limit = params
                    .get("limit")
                    .or_else(|| params.get("pageSize"))
                    .and_then(Value::as_u64)
                    .map(|value| value as usize);
                match self.tools_page(cursor, limit) {
                    Ok(result) => reply(result),
                    Err(error) => error_reply(error.code, error.message),
                }
            }
            "tools/call" => match self.call_tool(&params) {
                Ok(result) => reply(result),
                Err(error) => error_reply(error.code, error.message),
            },
            other => error_reply(-32601, format!("unknown MCP method '{other}'")),
        }
    }
}

struct RpcError {
    code: i64,
    message: String,
}

fn parse_cursor(token: &str) -> Option<usize> {
    token
        .strip_prefix("cursor-")
        .and_then(|hex| usize::from_str_radix(hex, 16).ok())
}

fn tool_definition(descriptor: &OperationDescriptor) -> Option<Value> {
    let spec = descriptor.mcp?;
    Some(json!({
        "name": spec.name,
        "description": descriptor.description,
        "inputSchema": descriptor.mcp_input_schema(),
        "outputSchema": descriptor.output_schema_value(),
        "annotations": spec.annotations,
    }))
}

fn summarize_success(tool: &str, response: &Value) -> String {
    let result = response.get("result").cloned().unwrap_or(Value::Null);
    if let Some(run_id) = result.get("run_id").and_then(Value::as_str) {
        let state = result.get("state").and_then(Value::as_str).unwrap_or("ok");
        return format!("{tool}: ok run_id={run_id} state={state}");
    }
    format!("{tool}: ok")
}

fn summarize_failure(tool: &str, response: &Value) -> String {
    let error = response
        .get("errors")
        .and_then(Value::as_array)
        .and_then(|errors| errors.first());
    match error {
        Some(error) => format!(
            "{tool}: failed [{}] {}",
            error.get("code").and_then(Value::as_str).unwrap_or("error"),
            error.get("message").and_then(Value::as_str).unwrap_or("")
        ),
        None => format!("{tool}: failed"),
    }
}

fn send_json(stream: &mut UnixStream, value: &Value) -> Result<(), String> {
    let text = serde_json::to_string(value).map_err(|error| error.to_string())?;
    stream
        .write_all(text.as_bytes())
        .map_err(|error| error.to_string())?;
    stream.write_all(b"\n").map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())
}

fn read_json(reader: &mut BufReader<UnixStream>) -> Result<Value, String> {
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|error| error.to_string())?;
    if read == 0 {
        return Err(String::from("daemon closed connection without reply"));
    }
    serde_json::from_str(line.trim()).map_err(|error| format!("daemon reply json: {error}"))
}

fn run_stdio(mut server: McpServer) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let reader = BufReader::new(stdin.lock());
    for line in reader.lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                stage_core::error::best_effort(
                    writeln!(
                        stdout,
                        "{}",
                        json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": {"code": -32700, "message": format!("stdin read error: {error}")}
                        })
                    ),
                    "mcp.stdio_read_error_write",
                );
                stage_core::error::best_effort(stdout.flush(), "mcp.stdio_read_error_flush");
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(error) => {
                let reply = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {"code": -32700, "message": format!("parse error: {error}")}
                });
                stage_core::error::best_effort(
                    writeln!(
                        stdout,
                        "{}",
                        serde_json::to_string(&reply).unwrap_or_default()
                    ),
                    "mcp.stdio_parse_error_write",
                );
                stage_core::error::best_effort(stdout.flush(), "mcp.stdio_parse_error_flush");
                continue;
            }
        };
        if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            let reply = json!({
                "jsonrpc": "2.0",
                "id": request.get("id").cloned().unwrap_or(Value::Null),
                "error": {"code": -32600, "message": "invalid JSON-RPC 2.0 request"}
            });
            stage_core::error::best_effort(
                writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string(&reply).unwrap_or_default()
                ),
                "mcp.stdio_invalid_request_write",
            );
            stage_core::error::best_effort(stdout.flush(), "mcp.stdio_invalid_request_flush");
            continue;
        }
        if let Some(reply) = server.handle_request(&request) {
            let text = serde_json::to_string(&reply).map_err(|error| error.to_string())?;
            writeln!(stdout, "{text}").map_err(|error| error.to_string())?;
            stdout.flush().map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            stdio,
            socket,
            page_size,
            config,
        } => {
            if !stdio {
                eprintln!("stage-mcp: serve requires --stdio (no network listener exists in v1)");
                return ExitCode::from(2);
            }
            let (_, redactor) = match stage_platform::config::load_with_redactor(config.as_deref())
            {
                Ok(loaded) => loaded,
                Err(error) => {
                    // Without a working redactor only the code is printed (fail closed).
                    match stage_platform::config::neutral_redactor() {
                        Ok(neutral) => eprintln!(
                            "stage-mcp: {}: {}",
                            error.code,
                            neutral.scrub_str(&error.message)
                        ),
                        Err(_) => eprintln!("stage-mcp: {}", error.code),
                    }
                    return ExitCode::from(error.code.exit());
                }
            };
            let server = McpServer {
                socket_path: socket.unwrap_or_else(stage_platform::paths::default_socket_path),
                owner: String::from("mcp:unknown"),
                page_size: page_size.unwrap_or(DEFAULT_TOOL_PAGE_SIZE).clamp(1, 200),
                redactor,
            };
            match run_stdio(server) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("stage-mcp: {error}");
                    ExitCode::from(5)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    fn accept_with_timeouts(listener: &UnixListener) -> Option<UnixStream> {
        let (stream, _) = listener.accept().ok()?;
        // Configure timeouts immediately after accept, before any request or read.
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .ok()?;
        Some(stream)
    }

    #[test]
    fn foreign_daemon_peer_returns_canonical_policy_peer_denied_without_sending_requests() {
        let root = stage_test_support::short_temp_root().expect("short temp root");
        let socket = root.join("control.sock");
        let listener = UnixListener::bind(&socket).expect("bind listener");
        let received = Arc::new(Mutex::new(Vec::new()));
        let server_received = Arc::clone(&received);
        let server = thread::spawn(move || {
            let Some(mut stream) = accept_with_timeouts(&listener) else {
                return;
            };
            let mut buffer = [0u8; 64];
            let read = std::io::Read::read(&mut stream, &mut buffer).unwrap_or(0);
            server_received
                .lock()
                .expect("received lock")
                .extend_from_slice(&buffer[..read]);
        });
        let expected = stage_platform::unix::current_uid()
            .expect("uid")
            .wrapping_add(1);
        set_expected_uid_override(Some(expected));
        let server_side = McpServer {
            socket_path: socket.clone(),
            owner: String::from("mcp:test"),
            page_size: DEFAULT_TOOL_PAGE_SIZE,
            redactor: stage_platform::config::neutral_redactor().expect("redactor"),
        };
        let response = server_side.call_daemon("modes.list", json!({}), None, None);
        set_expected_uid_override(None);
        let envelope: ErrorEnvelope =
            serde_json::from_value(response.clone()).expect("error envelope");
        assert!(!envelope.ok, "{response}");
        assert_eq!(
            envelope.errors[0].code,
            ErrorCode::PolicyPeerDenied,
            "{response}"
        );
        assert_eq!(envelope.exit_code(), 97);
        assert!(envelope.errors[0].message.contains("peer uid"));
        server.join().expect("server join");
        assert!(
            received.lock().expect("received lock").is_empty(),
            "foreign daemon must receive no hello or request bytes"
        );
        drop(root);
    }
}
