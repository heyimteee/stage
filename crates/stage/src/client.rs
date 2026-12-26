//! Thin local protocol-v2 client for the `staged` daemon.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use stage_core::api;
use stage_core::error::{
    CleanupReport, ErrorCode, ErrorEnvelope, PartialState, Phase, RunContext, StageError,
};

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
std::thread_local! {
    static EXPECTED_UID_OVERRIDE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_expected_uid_override(uid: Option<u32>) {
    EXPECTED_UID_OVERRIDE.with(|slot| slot.set(uid));
}

fn expected_daemon_uid() -> Result<u32, StageError> {
    #[cfg(test)]
    if let Some(uid) = EXPECTED_UID_OVERRIDE.with(std::cell::Cell::get) {
        return Ok(uid);
    }
    stage_platform::unix::current_uid()
}

#[derive(Clone)]
pub struct DaemonClient {
    socket_path: PathBuf,
    owner: String,
}

fn unavailable_envelope(op: &str, message: String) -> Value {
    let error = StageError::new(ErrorCode::DaemonUnavailable, Phase::Preflight, message);
    let envelope = ErrorEnvelope::failure(
        RunContext::new("", op),
        vec![error],
        CleanupReport::not_required(),
        PartialState::none(),
    );
    serde_json::to_value(&envelope).unwrap_or(Value::Null)
}

fn failure_envelope(op: &str, error: StageError) -> Value {
    let envelope = ErrorEnvelope::failure(
        RunContext::new("", op),
        vec![error],
        CleanupReport::not_required(),
        PartialState::none(),
    );
    serde_json::to_value(&envelope).unwrap_or(Value::Null)
}

fn default_owner() -> String {
    let uid = stage_platform::unix::current_uid().unwrap_or(0);
    format!("cli:{uid}:{}", std::process::id())
}

fn next_request_id() -> String {
    let seq = REQUEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!("cli-{}-{seq}", std::process::id())
}

pub(crate) fn verify_daemon_peer(
    stream: &UnixStream,
    socket_path: &Path,
) -> Result<(), StageError> {
    let expected_uid = expected_daemon_uid()?;
    stage_platform::unix::verify_peer_uid(stream, expected_uid, socket_path)
}

impl DaemonClient {
    pub fn connect(
        socket_override: Option<&Path>,
        owner: Option<&str>,
    ) -> Result<Option<Self>, StageError> {
        let socket_path = socket_override
            .map(PathBuf::from)
            .unwrap_or_else(stage_platform::paths::default_socket_path);
        let probe = match UnixStream::connect(&socket_path) {
            Ok(probe) => probe,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(None);
            }
            Err(error) => {
                return Err(StageError::new(
                    ErrorCode::DaemonUnavailable,
                    Phase::Preflight,
                    format!("daemon not reachable at {}: {error}", socket_path.display()),
                ));
            }
        };
        verify_daemon_peer(&probe, &socket_path)?;
        drop(probe);
        Ok(Some(Self {
            socket_path,
            owner: owner.map(str::to_owned).unwrap_or_else(default_owner),
        }))
    }

    pub fn call(&self, op: &str, params: Value) -> Value {
        self.call_with(op, params, None, None, None)
    }

    pub fn call_with(
        &self,
        op: &str,
        mut params: Value,
        owner_override: Option<&str>,
        idempotency_key: Option<&str>,
        correlation_id: Option<&str>,
    ) -> Value {
        if api::manifest_operation(op) || op == "evidence.export" {
            let cwd = match std::env::current_dir() {
                Ok(cwd) => cwd,
                Err(error) => {
                    return failure_envelope(
                        op,
                        StageError::new(
                            ErrorCode::RequestInvalid,
                            Phase::Preflight,
                            format!("cannot determine client cwd: {error}"),
                        ),
                    )
                }
            };
            if api::manifest_operation(op) {
                let env_file = std::env::var_os("STAGE_FILE")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from);
                if let Err(error) =
                    api::attach_manifest_request(op, &mut params, &cwd, env_file.as_deref())
                {
                    return failure_envelope(op, error);
                }
            }
            if op == "evidence.export" {
                if let Some(out) = params.get("out").and_then(Value::as_str).map(PathBuf::from) {
                    let resolved = if out.is_absolute() {
                        out
                    } else {
                        cwd.join(out)
                    };
                    if let Some(object) = params.as_object_mut() {
                        object.insert(
                            String::from("out"),
                            json!(resolved.to_string_lossy().into_owned()),
                        );
                    }
                }
            }
        }
        let Ok(mut stream) = UnixStream::connect(&self.socket_path) else {
            return unavailable_envelope(
                op,
                format!("daemon not reachable at {}", self.socket_path.display()),
            );
        };
        if let Err(error) = verify_daemon_peer(&stream, &self.socket_path) {
            return failure_envelope(op, error);
        }
        if let Err(error) = stream.set_read_timeout(Some(Duration::from_secs(35))) {
            return unavailable_envelope(op, format!("cannot set daemon read timeout: {error}"));
        }
        if let Err(error) = stream.set_write_timeout(Some(Duration::from_secs(10))) {
            return unavailable_envelope(op, format!("cannot set daemon write timeout: {error}"));
        }
        let Ok(read_stream) = stream.try_clone() else {
            return unavailable_envelope(op, String::from("cannot clone daemon socket"));
        };
        let mut reader = BufReader::new(read_stream);
        let hello = json!({
            "op": "hello",
            "protocol": 2,
            "client": {"name": "stage-cli", "version": env!("CARGO_PKG_VERSION")},
        });
        if send_line(&mut stream, &hello).is_err() {
            return unavailable_envelope(op, String::from("cannot send hello to daemon"));
        }
        let hello_reply = match read_line(&mut reader) {
            Ok(value) => value,
            Err(error) => return unavailable_envelope(op, error),
        };
        if hello_reply.get("ok").and_then(Value::as_bool) != Some(true) {
            return hello_reply;
        }
        let mut request = json!({
            "op": op,
            "id": next_request_id(),
            "protocol": 2,
            "owner": owner_override.unwrap_or(&self.owner),
            "params": params,
        });
        if let Some(object) = request.as_object_mut() {
            if let Some(key) = idempotency_key {
                object.insert(String::from("idempotency_key"), json!(key));
            }
            if let Some(correlation) = correlation_id {
                object.insert(String::from("correlation_id"), json!(correlation));
            }
        }
        if send_line(&mut stream, &request).is_err() {
            return unavailable_envelope(op, String::from("cannot send request to daemon"));
        }
        match read_line(&mut reader) {
            Ok(value) => value,
            Err(error) => unavailable_envelope(op, error),
        }
    }

    pub fn wait_for_run(&self, mut response: Value) -> Value {
        for _ in 0..1000 {
            let ok = response.get("ok").and_then(Value::as_bool) == Some(true);
            if !ok {
                return response;
            }
            let result = response.get("result").cloned().unwrap_or(Value::Null);
            let running = result.get("state").and_then(Value::as_str) == Some("running");
            let run_id = result
                .get("run_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if !running {
                return response;
            }
            let Some(run_id) = run_id else {
                return response;
            };
            let next = self.call("runs.wait", json!({"run_id": run_id}));
            if next.get("ok").and_then(Value::as_bool) == Some(false) {
                return next;
            }
            if next
                .get("result")
                .and_then(|value| value.get("state"))
                .and_then(Value::as_str)
                == Some("running")
            {
                response = next;
                continue;
            }
            return next;
        }
        response
    }

    pub fn stream_subscribe(
        &self,
        params: Value,
        mut on_frame: impl FnMut(&Value) -> bool,
    ) -> Value {
        let Ok(mut stream) = UnixStream::connect(&self.socket_path) else {
            return unavailable_envelope(
                "events.subscribe",
                format!("daemon not reachable at {}", self.socket_path.display()),
            );
        };
        if let Err(error) = verify_daemon_peer(&stream, &self.socket_path) {
            return failure_envelope("events.subscribe", error);
        }
        let Ok(read_stream) = stream.try_clone() else {
            return unavailable_envelope(
                "events.subscribe",
                String::from("cannot clone daemon socket"),
            );
        };
        let mut reader = BufReader::new(read_stream);
        let hello = json!({
            "op": "hello",
            "protocol": 2,
            "client": {"name": "stage-cli", "version": env!("CARGO_PKG_VERSION")},
        });
        if send_line(&mut stream, &hello).is_err() {
            return unavailable_envelope(
                "events.subscribe",
                String::from("cannot send hello to daemon"),
            );
        }
        match read_line(&mut reader) {
            Ok(value) if value.get("ok").and_then(Value::as_bool) == Some(true) => {}
            Ok(value) => return value,
            Err(error) => return unavailable_envelope("events.subscribe", error),
        }
        let request = json!({
            "op": "events.subscribe",
            "id": next_request_id(),
            "protocol": 2,
            "owner": self.owner,
            "params": params,
        });
        if send_line(&mut stream, &request).is_err() {
            return unavailable_envelope(
                "events.subscribe",
                String::from("cannot send subscribe request"),
            );
        }
        let mut last = Value::Null;
        loop {
            match read_line_optional(&mut reader) {
                Ok(Some(frame)) => {
                    let stop = !on_frame(&frame);
                    let is_terminal = frame.get("type").and_then(Value::as_str) == Some("end")
                        || frame.get("type").and_then(Value::as_str) == Some("error");
                    last = frame;
                    if stop || is_terminal {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    return unavailable_envelope("events.subscribe", error);
                }
            }
        }
        last
    }
}

fn send_line(stream: &mut UnixStream, value: &Value) -> Result<(), String> {
    let text = serde_json::to_string(value).map_err(|error| error.to_string())?;
    stream
        .write_all(text.as_bytes())
        .map_err(|error| error.to_string())?;
    stream.write_all(b"\n").map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())
}

fn read_line(reader: &mut BufReader<UnixStream>) -> Result<Value, String> {
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|error| error.to_string())?;
    if read == 0 {
        return Err(String::from("daemon closed the connection without a reply"));
    }
    serde_json::from_str(line.trim()).map_err(|error| format!("daemon reply json: {error}"))
}

fn read_line_optional(reader: &mut BufReader<UnixStream>) -> Result<Option<Value>, String> {
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|error| error.to_string())?;
    if read == 0 {
        return Ok(None);
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    serde_json::from_str(trimmed)
        .map(Some)
        .map_err(|error| format!("daemon frame json: {error}"))
}
