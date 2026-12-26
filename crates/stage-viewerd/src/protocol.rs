use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerStatus {
    pub generation: u64,
    pub stage: String,
    pub login_epoch: Option<u64>,
    pub owner_pid: u32,
    pub connected: bool,
    pub capture_ok: bool,
    pub connected_since: u64,
    #[serde(default)]
    pub tainted: Option<String>,
    pub captures: u64,
    pub inputs: u64,
}

impl ViewerStatus {
    pub fn to_json(&self) -> Value {
        json!({
            "ok": true,
            "generation": self.generation,
            "stage": self.stage,
            "login_epoch": self.login_epoch,
            "owner_pid": self.owner_pid,
            "connected": self.connected,
            "capture_ok": self.capture_ok,
            "connected_since": self.connected_since,
            "tainted": self.tainted,
            "captures": self.captures,
            "inputs": self.inputs,
        })
    }

    pub fn from_json(value: &Value) -> Option<Self> {
        Some(Self {
            generation: value.get("generation")?.as_u64()?,
            stage: value.get("stage")?.as_str()?.to_owned(),
            login_epoch: value.get("login_epoch").and_then(Value::as_u64),
            owner_pid: value.get("owner_pid")?.as_u64()? as u32,
            connected: value.get("connected")?.as_bool()?,
            capture_ok: value.get("capture_ok")?.as_bool()?,
            connected_since: value.get("connected_since")?.as_u64()?,
            tainted: value
                .get("tainted")
                .and_then(Value::as_str)
                .map(str::to_owned),
            captures: value
                .get("captures")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MIN),
            inputs: value
                .get("inputs")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MIN),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputCommand {
    pub operation: String,
    pub action: Value,
}

pub fn input_command_from_request(operation: &str, action: &Value) -> InputCommand {
    InputCommand {
        operation: operation.to_owned(),
        action: action.clone(),
    }
}

/// Read-only snapshot of the host display probe used to configure a viewer presentation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProbeSnapshot {
    #[serde(default)]
    pub width_pt: Option<u32>,
    #[serde(default)]
    pub height_pt: Option<u32>,
    #[serde(default)]
    pub backing_scale: Option<u32>,
    #[serde(default)]
    pub refresh_hz: Option<u32>,
    #[serde(default)]
    pub safe_area_top_pt: Option<u32>,
    #[serde(default)]
    pub notch: Option<bool>,
}

pub fn parse_probe_snapshot(value: &Value) -> Option<ProbeSnapshot> {
    let width_pt = value
        .get("width")
        .or_else(|| value.get("width_pt"))
        .and_then(Value::as_u64)
        .map(|value| value as u32)?;
    let height_pt = value
        .get("height")
        .or_else(|| value.get("height_pt"))
        .and_then(Value::as_u64)
        .map(|value| value as u32)?;
    let backing_scale = value
        .get("backing_scale")
        .and_then(Value::as_u64)
        .map(|value| value as u32);
    let refresh_hz = value
        .get("max_fps")
        .or_else(|| value.get("refresh_hz"))
        .and_then(Value::as_u64)
        .map(|value| value as u32);
    let safe_area_top_pt = value
        .get("safe_area_top")
        .or_else(|| value.get("safe_area_top_pt"))
        .and_then(Value::as_u64)
        .map(|value| value as u32);
    let notch = value
        .get("notch")
        .and_then(Value::as_bool)
        .or_else(|| safe_area_top_pt.map(|top| top > 0));
    Some(ProbeSnapshot {
        width_pt: Some(width_pt),
        height_pt: Some(height_pt),
        backing_scale,
        refresh_hz,
        safe_area_top_pt,
        notch,
    })
}
