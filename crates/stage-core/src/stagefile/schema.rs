use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::error::{ErrorCode, Phase, Remediation, StageError};
use crate::mode::{
    AppCooperation, CapabilityFidelity, CapabilityId, CapabilityRequirement, ModeId,
};
use crate::profile::Preset;

pub const STAGEFILE_SCHEMA_VERSION: u32 = 1;
pub const STAGEFILE_MAX_BYTES: usize = 1024 * 1024;
pub const DEFAULT_TEST_TIMEOUT_MS: u64 = 5 * 60 * 1000;
pub const DEFAULT_HOOK_TIMEOUT_MS: u64 = 2 * 60 * 1000;
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 6 * 60 * 60 * 1000;
pub const MAX_RETRY_BACKOFF_MS: u64 = 30_000;
pub const MAX_RETRIES: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: ErrorCode,
    pub pointer: String,
    pub message: String,
}

impl Diagnostic {
    pub fn new(code: ErrorCode, pointer: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            pointer: pointer.into(),
            message: message.into(),
        }
    }

    pub fn to_stage_error(&self, id: impl Into<String>, ts_unix_ms: u64) -> StageError {
        let phase = if self.code == ErrorCode::ConfigManifestParseError {
            Phase::Parse
        } else {
            Phase::Validate
        };
        // `/` is the whole document (file-level failures such as I/O): there is no field to
        // point at, so neither the message nor the remediation names one.
        let whole_document = self.pointer == "/";
        let remediation = Remediation::for_code(
            self.code,
            if whole_document {
                String::from("Fix the Stagefile (or its permissions) and rerun validation.")
            } else {
                format!(
                    "Fix the Stagefile field at {} and rerun validation.",
                    self.pointer
                )
            },
        )
        .do_not("weaken schema validation or silently ignore unknown fields");
        StageError::new(
            self.code,
            phase,
            if whole_document {
                self.message.clone()
            } else {
                format!("{} ({})", self.message, self.pointer)
            },
        )
        .with_id(id)
        .with_ts(ts_unix_ms)
        .with_details(serde_json::json!({
            "pointer": self.pointer,
            "diagnostic_code": self.code,
        }))
        .with_remediation(remediation)
    }
}

pub fn diagnostics_to_stage_errors(diagnostics: &[Diagnostic], ts_unix_ms: u64) -> Vec<StageError> {
    diagnostics
        .iter()
        .enumerate()
        .map(|(index, diagnostic)| diagnostic.to_stage_error(format!("e{}", index + 1), ts_unix_ms))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppInstall {
    Copy,
    Deploy,
}

impl AppInstall {
    pub fn as_str(self) -> &'static str {
        match self {
            AppInstall::Copy => "copy",
            AppInstall::Deploy => "deploy",
        }
    }
}

impl FromStr for AppInstall {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim() {
            "copy" => Ok(AppInstall::Copy),
            "deploy" => Ok(AppInstall::Deploy),
            other => Err(format!(
                "unknown app.install '{other}' (expected copy or deploy)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSpec {
    pub bundle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(default)]
    pub launch_args: Vec<String>,
    pub install: AppInstall,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "AppCooperation::is_unknown")]
    pub cooperation: AppCooperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModesSpec {
    pub allowed: Vec<ModeId>,
    pub default: ModeId,
    pub matrix: Vec<ModeId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionSeed {
    Accessibility,
    ScreenRecording,
    InputMonitoring,
    Automation,
}

impl PermissionSeed {
    pub fn as_str(self) -> &'static str {
        match self {
            PermissionSeed::Accessibility => "accessibility",
            PermissionSeed::ScreenRecording => "screen_recording",
            PermissionSeed::InputMonitoring => "input_monitoring",
            PermissionSeed::Automation => "automation",
        }
    }
}

impl FromStr for PermissionSeed {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim() {
            "accessibility" => Ok(PermissionSeed::Accessibility),
            "screen_recording" => Ok(PermissionSeed::ScreenRecording),
            "input_monitoring" => Ok(PermissionSeed::InputMonitoring),
            "automation" => Ok(PermissionSeed::Automation),
            other => Err(format!(
                "unknown permission '{other}' (expected accessibility, screen_recording, input_monitoring or automation)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageProfileRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<Preset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProfileSpec {
    #[serde(default)]
    pub requires: Vec<CapabilityRequirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_profile: Option<StageProfileRef>,
    #[serde(default)]
    pub golden_home: bool,
    #[serde(default)]
    pub permissions: Vec<PermissionSeed>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EnvironmentSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyboard_layout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_home: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "kebab-case")]
pub enum SecretRef {
    HostEnv {
        name: String,
    },
    File {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
    },
    Keychain {
        service: String,
        account: String,
    },
}

impl SecretRef {
    pub fn from_str_name(&self) -> &'static str {
        match self {
            SecretRef::HostEnv { .. } => "host-env",
            SecretRef::File { .. } => "file",
            SecretRef::Keychain { .. } => "keychain",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSpec {
    pub source: String,
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Default for WorkspaceSpec {
    fn default() -> Self {
        Self {
            source: String::from("."),
            exclude: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookSpec {
    pub name: String,
    pub run: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub timeout_ms: u64,
    #[serde(default)]
    pub requires: Vec<CapabilityRequirement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HooksSpec {
    #[serde(default)]
    pub setup: Vec<HookSpec>,
    #[serde(default)]
    pub teardown: Vec<HookSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetryOn {
    ExitCode(u8),
    Timeout,
}

impl Serialize for RetryOn {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            RetryOn::ExitCode(code) => serializer.serialize_u64(u64::from(*code)),
            RetryOn::Timeout => serializer.serialize_str("timeout"),
        }
    }
}

struct RetryOnVisitor;

impl<'de> Visitor<'de> for RetryOnVisitor {
    type Value = RetryOn;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an exit code 1..=255 or the string \"timeout\"")
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        if value == 0 || value > 255 {
            return Err(E::custom("retry exit code must be 1..=255"));
        }
        Ok(RetryOn::ExitCode(value as u8))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        if value <= 0 || value > 255 {
            return Err(E::custom("retry exit code must be 1..=255"));
        }
        Ok(RetryOn::ExitCode(value as u8))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        match value {
            "timeout" => Ok(RetryOn::Timeout),
            other => Err(E::custom(format!(
                "unknown retry selector '{other}' (expected exit code or timeout)"
            ))),
        }
    }
}

impl<'de> Deserialize<'de> for RetryOn {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(RetryOnVisitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RetrySpec {
    pub max: u32,
    #[serde(default)]
    pub on: Vec<RetryOn>,
    pub backoff_ms: u64,
    pub reset_home: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureSelector {
    Screenshot,
    Windows,
    Processes,
    Clipboard,
    Logs,
    Artifacts,
    Diagnostics,
    ScreenRecording,
}

impl CaptureSelector {
    pub fn as_str(self) -> &'static str {
        match self {
            CaptureSelector::Screenshot => "screenshot",
            CaptureSelector::Windows => "windows",
            CaptureSelector::Processes => "processes",
            CaptureSelector::Clipboard => "clipboard",
            CaptureSelector::Logs => "logs",
            CaptureSelector::Artifacts => "artifacts",
            CaptureSelector::Diagnostics => "diagnostics",
            CaptureSelector::ScreenRecording => "screen-recording",
        }
    }
}

impl FromStr for CaptureSelector {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim() {
            "screenshot" => Ok(CaptureSelector::Screenshot),
            "windows" => Ok(CaptureSelector::Windows),
            "processes" => Ok(CaptureSelector::Processes),
            "clipboard" => Ok(CaptureSelector::Clipboard),
            "logs" => Ok(CaptureSelector::Logs),
            "artifacts" => Ok(CaptureSelector::Artifacts),
            "diagnostics" => Ok(CaptureSelector::Diagnostics),
            "screen-recording" => Ok(CaptureSelector::ScreenRecording),
            other => Err(format!(
                "unknown capture selector '{other}' (expected screenshot, windows, processes, clipboard, logs, artifacts, diagnostics or screen-recording)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSpec {
    pub path: String,
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSpec {
    pub name: String,
    pub run: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub timeout_ms: u64,
    #[serde(default)]
    pub requires: Vec<CapabilityRequirement>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub retries: RetrySpec,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactSpec>,
    #[serde(default)]
    pub on_success: Vec<CaptureSelector>,
    #[serde(default)]
    pub on_failure: Vec<CaptureSelector>,
    #[serde(default)]
    pub continue_on_failure: bool,
    #[serde(default)]
    pub fail_fast: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedManifest {
    pub version: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppSpec>,
    pub modes: ModesSpec,
    pub default_profile: String,
    pub profiles: BTreeMap<String, ProfileSpec>,
    pub environment: EnvironmentSpec,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretRef>,
    pub workspace: WorkspaceSpec,
    pub hooks: HooksSpec,
    pub tests: Vec<TestSpec>,
    #[serde(skip)]
    pub extensions: BTreeMap<String, Value>,
}

impl NormalizedManifest {
    pub fn selected_profile(&self, name: &str) -> Option<&ProfileSpec> {
        self.profiles.get(name)
    }

    pub fn default_profile_spec(&self) -> Option<&ProfileSpec> {
        self.profiles.get(&self.default_profile)
    }

    pub fn profile_allows_reset_home(&self, profile: &str) -> bool {
        self.profiles
            .get(profile)
            .map(|spec| spec.golden_home)
            .unwrap_or(false)
    }
}

pub fn duration_ms(value: &Value) -> Result<u64, String> {
    let Some(text) = value.as_str() else {
        return Err(String::from(
            "duration must be a string such as 30s, 5m or 1h",
        ));
    };
    parse_duration_ms(text)
}

pub fn parse_duration_ms(text: &str) -> Result<u64, String> {
    let text = text.trim();
    if text.len() < 2 {
        return Err(format!("invalid duration '{text}'"));
    }
    let (digits, unit) = text.split_at(text.len() - 1);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "invalid duration '{text}' (expected digits + s/m/h)"
        ));
    }
    let amount: u64 = digits
        .parse()
        .map_err(|_| format!("duration out of range '{text}'"))?;
    let multiplier = match unit {
        "s" => 1_000u64,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => return Err(format!("invalid duration unit in '{text}' (use s, m or h)")),
    };
    amount
        .checked_mul(multiplier)
        .ok_or_else(|| format!("duration out of range '{text}'"))
}

fn is_block_scalar_header_token(token: &str) -> bool {
    let Some(rest) = token.strip_prefix('|').or_else(|| token.strip_prefix('>')) else {
        return false;
    };
    let mut sign = false;
    let mut digit = false;
    for ch in rest.chars() {
        match ch {
            '+' | '-' if !sign => sign = true,
            '1'..='9' if !digit => digit = true,
            _ => return false,
        }
    }
    true
}

pub fn pre_scan_yaml(source: &str) -> Result<(), String> {
    if source.len() > STAGEFILE_MAX_BYTES {
        return Err(format!(
            "Stagefile exceeds {} byte limit",
            STAGEFILE_MAX_BYTES
        ));
    }
    let mut document_markers = 0usize;
    let mut block_parent_indent: Option<usize> = None;
    for (line_no, raw_line) in source.lines().enumerate() {
        let trimmed_start = raw_line.trim_start();
        let indent = raw_line.len() - trimmed_start.len();
        if let Some(parent_indent) = block_parent_indent {
            if trimmed_start.is_empty() || indent > parent_indent {
                continue;
            }
            block_parent_indent = None;
        }
        if trimmed_start == "---" || trimmed_start.starts_with("--- ") {
            document_markers += 1;
            if document_markers > 1 {
                return Err(String::from(
                    "Stagefile must contain a single YAML document",
                ));
            }
        }
        if trimmed_start.starts_with('#') || trimmed_start.is_empty() {
            continue;
        }
        let chars: Vec<char> = raw_line.chars().collect();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut token_start = true;
        let mut i = 0usize;
        let mut comment_index = raw_line.len();
        while i < chars.len() {
            let c = chars[i];
            if in_single {
                if c == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                }
                i += 1;
                continue;
            }
            if in_double {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_double = false;
                }
                i += 1;
                continue;
            }
            match c {
                '#' if token_start || i == 0 || chars[i - 1].is_whitespace() => {
                    comment_index = raw_line
                        .char_indices()
                        .nth(i)
                        .map(|(byte, _)| byte)
                        .unwrap_or(raw_line.len());
                    break;
                }
                '\'' => {
                    in_single = true;
                    token_start = false;
                }
                '"' => {
                    in_double = true;
                    token_start = false;
                }
                '&' | '*' if token_start => {
                    let next = chars.get(i + 1).copied().unwrap_or(' ');
                    if !next.is_whitespace() && next != ',' && next != ']' && next != '}' {
                        return Err(format!(
                            "YAML anchors and aliases are not allowed (line {})",
                            line_no + 1
                        ));
                    }
                    token_start = false;
                }
                '[' | '{' | ',' | ':' | '-' | '?' => {
                    token_start = !(c == '-' && i > 0 && !chars[i - 1].is_whitespace());
                }
                ' ' | '\t' => token_start = true,
                _ => token_start = false,
            }
            i += 1;
        }
        let code = raw_line[..comment_index].trim_end();
        if let Some(token) = code.split_whitespace().last() {
            if is_block_scalar_header_token(token) {
                block_parent_indent = Some(indent);
            }
        }
    }
    Ok(())
}

struct StrictYaml(Value);

struct StrictKey(String);

impl<'de> Deserialize<'de> for StrictKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = StrictKey;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string map key")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictKey(value.to_owned()))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictKey(value))
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Err(E::custom("non-string map keys are not allowed"))
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Err(E::custom("non-string map keys are not allowed"))
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Err(E::custom("non-string map keys are not allowed"))
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Err(E::custom("non-string map keys are not allowed"))
            }
        }
        deserializer.deserialize_any(KeyVisitor)
    }
}

impl<'de> Deserialize<'de> for StrictYaml {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;
        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = StrictYaml;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a YAML value")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictYaml(Value::Bool(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictYaml(Value::Number(Number::from(value))))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictYaml(Value::Number(Number::from(value))))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                let number = Number::from_f64(value)
                    .ok_or_else(|| E::custom("non-finite YAML numbers are not allowed"))?;
                Ok(StrictYaml(Value::Number(number)))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictYaml(Value::String(value.to_owned())))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictYaml(Value::String(value)))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictYaml(Value::Null))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictYaml(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<StrictYaml>()? {
                    items.push(item.0);
                }
                Ok(StrictYaml(Value::Array(items)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<StrictKey>()? {
                    if object.contains_key(&key.0) {
                        return Err(de::Error::custom(format!("duplicate key `{}`", key.0)));
                    }
                    let value = map.next_value::<StrictYaml>()?;
                    object.insert(key.0, value.0);
                }
                Ok(StrictYaml(Value::Object(object)))
            }

            fn visit_enum<A: de::EnumAccess<'de>>(self, _data: A) -> Result<Self::Value, A::Error> {
                Err(de::Error::custom("YAML tags are not allowed"))
            }
        }
        deserializer.deserialize_any(ValueVisitor)
    }
}

pub fn parse_yaml(source: &str) -> Result<Value, Diagnostic> {
    if let Err(message) = pre_scan_yaml(source) {
        return Err(Diagnostic::new(
            ErrorCode::ConfigManifestParseError,
            "/",
            message,
        ));
    }
    let parsed: StrictYaml = serde_yaml_ng::from_str(source).map_err(|error| {
        Diagnostic::new(
            ErrorCode::ConfigManifestParseError,
            "/",
            format!("YAML parse error: {error}"),
        )
    })?;
    Ok(parsed.0)
}

pub fn display_spec_valid(text: &str) -> bool {
    if text == "physical" {
        return true;
    }
    let parts: Vec<&str> = text.split('@').collect();
    let (dimensions, scale, refresh) = match parts.as_slice() {
        [dimensions, refresh] => (*dimensions, None, *refresh),
        [dimensions, scale, refresh] => (*dimensions, Some(*scale), *refresh),
        _ => return false,
    };
    let Some((width, height)) = dimensions.split_once('x') else {
        return false;
    };
    let positive = |value: &str| {
        !value.is_empty()
            && value.chars().all(|c| c.is_ascii_digit())
            && value.parse::<u32>().map(|n| n > 0).unwrap_or(false)
    };
    let scale_ok = match scale {
        Some(scale) => scale.strip_suffix('x').map(positive).unwrap_or(false),
        None => true,
    };
    positive(width) && positive(height) && scale_ok && positive(refresh)
}

pub fn normalize_relative_path(path: &str) -> Result<String, String> {
    let path = path.trim();
    if path.is_empty() {
        return Err(String::from("path must not be empty"));
    }
    if path.contains('\0') || path.contains('\n') || path.contains('\r') {
        return Err(String::from("path contains control characters"));
    }
    if path.starts_with('/') {
        return Err(String::from("absolute paths are not allowed"));
    }
    if path.contains('\\') {
        return Err(String::from(
            "backslash paths are not allowed; use POSIX '/' separators",
        ));
    }
    if path.split('/').any(|component| component == "..") {
        return Err(String::from(
            "path must not escape the project root with '..'",
        ));
    }
    let mut parts = Vec::new();
    for component in path.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        parts.push(component);
    }
    if parts.is_empty() {
        return Ok(String::from("."));
    }
    Ok(parts.join("/"))
}

pub fn validate_relative_path(path: &str, pointer: &str) -> (Option<String>, Option<Diagnostic>) {
    match normalize_relative_path(path) {
        Ok(normalized) => (Some(normalized), None),
        Err(message) => (
            None,
            Some(Diagnostic::new(
                ErrorCode::ConfigManifestPathEscape,
                pointer,
                message,
            )),
        ),
    }
}

pub fn pointer_escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

pub fn pointer_join(base: &str, key: &str) -> String {
    if base == "/" || base.is_empty() {
        format!("/{}", pointer_escape(key))
    } else {
        format!("{}/{}", base, pointer_escape(key))
    }
}

pub fn pointer_index(base: &str, index: usize) -> String {
    format!("{}/{}", base, index)
}

pub fn env_key_valid(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn test_name_valid(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn project_name_valid(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 40 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn profile_name_valid(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

pub fn hook_name_valid(name: &str) -> bool {
    test_name_valid(name)
}

pub fn validate_capability_list(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Vec<CapabilityRequirement>> {
    let Some(array) = value.as_array() else {
        diagnostics.push(Diagnostic::new(
            ErrorCode::ConfigManifestSchemaInvalid,
            pointer,
            "expected a list of capability IDs or {capability, fidelity} requirements",
        ));
        return None;
    };
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (index, item) in array.iter().enumerate() {
        let item_pointer = pointer_index(pointer, index);
        let requirement = match item {
            Value::String(text) => match text.parse::<CapabilityId>() {
                Ok(id) => Some(CapabilityRequirement::new(id)),
                Err(_) => {
                    diagnostics.push(Diagnostic::new(
                        ErrorCode::ConfigManifestSchemaInvalid,
                        item_pointer.clone(),
                        format!("unknown capability ID '{text}'"),
                    ));
                    None
                }
            },
            Value::Object(object) => {
                let mut capability: Option<CapabilityId> = None;
                let mut fidelity: Option<CapabilityFidelity> = None;
                for (key, value) in object {
                    let key_pointer = pointer_join(&item_pointer, key);
                    match key.as_str() {
                        "capability" => match value.as_str() {
                            Some(text) => match text.parse::<CapabilityId>() {
                                Ok(id) => capability = Some(id),
                                Err(_) => diagnostics.push(Diagnostic::new(
                                    ErrorCode::ConfigManifestSchemaInvalid,
                                    key_pointer,
                                    format!("unknown capability ID '{text}'"),
                                )),
                            },
                            None => diagnostics.push(Diagnostic::new(
                                ErrorCode::ConfigManifestSchemaInvalid,
                                key_pointer,
                                "capability requirement capability must be a string",
                            )),
                        },
                        "fidelity" => match value.as_str() {
                            Some("native") => {
                                fidelity = Some(CapabilityFidelity::Native);
                            }
                            Some(other) => diagnostics.push(Diagnostic::new(
                                ErrorCode::ConfigManifestSchemaInvalid,
                                key_pointer,
                                format!(
                                    "unknown or unsupported capability fidelity '{other}' (expected native)"
                                ),
                            )),
                            None => diagnostics.push(Diagnostic::new(
                                ErrorCode::ConfigManifestSchemaInvalid,
                                key_pointer,
                                "capability requirement fidelity must be a string",
                            )),
                        },
                        other => diagnostics.push(Diagnostic::new(
                            ErrorCode::ConfigManifestSchemaInvalid,
                            key_pointer,
                            format!("unknown capability requirement key '{other}'"),
                        )),
                    }
                }
                let Some(capability) = capability else {
                    if !object.contains_key("capability") {
                        diagnostics.push(Diagnostic::new(
                            ErrorCode::ConfigManifestSchemaInvalid,
                            pointer_join(&item_pointer, "capability"),
                            "capability requirement requires `capability`",
                        ));
                    }
                    continue;
                };
                Some(match fidelity {
                    Some(CapabilityFidelity::Native) => CapabilityRequirement::native(capability),
                    _ => CapabilityRequirement::new(capability),
                })
            }
            _ => {
                diagnostics.push(Diagnostic::new(
                    ErrorCode::ConfigManifestSchemaInvalid,
                    item_pointer.clone(),
                    "capability requirement must be a string or {capability, fidelity} map",
                ));
                None
            }
        };
        let Some(requirement) = requirement else {
            continue;
        };
        if !seen.insert(requirement.capability) {
            diagnostics.push(Diagnostic::new(
                ErrorCode::ConfigManifestSchemaInvalid,
                item_pointer,
                format!("duplicate capability ID '{}'", requirement.capability),
            ));
        } else {
            out.push(requirement);
        }
    }
    Some(out)
}

pub fn string_map(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Vec<Diagnostic>,
    env_keys_only: bool,
) -> Option<BTreeMap<String, String>> {
    let Some(object) = value.as_object() else {
        diagnostics.push(Diagnostic::new(
            ErrorCode::ConfigManifestSchemaInvalid,
            pointer,
            "expected a mapping of strings",
        ));
        return None;
    };
    let mut out = BTreeMap::new();
    for (key, item) in object {
        let item_pointer = pointer_join(pointer, key);
        if env_keys_only && !env_key_valid(key) {
            diagnostics.push(Diagnostic::new(
                ErrorCode::ConfigManifestSchemaInvalid,
                item_pointer.clone(),
                format!("invalid environment variable name '{key}'"),
            ));
        }
        let Some(text) = item.as_str() else {
            diagnostics.push(Diagnostic::new(
                ErrorCode::ConfigManifestSchemaInvalid,
                item_pointer,
                "environment value must be a string",
            ));
            continue;
        };
        out.insert(key.clone(), text.to_owned());
    }
    Some(out)
}
