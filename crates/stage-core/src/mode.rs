//! Area 02 pure mode/capability contract: closed capability catalog, mode descriptors,
//! read-only observations, metadata schema, requirement negotiation and no-fallback policy.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use crate::error::{AgentAction, Phase, Remediation, StageError};
use crate::error::RunContext;

pub const MODE_CONTRACT_VERSION: u32 = 1;
pub const CAPABILITY_CATALOG_VERSION: &str = "1";
pub const METADATA_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeId {
    Shadow,
    Twin,
    Bare,
}

impl ModeId {
    pub const ALL: [ModeId; 3] = [ModeId::Shadow, ModeId::Twin, ModeId::Bare];

    pub fn as_str(self) -> &'static str {
        match self {
            ModeId::Shadow => "shadow",
            ModeId::Twin => "twin",
            ModeId::Bare => "bare",
        }
    }
}

impl fmt::Display for ModeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ModeId {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "shadow" => Ok(ModeId::Shadow),
            "twin" => Ok(ModeId::Twin),
            "bare" => Ok(ModeId::Bare),
            other => Err(format!(
                "unknown mode '{other}' (expected shadow, twin or bare)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SipPosture {
    Full,
    CustomWithoutFs,
    CustomOther,
    Disabled,
    Unknown,
}

impl SipPosture {
    pub fn as_str(self) -> &'static str {
        match self {
            SipPosture::Full => "full",
            SipPosture::CustomWithoutFs => "custom_without_fs",
            SipPosture::CustomOther => "custom_other",
            SipPosture::Disabled => "disabled",
            SipPosture::Unknown => "unknown",
        }
    }
}

impl fmt::Display for SipPosture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SipPosture {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "full" => Ok(SipPosture::Full),
            "custom_without_fs" => Ok(SipPosture::CustomWithoutFs),
            "custom_other" => Ok(SipPosture::CustomOther),
            "disabled" => Ok(SipPosture::Disabled),
            "unknown" => Ok(SipPosture::Unknown),
            other => Err(format!("unknown SIP posture '{other}'")),
        }
    }
}

/// Read-only parser for `csrutil status` output. Unrecognized/empty output fails closed to
/// `unknown`; Stage never invokes SIP-mutating commands.
pub fn parse_sip_status(text: &str) -> SipPosture {
    let lower = text.to_ascii_lowercase();
    if lower.trim().is_empty() {
        return SipPosture::Unknown;
    }
    if lower.contains("system integrity protection status: disabled")
        || lower.contains("system integrity protection status: unknown")
    {
        return if lower.contains("status: disabled") {
            SipPosture::Disabled
        } else {
            SipPosture::Unknown
        };
    }
    let mut recognized = false;
    let mut extended_disabled = false;
    let mut filesystem_disabled = false;
    let mut status_enabled = false;
    for line in lower.lines() {
        let line = line.trim();
        if line.starts_with("system integrity protection status:") {
            recognized = true;
            if line.contains("enabled") {
                status_enabled = true;
            } else if line.contains("disabled") {
                return SipPosture::Disabled;
            }
        } else if line.starts_with("filesystem protections:") {
            recognized = true;
            if line.contains("disabled") {
                filesystem_disabled = true;
            } else if !line.contains("enabled") {
                return SipPosture::Unknown;
            }
        } else if line.contains(':') {
            if line.contains(": disabled") || line.contains(": not enforced") {
                recognized = true;
                extended_disabled = true;
            } else if line.contains(": enabled") {
                recognized = true;
            }
        }
    }
    if !recognized {
        return SipPosture::Unknown;
    }
    if filesystem_disabled {
        if extended_disabled {
            SipPosture::CustomOther
        } else {
            SipPosture::CustomWithoutFs
        }
    } else if status_enabled || recognized {
        if extended_disabled {
            SipPosture::CustomOther
        } else {
            SipPosture::Full
        }
    } else {
        SipPosture::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityId {
    Gui,
    AppLaunch,
    AppForeground,
    CaptureScreenshot,
    CaptureRecording,
    Ax,
    PointerInput,
    KeyboardInput,
    InputUnicode,
    RealCursor,
    Clipboard,
    Notifications,
    NotificationsDismiss,
    Locale,
    NetworkLoopback,
    ExternalNetwork,
    AudioOutput,
    IsolatedSession,
    TccIsolated,
    FullSip,
    PhysicalPanel,
    HardwareNotch,
    VirtualDisplay,
    BareTrim,
}

impl CapabilityId {
    pub const ALL: [CapabilityId; 24] = [
        CapabilityId::Gui,
        CapabilityId::AppLaunch,
        CapabilityId::AppForeground,
        CapabilityId::CaptureScreenshot,
        CapabilityId::CaptureRecording,
        CapabilityId::Ax,
        CapabilityId::PointerInput,
        CapabilityId::KeyboardInput,
        CapabilityId::InputUnicode,
        CapabilityId::RealCursor,
        CapabilityId::Clipboard,
        CapabilityId::Notifications,
        CapabilityId::NotificationsDismiss,
        CapabilityId::Locale,
        CapabilityId::NetworkLoopback,
        CapabilityId::ExternalNetwork,
        CapabilityId::AudioOutput,
        CapabilityId::IsolatedSession,
        CapabilityId::TccIsolated,
        CapabilityId::FullSip,
        CapabilityId::PhysicalPanel,
        CapabilityId::HardwareNotch,
        CapabilityId::VirtualDisplay,
        CapabilityId::BareTrim,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CapabilityId::Gui => "gui",
            CapabilityId::AppLaunch => "app-launch",
            CapabilityId::AppForeground => "app-foreground",
            CapabilityId::CaptureScreenshot => "capture-screenshot",
            CapabilityId::CaptureRecording => "capture-recording",
            CapabilityId::Ax => "ax",
            CapabilityId::PointerInput => "pointer-input",
            CapabilityId::KeyboardInput => "keyboard-input",
            CapabilityId::InputUnicode => "input-unicode",
            CapabilityId::RealCursor => "real-cursor",
            CapabilityId::Clipboard => "clipboard",
            CapabilityId::Notifications => "notifications",
            CapabilityId::NotificationsDismiss => "notifications-dismiss",
            CapabilityId::Locale => "locale",
            CapabilityId::NetworkLoopback => "network-loopback",
            CapabilityId::ExternalNetwork => "external-network",
            CapabilityId::AudioOutput => "audio-output",
            CapabilityId::IsolatedSession => "isolated-session",
            CapabilityId::TccIsolated => "tcc-isolated",
            CapabilityId::FullSip => "full-sip",
            CapabilityId::PhysicalPanel => "physical-panel",
            CapabilityId::HardwareNotch => "hardware-notch",
            CapabilityId::VirtualDisplay => "virtual-display",
            CapabilityId::BareTrim => "bare-trim",
        }
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CapabilityId {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "gui" => Ok(CapabilityId::Gui),
            "app-launch" => Ok(CapabilityId::AppLaunch),
            "app-foreground" => Ok(CapabilityId::AppForeground),
            "capture-screenshot" => Ok(CapabilityId::CaptureScreenshot),
            "capture-recording" => Ok(CapabilityId::CaptureRecording),
            "ax" => Ok(CapabilityId::Ax),
            "pointer-input" => Ok(CapabilityId::PointerInput),
            "keyboard-input" => Ok(CapabilityId::KeyboardInput),
            "input-unicode" => Ok(CapabilityId::InputUnicode),
            "real-cursor" => Ok(CapabilityId::RealCursor),
            "clipboard" => Ok(CapabilityId::Clipboard),
            "notifications" => Ok(CapabilityId::Notifications),
            "notifications-dismiss" => Ok(CapabilityId::NotificationsDismiss),
            "locale" => Ok(CapabilityId::Locale),
            "network-loopback" => Ok(CapabilityId::NetworkLoopback),
            "external-network" => Ok(CapabilityId::ExternalNetwork),
            "audio-output" => Ok(CapabilityId::AudioOutput),
            "isolated-session" => Ok(CapabilityId::IsolatedSession),
            "tcc-isolated" => Ok(CapabilityId::TccIsolated),
            "full-sip" => Ok(CapabilityId::FullSip),
            "physical-panel" => Ok(CapabilityId::PhysicalPanel),
            "hardware-notch" => Ok(CapabilityId::HardwareNotch),
            "virtual-display" => Ok(CapabilityId::VirtualDisplay),
            "bare-trim" => Ok(CapabilityId::BareTrim),
            other => Err(format!("unknown capability '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityCatalogEntry {
    pub id: CapabilityId,
    pub description: String,
    pub available_in: Vec<ModeId>,
    pub observed_only: bool,
}

pub fn capability_catalog() -> Vec<CapabilityCatalogEntry> {
    let desc = |id: CapabilityId| match id {
        CapabilityId::Gui => "Aqua GUI session available",
        CapabilityId::AppLaunch => "Launch/attach/terminate/state/events through one driver API",
        CapabilityId::AppForeground => "Foreground activation (Shadow hidden never activates)",
        CapabilityId::CaptureScreenshot => "Logical-point screenshot capture",
        CapabilityId::CaptureRecording => "Optional screen recording contract",
        CapabilityId::Ax => "Accessibility tree/query/action/set/focus",
        CapabilityId::PointerInput => "Pointer move/click/drag input",
        CapabilityId::KeyboardInput => "Keyboard key/combo input",
        CapabilityId::InputUnicode => "Non-ASCII text input",
        CapabilityId::RealCursor => "Real HID pointer and cursor readback in isolated session",
        CapabilityId::Clipboard => "UTF-8 clipboard read/write/clear",
        CapabilityId::Notifications => "Test-scoped notification post/observe/clear",
        CapabilityId::NotificationsDismiss => "Dismiss arbitrary pre-existing banners",
        CapabilityId::Locale => "Per-launch locale/timezone/keyboard layout metadata",
        CapabilityId::NetworkLoopback => "Fixture servers on loopback only",
        CapabilityId::ExternalNetwork => "Unavailable in every mode in v1",
        CapabilityId::AudioOutput => "Unavailable in every mode until isolated routing exists",
        CapabilityId::IsolatedSession => "Separate dedicated test account/session",
        CapabilityId::TccIsolated => "Deterministic per-test TCC seeding in isolated account",
        CapabilityId::FullSip => "Observed host SIP posture is full",
        CapabilityId::PhysicalPanel => "Observed built-in physical panel",
        CapabilityId::HardwareNotch => "Observed built-in hardware notch geometry",
        CapabilityId::VirtualDisplay => "Canonical virtual display",
        CapabilityId::BareTrim => "Validated login-safe Bare trim profile active",
    };
    CapabilityId::ALL
        .iter()
        .copied()
        .map(|id| CapabilityCatalogEntry {
            id,
            description: desc(id).to_owned(),
            available_in: declared_modes_for(id),
            observed_only: matches!(
                id,
                CapabilityId::FullSip | CapabilityId::PhysicalPanel | CapabilityId::HardwareNotch
            ),
        })
        .collect()
}

fn declared_modes_for(id: CapabilityId) -> Vec<ModeId> {
    match id {
        CapabilityId::ExternalNetwork | CapabilityId::AudioOutput => Vec::new(),
        CapabilityId::FullSip => vec![ModeId::Shadow, ModeId::Twin],
        CapabilityId::PhysicalPanel | CapabilityId::HardwareNotch => vec![ModeId::Shadow],
        CapabilityId::VirtualDisplay => vec![ModeId::Twin, ModeId::Bare],
        CapabilityId::IsolatedSession | CapabilityId::TccIsolated => {
            vec![ModeId::Twin, ModeId::Bare]
        }
        CapabilityId::BareTrim => vec![ModeId::Bare],
        CapabilityId::AppForeground
        | CapabilityId::PointerInput
        | CapabilityId::KeyboardInput
        | CapabilityId::InputUnicode
        | CapabilityId::RealCursor
        | CapabilityId::NotificationsDismiss => vec![ModeId::Twin, ModeId::Bare],
        _ => vec![ModeId::Shadow, ModeId::Twin, ModeId::Bare],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationLevel {
    ConsoleSession,
    DedicatedAccount,
}

impl IsolationLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            IsolationLevel::ConsoleSession => "console_session",
            IsolationLevel::DedicatedAccount => "dedicated_account",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationMetadata {
    pub level: IsolationLevel,
    pub dedicated_account: bool,
    pub separate_session: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SipObservation {
    pub posture: SipPosture,
    /// Exact manual command required for the mode, if any. Stage never runs it.
    #[serde(default)]
    pub required: Option<String>,
    #[serde(default)]
    pub required_posture: Option<SipPosture>,
    pub observed: bool,
    pub satisfied: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryClass {
    Incremental,
    Standard,
    Low,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryMetadata {
    pub class: MemoryClass,
    #[serde(default)]
    pub target_active_mb: Option<u64>,
    #[serde(default)]
    pub interim_target_active_mb: Option<u64>,
    #[serde(default)]
    pub estimated_active_mb: Option<u64>,
    #[serde(default)]
    pub at_rest_mb: Option<u64>,
    pub measurement: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayKind {
    PhysicalPanel,
    VirtualDisplay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayDescriptor {
    pub kind: DisplayKind,
    pub physical: bool,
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

impl DisplayDescriptor {
    pub fn virtual_canonical() -> Self {
        Self {
            kind: DisplayKind::VirtualDisplay,
            physical: false,
            width_pt: Some(1800),
            height_pt: Some(1169),
            backing_scale: Some(2),
            refresh_hz: Some(120),
            safe_area_top_pt: Some(0),
            notch: Some(false),
        }
    }

    pub fn physical_unprobed() -> Self {
        Self {
            kind: DisplayKind::PhysicalPanel,
            physical: true,
            width_pt: None,
            height_pt: None,
            backing_scale: None,
            refresh_hz: None,
            safe_area_top_pt: None,
            notch: None,
        }
    }

    pub fn resolution(&self) -> Option<String> {
        match (
            self.width_pt,
            self.height_pt,
            self.backing_scale,
            self.refresh_hz,
        ) {
            (Some(width), Some(height), Some(scale), Some(refresh)) => Some(format!(
                "{width}x{height}@{scale}x@{refresh}"
            )),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptInPolicy {
    None,
    ShadowConfigAndConsent,
    BareOperatorConsent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeDescriptor {
    pub id: ModeId,
    pub isolation: IsolationLevel,
    #[serde(default)]
    pub required_sip: Option<SipPosture>,
    #[serde(default)]
    pub sip_requirement: Option<String>,
    pub opt_in: OptInPolicy,
    pub memory: MemoryMetadata,
    pub display: DisplayDescriptor,
    pub declared_capabilities: Vec<CapabilityId>,
}

pub fn descriptor(mode: ModeId) -> ModeDescriptor {
    let declared_capabilities: Vec<CapabilityId> = CapabilityId::ALL
        .iter()
        .copied()
        .filter(|id| {
            !matches!(
                id,
                CapabilityId::FullSip | CapabilityId::PhysicalPanel | CapabilityId::HardwareNotch
            ) && declared_modes_for(*id).contains(&mode)
        })
        .collect();
    match mode {
        ModeId::Shadow => ModeDescriptor {
            id: mode,
            isolation: IsolationLevel::ConsoleSession,
            required_sip: None,
            sip_requirement: None,
            opt_in: OptInPolicy::ShadowConfigAndConsent,
            memory: MemoryMetadata {
                class: MemoryClass::Incremental,
                target_active_mb: None,
                interim_target_active_mb: None,
                estimated_active_mb: Some(65),
                at_rest_mb: Some(0),
                measurement: String::from("estimated"),
            },
            display: DisplayDescriptor::physical_unprobed(),
            declared_capabilities,
        },
        ModeId::Twin => ModeDescriptor {
            id: mode,
            isolation: IsolationLevel::DedicatedAccount,
            required_sip: None,
            sip_requirement: None,
            opt_in: OptInPolicy::None,
            memory: MemoryMetadata {
                class: MemoryClass::Standard,
                target_active_mb: None,
                interim_target_active_mb: None,
                estimated_active_mb: Some(1700),
                at_rest_mb: Some(0),
                measurement: String::from("estimated"),
            },
            display: DisplayDescriptor::virtual_canonical(),
            declared_capabilities,
        },
        ModeId::Bare => ModeDescriptor {
            id: mode,
            isolation: IsolationLevel::DedicatedAccount,
            required_sip: Some(SipPosture::CustomWithoutFs),
            sip_requirement: Some(String::from("csrutil enable --without fs")),
            opt_in: OptInPolicy::BareOperatorConsent,
            memory: MemoryMetadata {
                class: MemoryClass::Low,
                target_active_mb: Some(550),
                interim_target_active_mb: Some(600),
                estimated_active_mb: None,
                at_rest_mb: Some(0),
                measurement: String::from("not_measured"),
            },
            display: DisplayDescriptor::virtual_canonical(),
            declared_capabilities,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalPanelFacts {
    pub physical: bool,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub notch: Option<bool>,
    #[serde(default)]
    pub display: Option<DisplayDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFacts {
    pub sip_posture: SipPosture,
    #[serde(default)]
    pub physical_panel: Option<PhysicalPanelFacts>,
    #[serde(default)]
    pub shadow_enabled: Option<bool>,
    #[serde(default)]
    pub bare_enabled: Option<bool>,
    #[serde(default)]
    pub bare_consent_valid: Option<bool>,
    #[serde(default)]
    pub bare_login_safe_validated: Option<bool>,
    /// True when host policy/SIP availability was explicitly probed (modes/probe paths).
    #[serde(default)]
    pub availability_checked: bool,
}

impl Default for HostFacts {
    fn default() -> Self {
        Self {
            sip_posture: SipPosture::Unknown,
            physical_panel: None,
            shadow_enabled: None,
            bare_enabled: None,
            bare_consent_valid: None,
            bare_login_safe_validated: None,
            availability_checked: false,
        }
    }
}

impl HostFacts {
    pub fn unprobed() -> Self {
        Self::default()
    }

    /// Safe offline defaults for `stage modes` reporting: Shadow/Bare off until opted in,
    /// observed SIP/panel unknown.
    pub fn offline_report() -> Self {
        Self {
            sip_posture: SipPosture::Unknown,
            physical_panel: None,
            shadow_enabled: Some(false),
            bare_enabled: Some(false),
            bare_consent_valid: Some(false),
            bare_login_safe_validated: Some(false),
            availability_checked: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityObservation {
    pub available: bool,
    pub observed: bool,
    #[serde(default)]
    pub declared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

impl CapabilityObservation {
    fn available(declared: bool) -> Self {
        Self {
            available: true,
            observed: true,
            declared,
            reason_code: None,
            detail: None,
            remediation: None,
        }
    }

    fn unavailable(
        declared: bool,
        observed: bool,
        reason_code: &str,
        detail: &str,
        remediation: &str,
    ) -> Self {
        Self {
            available: false,
            observed,
            declared,
            reason_code: Some(reason_code.to_owned()),
            detail: Some(detail.to_owned()),
            remediation: Some(remediation.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityMetadata {
    pub available: bool,
    pub observed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentMetadata {
    pub workspace: String,
    pub artifacts: String,
    pub locale: String,
    pub timezone: String,
    pub keyboard_layout: String,
}

fn capability_remediation(mode: ModeId, id: CapabilityId) -> String {
    if matches!(id, CapabilityId::ExternalNetwork | CapabilityId::AudioOutput) {
        return format!("Remove `{id}` from requires; it is unavailable in all modes in v1.");
    }
    if mode == ModeId::Shadow
        && matches!(
            id,
            CapabilityId::PointerInput
                | CapabilityId::KeyboardInput
                | CapabilityId::InputUnicode
                | CapabilityId::RealCursor
                | CapabilityId::AppForeground
                | CapabilityId::NotificationsDismiss
        )
    {
        return format!(
            "Shadow hidden mode never activates or moves the console cursor; use `ax` operations or select Twin/Bare for `{id}`."
        );
    }
    format!("Select a mode that supports `{id}` or remove it from requires.")
}

fn observe_capability(
    mode: ModeId,
    id: CapabilityId,
    facts: &HostFacts,
) -> CapabilityObservation {
    let declared = declared_modes_for(id).contains(&mode);
    match id {
        CapabilityId::ExternalNetwork | CapabilityId::AudioOutput => {
            CapabilityObservation::unavailable(
                false,
                false,
                "capability.missing",
                "unavailable in all modes in v1",
                &capability_remediation(mode, id),
            )
        }
        CapabilityId::FullSip => {
            if mode == ModeId::Bare {
                return CapabilityObservation::unavailable(
                    false,
                    false,
                    "capability.missing",
                    "Bare requires custom_without_fs, not full SIP",
                    &capability_remediation(mode, id),
                );
            }
            let observed = facts.sip_posture != SipPosture::Unknown;
            let available = facts.sip_posture == SipPosture::Full;
            if available {
                CapabilityObservation {
                    available: true,
                    observed,
                    declared,
                    reason_code: None,
                    detail: Some(String::from("observed SIP posture full")),
                    remediation: None,
                }
            } else {
                CapabilityObservation::unavailable(
                    declared,
                    observed,
                    "capability.missing",
                    &format!("observed SIP posture is {}", facts.sip_posture),
                    &capability_remediation(mode, id),
                )
            }
        }
        CapabilityId::PhysicalPanel => {
            if mode != ModeId::Shadow {
                return CapabilityObservation::unavailable(
                    declared,
                    false,
                    "capability.missing",
                    "virtual display / not available in mode",
                    &capability_remediation(mode, id),
                );
            }
            match &facts.physical_panel {
                Some(panel) if panel.physical && panel.builtin => CapabilityObservation {
                    available: true,
                    observed: true,
                    declared,
                    reason_code: None,
                    detail: Some(String::from("built-in physical panel observed")),
                    remediation: None,
                },
                Some(_) => CapabilityObservation::unavailable(
                    declared,
                    true,
                    "capability.physical_panel_missing",
                    "probe did not observe a built-in physical panel",
                    &capability_remediation(mode, id),
                ),
                None => CapabilityObservation::unavailable(
                    declared,
                    false,
                    "capability.hardware_probe_unavailable",
                    "physical panel not probed",
                    "Run a read-only panel probe on the macOS host before requiring physical-panel.",
                ),
            }
        }
        CapabilityId::HardwareNotch => {
            if mode != ModeId::Shadow {
                return CapabilityObservation::unavailable(
                    declared,
                    false,
                    "capability.missing",
                    "not available in mode",
                    &capability_remediation(mode, id),
                );
            }
            match &facts.physical_panel {
                Some(panel) => match panel.notch {
                    Some(true) => CapabilityObservation {
                        available: true,
                        observed: true,
                        declared,
                        reason_code: None,
                        detail: Some(String::from("hardware notch observed")),
                        remediation: None,
                    },
                    Some(false) => CapabilityObservation::unavailable(
                        declared,
                        true,
                        "capability.missing",
                        "panel has no hardware notch",
                        &capability_remediation(mode, id),
                    ),
                    None => CapabilityObservation::unavailable(
                        declared,
                        false,
                        "capability.hardware_probe_unavailable",
                        "notch geometry not probed",
                        "Run a read-only panel probe before requiring hardware-notch.",
                    ),
                },
                None => CapabilityObservation::unavailable(
                    declared,
                    false,
                    "capability.hardware_probe_unavailable",
                    "hardware notch not probed",
                    "Run a read-only panel probe before requiring hardware-notch.",
                ),
            }
        }
        CapabilityId::BareTrim => {
            if mode != ModeId::Bare {
                return CapabilityObservation::unavailable(
                    declared,
                    false,
                    "capability.missing",
                    "Bare trim is only available in Bare",
                    &capability_remediation(mode, id),
                );
            }
            match facts.bare_login_safe_validated {
                Some(true) => CapabilityObservation {
                    available: true,
                    observed: true,
                    declared,
                    reason_code: None,
                    detail: Some(String::from("validated login-safe Bare trim profile")),
                    remediation: None,
                },
                Some(false) => CapabilityObservation::unavailable(
                    declared,
                    true,
                    "capability.mode_unavailable",
                    "login-safe Bare validation record missing for this build",
                    "Run `stage setup bare --verify` after operator consent and repeated fresh-login validation.",
                ),
                None => CapabilityObservation::unavailable(
                    declared,
                    false,
                    "capability.mode_unavailable",
                    "Bare login-safe validation not observed",
                    "Run `stage setup bare --verify` before planning Bare.",
                ),
            }
        }
        _ => {
            if declared {
                CapabilityObservation::available(true)
            } else {
                CapabilityObservation::unavailable(
                    declared,
                    false,
                    "capability.missing",
                    "not available in mode",
                    &capability_remediation(mode, id),
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModeObservation {
    pub mode: ModeId,
    pub descriptor: ModeDescriptor,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
    pub isolation: IsolationMetadata,
    pub sip: SipObservation,
    pub memory: MemoryMetadata,
    pub display: DisplayDescriptor,
    pub capabilities: BTreeMap<String, CapabilityObservation>,
    pub warnings: Vec<String>,
}

impl ModeObservation {
    pub fn capability(&self, id: CapabilityId) -> Option<&CapabilityObservation> {
        self.capabilities.get(id.as_str())
    }

    pub fn capability_available(&self, id: CapabilityId) -> bool {
        self.capability(id)
            .map(|observation| observation.available)
            .unwrap_or(false)
    }

    pub fn available_capabilities(&self) -> Vec<CapabilityId> {
        CapabilityId::ALL
            .iter()
            .copied()
            .filter(|id| self.capability_available(*id))
            .collect()
    }

    pub fn capability_metadata(&self) -> BTreeMap<String, CapabilityMetadata> {
        self.capabilities
            .iter()
            .map(|(key, observation)| {
                (
                    key.clone(),
                    CapabilityMetadata {
                        available: observation.available,
                        observed: observation.observed,
                        reason_code: observation.reason_code.clone(),
                        detail: observation.detail.clone(),
                    },
                )
            })
            .collect()
    }
}

fn mode_unavailable(
    mode: ModeId,
    code: &str,
    reason: &str,
    remediation: Remediation,
) -> (bool, Option<String>, Option<String>, Option<Remediation>) {
    let _ = mode;
    (
        false,
        Some(code.to_owned()),
        Some(reason.to_owned()),
        Some(remediation),
    )
}

pub fn observe(mode: ModeId, facts: &HostFacts) -> ModeObservation {
    let descriptor = descriptor(mode);
    let isolation = IsolationMetadata {
        level: descriptor.isolation,
        dedicated_account: descriptor.isolation == IsolationLevel::DedicatedAccount,
        separate_session: descriptor.isolation == IsolationLevel::DedicatedAccount,
    };
    let required_sip = descriptor.required_sip;
    let sip_observed = facts.sip_posture != SipPosture::Unknown;
    let sip_satisfied = match required_sip {
        Some(required) => facts.sip_posture == required,
        None => true,
    };
    let sip = SipObservation {
        posture: facts.sip_posture,
        required: descriptor.sip_requirement.clone(),
        required_posture: required_sip,
        observed: sip_observed,
        satisfied: sip_satisfied,
    };
    let mut capabilities = BTreeMap::new();
    for id in CapabilityId::ALL {
        capabilities.insert(id.as_str().to_owned(), observe_capability(mode, id, facts));
    }
    let memory = descriptor.memory.clone();
    let mut display = descriptor.display.clone();
    if mode == ModeId::Shadow {
        if let Some(panel) = &facts.physical_panel {
            if let Some(observed_display) = &panel.display {
                display = observed_display.clone();
            }
        }
    }
    let mut warnings = Vec::new();
    let (available, mut reason_code, mut reason, mut remediation) =
        if !facts.availability_checked {
            (true, None, None, None)
        } else {
        match mode {
            ModeId::Twin => (true, None, None, None),
            ModeId::Shadow => match facts.shadow_enabled {
                Some(true) => (true, None, None, None),
                _ => mode_unavailable(
                    mode,
                    "policy.shadow_disabled",
                    "Shadow is disabled by default and requires explicit host opt-in",
                    Remediation::new(
                        "Enable Shadow in host config and provide per-run consent before using Shadow.",
                        AgentAction::EscalateHuman,
                    )
                    .human_required(true)
                    .step(crate::error::RemediationStep::human(
                        "enable-shadow",
                        "Enable `[shadow] enabled = true` in the user host config, or select Twin.",
                    ))
                    .do_not("enable Shadow silently from a project Stagefile"),
                ),
            },
            ModeId::Bare => {
                if facts.sip_posture != SipPosture::CustomWithoutFs {
                    mode_unavailable(
                        mode,
                        "capability.sip_posture_mismatch",
                        "Bare requires SIP with filesystem protections disabled (custom_without_fs)",
                        Remediation::new(
                            "After explicit operator disclosure, manually set custom_without_fs SIP from RecoveryOS, reboot, and re-verify.",
                            AgentAction::EscalateHuman,
                        )
                        .human_required(true)
                        .requires_reboot(true)
                        .docs_ref("docs/recovery.md#bare-sip-posture")
                        .step(crate::error::RemediationStep::command(
                            "check",
                            &["csrutil", "status"],
                        ))
                        .step(crate::error::RemediationStep::human(
                            "sip",
                            "From macOS Recovery run `csrutil enable --without fs`, then reboot and run `stage setup bare --verify`.",
                        ))
                        .step(
                            crate::error::RemediationStep::stage_command(
                                "retry",
                                &["stage", "modes", "--json"],
                            )
                            .with_after("sip"),
                        )
                        .do_not("change SIP from Stage code or automation")
                        .do_not("substitute Twin or Shadow silently"),
                    )
                } else if facts.bare_enabled == Some(false) || facts.bare_consent_valid != Some(true)
                {
                    mode_unavailable(
                        mode,
                        "policy.consent_missing",
                        "Bare requires explicit operator consent and opt-in for this host/build",
                        Remediation::new(
                            "Run the operator-driven `stage setup bare --accept` flow on a local TTY.",
                            AgentAction::EscalateHuman,
                        )
                        .human_required(true)
                        .step(crate::error::RemediationStep::stage_command(
                            "disclose",
                            &["stage", "setup", "bare", "--dry-run", "--json"],
                        ))
                        .step(crate::error::RemediationStep::human(
                            "accept",
                            "On a local TTY run `stage setup bare --accept` and confirm the disclosed operator phrase.",
                        ))
                        .do_not("create Bare consent from automation or `--yes`"),
                    )
                } else if facts.bare_login_safe_validated != Some(true) {
                    mode_unavailable(
                        mode,
                        "capability.mode_unavailable",
                        "Bare requires a login-safe validation record for this macOS build",
                        Remediation::new(
                            "Run the Bare login-safe validation and repeated fresh-login cycles.",
                            AgentAction::EscalateHuman,
                        )
                        .human_required(true)
                        .step(crate::error::RemediationStep::stage_command(
                            "verify",
                            &["stage", "setup", "bare", "--verify", "--json"],
                        ))
                        .do_not("advertise Bare before repeated fresh-login validation passes"),
                    )
                } else {
                    (true, None, None, None)
                }
            }
        }
    };
    if mode == ModeId::Shadow && facts.sip_posture == SipPosture::Unknown {
        warnings.push(String::from(
            "SIP posture not observed; full-sip capability is unavailable until probed.",
        ));
    }
    if !available && facts.availability_checked {
        // keep reason/remediation as set above
    } else if available {
        reason_code = None;
        reason = None;
        remediation = None;
    }
    ModeObservation {
        mode,
        descriptor,
        available,
        reason_code,
        reason,
        remediation,
        isolation,
        sip,
        memory,
        display,
        capabilities,
        warnings,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModeReportEntry {
    pub id: ModeId,
    pub isolation: IsolationMetadata,
    pub sip: SipObservation,
    pub memory: MemoryMetadata,
    pub display: DisplayDescriptor,
    pub opt_in: OptInPolicy,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
    pub declared_capabilities: Vec<CapabilityId>,
    pub capabilities: BTreeMap<String, CapabilityMetadata>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModesReport {
    pub schema_version: u32,
    pub mode_contract_version: u32,
    pub capability_catalog_version: String,
    pub capabilities: Vec<CapabilityCatalogEntry>,
    pub modes: Vec<ModeReportEntry>,
}

pub fn modes_report(facts: &HostFacts) -> ModesReport {
    let modes = ModeId::ALL
        .iter()
        .copied()
        .map(|mode| {
            let observation = observe(mode, facts);
            let capabilities = observation.capability_metadata();
            ModeReportEntry {
                id: mode,
                isolation: observation.isolation,
                sip: observation.sip,
                memory: observation.memory,
                display: observation.display,
                opt_in: observation.descriptor.opt_in,
                available: observation.available,
                reason_code: observation.reason_code,
                reason: observation.reason,
                remediation: observation.remediation,
                declared_capabilities: observation.descriptor.declared_capabilities,
                capabilities,
                warnings: observation.warnings,
            }
        })
        .collect();
    ModesReport {
        schema_version: METADATA_SCHEMA_VERSION,
        mode_contract_version: MODE_CONTRACT_VERSION,
        capability_catalog_version: String::from(CAPABILITY_CATALOG_VERSION),
        capabilities: capability_catalog(),
        modes,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeMetadata {
    pub schema_version: u32,
    pub mode: ModeId,
    pub run_id: String,
    pub isolation: IsolationMetadata,
    pub sip: SipObservation,
    pub memory: MemoryMetadata,
    pub display: DisplayDescriptor,
    pub capabilities: BTreeMap<String, CapabilityMetadata>,
    pub environment: EnvironmentMetadata,
    pub warnings: Vec<String>,
}

pub fn metadata(run: &RunContext, observation: &ModeObservation) -> ModeMetadata {
    let prefix = format!("/Users/Shared/stage/runs/{}", run.run_id);
    ModeMetadata {
        schema_version: METADATA_SCHEMA_VERSION,
        mode: observation.mode,
        run_id: run.run_id.clone(),
        isolation: observation.isolation.clone(),
        sip: observation.sip.clone(),
        memory: observation.memory.clone(),
        display: observation.display.clone(),
        capabilities: observation.capability_metadata(),
        environment: EnvironmentMetadata {
            workspace: format!("{prefix}/workspace"),
            artifacts: format!("{prefix}/artifacts"),
            locale: String::from("en_US.UTF-8"),
            timezone: String::from("UTC"),
            keyboard_layout: String::from("US"),
        },
        warnings: observation.warnings.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RequirementSet {
    #[serde(default)]
    pub capabilities: BTreeSet<CapabilityId>,
}

impl RequirementSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_iter<I: IntoIterator<Item = CapabilityId>>(items: I) -> Self {
        Self {
            capabilities: items.into_iter().collect(),
        }
    }

    pub fn insert(&mut self, id: CapabilityId) {
        self.capabilities.insert(id);
    }

    pub fn extend<I: IntoIterator<Item = CapabilityId>>(&mut self, items: I) {
        self.capabilities.extend(items);
    }

    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingCapability {
    pub capability: CapabilityId,
    pub reason: String,
    pub reason_code: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementCheck {
    pub satisfied: bool,
    pub missing: Vec<MissingCapability>,
}

pub fn negotiate(observation: &ModeObservation, requirements: &RequirementSet) -> RequirementCheck {
    let mut missing = Vec::new();
    for capability in &requirements.capabilities {
        if observation.capability_available(*capability) {
            continue;
        }
        let (reason, reason_code, remediation) = observation
            .capability(*capability)
            .map(|obs| {
                (
                    obs.detail
                        .clone()
                        .unwrap_or_else(|| format!("{capability} unavailable in {}", observation.mode)),
                    obs.reason_code
                        .clone()
                        .unwrap_or_else(|| String::from("capability.missing")),
                    obs.remediation
                        .clone()
                        .unwrap_or_else(|| capability_remediation(observation.mode, *capability)),
                )
            })
            .unwrap_or_else(|| {
                (
                    format!("{capability} unavailable in {}", observation.mode),
                    String::from("capability.missing"),
                    capability_remediation(observation.mode, *capability),
                )
            });
        missing.push(MissingCapability {
            capability: *capability,
            reason,
            reason_code,
            remediation,
        });
    }
    RequirementCheck {
        satisfied: missing.is_empty(),
        missing,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModePlan {
    pub mode: ModeId,
    pub requirements: RequirementSet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleViolation {
    pub code: String,
    pub path: String,
    pub message: String,
    pub remediation: String,
}

pub trait ModeContract {
    fn descriptor(&self) -> ModeDescriptor;
    fn probe(&self, host: &HostFacts) -> ModeObservation;
    fn negotiate(&self, req: &RequirementSet, obs: &ModeObservation) -> RequirementCheck;
    fn validate_plan(&self, plan: &ModePlan) -> std::result::Result<(), Vec<RuleViolation>>;
    fn metadata(
        &self,
        run: &RunContext,
        obs: &ModeObservation,
    ) -> std::result::Result<ModeMetadata, StageError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinModeContract {
    pub mode: ModeId,
}

impl BuiltinModeContract {
    pub fn new(mode: ModeId) -> Self {
        Self { mode }
    }
}

impl ModeContract for BuiltinModeContract {
    fn descriptor(&self) -> ModeDescriptor {
        descriptor(self.mode)
    }

    fn probe(&self, host: &HostFacts) -> ModeObservation {
        observe(self.mode, host)
    }

    fn negotiate(&self, req: &RequirementSet, obs: &ModeObservation) -> RequirementCheck {
        negotiate(obs, req)
    }

    fn validate_plan(&self, plan: &ModePlan) -> std::result::Result<(), Vec<RuleViolation>> {
        if plan.mode != self.mode {
            return Err(vec![RuleViolation {
                code: String::from("config.mode_not_allowed"),
                path: String::from("/modes"),
                message: format!(
                    "plan mode {} does not match contract mode {}",
                    plan.mode, self.mode
                ),
                remediation: format!("Plan with {} or use the matching mode contract.", self.mode),
            }]);
        }
        let _ = &plan.requirements;
        Ok(())
    }

    fn metadata(
        &self,
        run: &RunContext,
        obs: &ModeObservation,
    ) -> std::result::Result<ModeMetadata, StageError> {
        if obs.mode != self.mode {
            let mut error = StageError::new(
                "harness.invariant_violation",
                Phase::Plan,
                format!(
                    "metadata requested for {} with {} observation",
                    self.mode, obs.mode
                ),
            );
            error = error.with_id("e1");
            return Err(error);
        }
        Ok(metadata(run, obs))
    }
}

/// Project a mode observation into a JSON value for `stage plan --probe` (additive live facts).
pub fn probe_json(facts: &HostFacts) -> Value {
    let modes: Vec<Value> = ModeId::ALL
        .iter()
        .copied()
        .map(|mode| {
            let obs = observe(mode, facts);
            serde_json::json!({
                "mode": mode,
                "available": obs.available,
                "reason_code": obs.reason_code,
                "reason": obs.reason,
                "sip": obs.sip,
                "display": obs.display,
                "capabilities": obs.capability_metadata(),
            })
        })
        .collect();
    serde_json::json!({
        "probed": facts.availability_checked,
        "sip_posture": facts.sip_posture,
        "modes": modes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn capability_catalog_matches_closed_area02_set_exactly() {
        let catalog = capability_catalog();
        let ids: Vec<String> = catalog.iter().map(|entry| entry.id.to_string()).collect();
        assert_eq!(
            ids,
            vec![
                "gui",
                "app-launch",
                "app-foreground",
                "capture-screenshot",
                "capture-recording",
                "ax",
                "pointer-input",
                "keyboard-input",
                "input-unicode",
                "real-cursor",
                "clipboard",
                "notifications",
                "notifications-dismiss",
                "locale",
                "network-loopback",
                "external-network",
                "audio-output",
                "isolated-session",
                "tcc-isolated",
                "full-sip",
                "physical-panel",
                "hardware-notch",
                "virtual-display",
                "bare-trim"
            ]
        );
        for id in CapabilityId::ALL {
            assert_eq!(id.as_str().parse::<CapabilityId>().unwrap(), id);
            assert_eq!(
                serde_json::to_value(id).unwrap(),
                Value::String(id.as_str().to_owned())
            );
        }
        assert!("input-targeted".parse::<CapabilityId>().is_err());
        assert_eq!(CAPABILITY_CATALOG_VERSION, "1");
    }

    #[test]
    fn descriptors_match_mode_differences_table() {
        let shadow = descriptor(ModeId::Shadow);
        assert_eq!(shadow.isolation, IsolationLevel::ConsoleSession);
        assert!(shadow.declared_capabilities.contains(&CapabilityId::Ax));
        assert!(!shadow.declared_capabilities.contains(&CapabilityId::PointerInput));
        assert!(!shadow.declared_capabilities.contains(&CapabilityId::AppForeground));
        assert_eq!(shadow.opt_in, OptInPolicy::ShadowConfigAndConsent);
        assert_eq!(shadow.display.kind, DisplayKind::PhysicalPanel);
        assert_eq!(shadow.memory.class, MemoryClass::Incremental);

        for mode in [ModeId::Twin, ModeId::Bare] {
            let d = descriptor(mode);
            assert_eq!(d.isolation, IsolationLevel::DedicatedAccount);
            assert_eq!(d.display, DisplayDescriptor::virtual_canonical());
            assert_eq!(d.display.resolution().as_deref(), Some("1800x1169@2x@120"));
            assert!(d.declared_capabilities.contains(&CapabilityId::PointerInput));
            assert!(d.declared_capabilities.contains(&CapabilityId::Ax));
            assert!(!d.declared_capabilities.contains(&CapabilityId::PhysicalPanel));
            assert!(!d.declared_capabilities.contains(&CapabilityId::FullSip));
            assert!(!d.declared_capabilities.contains(&CapabilityId::ExternalNetwork));
            assert!(!d.declared_capabilities.contains(&CapabilityId::AudioOutput));
        }
        let bare = descriptor(ModeId::Bare);
        assert_eq!(bare.required_sip, Some(SipPosture::CustomWithoutFs));
        assert_eq!(bare.sip_requirement.as_deref(), Some("csrutil enable --without fs"));
        assert_eq!(bare.memory.class, MemoryClass::Low);
        assert_eq!(bare.memory.target_active_mb, Some(550));
        assert_eq!(bare.memory.interim_target_active_mb, Some(600));
        assert_eq!(bare.memory.estimated_active_mb, None);
        assert_eq!(bare.memory.measurement, "not_measured");
        assert!(bare.declared_capabilities.contains(&CapabilityId::BareTrim));
        assert!(!descriptor(ModeId::Twin).declared_capabilities.contains(&CapabilityId::BareTrim));
    }

    #[test]
    fn modes_report_has_catalog_metadata_availability_and_reasons() {
        let report = modes_report(&HostFacts::offline_report());
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.capabilities.len(), 24);
        assert_eq!(report.modes.len(), 3);
        let shadow = report.modes.iter().find(|m| m.id == ModeId::Shadow).unwrap();
        assert!(!shadow.available);
        assert_eq!(shadow.reason_code.as_deref(), Some("policy.shadow_disabled"));
        assert!(shadow.remediation.is_some());
        assert_eq!(shadow.isolation.level, IsolationLevel::ConsoleSession);

        let twin = report.modes.iter().find(|m| m.id == ModeId::Twin).unwrap();
        assert!(twin.available);
        assert_eq!(twin.display.resolution().as_deref(), Some("1800x1169@2x@120"));
        assert_eq!(twin.memory.at_rest_mb, Some(0));

        let bare = report.modes.iter().find(|m| m.id == ModeId::Bare).unwrap();
        assert!(!bare.available);
        assert_eq!(
            bare.reason_code.as_deref(),
            Some("capability.sip_posture_mismatch")
        );
        assert_eq!(bare.memory.target_active_mb, Some(550));
        assert_eq!(bare.memory.measurement, "not_measured");
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["modes"][0]["capabilities"]["pointer-input"]["available"], false);
        assert_eq!(value["modes"][0]["capabilities"]["ax"]["available"], true);
        assert_eq!(
            value["modes"][2]["capabilities"]["audio-output"]["reason_code"],
            "capability.missing"
        );
        assert!(value["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == "bare-trim"));
    }

    #[test]
    fn negotiation_reports_all_missing_capabilities_without_fallback() {
        let facts = HostFacts {
            sip_posture: SipPosture::Full,
            availability_checked: true,
            shadow_enabled: Some(true),
            ..HostFacts::default()
        };
        let shadow = observe(ModeId::Shadow, &facts);
        let req = RequirementSet::from_iter([
            CapabilityId::Gui,
            CapabilityId::PointerInput,
            CapabilityId::KeyboardInput,
            CapabilityId::ExternalNetwork,
        ]);
        let check = negotiate(&shadow, &req);
        assert!(!check.satisfied);
        let missing: Vec<CapabilityId> = check.missing.iter().map(|m| m.capability).collect();
        assert_eq!(
            missing,
            vec![
                CapabilityId::PointerInput,
                CapabilityId::KeyboardInput,
                CapabilityId::ExternalNetwork
            ]
        );
        assert!(check.missing.iter().all(|m| !m.remediation.is_empty()));
        let twin = observe(
            ModeId::Twin,
            &HostFacts {
                sip_posture: SipPosture::CustomWithoutFs,
                availability_checked: true,
                ..HostFacts::default()
            },
        );
        assert!(twin.available);
        assert!(!twin.capability_available(CapabilityId::FullSip));
        assert!(twin.capability_available(CapabilityId::PointerInput));
        let missing_full_sip = negotiate(
            &twin,
            &RequirementSet::from_iter([CapabilityId::FullSip, CapabilityId::Gui]),
        );
        assert!(!missing_full_sip.satisfied);
        assert_eq!(missing_full_sip.missing.len(), 1);
        assert_eq!(missing_full_sip.missing[0].capability, CapabilityId::FullSip);
    }

    #[test]
    fn twin_allowed_on_custom_without_fs_and_bare_requires_exact_posture_consent_validation() {
        let twin = observe(
            ModeId::Twin,
            &HostFacts {
                sip_posture: SipPosture::CustomWithoutFs,
                availability_checked: true,
                ..HostFacts::default()
            },
        );
        assert!(twin.available);
        assert_eq!(twin.sip.posture, SipPosture::CustomWithoutFs);
        assert!(twin.sip.satisfied);

        let mut bare_facts = HostFacts {
            sip_posture: SipPosture::CustomWithoutFs,
            availability_checked: true,
            shadow_enabled: Some(false),
            bare_enabled: Some(true),
            bare_consent_valid: Some(true),
            bare_login_safe_validated: Some(true),
            ..HostFacts::default()
        };
        let bare = observe(ModeId::Bare, &bare_facts);
        assert!(bare.available, "{:?}", bare.reason_code);
        assert!(bare.sip.satisfied);
        assert!(bare.capability_available(CapabilityId::BareTrim));

        bare_facts.sip_posture = SipPosture::Full;
        let wrong_sip = observe(ModeId::Bare, &bare_facts);
        assert!(!wrong_sip.available);
        assert_eq!(
            wrong_sip.reason_code.as_deref(),
            Some("capability.sip_posture_mismatch")
        );
        let error = StageError::new("capability.sip_posture_mismatch", Phase::Preflight, "x");
        assert_eq!(crate::error::lookup_code(&error.code).unwrap().exit, 7);

        bare_facts.sip_posture = SipPosture::CustomWithoutFs;
        bare_facts.bare_consent_valid = Some(false);
        let no_consent = observe(ModeId::Bare, &bare_facts);
        assert!(!no_consent.available);
        assert_eq!(no_consent.reason_code.as_deref(), Some("policy.consent_missing"));
        bare_facts.bare_consent_valid = Some(true);
        bare_facts.bare_login_safe_validated = Some(false);
        let unvalidated = observe(ModeId::Bare, &bare_facts);
        assert!(!unvalidated.available);
        assert_eq!(
            unvalidated.reason_code.as_deref(),
            Some("capability.mode_unavailable")
        );
    }

    #[test]
    fn shadow_observed_capabilities_require_probe_and_never_touch_console_input() {
        let unprobed = observe(
            ModeId::Shadow,
            &HostFacts {
                sip_posture: SipPosture::Full,
                availability_checked: true,
                shadow_enabled: Some(true),
                ..HostFacts::default()
            },
        );
        assert!(unprobed.available);
        assert!(unprobed.capability_available(CapabilityId::FullSip));
        assert!(!unprobed.capability_available(CapabilityId::PhysicalPanel));
        assert!(!unprobed.capability_available(CapabilityId::HardwareNotch));
        assert!(!unprobed.capability_available(CapabilityId::RealCursor));
        assert!(!unprobed.capability_available(CapabilityId::NotificationsDismiss));
        assert!(unprobed.capability_available(CapabilityId::Ax));

        let probed = observe(
            ModeId::Shadow,
            &HostFacts {
                sip_posture: SipPosture::Full,
                availability_checked: true,
                shadow_enabled: Some(true),
                physical_panel: Some(PhysicalPanelFacts {
                    physical: true,
                    builtin: true,
                    notch: Some(true),
                    display: Some(DisplayDescriptor {
                        kind: DisplayKind::PhysicalPanel,
                        physical: true,
                        width_pt: Some(1512),
                        height_pt: Some(982),
                        backing_scale: Some(2),
                        refresh_hz: Some(120),
                        safe_area_top_pt: Some(32),
                        notch: Some(true),
                    }),
                }),
                ..HostFacts::default()
            },
        );
        assert!(probed.capability_available(CapabilityId::PhysicalPanel));
        assert!(probed.capability_available(CapabilityId::HardwareNotch));
        assert_eq!(probed.display.width_pt, Some(1512));
    }

    #[test]
    fn metadata_schema_serializes_and_contains_no_user_or_host_identifiers() {
        let observation = observe(
            ModeId::Bare,
            &HostFacts {
                sip_posture: SipPosture::CustomWithoutFs,
                availability_checked: true,
                bare_enabled: Some(true),
                bare_consent_valid: Some(true),
                bare_login_safe_validated: Some(true),
                ..HostFacts::default()
            },
        );
        let run = RunContext::new("run-20261220T120000Z-a1b2c3d4", "stage.plan");
        let meta = BuiltinModeContract::new(ModeId::Bare)
            .metadata(&run, &observation)
            .expect("metadata");
        let value = serde_json::to_value(&meta).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["mode"], "bare");
        assert_eq!(value["isolation"]["level"], "dedicated_account");
        assert_eq!(value["sip"]["posture"], "custom_without_fs");
        assert_eq!(value["sip"]["required"], "csrutil enable --without fs");
        assert_eq!(value["memory"]["class"], "low");
        assert_eq!(value["memory"]["target_active_mb"], 550);
        assert_eq!(value["display"]["width_pt"], 1800);
        assert_eq!(value["display"]["height_pt"], 1169);
        assert_eq!(value["display"]["backing_scale"], 2);
        assert_eq!(value["display"]["refresh_hz"], 120);
        assert_eq!(value["capabilities"]["physical-panel"]["available"], false);
        assert_eq!(
            value["capabilities"]["physical-panel"]["reason_code"],
            "capability.missing"
        );
        assert_eq!(value["environment"]["workspace"], "/Users/Shared/stage/runs/run-20261220T120000Z-a1b2c3d4/workspace");
        let text = serde_json::to_string(&value).unwrap();
        assert!(!text.contains("alice"));
        assert!(!text.contains("/home/"));
    }

    #[test]
    fn sip_parser_handles_full_custom_disabled_and_unknown_closed() {
        assert_eq!(
            parse_sip_status("System Integrity Protection status: enabled.\n"),
            SipPosture::Full
        );
        assert_eq!(
            parse_sip_status(
                "System Integrity Protection status: enabled.\nFilesystem Protections: disabled\nKernel Code Signing: enabled\n"
            ),
            SipPosture::CustomWithoutFs
        );
        assert_eq!(
            parse_sip_status(
                "System Integrity Protection status: enabled.\nFilesystem Protections: disabled\nKernel Code Signing: disabled\n"
            ),
            SipPosture::CustomOther
        );
        assert_eq!(
            parse_sip_status("System Integrity Protection status: disabled.\n"),
            SipPosture::Disabled
        );
        assert_eq!(parse_sip_status(""), SipPosture::Unknown);
        assert_eq!(parse_sip_status("garbage"), SipPosture::Unknown);
    }

    #[test]
    fn mode_contract_trait_negotiates_and_builds_metadata_without_side_effects() {
        let contract = BuiltinModeContract::new(ModeId::Twin);
        let observation = contract.probe(&HostFacts {
            sip_posture: SipPosture::Full,
            availability_checked: true,
            ..HostFacts::default()
        });
        let check = contract.negotiate(
            &RequirementSet::from_iter([CapabilityId::Gui, CapabilityId::PointerInput]),
            &observation,
        );
        assert!(check.satisfied);
        let plan = ModePlan {
            mode: ModeId::Twin,
            requirements: RequirementSet::from_iter([CapabilityId::Gui]),
        };
        assert!(contract.validate_plan(&plan).is_ok());
        let wrong = ModePlan {
            mode: ModeId::Shadow,
            requirements: RequirementSet::new(),
        };
        assert_eq!(
            contract.validate_plan(&wrong).unwrap_err()[0].code,
            "config.mode_not_allowed"
        );
    }
}
