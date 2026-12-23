use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::error::{ErrorCode, Phase, Remediation, RemediationStep, RunContext, StageError};
use crate::observe::{Observation, ObservationSource};

const HOST_PROBE_OBSERVATIONS: &[ObservationSource] = &[ObservationSource::HostProbe];
const SIMULATED_OBSERVATIONS: &[ObservationSource] = &[ObservationSource::Simulated];
const MODE_CONFIG_OBSERVATIONS: &[ObservationSource] =
    &[ObservationSource::HostConfig, ObservationSource::Operator];
const MODE_VALIDATION_OBSERVATIONS: &[ObservationSource] = &[ObservationSource::HostProbe];

pub use crate::sip::{parse_sip_status, SIP_CHECK_ARGV, SIP_REQUIREMENT_CUSTOM_WITHOUT_FS};

pub const MODE_CONTRACT_VERSION: u32 = 1;
pub const CAPABILITY_CATALOG_VERSION: &str = "1";
pub const METADATA_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SipPosture {
    Full,
    CustomWithoutFs,
    CustomOther,
    Disabled,
    Unknown,
}

impl SipPosture {
    pub const ALL: [SipPosture; 5] = [
        SipPosture::Full,
        SipPosture::CustomWithoutFs,
        SipPosture::CustomOther,
        SipPosture::Disabled,
        SipPosture::Unknown,
    ];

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

impl std::str::FromStr for SipPosture {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let normalized = value.trim().to_ascii_lowercase().replace('-', "_");
        SipPosture::ALL
            .iter()
            .copied()
            .find(|posture| posture.as_str() == normalized)
            .ok_or_else(|| format!("unknown SIP posture '{value}'"))
    }
}

impl Serialize for SipPosture {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SipPosture {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse::<SipPosture>().map_err(D::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CapabilitySource {
    Static,
    Never,
    FullSip,
    PhysicalPanel,
    HardwareNotch,
    BareTrim,
}

#[derive(Debug, Clone, Copy)]
pub struct CapabilitySpec {
    pub id: CapabilityId,
    pub id_str: &'static str,
    pub description: &'static str,
    pub modes: &'static [ModeId],
    pub observed_only: bool,
    pub source: CapabilitySource,
}

macro_rules! define_capabilities {
    ($( $variant:ident => { id: $id:literal, description: $description:literal, modes: [$($mode:ident),*], observed_only: $observed:literal, source: $source:ident } ),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum CapabilityId { $($variant),* }

        pub const CAPABILITY_SPECS: &[CapabilitySpec] = &[
            $(CapabilitySpec {
                id: CapabilityId::$variant,
                id_str: $id,
                description: $description,
                modes: &[$(ModeId::$mode),*],
                observed_only: $observed,
                source: CapabilitySource::$source,
            }),*
        ];

        impl CapabilityId {
            pub const ALL: &'static [CapabilityId] = &[$(CapabilityId::$variant),*];
        }
    };
}

macro_rules! define_modes {
    ($( $variant:ident => {
        id: $id:literal,
        isolation: $isolation:ident,
        required_sip: $required_sip:expr,
        sip_requirement: $sip_requirement:expr,
        opt_in: $opt_in:ident,
        memory_class: $memory_class:ident,
        target_active_mb: $target:expr,
        interim_target_active_mb: $interim:expr,
        estimated_active_mb: $estimated:expr,
        at_rest_mb: $at_rest:expr,
        measurement: $measurement:literal,
        display: $display:expr $(,)?
    }),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum ModeId { $($variant),* }

        pub const MODE_SPECS: &[ModeSpec] = &[
            $(ModeSpec {
                id: ModeId::$variant,
                id_str: $id,
                isolation: IsolationLevel::$isolation,
                required_sip: $required_sip,
                sip_requirement: $sip_requirement,
                opt_in: OptInPolicy::$opt_in,
                memory_class: MemoryClass::$memory_class,
                target_active_mb: $target,
                interim_target_active_mb: $interim,
                estimated_active_mb: $estimated,
                at_rest_mb: $at_rest,
                measurement: $measurement,
                display: $display,
            }),*
        ];

        impl ModeId {
            pub const ALL: &'static [ModeId] = &[$(ModeId::$variant),*];
        }
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

impl Serialize for IsolationLevel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for IsolationLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "console_session" => Ok(IsolationLevel::ConsoleSession),
            "dedicated_account" => Ok(IsolationLevel::DedicatedAccount),
            other => Err(D::Error::custom(format!(
                "unknown isolation level '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryClass {
    Incremental,
    Standard,
    Low,
}

impl MemoryClass {
    pub fn as_str(self) -> &'static str {
        match self {
            MemoryClass::Incremental => "incremental",
            MemoryClass::Standard => "standard",
            MemoryClass::Low => "low",
        }
    }
}

impl Serialize for MemoryClass {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MemoryClass {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "incremental" => Ok(MemoryClass::Incremental),
            "standard" => Ok(MemoryClass::Standard),
            "low" => Ok(MemoryClass::Low),
            other => Err(D::Error::custom(format!("unknown memory class '{other}'"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptInPolicy {
    None,
    ShadowConfigAndConsent,
    BareOperatorConsent,
}

impl OptInPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            OptInPolicy::None => "none",
            OptInPolicy::ShadowConfigAndConsent => "shadow_config_and_consent",
            OptInPolicy::BareOperatorConsent => "bare_operator_consent",
        }
    }
}

impl Serialize for OptInPolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for OptInPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "none" => Ok(OptInPolicy::None),
            "shadow_config_and_consent" => Ok(OptInPolicy::ShadowConfigAndConsent),
            "bare_operator_consent" => Ok(OptInPolicy::BareOperatorConsent),
            other => Err(D::Error::custom(format!("unknown opt-in policy '{other}'"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeState {
    Available,
    Unavailable,
    Unprobed,
}

impl ProbeState {
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeState::Available => "available",
            ProbeState::Unavailable => "unavailable",
            ProbeState::Unprobed => "unprobed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisplayKind {
    PhysicalPanel,
    VirtualDisplay,
}

impl DisplayKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DisplayKind::PhysicalPanel => "physical_panel",
            DisplayKind::VirtualDisplay => "virtual_display",
        }
    }
}

impl Serialize for DisplayKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DisplayKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "physical_panel" => Ok(DisplayKind::PhysicalPanel),
            "virtual_display" => Ok(DisplayKind::VirtualDisplay),
            other => Err(D::Error::custom(format!("unknown display kind '{other}'"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    pub const fn virtual_canonical() -> Self {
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

    pub const fn physical_unprobed() -> Self {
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
            (Some(width), Some(height), Some(scale), Some(refresh)) => {
                Some(format!("{width}x{height}@{scale}x@{refresh}"))
            }
            _ => None,
        }
    }
}

define_capabilities!(
    Gui => { id: "gui", description: "Aqua GUI session available", modes: [Shadow, Twin, Bare], observed_only: false, source: Static },
    AppLaunch => { id: "app-launch", description: "Launch/attach/terminate/state/events through one driver API", modes: [Shadow, Twin, Bare], observed_only: false, source: Static },
    AppForeground => { id: "app-foreground", description: "Foreground activation (Shadow hidden never activates)", modes: [Twin, Bare], observed_only: false, source: Static },
    CaptureScreenshot => { id: "capture-screenshot", description: "Logical-point screenshot capture", modes: [Shadow, Twin, Bare], observed_only: false, source: Static },
    CaptureRecording => { id: "capture-recording", description: "Optional screen recording contract", modes: [Shadow, Twin, Bare], observed_only: false, source: Static },
    Ax => { id: "ax", description: "Accessibility tree/query/action/set/focus", modes: [Shadow, Twin, Bare], observed_only: false, source: Static },
    PointerInput => { id: "pointer-input", description: "Pointer move/click/drag input", modes: [Twin, Bare], observed_only: false, source: Static },
    KeyboardInput => { id: "keyboard-input", description: "Keyboard key/combo input", modes: [Twin, Bare], observed_only: false, source: Static },
    InputUnicode => { id: "input-unicode", description: "Non-ASCII text input", modes: [Twin, Bare], observed_only: false, source: Static },
    RealCursor => { id: "real-cursor", description: "Real HID pointer and cursor readback in isolated session", modes: [Twin, Bare], observed_only: false, source: Static },
    Clipboard => { id: "clipboard", description: "UTF-8 clipboard read/write/clear", modes: [Shadow, Twin, Bare], observed_only: false, source: Static },
    Notifications => { id: "notifications", description: "Test-scoped notification post/observe/clear", modes: [Shadow, Twin, Bare], observed_only: false, source: Static },
    NotificationsDismiss => { id: "notifications-dismiss", description: "Dismiss arbitrary pre-existing banners", modes: [Twin, Bare], observed_only: false, source: Static },
    Locale => { id: "locale", description: "Per-launch locale/timezone/keyboard layout metadata", modes: [Shadow, Twin, Bare], observed_only: false, source: Static },
    NetworkLoopback => { id: "network-loopback", description: "Fixture servers on loopback only", modes: [Shadow, Twin, Bare], observed_only: false, source: Static },
    ExternalNetwork => { id: "external-network", description: "Unavailable in every mode in v1", modes: [], observed_only: false, source: Never },
    AudioOutput => { id: "audio-output", description: "Unavailable in every mode until isolated routing exists", modes: [], observed_only: false, source: Never },
    IsolatedSession => { id: "isolated-session", description: "Separate dedicated test account/session", modes: [Twin, Bare], observed_only: false, source: Static },
    TccIsolated => { id: "tcc-isolated", description: "Deterministic per-test TCC seeding in isolated account", modes: [Twin, Bare], observed_only: false, source: Static },
    FullSip => { id: "full-sip", description: "Observed host SIP posture is full", modes: [Shadow, Twin], observed_only: true, source: FullSip },
    PhysicalPanel => { id: "physical-panel", description: "Observed built-in physical panel", modes: [Shadow], observed_only: true, source: PhysicalPanel },
    HardwareNotch => { id: "hardware-notch", description: "Observed built-in hardware notch geometry", modes: [Shadow], observed_only: true, source: HardwareNotch },
    VirtualDisplay => { id: "virtual-display", description: "Canonical virtual display", modes: [Twin, Bare], observed_only: false, source: Static },
    BareTrim => { id: "bare-trim", description: "Validated login-safe Bare trim profile active", modes: [Bare], observed_only: false, source: BareTrim },
);

impl CapabilityId {
    pub fn spec(self) -> &'static CapabilitySpec {
        CAPABILITY_SPECS
            .iter()
            .find(|spec| spec.id == self)
            .unwrap_or(&CAPABILITY_SPECS[0])
    }

    pub fn as_str(self) -> &'static str {
        self.spec().id_str
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        CAPABILITY_SPECS
            .iter()
            .find(|spec| spec.id_str == value)
            .map(|spec| spec.id)
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for CapabilityId {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        CapabilityId::from_str_name(value.trim())
            .ok_or_else(|| format!("unknown capability '{value}'"))
    }
}

impl Serialize for CapabilityId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CapabilityId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse::<CapabilityId>().map_err(D::Error::custom)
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
    CAPABILITY_SPECS
        .iter()
        .map(|spec| CapabilityCatalogEntry {
            id: spec.id,
            description: spec.description.to_owned(),
            available_in: spec.modes.to_vec(),
            observed_only: spec.observed_only,
        })
        .collect()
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
    #[serde(default)]
    pub required: Option<String>,
    #[serde(default)]
    pub required_posture: Option<SipPosture>,
    pub observed: bool,
    pub satisfied: bool,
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

#[derive(Debug, Clone, Copy)]
pub struct ModeSpec {
    pub id: ModeId,
    pub id_str: &'static str,
    pub isolation: IsolationLevel,
    pub required_sip: Option<SipPosture>,
    pub sip_requirement: Option<&'static str>,
    pub opt_in: OptInPolicy,
    pub memory_class: MemoryClass,
    pub target_active_mb: Option<u64>,
    pub interim_target_active_mb: Option<u64>,
    pub estimated_active_mb: Option<u64>,
    pub at_rest_mb: Option<u64>,
    pub measurement: &'static str,
    pub display: DisplayDescriptor,
}

define_modes!(
    Shadow => {
        id: "shadow",
        isolation: ConsoleSession,
        required_sip: None,
        sip_requirement: None,
        opt_in: ShadowConfigAndConsent,
        memory_class: Incremental,
        target_active_mb: None,
        interim_target_active_mb: None,
        estimated_active_mb: Some(65),
        at_rest_mb: Some(0),
        measurement: "estimated",
        display: DisplayDescriptor::physical_unprobed(),
    },
    Twin => {
        id: "twin",
        isolation: DedicatedAccount,
        required_sip: None,
        sip_requirement: None,
        opt_in: None,
        memory_class: Standard,
        target_active_mb: None,
        interim_target_active_mb: None,
        estimated_active_mb: Some(1700),
        at_rest_mb: Some(0),
        measurement: "estimated",
        display: DisplayDescriptor::virtual_canonical(),
    },
    Bare => {
        id: "bare",
        isolation: DedicatedAccount,
        required_sip: Some(SipPosture::CustomWithoutFs),
        sip_requirement: Some(SIP_REQUIREMENT_CUSTOM_WITHOUT_FS),
        opt_in: BareOperatorConsent,
        memory_class: Low,
        target_active_mb: Some(550),
        interim_target_active_mb: Some(600),
        estimated_active_mb: None,
        at_rest_mb: Some(0),
        measurement: "not_measured",
        display: DisplayDescriptor::virtual_canonical(),
    },
);

impl ModeId {
    pub fn spec(self) -> &'static ModeSpec {
        MODE_SPECS
            .iter()
            .find(|spec| spec.id == self)
            .unwrap_or(&MODE_SPECS[0])
    }

    pub fn as_str(self) -> &'static str {
        self.spec().id_str
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        MODE_SPECS
            .iter()
            .find(|spec| spec.id_str == value)
            .map(|spec| spec.id)
    }
}

impl fmt::Display for ModeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ModeId {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let normalized = value.trim().to_ascii_lowercase();
        ModeId::from_str_name(&normalized)
            .ok_or_else(|| format!("unknown mode '{value}' (expected shadow, twin or bare)"))
    }
}

impl Serialize for ModeId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ModeId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse::<ModeId>().map_err(D::Error::custom)
    }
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
    let spec = mode.spec();
    let declared_capabilities = CAPABILITY_SPECS
        .iter()
        .filter(|capability| !capability.observed_only && capability.modes.contains(&mode))
        .map(|capability| capability.id)
        .collect();
    ModeDescriptor {
        id: mode,
        isolation: spec.isolation,
        required_sip: spec.required_sip,
        sip_requirement: spec.sip_requirement.map(str::to_owned),
        opt_in: spec.opt_in,
        memory: MemoryMetadata {
            class: spec.memory_class,
            target_active_mb: spec.target_active_mb,
            interim_target_active_mb: spec.interim_target_active_mb,
            estimated_active_mb: spec.estimated_active_mb,
            at_rest_mb: spec.at_rest_mb,
            measurement: spec.measurement.to_owned(),
        },
        display: spec.display,
        declared_capabilities,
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

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModeFacts {
    #[serde(default)]
    pub enabled: Observation<bool>,
    #[serde(default)]
    pub consent_valid: Observation<bool>,
    #[serde(default)]
    pub login_safe_validated: Observation<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostFacts {
    #[serde(default)]
    pub sip_posture: Observation<SipPosture>,
    #[serde(default)]
    pub physical_panel: Observation<PhysicalPanelFacts>,
    #[serde(default)]
    pub modes: BTreeMap<ModeId, ModeFacts>,
}

impl HostFacts {
    pub fn unprobed() -> Self {
        Self::default()
    }

    pub fn probed(&self) -> bool {
        self.sip_posture
            .value_from(HOST_PROBE_OBSERVATIONS)
            .is_some()
            || self
                .physical_panel
                .value_from(HOST_PROBE_OBSERVATIONS)
                .is_some()
    }

    pub fn with_mode_facts(mut self, mode: ModeId, facts: ModeFacts) -> Self {
        self.modes.insert(mode, facts);
        self
    }

    pub fn mode_facts(&self, mode: ModeId) -> ModeFacts {
        self.modes.get(&mode).cloned().unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityObservation {
    pub available: bool,
    pub observed: bool,
    pub status: ProbeState,
    #[serde(default)]
    pub declared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ErrorCode>,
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
            status: ProbeState::Available,
            declared,
            reason_code: None,
            detail: None,
            remediation: None,
        }
    }

    fn unavailable(
        declared: bool,
        observed: bool,
        reason_code: ErrorCode,
        detail: &str,
        remediation: &str,
    ) -> Self {
        Self {
            available: false,
            observed,
            status: ProbeState::Unavailable,
            declared,
            reason_code: Some(reason_code),
            detail: Some(detail.to_owned()),
            remediation: Some(remediation.to_owned()),
        }
    }

    fn unprobed(
        declared: bool,
        reason_code: Option<ErrorCode>,
        detail: &str,
        remediation: &str,
    ) -> Self {
        Self {
            available: false,
            observed: false,
            status: ProbeState::Unprobed,
            declared,
            reason_code,
            detail: Some(detail.to_owned()),
            remediation: Some(remediation.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityMetadata {
    pub available: bool,
    pub observed: bool,
    pub status: ProbeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ErrorCode>,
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

impl EnvironmentMetadata {
    pub fn for_run(
        run_id: &str,
        locale: impl Into<String>,
        timezone: impl Into<String>,
        keyboard_layout: impl Into<String>,
    ) -> Self {
        let prefix = format!("/Users/Shared/stage/runs/{run_id}");
        Self {
            workspace: format!("{prefix}/workspace"),
            artifacts: format!("{prefix}/artifacts"),
            locale: locale.into(),
            timezone: timezone.into(),
            keyboard_layout: keyboard_layout.into(),
        }
    }
}

fn capability_remediation(mode: ModeId, id: CapabilityId) -> String {
    let spec = id.spec();
    match spec.source {
        CapabilitySource::Never => {
            format!("Remove `{id}` from requires; it is unavailable in all modes in v1.")
        }
        _ if !spec.modes.contains(&mode) => {
            format!("Select a mode that supports `{id}` or remove it from requires.")
        }
        _ => format!(
            "Resolve the unavailable `{id}` capability for mode {mode}, or remove it from requires."
        ),
    }
}

fn observe_capability(
    mode: ModeId,
    id: CapabilityId,
    facts: &HostFacts,
    probe_sources: &[ObservationSource],
) -> CapabilityObservation {
    let spec = id.spec();
    let declared = spec.modes.contains(&mode);
    if !declared {
        let detail = match spec.source {
            CapabilitySource::Never => "unavailable in all modes in v1",
            CapabilitySource::FullSip => "mode does not accept full SIP",
            CapabilitySource::PhysicalPanel => "virtual display / not available in mode",
            _ => "not available in mode",
        };
        return CapabilityObservation::unavailable(
            false,
            false,
            ErrorCode::CapabilityMissing,
            detail,
            &capability_remediation(mode, id),
        );
    }
    match spec.source {
        CapabilitySource::Static => CapabilityObservation::available(true),
        CapabilitySource::Never => CapabilityObservation::unavailable(
            false,
            false,
            ErrorCode::CapabilityMissing,
            "unavailable in all modes in v1",
            &capability_remediation(mode, id),
        ),
        CapabilitySource::FullSip => match facts
            .sip_posture
            .value_from(probe_sources)
            .copied()
        {
            None => CapabilityObservation::unprobed(
                declared,
                None,
                "SIP posture not probed",
                "Run a read-only host probe before requiring full-sip.",
            ),
            Some(SipPosture::Unknown) => CapabilityObservation::unprobed(
                declared,
                None,
                "SIP posture observed but unknown",
                "Re-run a read-only host probe that parses a known SIP posture before requiring full-sip.",
            ),
            Some(SipPosture::Full) => CapabilityObservation {
                available: true,
                observed: true,
                status: ProbeState::Available,
                declared,
                reason_code: None,
                detail: Some(String::from("observed SIP posture full")),
                remediation: None,
            },
            Some(other) => CapabilityObservation::unavailable(
                declared,
                true,
                ErrorCode::CapabilityMissing,
                &format!("observed SIP posture is {other}"),
                &capability_remediation(mode, id),
            ),
        },
        CapabilitySource::PhysicalPanel => match facts
            .physical_panel
            .value_from(probe_sources)
        {
            Some(panel) if panel.physical && panel.builtin => CapabilityObservation {
                available: true,
                observed: true,
                status: ProbeState::Available,
                declared,
                reason_code: None,
                detail: Some(String::from("built-in physical panel observed")),
                remediation: None,
            },
            Some(_) => CapabilityObservation::unavailable(
                declared,
                true,
                ErrorCode::CapabilityPhysicalPanelMissing,
                "probe did not observe a built-in physical panel",
                &capability_remediation(mode, id),
            ),
            None => CapabilityObservation::unprobed(
                declared,
                Some(ErrorCode::CapabilityHardwareProbeUnavailable),
                "physical panel not probed",
                "Run a read-only panel probe on the macOS host before requiring physical-panel.",
            ),
        },
        CapabilitySource::HardwareNotch => match facts
            .physical_panel
            .value_from(probe_sources)
        {
            Some(panel) => match panel.notch {
                Some(true) => CapabilityObservation {
                    available: true,
                    observed: true,
                    status: ProbeState::Available,
                    declared,
                    reason_code: None,
                    detail: Some(String::from("hardware notch observed")),
                    remediation: None,
                },
                Some(false) => CapabilityObservation::unavailable(
                    declared,
                    true,
                    ErrorCode::CapabilityMissing,
                    "panel has no hardware notch",
                    &capability_remediation(mode, id),
                ),
                None => CapabilityObservation::unprobed(
                    declared,
                    Some(ErrorCode::CapabilityHardwareProbeUnavailable),
                    "notch geometry not probed",
                    "Run a read-only panel probe before requiring hardware-notch.",
                ),
            },
            None => CapabilityObservation::unprobed(
                declared,
                Some(ErrorCode::CapabilityHardwareProbeUnavailable),
                "hardware notch not probed",
                "Run a read-only panel probe before requiring hardware-notch.",
            ),
        },
        CapabilitySource::BareTrim => {
            let mode_facts = facts.mode_facts(mode);
            match mode_facts.login_safe_validated.value_from(MODE_VALIDATION_OBSERVATIONS).copied() {
                Some(true) => CapabilityObservation {
                    available: true,
                    observed: true,
                    status: ProbeState::Available,
                    declared,
                    reason_code: None,
                    detail: Some(String::from("validated login-safe Bare trim profile")),
                    remediation: None,
                },
                Some(false) => CapabilityObservation::unavailable(
                    declared,
                    true,
                    ErrorCode::CapabilityModeUnavailable,
                    "login-safe validation record missing for this build",
                    "Run the login-safe validation flow before using this capability.",
                ),
                None => CapabilityObservation::unprobed(
                    declared,
                    Some(ErrorCode::CapabilityModeUnavailable),
                    "login-safe validation not observed",
                    "Run the login-safe validation flow before using this capability.",
                ),
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModeObservation {
    pub mode: ModeId,
    pub descriptor: ModeDescriptor,
    pub available: bool,
    pub status: ProbeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ErrorCode>,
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
                        status: observation.status,
                        reason_code: observation.reason_code,
                        detail: observation.detail.clone(),
                    },
                )
            })
            .collect()
    }
}

fn mode_unavailable(
    code: ErrorCode,
    reason: String,
    remediation: Remediation,
) -> (
    ProbeState,
    Option<ErrorCode>,
    Option<String>,
    Option<Remediation>,
) {
    (
        ProbeState::Unavailable,
        Some(code),
        Some(reason),
        Some(remediation),
    )
}

fn mode_unprobed(
    mode: ModeId,
) -> (
    ProbeState,
    Option<ErrorCode>,
    Option<String>,
    Option<Remediation>,
) {
    (
        ProbeState::Unprobed,
        None,
        Some(format!("mode {mode} availability not probed")),
        None,
    )
}

fn facts_probed(facts: &HostFacts, sources: &[ObservationSource]) -> bool {
    facts.sip_posture.value_from(sources).is_some()
        || facts.physical_panel.value_from(sources).is_some()
}

fn mode_availability(
    mode: ModeId,
    spec: &ModeSpec,
    facts: &HostFacts,
    probe_sources: &[ObservationSource],
) -> (
    ProbeState,
    Option<ErrorCode>,
    Option<String>,
    Option<Remediation>,
) {
    let mode_facts = facts.mode_facts(mode);
    let live_sip = facts.sip_posture.value_from(probe_sources).copied();
    if let Some(required) = spec.required_sip {
        if matches!(live_sip, Some(posture) if posture != SipPosture::Unknown && posture != required)
        {
            let command = spec
                .sip_requirement
                .unwrap_or("configure the required SIP posture");
            let remediation = Remediation::for_code(
                ErrorCode::CapabilitySipPostureMismatch,
                "After explicit operator disclosure, manually set the required SIP posture from RecoveryOS, reboot, and re-verify.",
            )
            .requires_reboot(true)
            .docs_ref("docs/recovery.md#bare-sip-posture")
            .step(RemediationStep::command("check", SIP_CHECK_ARGV))
            .step(RemediationStep::human(
                "sip",
                &format!("From macOS Recovery run `{command}`, then reboot and re-verify mode availability."),
            ))
            .step(
                RemediationStep::stage_command("retry", &["stage", "modes", "--json"])
                    .with_after("sip"),
            )
            .do_not("change SIP from Stage code or automation")
            .do_not("substitute another mode silently");
            return mode_unavailable(
                ErrorCode::CapabilitySipPostureMismatch,
                format!("mode {mode} requires SIP posture {required}"),
                remediation,
            );
        }
    }
    match spec.opt_in {
        OptInPolicy::None => {
            if facts_probed(facts, probe_sources) {
                (ProbeState::Available, None, None, None)
            } else {
                mode_unprobed(mode)
            }
        }
        OptInPolicy::ShadowConfigAndConsent => match mode_facts
            .enabled
            .value_from(MODE_CONFIG_OBSERVATIONS)
            .copied()
        {
            Some(false) => {
                let remediation = Remediation::for_code(
                    ErrorCode::PolicyShadowDisabled,
                    format!("Enable mode {mode} in user-scope host config with explicit per-run consent."),
                )
                .step(RemediationStep::human(
                    "enable-mode",
                    &format!("Enable mode {mode} in the user host config, or select another allowed mode."),
                ))
                .do_not("enable modes silently from a project Stagefile");
                mode_unavailable(
                    ErrorCode::PolicyShadowDisabled,
                    format!("mode {mode} is disabled by default and requires explicit host opt-in"),
                    remediation,
                )
            }
            Some(true) if facts_probed(facts, probe_sources) => {
                (ProbeState::Available, None, None, None)
            }
            _ => mode_unprobed(mode),
        },
        OptInPolicy::BareOperatorConsent => {
            let enabled = mode_facts
                .enabled
                .value_from(MODE_CONFIG_OBSERVATIONS)
                .copied();
            let consent_valid = mode_facts
                .consent_valid
                .value_from(MODE_CONFIG_OBSERVATIONS)
                .copied();
            let login_safe_validated = mode_facts
                .login_safe_validated
                .value_from(MODE_VALIDATION_OBSERVATIONS)
                .copied();
            if enabled == Some(false) || consent_valid == Some(false) {
                let remediation = Remediation::for_code(
                    ErrorCode::PolicyConsentMissing,
                    format!("Complete the operator-driven consent flow for mode {mode} on a local TTY."),
                )
                .step(RemediationStep::stage_command(
                    "disclose",
                    &["stage", "setup", mode.as_str(), "--dry-run", "--json"],
                ))
                .step(RemediationStep::human(
                    "accept",
                    &format!("On a local TTY run `stage setup {} --accept` and confirm the disclosed operator phrase.", mode.as_str()),
                ))
                .do_not("create operator consent from automation or `--yes`");
                mode_unavailable(
                    ErrorCode::PolicyConsentMissing,
                    format!("mode {mode} requires explicit operator consent and opt-in for this host/build"),
                    remediation,
                )
            } else if login_safe_validated == Some(false) {
                let remediation = Remediation::for_code(
                    ErrorCode::CapabilityModeUnavailable,
                    format!("Validate mode {mode} with repeated fresh-login cycles before use."),
                )
                .step(RemediationStep::stage_command(
                    "verify",
                    &["stage", "setup", mode.as_str(), "--verify", "--json"],
                ))
                .do_not("advertise the mode before validation passes");
                mode_unavailable(
                    ErrorCode::CapabilityModeUnavailable,
                    format!("mode {mode} requires a validated safety record for this build"),
                    remediation,
                )
            } else if live_sip.is_none() || live_sip == Some(SipPosture::Unknown) {
                mode_unprobed(mode)
            } else if enabled == Some(true)
                && consent_valid == Some(true)
                && login_safe_validated == Some(true)
                && facts_probed(facts, probe_sources)
            {
                (ProbeState::Available, None, None, None)
            } else {
                mode_unprobed(mode)
            }
        }
    }
}

pub fn observe(mode: ModeId, facts: &HostFacts) -> ModeObservation {
    observe_with_sources(mode, facts, HOST_PROBE_OBSERVATIONS)
}

pub fn observe_simulated(mode: ModeId, facts: &HostFacts) -> ModeObservation {
    observe_with_sources(mode, facts, SIMULATED_OBSERVATIONS)
}

fn observe_with_sources(
    mode: ModeId,
    facts: &HostFacts,
    probe_sources: &[ObservationSource],
) -> ModeObservation {
    let descriptor = descriptor(mode);
    let spec = mode.spec();
    let isolation = IsolationMetadata {
        level: spec.isolation,
        dedicated_account: spec.isolation == IsolationLevel::DedicatedAccount,
        separate_session: spec.isolation == IsolationLevel::DedicatedAccount,
    };
    let sip_posture = facts
        .sip_posture
        .value_from(probe_sources)
        .copied()
        .unwrap_or(SipPosture::Unknown);
    let sip_observed = sip_posture != SipPosture::Unknown;
    let sip_satisfied = match spec.required_sip {
        Some(required) => sip_posture == required,
        None => true,
    };
    let sip = SipObservation {
        posture: sip_posture,
        required: spec.sip_requirement.map(str::to_owned),
        required_posture: spec.required_sip,
        observed: sip_observed,
        satisfied: sip_satisfied,
    };
    let mut capabilities = BTreeMap::new();
    for id in CapabilityId::ALL {
        capabilities.insert(
            id.as_str().to_owned(),
            observe_capability(mode, *id, facts, probe_sources),
        );
    }
    let mut display = spec.display;
    if spec.display.kind == DisplayKind::PhysicalPanel {
        if let Some(panel) = facts.physical_panel.value_from(probe_sources) {
            if let Some(observed_display) = &panel.display {
                display = *observed_display;
            }
        }
    }
    let mut warnings = Vec::new();
    let (status, reason_code, reason, remediation) =
        mode_availability(mode, spec, facts, probe_sources);
    let available = status == ProbeState::Available;
    if spec.required_sip.is_none() && sip_posture == SipPosture::Unknown {
        warnings.push(String::from(
            "SIP posture not probed; full-sip capability is unprobed.",
        ));
    }
    ModeObservation {
        mode,
        descriptor,
        available,
        status,
        reason_code,
        reason,
        remediation,
        isolation,
        sip,
        memory: MemoryMetadata {
            class: spec.memory_class,
            target_active_mb: spec.target_active_mb,
            interim_target_active_mb: spec.interim_target_active_mb,
            estimated_active_mb: spec.estimated_active_mb,
            at_rest_mb: spec.at_rest_mb,
            measurement: spec.measurement.to_owned(),
        },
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
    pub status: ProbeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ErrorCode>,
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
    pub probed: bool,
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
            let descriptor = observation.descriptor;
            ModeReportEntry {
                id: mode,
                isolation: observation.isolation,
                sip: observation.sip,
                memory: observation.memory,
                display: observation.display,
                opt_in: descriptor.opt_in,
                available: observation.available,
                status: observation.status,
                reason_code: observation.reason_code,
                reason: observation.reason,
                remediation: observation.remediation,
                declared_capabilities: descriptor.declared_capabilities,
                capabilities,
                warnings: observation.warnings,
            }
        })
        .collect();
    ModesReport {
        schema_version: METADATA_SCHEMA_VERSION,
        mode_contract_version: MODE_CONTRACT_VERSION,
        capability_catalog_version: String::from(CAPABILITY_CATALOG_VERSION),
        probed: facts.probed(),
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

pub fn metadata(
    run: &RunContext,
    observation: &ModeObservation,
    environment: &EnvironmentMetadata,
) -> ModeMetadata {
    ModeMetadata {
        schema_version: METADATA_SCHEMA_VERSION,
        mode: observation.mode,
        run_id: run.run_id.clone(),
        isolation: observation.isolation.clone(),
        sip: observation.sip.clone(),
        memory: observation.memory.clone(),
        display: observation.display,
        capabilities: observation.capability_metadata(),
        environment: environment.clone(),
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

    pub fn from_caps<I: IntoIterator<Item = CapabilityId>>(items: I) -> Self {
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
    pub reason_code: ErrorCode,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementCheck {
    pub satisfied: bool,
    pub missing: Vec<MissingCapability>,
    #[serde(default)]
    pub unprobed: Vec<MissingCapability>,
}

pub fn negotiate(observation: &ModeObservation, requirements: &RequirementSet) -> RequirementCheck {
    let mut missing = Vec::new();
    let mut unprobed = Vec::new();
    for capability in &requirements.capabilities {
        let Some(obs) = observation.capability(*capability) else {
            missing.push(MissingCapability {
                capability: *capability,
                reason: format!("{capability} unavailable in {}", observation.mode),
                reason_code: ErrorCode::CapabilityMissing,
                remediation: capability_remediation(observation.mode, *capability),
            });
            continue;
        };
        let entry = MissingCapability {
            capability: *capability,
            reason: obs
                .detail
                .clone()
                .unwrap_or_else(|| format!("{capability} unavailable in {}", observation.mode)),
            reason_code: obs
                .reason_code
                .unwrap_or(if obs.status == ProbeState::Unprobed {
                    ErrorCode::CapabilityModeUnavailable
                } else {
                    ErrorCode::CapabilityMissing
                }),
            remediation: obs
                .remediation
                .clone()
                .unwrap_or_else(|| capability_remediation(observation.mode, *capability)),
        };
        match obs.status {
            ProbeState::Available => {}
            ProbeState::Unavailable => missing.push(entry),
            ProbeState::Unprobed => unprobed.push(entry),
        }
    }
    RequirementCheck {
        satisfied: missing.is_empty() && unprobed.is_empty(),
        missing,
        unprobed,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModePlan {
    pub mode: ModeId,
    pub requirements: RequirementSet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleViolation {
    pub code: ErrorCode,
    pub path: String,
    pub message: String,
    pub remediation: String,
}

pub trait ModeContract {
    fn descriptor(&self) -> ModeDescriptor;
    fn probe(&self, host: &HostFacts) -> ModeObservation;
    fn negotiate(&self, req: &RequirementSet, obs: &ModeObservation) -> RequirementCheck;
    fn validate_plan(&self, plan: &ModePlan) -> std::result::Result<(), Vec<RuleViolation>>;
    #[allow(clippy::result_large_err)]
    fn metadata(
        &self,
        run: &RunContext,
        obs: &ModeObservation,
        environment: &EnvironmentMetadata,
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
                code: ErrorCode::ConfigModeNotAllowed,
                path: String::from("/modes"),
                message: format!(
                    "plan mode {} does not match contract mode {}",
                    plan.mode, self.mode
                ),
                remediation: format!("Plan with {} or use the matching mode contract.", self.mode),
            }]);
        }
        let unsupported: Vec<CapabilityId> = plan
            .requirements
            .capabilities
            .iter()
            .copied()
            .filter(|capability| !capability.spec().modes.contains(&self.mode))
            .collect();
        if !unsupported.is_empty() {
            let names = unsupported
                .iter()
                .map(|capability| capability.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(vec![RuleViolation {
                code: ErrorCode::CapabilityMissing,
                path: String::from("/requirements"),
                message: format!("mode {} does not support requirements: {names}", self.mode),
                remediation: String::from(
                    "Remove unsupported requirements or select a mode that supports them.",
                ),
            }]);
        }
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn metadata(
        &self,
        run: &RunContext,
        obs: &ModeObservation,
        environment: &EnvironmentMetadata,
    ) -> std::result::Result<ModeMetadata, StageError> {
        if obs.mode != self.mode {
            let error = StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::Plan,
                format!(
                    "metadata requested for {} with {} observation",
                    self.mode, obs.mode
                ),
            )
            .with_id("e1");
            return Err(error);
        }
        Ok(metadata(run, obs, environment))
    }
}

pub fn probe_json(facts: &HostFacts) -> Value {
    let modes: Vec<Value> = ModeId::ALL
        .iter()
        .copied()
        .map(|mode| {
            let obs = observe(mode, facts);
            serde_json::json!({
                "mode": mode,
                "available": obs.available,
                "status": obs.status,
                "reason_code": obs.reason_code,
                "reason": obs.reason,
                "sip": obs.sip,
                "display": obs.display,
                "capabilities": obs.capability_metadata(),
            })
        })
        .collect();
    serde_json::json!({
        "probed": facts.probed(),
        "sip_posture": facts.sip_posture,
        "physical_panel": facts.physical_panel,
        "modes": modes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorClass;
    use serde_json::Value;

    fn observed<T>(value: T) -> Observation<T> {
        Observation::observed(
            value,
            crate::observe::ObservationSource::HostProbe,
            1_700_000_000,
        )
    }

    fn config_observed<T>(value: T) -> Observation<T> {
        Observation::observed(
            value,
            crate::observe::ObservationSource::HostConfig,
            1_700_000_000,
        )
    }

    fn facts(sip: SipPosture) -> HostFacts {
        HostFacts {
            sip_posture: observed(sip),
            ..HostFacts::default()
        }
    }

    #[test]
    fn capability_catalog_matches_closed_set_and_is_self_describing() {
        let catalog = capability_catalog();
        let ids: Vec<&str> = catalog.iter().map(|entry| entry.id.as_str()).collect();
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
            assert_eq!(id.as_str().parse::<CapabilityId>().unwrap(), *id);
            assert_eq!(id.spec().id, *id);
            assert_eq!(
                serde_json::to_value(id).unwrap(),
                Value::String(id.as_str().to_owned())
            );
        }
        assert!("input-targeted".parse::<CapabilityId>().is_err());
        assert_eq!(CapabilityId::ALL.len(), CAPABILITY_SPECS.len());
        assert_eq!(CAPABILITY_CATALOG_VERSION, "1");
    }

    #[test]
    fn mode_catalog_is_single_source_for_descriptors_and_modes() {
        assert_eq!(ModeId::ALL.len(), MODE_SPECS.len());
        for mode in ModeId::ALL {
            assert_eq!(mode.as_str().parse::<ModeId>().unwrap(), *mode);
            assert_eq!(mode.spec().id, *mode);
            let descriptor = descriptor(*mode);
            assert_eq!(descriptor.id, *mode);
            assert_eq!(descriptor.isolation, mode.spec().isolation);
            assert_eq!(descriptor.memory.class, mode.spec().memory_class);
            assert_eq!(descriptor.memory.measurement, mode.spec().measurement);
        }
        let shadow = descriptor(ModeId::Shadow);
        assert_eq!(shadow.isolation, IsolationLevel::ConsoleSession);
        assert!(shadow.declared_capabilities.contains(&CapabilityId::Ax));
        assert!(!shadow
            .declared_capabilities
            .contains(&CapabilityId::PointerInput));
        assert!(!shadow
            .declared_capabilities
            .contains(&CapabilityId::AppForeground));
        assert_eq!(shadow.opt_in, OptInPolicy::ShadowConfigAndConsent);
        assert_eq!(shadow.display.kind, DisplayKind::PhysicalPanel);
        for mode in [ModeId::Twin, ModeId::Bare] {
            let d = descriptor(mode);
            assert_eq!(d.isolation, IsolationLevel::DedicatedAccount);
            assert_eq!(d.display, DisplayDescriptor::virtual_canonical());
            assert_eq!(d.display.resolution().as_deref(), Some("1800x1169@2x@120"));
            assert!(d
                .declared_capabilities
                .contains(&CapabilityId::PointerInput));
            assert!(!d
                .declared_capabilities
                .contains(&CapabilityId::PhysicalPanel));
            assert!(!d.declared_capabilities.contains(&CapabilityId::FullSip));
            assert!(!d
                .declared_capabilities
                .contains(&CapabilityId::ExternalNetwork));
            assert!(!d.declared_capabilities.contains(&CapabilityId::AudioOutput));
        }
        let bare = descriptor(ModeId::Bare);
        assert_eq!(bare.required_sip, Some(SipPosture::CustomWithoutFs));
        assert_eq!(
            bare.sip_requirement.as_deref(),
            Some(SIP_REQUIREMENT_CUSTOM_WITHOUT_FS)
        );
        assert_eq!(bare.memory.class, MemoryClass::Low);
        assert_eq!(bare.memory.target_active_mb, Some(550));
        assert_eq!(bare.memory.interim_target_active_mb, Some(600));
        assert_eq!(bare.memory.estimated_active_mb, None);
        assert_eq!(bare.memory.measurement, "not_measured");
        assert!(bare.declared_capabilities.contains(&CapabilityId::BareTrim));
        assert!(!descriptor(ModeId::Twin)
            .declared_capabilities
            .contains(&CapabilityId::BareTrim));
    }

    #[test]
    fn modes_report_distinguishes_unprobed_from_probed_negative() {
        let unprobed = modes_report(&HostFacts::unprobed());
        assert_eq!(unprobed.schema_version, 1);
        assert_eq!(unprobed.capabilities.len(), 24);
        assert_eq!(unprobed.modes.len(), 3);
        assert!(!unprobed.probed);
        for entry in &unprobed.modes {
            assert_eq!(entry.status, ProbeState::Unprobed);
            assert!(!entry.available);
            assert_eq!(entry.reason_code, None);
        }
        let twin = unprobed
            .modes
            .iter()
            .find(|m| m.id == ModeId::Twin)
            .unwrap();
        assert_eq!(
            twin.display.resolution().as_deref(),
            Some("1800x1169@2x@120")
        );
        assert_eq!(twin.memory.at_rest_mb, Some(0));
        assert_eq!(twin.capabilities["full-sip"].status, ProbeState::Unprobed);
        assert_eq!(
            twin.capabilities["external-network"].status,
            ProbeState::Unavailable
        );
        assert_eq!(
            twin.capabilities["external-network"].reason_code,
            Some(ErrorCode::CapabilityMissing)
        );
        assert_eq!(
            twin.capabilities["external-network"].status,
            ProbeState::Unavailable
        );
        let shadow = unprobed
            .modes
            .iter()
            .find(|m| m.id == ModeId::Shadow)
            .unwrap();
        assert_eq!(
            shadow.capabilities["physical-panel"].status,
            ProbeState::Unprobed
        );
        assert_eq!(
            unprobed
                .modes
                .iter()
                .find(|m| m.id == ModeId::Bare)
                .unwrap()
                .memory
                .target_active_mb,
            Some(550)
        );

        let negative = facts(SipPosture::Full).with_mode_facts(
            ModeId::Shadow,
            ModeFacts {
                enabled: config_observed(false),
                ..ModeFacts::default()
            },
        );
        let report = modes_report(&negative);
        assert!(report.probed);
        let shadow = report
            .modes
            .iter()
            .find(|m| m.id == ModeId::Shadow)
            .unwrap();
        assert_eq!(shadow.status, ProbeState::Unavailable);
        assert_eq!(shadow.reason_code, Some(ErrorCode::PolicyShadowDisabled));
        assert!(shadow.remediation.is_some());
        let twin = report.modes.iter().find(|m| m.id == ModeId::Twin).unwrap();
        assert_eq!(twin.status, ProbeState::Available);
        assert!(twin.available);
        let bare = report.modes.iter().find(|m| m.id == ModeId::Bare).unwrap();
        assert_eq!(bare.status, ProbeState::Unavailable);
        assert_eq!(
            bare.reason_code,
            Some(ErrorCode::CapabilitySipPostureMismatch)
        );
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(
            value["modes"][0]["capabilities"]["ax"]["status"],
            "available"
        );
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
    fn negotiation_separates_unprobed_from_missing_and_refuses_definite_gaps() {
        let unprobed = observe(ModeId::Shadow, &HostFacts::unprobed());
        assert_eq!(unprobed.status, ProbeState::Unprobed);
        let check = negotiate(
            &unprobed,
            &RequirementSet::from_caps([
                CapabilityId::PointerInput,
                CapabilityId::FullSip,
                CapabilityId::PhysicalPanel,
            ]),
        );
        assert!(!check.satisfied);
        assert_eq!(check.missing.len(), 1);
        assert_eq!(check.missing[0].capability, CapabilityId::PointerInput);
        let unprobed_caps: Vec<CapabilityId> =
            check.unprobed.iter().map(|m| m.capability).collect();
        assert!(unprobed_caps.contains(&CapabilityId::FullSip));
        assert!(unprobed_caps.contains(&CapabilityId::PhysicalPanel));
        assert!(
            check
                .unprobed
                .iter()
                .all(|m| m.reason_code != ErrorCode::CapabilityMissing),
            "{:?}",
            check.unprobed
        );

        let mut negative_facts = facts(SipPosture::Full).with_mode_facts(
            ModeId::Shadow,
            ModeFacts {
                enabled: config_observed(true),
                ..ModeFacts::default()
            },
        );
        negative_facts.physical_panel = observed(PhysicalPanelFacts {
            physical: false,
            builtin: true,
            notch: Some(false),
            display: None,
        });
        let negative = observe(ModeId::Shadow, &negative_facts);
        let definite = negotiate(
            &negative,
            &RequirementSet::from_caps([CapabilityId::PhysicalPanel]),
        );
        assert_eq!(definite.missing.len(), 1);
        assert!(definite.unprobed.is_empty());
    }

    #[test]
    fn host_facts_cannot_claim_probed_without_a_host_observation() {
        let unprobed = HostFacts::default();
        assert!(!unprobed.probed());
        assert!(unprobed.sip_posture.is_unprobed());
        let config_only = HostFacts {
            modes: BTreeMap::from([(
                ModeId::Shadow,
                ModeFacts {
                    enabled: config_observed(true),
                    ..ModeFacts::default()
                },
            )]),
            ..HostFacts::default()
        };
        assert!(!config_only.probed());
        assert_eq!(
            observe(ModeId::Shadow, &config_only).status,
            ProbeState::Unprobed
        );
        let host_observed = HostFacts {
            sip_posture: observed(SipPosture::Full),
            ..HostFacts::default()
        };
        assert!(host_observed.probed());
        assert_eq!(
            observe(ModeId::Twin, &host_observed).status,
            ProbeState::Available
        );
        let serialized = serde_json::to_value(&host_observed).unwrap();
        assert_eq!(serialized["sip_posture"]["state"], "observed");
        assert_eq!(serialized["sip_posture"]["value"], "full");
        assert_eq!(serialized["sip_posture"]["source"], "host_probe");
        assert_eq!(serialized["physical_panel"]["state"], "unprobed");

        let recovered_only = HostFacts {
            sip_posture: Observation::observed(
                SipPosture::Full,
                ObservationSource::Evidence,
                1_700_000_000,
            ),
            ..HostFacts::default()
        };
        assert!(!recovered_only.probed());
        let twin = observe(ModeId::Twin, &recovered_only);
        assert_eq!(twin.status, ProbeState::Unprobed);
        assert_eq!(twin.sip.posture, SipPosture::Unknown);
        assert!(!twin.sip.observed);
        assert_eq!(
            twin.capability(CapabilityId::FullSip).map(|cap| cap.status),
            Some(ProbeState::Unprobed)
        );
        let serialized = serde_json::to_value(&recovered_only).unwrap();
        assert_eq!(serialized["sip_posture"]["source"], "evidence");
        let probe = probe_json(&recovered_only);
        assert_eq!(probe["probed"], false);
        assert_eq!(probe["sip_posture"]["source"], "evidence");
        assert_eq!(probe["modes"][1]["status"], "unprobed");
    }

    #[test]
    fn mode_facts_only_accept_their_declared_observation_sources() {
        let host_full = HostFacts {
            sip_posture: observed(SipPosture::Full),
            ..HostFacts::default()
        };
        for source in [
            ObservationSource::Evidence,
            ObservationSource::Stagefile,
            ObservationSource::HostProbe,
        ] {
            let facts = host_full.clone().with_mode_facts(
                ModeId::Shadow,
                ModeFacts {
                    enabled: Observation::observed(true, source, 1),
                    ..ModeFacts::default()
                },
            );
            let shadow = observe(ModeId::Shadow, &facts);
            assert_eq!(
                shadow.status,
                ProbeState::Unprobed,
                "shadow enabled from {source:?}"
            );
        }
        for source in [ObservationSource::HostConfig, ObservationSource::Operator] {
            let facts = host_full.clone().with_mode_facts(
                ModeId::Shadow,
                ModeFacts {
                    enabled: Observation::observed(true, source, 1),
                    ..ModeFacts::default()
                },
            );
            assert_eq!(
                observe(ModeId::Shadow, &facts).status,
                ProbeState::Available,
                "shadow enabled from {source:?}"
            );
        }

        let mut bare_facts = HostFacts {
            sip_posture: observed(SipPosture::CustomWithoutFs),
            ..HostFacts::default()
        };
        bare_facts.modes.insert(
            ModeId::Bare,
            ModeFacts {
                enabled: Observation::observed(true, ObservationSource::HostConfig, 1),
                consent_valid: Observation::observed(true, ObservationSource::Operator, 1),
                login_safe_validated: Observation::observed(true, ObservationSource::Evidence, 1),
            },
        );
        let bare = observe(ModeId::Bare, &bare_facts);
        assert_eq!(bare.status, ProbeState::Unprobed);
        assert_eq!(
            bare.capability(CapabilityId::BareTrim)
                .map(|cap| cap.status),
            Some(ProbeState::Unprobed)
        );
        bare_facts
            .modes
            .get_mut(&ModeId::Bare)
            .expect("bare facts")
            .login_safe_validated = observed(true);
        let bare = observe(ModeId::Bare, &bare_facts);
        assert_eq!(bare.status, ProbeState::Available);
        assert_eq!(
            bare.capability(CapabilityId::BareTrim)
                .map(|cap| cap.status),
            Some(ProbeState::Available)
        );

        for (enabled_source, consent_source) in [
            (ObservationSource::Evidence, ObservationSource::Operator),
            (ObservationSource::HostConfig, ObservationSource::Stagefile),
            (ObservationSource::Stagefile, ObservationSource::HostConfig),
        ] {
            let mut invalid = bare_facts.clone();
            let mode_facts = invalid.modes.get_mut(&ModeId::Bare).expect("bare facts");
            mode_facts.enabled = Observation::observed(true, enabled_source, 1);
            mode_facts.consent_valid = Observation::observed(true, consent_source, 1);
            assert_eq!(
                observe(ModeId::Bare, &invalid).status,
                ProbeState::Unprobed,
                "enabled={enabled_source:?} consent={consent_source:?}"
            );
        }
    }

    #[test]
    fn negotiation_reports_all_missing_capabilities_without_fallback() {
        let shadow_facts = facts(SipPosture::Full).with_mode_facts(
            ModeId::Shadow,
            ModeFacts {
                enabled: config_observed(true),
                ..ModeFacts::default()
            },
        );
        let shadow = observe(ModeId::Shadow, &shadow_facts);
        let req = RequirementSet::from_caps([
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
        assert!(check
            .missing
            .iter()
            .all(|m| m.reason_code == ErrorCode::CapabilityMissing));

        let twin = observe(ModeId::Twin, &facts(SipPosture::CustomWithoutFs));
        assert!(twin.available);
        assert!(!twin.capability_available(CapabilityId::FullSip));
        assert!(twin.capability_available(CapabilityId::PointerInput));
        let missing_full_sip = negotiate(
            &twin,
            &RequirementSet::from_caps([CapabilityId::FullSip, CapabilityId::Gui]),
        );
        assert!(!missing_full_sip.satisfied);
        assert_eq!(missing_full_sip.missing.len(), 1);
        assert_eq!(
            missing_full_sip.missing[0].capability,
            CapabilityId::FullSip
        );
    }

    #[test]
    fn twin_allowed_on_custom_without_fs_and_bare_requires_exact_posture_consent_validation() {
        let twin = observe(ModeId::Twin, &facts(SipPosture::CustomWithoutFs));
        assert!(twin.available);
        assert_eq!(twin.sip.posture, SipPosture::CustomWithoutFs);
        assert!(twin.sip.satisfied);

        let bare_facts = facts(SipPosture::CustomWithoutFs).with_mode_facts(
            ModeId::Bare,
            ModeFacts {
                enabled: config_observed(true),
                consent_valid: config_observed(true),
                login_safe_validated: observed(true),
            },
        );
        let bare = observe(ModeId::Bare, &bare_facts);
        assert!(bare.available, "{:?}", bare.reason_code);
        assert!(bare.sip.satisfied);
        assert!(bare.capability_available(CapabilityId::BareTrim));

        let wrong_sip = observe(ModeId::Bare, &facts(SipPosture::Full));
        assert!(!wrong_sip.available);
        assert_eq!(
            wrong_sip.reason_code,
            Some(ErrorCode::CapabilitySipPostureMismatch)
        );
        assert_eq!(ErrorCode::CapabilitySipPostureMismatch.exit(), 7);
        assert_eq!(
            ErrorCode::CapabilitySipPostureMismatch.class(),
            ErrorClass::CapabilityFailure
        );

        let no_consent = observe(
            ModeId::Bare,
            &facts(SipPosture::CustomWithoutFs).with_mode_facts(
                ModeId::Bare,
                ModeFacts {
                    enabled: config_observed(true),
                    consent_valid: config_observed(false),
                    login_safe_validated: observed(true),
                },
            ),
        );
        assert!(!no_consent.available);
        assert_eq!(
            no_consent.reason_code,
            Some(ErrorCode::PolicyConsentMissing)
        );

        let unvalidated = observe(
            ModeId::Bare,
            &facts(SipPosture::CustomWithoutFs).with_mode_facts(
                ModeId::Bare,
                ModeFacts {
                    enabled: config_observed(true),
                    consent_valid: config_observed(true),
                    login_safe_validated: observed(false),
                },
            ),
        );
        assert!(!unvalidated.available);
        assert_eq!(
            unvalidated.reason_code,
            Some(ErrorCode::CapabilityModeUnavailable)
        );
    }

    #[test]
    fn shadow_observed_capabilities_require_probe_and_never_touch_console_input() {
        let unprobed = observe(
            ModeId::Shadow,
            &facts(SipPosture::Full).with_mode_facts(
                ModeId::Shadow,
                ModeFacts {
                    enabled: config_observed(true),
                    ..ModeFacts::default()
                },
            ),
        );
        assert!(unprobed.available);
        assert!(unprobed.capability_available(CapabilityId::FullSip));
        assert!(!unprobed.capability_available(CapabilityId::PhysicalPanel));
        assert!(!unprobed.capability_available(CapabilityId::HardwareNotch));
        assert!(!unprobed.capability_available(CapabilityId::RealCursor));
        assert!(!unprobed.capability_available(CapabilityId::NotificationsDismiss));
        assert!(unprobed.capability_available(CapabilityId::Ax));

        let probed_facts = facts(SipPosture::Full).with_mode_facts(
            ModeId::Shadow,
            ModeFacts {
                enabled: config_observed(true),
                ..ModeFacts::default()
            },
        );
        let mut probed_facts = probed_facts;
        probed_facts.physical_panel = observed(PhysicalPanelFacts {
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
        });
        let probed = observe(ModeId::Shadow, &probed_facts);
        assert!(probed.capability_available(CapabilityId::PhysicalPanel));
        assert!(probed.capability_available(CapabilityId::HardwareNotch));
        assert_eq!(probed.display.width_pt, Some(1512));
    }

    #[test]
    fn metadata_schema_serializes_and_contains_no_identifiers() {
        let observation = observe(
            ModeId::Bare,
            &facts(SipPosture::CustomWithoutFs).with_mode_facts(
                ModeId::Bare,
                ModeFacts {
                    enabled: config_observed(true),
                    consent_valid: config_observed(true),
                    login_safe_validated: observed(true),
                },
            ),
        );
        let run = RunContext::new("run-20261220T120000Z-a1b2c3d4", "stage.plan");
        let environment =
            EnvironmentMetadata::for_run(&run.run_id, "fr_FR.UTF-8", "Asia/Jakarta", "FR");
        let meta = BuiltinModeContract::new(ModeId::Bare)
            .metadata(&run, &observation, &environment)
            .expect("metadata");
        let value = serde_json::to_value(&meta).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["mode"], "bare");
        assert_eq!(value["isolation"]["level"], "dedicated_account");
        assert_eq!(value["sip"]["posture"], "custom_without_fs");
        assert_eq!(value["sip"]["required"], SIP_REQUIREMENT_CUSTOM_WITHOUT_FS);
        assert_eq!(value["memory"]["class"], "low");
        assert_eq!(value["memory"]["target_active_mb"], 550);
        assert_eq!(value["display"]["width_pt"], 1800);
        assert_eq!(value["display"]["height_pt"], 1169);
        assert_eq!(value["capabilities"]["physical-panel"]["available"], false);
        assert_eq!(
            value["capabilities"]["physical-panel"]["reason_code"],
            "capability.missing"
        );
        assert_eq!(
            value["environment"]["workspace"],
            "/Users/Shared/stage/runs/run-20261220T120000Z-a1b2c3d4/workspace"
        );
        assert_eq!(value["environment"]["locale"], "fr_FR.UTF-8");
        assert_eq!(value["environment"]["timezone"], "Asia/Jakarta");
        assert_eq!(value["environment"]["keyboard_layout"], "FR");
        let text = serde_json::to_string(&value).unwrap();
        assert!(!text.contains("console-user"));
    }

    #[test]
    fn sip_parser_requires_header_known_keys_and_known_values() {
        assert_eq!(
            parse_sip_status(
                "System Integrity Protection status: enabled.\nFilesystem Protections: enabled.\n"
            ),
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
        for malformed in [
            "",
            "garbage",
            "System Integrity Protection status: enabled.\n",
            "Filesystem Protections: enabled\n",
            "System Integrity Protection status: enabled.\nUnknown Key: enabled\nFilesystem Protections: enabled\n",
            "System Integrity Protection status: maybe\nFilesystem Protections: enabled\n",
            "System Integrity Protection status: enabled\nFilesystem Protections: maybe\n",
            "System Integrity Protection status: enabled\nnot a key value line\n",
            "System Integrity Protection status: enabled\nSystem Integrity Protection status: enabled\nFilesystem Protections: enabled\n",
        ] {
            assert_eq!(parse_sip_status(malformed), SipPosture::Unknown, "{malformed:?}");
        }
    }

    #[test]
    fn validate_plan_rejects_unsupported_requirements_for_the_mode() {
        let contract = BuiltinModeContract::new(ModeId::Twin);
        let ok_plan = ModePlan {
            mode: ModeId::Twin,
            requirements: RequirementSet::from_caps([CapabilityId::PointerInput]),
        };
        assert!(contract.validate_plan(&ok_plan).is_ok());
        let bad_plan = ModePlan {
            mode: ModeId::Twin,
            requirements: RequirementSet::from_caps([
                CapabilityId::PointerInput,
                CapabilityId::PhysicalPanel,
            ]),
        };
        let violations = contract.validate_plan(&bad_plan).unwrap_err();
        assert_eq!(violations[0].code, ErrorCode::CapabilityMissing);
        assert_eq!(violations[0].path, "/requirements");
        assert!(violations[0].message.contains("physical-panel"));
    }

    #[test]
    fn mode_contract_trait_negotiates_and_builds_metadata_without_side_effects() {
        let contract = BuiltinModeContract::new(ModeId::Twin);
        let observation = contract.probe(&facts(SipPosture::Full));
        let check = contract.negotiate(
            &RequirementSet::from_caps([CapabilityId::Gui, CapabilityId::PointerInput]),
            &observation,
        );
        assert!(check.satisfied);
        let plan = ModePlan {
            mode: ModeId::Twin,
            requirements: RequirementSet::from_caps([CapabilityId::Gui]),
        };
        assert!(contract.validate_plan(&plan).is_ok());
        let wrong = ModePlan {
            mode: ModeId::Shadow,
            requirements: RequirementSet::new(),
        };
        assert_eq!(
            contract.validate_plan(&wrong).unwrap_err()[0].code,
            ErrorCode::ConfigModeNotAllowed
        );
    }
}
