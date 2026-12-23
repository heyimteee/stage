use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

use crate::error::{ErrorCode, Phase, Remediation, RemediationStep, RunContext, StageError};
use crate::observe::{Observation, ObservationSource};

const HOST_PROBE_OBSERVATIONS: &[ObservationSource] = &[ObservationSource::HostProbe];
const MODE_CONFIG_OBSERVATIONS: &[ObservationSource] =
    &[ObservationSource::HostConfig, ObservationSource::Operator];
const MODE_VALIDATION_OBSERVATIONS: &[ObservationSource] = &[ObservationSource::HostProbe];

pub use crate::sip::{parse_sip_status, SIP_CHECK_ARGV, SIP_REQUIREMENT_CUSTOM_WITHOUT_FS};

pub const MODE_CONTRACT_VERSION: u32 = 1;
pub const CAPABILITY_CATALOG_VERSION: &str = "1";
pub const METADATA_SCHEMA_VERSION: u32 = 1;
pub const ISOLATION_MODE_CAPABILITIES: &[&str] =
    &["isolated-session", "tcc-isolated", "full-sip", "bare-trim"];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityFidelity {
    Native,
    Emulated,
    None,
}

impl CapabilityFidelity {
    pub fn as_str(self) -> &'static str {
        match self {
            CapabilityFidelity::Native => "native",
            CapabilityFidelity::Emulated => "emulated",
            CapabilityFidelity::None => "none",
        }
    }
}

impl fmt::Display for CapabilityFidelity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CapabilityRequirement {
    pub capability: CapabilityId,
    pub fidelity: Option<CapabilityFidelity>,
}

impl CapabilityRequirement {
    pub fn new(capability: CapabilityId) -> Self {
        Self {
            capability,
            fidelity: None,
        }
    }

    pub fn native(capability: CapabilityId) -> Self {
        Self {
            capability,
            fidelity: Some(CapabilityFidelity::Native),
        }
    }

    pub fn with_fidelity(capability: CapabilityId, fidelity: CapabilityFidelity) -> Self {
        Self {
            capability,
            fidelity: Some(fidelity),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawCapabilityRequirement {
    Id(CapabilityId),
    Detailed(DetailedCapabilityRequirement),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetailedCapabilityRequirement {
    capability: CapabilityId,
    #[serde(default)]
    fidelity: Option<CapabilityFidelity>,
}

impl Serialize for CapabilityRequirement {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.fidelity {
            None => serializer.serialize_str(self.capability.as_str()),
            Some(fidelity) => {
                use serde::ser::SerializeMap;
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("capability", &self.capability)?;
                map.serialize_entry("fidelity", &fidelity)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for CapabilityRequirement {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match RawCapabilityRequirement::deserialize(deserializer)? {
            RawCapabilityRequirement::Id(capability) => Ok(Self::new(capability)),
            RawCapabilityRequirement::Detailed(detailed) => Ok(Self {
                capability: detailed.capability,
                fidelity: detailed.fidelity,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CapabilitySpec {
    pub id: CapabilityId,
    pub id_str: &'static str,
    pub description: &'static str,
}

macro_rules! define_capabilities {
    ($( $variant:ident => { id: $id:literal, description: $description:literal } ),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum CapabilityId { $($variant),* }

        pub const CAPABILITY_SPECS: &[CapabilitySpec] = &[
            $(CapabilitySpec {
                id: CapabilityId::$variant,
                id_str: $id,
                description: $description,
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
        bare_trim_eligible: $bare_trim_eligible:literal,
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
                bare_trim_eligible: $bare_trim_eligible,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresentationKind {
    ConsolePanel,
    VirtualDisplay,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentationDescriptor {
    pub kind: PresentationKind,
    pub display: DisplayDescriptor,
}

impl PresentationDescriptor {
    pub fn new(kind: PresentationKind, display: DisplayDescriptor) -> Self {
        Self { kind, display }
    }

    pub fn console(display: DisplayDescriptor) -> Self {
        Self {
            kind: PresentationKind::ConsolePanel,
            display,
        }
    }

    pub fn virtual_display(display: DisplayDescriptor) -> Self {
        Self {
            kind: PresentationKind::VirtualDisplay,
            display,
        }
    }

    pub fn from_display(display: DisplayDescriptor) -> Self {
        match display.kind {
            DisplayKind::PhysicalPanel => Self::console(display),
            DisplayKind::VirtualDisplay => Self::virtual_display(display),
        }
    }

    pub fn viewer_owned(&self) -> bool {
        self.kind == PresentationKind::VirtualDisplay
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppCooperation {
    #[default]
    NonCooperating,
    InAppAdapter,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeclaredMechanisms {
    pub viewer_hid: bool,
    pub in_app_adapter: bool,
    pub ax_actions: bool,
    pub direct_capture: bool,
    pub viewer_capture: bool,
    pub sampled_capture: bool,
    pub direct_recording: bool,
    pub sampled_recording: bool,
    pub virtual_display: bool,
    pub synthesized_panel_geometry: bool,
    pub synthesized_notch_geometry: bool,
    pub owner_approved_tcc_setup: bool,
    pub helper_tcc_seeding: bool,
    pub login_safe_trim: bool,
    pub test_scoped_notifications: bool,
    pub shared_session_dismiss: bool,
}

impl Default for DeclaredMechanisms {
    fn default() -> Self {
        Self {
            viewer_hid: true,
            in_app_adapter: true,
            ax_actions: true,
            direct_capture: true,
            viewer_capture: true,
            sampled_capture: true,
            direct_recording: true,
            sampled_recording: true,
            virtual_display: true,
            synthesized_panel_geometry: true,
            synthesized_notch_geometry: true,
            owner_approved_tcc_setup: true,
            helper_tcc_seeding: true,
            login_safe_trim: true,
            test_scoped_notifications: true,
            shared_session_dismiss: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TccFacts {
    #[serde(default)]
    pub owner_approved_grants: bool,
    #[serde(default)]
    pub helper_seeding: bool,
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
    pub gui_session: Observation<bool>,
    #[serde(default)]
    pub launch_services: Observation<bool>,
    #[serde(default)]
    pub screenshot_capture: Observation<bool>,
    #[serde(default)]
    pub recording_capture: Observation<bool>,
    #[serde(default)]
    pub accessibility: Observation<bool>,
    #[serde(default)]
    pub pointer_input: Observation<bool>,
    #[serde(default)]
    pub keyboard_input: Observation<bool>,
    #[serde(default)]
    pub text_input: Observation<bool>,
    #[serde(default)]
    pub cursor_readback: Observation<bool>,
    #[serde(default)]
    pub pasteboard: Observation<bool>,
    #[serde(default)]
    pub notifications: Observation<bool>,
    #[serde(default)]
    pub locale_support: Observation<bool>,
    #[serde(default)]
    pub loopback_network: Observation<bool>,
    #[serde(default)]
    pub virtual_display_support: Observation<bool>,
    #[serde(default)]
    pub isolated_account: Observation<bool>,
    #[serde(default)]
    pub tcc: Observation<TccFacts>,
    #[serde(default)]
    pub modes: BTreeMap<ModeId, ModeFacts>,
}

impl HostFacts {
    pub fn unprobed() -> Self {
        Self::default()
    }

    pub fn probed(&self) -> bool {
        self.any_host_observation(HOST_PROBE_OBSERVATIONS)
    }

    fn is_observed_from<T>(fact: &Observation<T>, sources: &[ObservationSource]) -> bool {
        fact.value_from(sources).is_some()
    }

    fn any_host_observation(&self, sources: &[ObservationSource]) -> bool {
        Self::is_observed_from(&self.sip_posture, sources)
            || Self::is_observed_from(&self.physical_panel, sources)
            || Self::is_observed_from(&self.gui_session, sources)
            || Self::is_observed_from(&self.launch_services, sources)
            || Self::is_observed_from(&self.screenshot_capture, sources)
            || Self::is_observed_from(&self.recording_capture, sources)
            || Self::is_observed_from(&self.accessibility, sources)
            || Self::is_observed_from(&self.pointer_input, sources)
            || Self::is_observed_from(&self.keyboard_input, sources)
            || Self::is_observed_from(&self.text_input, sources)
            || Self::is_observed_from(&self.cursor_readback, sources)
            || Self::is_observed_from(&self.pasteboard, sources)
            || Self::is_observed_from(&self.notifications, sources)
            || Self::is_observed_from(&self.locale_support, sources)
            || Self::is_observed_from(&self.loopback_network, sources)
            || Self::is_observed_from(&self.virtual_display_support, sources)
            || Self::is_observed_from(&self.isolated_account, sources)
            || Self::is_observed_from(&self.tcc, sources)
    }

    fn observation_from<T: Clone>(
        fact: &Observation<T>,
        sources: &[ObservationSource],
    ) -> Observation<T> {
        match fact {
            Observation::Observed {
                value,
                source,
                observed_at_unix,
            } if sources.contains(source) => Observation::Observed {
                value: value.clone(),
                source: *source,
                observed_at_unix: *observed_at_unix,
            },
            _ => Observation::Unprobed,
        }
    }

    fn observations_from(&self, sources: &[ObservationSource]) -> Self {
        Self {
            sip_posture: Self::observation_from(&self.sip_posture, sources),
            physical_panel: Self::observation_from(&self.physical_panel, sources),
            gui_session: Self::observation_from(&self.gui_session, sources),
            launch_services: Self::observation_from(&self.launch_services, sources),
            screenshot_capture: Self::observation_from(&self.screenshot_capture, sources),
            recording_capture: Self::observation_from(&self.recording_capture, sources),
            accessibility: Self::observation_from(&self.accessibility, sources),
            pointer_input: Self::observation_from(&self.pointer_input, sources),
            keyboard_input: Self::observation_from(&self.keyboard_input, sources),
            text_input: Self::observation_from(&self.text_input, sources),
            cursor_readback: Self::observation_from(&self.cursor_readback, sources),
            pasteboard: Self::observation_from(&self.pasteboard, sources),
            notifications: Self::observation_from(&self.notifications, sources),
            locale_support: Self::observation_from(&self.locale_support, sources),
            loopback_network: Self::observation_from(&self.loopback_network, sources),
            virtual_display_support: Self::observation_from(&self.virtual_display_support, sources),
            isolated_account: Self::observation_from(&self.isolated_account, sources),
            tcc: Self::observation_from(&self.tcc, sources),
            modes: self.modes.clone(),
        }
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
pub struct IsolationFacts {
    pub dedicated_session: bool,
    pub bare_trim_eligible: bool,
    #[serde(default)]
    pub login_safe_validated: Observation<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityInputs {
    pub host: HostFacts,
    pub presentation: PresentationDescriptor,
    pub mechanisms: DeclaredMechanisms,
    pub app_cooperation: AppCooperation,
    pub isolation: IsolationFacts,
}

pub fn isolation_facts_for(
    mode: ModeId,
    facts: &HostFacts,
    probe_sources: &[ObservationSource],
) -> IsolationFacts {
    let spec = mode.spec();
    let mode_facts = facts.mode_facts(mode);
    let login_safe_validated = match mode_facts.login_safe_validated.value_from(probe_sources) {
        Some(value) => Observation::observed(
            *value,
            mode_facts
                .login_safe_validated
                .source()
                .unwrap_or(ObservationSource::HostProbe),
            mode_facts
                .login_safe_validated
                .observed_at_unix()
                .unwrap_or(0),
        ),
        None => Observation::unprobed(),
    };
    IsolationFacts {
        dedicated_session: spec.isolation == IsolationLevel::DedicatedAccount,
        bare_trim_eligible: spec.bare_trim_eligible,
        login_safe_validated,
    }
}

pub fn resolution_inputs(
    mode: ModeId,
    host: &HostFacts,
    presentation: PresentationDescriptor,
    mechanisms: DeclaredMechanisms,
    app_cooperation: AppCooperation,
) -> CapabilityInputs {
    let mode_facts = host.mode_facts(mode);
    let login_safe_validated = match &mode_facts.login_safe_validated {
        value @ Observation::Observed { .. } => value.clone(),
        Observation::Unprobed => Observation::unprobed(),
    };
    let spec = mode.spec();
    CapabilityInputs {
        host: host.clone(),
        presentation,
        mechanisms,
        app_cooperation,
        isolation: IsolationFacts {
            dedicated_session: spec.isolation == IsolationLevel::DedicatedAccount,
            bare_trim_eligible: spec.bare_trim_eligible,
            login_safe_validated,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityResult {
    pub available: bool,
    pub fidelity: CapabilityFidelity,
    pub mechanism: Option<String>,
    pub observation_source: Option<String>,
    pub reason: Option<String>,
    pub observed: bool,
}

impl CapabilityResult {
    pub fn native(mechanism: &str, observation_source: &str) -> Self {
        Self {
            available: true,
            fidelity: CapabilityFidelity::Native,
            mechanism: Some(mechanism.to_owned()),
            observation_source: Some(observation_source.to_owned()),
            reason: None,
            observed: true,
        }
    }

    pub fn emulated(mechanism: &str, observation_source: &str, reason: &str) -> Self {
        Self {
            available: true,
            fidelity: CapabilityFidelity::Emulated,
            mechanism: Some(mechanism.to_owned()),
            observation_source: Some(observation_source.to_owned()),
            reason: Some(reason.to_owned()),
            observed: true,
        }
    }

    pub fn none(reason: &str, observation_source: &str) -> Self {
        Self {
            available: false,
            fidelity: CapabilityFidelity::None,
            mechanism: None,
            observation_source: Some(observation_source.to_owned()),
            reason: Some(reason.to_owned()),
            observed: true,
        }
    }

    pub fn unprobed(reason: &str) -> Self {
        Self {
            available: false,
            fidelity: CapabilityFidelity::None,
            mechanism: None,
            observation_source: None,
            reason: Some(reason.to_owned()),
            observed: false,
        }
    }

    pub fn is_unprobed(&self) -> bool {
        !self.observed
    }
}

fn source_label(source: ObservationSource) -> String {
    source.as_str().to_owned()
}

fn observed_source<T>(fact: &Observation<T>) -> String {
    fact.source()
        .map(source_label)
        .unwrap_or_else(|| String::from("host_probe"))
}

fn resolve_boolean_fact(
    fact: &Observation<bool>,
    capability: CapabilityId,
    native_mechanism: &str,
    absent_reason: &str,
    unprobed_reason: &str,
) -> CapabilityResult {
    match fact.value() {
        Some(true) => {
            let mechanism = match capability {
                CapabilityId::Gui => String::from("Aqua GUI session"),
                CapabilityId::AppLaunch => String::from("LaunchServices/posix_spawn"),
                CapabilityId::Ax => String::from("AXUIElement query/action/set_value/focus"),
                CapabilityId::Clipboard => String::from("system pasteboard read/write/clear"),
                CapabilityId::Notifications => {
                    String::from("test-scoped notification delivery/observation")
                }
                CapabilityId::Locale => String::from("per-launch locale/timezone/keyboard layout"),
                CapabilityId::NetworkLoopback => {
                    String::from("fixture servers on 127.0.0.1 ephemeral ports")
                }
                _ => native_mechanism.to_owned(),
            };
            CapabilityResult::native(&mechanism, &observed_source(fact))
        }
        Some(false) => CapabilityResult::none(absent_reason, &observed_source(fact)),
        None => CapabilityResult::unprobed(unprobed_reason),
    }
}

fn resolve_input_mechanism(
    fact: &Observation<bool>,
    capability: CapabilityId,
    native_label: &str,
    emulated_label: &str,
    absent_reason: &str,
    unprobed_reason: &str,
    inputs: &CapabilityInputs,
) -> CapabilityResult {
    let Some(available) = fact.value().copied() else {
        return CapabilityResult::unprobed(unprobed_reason);
    };
    let source = observed_source(fact);
    if !available {
        return CapabilityResult::none(absent_reason, &source);
    }
    if inputs.presentation.viewer_owned()
        && inputs.mechanisms.viewer_hid
        && matches!(
            capability,
            CapabilityId::PointerInput
                | CapabilityId::KeyboardInput
                | CapabilityId::InputUnicode
                | CapabilityId::RealCursor
        )
    {
        if capability == CapabilityId::RealCursor {
            return CapabilityResult::native(
                "real HID pointer and cursor readback in a viewer-owned session",
                &source,
            );
        }
        let mechanism = match capability {
            CapabilityId::PointerInput => "viewer HID pointer dispatch",
            CapabilityId::KeyboardInput => "viewer HID keyboard dispatch",
            CapabilityId::InputUnicode => "viewer HID text/IME dispatch",
            _ => native_label,
        };
        return CapabilityResult::native(mechanism, &source);
    }
    if inputs.app_cooperation == AppCooperation::InAppAdapter && inputs.mechanisms.in_app_adapter {
        if capability == CapabilityId::RealCursor {
            return CapabilityResult::emulated(
                "app-local pointer position/hover/readback via in-app adapter",
                "app_adapter",
                "in-app cursor state is app-local and does not move the console cursor",
            );
        }
        let mechanism = match capability {
            CapabilityId::PointerInput => "authenticated in-app adapter pointer dispatch",
            CapabilityId::KeyboardInput => "authenticated in-app adapter keyboard dispatch",
            CapabilityId::InputUnicode => "authenticated in-app adapter text/IME dispatch",
            _ => native_label,
        };
        return CapabilityResult::native(mechanism, "app_adapter");
    }
    if capability == CapabilityId::RealCursor {
        return CapabilityResult::none(
            "non-cooperating app has no non-intrusive cursor readback mechanism",
            &source,
        );
    }
    match inputs.host.accessibility.value() {
        Some(true) if inputs.mechanisms.ax_actions => CapabilityResult::emulated(
            emulated_label,
            &observed_source(&inputs.host.accessibility),
            "app does not honor the in-app adapter contract; Accessibility delivery is emulated",
        ),
        Some(false) => CapabilityResult::none(
            "non-cooperating app has no non-intrusive input mechanism (Accessibility unavailable)",
            &source,
        ),
        Some(true) => {
            CapabilityResult::none("Accessibility delivery mechanism is not declared", &source)
        }
        None => CapabilityResult::unprobed(
            "Accessibility host fact not probed for non-cooperating app fallback",
        ),
    }
}

pub fn resolve_capability(id: CapabilityId, inputs: &CapabilityInputs) -> CapabilityResult {
    let host = &inputs.host;
    match id {
        CapabilityId::Gui => resolve_boolean_fact(
            &host.gui_session,
            id,
            "Aqua GUI session",
            "host has no Aqua GUI session",
            "GUI session host fact not probed",
        ),
        CapabilityId::AppLaunch => resolve_boolean_fact(
            &host.launch_services,
            id,
            "LaunchServices/posix_spawn",
            "host does not support LaunchServices",
            "LaunchServices host fact not probed",
        ),
        CapabilityId::AppForeground => {
            let Some(gui) = host.gui_session.value().copied() else {
                return CapabilityResult::unprobed("GUI session host fact not probed");
            };
            let source = observed_source(&host.gui_session);
            if !gui {
                return CapabilityResult::none("host has no Aqua GUI session", &source);
            }
            if inputs.presentation.viewer_owned() {
                CapabilityResult::native(
                    "real system activation in the app's isolated session",
                    &source,
                )
            } else if inputs.app_cooperation == AppCooperation::InAppAdapter
                && inputs.mechanisms.in_app_adapter
            {
                CapabilityResult::emulated(
                    "in-app active/key state via in-app adapter",
                    "app_adapter",
                    "system activation would take focus from the owner's active app",
                )
            } else {
                CapabilityResult::none(
                    "app does not honor the in-app adapter contract; system activation is not used in a shared session",
                    &source,
                )
            }
        }
        CapabilityId::CaptureScreenshot => match host.screenshot_capture.value().copied() {
            None => CapabilityResult::unprobed("capture support host fact not probed"),
            Some(false) => CapabilityResult::none(
                "host does not support capture",
                &observed_source(&host.screenshot_capture),
            ),
            Some(true) => {
                let source = observed_source(&host.screenshot_capture);
                if inputs.presentation.viewer_owned() && inputs.mechanisms.viewer_capture {
                    CapabilityResult::native(
                        "viewer framebuffer capture of the rendered surface",
                        &source,
                    )
                } else if inputs.mechanisms.direct_capture {
                    CapabilityResult::native("direct window/display capture", &source)
                } else if inputs.mechanisms.sampled_capture {
                    CapabilityResult::emulated(
                        "synthesized/resampled capture",
                        &source,
                        "direct capture mechanism is not declared",
                    )
                } else {
                    CapabilityResult::none("no capture mechanism is declared", &source)
                }
            }
        },
        CapabilityId::CaptureRecording => match host.recording_capture.value().copied() {
            None => CapabilityResult::unprobed("recording support host fact not probed"),
            Some(false) => CapabilityResult::none(
                "host does not support recording",
                &observed_source(&host.recording_capture),
            ),
            Some(true) => {
                let source = observed_source(&host.recording_capture);
                if inputs.mechanisms.direct_recording {
                    CapabilityResult::native("direct screen recording", &source)
                } else if inputs.mechanisms.sampled_recording {
                    CapabilityResult::emulated(
                        "sampled/resampled recording below observed cadence",
                        &source,
                        "direct recording mechanism is not declared",
                    )
                } else {
                    CapabilityResult::none("no recording mechanism is declared", &source)
                }
            }
        },
        CapabilityId::Ax => resolve_boolean_fact(
            &host.accessibility,
            id,
            "AXUIElement query/action/set_value/focus",
            "host AX permission unavailable",
            "Accessibility host fact not probed",
        ),
        CapabilityId::PointerInput => resolve_input_mechanism(
            &host.pointer_input,
            id,
            "viewer HID pointer dispatch",
            "Accessibility action on a non-cooperating app",
            "host pointer input unavailable",
            "pointer input host fact not probed",
            inputs,
        ),
        CapabilityId::KeyboardInput => resolve_input_mechanism(
            &host.keyboard_input,
            id,
            "viewer HID keyboard dispatch",
            "Accessibility action/text set on a non-cooperating app",
            "host keyboard input unavailable",
            "keyboard input host fact not probed",
            inputs,
        ),
        CapabilityId::InputUnicode => resolve_input_mechanism(
            &host.text_input,
            id,
            "viewer HID text/IME dispatch",
            "Accessibility set_value/text action on a non-cooperating app",
            "host text input/IME unavailable",
            "text input host fact not probed",
            inputs,
        ),
        CapabilityId::RealCursor => resolve_input_mechanism(
            &host.cursor_readback,
            id,
            "real HID pointer and cursor readback in a viewer-owned session",
            "app-local pointer position/hover/readback via in-app adapter",
            "host HID cursor readback unavailable",
            "host HID cursor readback fact not probed",
            inputs,
        ),
        CapabilityId::Clipboard => resolve_boolean_fact(
            &host.pasteboard,
            id,
            "system pasteboard read/write/clear",
            "host pasteboard unavailable",
            "pasteboard host fact not probed",
        ),
        CapabilityId::Notifications => resolve_boolean_fact(
            &host.notifications,
            id,
            "test-scoped notification delivery/observation",
            "host notification service unavailable",
            "notification service host fact not probed",
        ),
        CapabilityId::NotificationsDismiss => match host.notifications.value().copied() {
            None => CapabilityResult::unprobed("notification service host fact not probed"),
            Some(false) => CapabilityResult::none(
                "host notification service unavailable",
                &observed_source(&host.notifications),
            ),
            Some(true) => {
                let source = observed_source(&host.notifications);
                if inputs.presentation.viewer_owned() {
                    CapabilityResult::native(
                        "dismiss banners in the test's own isolated session",
                        &source,
                    )
                } else if inputs.mechanisms.shared_session_dismiss
                    && inputs.mechanisms.test_scoped_notifications
                {
                    CapabilityResult::emulated(
                        "dismiss test-created banners in a shared session",
                        "shared_session",
                        "shared session dismisses only test-created banners and never owner banners",
                    )
                } else {
                    CapabilityResult::none(
                        "no dismissable mechanism is declared for the shared session",
                        &source,
                    )
                }
            }
        },
        CapabilityId::Locale => resolve_boolean_fact(
            &host.locale_support,
            id,
            "per-launch locale/timezone/keyboard layout",
            "host locale support unavailable",
            "locale support host fact not probed",
        ),
        CapabilityId::NetworkLoopback => resolve_boolean_fact(
            &host.loopback_network,
            id,
            "fixture servers on 127.0.0.1 ephemeral ports",
            "host loopback network unavailable",
            "loopback network host fact not probed",
        ),
        CapabilityId::ExternalNetwork => CapabilityResult::none(
            "external network is refused by policy in every presentation",
            "policy",
        ),
        CapabilityId::AudioOutput => CapabilityResult::none(
            "no isolated per-session audio route has been observed",
            "host_probe",
        ),
        CapabilityId::IsolatedSession => {
            if !inputs.isolation.dedicated_session {
                CapabilityResult::none(
                    "console session is the owner's shared session and is not isolated",
                    "isolation_descriptor",
                )
            } else {
                match host.isolated_account.value().copied() {
                    None => CapabilityResult::unprobed(
                        "dedicated test account/session provisioning not probed",
                    ),
                    Some(true) => CapabilityResult::native(
                        "dedicated Aqua test account session",
                        &observed_source(&host.isolated_account),
                    ),
                    Some(false) => CapabilityResult::none(
                        "dedicated test account/session is not provisioned",
                        &observed_source(&host.isolated_account),
                    ),
                }
            }
        }
        CapabilityId::TccIsolated => match host.tcc.value() {
            None => CapabilityResult::unprobed("TCC permission state not probed"),
            Some(facts) => {
                let source = observed_source(&host.tcc);
                if inputs.isolation.dedicated_session {
                    if facts.helper_seeding
                        && inputs.mechanisms.helper_tcc_seeding
                        && inputs.mechanisms.owner_approved_tcc_setup
                    {
                        CapabilityResult::native(
                            "helper-seeded TCC grants in an isolated account",
                            &source,
                        )
                    } else {
                        CapabilityResult::none(
                            "owner-approved helper TCC seeding is not available for the isolated account",
                            &source,
                        )
                    }
                } else if facts.owner_approved_grants && inputs.mechanisms.owner_approved_tcc_setup
                {
                    CapabilityResult::native(
                        "owner-approved stage permissions setup grants in the shared session",
                        &source,
                    )
                } else if inputs.app_cooperation == AppCooperation::InAppAdapter
                    && inputs.mechanisms.in_app_adapter
                {
                    CapabilityResult::emulated(
                        "denied/not-determined permission state reported by the in-app adapter",
                        "app_adapter",
                        "shared session cannot seed TCC natively without owner-approved setup; app handling only",
                    )
                } else {
                    CapabilityResult::none(
                        "no owner-approved TCC grants and the app does not honor the in-app adapter contract",
                        &source,
                    )
                }
            }
        },
        CapabilityId::FullSip => match host.sip_posture.value() {
            None => CapabilityResult::unprobed("SIP posture not probed"),
            Some(SipPosture::Unknown) => {
                CapabilityResult::unprobed("SIP posture observed but unknown")
            }
            Some(SipPosture::Full) => CapabilityResult::native(
                "observed SIP posture full",
                &observed_source(&host.sip_posture),
            ),
            Some(other) => CapabilityResult::none(
                &format!("observed SIP posture is {other}"),
                &observed_source(&host.sip_posture),
            ),
        },
        CapabilityId::PhysicalPanel => {
            if inputs.presentation.kind == PresentationKind::VirtualDisplay
                && inputs.mechanisms.virtual_display
            {
                CapabilityResult::emulated(
                    "virtual display matching built-in panel geometry, scale, 120 Hz and notch safe area",
                    "presentation_descriptor",
                    "panel facts delivered by virtual display",
                )
            } else {
                match host.physical_panel.value() {
                    None => CapabilityResult::unprobed("physical panel not probed"),
                    Some(panel) => {
                        let source = observed_source(&host.physical_panel);
                        if panel.physical && panel.builtin {
                            CapabilityResult::native(
                                "read-only probe of the real built-in physical panel",
                                &source,
                            )
                        } else if inputs.mechanisms.synthesized_panel_geometry {
                            CapabilityResult::emulated(
                                "synthesized panel geometry matching built-in size, scale, 120 Hz and notch safe area",
                                "presentation_descriptor",
                                "probe did not observe a built-in physical panel; geometry is synthesized",
                            )
                        } else {
                            CapabilityResult::none(
                                "no built-in physical panel observed and synthesized geometry is not declared",
                                &source,
                            )
                        }
                    }
                }
            }
        }
        CapabilityId::HardwareNotch => {
            if inputs.presentation.kind == PresentationKind::VirtualDisplay
                && inputs.mechanisms.synthesized_notch_geometry
            {
                CapabilityResult::emulated(
                    "virtual display supplies notch safe area matching built-in geometry",
                    "presentation_descriptor",
                    "notch geometry supplied by virtual display",
                )
            } else {
                match host.physical_panel.value() {
                    None => CapabilityResult::unprobed("notch geometry not probed"),
                    Some(panel) => {
                        let source = observed_source(&host.physical_panel);
                        if panel.notch == Some(true) {
                            CapabilityResult::native(
                                "read-only probe of the real hardware notch geometry",
                                &source,
                            )
                        } else if panel.notch == Some(false)
                            && inputs.mechanisms.synthesized_notch_geometry
                        {
                            CapabilityResult::emulated(
                                "synthesized notch safe area geometry",
                                "presentation_descriptor",
                                "host has no hardware notch; synthesized safe area is emulated",
                            )
                        } else {
                            CapabilityResult::unprobed("notch geometry not probed")
                        }
                    }
                }
            }
        }
        CapabilityId::VirtualDisplay => match inputs.presentation.kind {
            PresentationKind::ConsolePanel => CapabilityResult::none(
                "presentation uses the built-in panel without a virtual display",
                "presentation_descriptor",
            ),
            PresentationKind::VirtualDisplay => match host.virtual_display_support.value().copied()
            {
                None => CapabilityResult::unprobed("virtual display support not probed"),
                Some(true) if inputs.mechanisms.virtual_display => CapabilityResult::native(
                    "virtual display created in a session",
                    &observed_source(&host.virtual_display_support),
                ),
                Some(true) => CapabilityResult::none(
                    "virtual display mechanism is not declared",
                    &observed_source(&host.virtual_display_support),
                ),
                Some(false) => CapabilityResult::none(
                    "host does not support virtual displays",
                    &observed_source(&host.virtual_display_support),
                ),
            },
        },
        CapabilityId::BareTrim => {
            if !inputs.isolation.bare_trim_eligible || !inputs.mechanisms.login_safe_trim {
                CapabilityResult::none(
                    "no validated login-safe Bare trim profile is part of this isolation",
                    "isolation_descriptor",
                )
            } else {
                match inputs.isolation.login_safe_validated.value() {
                    None => CapabilityResult::unprobed(
                        "validated login-safe Bare trim profile not observed",
                    ),
                    Some(true) => CapabilityResult::native(
                        "validated login-safe Bare trim profile active",
                        &observed_source(&inputs.isolation.login_safe_validated),
                    ),
                    Some(false) => CapabilityResult::none(
                        "no validated login-safe Bare trim profile is active",
                        &observed_source(&inputs.isolation.login_safe_validated),
                    ),
                }
            }
        }
    }
}

pub fn resolve_capabilities(inputs: &CapabilityInputs) -> BTreeMap<String, CapabilityResult> {
    CapabilityId::ALL
        .iter()
        .map(|id| (id.as_str().to_owned(), resolve_capability(*id, inputs)))
        .collect()
}

define_capabilities!(
    Gui => { id: "gui", description: "Aqua GUI session available" },
    AppLaunch => { id: "app-launch", description: "Launch/attach/terminate/state/events through one driver API" },
    AppForeground => { id: "app-foreground", description: "Foreground activation (native in isolated session, emulated via in-app adapter in shared session)" },
    CaptureScreenshot => { id: "capture-screenshot", description: "Logical-point screenshot capture" },
    CaptureRecording => { id: "capture-recording", description: "Optional screen recording contract" },
    Ax => { id: "ax", description: "Accessibility tree/query/action/set/focus" },
    PointerInput => { id: "pointer-input", description: "Pointer move/click/drag input" },
    KeyboardInput => { id: "keyboard-input", description: "Keyboard key/combo input" },
    InputUnicode => { id: "input-unicode", description: "Non-ASCII text input" },
    RealCursor => { id: "real-cursor", description: "Real HID pointer/readback or app-local in-app cursor state" },
    Clipboard => { id: "clipboard", description: "UTF-8 clipboard read/write/clear" },
    Notifications => { id: "notifications", description: "Test-scoped notification post/observe/clear" },
    NotificationsDismiss => { id: "notifications-dismiss", description: "Dismiss banners in the test's own session or test-created banners in a shared session" },
    Locale => { id: "locale", description: "Per-launch locale/timezone/keyboard layout metadata" },
    NetworkLoopback => { id: "network-loopback", description: "Fixture servers on loopback only" },
    ExternalNetwork => { id: "external-network", description: "Unavailable in every mode in v1" },
    AudioOutput => { id: "audio-output", description: "Unavailable in every mode until isolated routing exists" },
    IsolatedSession => { id: "isolated-session", description: "Separate dedicated test account/session" },
    TccIsolated => { id: "tcc-isolated", description: "TCC permission seeding or in-app adapter permission state" },
    FullSip => { id: "full-sip", description: "Observed host SIP posture is full" },
    PhysicalPanel => { id: "physical-panel", description: "Observed built-in physical panel or emulated panel geometry" },
    HardwareNotch => { id: "hardware-notch", description: "Observed hardware notch geometry or emulated notch safe area" },
    VirtualDisplay => { id: "virtual-display", description: "Canonical virtual display" },
    BareTrim => { id: "bare-trim", description: "Validated login-safe Bare trim profile active" },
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
}

pub fn capability_catalog() -> Vec<CapabilityCatalogEntry> {
    CAPABILITY_SPECS
        .iter()
        .map(|spec| CapabilityCatalogEntry {
            id: spec.id,
            description: spec.description.to_owned(),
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
    pub bare_trim_eligible: bool,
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
        bare_trim_eligible: false,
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
        bare_trim_eligible: false,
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
        bare_trim_eligible: true,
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
}

pub fn descriptor(mode: ModeId) -> ModeDescriptor {
    let spec = mode.spec();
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
    pub capabilities: BTreeMap<String, CapabilityResult>,
    pub warnings: Vec<String>,
}

impl ModeObservation {
    pub fn capability(&self, id: CapabilityId) -> Option<&CapabilityResult> {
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

    pub fn capability_results(&self) -> BTreeMap<String, CapabilityResult> {
        self.capabilities.clone()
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
    facts.any_host_observation(sources)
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

pub fn observe_with_sources(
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
    let filtered = facts.observations_from(probe_sources);
    let mut display = spec.display;
    if spec.display.kind == DisplayKind::PhysicalPanel {
        if let Some(panel) = filtered.physical_panel.value() {
            if let Some(observed_display) = &panel.display {
                display = *observed_display;
            }
        }
    }
    let presentation = PresentationDescriptor::from_display(display);
    let inputs = CapabilityInputs {
        host: filtered.clone(),
        presentation,
        mechanisms: DeclaredMechanisms::default(),
        app_cooperation: AppCooperation::default(),
        isolation: isolation_facts_for(mode, facts, probe_sources),
    };
    let capabilities = resolve_capabilities(&inputs);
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
    pub capabilities: BTreeMap<String, CapabilityResult>,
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
            let capabilities = observation.capability_results();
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModeMetadata {
    pub schema_version: u32,
    pub mode: ModeId,
    pub run_id: String,
    pub isolation: IsolationMetadata,
    pub sip: SipObservation,
    pub memory: MemoryMetadata,
    pub display: DisplayDescriptor,
    pub capabilities: BTreeMap<String, CapabilityResult>,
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
        capabilities: observation.capability_results(),
        environment: environment.clone(),
        warnings: observation.warnings.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RequirementSet {
    #[serde(default)]
    pub requirements: BTreeMap<CapabilityId, Option<CapabilityFidelity>>,
}

impl RequirementSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_caps<I: IntoIterator<Item = CapabilityId>>(items: I) -> Self {
        let mut set = Self::default();
        for item in items {
            set.insert(item);
        }
        set
    }

    pub fn from_requirements<I: IntoIterator<Item = CapabilityRequirement>>(items: I) -> Self {
        let mut set = Self::default();
        for requirement in items {
            set.insert_requirement(requirement);
        }
        set
    }

    pub fn insert(&mut self, id: CapabilityId) {
        self.requirements.entry(id).or_insert(None);
    }

    pub fn insert_requirement(&mut self, requirement: CapabilityRequirement) {
        let entry = self
            .requirements
            .entry(requirement.capability)
            .or_insert(None);
        if matches!(requirement.fidelity, Some(CapabilityFidelity::Native)) {
            *entry = Some(CapabilityFidelity::Native);
        }
    }

    pub fn extend_requirements<I: IntoIterator<Item = CapabilityRequirement>>(&mut self, items: I) {
        for requirement in items {
            self.insert_requirement(requirement);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.requirements.is_empty()
    }

    pub fn required_fidelity(&self, capability: CapabilityId) -> Option<CapabilityFidelity> {
        self.requirements.get(&capability).copied().flatten()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingCapability {
    pub capability: CapabilityId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_fidelity: Option<CapabilityFidelity>,
    pub observed_fidelity: CapabilityFidelity,
    #[serde(default)]
    pub mechanism: Option<String>,
    #[serde(default)]
    pub observation_source: Option<String>,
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

fn capability_remediation(id: CapabilityId) -> String {
    format!("Resolve the unavailable `{id}` capability on the host/app or remove it from requires.")
}

fn native_fidelity_remediation(id: CapabilityId) -> String {
    format!(
        "Drop `fidelity: native` to accept emulated delivery for `{id}`, or run where `{id}` delivers native fidelity."
    )
}

fn missing_from_result(
    capability: CapabilityId,
    required_fidelity: Option<CapabilityFidelity>,
    result: &CapabilityResult,
    reason_code: ErrorCode,
    reason: String,
    remediation: String,
) -> MissingCapability {
    MissingCapability {
        capability,
        required_fidelity,
        observed_fidelity: result.fidelity,
        mechanism: result.mechanism.clone(),
        observation_source: result.observation_source.clone(),
        reason,
        reason_code,
        remediation,
    }
}

pub fn negotiate(observation: &ModeObservation, requirements: &RequirementSet) -> RequirementCheck {
    let mut missing = Vec::new();
    let mut unprobed = Vec::new();
    for (capability, required_fidelity) in &requirements.requirements {
        let capability = *capability;
        let required_fidelity = *required_fidelity;
        let Some(result) = observation.capability(capability) else {
            missing.push(MissingCapability {
                capability,
                required_fidelity,
                observed_fidelity: CapabilityFidelity::None,
                mechanism: None,
                observation_source: None,
                reason: format!("{capability} unavailable"),
                reason_code: ErrorCode::CapabilityMissing,
                remediation: capability_remediation(capability),
            });
            continue;
        };
        if result.is_unprobed() {
            let reason = result
                .reason
                .clone()
                .unwrap_or_else(|| format!("{capability} host fact not probed"));
            unprobed.push(missing_from_result(
                capability,
                required_fidelity,
                result,
                ErrorCode::CapabilityModeUnavailable,
                reason,
                capability_remediation(capability),
            ));
            continue;
        }
        if !result.available {
            let reason = result
                .reason
                .clone()
                .unwrap_or_else(|| format!("{capability} is unavailable"));
            missing.push(missing_from_result(
                capability,
                required_fidelity,
                result,
                ErrorCode::CapabilityMissing,
                reason,
                capability_remediation(capability),
            ));
            continue;
        }
        if matches!(required_fidelity, Some(CapabilityFidelity::Native))
            && result.fidelity != CapabilityFidelity::Native
        {
            let mechanism = result.mechanism.as_deref().unwrap_or("unknown mechanism");
            let detail = result
                .reason
                .as_deref()
                .map(|reason| format!(": {reason}"))
                .unwrap_or_default();
            let reason = format!(
                "requires native fidelity but only {} fidelity delivery is available via {mechanism}{detail}",
                result.fidelity
            );
            missing.push(missing_from_result(
                capability,
                required_fidelity,
                result,
                ErrorCode::CapabilityMissing,
                reason,
                native_fidelity_remediation(capability),
            ));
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
                "capabilities": obs.capability_results(),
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
        Observation::observed(value, ObservationSource::HostProbe, 1_700_000_000)
    }

    fn config_observed<T>(value: T) -> Observation<T> {
        Observation::observed(value, ObservationSource::HostConfig, 1_700_000_000)
    }

    fn host_facts(sip: SipPosture) -> HostFacts {
        HostFacts {
            sip_posture: observed(sip),
            gui_session: observed(true),
            launch_services: observed(true),
            screenshot_capture: observed(true),
            recording_capture: observed(true),
            accessibility: observed(true),
            pointer_input: observed(true),
            keyboard_input: observed(true),
            text_input: observed(true),
            cursor_readback: observed(true),
            pasteboard: observed(true),
            notifications: observed(true),
            locale_support: observed(true),
            loopback_network: observed(true),
            virtual_display_support: observed(true),
            isolated_account: observed(true),
            tcc: observed(TccFacts {
                owner_approved_grants: true,
                helper_seeding: true,
            }),
            ..HostFacts::default()
        }
    }

    fn facts(sip: SipPosture) -> HostFacts {
        HostFacts {
            sip_posture: observed(sip),
            ..HostFacts::default()
        }
    }

    fn shadow_facts(sip: SipPosture) -> HostFacts {
        facts(sip).with_mode_facts(
            ModeId::Shadow,
            ModeFacts {
                enabled: config_observed(true),
                ..ModeFacts::default()
            },
        )
    }

    fn bare_facts(sip: SipPosture) -> HostFacts {
        facts(sip).with_mode_facts(
            ModeId::Bare,
            ModeFacts {
                enabled: config_observed(true),
                consent_valid: config_observed(true),
                login_safe_validated: observed(true),
            },
        )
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
            let entry = catalog
                .iter()
                .find(|entry| entry.id == *id)
                .expect("catalog entry");
            assert!(!entry.description.is_empty());
        }
        assert!("input-targeted".parse::<CapabilityId>().is_err());
        assert_eq!(CapabilityId::ALL.len(), CAPABILITY_SPECS.len());
        assert_eq!(CAPABILITY_CATALOG_VERSION, "1");
    }

    #[test]
    fn capability_catalog_definition_has_no_mode_list() {
        let source = include_str!("mode.rs");
        let start = source
            .find("define_capabilities!(")
            .expect("macro invocation");
        let end = start + source[start..].find("\n);").expect("macro terminator");
        let definition = &source[start..end];
        assert!(!definition.contains("modes"));
        assert!(!definition.contains("ModeId"));
        let catalog = capability_catalog();
        let value = serde_json::to_value(&catalog).unwrap();
        for entry in value.as_array().expect("catalog array") {
            assert!(entry.get("available_in").is_none());
            assert!(entry.get("modes").is_none());
        }
    }

    #[test]
    fn capability_results_do_not_depend_on_mode_except_isolation_and_sip_facts() {
        let host = host_facts(SipPosture::CustomWithoutFs).with_mode_facts(
            ModeId::Bare,
            ModeFacts {
                login_safe_validated: observed(true),
                ..ModeFacts::default()
            },
        );
        let presentation =
            PresentationDescriptor::virtual_display(DisplayDescriptor::virtual_canonical());
        let mechanisms = DeclaredMechanisms::default();
        let baseline_mode = ModeId::Twin;
        let baseline = resolve_capabilities(&resolution_inputs(
            baseline_mode,
            &host,
            presentation.clone(),
            mechanisms.clone(),
            AppCooperation::InAppAdapter,
        ));
        for mode in ModeId::ALL {
            let resolved = resolve_capabilities(&resolution_inputs(
                *mode,
                &host,
                presentation.clone(),
                mechanisms.clone(),
                AppCooperation::InAppAdapter,
            ));
            for id in CapabilityId::ALL {
                let key = id.as_str();
                if ISOLATION_MODE_CAPABILITIES.contains(&key) {
                    continue;
                }
                assert_eq!(
                    resolved.get(key),
                    baseline.get(key),
                    "capability {key} changed between {baseline_mode} and {mode}"
                );
            }
            assert_eq!(
                resolved["full-sip"], baseline["full-sip"],
                "full-sip must follow observed host SIP posture only"
            );
        }
        let shadow = resolve_capabilities(&resolution_inputs(
            ModeId::Shadow,
            &host,
            presentation.clone(),
            mechanisms.clone(),
            AppCooperation::InAppAdapter,
        ));
        let twin = resolve_capabilities(&resolution_inputs(
            ModeId::Twin,
            &host,
            presentation.clone(),
            mechanisms.clone(),
            AppCooperation::InAppAdapter,
        ));
        let bare = resolve_capabilities(&resolution_inputs(
            ModeId::Bare,
            &host,
            presentation,
            mechanisms,
            AppCooperation::InAppAdapter,
        ));
        assert_eq!(
            shadow["isolated-session"].fidelity,
            CapabilityFidelity::None
        );
        assert_eq!(
            twin["isolated-session"].fidelity,
            CapabilityFidelity::Native
        );
        assert_eq!(twin["tcc-isolated"].fidelity, CapabilityFidelity::Native);
        assert_eq!(shadow["tcc-isolated"].fidelity, CapabilityFidelity::Native);
        assert!(bare["bare-trim"].available);
        assert!(!twin["bare-trim"].available);
        assert!(!shadow["bare-trim"].available);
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
        assert_eq!(shadow.opt_in, OptInPolicy::ShadowConfigAndConsent);
        assert_eq!(shadow.display.kind, DisplayKind::PhysicalPanel);
        for mode in [ModeId::Twin, ModeId::Bare] {
            let d = descriptor(mode);
            assert_eq!(d.isolation, IsolationLevel::DedicatedAccount);
            assert_eq!(d.display, DisplayDescriptor::virtual_canonical());
            assert_eq!(d.display.resolution().as_deref(), Some("1800x1169@2x@120"));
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
    }

    #[test]
    fn modes_report_preserves_unprobed_facts_and_mode_independent_capabilities() {
        let unprobed = modes_report(&HostFacts::unprobed());
        assert_eq!(unprobed.schema_version, 1);
        assert_eq!(unprobed.capabilities.len(), 24);
        assert_eq!(unprobed.modes.len(), 3);
        assert!(!unprobed.probed);
        for entry in &unprobed.modes {
            assert_eq!(entry.status, ProbeState::Unprobed);
            assert!(!entry.available);
            assert_eq!(entry.reason_code, None);
            let value = serde_json::to_value(&entry.capabilities).unwrap();
            for result in value.as_object().expect("capabilities object").values() {
                for key in [
                    "available",
                    "fidelity",
                    "mechanism",
                    "observation_source",
                    "reason",
                    "observed",
                ] {
                    assert!(result.get(key).is_some(), "missing {key}: {result}");
                }
            }
            let value = serde_json::to_value(&entry.capabilities).unwrap();
            assert_eq!(value["gui"]["observed"], false);
            assert_eq!(value["gui"]["fidelity"], "none");
            assert_eq!(value["external-network"]["observed"], true);
            assert_eq!(value["external-network"]["fidelity"], "none");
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
        assert!(!twin.capabilities["full-sip"].observed);
        assert!(!twin.capabilities["external-network"].available);
        assert_eq!(
            twin.capabilities["external-network"].fidelity,
            CapabilityFidelity::None
        );
        assert!(twin.capabilities["physical-panel"].available);
        assert_eq!(
            twin.capabilities["physical-panel"].fidelity,
            CapabilityFidelity::Emulated
        );
        let shadow = unprobed
            .modes
            .iter()
            .find(|m| m.id == ModeId::Shadow)
            .unwrap();
        assert!(!shadow.capabilities["physical-panel"].observed);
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
            value["modes"][0]["capabilities"]["external-network"]["fidelity"],
            "none"
        );
        assert!(value["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == "bare-trim"));
    }

    #[test]
    fn resolution_rules_cover_fidelity_mechanisms_and_context() {
        let host = host_facts(SipPosture::CustomWithoutFs);
        let mechanisms = DeclaredMechanisms::default();
        let shadow_inputs = resolution_inputs(
            ModeId::Shadow,
            &host,
            PresentationDescriptor::console(DisplayDescriptor::physical_unprobed()),
            mechanisms.clone(),
            AppCooperation::InAppAdapter,
        );
        let shadow = resolve_capabilities(&shadow_inputs);
        assert_eq!(shadow["pointer-input"].fidelity, CapabilityFidelity::Native);
        assert_eq!(
            shadow["pointer-input"].mechanism.as_deref(),
            Some("authenticated in-app adapter pointer dispatch")
        );
        assert_eq!(
            shadow["app-foreground"].fidelity,
            CapabilityFidelity::Emulated
        );
        assert_eq!(shadow["real-cursor"].fidelity, CapabilityFidelity::Emulated);
        assert_eq!(
            shadow["isolated-session"].fidelity,
            CapabilityFidelity::None
        );
        assert_eq!(
            shadow["notifications-dismiss"].fidelity,
            CapabilityFidelity::Emulated
        );
        assert_eq!(shadow["tcc-isolated"].fidelity, CapabilityFidelity::Native);
        assert!(!shadow["physical-panel"].observed);

        let non_cooperating = resolution_inputs(
            ModeId::Shadow,
            &host,
            PresentationDescriptor::console(DisplayDescriptor::physical_unprobed()),
            mechanisms.clone(),
            AppCooperation::NonCooperating,
        );
        let nc = resolve_capabilities(&non_cooperating);
        assert_eq!(nc["pointer-input"].fidelity, CapabilityFidelity::Emulated);
        assert_eq!(
            nc["pointer-input"].mechanism.as_deref(),
            Some("Accessibility action on a non-cooperating app")
        );
        assert!(!nc["app-foreground"].available);
        assert!(!nc["real-cursor"].available);
        assert_eq!(nc["tcc-isolated"].fidelity, CapabilityFidelity::Native);

        let mut no_ax = host.clone();
        no_ax.accessibility = observed(false);
        let nc_no_ax = resolve_capabilities(&resolution_inputs(
            ModeId::Shadow,
            &no_ax,
            PresentationDescriptor::console(DisplayDescriptor::physical_unprobed()),
            mechanisms.clone(),
            AppCooperation::NonCooperating,
        ));
        assert_eq!(nc_no_ax["pointer-input"].fidelity, CapabilityFidelity::None);
        assert!(!nc_no_ax["pointer-input"].available);

        let twin_inputs = resolution_inputs(
            ModeId::Twin,
            &host,
            PresentationDescriptor::virtual_display(DisplayDescriptor::virtual_canonical()),
            mechanisms,
            AppCooperation::NonCooperating,
        );
        let twin = resolve_capabilities(&twin_inputs);
        assert_eq!(twin["pointer-input"].fidelity, CapabilityFidelity::Native);
        assert_eq!(twin["real-cursor"].fidelity, CapabilityFidelity::Native);
        assert_eq!(
            twin["physical-panel"].fidelity,
            CapabilityFidelity::Emulated
        );
        assert_eq!(
            twin["hardware-notch"].fidelity,
            CapabilityFidelity::Emulated
        );
        assert_eq!(
            twin["isolated-session"].fidelity,
            CapabilityFidelity::Native
        );
        assert_eq!(twin["tcc-isolated"].fidelity, CapabilityFidelity::Native);
        assert_eq!(twin["bare-trim"].fidelity, CapabilityFidelity::None);
    }

    #[test]
    fn panel_and_notch_fidelity_follow_observed_host_facts() {
        let mut host = host_facts(SipPosture::Full);
        host.physical_panel = observed(PhysicalPanelFacts {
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
        let shadow = observe(ModeId::Shadow, &shadow_facts_for_panel(&host));
        assert_eq!(
            shadow.capabilities["physical-panel"].fidelity,
            CapabilityFidelity::Native
        );
        assert_eq!(
            shadow.capabilities["hardware-notch"].fidelity,
            CapabilityFidelity::Native
        );
        assert_eq!(shadow.display.width_pt, Some(1512));

        host.physical_panel = observed(PhysicalPanelFacts {
            physical: true,
            builtin: true,
            notch: Some(false),
            display: None,
        });
        let shadow = observe(ModeId::Shadow, &shadow_facts_for_panel(&host));
        assert_eq!(
            shadow.capabilities["hardware-notch"].fidelity,
            CapabilityFidelity::Emulated
        );
        assert_eq!(
            shadow.capabilities["physical-panel"].fidelity,
            CapabilityFidelity::Native
        );

        host.physical_panel = observed(PhysicalPanelFacts {
            physical: false,
            builtin: false,
            notch: Some(false),
            display: None,
        });
        let shadow = observe(ModeId::Shadow, &shadow_facts_for_panel(&host));
        assert_eq!(
            shadow.capabilities["physical-panel"].fidelity,
            CapabilityFidelity::Emulated
        );
        assert!(shadow.capabilities["physical-panel"].available);
        let twin = observe(ModeId::Twin, &host);
        assert_eq!(
            twin.capabilities["physical-panel"].fidelity,
            CapabilityFidelity::Emulated
        );
    }

    fn shadow_facts_for_panel(host: &HostFacts) -> HostFacts {
        let mut facts = host.clone();
        facts.modes.insert(
            ModeId::Shadow,
            ModeFacts {
                enabled: config_observed(true),
                ..ModeFacts::default()
            },
        );
        facts
    }

    #[test]
    fn negotiation_reports_missing_with_fidelity_and_keeps_unprobed_honest() {
        let unprobed = observe(ModeId::Shadow, &HostFacts::unprobed());
        assert_eq!(unprobed.status, ProbeState::Unprobed);
        let check = negotiate(
            &unprobed,
            &RequirementSet::from_caps([
                CapabilityId::PointerInput,
                CapabilityId::FullSip,
                CapabilityId::PhysicalPanel,
                CapabilityId::ExternalNetwork,
            ]),
        );
        assert!(!check.satisfied);
        let missing: Vec<CapabilityId> = check.missing.iter().map(|m| m.capability).collect();
        assert_eq!(missing, vec![CapabilityId::ExternalNetwork]);
        let unprobed_caps: Vec<CapabilityId> =
            check.unprobed.iter().map(|m| m.capability).collect();
        assert!(unprobed_caps.contains(&CapabilityId::PointerInput));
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
        assert_eq!(check.missing[0].observed_fidelity, CapabilityFidelity::None);

        let twin = observe(ModeId::Twin, &facts(SipPosture::CustomWithoutFs));
        let panel = negotiate(
            &twin,
            &RequirementSet::from_caps([CapabilityId::PhysicalPanel]),
        );
        assert!(panel.satisfied);
        assert_eq!(
            twin.capabilities["physical-panel"].fidelity,
            CapabilityFidelity::Emulated
        );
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
            twin.capability(CapabilityId::FullSip)
                .map(|cap| cap.observed),
            Some(false)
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

        let mut bare = HostFacts {
            sip_posture: observed(SipPosture::CustomWithoutFs),
            ..HostFacts::default()
        };
        bare.modes.insert(
            ModeId::Bare,
            ModeFacts {
                enabled: Observation::observed(true, ObservationSource::HostConfig, 1),
                consent_valid: Observation::observed(true, ObservationSource::Operator, 1),
                login_safe_validated: Observation::observed(true, ObservationSource::Evidence, 1),
            },
        );
        let observed_bare = observe(ModeId::Bare, &bare);
        assert_eq!(observed_bare.status, ProbeState::Unprobed);
        assert_eq!(
            observed_bare
                .capability(CapabilityId::BareTrim)
                .map(|cap| cap.observed),
            Some(false)
        );
        bare.modes
            .get_mut(&ModeId::Bare)
            .expect("bare facts")
            .login_safe_validated = observed(true);
        let observed_bare = observe(ModeId::Bare, &bare);
        assert_eq!(observed_bare.status, ProbeState::Available);
        assert_eq!(
            observed_bare
                .capability(CapabilityId::BareTrim)
                .map(|cap| cap.fidelity),
            Some(CapabilityFidelity::Native)
        );

        for (enabled_source, consent_source) in [
            (ObservationSource::Evidence, ObservationSource::Operator),
            (ObservationSource::HostConfig, ObservationSource::Stagefile),
            (ObservationSource::Stagefile, ObservationSource::HostConfig),
        ] {
            let mut invalid = bare.clone();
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
        let shadow = observe(ModeId::Shadow, &shadow_facts(SipPosture::Full));
        let req = RequirementSet::from_caps([
            CapabilityId::Gui,
            CapabilityId::PointerInput,
            CapabilityId::KeyboardInput,
            CapabilityId::ExternalNetwork,
        ]);
        let check = negotiate(&shadow, &req);
        assert!(!check.satisfied);
        let missing: Vec<CapabilityId> = check.missing.iter().map(|m| m.capability).collect();
        assert!(missing.contains(&CapabilityId::ExternalNetwork));
        assert!(!missing.contains(&CapabilityId::Gui));
        assert!(check
            .unprobed
            .iter()
            .any(|m| m.capability == CapabilityId::PointerInput));
        assert!(check.missing.iter().all(|m| !m.remediation.is_empty()));

        let twin = observe(ModeId::Twin, &facts(SipPosture::CustomWithoutFs));
        assert!(twin.available);
        assert!(!twin.capability_available(CapabilityId::FullSip));
        assert!(!twin.capability_available(CapabilityId::PointerInput));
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

        let bare = observe(ModeId::Bare, &bare_facts(SipPosture::CustomWithoutFs));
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
    fn metadata_schema_serializes_and_contains_no_identifiers() {
        let observation = observe(ModeId::Bare, &bare_facts(SipPosture::CustomWithoutFs));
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
        assert_eq!(
            value["capabilities"]["physical-panel"]["fidelity"],
            "emulated"
        );
        assert_eq!(value["capabilities"]["bare-trim"]["fidelity"], "native");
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
    fn validate_plan_checks_mode_without_gating_capabilities() {
        let contract = BuiltinModeContract::new(ModeId::Twin);
        let ok_plan = ModePlan {
            mode: ModeId::Twin,
            requirements: RequirementSet::from_caps([
                CapabilityId::PointerInput,
                CapabilityId::PhysicalPanel,
                CapabilityId::BareTrim,
            ]),
        };
        assert!(contract.validate_plan(&ok_plan).is_ok());
        let wrong_plan = ModePlan {
            mode: ModeId::Shadow,
            requirements: RequirementSet::new(),
        };
        let violations = contract.validate_plan(&wrong_plan).unwrap_err();
        assert_eq!(violations[0].code, ErrorCode::ConfigModeNotAllowed);
        assert_eq!(violations[0].path, "/modes");
    }

    #[test]
    fn native_fidelity_requirement_never_passes_on_emulated_delivery() {
        let twin = observe(ModeId::Twin, &facts(SipPosture::CustomWithoutFs));
        let default_check = negotiate(
            &twin,
            &RequirementSet::from_caps([CapabilityId::PhysicalPanel]),
        );
        assert!(default_check.satisfied);
        let native_check = negotiate(
            &twin,
            &RequirementSet::from_requirements([CapabilityRequirement::native(
                CapabilityId::PhysicalPanel,
            )]),
        );
        assert!(!native_check.satisfied);
        assert!(native_check.unprobed.is_empty());
        let missing = &native_check.missing[0];
        assert_eq!(missing.capability, CapabilityId::PhysicalPanel);
        assert_eq!(missing.required_fidelity, Some(CapabilityFidelity::Native));
        assert_eq!(missing.observed_fidelity, CapabilityFidelity::Emulated);
        assert_eq!(
            missing.mechanism.as_deref(),
            Some("virtual display matching built-in panel geometry, scale, 120 Hz and notch safe area")
        );
        assert_eq!(
            missing.observation_source.as_deref(),
            Some("presentation_descriptor")
        );
        assert!(missing.reason.contains("native fidelity"));
        assert!(!missing.remediation.is_empty());

        let mut native_host = host_facts(SipPosture::Full);
        native_host.physical_panel = observed(PhysicalPanelFacts {
            physical: true,
            builtin: true,
            notch: Some(true),
            display: None,
        });
        let shadow = observe(ModeId::Shadow, &native_host);
        let native_ok = negotiate(
            &shadow,
            &RequirementSet::from_requirements([CapabilityRequirement::native(
                CapabilityId::PhysicalPanel,
            )]),
        );
        assert!(native_ok.satisfied, "{:?}", native_ok.missing);
    }

    #[test]
    fn mode_contract_trait_negotiates_and_builds_metadata_without_side_effects() {
        let contract = BuiltinModeContract::new(ModeId::Twin);
        let observation = contract.probe(&host_facts(SipPosture::Full));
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
    }
}
