use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

use crate::error::{ErrorCode, Phase, Remediation, RemediationStep, RunContext, StageError};
use crate::observe::{Observation, ObservationSource};

pub use crate::observe::{
    ObservationPolicy, REAL_OBSERVATION_SOURCES, SIMULATED_OBSERVATION_SOURCES,
};

/// Remediation for a host whose SIP posture does not match what a mode requires: check, a
/// human step from macOS Recovery, and a re-verify. Shared by mode availability and doctor so
/// every `capability.sip_posture_mismatch` error carries the same steps.
pub fn sip_posture_mismatch_remediation(command: &str) -> Remediation {
    Remediation::for_code(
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
        RemediationStep::stage_command("retry", &["stage", "modes", "--json"]).with_after("sip"),
    )
    .do_not("change SIP from Stage code or automation")
    .do_not("substitute another mode silently")
}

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
    fidelity: Option<CapabilityFidelity>,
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

    pub fn fidelity(&self) -> Option<CapabilityFidelity> {
        self.fidelity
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
            RawCapabilityRequirement::Detailed(detailed) => {
                if let Some(fidelity) = detailed.fidelity {
                    if fidelity != CapabilityFidelity::Native {
                        return Err(D::Error::custom(
                            "capability requirement fidelity must be native",
                        ));
                    }
                }
                Ok(Self {
                    capability: detailed.capability,
                    fidelity: detailed.fidelity,
                })
            }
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
    Unknown,
    NonCooperating,
    InAppAdapter,
}

impl AppCooperation {
    pub fn is_unknown(&self) -> bool {
        matches!(self, AppCooperation::Unknown)
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "in_app_adapter" | "in_app" | "cooperating" => Some(AppCooperation::InAppAdapter),
            "non_cooperating" | "noncooperating" | "none" => Some(AppCooperation::NonCooperating),
            "unknown" => Some(AppCooperation::Unknown),
            _ => None,
        }
    }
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
    pub external_network: Observation<bool>,
    #[serde(default)]
    pub audio_output: Observation<bool>,
    #[serde(default)]
    pub tcc: Observation<TccFacts>,
    #[serde(default)]
    pub adapter_handshake: Observation<bool>,
    #[serde(default)]
    pub modes: BTreeMap<ModeId, ModeFacts>,
}

impl HostFacts {
    pub fn unprobed() -> Self {
        Self::default()
    }

    pub fn probed(&self, policy: ObservationPolicy) -> bool {
        self.any_host_observation(policy)
    }

    fn is_observed_from<T>(fact: &Observation<T>, policy: ObservationPolicy) -> bool {
        fact.value_from(policy).is_some()
    }

    fn any_host_observation(&self, policy: ObservationPolicy) -> bool {
        Self::is_observed_from(&self.sip_posture, policy)
            || Self::is_observed_from(&self.physical_panel, policy)
            || Self::is_observed_from(&self.gui_session, policy)
            || Self::is_observed_from(&self.launch_services, policy)
            || Self::is_observed_from(&self.screenshot_capture, policy)
            || Self::is_observed_from(&self.recording_capture, policy)
            || Self::is_observed_from(&self.accessibility, policy)
            || Self::is_observed_from(&self.pointer_input, policy)
            || Self::is_observed_from(&self.keyboard_input, policy)
            || Self::is_observed_from(&self.text_input, policy)
            || Self::is_observed_from(&self.cursor_readback, policy)
            || Self::is_observed_from(&self.pasteboard, policy)
            || Self::is_observed_from(&self.notifications, policy)
            || Self::is_observed_from(&self.locale_support, policy)
            || Self::is_observed_from(&self.loopback_network, policy)
            || Self::is_observed_from(&self.virtual_display_support, policy)
            || Self::is_observed_from(&self.isolated_account, policy)
            || Self::is_observed_from(&self.external_network, policy)
            || Self::is_observed_from(&self.audio_output, policy)
            || Self::is_observed_from(&self.tcc, policy)
            || Self::is_observed_from(&self.adapter_handshake, policy)
    }

    fn observation_from<T: Clone>(
        fact: &Observation<T>,
        policy: ObservationPolicy,
    ) -> Observation<T> {
        match fact {
            Observation::Observed {
                value,
                source,
                observed_at_unix,
            } if policy.accepts(*source) => Observation::Observed {
                value: value.clone(),
                source: *source,
                observed_at_unix: *observed_at_unix,
            },
            _ => Observation::Unprobed,
        }
    }

    fn observations_from(&self, policy: ObservationPolicy) -> Self {
        Self {
            sip_posture: Self::observation_from(&self.sip_posture, policy),
            physical_panel: Self::observation_from(&self.physical_panel, policy),
            gui_session: Self::observation_from(&self.gui_session, policy),
            launch_services: Self::observation_from(&self.launch_services, policy),
            screenshot_capture: Self::observation_from(&self.screenshot_capture, policy),
            recording_capture: Self::observation_from(&self.recording_capture, policy),
            accessibility: Self::observation_from(&self.accessibility, policy),
            pointer_input: Self::observation_from(&self.pointer_input, policy),
            keyboard_input: Self::observation_from(&self.keyboard_input, policy),
            text_input: Self::observation_from(&self.text_input, policy),
            cursor_readback: Self::observation_from(&self.cursor_readback, policy),
            pasteboard: Self::observation_from(&self.pasteboard, policy),
            notifications: Self::observation_from(&self.notifications, policy),
            locale_support: Self::observation_from(&self.locale_support, policy),
            loopback_network: Self::observation_from(&self.loopback_network, policy),
            virtual_display_support: Self::observation_from(&self.virtual_display_support, policy),
            isolated_account: Self::observation_from(&self.isolated_account, policy),
            external_network: Self::observation_from(&self.external_network, policy),
            audio_output: Self::observation_from(&self.audio_output, policy),
            tcc: Self::observation_from(&self.tcc, policy),
            adapter_handshake: Self::observation_from(&self.adapter_handshake, policy),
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
    policy: ObservationPolicy,
) -> IsolationFacts {
    let spec = mode.spec();
    let mode_facts = facts.mode_facts(mode);
    let login_safe_validated = match &mode_facts.login_safe_validated {
        Observation::Observed {
            value,
            source,
            observed_at_unix,
        } if policy.accepts(*source) => Observation::observed(*value, *source, *observed_at_unix),
        _ => Observation::unprobed(),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    Available,
    Unavailable,
    Unprobed,
}

impl CapabilityStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CapabilityStatus::Available => "available",
            CapabilityStatus::Unavailable => "unavailable",
            CapabilityStatus::Unprobed => "unprobed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedDelivery {
    pub fidelity: Option<CapabilityFidelity>,
    pub mechanism: Option<String>,
    pub reason: Option<String>,
}

impl ExpectedDelivery {
    fn new(fidelity: CapabilityFidelity, mechanism: Option<&str>, reason: Option<&str>) -> Self {
        Self {
            fidelity: Some(fidelity),
            mechanism: mechanism.map(str::to_owned),
            reason: reason.map(str::to_owned),
        }
    }

    fn cooperation_dependent(mechanism: &str, reason: &str) -> Self {
        Self {
            fidelity: None,
            mechanism: Some(mechanism.to_owned()),
            reason: Some(reason.to_owned()),
        }
    }

    fn native(mechanism: &str) -> Self {
        Self::new(CapabilityFidelity::Native, Some(mechanism), None)
    }

    fn emulated(mechanism: &str, reason: Option<&str>) -> Self {
        Self::new(CapabilityFidelity::Emulated, Some(mechanism), reason)
    }

    fn none(reason: &str) -> Self {
        Self::new(CapabilityFidelity::None, None, Some(reason))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityResult {
    state: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CapabilityState {
    Available {
        fidelity: Option<CapabilityFidelity>,
        mechanism: String,
        observation: ObservationSource,
    },
    Unavailable {
        reason: String,
        observation: ObservationSource,
    },
    Unprobed {
        expected: ExpectedDelivery,
    },
}

struct ObservedFact<'a, T> {
    value: &'a T,
    source: ObservationSource,
}

fn accepted_fact<'a, T>(
    fact: &'a Observation<T>,
    policy: ObservationPolicy,
) -> Option<ObservedFact<'a, T>> {
    match fact {
        Observation::Observed { value, source, .. } if policy.accepts(*source) => {
            Some(ObservedFact {
                value,
                source: *source,
            })
        }
        _ => None,
    }
}

impl CapabilityResult {
    fn available_from<T>(
        fact: &ObservedFact<'_, T>,
        fidelity: CapabilityFidelity,
        mechanism: impl Into<String>,
    ) -> Self {
        let fidelity = if fact.source.is_simulated() {
            None
        } else {
            Some(fidelity)
        };
        Self {
            state: CapabilityState::Available {
                fidelity,
                mechanism: mechanism.into(),
                observation: fact.source,
            },
        }
    }

    fn unavailable_from<T>(fact: &ObservedFact<'_, T>, reason: impl Into<String>) -> Self {
        Self {
            state: CapabilityState::Unavailable {
                reason: reason.into(),
                observation: fact.source,
            },
        }
    }

    fn unprobed(expected: ExpectedDelivery) -> Self {
        Self {
            state: CapabilityState::Unprobed { expected },
        }
    }

    fn unprobed_with_reason(mut expected: ExpectedDelivery, reason: &str) -> Self {
        expected.reason = Some(reason.to_owned());
        Self::unprobed(expected)
    }

    pub fn status(&self) -> CapabilityStatus {
        match self.state {
            CapabilityState::Available { .. } => CapabilityStatus::Available,
            CapabilityState::Unavailable { .. } => CapabilityStatus::Unavailable,
            CapabilityState::Unprobed { .. } => CapabilityStatus::Unprobed,
        }
    }

    pub fn fidelity(&self) -> Option<CapabilityFidelity> {
        match &self.state {
            CapabilityState::Available { fidelity, .. } => *fidelity,
            _ => None,
        }
    }

    pub fn expected_fidelity(&self) -> Option<CapabilityFidelity> {
        match &self.state {
            CapabilityState::Unprobed { expected } => expected.fidelity,
            _ => None,
        }
    }

    pub fn mechanism(&self) -> Option<&str> {
        match &self.state {
            CapabilityState::Available { mechanism, .. } => Some(mechanism.as_str()),
            CapabilityState::Unprobed { expected } => expected.mechanism.as_deref(),
            CapabilityState::Unavailable { .. } => None,
        }
    }

    pub fn observation_source(&self) -> Option<ObservationSource> {
        match &self.state {
            CapabilityState::Available { observation, .. } => Some(*observation),
            CapabilityState::Unavailable { observation, .. } => Some(*observation),
            CapabilityState::Unprobed { .. } => None,
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match &self.state {
            CapabilityState::Unavailable { reason, .. } => Some(reason.as_str()),
            CapabilityState::Unprobed { expected } => expected.reason.as_deref(),
            CapabilityState::Available { .. } => None,
        }
    }

    pub fn observed_fidelity(&self) -> Option<CapabilityFidelity> {
        self.fidelity()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CapabilityResultWire {
    status: CapabilityStatus,
    #[serde(default)]
    fidelity: Option<CapabilityFidelity>,
    #[serde(default)]
    expected_fidelity: Option<CapabilityFidelity>,
    #[serde(default)]
    mechanism: Option<String>,
    #[serde(default)]
    observation_source: Option<ObservationSource>,
    #[serde(default)]
    reason: Option<String>,
}

impl Serialize for CapabilityResult {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match &self.state {
            CapabilityState::Available {
                fidelity,
                mechanism,
                observation,
            } => CapabilityResultWire {
                status: CapabilityStatus::Available,
                fidelity: *fidelity,
                expected_fidelity: None,
                mechanism: Some(mechanism.clone()),
                observation_source: Some(*observation),
                reason: None,
            },
            CapabilityState::Unavailable {
                reason,
                observation,
            } => CapabilityResultWire {
                status: CapabilityStatus::Unavailable,
                fidelity: None,
                expected_fidelity: None,
                mechanism: None,
                observation_source: Some(*observation),
                reason: Some(reason.clone()),
            },
            CapabilityState::Unprobed { expected } => CapabilityResultWire {
                status: CapabilityStatus::Unprobed,
                fidelity: None,
                expected_fidelity: expected.fidelity,
                mechanism: expected.mechanism.clone(),
                observation_source: None,
                reason: expected.reason.clone(),
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CapabilityResult {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = CapabilityResultWire::deserialize(deserializer)?;
        let state = match wire.status {
            CapabilityStatus::Available => {
                if wire.expected_fidelity.is_some() {
                    return Err(D::Error::custom(
                        "available capability result must not set expected_fidelity",
                    ));
                }
                if wire.reason.is_some() {
                    return Err(D::Error::custom(
                        "available capability result must not set reason",
                    ));
                }
                let Some(mechanism) = wire.mechanism.filter(|value| !value.trim().is_empty())
                else {
                    return Err(D::Error::custom(
                        "available capability result requires non-empty mechanism",
                    ));
                };
                let Some(observation) = wire.observation_source else {
                    return Err(D::Error::custom(
                        "available capability result requires observation_source",
                    ));
                };
                let fidelity = match observation.accepted_policy() {
                    Some(ObservationPolicy::Simulated) => {
                        if wire.fidelity.is_some() {
                            return Err(D::Error::custom(
                                "simulated capability result must use fidelity null, never native or emulated",
                            ));
                        }
                        None
                    }
                    Some(ObservationPolicy::Real) => {
                        let Some(fidelity) = wire.fidelity else {
                            return Err(D::Error::custom(
                                "available capability result requires fidelity",
                            ));
                        };
                        if !matches!(
                            fidelity,
                            CapabilityFidelity::Native | CapabilityFidelity::Emulated
                        ) {
                            return Err(D::Error::custom(
                                "available capability result requires native or emulated fidelity",
                            ));
                        }
                        Some(fidelity)
                    }
                    None => {
                        return Err(D::Error::custom(format!(
                            "capability result observation_source '{observation}' is not an accepted observation source"
                        )));
                    }
                };
                CapabilityState::Available {
                    fidelity,
                    mechanism,
                    observation,
                }
            }
            CapabilityStatus::Unavailable => {
                if wire.fidelity.is_some() || wire.expected_fidelity.is_some() {
                    return Err(D::Error::custom(
                        "unavailable capability result must not set fidelity or expected_fidelity",
                    ));
                }
                if wire.mechanism.is_some() {
                    return Err(D::Error::custom(
                        "unavailable capability result must not set mechanism",
                    ));
                }
                let Some(reason) = wire.reason.filter(|value| !value.trim().is_empty()) else {
                    return Err(D::Error::custom(
                        "unavailable capability result requires non-empty reason",
                    ));
                };
                let Some(observation) = wire.observation_source else {
                    return Err(D::Error::custom(
                        "unavailable capability result requires observation_source",
                    ));
                };
                if observation.accepted_policy().is_none() {
                    return Err(D::Error::custom(format!(
                        "capability result observation_source '{observation}' is not an accepted observation source"
                    )));
                }
                CapabilityState::Unavailable {
                    reason,
                    observation,
                }
            }
            CapabilityStatus::Unprobed => {
                if wire.fidelity.is_some() {
                    return Err(D::Error::custom(
                        "unprobed capability result must not set fidelity",
                    ));
                }
                if wire.observation_source.is_some() {
                    return Err(D::Error::custom(
                        "unprobed capability result must not set observation_source",
                    ));
                }
                if wire.expected_fidelity.is_none()
                    && (wire
                        .mechanism
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or_default()
                        .is_empty()
                        || wire
                            .reason
                            .as_deref()
                            .map(str::trim)
                            .unwrap_or_default()
                            .is_empty())
                {
                    return Err(D::Error::custom(
                        "cooperation-dependent unprobed result requires candidate mechanism and reason",
                    ));
                }
                CapabilityState::Unprobed {
                    expected: ExpectedDelivery {
                        fidelity: wire.expected_fidelity,
                        mechanism: wire.mechanism,
                        reason: wire.reason,
                    },
                }
            }
        };
        Ok(Self { state })
    }
}

fn effective_app_cooperation(
    inputs: &CapabilityInputs,
    policy: ObservationPolicy,
) -> AppCooperation {
    match accepted_fact(&inputs.host.adapter_handshake, policy) {
        Some(observed) if *observed.value => AppCooperation::InAppAdapter,
        Some(_) => AppCooperation::NonCooperating,
        None => inputs.app_cooperation,
    }
}

fn virtual_panel_mechanism_declared(mechanisms: &DeclaredMechanisms) -> bool {
    mechanisms.virtual_display
}

fn virtual_notch_mechanism_declared(mechanisms: &DeclaredMechanisms) -> bool {
    mechanisms.virtual_display && mechanisms.synthesized_notch_geometry
}

fn expected_delivery(id: CapabilityId, inputs: &CapabilityInputs) -> ExpectedDelivery {
    match id {
        CapabilityId::Gui => ExpectedDelivery::native("Aqua GUI session"),
        CapabilityId::AppLaunch => ExpectedDelivery::native("LaunchServices/posix_spawn"),
        CapabilityId::AppForeground => {
            if inputs.presentation.viewer_owned() {
                ExpectedDelivery::native("real system activation in the app's isolated session")
            } else if inputs.app_cooperation == AppCooperation::InAppAdapter
                && inputs.mechanisms.in_app_adapter
            {
                ExpectedDelivery::emulated(
                    "in-app active/key state via in-app adapter",
                    Some("system activation would take focus from the owner's active app"),
                )
            } else if inputs.app_cooperation == AppCooperation::Unknown
                && inputs.mechanisms.in_app_adapter
            {
                ExpectedDelivery::cooperation_dependent(
                    "emulated via in-app adapter if the app cooperates, otherwise none",
                    "depends on app cooperation (not declared; confirmed at runtime by the adapter handshake): emulated via in-app adapter if the app cooperates, otherwise none",
                )
            } else {
                ExpectedDelivery::none(
                    "app does not honor the in-app adapter contract; system activation is not used in a shared session",
                )
            }
        }
        CapabilityId::CaptureScreenshot => {
            if inputs.presentation.viewer_owned() && inputs.mechanisms.viewer_capture {
                ExpectedDelivery::native("viewer framebuffer capture of the rendered surface")
            } else if inputs.mechanisms.direct_capture {
                ExpectedDelivery::native("direct window/display capture")
            } else if inputs.mechanisms.sampled_capture {
                ExpectedDelivery::emulated(
                    "synthesized/resampled capture",
                    Some("direct capture mechanism is not declared"),
                )
            } else {
                ExpectedDelivery::none("no capture mechanism is declared")
            }
        }
        CapabilityId::CaptureRecording => {
            if inputs.mechanisms.direct_recording {
                ExpectedDelivery::native("direct screen recording")
            } else if inputs.mechanisms.sampled_recording {
                ExpectedDelivery::emulated(
                    "sampled/resampled recording below observed cadence",
                    Some("direct recording mechanism is not declared"),
                )
            } else {
                ExpectedDelivery::none("no recording mechanism is declared")
            }
        }
        CapabilityId::Ax => ExpectedDelivery::native("AXUIElement query/action/set_value/focus"),
        CapabilityId::PointerInput => match input_delivery(CapabilityId::PointerInput, inputs) {
            Some(delivery) => delivery,
            None => {
                ExpectedDelivery::none("non-cooperating app has no non-intrusive pointer mechanism")
            }
        },
        CapabilityId::KeyboardInput => match input_delivery(CapabilityId::KeyboardInput, inputs) {
            Some(delivery) => delivery,
            None => ExpectedDelivery::none(
                "non-cooperating app has no non-intrusive keyboard mechanism",
            ),
        },
        CapabilityId::InputUnicode => match input_delivery(CapabilityId::InputUnicode, inputs) {
            Some(delivery) => delivery,
            None => ExpectedDelivery::none(
                "non-cooperating app has no non-intrusive text input mechanism",
            ),
        },
        CapabilityId::RealCursor => match input_delivery(CapabilityId::RealCursor, inputs) {
            Some(delivery) => delivery,
            None => ExpectedDelivery::none(
                "non-cooperating app has no non-intrusive cursor readback mechanism",
            ),
        },
        CapabilityId::Clipboard => ExpectedDelivery::native("system pasteboard read/write/clear"),
        CapabilityId::Notifications => {
            ExpectedDelivery::native("test-scoped notification delivery/observation")
        }
        CapabilityId::NotificationsDismiss => {
            if inputs.presentation.viewer_owned() {
                ExpectedDelivery::native("dismiss banners in the test's own isolated session")
            } else if inputs.app_cooperation == AppCooperation::InAppAdapter
                && inputs.mechanisms.in_app_adapter
                && inputs.mechanisms.shared_session_dismiss
                && inputs.mechanisms.test_scoped_notifications
            {
                ExpectedDelivery::emulated(
                    "dismiss test-created banners via in-app adapter in a shared session",
                    Some(
                        "shared session dismisses only test-created banners and never owner banners",
                    ),
                )
            } else if inputs.app_cooperation == AppCooperation::Unknown
                && inputs.mechanisms.in_app_adapter
                && inputs.mechanisms.shared_session_dismiss
                && inputs.mechanisms.test_scoped_notifications
            {
                ExpectedDelivery::emulated(
                    "via in-app adapter if the app cooperates, otherwise shared-session test-created dismissal",
                    Some(
                        "depends on app cooperation (not declared; confirmed at runtime by the adapter handshake): emulated in both cases, never owner banners",
                    ),
                )
            } else if inputs.mechanisms.shared_session_dismiss
                && inputs.mechanisms.test_scoped_notifications
            {
                ExpectedDelivery::emulated(
                    "dismiss test-created banners in a shared session",
                    Some(
                        "shared session dismisses only test-created banners and never owner banners",
                    ),
                )
            } else {
                ExpectedDelivery::none(
                    "no dismissable mechanism is declared for the shared session",
                )
            }
        }
        CapabilityId::Locale => {
            ExpectedDelivery::native("per-launch locale/timezone/keyboard layout")
        }
        CapabilityId::NetworkLoopback => {
            ExpectedDelivery::native("fixture servers on 127.0.0.1 ephemeral ports")
        }
        CapabilityId::ExternalNetwork => {
            ExpectedDelivery::none("external network is refused by policy in every presentation")
        }
        CapabilityId::AudioOutput => {
            ExpectedDelivery::none("no isolated per-session audio route has been observed")
        }
        CapabilityId::IsolatedSession => {
            if inputs.isolation.dedicated_session {
                ExpectedDelivery::native("dedicated Aqua test account session")
            } else {
                ExpectedDelivery::none(
                    "console session is the owner's shared session and is not isolated",
                )
            }
        }
        CapabilityId::TccIsolated => {
            if inputs.isolation.dedicated_session {
                if inputs.mechanisms.helper_tcc_seeding
                    && inputs.mechanisms.owner_approved_tcc_setup
                {
                    ExpectedDelivery::native("helper-seeded TCC grants in an isolated account")
                } else {
                    ExpectedDelivery::none(
                        "owner-approved helper TCC seeding is not available for the isolated account",
                    )
                }
            } else if inputs.mechanisms.owner_approved_tcc_setup {
                ExpectedDelivery::native(
                    "owner-approved stage permissions setup grants in the shared session",
                )
            } else if inputs.app_cooperation == AppCooperation::InAppAdapter
                && inputs.mechanisms.in_app_adapter
            {
                ExpectedDelivery::emulated(
                    "denied/not-determined permission state reported by the in-app adapter",
                    Some(
                        "shared session cannot seed TCC natively without owner-approved setup; app handling only",
                    ),
                )
            } else if inputs.app_cooperation == AppCooperation::Unknown
                && inputs.mechanisms.in_app_adapter
            {
                ExpectedDelivery::cooperation_dependent(
                    "emulated via in-app adapter if the app cooperates, otherwise none",
                    "depends on app cooperation (not declared; confirmed at runtime by the adapter handshake): emulated via in-app adapter if the app cooperates, otherwise none",
                )
            } else {
                ExpectedDelivery::none(
                    "no owner-approved TCC grants and the app does not honor the in-app adapter contract",
                )
            }
        }
        CapabilityId::FullSip => ExpectedDelivery::native("observed SIP posture full"),
        CapabilityId::PhysicalPanel => {
            if inputs.presentation.kind == PresentationKind::VirtualDisplay
                && virtual_panel_mechanism_declared(&inputs.mechanisms)
            {
                ExpectedDelivery::emulated(
                    "virtual display matching built-in panel geometry, scale, 120 Hz and notch safe area",
                    Some("panel facts expected from virtual display; host observation not probed"),
                )
            } else if inputs.presentation.kind == PresentationKind::VirtualDisplay {
                ExpectedDelivery::none("virtual display mechanism is not declared")
            } else {
                ExpectedDelivery::new(
                    CapabilityFidelity::Native,
                    Some("read-only probe of the real built-in physical panel"),
                    Some("expected native if the physical panel probe observes the built-in panel; host observation not probed"),
                )
            }
        }
        CapabilityId::HardwareNotch => {
            if inputs.presentation.kind == PresentationKind::VirtualDisplay
                && virtual_notch_mechanism_declared(&inputs.mechanisms)
            {
                ExpectedDelivery::emulated(
                    "virtual display supplies notch safe area matching built-in geometry",
                    Some(
                        "notch geometry expected from virtual display; host observation not probed",
                    ),
                )
            } else if inputs.presentation.kind == PresentationKind::VirtualDisplay {
                ExpectedDelivery::none("synthesized notch geometry is not declared")
            } else {
                ExpectedDelivery::new(
                    CapabilityFidelity::Native,
                    Some("read-only probe of the real hardware notch geometry"),
                    Some("expected native if the notch probe observes hardware geometry; host observation not probed"),
                )
            }
        }
        CapabilityId::VirtualDisplay => {
            if inputs.presentation.kind == PresentationKind::VirtualDisplay
                && virtual_panel_mechanism_declared(&inputs.mechanisms)
            {
                ExpectedDelivery::native("virtual display created in a session")
            } else {
                ExpectedDelivery::none(
                    "presentation uses the built-in panel without a virtual display",
                )
            }
        }
        CapabilityId::BareTrim => {
            if inputs.isolation.bare_trim_eligible && inputs.mechanisms.login_safe_trim {
                ExpectedDelivery::native("validated login-safe Bare trim profile active")
            } else {
                ExpectedDelivery::none(
                    "no validated login-safe Bare trim profile is part of this isolation",
                )
            }
        }
    }
}

fn input_delivery(id: CapabilityId, inputs: &CapabilityInputs) -> Option<ExpectedDelivery> {
    if inputs.presentation.viewer_owned() && inputs.mechanisms.viewer_hid {
        if id == CapabilityId::RealCursor {
            return Some(ExpectedDelivery::native(
                "real HID pointer and cursor readback in a viewer-owned session",
            ));
        }
        let mechanism = match id {
            CapabilityId::PointerInput => "viewer HID pointer dispatch",
            CapabilityId::KeyboardInput => "viewer HID keyboard dispatch",
            CapabilityId::InputUnicode => "viewer HID text/IME dispatch",
            _ => "viewer HID input",
        };
        return Some(ExpectedDelivery::native(mechanism));
    }
    if inputs.app_cooperation == AppCooperation::InAppAdapter && inputs.mechanisms.in_app_adapter {
        if id == CapabilityId::RealCursor {
            return Some(ExpectedDelivery::emulated(
                "app-local pointer position/hover/readback via in-app adapter",
                Some("in-app cursor state is app-local and does not move the console cursor"),
            ));
        }
        let mechanism = match id {
            CapabilityId::PointerInput => "authenticated in-app adapter pointer dispatch",
            CapabilityId::KeyboardInput => "authenticated in-app adapter keyboard dispatch",
            CapabilityId::InputUnicode => "authenticated in-app adapter text/IME dispatch",
            _ => "authenticated in-app adapter input dispatch",
        };
        return Some(ExpectedDelivery::native(mechanism));
    }
    if inputs.app_cooperation == AppCooperation::Unknown {
        let reason_prefix = "depends on app cooperation (not declared; confirmed at runtime by the adapter handshake)";
        if id == CapabilityId::RealCursor {
            if inputs.mechanisms.in_app_adapter {
                return Some(ExpectedDelivery::cooperation_dependent(
                    "emulated via in-app adapter if the app cooperates, otherwise none",
                    &format!("{reason_prefix}: emulated via in-app adapter if the app cooperates, otherwise none"),
                ));
            }
            return None;
        }
        if inputs.mechanisms.in_app_adapter && inputs.mechanisms.ax_actions {
            return Some(ExpectedDelivery::cooperation_dependent(
                "native via in-app adapter if the app cooperates, otherwise emulated via Accessibility action",
                &format!("{reason_prefix}: native via in-app adapter if the app cooperates, otherwise emulated via Accessibility action"),
            ));
        }
        if inputs.mechanisms.in_app_adapter {
            return Some(ExpectedDelivery::cooperation_dependent(
                "native via in-app adapter if the app cooperates, otherwise none",
                &format!("{reason_prefix}: native via in-app adapter if the app cooperates, otherwise none"),
            ));
        }
        if inputs.mechanisms.ax_actions {
            return Some(ExpectedDelivery::cooperation_dependent(
                "emulated via Accessibility action if the app does not cooperate, otherwise none",
                &format!("{reason_prefix}: emulated via Accessibility action if the app does not cooperate, otherwise none"),
            ));
        }
        return None;
    }
    if id == CapabilityId::RealCursor || !inputs.mechanisms.ax_actions {
        return None;
    }
    let mechanism = match id {
        CapabilityId::PointerInput => "Accessibility action on a non-cooperating app",
        CapabilityId::KeyboardInput => "Accessibility action/text set on a non-cooperating app",
        CapabilityId::InputUnicode => {
            "Accessibility set_value/text action on a non-cooperating app"
        }
        _ => "Accessibility action on a non-cooperating app",
    };
    Some(ExpectedDelivery::emulated(
        mechanism,
        Some("app does not honor the in-app adapter contract"),
    ))
}

fn resolve_bool_fact(
    fact: &Observation<bool>,
    policy: ObservationPolicy,
    expected: ExpectedDelivery,
    available_mechanism: &str,
    absent_reason: &str,
) -> CapabilityResult {
    match accepted_fact(fact, policy) {
        Some(observed) => match *observed.value {
            true => CapabilityResult::available_from(
                &observed,
                CapabilityFidelity::Native,
                available_mechanism,
            ),
            false => CapabilityResult::unavailable_from(&observed, absent_reason),
        },
        None => CapabilityResult::unprobed(expected),
    }
}

fn resolve_input_capability(
    id: CapabilityId,
    fact: &Observation<bool>,
    policy: ObservationPolicy,
    inputs: &CapabilityInputs,
    expected: ExpectedDelivery,
    absent_reason: &str,
) -> CapabilityResult {
    let Some(observed) = accepted_fact(fact, policy) else {
        return CapabilityResult::unprobed(expected);
    };
    if !*observed.value {
        return CapabilityResult::unavailable_from(&observed, absent_reason);
    }
    let cooperation = effective_app_cooperation(inputs, policy);
    let mut effective_inputs = inputs.clone();
    effective_inputs.app_cooperation = cooperation;
    let Some(delivery) = input_delivery(id, &effective_inputs) else {
        let reason = if id == CapabilityId::RealCursor {
            "non-cooperating app has no non-intrusive cursor readback mechanism"
        } else {
            "non-cooperating app has no non-intrusive input mechanism"
        };
        return CapabilityResult::unavailable_from(&observed, reason);
    };
    let Some(mechanism) = delivery.mechanism else {
        return CapabilityResult::unprobed(expected_delivery(id, inputs));
    };
    match delivery.fidelity {
        Some(CapabilityFidelity::Native) => {
            CapabilityResult::available_from(&observed, CapabilityFidelity::Native, mechanism)
        }
        Some(CapabilityFidelity::Emulated) => {
            if cooperation == AppCooperation::InAppAdapter && inputs.mechanisms.in_app_adapter {
                CapabilityResult::available_from(&observed, CapabilityFidelity::Emulated, mechanism)
            } else {
                match accepted_fact(&inputs.host.accessibility, policy) {
                    Some(ax) if *ax.value => {
                        CapabilityResult::available_from(&ax, CapabilityFidelity::Emulated, mechanism)
                    }
                    Some(ax) => CapabilityResult::unavailable_from(
                        &ax,
                        "non-cooperating app has no non-intrusive input mechanism (Accessibility unavailable)",
                    ),
                    None => CapabilityResult::unprobed(expected_delivery(id, inputs)),
                }
            }
        }
        Some(CapabilityFidelity::None) => {
            CapabilityResult::unavailable_from(&observed, "no non-intrusive input mechanism")
        }
        None => CapabilityResult::unprobed(expected_delivery(id, inputs)),
    }
}

struct VirtualPresentationSpec<'a> {
    fidelity: CapabilityFidelity,
    mechanism: &'a str,
    unsupported_reason: &'a str,
    undeclared_reason: &'a str,
}

fn resolve_virtual_presentation_capability(
    support: &Observation<bool>,
    policy: ObservationPolicy,
    expected: ExpectedDelivery,
    declared: bool,
    spec: &VirtualPresentationSpec<'_>,
) -> CapabilityResult {
    match accepted_fact(support, policy) {
        Some(observed) => match *observed.value {
            true if declared => {
                CapabilityResult::available_from(&observed, spec.fidelity, spec.mechanism)
            }
            true => CapabilityResult::unavailable_from(&observed, spec.undeclared_reason),
            false => CapabilityResult::unavailable_from(&observed, spec.unsupported_reason),
        },
        None => CapabilityResult::unprobed(expected),
    }
}

fn resolve_capability_with_sources(
    id: CapabilityId,
    inputs: &CapabilityInputs,
    policy: ObservationPolicy,
) -> CapabilityResult {
    let host = &inputs.host;
    let expected = expected_delivery(id, inputs);
    match id {
        CapabilityId::Gui => resolve_bool_fact(
            &host.gui_session,
            policy,
            expected,
            "Aqua GUI session",
            "host has no Aqua GUI session",
        ),
        CapabilityId::AppLaunch => resolve_bool_fact(
            &host.launch_services,
            policy,
            expected,
            "LaunchServices/posix_spawn",
            "host does not support LaunchServices",
        ),
        CapabilityId::AppForeground => match accepted_fact(&host.gui_session, policy) {
            Some(observed) => {
                if !*observed.value {
                    return CapabilityResult::unavailable_from(
                        &observed,
                        "host has no Aqua GUI session",
                    );
                }
                let cooperation = effective_app_cooperation(inputs, policy);
                if inputs.presentation.viewer_owned() {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Native,
                        "real system activation in the app's isolated session",
                    )
                } else if cooperation == AppCooperation::Unknown && inputs.mechanisms.in_app_adapter
                {
                    CapabilityResult::unprobed(expected_delivery(
                        CapabilityId::AppForeground,
                        inputs,
                    ))
                } else if cooperation == AppCooperation::InAppAdapter
                    && inputs.mechanisms.in_app_adapter
                {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Emulated,
                        "in-app active/key state via in-app adapter",
                    )
                } else {
                    CapabilityResult::unavailable_from(
                        &observed,
                        "app does not honor the in-app adapter contract; system activation is not used in a shared session",
                    )
                }
            }
            None => CapabilityResult::unprobed(expected),
        },
        CapabilityId::CaptureScreenshot => match accepted_fact(&host.screenshot_capture, policy) {
            Some(observed) => {
                if !*observed.value {
                    return CapabilityResult::unavailable_from(
                        &observed,
                        "host does not support capture",
                    );
                }
                if inputs.presentation.viewer_owned() && inputs.mechanisms.viewer_capture {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Native,
                        "viewer framebuffer capture of the rendered surface",
                    )
                } else if inputs.mechanisms.direct_capture {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Native,
                        "direct window/display capture",
                    )
                } else if inputs.mechanisms.sampled_capture {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Emulated,
                        "synthesized/resampled capture",
                    )
                } else {
                    CapabilityResult::unavailable_from(
                        &observed,
                        "no capture mechanism is declared",
                    )
                }
            }
            None => CapabilityResult::unprobed(expected),
        },
        CapabilityId::CaptureRecording => match accepted_fact(&host.recording_capture, policy) {
            Some(observed) => {
                if !*observed.value {
                    return CapabilityResult::unavailable_from(
                        &observed,
                        "host does not support recording",
                    );
                }
                if inputs.mechanisms.direct_recording {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Native,
                        "direct screen recording",
                    )
                } else if inputs.mechanisms.sampled_recording {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Emulated,
                        "sampled/resampled recording below observed cadence",
                    )
                } else {
                    CapabilityResult::unavailable_from(
                        &observed,
                        "no recording mechanism is declared",
                    )
                }
            }
            None => CapabilityResult::unprobed(expected),
        },
        CapabilityId::Ax => resolve_bool_fact(
            &host.accessibility,
            policy,
            expected,
            "AXUIElement query/action/set_value/focus",
            "host AX permission unavailable",
        ),
        CapabilityId::PointerInput => resolve_input_capability(
            id,
            &host.pointer_input,
            policy,
            inputs,
            expected,
            "host pointer input unavailable",
        ),
        CapabilityId::KeyboardInput => resolve_input_capability(
            id,
            &host.keyboard_input,
            policy,
            inputs,
            expected,
            "host keyboard input unavailable",
        ),
        CapabilityId::InputUnicode => resolve_input_capability(
            id,
            &host.text_input,
            policy,
            inputs,
            expected,
            "host text input/IME unavailable",
        ),
        CapabilityId::RealCursor => resolve_input_capability(
            id,
            &host.cursor_readback,
            policy,
            inputs,
            expected,
            "host HID cursor readback unavailable",
        ),
        CapabilityId::Clipboard => resolve_bool_fact(
            &host.pasteboard,
            policy,
            expected,
            "system pasteboard read/write/clear",
            "host pasteboard unavailable",
        ),
        CapabilityId::Notifications => resolve_bool_fact(
            &host.notifications,
            policy,
            expected,
            "test-scoped notification delivery/observation",
            "host notification service unavailable",
        ),
        CapabilityId::NotificationsDismiss => match accepted_fact(&host.notifications, policy) {
            Some(observed) => {
                if !*observed.value {
                    return CapabilityResult::unavailable_from(
                        &observed,
                        "host notification service unavailable",
                    );
                }
                if inputs.presentation.viewer_owned() {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Native,
                        "dismiss banners in the test's own isolated session",
                    )
                } else if effective_app_cooperation(inputs, policy) == AppCooperation::InAppAdapter
                    && inputs.mechanisms.in_app_adapter
                    && inputs.mechanisms.shared_session_dismiss
                    && inputs.mechanisms.test_scoped_notifications
                {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Emulated,
                        "dismiss test-created banners via in-app adapter in a shared session",
                    )
                } else if inputs.mechanisms.shared_session_dismiss
                    && inputs.mechanisms.test_scoped_notifications
                {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Emulated,
                        "dismiss test-created banners in a shared session",
                    )
                } else {
                    CapabilityResult::unavailable_from(
                        &observed,
                        "no dismissable mechanism is declared for the shared session",
                    )
                }
            }
            None => CapabilityResult::unprobed(expected),
        },
        CapabilityId::Locale => resolve_bool_fact(
            &host.locale_support,
            policy,
            expected,
            "per-launch locale/timezone/keyboard layout",
            "host locale support unavailable",
        ),
        CapabilityId::NetworkLoopback => resolve_bool_fact(
            &host.loopback_network,
            policy,
            expected,
            "fixture servers on 127.0.0.1 ephemeral ports",
            "host loopback network unavailable",
        ),
        CapabilityId::ExternalNetwork => match accepted_fact(&host.external_network, policy) {
            Some(observed) => CapabilityResult::unavailable_from(
                &observed,
                "external network is refused by policy in every presentation",
            ),
            None => CapabilityResult::unprobed(expected),
        },
        CapabilityId::AudioOutput => match accepted_fact(&host.audio_output, policy) {
            Some(observed) => {
                if *observed.value {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Native,
                        "isolated per-session audio route",
                    )
                } else {
                    CapabilityResult::unavailable_from(
                        &observed,
                        "no isolated per-session audio route observed",
                    )
                }
            }
            None => CapabilityResult::unprobed(expected),
        },
        CapabilityId::IsolatedSession => match accepted_fact(&host.isolated_account, policy) {
            Some(observed) => {
                if !inputs.isolation.dedicated_session {
                    CapabilityResult::unavailable_from(
                        &observed,
                        "console session is the owner's shared session and is not isolated",
                    )
                } else if *observed.value {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Native,
                        "dedicated Aqua test account session",
                    )
                } else {
                    CapabilityResult::unavailable_from(
                        &observed,
                        "dedicated test account/session is not provisioned",
                    )
                }
            }
            None => CapabilityResult::unprobed(expected),
        },
        CapabilityId::TccIsolated => match accepted_fact(&host.tcc, policy) {
            Some(observed) => {
                if inputs.isolation.dedicated_session {
                    if observed.value.helper_seeding
                        && inputs.mechanisms.helper_tcc_seeding
                        && inputs.mechanisms.owner_approved_tcc_setup
                    {
                        CapabilityResult::available_from(
                            &observed,
                            CapabilityFidelity::Native,
                            "helper-seeded TCC grants in an isolated account",
                        )
                    } else {
                        CapabilityResult::unavailable_from(
                            &observed,
                            "owner-approved helper TCC seeding is not available for the isolated account",
                        )
                    }
                } else if observed.value.owner_approved_grants
                    && inputs.mechanisms.owner_approved_tcc_setup
                {
                    CapabilityResult::available_from(
                        &observed,
                        CapabilityFidelity::Native,
                        "owner-approved stage permissions setup grants in the shared session",
                    )
                } else {
                    let cooperation = effective_app_cooperation(inputs, policy);
                    if cooperation == AppCooperation::Unknown && inputs.mechanisms.in_app_adapter {
                        CapabilityResult::unprobed(expected_delivery(
                            CapabilityId::TccIsolated,
                            inputs,
                        ))
                    } else if cooperation == AppCooperation::InAppAdapter
                        && inputs.mechanisms.in_app_adapter
                    {
                        CapabilityResult::available_from(
                            &observed,
                            CapabilityFidelity::Emulated,
                            "denied/not-determined permission state reported by the in-app adapter",
                        )
                    } else {
                        CapabilityResult::unavailable_from(
                            &observed,
                            "no owner-approved TCC grants and the app does not honor the in-app adapter contract",
                        )
                    }
                }
            }
            None => CapabilityResult::unprobed(expected),
        },
        CapabilityId::FullSip => match accepted_fact(&host.sip_posture, policy) {
            Some(observed) => match observed.value {
                SipPosture::Full => CapabilityResult::available_from(
                    &observed,
                    CapabilityFidelity::Native,
                    "observed SIP posture full",
                ),
                SipPosture::Unknown => CapabilityResult::unprobed_with_reason(
                    expected,
                    "SIP posture observed but unknown",
                ),
                other => CapabilityResult::unavailable_from(
                    &observed,
                    format!("observed SIP posture is {other}"),
                ),
            },
            None => CapabilityResult::unprobed(expected),
        },
        CapabilityId::PhysicalPanel => {
            if inputs.presentation.kind == PresentationKind::VirtualDisplay {
                resolve_virtual_presentation_capability(
                    &host.virtual_display_support,
                    policy,
                    expected,
                    virtual_panel_mechanism_declared(&inputs.mechanisms),
                    &VirtualPresentationSpec {
                        fidelity: CapabilityFidelity::Emulated,
                        mechanism: "virtual display matching built-in panel geometry, scale, 120 Hz and notch safe area",
                        unsupported_reason: "host does not support virtual displays; no virtual panel surface is available",
                        undeclared_reason: "virtual display mechanism is not declared",
                    },
                )
            } else {
                match accepted_fact(&host.physical_panel, policy) {
                    Some(observed) => {
                        if observed.value.physical && observed.value.builtin {
                            CapabilityResult::available_from(
                                &observed,
                                CapabilityFidelity::Native,
                                "read-only probe of the real built-in physical panel",
                            )
                        } else if inputs.mechanisms.synthesized_panel_geometry {
                            CapabilityResult::available_from(
                                &observed,
                                CapabilityFidelity::Emulated,
                                "synthesized panel geometry matching built-in size, scale, 120 Hz and notch safe area",
                            )
                        } else {
                            CapabilityResult::unavailable_from(
                                &observed,
                                "probe did not observe a built-in physical panel and synthesized geometry is not declared",
                            )
                        }
                    }
                    None => CapabilityResult::unprobed(expected),
                }
            }
        }
        CapabilityId::HardwareNotch => {
            if inputs.presentation.kind == PresentationKind::VirtualDisplay {
                resolve_virtual_presentation_capability(
                    &host.virtual_display_support,
                    policy,
                    expected,
                    virtual_notch_mechanism_declared(&inputs.mechanisms),
                    &VirtualPresentationSpec {
                        fidelity: CapabilityFidelity::Emulated,
                        mechanism: "virtual display supplies notch safe area matching built-in geometry",
                        unsupported_reason: "host does not support virtual displays; no notch safe area can be presented",
                        undeclared_reason: "synthesized notch geometry is not declared",
                    },
                )
            } else {
                match accepted_fact(&host.physical_panel, policy) {
                    Some(observed) => match observed.value.notch {
                        Some(true) => CapabilityResult::available_from(
                            &observed,
                            CapabilityFidelity::Native,
                            "read-only probe of the real hardware notch geometry",
                        ),
                        Some(false) if inputs.mechanisms.synthesized_notch_geometry => {
                            CapabilityResult::available_from(
                                &observed,
                                CapabilityFidelity::Emulated,
                                "synthesized notch safe area geometry",
                            )
                        }
                        Some(false) => CapabilityResult::unavailable_from(
                            &observed,
                            "host has no hardware notch and synthesized geometry is not declared",
                        ),
                        None => CapabilityResult::unprobed_with_reason(
                            expected,
                            "notch geometry not probed",
                        ),
                    },
                    None => CapabilityResult::unprobed(expected),
                }
            }
        }
        CapabilityId::VirtualDisplay => {
            if inputs.presentation.kind == PresentationKind::VirtualDisplay {
                resolve_virtual_presentation_capability(
                    &host.virtual_display_support,
                    policy,
                    expected,
                    virtual_panel_mechanism_declared(&inputs.mechanisms),
                    &VirtualPresentationSpec {
                        fidelity: CapabilityFidelity::Native,
                        mechanism: "virtual display created in a session",
                        unsupported_reason: "host does not support virtual displays",
                        undeclared_reason: "virtual display mechanism is not declared",
                    },
                )
            } else {
                match accepted_fact(&host.virtual_display_support, policy) {
                    Some(observed) => CapabilityResult::unavailable_from(
                        &observed,
                        "presentation uses the built-in panel without a virtual display",
                    ),
                    None => CapabilityResult::unprobed(expected),
                }
            }
        }
        CapabilityId::BareTrim => {
            match accepted_fact(&inputs.isolation.login_safe_validated, policy) {
                Some(observed) => {
                    if !inputs.isolation.bare_trim_eligible {
                        CapabilityResult::unavailable_from(
                            &observed,
                            "no validated login-safe Bare trim profile is part of this isolation",
                        )
                    } else if *observed.value && inputs.mechanisms.login_safe_trim {
                        CapabilityResult::available_from(
                            &observed,
                            CapabilityFidelity::Native,
                            "validated login-safe Bare trim profile active",
                        )
                    } else if *observed.value {
                        CapabilityResult::unavailable_from(
                            &observed,
                            "login-safe trim mechanism is not declared",
                        )
                    } else {
                        CapabilityResult::unavailable_from(
                            &observed,
                            "no validated login-safe Bare trim profile is active",
                        )
                    }
                }
                None => CapabilityResult::unprobed(expected),
            }
        }
    }
}

pub fn resolve_capability(
    id: CapabilityId,
    inputs: &CapabilityInputs,
    policy: ObservationPolicy,
) -> CapabilityResult {
    resolve_capability_with_sources(id, inputs, policy)
}

fn resolve_capabilities_from(
    inputs: &CapabilityInputs,
    policy: ObservationPolicy,
) -> BTreeMap<String, CapabilityResult> {
    CapabilityId::ALL
        .iter()
        .map(|id| {
            (
                id.as_str().to_owned(),
                resolve_capability_with_sources(*id, inputs, policy),
            )
        })
        .collect()
}

pub fn resolve_capabilities(
    inputs: &CapabilityInputs,
    policy: ObservationPolicy,
) -> BTreeMap<String, CapabilityResult> {
    resolve_capabilities_from(inputs, policy)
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

fn facts_probed(facts: &HostFacts, policy: ObservationPolicy) -> bool {
    facts.any_host_observation(policy)
}

fn mode_availability(
    mode: ModeId,
    spec: &ModeSpec,
    facts: &HostFacts,
    policy: ObservationPolicy,
) -> (
    ProbeState,
    Option<ErrorCode>,
    Option<String>,
    Option<Remediation>,
) {
    let mode_facts = facts.mode_facts(mode);
    let live_sip = facts.sip_posture.value_from(policy).copied();
    if let Some(required) = spec.required_sip {
        if matches!(live_sip, Some(posture) if posture != SipPosture::Unknown && posture != required)
        {
            let command = spec
                .sip_requirement
                .unwrap_or("configure the required SIP posture");
            let remediation = sip_posture_mismatch_remediation(command);
            return mode_unavailable(
                ErrorCode::CapabilitySipPostureMismatch,
                format!("mode {mode} requires SIP posture {required}"),
                remediation,
            );
        }
    }
    match spec.opt_in {
        OptInPolicy::None => {
            if facts_probed(facts, policy) {
                (ProbeState::Available, None, None, None)
            } else {
                mode_unprobed(mode)
            }
        }
        OptInPolicy::ShadowConfigAndConsent => {
            match mode_facts.enabled.value_from_config(policy).copied() {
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
                        format!(
                            "mode {mode} is disabled by default and requires explicit host opt-in"
                        ),
                        remediation,
                    )
                }
                Some(true) if facts_probed(facts, policy) => {
                    (ProbeState::Available, None, None, None)
                }
                _ => mode_unprobed(mode),
            }
        }
        OptInPolicy::BareOperatorConsent => {
            let enabled = mode_facts.enabled.value_from_config(policy).copied();
            let consent_valid = mode_facts.consent_valid.value_from_config(policy).copied();
            let login_safe_validated = mode_facts
                .login_safe_validated
                .value_from_validation(policy)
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
                && facts_probed(facts, policy)
            {
                (ProbeState::Available, None, None, None)
            } else {
                mode_unprobed(mode)
            }
        }
    }
}

/// A dedicated-account session presents a virtual display matching the observed built-in panel
/// geometry, backing scale, refresh cadence (including 120 Hz) and notch safe area. The mode
/// supplies only this presentation; all facts still come from the accepted panel observation.
fn virtual_display_matching_panel(
    fallback: DisplayDescriptor,
    panel: &PhysicalPanelFacts,
) -> DisplayDescriptor {
    let Some(observed) = panel.display.as_ref() else {
        return fallback;
    };
    let notch = observed.notch.or(panel.notch);
    DisplayDescriptor {
        kind: DisplayKind::VirtualDisplay,
        physical: false,
        width_pt: observed.width_pt,
        height_pt: observed.height_pt,
        backing_scale: observed.backing_scale,
        refresh_hz: observed.refresh_hz,
        safe_area_top_pt: observed.safe_area_top_pt,
        notch,
    }
}

pub fn observe(mode: ModeId, facts: &HostFacts, policy: ObservationPolicy) -> ModeObservation {
    observe_with_app_cooperation(mode, facts, policy, AppCooperation::Unknown)
}

pub fn observe_with_sources(
    mode: ModeId,
    facts: &HostFacts,
    policy: ObservationPolicy,
) -> ModeObservation {
    observe_with_app_cooperation(mode, facts, policy, AppCooperation::Unknown)
}

pub fn observe_with_app_cooperation(
    mode: ModeId,
    facts: &HostFacts,
    policy: ObservationPolicy,
    app_cooperation: AppCooperation,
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
        .value_from(policy)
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
    let filtered = facts.observations_from(policy);
    let mut display = spec.display;
    if spec.display.kind == DisplayKind::PhysicalPanel {
        if let Some(panel) = filtered.physical_panel.value() {
            if let Some(observed_display) = &panel.display {
                display = *observed_display;
            }
        }
    } else if let Some(panel) = filtered.physical_panel.value() {
        display = virtual_display_matching_panel(spec.display, panel);
    }
    let presentation = PresentationDescriptor::from_display(display);
    let inputs = CapabilityInputs {
        host: filtered.clone(),
        presentation,
        mechanisms: DeclaredMechanisms::default(),
        app_cooperation,
        isolation: isolation_facts_for(mode, facts, policy),
    };
    let capabilities = resolve_capabilities_from(&inputs, policy);
    let mut warnings = Vec::new();
    let (status, reason_code, reason, remediation) = mode_availability(mode, spec, facts, policy);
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

pub fn modes_report(facts: &HostFacts, policy: ObservationPolicy) -> ModesReport {
    modes_report_with(facts, AppCooperation::Unknown, policy)
}

pub fn modes_report_with(
    facts: &HostFacts,
    app_cooperation: AppCooperation,
    policy: ObservationPolicy,
) -> ModesReport {
    let modes = ModeId::ALL
        .iter()
        .copied()
        .map(|mode| {
            let observation = observe_with_app_cooperation(mode, facts, policy, app_cooperation);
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
        probed: facts.probed(policy),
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
        if requirement.fidelity == Some(CapabilityFidelity::Native) {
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingCapability {
    pub capability: CapabilityId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_fidelity: Option<CapabilityFidelity>,
    pub status: CapabilityStatus,
    #[serde(default)]
    pub observed_fidelity: Option<CapabilityFidelity>,
    #[serde(default)]
    pub expected_fidelity: Option<CapabilityFidelity>,
    #[serde(default)]
    pub mechanism: Option<String>,
    #[serde(default)]
    pub observation_source: Option<ObservationSource>,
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
        status: result.status(),
        observed_fidelity: result.observed_fidelity(),
        expected_fidelity: result.expected_fidelity(),
        mechanism: result.mechanism().map(str::to_owned),
        observation_source: result.observation_source(),
        reason,
        reason_code,
        remediation,
    }
}

fn expected_satisfies(
    expected_fidelity: Option<CapabilityFidelity>,
    required_fidelity: Option<CapabilityFidelity>,
) -> bool {
    match expected_fidelity {
        None => true,
        Some(expected_fidelity) => match required_fidelity {
            Some(CapabilityFidelity::Native) => expected_fidelity == CapabilityFidelity::Native,
            _ => matches!(
                expected_fidelity,
                CapabilityFidelity::Native | CapabilityFidelity::Emulated
            ),
        },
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
                status: CapabilityStatus::Unprobed,
                observed_fidelity: None,
                expected_fidelity: None,
                mechanism: None,
                observation_source: None,
                reason: format!(
                    "mode observation invariant violated: missing capability result for {capability}"
                ),
                reason_code: ErrorCode::HarnessInvariantViolation,
                remediation: String::from(
                    "Rebuild the mode observation through the capability resolver before negotiating.",
                ),
            });
            continue;
        };
        match result.status() {
            CapabilityStatus::Available => {
                let fidelity = result
                    .observed_fidelity()
                    .unwrap_or(CapabilityFidelity::None);
                if matches!(required_fidelity, Some(CapabilityFidelity::Native))
                    && fidelity != CapabilityFidelity::Native
                {
                    let mechanism = result.mechanism().unwrap_or("unknown mechanism");
                    let observed_label = result
                        .observed_fidelity()
                        .map(CapabilityFidelity::as_str)
                        .unwrap_or("simulated");
                    let reason = format!(
                        "requires native fidelity but observed delivery is {observed_label} via {mechanism}"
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
            CapabilityStatus::Unavailable => {
                let reason = result
                    .reason()
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("{capability} is unavailable"));
                missing.push(missing_from_result(
                    capability,
                    required_fidelity,
                    result,
                    ErrorCode::CapabilityMissing,
                    reason,
                    capability_remediation(capability),
                ));
            }
            CapabilityStatus::Unprobed => {
                let expected_fidelity = match &result.state {
                    CapabilityState::Unprobed { expected } => expected.fidelity,
                    _ => None,
                };
                if expected_satisfies(expected_fidelity, required_fidelity) {
                    let reason = result
                        .reason()
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("{capability} host fact not probed"));
                    unprobed.push(missing_from_result(
                        capability,
                        required_fidelity,
                        result,
                        ErrorCode::CapabilityModeUnavailable,
                        reason,
                        capability_remediation(capability),
                    ));
                } else {
                    let expected_label = expected_fidelity
                        .map(|fidelity| fidelity.as_str())
                        .unwrap_or("unknown");
                    let mechanism = result.mechanism().unwrap_or("no declared mechanism");
                    let reason = format!(
                        "expected delivery for {capability} is {expected_label} via {mechanism}, which can never satisfy the requested requirement"
                    );
                    missing.push(missing_from_result(
                        capability,
                        required_fidelity,
                        result,
                        ErrorCode::CapabilityMissing,
                        reason,
                        if matches!(required_fidelity, Some(CapabilityFidelity::Native)) {
                            native_fidelity_remediation(capability)
                        } else {
                            capability_remediation(capability)
                        },
                    ));
                }
            }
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
        observe(self.mode, host, ObservationPolicy::Real)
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

pub fn probe_json(facts: &HostFacts, policy: ObservationPolicy) -> Value {
    let modes: Vec<Value> = ModeId::ALL
        .iter()
        .copied()
        .map(|mode| {
            let obs = observe(mode, facts, policy);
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
        "probed": facts.probed(policy),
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
    use std::collections::BTreeSet;

    fn observed<T>(value: T) -> Observation<T> {
        Observation::observed(value, ObservationSource::HostProbe, 1_700_000_000)
    }

    fn config_observed<T>(value: T) -> Observation<T> {
        Observation::observed(value, ObservationSource::HostConfig, 1_700_000_000)
    }

    fn fully_observed_host(sip: SipPosture) -> HostFacts {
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
            external_network: observed(false),
            audio_output: observed(false),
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
    fn capability_catalog_type_has_no_mode_field_and_resolves_every_id() {
        let CapabilitySpec {
            id,
            id_str,
            description,
        } = CAPABILITY_SPECS[0];
        assert_eq!(id.as_str(), id_str);
        assert!(!description.is_empty());
        let catalog = serde_json::to_value(capability_catalog()).unwrap();
        let keys: BTreeSet<&str> = catalog[0]
            .as_object()
            .expect("catalog entry")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, BTreeSet::from(["description", "id"]));
        let inputs = resolution_inputs(
            ModeId::Twin,
            &HostFacts::unprobed(),
            PresentationDescriptor::virtual_display(DisplayDescriptor::virtual_canonical()),
            DeclaredMechanisms::default(),
            AppCooperation::Unknown,
        );
        let results = resolve_capabilities(&inputs, ObservationPolicy::Real);
        for capability in CapabilityId::ALL {
            assert!(results.contains_key(capability.as_str()));
        }
        assert_eq!(results.len(), CapabilityId::ALL.len());
    }

    #[test]
    fn no_host_observations_yields_all_unprobed_in_every_mode() {
        let report = modes_report(&HostFacts::unprobed(), ObservationPolicy::Real);
        assert!(!report.probed);
        for entry in &report.modes {
            assert_eq!(entry.status, ProbeState::Unprobed);
            for id in CapabilityId::ALL {
                let result = entry
                    .capabilities
                    .get(id.as_str())
                    .expect("resolved capability");
                assert_eq!(
                    result.status(),
                    CapabilityStatus::Unprobed,
                    "mode {} capability {id}",
                    entry.id
                );
                assert_eq!(result.status(), CapabilityStatus::Unprobed);
                assert_eq!(result.fidelity(), None);
                assert!(result.observed_fidelity().is_none());
                assert!(result.observation_source().is_none());
            }
        }
        let twin = report
            .modes
            .iter()
            .find(|entry| entry.id == ModeId::Twin)
            .unwrap();
        assert_eq!(
            twin.capabilities["physical-panel"].expected_fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            twin.capabilities["virtual-display"].expected_fidelity(),
            Some(CapabilityFidelity::Native)
        );
        let shadow = report
            .modes
            .iter()
            .find(|entry| entry.id == ModeId::Shadow)
            .unwrap();
        assert_eq!(
            shadow.capabilities["physical-panel"].expected_fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            shadow.capabilities["virtual-display"].expected_fidelity(),
            Some(CapabilityFidelity::None)
        );
        let value = serde_json::to_value(&twin.capabilities["physical-panel"]).unwrap();
        for key in [
            "status",
            "fidelity",
            "expected_fidelity",
            "mechanism",
            "observation_source",
            "reason",
        ] {
            assert!(value.get(key).is_some(), "missing key {key}: {value}");
        }
        assert_eq!(value["status"], "unprobed");
        assert_eq!(value["fidelity"], Value::Null);
        assert_eq!(value["expected_fidelity"], "emulated");
        assert_eq!(value["observation_source"], Value::Null);
    }

    #[test]
    fn capability_results_do_not_depend_on_mode_except_isolation_and_sip_facts() {
        let host = fully_observed_host(SipPosture::CustomWithoutFs).with_mode_facts(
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
        let baseline = resolve_capabilities(
            &resolution_inputs(
                baseline_mode,
                &host,
                presentation.clone(),
                mechanisms.clone(),
                AppCooperation::InAppAdapter,
            ),
            ObservationPolicy::Real,
        );
        for mode in ModeId::ALL {
            let resolved = resolve_capabilities(
                &resolution_inputs(
                    *mode,
                    &host,
                    presentation.clone(),
                    mechanisms.clone(),
                    AppCooperation::InAppAdapter,
                ),
                ObservationPolicy::Real,
            );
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
        let shadow = resolve_capabilities(
            &resolution_inputs(
                ModeId::Shadow,
                &host,
                presentation.clone(),
                mechanisms.clone(),
                AppCooperation::InAppAdapter,
            ),
            ObservationPolicy::Real,
        );
        let twin = resolve_capabilities(
            &resolution_inputs(
                ModeId::Twin,
                &host,
                presentation.clone(),
                mechanisms.clone(),
                AppCooperation::InAppAdapter,
            ),
            ObservationPolicy::Real,
        );
        let bare = resolve_capabilities(
            &resolution_inputs(
                ModeId::Bare,
                &host,
                presentation.clone(),
                mechanisms.clone(),
                AppCooperation::InAppAdapter,
            ),
            ObservationPolicy::Real,
        );
        assert_eq!(
            shadow["isolated-session"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(
            twin["isolated-session"].status(),
            CapabilityStatus::Available
        );
        assert_eq!(twin["tcc-isolated"].status(), CapabilityStatus::Available);
        assert_eq!(shadow["tcc-isolated"].status(), CapabilityStatus::Available);
        assert_eq!(bare["bare-trim"].status(), CapabilityStatus::Available);
        assert_eq!(twin["bare-trim"].status(), CapabilityStatus::Unprobed);
        assert_eq!(shadow["bare-trim"].status(), CapabilityStatus::Unprobed);
    }

    #[test]
    fn panel_notch_and_virtual_display_results_stay_consistent() {
        let virtual_presentation =
            PresentationDescriptor::virtual_display(DisplayDescriptor::virtual_canonical());
        let unprobed = resolution_inputs(
            ModeId::Twin,
            &HostFacts::unprobed(),
            virtual_presentation.clone(),
            DeclaredMechanisms::default(),
            AppCooperation::NonCooperating,
        );
        let unprobed_results = resolve_capabilities(&unprobed, ObservationPolicy::Real);
        assert_eq!(
            unprobed_results["physical-panel"].status(),
            CapabilityStatus::Unprobed
        );
        assert_eq!(
            unprobed_results["physical-panel"].expected_fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            unprobed_results["hardware-notch"].expected_fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            unprobed_results["virtual-display"].expected_fidelity(),
            Some(CapabilityFidelity::Native)
        );

        let observed_host = fully_observed_host(SipPosture::Full);
        let observed_case = resolution_inputs(
            ModeId::Twin,
            &observed_host,
            virtual_presentation.clone(),
            DeclaredMechanisms::default(),
            AppCooperation::NonCooperating,
        );
        let observed_results = resolve_capabilities(&observed_case, ObservationPolicy::Real);
        assert_eq!(
            observed_results["physical-panel"].status(),
            CapabilityStatus::Available
        );
        assert_eq!(
            observed_results["physical-panel"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            observed_results["physical-panel"].observation_source(),
            Some(ObservationSource::HostProbe)
        );
        assert_eq!(
            observed_results["virtual-display"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            observed_results["hardware-notch"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );

        let mut no_virtual = observed_host.clone();
        no_virtual.virtual_display_support = observed(false);
        let unsupported = resolve_capabilities(
            &resolution_inputs(
                ModeId::Twin,
                &no_virtual,
                virtual_presentation.clone(),
                DeclaredMechanisms::default(),
                AppCooperation::NonCooperating,
            ),
            ObservationPolicy::Real,
        );
        for id in ["physical-panel", "hardware-notch", "virtual-display"] {
            assert_eq!(
                unsupported[id].status(),
                CapabilityStatus::Unavailable,
                "{id}"
            );
        }
    }

    #[test]
    fn observed_resolution_covers_delivery_mechanisms_and_availability_facts() {
        let mut host = fully_observed_host(SipPosture::Full);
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
        host.modes.insert(
            ModeId::Shadow,
            ModeFacts {
                enabled: config_observed(true),
                ..ModeFacts::default()
            },
        );
        let mut shadow_host = host.clone();
        shadow_host.adapter_handshake = observed(false);
        let shadow = observe(ModeId::Shadow, &shadow_host, ObservationPolicy::Real);
        assert_eq!(
            shadow.capabilities["physical-panel"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            shadow.capabilities["hardware-notch"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            shadow.capabilities["virtual-display"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(shadow.display.width_pt, Some(1512));
        assert_eq!(
            shadow.capabilities["pointer-input"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            shadow.capabilities["pointer-input"].mechanism(),
            Some("Accessibility action on a non-cooperating app")
        );
        assert_eq!(
            shadow.capabilities["app-foreground"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(
            shadow.capabilities["real-cursor"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(
            shadow.capabilities["isolated-session"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(
            shadow.capabilities["notifications-dismiss"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            shadow.capabilities["tcc-isolated"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            shadow.capabilities["external-network"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(
            shadow.capabilities["audio-output"].status(),
            CapabilityStatus::Unavailable
        );

        let twin_inputs = resolution_inputs(
            ModeId::Twin,
            &host,
            PresentationDescriptor::virtual_display(DisplayDescriptor::virtual_canonical()),
            DeclaredMechanisms::default(),
            AppCooperation::InAppAdapter,
        );
        let twin = resolve_capabilities(&twin_inputs, ObservationPolicy::Real);
        assert_eq!(
            twin["pointer-input"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            twin["real-cursor"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            twin["app-foreground"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            twin["isolated-session"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            twin["tcc-isolated"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            twin["notifications-dismiss"].fidelity(),
            Some(CapabilityFidelity::Native)
        );

        let mut no_ax = host.clone();
        no_ax.accessibility = observed(false);
        no_ax.adapter_handshake = observed(false);
        let shadow_no_ax = observe(ModeId::Shadow, &no_ax, ObservationPolicy::Real);
        assert_eq!(
            shadow_no_ax.capabilities["pointer-input"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(shadow_no_ax.capabilities["pointer-input"].fidelity(), None);

        let mut notchless = host.clone();
        notchless.physical_panel = observed(PhysicalPanelFacts {
            physical: true,
            builtin: true,
            notch: Some(false),
            display: None,
        });
        let notchless_shadow = observe(ModeId::Shadow, &notchless, ObservationPolicy::Real);
        assert_eq!(
            notchless_shadow.capabilities["hardware-notch"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
    }

    #[test]
    fn unprobed_capabilities_only_report_expected_never_observed() {
        let host = HostFacts {
            sip_posture: observed(SipPosture::Full),
            ..HostFacts::default()
        };
        let shadow = observe(
            ModeId::Shadow,
            &shadow_facts_for(&host),
            ObservationPolicy::Real,
        );
        assert_eq!(
            shadow.capabilities["physical-panel"].status(),
            CapabilityStatus::Unprobed
        );
        assert_eq!(
            shadow.capabilities["physical-panel"].expected_fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(shadow.capabilities["physical-panel"].fidelity(), None);

        let twin = observe(ModeId::Twin, &host, ObservationPolicy::Real);
        assert_eq!(
            twin.capabilities["physical-panel"].status(),
            CapabilityStatus::Unprobed
        );
        assert_eq!(
            twin.capabilities["physical-panel"].expected_fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            twin.capabilities["full-sip"].fidelity(),
            Some(CapabilityFidelity::Native)
        );

        let unprobed = HostFacts {
            sip_posture: Observation::observed(
                SipPosture::Full,
                ObservationSource::Evidence,
                1_700_000_000,
            ),
            ..HostFacts::default()
        };
        let recovered = observe(ModeId::Twin, &unprobed, ObservationPolicy::Real);
        assert_eq!(recovered.status, ProbeState::Unprobed);
        assert_eq!(recovered.sip.posture, SipPosture::Unknown);
        assert_eq!(
            recovered.capabilities["full-sip"].status(),
            CapabilityStatus::Unprobed
        );
    }

    fn shadow_facts_for(host: &HostFacts) -> HostFacts {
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
    fn console_expected_delivery_matrix_follows_app_cooperation() {
        let console = PresentationDescriptor::console(DisplayDescriptor::physical_unprobed());
        let expected = |cooperation: AppCooperation, id: &str| {
            resolve_capabilities(
                &resolution_inputs(
                    ModeId::Shadow,
                    &HostFacts::unprobed(),
                    console.clone(),
                    DeclaredMechanisms::default(),
                    cooperation,
                ),
                ObservationPolicy::Real,
            )[id]
                .clone()
        };
        for id in ["pointer-input", "keyboard-input", "input-unicode"] {
            let unknown = expected(AppCooperation::Unknown, id);
            assert_eq!(unknown.status(), CapabilityStatus::Unprobed);
            assert_eq!(unknown.expected_fidelity(), None);
            let mechanism = unknown.mechanism().unwrap_or_default();
            assert!(mechanism.contains("in-app adapter"), "{id}: {mechanism}");
            assert!(mechanism.contains("Accessibility"), "{id}: {mechanism}");
            assert!(unknown
                .reason()
                .unwrap_or_default()
                .contains("depends on app cooperation"));
            let noncooperating = expected(AppCooperation::NonCooperating, id);
            assert_eq!(
                noncooperating.expected_fidelity(),
                Some(CapabilityFidelity::Emulated)
            );
            assert!(noncooperating
                .mechanism()
                .unwrap_or_default()
                .contains("Accessibility"));
            let cooperating = expected(AppCooperation::InAppAdapter, id);
            assert_eq!(
                cooperating.expected_fidelity(),
                Some(CapabilityFidelity::Native)
            );
            assert!(cooperating
                .mechanism()
                .unwrap_or_default()
                .contains("in-app adapter"));
        }
        for id in ["app-foreground", "real-cursor"] {
            let unknown = expected(AppCooperation::Unknown, id);
            assert_eq!(unknown.status(), CapabilityStatus::Unprobed);
            assert_eq!(unknown.expected_fidelity(), None);
            let mechanism = unknown.mechanism().unwrap_or_default();
            assert!(mechanism.contains("in-app adapter"), "{id}: {mechanism}");
            assert!(mechanism.contains("none"), "{id}: {mechanism}");
            assert!(unknown
                .reason()
                .unwrap_or_default()
                .contains("depends on app cooperation"));
            let noncooperating = expected(AppCooperation::NonCooperating, id);
            assert_eq!(
                noncooperating.expected_fidelity(),
                Some(CapabilityFidelity::None)
            );
            let cooperating = expected(AppCooperation::InAppAdapter, id);
            assert_eq!(
                cooperating.expected_fidelity(),
                Some(CapabilityFidelity::Emulated)
            );
        }
        let dismiss_coop = expected(AppCooperation::InAppAdapter, "notifications-dismiss");
        let dismiss_unknown = expected(AppCooperation::Unknown, "notifications-dismiss");
        let dismiss_none = expected(AppCooperation::NonCooperating, "notifications-dismiss");
        assert_ne!(dismiss_coop.mechanism(), dismiss_none.mechanism());
        assert!(dismiss_unknown
            .mechanism()
            .unwrap_or_default()
            .contains("in-app adapter"));
        assert!(dismiss_unknown
            .mechanism()
            .unwrap_or_default()
            .contains("shared"));
    }

    #[test]
    fn observed_console_cooperation_and_handshake_select_adapter_mechanisms() {
        let console = PresentationDescriptor::console(DisplayDescriptor::physical_unprobed());
        let host = HostFacts {
            pointer_input: observed(true),
            keyboard_input: observed(true),
            text_input: observed(true),
            cursor_readback: observed(true),
            accessibility: observed(true),
            gui_session: observed(true),
            notifications: observed(true),
            ..HostFacts::default()
        };
        let cooperating = resolution_inputs(
            ModeId::Shadow,
            &host,
            console.clone(),
            DeclaredMechanisms::default(),
            AppCooperation::InAppAdapter,
        );
        let results = resolve_capabilities(&cooperating, ObservationPolicy::Real);
        assert_eq!(
            results["pointer-input"].status(),
            CapabilityStatus::Available
        );
        assert_eq!(
            results["pointer-input"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert!(results["pointer-input"]
            .mechanism()
            .unwrap_or_default()
            .contains("in-app adapter"));
        assert_eq!(
            results["keyboard-input"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            results["input-unicode"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            results["app-foreground"].status(),
            CapabilityStatus::Available
        );
        assert_eq!(
            results["app-foreground"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(results["real-cursor"].status(), CapabilityStatus::Available);
        assert_eq!(
            results["real-cursor"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            results["real-cursor"].observation_source(),
            Some(ObservationSource::HostProbe)
        );
        assert_eq!(
            results["notifications-dismiss"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );

        let noncooperating = resolution_inputs(
            ModeId::Shadow,
            &host,
            console.clone(),
            DeclaredMechanisms::default(),
            AppCooperation::NonCooperating,
        );
        let results = resolve_capabilities(&noncooperating, ObservationPolicy::Real);
        assert_eq!(
            results["pointer-input"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert!(results["pointer-input"]
            .mechanism()
            .unwrap_or_default()
            .contains("Accessibility"));
        assert_eq!(
            results["app-foreground"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(
            results["real-cursor"].status(),
            CapabilityStatus::Unavailable
        );

        let mut handshake_host = host.clone();
        handshake_host.adapter_handshake = observed(true);
        let unknown_manifest = resolution_inputs(
            ModeId::Shadow,
            &handshake_host,
            console.clone(),
            DeclaredMechanisms::default(),
            AppCooperation::Unknown,
        );
        let results = resolve_capabilities(&unknown_manifest, ObservationPolicy::Real);
        assert_eq!(
            results["pointer-input"].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            results["real-cursor"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );

        handshake_host.adapter_handshake = observed(false);
        let rejected = resolve_capabilities(
            &resolution_inputs(
                ModeId::Shadow,
                &handshake_host,
                console.clone(),
                DeclaredMechanisms::default(),
                AppCooperation::InAppAdapter,
            ),
            ObservationPolicy::Real,
        );
        assert_eq!(
            rejected["pointer-input"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            rejected["real-cursor"].status(),
            CapabilityStatus::Unavailable
        );

        let unknown_no_handshake = resolve_capabilities(
            &resolution_inputs(
                ModeId::Shadow,
                &host,
                console,
                DeclaredMechanisms::default(),
                AppCooperation::Unknown,
            ),
            ObservationPolicy::Real,
        );
        assert_eq!(
            unknown_no_handshake["pointer-input"].status(),
            CapabilityStatus::Unprobed
        );
        assert_eq!(
            unknown_no_handshake["pointer-input"].expected_fidelity(),
            None
        );
        assert_eq!(
            unknown_no_handshake["app-foreground"].status(),
            CapabilityStatus::Unprobed
        );
    }

    #[test]
    fn virtual_hardware_notch_uses_one_declared_mechanism_predicate() {
        let presentation =
            PresentationDescriptor::virtual_display(DisplayDescriptor::virtual_canonical());
        let observed_host = HostFacts {
            virtual_display_support: observed(true),
            ..HostFacts::default()
        };
        for (virtual_display, synthesized_notch, expected_fidelity, observed_status) in [
            (
                true,
                true,
                CapabilityFidelity::Emulated,
                CapabilityStatus::Available,
            ),
            (
                true,
                false,
                CapabilityFidelity::None,
                CapabilityStatus::Unavailable,
            ),
            (
                false,
                true,
                CapabilityFidelity::None,
                CapabilityStatus::Unavailable,
            ),
            (
                false,
                false,
                CapabilityFidelity::None,
                CapabilityStatus::Unavailable,
            ),
        ] {
            let mechanisms = DeclaredMechanisms {
                virtual_display,
                synthesized_notch_geometry: synthesized_notch,
                ..DeclaredMechanisms::default()
            };
            let unprobed = resolve_capabilities(
                &resolution_inputs(
                    ModeId::Twin,
                    &HostFacts::unprobed(),
                    presentation.clone(),
                    mechanisms.clone(),
                    AppCooperation::Unknown,
                ),
                ObservationPolicy::Real,
            );
            let expected = &unprobed["hardware-notch"];
            assert_eq!(expected.status(), CapabilityStatus::Unprobed);
            assert_eq!(
                expected.expected_fidelity(),
                Some(expected_fidelity),
                "virtual_display={virtual_display} synthesized_notch={synthesized_notch}"
            );
            let observed_results = resolve_capabilities(
                &resolution_inputs(
                    ModeId::Twin,
                    &observed_host,
                    presentation.clone(),
                    mechanisms,
                    AppCooperation::Unknown,
                ),
                ObservationPolicy::Real,
            );
            assert_eq!(
                observed_results["hardware-notch"].status(),
                observed_status,
                "virtual_display={virtual_display} synthesized_notch={synthesized_notch}"
            );
        }
    }

    #[test]
    fn negotiation_refuses_static_expected_mismatch_and_observed_mismatch() {
        let twin = observe(
            ModeId::Twin,
            &facts(SipPosture::CustomWithoutFs),
            ObservationPolicy::Real,
        );
        let default_check = negotiate(
            &twin,
            &RequirementSet::from_caps([CapabilityId::PhysicalPanel]),
        );
        assert!(!default_check.satisfied);
        assert!(default_check.missing.is_empty());
        assert_eq!(default_check.unprobed.len(), 1);
        assert_eq!(default_check.unprobed[0].status, CapabilityStatus::Unprobed);
        assert_eq!(
            default_check.unprobed[0].expected_fidelity,
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(default_check.unprobed[0].observed_fidelity, None);

        let static_native = negotiate(
            &twin,
            &RequirementSet::from_requirements([CapabilityRequirement::native(
                CapabilityId::PhysicalPanel,
            )]),
        );
        assert!(!static_native.satisfied);
        assert!(static_native.unprobed.is_empty());
        let missing = &static_native.missing[0];
        assert_eq!(missing.capability, CapabilityId::PhysicalPanel);
        assert_eq!(missing.status, CapabilityStatus::Unprobed);
        assert_eq!(missing.required_fidelity, Some(CapabilityFidelity::Native));
        assert_eq!(missing.observed_fidelity, None);
        assert_eq!(
            missing.expected_fidelity,
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(missing.observation_source, None);
        assert!(missing.mechanism.is_some());
        assert!(missing.reason.contains("expected"));
        assert!(missing.reason.contains("never satisfy"));
        assert!(missing.remediation.contains("fidelity: native"));

        let mut host = fully_observed_host(SipPosture::Full);
        host.physical_panel = observed(PhysicalPanelFacts {
            physical: true,
            builtin: true,
            notch: Some(true),
            display: None,
        });
        let shadow = observe(
            ModeId::Shadow,
            &shadow_facts_for(&host),
            ObservationPolicy::Real,
        );
        let native_ok = negotiate(
            &shadow,
            &RequirementSet::from_requirements([CapabilityRequirement::native(
                CapabilityId::PhysicalPanel,
            )]),
        );
        assert!(native_ok.satisfied, "{:?}", native_ok.missing);

        let observed_twin = observe(ModeId::Twin, &host, ObservationPolicy::Real);
        let observed_native = negotiate(
            &observed_twin,
            &RequirementSet::from_requirements([CapabilityRequirement::native(
                CapabilityId::PhysicalPanel,
            )]),
        );
        assert!(!observed_native.satisfied);
        assert!(observed_native.unprobed.is_empty());
        let missing = &observed_native.missing[0];
        assert_eq!(missing.status, CapabilityStatus::Available);
        assert_eq!(
            missing.observed_fidelity,
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(missing.expected_fidelity, None);
        assert!(missing.reason.contains("observed"));
        assert_eq!(
            missing.observation_source,
            Some(ObservationSource::HostProbe)
        );

        let external = negotiate(
            &twin,
            &RequirementSet::from_caps([CapabilityId::ExternalNetwork]),
        );
        assert!(!external.satisfied);
        assert_eq!(external.missing[0].status, CapabilityStatus::Unprobed);
        assert_eq!(
            external.missing[0].expected_fidelity,
            Some(CapabilityFidelity::None)
        );
    }

    #[test]
    fn negotiation_fails_invariant_when_observation_lacks_capability_result() {
        let mut observation = observe(
            ModeId::Twin,
            &fully_observed_host(SipPosture::Full),
            ObservationPolicy::Real,
        );
        observation.capabilities.remove("gui");
        let check = negotiate(
            &observation,
            &RequirementSet::from_caps([CapabilityId::Gui]),
        );
        assert!(!check.satisfied);
        assert_eq!(check.missing.len(), 1);
        assert_eq!(
            check.missing[0].reason_code,
            ErrorCode::HarnessInvariantViolation
        );
        assert!(check.missing[0].reason.contains("invariant"));
    }

    #[test]
    fn host_facts_cannot_claim_probed_without_a_host_observation() {
        let unprobed = HostFacts::default();
        assert!(!unprobed.probed(ObservationPolicy::Real));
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
        assert!(!config_only.probed(ObservationPolicy::Real));
        assert_eq!(
            observe(ModeId::Shadow, &config_only, ObservationPolicy::Real).status,
            ProbeState::Unprobed
        );
        let host_observed = HostFacts {
            sip_posture: observed(SipPosture::Full),
            ..HostFacts::default()
        };
        assert!(host_observed.probed(ObservationPolicy::Real));
        assert_eq!(
            observe(ModeId::Twin, &host_observed, ObservationPolicy::Real).status,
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
        assert!(!recovered_only.probed(ObservationPolicy::Real));
        let twin = observe(ModeId::Twin, &recovered_only, ObservationPolicy::Real);
        assert_eq!(twin.status, ProbeState::Unprobed);
        assert_eq!(twin.sip.posture, SipPosture::Unknown);
        assert!(!twin.sip.observed);
        assert_eq!(
            twin.capability(CapabilityId::FullSip)
                .map(|cap| cap.status()),
            Some(CapabilityStatus::Unprobed)
        );
        let serialized = serde_json::to_value(&recovered_only).unwrap();
        assert_eq!(serialized["sip_posture"]["source"], "evidence");
        let probe = probe_json(&recovered_only, ObservationPolicy::Real);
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
            let shadow = observe(ModeId::Shadow, &facts, ObservationPolicy::Real);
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
                observe(ModeId::Shadow, &facts, ObservationPolicy::Real).status,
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
        let observed_bare = observe(ModeId::Bare, &bare, ObservationPolicy::Real);
        assert_eq!(observed_bare.status, ProbeState::Unprobed);
        assert_eq!(
            observed_bare
                .capability(CapabilityId::BareTrim)
                .map(|cap| cap.status()),
            Some(CapabilityStatus::Unprobed)
        );
        bare.modes
            .get_mut(&ModeId::Bare)
            .expect("bare facts")
            .login_safe_validated = observed(true);
        let observed_bare = observe(ModeId::Bare, &bare, ObservationPolicy::Real);
        assert_eq!(observed_bare.status, ProbeState::Available);
        assert_eq!(
            observed_bare
                .capability(CapabilityId::BareTrim)
                .map(|cap| cap.fidelity()),
            Some(Some(CapabilityFidelity::Native))
        );

        for (enabled_source, consent_source) in [
            (ObservationSource::Evidence, ObservationSource::Operator),
            (ObservationSource::HostConfig, ObservationSource::Stagefile),
            (ObservationSource::Stagefile, ObservationSource::HostConfig),
            (ObservationSource::HostProbe, ObservationSource::Operator),
            (ObservationSource::HostConfig, ObservationSource::HostProbe),
        ] {
            let mut invalid = bare.clone();
            let mode_facts = invalid.modes.get_mut(&ModeId::Bare).expect("bare facts");
            mode_facts.enabled = Observation::observed(true, enabled_source, 1);
            mode_facts.consent_valid = Observation::observed(true, consent_source, 1);
            assert_eq!(
                observe(ModeId::Bare, &invalid, ObservationPolicy::Real).status,
                ProbeState::Unprobed,
                "enabled={enabled_source:?} consent={consent_source:?}"
            );
        }
    }

    #[test]
    fn twin_allowed_on_custom_without_fs_and_bare_requires_exact_posture_consent_validation() {
        let twin = observe(
            ModeId::Twin,
            &facts(SipPosture::CustomWithoutFs),
            ObservationPolicy::Real,
        );
        assert!(twin.available);
        assert_eq!(twin.sip.posture, SipPosture::CustomWithoutFs);
        assert!(twin.sip.satisfied);

        let bare = observe(
            ModeId::Bare,
            &bare_facts(SipPosture::CustomWithoutFs),
            ObservationPolicy::Real,
        );
        assert!(bare.available, "{:?}", bare.reason_code);
        assert!(bare.sip.satisfied);
        assert_eq!(
            bare.capability(CapabilityId::BareTrim)
                .map(|cap| cap.status()),
            Some(CapabilityStatus::Available)
        );

        let wrong_sip = observe(
            ModeId::Bare,
            &facts(SipPosture::Full),
            ObservationPolicy::Real,
        );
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
            ObservationPolicy::Real,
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
            ObservationPolicy::Real,
        );
        assert!(!unvalidated.available);
        assert_eq!(
            unvalidated.reason_code,
            Some(ErrorCode::CapabilityModeUnavailable)
        );
    }

    #[test]
    fn modes_report_distinguishes_unprobed_from_negative_observed_facts() {
        let negative = HostFacts {
            sip_posture: observed(SipPosture::Full),
            gui_session: observed(false),
            ..HostFacts::default()
        }
        .with_mode_facts(
            ModeId::Shadow,
            ModeFacts {
                enabled: config_observed(false),
                ..ModeFacts::default()
            },
        );
        let report = modes_report(&negative, ObservationPolicy::Real);
        let shadow = report
            .modes
            .iter()
            .find(|entry| entry.id == ModeId::Shadow)
            .unwrap();
        assert_eq!(shadow.status, ProbeState::Unavailable);
        assert_eq!(shadow.reason_code, Some(ErrorCode::PolicyShadowDisabled));
        assert!(shadow.remediation.is_some());
        assert_eq!(
            shadow.capabilities["gui"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(
            shadow.capabilities["full-sip"].status(),
            CapabilityStatus::Available
        );
        let twin = report
            .modes
            .iter()
            .find(|entry| entry.id == ModeId::Twin)
            .unwrap();
        assert_eq!(twin.status, ProbeState::Available);
        assert!(twin.available);
        assert_eq!(
            twin.capabilities["gui"].status(),
            CapabilityStatus::Unavailable
        );
        assert_eq!(
            twin.capabilities["pointer-input"].status(),
            CapabilityStatus::Unprobed
        );
        let bare = report
            .modes
            .iter()
            .find(|entry| entry.id == ModeId::Bare)
            .unwrap();
        assert_eq!(bare.status, ProbeState::Unavailable);
        assert_eq!(
            bare.reason_code,
            Some(ErrorCode::CapabilitySipPostureMismatch)
        );
    }

    #[test]
    fn metadata_schema_serializes_and_contains_no_identifiers() {
        let host = fully_observed_host(SipPosture::CustomWithoutFs).with_mode_facts(
            ModeId::Bare,
            ModeFacts {
                enabled: config_observed(true),
                consent_valid: config_observed(true),
                login_safe_validated: observed(true),
            },
        );
        let observation = observe(ModeId::Bare, &host, ObservationPolicy::Real);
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
            value["capabilities"]["physical-panel"]["status"],
            "available"
        );
        assert_eq!(
            value["capabilities"]["physical-panel"]["fidelity"],
            "emulated"
        );
        assert_eq!(
            value["capabilities"]["physical-panel"]["observation_source"],
            "host_probe"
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
    fn mode_contract_trait_negotiates_and_builds_metadata_without_side_effects() {
        let contract = BuiltinModeContract::new(ModeId::Twin);
        let observation = contract.probe(&fully_observed_host(SipPosture::Full));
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

    #[test]
    fn capability_result_deserialization_rejects_inconsistent_status_and_sources() {
        let valid_available: CapabilityResult = serde_json::from_value(serde_json::json!({
            "status": "available",
            "fidelity": "native",
            "expected_fidelity": null,
            "mechanism": "Aqua GUI session",
            "observation_source": "host_probe",
            "reason": null
        }))
        .expect("valid available");
        assert_eq!(valid_available.status(), CapabilityStatus::Available);
        let valid_unprobed: CapabilityResult = serde_json::from_value(serde_json::json!({
            "status": "unprobed",
            "fidelity": null,
            "expected_fidelity": "emulated",
            "mechanism": "virtual display",
            "observation_source": null,
            "reason": "host observation not probed"
        }))
        .expect("valid unprobed");
        assert_eq!(valid_unprobed.status(), CapabilityStatus::Unprobed);

        for source in ["evidence", "stagefile"] {
            let bad_available = serde_json::from_value::<CapabilityResult>(serde_json::json!({
                "status": "available",
                "fidelity": "native",
                "expected_fidelity": null,
                "mechanism": "Aqua GUI session",
                "observation_source": source,
                "reason": null
            }));
            assert!(bad_available.is_err(), "available accepted source {source}");
            let bad_unavailable = serde_json::from_value::<CapabilityResult>(serde_json::json!({
                "status": "unavailable",
                "fidelity": null,
                "expected_fidelity": null,
                "mechanism": null,
                "observation_source": source,
                "reason": "host has no Aqua GUI session"
            }));
            assert!(
                bad_unavailable.is_err(),
                "unavailable accepted source {source}"
            );
        }
        let simulated_available = serde_json::from_value::<CapabilityResult>(serde_json::json!({
            "status": "available",
            "fidelity": null,
            "expected_fidelity": null,
            "mechanism": "Aqua GUI session",
            "observation_source": "simulated",
            "reason": null
        }));
        assert!(
            simulated_available.is_ok(),
            "simulated null-fidelity result must parse"
        );
        let simulated_native = serde_json::from_value::<CapabilityResult>(serde_json::json!({
            "status": "available",
            "fidelity": "native",
            "expected_fidelity": null,
            "mechanism": "Aqua GUI session",
            "observation_source": "simulated",
            "reason": null
        }));
        assert!(
            simulated_native.is_err(),
            "simulated native result must be rejected"
        );
        let simulated_unavailable = serde_json::from_value::<CapabilityResult>(serde_json::json!({
            "status": "unavailable",
            "fidelity": null,
            "expected_fidelity": null,
            "mechanism": null,
            "observation_source": "simulated",
            "reason": "host has no Aqua GUI session"
        }));
        assert!(
            simulated_unavailable.is_ok(),
            "simulated unavailable result must parse"
        );
        for payload in [
            serde_json::json!({
                "status": "available",
                "fidelity": null,
                "expected_fidelity": null,
                "mechanism": "m",
                "observation_source": "host_probe",
                "reason": null
            }),
            serde_json::json!({
                "status": "available",
                "fidelity": "none",
                "expected_fidelity": null,
                "mechanism": "m",
                "observation_source": "host_probe",
                "reason": null
            }),
            serde_json::json!({
                "status": "available",
                "fidelity": "native",
                "expected_fidelity": "native",
                "mechanism": "m",
                "observation_source": "host_probe",
                "reason": null
            }),
            serde_json::json!({
                "status": "available",
                "fidelity": "native",
                "expected_fidelity": null,
                "mechanism": "m",
                "observation_source": "host_probe",
                "reason": "should not be set"
            }),
            serde_json::json!({
                "status": "unavailable",
                "fidelity": "emulated",
                "expected_fidelity": null,
                "mechanism": null,
                "observation_source": "host_probe",
                "reason": "absent"
            }),
            serde_json::json!({
                "status": "unavailable",
                "fidelity": null,
                "expected_fidelity": "emulated",
                "mechanism": null,
                "observation_source": "host_probe",
                "reason": "absent"
            }),
            serde_json::json!({
                "status": "unavailable",
                "fidelity": null,
                "expected_fidelity": null,
                "mechanism": "m",
                "observation_source": "host_probe",
                "reason": "absent"
            }),
            serde_json::json!({
                "status": "unavailable",
                "fidelity": null,
                "expected_fidelity": null,
                "mechanism": null,
                "observation_source": "host_probe",
                "reason": null
            }),
            serde_json::json!({
                "status": "unprobed",
                "fidelity": "native",
                "expected_fidelity": "native",
                "mechanism": "m",
                "observation_source": null,
                "reason": null
            }),
            serde_json::json!({
                "status": "unprobed",
                "fidelity": null,
                "expected_fidelity": "native",
                "mechanism": "m",
                "observation_source": "host_probe",
                "reason": null
            }),
            serde_json::json!({
                "status": "unprobed",
                "fidelity": null,
                "expected_fidelity": null,
                "mechanism": "m",
                "observation_source": null,
                "reason": null
            }),
        ] {
            assert!(
                serde_json::from_value::<CapabilityResult>(payload.clone()).is_err(),
                "accepted invalid payload {payload}"
            );
        }
    }

    #[test]
    fn capability_requirement_deserialization_accepts_only_native_fidelity() {
        let plain: CapabilityRequirement =
            serde_json::from_value(serde_json::json!("gui")).expect("plain requirement");
        assert_eq!(plain.capability, CapabilityId::Gui);
        assert_eq!(plain.fidelity(), None);
        let native: CapabilityRequirement = serde_json::from_value(serde_json::json!({
            "capability": "physical-panel",
            "fidelity": "native"
        }))
        .expect("native requirement");
        assert_eq!(native.capability, CapabilityId::PhysicalPanel);
        assert_eq!(native.fidelity(), Some(CapabilityFidelity::Native));
        for fidelity in ["emulated", "none", "strong"] {
            let invalid = serde_json::from_value::<CapabilityRequirement>(serde_json::json!({
                "capability": "physical-panel",
                "fidelity": fidelity
            }));
            assert!(invalid.is_err(), "accepted requirement fidelity {fidelity}");
        }
        let set = RequirementSet::from_requirements([native]);
        assert_eq!(
            set.requirements
                .get(&CapabilityId::PhysicalPanel)
                .copied()
                .flatten(),
            Some(CapabilityFidelity::Native)
        );
    }

    #[test]
    fn capability_result_wire_shape_round_trips_both_states() {
        for payload in [
            serde_json::json!({
                "status": "available",
                "fidelity": "native",
                "expected_fidelity": null,
                "mechanism": "Aqua GUI session",
                "observation_source": "host_probe",
                "reason": null
            }),
            serde_json::json!({
                "status": "unavailable",
                "fidelity": null,
                "expected_fidelity": null,
                "mechanism": null,
                "observation_source": "host_probe",
                "reason": "host has no Aqua GUI session"
            }),
            serde_json::json!({
                "status": "unprobed",
                "fidelity": null,
                "expected_fidelity": "emulated",
                "mechanism": "virtual display",
                "observation_source": null,
                "reason": null
            }),
        ] {
            let result: CapabilityResult =
                serde_json::from_value(payload.clone()).expect("valid wire result");
            assert_eq!(serde_json::to_value(&result).unwrap(), payload);
        }
        assert!(
            serde_json::from_value::<CapabilityResult>(serde_json::json!({
                "status": "available",
                "fidelity": null,
                "expected_fidelity": null,
                "mechanism": "x",
                "observation_source": "host_probe",
                "reason": null
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<CapabilityResult>(serde_json::json!({
                "status": "unavailable",
                "fidelity": "native",
                "expected_fidelity": null,
                "mechanism": null,
                "observation_source": "host_probe",
                "reason": "x"
            }))
            .is_err()
        );
    }
    #[test]
    fn simulated_capabilities_use_null_fidelity_and_reject_native_claims() {
        let simulated_source = SIMULATED_OBSERVATION_SOURCES[0];
        let facts = HostFacts {
            gui_session: Observation::observed(true, simulated_source, 1_700_000_000),
            ..HostFacts::default()
        };
        let inputs = resolution_inputs(
            ModeId::Twin,
            &facts,
            PresentationDescriptor::console(DisplayDescriptor::physical_unprobed()),
            DeclaredMechanisms::default(),
            AppCooperation::Unknown,
        );
        let result = resolve_capability(CapabilityId::Gui, &inputs, ObservationPolicy::Simulated);
        assert_eq!(result.observation_source(), Some(simulated_source));
        assert_eq!(result.fidelity(), None);
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["status"], "available");
        assert_eq!(value["observation_source"], "simulated");
        assert_eq!(value["fidelity"], Value::Null);

        let rejected: Result<CapabilityResult, _> = serde_json::from_value(serde_json::json!({
            "status": "available",
            "fidelity": "native",
            "expected_fidelity": null,
            "mechanism": "fake",
            "observation_source": "simulated",
            "reason": null
        }));
        assert!(
            rejected.is_err(),
            "simulated native wire claim must be rejected"
        );
        let accepted: CapabilityResult = serde_json::from_value(serde_json::json!({
            "status": "available",
            "fidelity": null,
            "expected_fidelity": null,
            "mechanism": "fake",
            "observation_source": "simulated",
            "reason": null
        }))
        .unwrap();
        assert_eq!(accepted.fidelity(), None);

        let observation = observe(ModeId::Twin, &facts, ObservationPolicy::Simulated);
        let check = negotiate(
            &observation,
            &RequirementSet::from_requirements([CapabilityRequirement::native(CapabilityId::Gui)]),
        );
        assert!(!check.satisfied);
        assert_eq!(check.missing.len(), 1);
        assert!(
            check.missing[0].reason.contains("simulated"),
            "{:?}",
            check.missing
        );
    }

    #[test]
    fn twin_virtual_display_matches_observed_panel_geometry_scale_refresh_and_notch_safe_area() {
        let panel_display = DisplayDescriptor {
            kind: DisplayKind::PhysicalPanel,
            physical: true,
            width_pt: Some(1728),
            height_pt: Some(1117),
            backing_scale: Some(2),
            refresh_hz: Some(120),
            safe_area_top_pt: Some(38),
            notch: Some(true),
        };
        let facts = HostFacts {
            sip_posture: observed(SipPosture::Full),
            physical_panel: observed(PhysicalPanelFacts {
                physical: true,
                builtin: true,
                notch: Some(true),
                display: Some(panel_display),
            }),
            virtual_display_support: observed(true),
            ..HostFacts::default()
        };
        let twin = observe(ModeId::Twin, &facts, ObservationPolicy::Real);
        assert_eq!(twin.display.kind, DisplayKind::VirtualDisplay);
        assert!(!twin.display.physical);
        assert_eq!(twin.display.width_pt, Some(1728));
        assert_eq!(twin.display.height_pt, Some(1117));
        assert_eq!(twin.display.backing_scale, Some(2));
        assert_eq!(twin.display.refresh_hz, Some(120));
        assert_eq!(twin.display.safe_area_top_pt, Some(38));
        assert_eq!(twin.display.notch, Some(true));
        assert_eq!(
            twin.capabilities["physical-panel"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            twin.capabilities["hardware-notch"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );

        let unobserved = observe(ModeId::Twin, &HostFacts::default(), ObservationPolicy::Real);
        assert_eq!(unobserved.display, DisplayDescriptor::virtual_canonical());
    }
}
