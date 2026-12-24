use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use super::canonical::{schema_digest, sha256_json};
use super::lock::{status_from, LockStatus, Lockfile, LOCKFILE_NAME};
use super::schema::{
    CaptureSelector, Diagnostic, EnvironmentSpec, HooksSpec, ModesSpec, NormalizedManifest,
    PermissionSeed, ProfileSpec, RetrySpec, SecretRef, StageProfileRef, TestSpec,
};
use super::StagefileError;
use crate::error::{ErrorClass, ErrorCode, Phase, Remediation, RunContext, StageError};
use crate::mode::{
    self, CapabilityFidelity, CapabilityId, CapabilityRequirement, CapabilityResult,
    CapabilityStatus, HostFacts, MissingCapability, ModeId, RequirementSet,
    CAPABILITY_CATALOG_VERSION,
};
use crate::observe::ObservationSource;
use crate::profile::Preset;

pub const PLAN_VERSION: u32 = 1;
pub const PLAN_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideSource {
    Cli,
    Env,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanOverride {
    pub field: String,
    pub source: OverrideSource,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PlanOptions {
    pub modes: Option<Vec<ModeId>>,
    pub profile: Option<String>,
    pub overrides: Vec<PlanOverride>,
    pub probe: Option<HostFacts>,
    pub frozen: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PlanInputs {
    pub files: BTreeMap<String, String>,
    pub lockfile: Option<Lockfile>,
    pub lock_sha256: Option<String>,
    pub scripts_required: bool,
    pub stage_profile_toggles: BTreeMap<String, bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanManifestRef {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanLockRef {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub status: LockStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRequested {
    pub modes: Vec<ModeId>,
    pub profile: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanEnvironment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    pub locale: String,
    pub timezone: String,
    pub keyboard_layout: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_home: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl From<&EnvironmentSpec> for PlanEnvironment {
    fn from(spec: &EnvironmentSpec) -> Self {
        Self {
            display: spec.display.clone(),
            locale: spec
                .locale
                .clone()
                .unwrap_or_else(|| String::from("en_US.UTF-8")),
            timezone: spec.timezone.clone().unwrap_or_else(|| String::from("UTC")),
            keyboard_layout: spec
                .keyboard_layout
                .clone()
                .unwrap_or_else(|| String::from("US")),
            fixture_home: spec.fixture_home.clone(),
            env: spec.env.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanProfile {
    pub name: String,
    pub golden_home: bool,
    #[serde(default)]
    pub permissions: Vec<PermissionSeed>,
    #[serde(default)]
    pub requires: Vec<CapabilityRequirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_profile: Option<StageProfileRef>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretPlan {
    pub env: String,
    #[serde(flatten)]
    pub reference: SecretRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanTest {
    pub order: usize,
    pub name: String,
    pub run: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub timeout_ms: u64,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub requires: Vec<CapabilityRequirement>,
    pub attempts: u32,
    pub retries: RetrySpec,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_artifacts: Vec<String>,
    #[serde(default)]
    pub on_success: Vec<CaptureSelector>,
    #[serde(default)]
    pub on_failure: Vec<CaptureSelector>,
    pub continue_on_failure: bool,
    pub fail_fast: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanMissingCapability {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanModeCapabilities {
    pub supported: bool,
    #[serde(default)]
    pub missing: Vec<PlanMissingCapability>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unprobed: Vec<PlanMissingCapability>,
    #[serde(default)]
    pub results: BTreeMap<String, CapabilityResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatrixTestStatus {
    Runnable,
    NotApplicable,
    DependencySkipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixTest {
    pub name: String,
    pub status: MatrixTestStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixEntry {
    pub mode: ModeId,
    pub supported: bool,
    #[serde(default)]
    pub tests: Vec<MatrixTest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRefusal {
    pub code: ErrorCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
    pub remediation: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<CapabilityId>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub plan_version: u32,
    pub plan_format_version: u32,
    pub plan_hash: String,
    pub manifest: PlanManifestRef,
    pub lock: PlanLockRef,
    pub name: String,
    pub requested: PlanRequested,
    #[serde(default)]
    pub overrides: Vec<PlanOverride>,
    pub modes: ModesSpec,
    pub profile: PlanProfile,
    pub environment: PlanEnvironment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<super::schema::AppSpec>,
    #[serde(default)]
    pub secrets: Vec<SecretPlan>,
    pub workspace: super::schema::WorkspaceSpec,
    pub hooks: HooksSpec,
    #[serde(default)]
    pub tests: Vec<PlanTest>,
    #[serde(default)]
    pub capabilities: BTreeMap<String, PlanModeCapabilities>,
    #[serde(default)]
    pub matrix: Vec<MatrixEntry>,
    #[serde(default)]
    pub refusals: Vec<PlanRefusal>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_metadata: Option<crate::mode::ModeMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct PlanOutcome {
    pub plan: Plan,
    pub errors: Vec<StageError>,
}

impl PlanOutcome {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn exit_code(&self) -> u8 {
        if self.errors.is_empty() {
            return 0;
        }
        let mut sorted = self.errors.clone();
        sorted.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        let primary = &sorted[0];
        if primary.code.exit() != 0 {
            return primary.code.exit();
        }
        primary.class.default_exit_code()
    }
}

fn execution_order(tests: &[TestSpec]) -> Vec<usize> {
    let index: BTreeMap<&str, usize> = tests
        .iter()
        .enumerate()
        .map(|(i, test)| (test.name.as_str(), i))
        .collect();
    let mut indegree = vec![0usize; tests.len()];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); tests.len()];
    for (i, test) in tests.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for dependency in &test.depends_on {
            if let Some(&dep_index) = index.get(dependency.as_str()) {
                if seen.insert(dep_index) {
                    indegree[i] += 1;
                    dependents[dep_index].push(i);
                }
            }
        }
    }
    let mut ready: BTreeSet<usize> = (0..tests.len())
        .filter(|index| indegree[*index] == 0)
        .collect();
    let mut order = Vec::new();
    while let Some(index) = ready.iter().next().copied() {
        ready.remove(&index);
        order.push(index);
        for dependent in &dependents[index] {
            indegree[*dependent] -= 1;
            if indegree[*dependent] == 0 {
                ready.insert(*dependent);
            }
        }
    }
    for index in 0..tests.len() {
        if !order.contains(&index) {
            order.push(index);
        }
    }
    order
}

fn stage_profile_has_toggles(
    inputs: &PlanInputs,
    profile_name: &str,
    reference: &StageProfileRef,
) -> bool {
    if let Some(preset) = reference.preset {
        match preset {
            Preset::Lean | Preset::Custom => return false,
            Preset::Realistic => return true,
        }
    }
    if let Some(flag) = inputs.stage_profile_toggles.get(profile_name) {
        return *flag;
    }
    true
}

fn base_requirements(manifest: &NormalizedManifest, profile: &ProfileSpec) -> RequirementSet {
    let mut requirements = RequirementSet::from_requirements(profile.requires.iter().cloned());
    requirements.insert(CapabilityId::Locale);
    if manifest.app.is_some() {
        requirements.insert(CapabilityId::AppLaunch);
    }
    if manifest.environment.display.as_deref() == Some("physical") {
        requirements.insert(CapabilityId::PhysicalPanel);
    }
    for hook in manifest
        .hooks
        .setup
        .iter()
        .chain(manifest.hooks.teardown.iter())
    {
        requirements.extend_requirements(hook.requires.iter().cloned());
    }
    requirements
}

fn suite_requirements(base: &RequirementSet, tests: &[TestSpec]) -> RequirementSet {
    let mut requirements = base.clone();
    for test in tests {
        requirements.extend_requirements(test.requires.iter().cloned());
        for selector in test.on_success.iter().chain(test.on_failure.iter()) {
            if *selector == CaptureSelector::ScreenRecording {
                requirements.insert(CapabilityId::CaptureRecording);
            }
        }
    }
    requirements
}

fn requirement_for_test(test: &TestSpec) -> RequirementSet {
    let mut set = RequirementSet::from_requirements(test.requires.iter().cloned());
    for selector in test.on_success.iter().chain(test.on_failure.iter()) {
        if *selector == CaptureSelector::ScreenRecording {
            set.insert(CapabilityId::CaptureRecording);
        }
    }
    set
}

fn observation_for(
    mode: ModeId,
    facts: &HostFacts,
    app_cooperation: mode::AppCooperation,
) -> mode::ModeObservation {
    mode::observe_with_app_cooperation(mode, facts, mode::REAL_OBSERVATION_SOURCES, app_cooperation)
}

fn mode_metadata_for(
    requested_modes: &[ModeId],
    observations: &BTreeMap<ModeId, mode::ModeObservation>,
    environment: &PlanEnvironment,
    fallback_facts: &HostFacts,
    app_cooperation: mode::AppCooperation,
) -> Option<mode::ModeMetadata> {
    if requested_modes.len() != 1 {
        return None;
    }
    let mode = requested_modes[0];
    let observation = observations
        .get(&mode)
        .cloned()
        .unwrap_or_else(|| observation_for(mode, fallback_facts, app_cooperation));
    let run = RunContext::deterministic("stage.plan");
    let environment_metadata = mode::EnvironmentMetadata::for_run(
        &run.run_id,
        &environment.locale,
        &environment.timezone,
        &environment.keyboard_layout,
    );
    Some(mode::metadata(&run, &observation, &environment_metadata))
}

fn map_requirement_missing(
    missing: &[MissingCapability],
    reason_code: ErrorCode,
) -> Vec<PlanMissingCapability> {
    missing
        .iter()
        .map(|missing| PlanMissingCapability {
            capability: missing.capability,
            required_fidelity: missing.required_fidelity,
            status: missing.status,
            observed_fidelity: missing.observed_fidelity,
            expected_fidelity: missing.expected_fidelity,
            mechanism: missing.mechanism.clone(),
            observation_source: missing.observation_source,
            reason: String::from(reason_code.as_str()),
            detail: Some(missing.reason.clone()),
            remediation: missing.remediation.clone(),
        })
        .collect()
}

fn capability_plan_for(
    observation: &mode::ModeObservation,
    requirements: &RequirementSet,
) -> (PlanModeCapabilities, mode::RequirementCheck) {
    let check = mode::negotiate(observation, requirements);
    let missing = map_requirement_missing(&check.missing, ErrorCode::CapabilityMissing);
    let unprobed = map_requirement_missing(&check.unprobed, ErrorCode::CapabilityModeUnavailable);
    (
        PlanModeCapabilities {
            supported: missing.is_empty(),
            missing,
            unprobed,
            results: observation.capability_results(),
        },
        check,
    )
}

fn matrix_for_mode(
    mode: ModeId,
    observation: &mode::ModeObservation,
    suite_supported: bool,
    mode_blocked_by_option: bool,
    test_order: &[usize],
    tests: &[TestSpec],
    base_requirements: &RequirementSet,
) -> MatrixEntry {
    let base_check = mode::negotiate(observation, base_requirements);
    let mut statuses: BTreeMap<&str, MatrixTestStatus> = BTreeMap::new();
    let mut entries = Vec::new();
    for &index in test_order {
        let test = &tests[index];
        let mut status = MatrixTestStatus::Runnable;
        let mut reason: Option<String> = None;
        if !base_check.missing.is_empty() || mode_blocked_by_option {
            status = MatrixTestStatus::NotApplicable;
            reason = Some(if mode_blocked_by_option {
                String::from(ErrorCode::ConfigModeIncompatibleOption.as_str())
            } else {
                String::from(ErrorCode::CapabilityMissing.as_str())
            });
        } else {
            let test_check = mode::negotiate(observation, &requirement_for_test(test));
            if !test_check.missing.is_empty() {
                status = MatrixTestStatus::NotApplicable;
                reason = Some(String::from(ErrorCode::CapabilityMissing.as_str()));
            } else {
                for dependency in &test.depends_on {
                    if let Some(dep_status) = statuses.get(dependency.as_str()) {
                        if *dep_status != MatrixTestStatus::Runnable {
                            status = MatrixTestStatus::DependencySkipped;
                            reason = Some(String::from("dependency_skipped"));
                            break;
                        }
                    }
                }
            }
        }
        statuses.insert(test.name.as_str(), status);
        entries.push(MatrixTest {
            name: test.name.clone(),
            status,
            reason,
        });
    }
    MatrixEntry {
        mode,
        supported: suite_supported && !mode_blocked_by_option && base_check.missing.is_empty(),
        tests: entries,
    }
}

fn push_refusal(
    refusals: &mut Vec<PlanRefusal>,
    code: ErrorCode,
    path: Option<String>,
    message: String,
    remediation: String,
    mode: Option<ModeId>,
    capability: Option<CapabilityId>,
) {
    refusals.push(PlanRefusal {
        code,
        path,
        message,
        remediation,
        retryable: false,
        mode,
        capability,
    });
}

fn incompatible_option_refusals(
    inputs: &PlanInputs,
    mode: ModeId,
    profile_name: &str,
    profile: &ProfileSpec,
) -> Vec<PlanRefusal> {
    let mut refusals = Vec::new();
    if mode == ModeId::Shadow {
        if profile.golden_home {
            push_refusal(
                &mut refusals, ErrorCode::ConfigModeIncompatibleOption,
                Some(format!("/profiles/{profile_name}/golden_home")),
                String::from("golden_home reset is not allowed in Shadow (console session must not be modified)"),
                String::from("Move the test to Twin or Bare, or set golden_home: false for Shadow."),
                Some(mode),
                None,
            );
        }
        if let Some(stage_profile) = &profile.stage_profile {
            if stage_profile_has_toggles(inputs, profile_name, stage_profile) {
                push_refusal(
                    &mut refusals,
                    ErrorCode::ConfigModeIncompatibleOption,
                    Some(format!("/profiles/{profile_name}/stage_profile")),
                    String::from("stage_profile toggles are not allowed in Shadow"),
                    String::from("Remove stage_profile for Shadow or select Twin/Bare."),
                    Some(mode),
                    None,
                );
            }
        }
    }
    refusals
}

fn strip_env_values(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, item) in map {
                if key == "env" {
                    if let Some(env_obj) = item.as_object() {
                        let mut keys: Vec<String> = env_obj.keys().cloned().collect();
                        keys.sort();
                        out.insert(
                            key.clone(),
                            Value::Array(keys.into_iter().map(Value::String).collect()),
                        );
                    } else {
                        out.insert(key.clone(), strip_env_values(item));
                    }
                } else {
                    out.insert(key.clone(), strip_env_values(item));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(strip_env_values).collect()),
        other => other.clone(),
    }
}

fn hash_view(plan: &Plan, files: &BTreeMap<String, String>) -> Value {
    let mut value = serde_json::to_value(plan).unwrap_or(Value::Null);
    if let Value::Object(ref mut object) = value {
        object.remove("plan_hash");
        object.remove("lock");
        object.remove("refusals");
        object.remove("warnings");
        object.remove("probe");
        object.remove("mode_metadata");
        object.remove("capabilities");
        if let Some(Value::Array(overrides)) = object.get_mut("overrides") {
            for item in overrides {
                if let Value::Object(map) = item {
                    map.remove("source");
                }
            }
        }
        object.insert(
            String::from("plan_format_version"),
            Value::from(PLAN_FORMAT_VERSION),
        );
        object.insert(
            String::from("capability_catalog_version"),
            Value::String(CAPABILITY_CATALOG_VERSION.to_owned()),
        );
        object.insert(
            String::from("schema_digest"),
            Value::String(schema_digest()),
        );
        object.insert(
            String::from("files"),
            serde_json::to_value(files).unwrap_or(Value::Null),
        );
    }
    strip_env_values(&value)
}

fn refusal_to_stage_error(refusal: &PlanRefusal, id: usize, ts_unix_ms: u64) -> StageError {
    let phase = if refusal.code.class() == ErrorClass::UserError {
        Phase::Plan
    } else {
        Phase::Preflight
    };
    let mut details = serde_json::Map::new();
    if let Some(mode) = refusal.mode {
        details.insert(String::from("mode"), Value::String(mode.to_string()));
    }
    if let Some(capability) = refusal.capability {
        details.insert(
            String::from("capability"),
            Value::String(capability.to_string()),
        );
    }
    if let Some(path) = &refusal.path {
        details.insert(String::from("pointer"), Value::String(path.clone()));
    }
    let mut remediation = Remediation::for_code(refusal.code, refusal.remediation.clone());
    if refusal.code.class() != ErrorClass::UserError {
        remediation = remediation.do_not("silently substitute another mode");
    }
    StageError::new(refusal.code, phase, refusal.message.clone())
        .with_id(format!("e{id}"))
        .with_ts(ts_unix_ms)
        .with_details(Value::Object(details))
        .with_remediation(remediation)
}

pub fn build_plan(
    loaded: &super::LoadedStagefile,
    options: &PlanOptions,
    inputs: &PlanInputs,
) -> Result<PlanOutcome, StagefileError> {
    let manifest = &loaded.manifest;
    let requested_modes = options
        .modes
        .clone()
        .unwrap_or_else(|| vec![manifest.modes.default]);
    if requested_modes.is_empty() {
        return Err(StagefileError::from_diagnostics(vec![Diagnostic::new(
            ErrorCode::ConfigOptionConflict,
            "/modes",
            "no mode was requested",
        )]));
    }
    let profile_name = options
        .profile
        .clone()
        .unwrap_or_else(|| manifest.default_profile.clone());
    let Some(profile_spec) = manifest.profiles.get(&profile_name) else {
        return Err(StagefileError::from_diagnostics(vec![Diagnostic::new(
            ErrorCode::ConfigProfileUnknown,
            "/profiles",
            format!("unknown profile '{profile_name}'"),
        )]));
    };

    let test_order = execution_order(&manifest.tests);
    let mut plan_tests = Vec::new();
    for (position, &index) in test_order.iter().enumerate() {
        let test = &manifest.tests[index];
        plan_tests.push(PlanTest {
            order: position + 1,
            name: test.name.clone(),
            run: test.run.clone(),
            args: test.args.clone(),
            timeout_ms: test.timeout_ms,
            depends_on: test.depends_on.clone(),
            requires: test.requires.clone(),
            attempts: test.retries.max + 1,
            retries: test.retries.clone(),
            env: test.env.clone(),
            artifacts: test
                .artifacts
                .iter()
                .map(|artifact| artifact.path.clone())
                .collect(),
            required_artifacts: test
                .artifacts
                .iter()
                .filter(|artifact| artifact.required)
                .map(|artifact| artifact.path.clone())
                .collect(),
            on_success: test.on_success.clone(),
            on_failure: test.on_failure.clone(),
            continue_on_failure: test.continue_on_failure,
            fail_fast: test.fail_fast,
        });
    }

    let environment = PlanEnvironment::from(&manifest.environment);
    let profile = PlanProfile {
        name: profile_name.clone(),
        golden_home: profile_spec.golden_home,
        permissions: profile_spec.permissions.clone(),
        requires: profile_spec.requires.clone(),
        stage_profile: profile_spec.stage_profile.clone(),
        env: profile_spec.env.clone(),
    };
    let secrets: Vec<SecretPlan> = manifest
        .secrets
        .iter()
        .map(|(env, reference)| SecretPlan {
            env: env.clone(),
            reference: reference.clone(),
        })
        .collect();

    let unprobed_facts = HostFacts::unprobed();
    let app_cooperation = manifest
        .app
        .as_ref()
        .map(|app| app.cooperation)
        .unwrap_or(mode::AppCooperation::Unknown);
    let base_req = base_requirements(manifest, profile_spec);
    let suite_req = suite_requirements(&base_req, &manifest.tests);
    let mut capabilities = BTreeMap::new();
    let mut observations = BTreeMap::new();
    for mode in &manifest.modes.allowed {
        let observation = observation_for(*mode, &unprobed_facts, app_cooperation);
        let (capability_plan, _) = capability_plan_for(&observation, &suite_req);
        capabilities.insert(mode.to_string(), capability_plan);
        observations.insert(*mode, observation);
    }

    let mut refusals: Vec<PlanRefusal> = Vec::new();
    let mut warnings = Vec::new();
    let mut matrix = Vec::new();

    for mode in &requested_modes {
        if !manifest.modes.allowed.contains(mode) {
            push_refusal(
                &mut refusals,
                ErrorCode::ConfigModeNotAllowed,
                Some(String::from("/modes/allowed")),
                format!("mode '{mode}' is not in modes.allowed"),
                format!(
                    "Select one of the allowed modes: {}.",
                    manifest
                        .modes
                        .allowed
                        .iter()
                        .map(|mode| mode.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Some(*mode),
                None,
            );
            let tests = test_order
                .iter()
                .map(|&index| MatrixTest {
                    name: manifest.tests[index].name.clone(),
                    status: MatrixTestStatus::NotApplicable,
                    reason: Some(String::from(ErrorCode::ConfigModeNotAllowed.as_str())),
                })
                .collect();
            matrix.push(MatrixEntry {
                mode: *mode,
                supported: false,
                tests,
            });
            continue;
        }
        let option_refusals =
            incompatible_option_refusals(inputs, *mode, &profile_name, profile_spec);
        let blocked_by_option = !option_refusals.is_empty();
        if blocked_by_option {
            refusals.extend(option_refusals.clone());
        }
        let observation = observations
            .get(mode)
            .cloned()
            .unwrap_or_else(|| observation_for(*mode, &unprobed_facts, app_cooperation));
        let (capability_plan, check) = capability_plan_for(&observation, &suite_req);
        if !capability_plan.supported {
            for missing in &check.missing {
                push_refusal(
                    &mut refusals,
                    ErrorCode::CapabilityMissing,
                    None,
                    format!(
                        "mode '{mode}' is missing required capability '{}': {}",
                        missing.capability, missing.reason
                    ),
                    missing.remediation.clone(),
                    Some(*mode),
                    Some(missing.capability),
                );
            }
        }
        let entry = matrix_for_mode(
            *mode,
            &observation,
            capability_plan.supported,
            blocked_by_option,
            &test_order,
            &manifest.tests,
            &base_req,
        );
        matrix.push(entry);
    }

    if !profile_spec.golden_home {
        for (index, test) in manifest.tests.iter().enumerate() {
            if test.retries.reset_home {
                for mode in &requested_modes {
                    push_refusal(
                        &mut refusals, ErrorCode::ConfigRetryPolicyInvalid,
                        Some(format!("/tests/{index}/retries/reset_home")),
                        format!(
                            "test '{}' sets retries.reset_home but profile '{profile_name}' does not enable golden_home",
                            test.name
                        ),
                        String::from("Enable golden_home on the selected profile or set reset_home: false."),
                        Some(*mode),
                        None,
                    );
                }
            }
        }
    }
    if manifest.tests.is_empty() {
        warnings.push(String::from("Stagefile declares no tests"));
    }

    let mode_metadata = mode_metadata_for(
        &requested_modes,
        &observations,
        &environment,
        &unprobed_facts,
        app_cooperation,
    );
    let mut plan = Plan {
        plan_version: PLAN_VERSION,
        plan_format_version: PLAN_FORMAT_VERSION,
        plan_hash: String::new(),
        manifest: PlanManifestRef {
            path: loaded.display_path.clone(),
            sha256: loaded.manifest_sha256.clone(),
        },
        lock: PlanLockRef {
            path: String::from(LOCKFILE_NAME),
            sha256: None,
            status: LockStatus::Missing,
        },
        name: manifest.name.clone(),
        requested: PlanRequested {
            modes: requested_modes.clone(),
            profile: profile_name.clone(),
        },
        overrides: options.overrides.clone(),
        modes: manifest.modes.clone(),
        profile,
        environment,
        app: manifest.app.clone(),
        secrets,
        workspace: manifest.workspace.clone(),
        hooks: manifest.hooks.clone(),
        tests: plan_tests,
        capabilities,
        matrix,
        refusals,
        warnings,
        mode_metadata,
        probe: None,
    };
    let hash = sha256_json(&hash_view(&plan, &inputs.files));
    plan.plan_hash = hash.clone();
    plan.lock.sha256 = inputs.lock_sha256.clone();
    plan.lock.status = status_from(
        inputs.lockfile.as_ref(),
        manifest,
        &inputs.files,
        inputs.scripts_required,
        &hash,
    );
    if options.frozen {
        if plan.lock.status == LockStatus::Missing {
            push_refusal(
                &mut plan.refusals,
                ErrorCode::ConfigLockMissing,
                Some(String::from("/Stagefile.lock")),
                String::from("--frozen requires an up-to-date Stagefile.lock"),
                String::from("Run `stage lock` and commit Stagefile.lock before using --frozen."),
                None,
                None,
            );
        } else if plan.lock.status != LockStatus::Current {
            push_refusal(
                &mut plan.refusals,
                ErrorCode::ConfigPlanStale,
                Some(String::from("/Stagefile.lock")),
                String::from("Stagefile.lock does not match the current manifest/files/plan"),
                String::from(
                    "Review the project changes and run `stage lock` to refresh Stagefile.lock.",
                ),
                None,
                None,
            );
        }
    }
    if let Some(probe_facts) = &options.probe {
        plan.refusals.retain(|refusal| {
            refusal.capability.is_none()
                && refusal.code != ErrorCode::CapabilityMissing
                && refusal.code != ErrorCode::CapabilityModeUnavailable
        });
        let probe_observations = probe_facts;
        for mode in &manifest.modes.allowed {
            let observation = observation_for(*mode, probe_observations, app_cooperation);
            let (capability_plan, _) = capability_plan_for(&observation, &suite_req);
            plan.capabilities.insert(mode.to_string(), capability_plan);
            observations.insert(*mode, observation);
        }
        let mut probe_matrix = Vec::new();
        for mode in &requested_modes {
            if !manifest.modes.allowed.contains(mode) {
                continue;
            }
            let observation = observations
                .get(mode)
                .cloned()
                .unwrap_or_else(|| observation_for(*mode, probe_observations, app_cooperation));
            let option_refusals =
                incompatible_option_refusals(inputs, *mode, &profile_name, profile_spec);
            let blocked_by_option = !option_refusals.is_empty();
            let capability_plan =
                plan.capabilities
                    .get(&mode.to_string())
                    .cloned()
                    .unwrap_or(PlanModeCapabilities {
                        supported: true,
                        missing: Vec::new(),
                        unprobed: Vec::new(),
                        results: BTreeMap::new(),
                    });
            for missing in &capability_plan.missing {
                push_refusal(
                    &mut plan.refusals,
                    ErrorCode::CapabilityMissing,
                    None,
                    format!(
                        "mode '{mode}' is missing required capability '{}': {}",
                        missing.capability,
                        missing.detail.as_deref().unwrap_or("unavailable")
                    ),
                    missing.remediation.clone(),
                    Some(*mode),
                    Some(missing.capability),
                );
            }
            for unprobed in &capability_plan.unprobed {
                plan.warnings.push(format!(
                    "capability '{}' is unprobed in mode '{mode}'",
                    unprobed.capability
                ));
            }
            if observation.status == mode::ProbeState::Unavailable {
                let code = observation
                    .reason_code
                    .unwrap_or(ErrorCode::CapabilityModeUnavailable);
                let reason = observation
                    .reason
                    .clone()
                    .unwrap_or_else(|| format!("mode '{mode}' is unavailable"));
                let remediation = observation
                    .remediation
                    .clone()
                    .map(|rem| rem.summary)
                    .unwrap_or_else(|| String::from("Resolve the mode availability issue."));
                push_refusal(
                    &mut plan.refusals,
                    code,
                    None,
                    format!("mode '{mode}' is unavailable: {reason}"),
                    remediation,
                    Some(*mode),
                    None,
                );
            } else if observation.status == mode::ProbeState::Unprobed {
                plan.warnings.push(format!(
                    "mode '{mode}' availability is unprobed: {}",
                    observation
                        .reason
                        .as_deref()
                        .unwrap_or("host probe required")
                ));
            }
            let entry = matrix_for_mode(
                *mode,
                &observation,
                capability_plan.supported,
                blocked_by_option,
                &test_order,
                &manifest.tests,
                &base_req,
            );
            probe_matrix.push(entry);
            plan.warnings.extend(observation.warnings);
        }
        if !probe_matrix.is_empty() {
            plan.matrix = probe_matrix;
        }
        let updated_metadata = mode_metadata_for(
            &requested_modes,
            &observations,
            &plan.environment,
            probe_facts,
            app_cooperation,
        );
        plan.mode_metadata = updated_metadata;
        plan.warnings.sort();
        plan.warnings.dedup();
        plan.probe = Some(mode::probe_json(
            probe_facts,
            mode::REAL_OBSERVATION_SOURCES,
        ));
    } else {
        plan.warnings.extend(
            observations
                .values()
                .flat_map(|observation| observation.warnings.clone()),
        );
        plan.warnings.sort();
        plan.warnings.dedup();
    }
    plan.refusals.sort_by(|a, b| {
        (
            a.mode.map(|mode| mode.to_string()),
            a.code.as_str(),
            a.capability.map(|cap| cap.to_string()),
            a.path.as_deref(),
            a.message.as_str(),
        )
            .cmp(&(
                b.mode.map(|mode| mode.to_string()),
                b.code.as_str(),
                b.capability.map(|cap| cap.to_string()),
                b.path.as_deref(),
                b.message.as_str(),
            ))
    });
    plan.refusals.dedup();
    let mut errors: Vec<StageError> = plan
        .refusals
        .iter()
        .enumerate()
        .map(|(index, refusal)| refusal_to_stage_error(refusal, index + 1, 0))
        .collect();
    errors.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    for (index, error) in errors.iter_mut().enumerate() {
        error.id = format!("e{}", index + 1);
    }
    Ok(PlanOutcome { plan, errors })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use crate::mode;
    use crate::observe::{Observation, ObservationSource};
    use crate::stagefile::lock::build_lockfile;
    use crate::stagefile::schema::RetryOn;
    use crate::stagefile::{load_source, LoadedStagefile};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::path::Path;

    fn observed<T>(value: T) -> Observation<T> {
        Observation::observed(value, ObservationSource::HostProbe, 1_700_000_000)
    }

    fn loaded(name: &str, yaml: &str) -> LoadedStagefile {
        load_source(yaml, Path::new("/project"), "Stagefile.yaml").expect(name)
    }

    fn inputs_with_script() -> PlanInputs {
        let mut files = BTreeMap::new();
        files.insert(String::from("tests/a.sh"), String::from("sha256:aaa"));
        files.insert(String::from("tests/b.sh"), String::from("sha256:bbb"));
        PlanInputs {
            files,
            lockfile: None,
            lock_sha256: None,
            scripts_required: true,
            stage_profile_toggles: BTreeMap::new(),
        }
    }

    fn minimal_yaml(extra: &str) -> String {
        format!(
            "version: 1\nname: demo\nmodes:\n  allowed: [shadow, twin, bare]\n  default: twin\n{extra}\ntests:\n  - name: smoke\n    run: ./tests/a.sh\n"
        )
    }

    #[test]
    fn plan_is_deterministic_normalized_and_orders_tests_topologically() {
        let yaml = r#"
version: 1
name: demo
environment:
  locale: en_US.UTF-8
  timezone: UTC
  keyboard_layout: US
secrets:
  API_TOKEN:
    from: host-env
    name: STAGE_API_TOKEN
tests:
  - name: later
    run: ./tests/b.sh
    depends_on: [smoke]
    timeout: 2m
    requires: [gui, clipboard]
    retries:
      max: 1
      on: [75, timeout]
      backoff: 2s
  - name: smoke
    run: ./tests/a.sh
"#;
        let loaded = loaded("deterministic", yaml);
        let inputs = inputs_with_script();
        let options = PlanOptions {
            modes: Some(vec![ModeId::Twin]),
            overrides: vec![PlanOverride {
                field: String::from("modes"),
                source: OverrideSource::Cli,
                value: json!(["twin"]),
            }],
            ..PlanOptions::default()
        };
        let first = build_plan(&loaded, &options, &inputs).unwrap();
        let second = build_plan(&loaded, &options, &inputs).unwrap();
        assert_eq!(first.plan.plan_hash, second.plan.plan_hash);
        assert!(first.plan.plan_hash.starts_with("sha256:"));
        assert_eq!(first.plan.plan_format_version, 1);
        let plan = &first.plan;
        assert_eq!(plan.requested.modes, vec![ModeId::Twin]);
        assert_eq!(plan.requested.profile, "default");
        assert_eq!(plan.tests.len(), 2);
        assert_eq!(plan.tests[0].name, "smoke");
        assert_eq!(plan.tests[0].order, 1);
        assert_eq!(plan.tests[1].name, "later");
        assert_eq!(plan.tests[1].timeout_ms, 120_000);
        assert_eq!(plan.tests[1].attempts, 2);
        assert_eq!(
            plan.tests[1].retries.on,
            vec![RetryOn::ExitCode(75), RetryOn::Timeout]
        );
        assert_eq!(plan.environment.locale, "en_US.UTF-8");
        assert_eq!(plan.secrets.len(), 1);
        assert_eq!(plan.secrets[0].env, "API_TOKEN");
        let secret_value = serde_json::to_value(&plan.secrets[0]).unwrap();
        assert_eq!(secret_value["from"], "host-env");
        assert_eq!(secret_value["name"], "STAGE_API_TOKEN");
        assert!(!serde_json::to_string(plan)
            .unwrap()
            .contains("STAGE_API_TOKEN="));
        assert!(plan.matrix[0].supported);
        assert!(plan.matrix[0]
            .tests
            .iter()
            .all(|test| test.status == MatrixTestStatus::Runnable));
    }

    #[test]
    fn plan_hash_is_stable_across_yaml_formatting_and_changes_with_inputs() {
        let yaml_a = "version: 1\nname: demo\ntests:\n  - name: smoke\n    run: ./tests/a.sh\n    args: [--one]\n";
        let yaml_b = "# comment\nname: demo\nversion: 1\ntests:\n- run: ./tests/a.sh\n  args:\n    - \"--one\"\n  name: smoke\n";
        let loaded_a = loaded("hash-a", yaml_a);
        let loaded_b = loaded("hash-b", yaml_b);
        let options = PlanOptions {
            modes: Some(vec![ModeId::Twin]),
            ..PlanOptions::default()
        };
        let inputs = inputs_with_script();
        let a = build_plan(&loaded_a, &options, &inputs).unwrap();
        let b = build_plan(&loaded_b, &options, &inputs).unwrap();
        assert_eq!(a.plan.manifest.sha256, b.plan.manifest.sha256);
        assert_eq!(a.plan.plan_hash, b.plan.plan_hash);

        let loaded_changed = loaded(
            "hash-c",
            "version: 1\nname: demo\ntests:\n  - name: smoke\n    run: ./tests/a.sh\n    args: [--two]\n",
        );
        let changed = build_plan(&loaded_changed, &options, &inputs).unwrap();
        assert_ne!(a.plan.plan_hash, changed.plan.plan_hash);

        let loaded_x = loaded(
            "hash-x",
            "version: 1\nname: demo\nx-owner: local\ntests:\n  - name: smoke\n    run: ./tests/a.sh\n    args: [--one]\n",
        );
        let x = build_plan(&loaded_x, &options, &inputs).unwrap();
        assert_ne!(a.plan.plan_hash, x.plan.plan_hash);

        let mut changed_files = inputs.clone();
        changed_files
            .files
            .insert(String::from("tests/a.sh"), String::from("sha256:changed"));
        let file_changed = build_plan(&loaded_a, &options, &changed_files).unwrap();
        assert_ne!(a.plan.plan_hash, file_changed.plan.plan_hash);
    }

    #[test]
    fn missing_capabilities_refuse_with_exit_7_and_matrix_marks_not_applicable() {
        let yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: shadow
tests:
  - name: pointer
    run: ./tests/a.sh
    requires: [pointer-input, external-network]
  - name: after
    run: ./tests/b.sh
    depends_on: [pointer]
"#;
        let loaded = loaded("caps", yaml);
        let options = PlanOptions {
            modes: Some(vec![ModeId::Shadow]),
            ..PlanOptions::default()
        };
        let outcome = build_plan(&loaded, &options, &inputs_with_script()).unwrap();
        assert_eq!(outcome.exit_code(), 7);
        assert!(outcome
            .errors
            .iter()
            .all(|error| error.code == ErrorCode::CapabilityMissing));
        assert_eq!(
            outcome.plan.matrix[0].tests[0].status,
            MatrixTestStatus::NotApplicable
        );
        assert_eq!(
            outcome.plan.matrix[0].tests[0].reason.as_deref(),
            Some("capability.missing")
        );
        let missing_caps: Vec<String> = outcome
            .plan
            .refusals
            .iter()
            .filter_map(|refusal| refusal.capability.map(|cap| cap.to_string()))
            .collect();
        assert!(missing_caps.contains(&String::from("external-network")));
        assert_eq!(outcome.exit_code(), 7);
    }

    #[test]
    fn incompatible_options_exit_2_for_shadow() {
        let yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: shadow
environment:
  display: 1800x1169@120
profiles:
  default:
    golden_home: true
    permissions: [accessibility]
tests:
  - name: smoke
    run: ./tests/a.sh
"#;
        let loaded = loaded("incompat", yaml);
        let outcome = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                ..PlanOptions::default()
            },
            &inputs_with_script(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code(), 2);
        assert!(outcome
            .errors
            .iter()
            .all(|error| error.code == ErrorCode::ConfigModeIncompatibleOption));
        assert_eq!(outcome.plan.refusals.len(), 1);
        assert_eq!(
            outcome.plan.refusals[0].path.as_deref(),
            Some("/profiles/default/golden_home")
        );
        assert!(!outcome.plan.matrix[0].supported);
    }

    #[test]
    fn frozen_requires_current_lock_and_probe_does_not_change_plan_hash() {
        let loaded = loaded("frozen", &minimal_yaml(""));
        let mut inputs = inputs_with_script();
        let options = PlanOptions {
            modes: Some(vec![ModeId::Twin]),
            frozen: true,
            ..PlanOptions::default()
        };
        let missing = build_plan(&loaded, &options, &inputs).unwrap();
        assert_eq!(missing.exit_code(), 2);
        assert!(missing
            .errors
            .iter()
            .any(|error| error.code == ErrorCode::ConfigLockMissing));

        let base_options = PlanOptions {
            modes: Some(vec![ModeId::Twin]),
            ..PlanOptions::default()
        };
        let base = build_plan(&loaded, &base_options, &inputs).unwrap();
        let lock = build_lockfile(
            &loaded.manifest,
            inputs.files.clone(),
            inputs.scripts_required,
            base.plan.plan_hash.clone(),
        );
        inputs.lockfile = Some(lock);
        let fresh = build_plan(&loaded, &options, &inputs).unwrap();
        assert_eq!(fresh.exit_code(), 0, "{:?}", fresh.plan.refusals);

        let probed = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Twin]),
                frozen: true,
                probe: Some(HostFacts {
                    sip_posture: observed(mode::SipPosture::Full),
                    ..HostFacts::default()
                }),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(probed.plan.plan_hash, fresh.plan.plan_hash);
        assert!(probed.plan.probe.is_some());
        assert!(probed.errors.is_empty(), "{:?}", probed.errors);

        let mut changed = inputs.clone();
        changed
            .files
            .insert(String::from("tests/a.sh"), String::from("sha256:changed"));
        let stale = build_plan(&loaded, &options, &changed).unwrap();
        assert_eq!(stale.exit_code(), 2);
        assert!(stale
            .errors
            .iter()
            .any(|error| error.code == ErrorCode::ConfigPlanStale));
    }

    #[test]
    fn probe_refuses_unavailable_bare_without_changing_base_plan_hash() {
        let loaded = loaded("probe-bare", &minimal_yaml(""));
        let inputs = inputs_with_script();
        let base = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Bare]),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(base.exit_code(), 0);
        let probed = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Bare]),
                probe: Some(HostFacts {
                    sip_posture: observed(mode::SipPosture::Full),
                    ..HostFacts::default()
                }),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(probed.plan.plan_hash, base.plan.plan_hash);
        assert_eq!(probed.exit_code(), 7);
        assert!(probed
            .errors
            .iter()
            .any(|error| error.code == ErrorCode::CapabilitySipPostureMismatch));
    }

    #[test]
    fn capability_matrix_distinguishes_modes_and_profile_requirements() {
        let yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: twin
profiles:
  default:
    requires: [gui]
tests:
  - name: smoke
    run: ./tests/a.sh
    requires: [gui, clipboard]
"#;
        let loaded = loaded("matrix", yaml);
        let outcome = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow, ModeId::Twin]),
                ..PlanOptions::default()
            },
            &inputs_with_script(),
        )
        .unwrap();
        assert_eq!(outcome.plan.matrix.len(), 2);
        assert!(outcome.plan.matrix.iter().all(|entry| entry.supported));
        assert!(outcome.plan.capabilities["shadow"].supported);
        assert!(outcome.plan.capabilities["twin"].supported);
    }

    #[test]
    fn plan_emits_capture_artifact_and_mixed_test_matrix_statuses() {
        let yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: twin
tests:
  - name: ax-only
    run: ./tests/a.sh
    requires: [ax]
    artifacts:
      - path: reports/
        required: true
      - path: screenshots/*.png
    on_failure: [screenshot]
  - name: pointer
    run: ./tests/b.sh
    requires: [external-network]
  - name: after-pointer
    run: ./tests/b.sh
    depends_on: [pointer]
"#;
        let loaded = loaded("matrix-mixed", yaml);
        let outcome = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                ..PlanOptions::default()
            },
            &inputs_with_script(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code(), 7);
        let tests = &outcome.plan.tests;
        assert_eq!(tests[0].artifacts, vec!["reports/", "screenshots/*.png"]);
        assert_eq!(tests[0].required_artifacts, vec!["reports/"]);
        assert_eq!(tests[0].on_failure, vec![CaptureSelector::Screenshot]);
        let matrix = &outcome.plan.matrix[0];
        assert_eq!(matrix.tests[0].status, MatrixTestStatus::Runnable);
        assert_eq!(matrix.tests[1].status, MatrixTestStatus::NotApplicable);
        assert_eq!(matrix.tests[2].status, MatrixTestStatus::DependencySkipped);
    }

    #[test]
    fn probe_observations_drive_negotiation_without_changing_plan_hash() {
        let yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: twin
tests:
  - name: panel
    run: ./tests/a.sh
    requires: [physical-panel]
"#;
        let loaded = loaded("probe-negotiation", yaml);
        let inputs = inputs_with_script();
        let base_options = PlanOptions {
            modes: Some(vec![ModeId::Shadow]),
            ..PlanOptions::default()
        };
        let base = build_plan(&loaded, &base_options, &inputs).unwrap();
        assert_eq!(base.exit_code(), 0, "{:?}", base.errors);
        assert_eq!(base.plan.capabilities["shadow"].missing.len(), 0);
        assert!(base.plan.capabilities["shadow"]
            .unprobed
            .iter()
            .any(|missing| missing.capability == CapabilityId::PhysicalPanel));
        let probe_facts = HostFacts {
            sip_posture: observed(mode::SipPosture::Full),
            physical_panel: observed(mode::PhysicalPanelFacts {
                physical: false,
                builtin: true,
                notch: Some(false),
                display: None,
            }),
            modes: BTreeMap::from([(
                ModeId::Shadow,
                mode::ModeFacts {
                    enabled: Observation::observed(
                        true,
                        ObservationSource::HostConfig,
                        1_700_000_000,
                    ),
                    ..mode::ModeFacts::default()
                },
            )]),
            ..HostFacts::default()
        };
        let probed = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                probe: Some(probe_facts),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(probed.plan.plan_hash, base.plan.plan_hash);
        assert_eq!(probed.exit_code(), 0, "{:?}", probed.errors);
        assert_eq!(
            probed.plan.matrix[0].tests[0].status,
            MatrixTestStatus::Runnable
        );
        assert!(probed.plan.capabilities["shadow"].missing.is_empty());
        assert!(!probed.plan.capabilities["shadow"]
            .unprobed
            .iter()
            .any(|missing| missing.capability == CapabilityId::PhysicalPanel));
        assert_eq!(
            probed.plan.capabilities["shadow"].results["physical-panel"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            probed.plan.capabilities["shadow"].results["physical-panel"].mechanism(),
            Some("synthesized panel geometry matching built-in size, scale, 120 Hz and notch safe area")
        );
    }

    #[test]
    fn native_fidelity_requirement_refuses_emulated_plan_delivery_exit_7() {
        let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin, shadow]
  default: twin
tests:
  - name: notch
    run: ./tests/a.sh
    requires:
      - capability: physical-panel
        fidelity: native
"#;
        let loaded = loaded("native-fidelity", yaml);
        let inputs = inputs_with_script();
        let options = PlanOptions {
            modes: Some(vec![ModeId::Twin]),
            ..PlanOptions::default()
        };
        let first = build_plan(&loaded, &options, &inputs).unwrap();
        let second = build_plan(&loaded, &options, &inputs).unwrap();
        assert_eq!(first.plan.plan_hash, second.plan.plan_hash);
        assert_eq!(first.exit_code(), 7);
        assert!(first
            .errors
            .iter()
            .all(|error| error.code == ErrorCode::CapabilityMissing));
        let plan = &first.plan;
        let missing = &plan.capabilities["twin"].missing;
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].capability, CapabilityId::PhysicalPanel);
        assert_eq!(
            missing[0].required_fidelity,
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(missing[0].status, CapabilityStatus::Unprobed);
        assert_eq!(missing[0].observed_fidelity, None);
        assert_eq!(
            missing[0].expected_fidelity,
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(missing[0].observation_source, None);
        assert_eq!(missing[0].reason, "capability.missing");
        assert!(missing[0].remediation.contains("fidelity: native"));
        assert_eq!(
            plan.matrix[0].tests[0].status,
            MatrixTestStatus::NotApplicable
        );
        assert_eq!(
            plan.matrix[0].tests[0].reason.as_deref(),
            Some("capability.missing")
        );
        assert_eq!(
            plan.tests[0].requires[0].capability,
            CapabilityId::PhysicalPanel
        );
        assert_eq!(
            plan.tests[0].requires[0].fidelity(),
            Some(CapabilityFidelity::Native)
        );
        let plan_value = serde_json::to_value(plan).unwrap();
        assert_eq!(
            plan_value["tests"][0]["requires"][0]["capability"],
            "physical-panel"
        );
        assert_eq!(plan_value["tests"][0]["requires"][0]["fidelity"], "native");

        let probed = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Twin]),
                probe: Some(HostFacts::unprobed()),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(probed.plan.plan_hash, first.plan.plan_hash);
    }

    #[test]
    fn plan_with_unknown_cooperation_does_not_refuse_native_pointer_statically() {
        let unknown_yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow]
  default: shadow
tests:
  - name: pointer
    run: ./tests/a.sh
    requires:
      - capability: pointer-input
        fidelity: native
"#;
        let unknown = loaded("unknown-coop", unknown_yaml);
        let outcome = build_plan(
            &unknown,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                ..PlanOptions::default()
            },
            &inputs_with_script(),
        )
        .expect("plan");
        assert_eq!(outcome.exit_code(), 0, "{:?}", outcome.plan.refusals);
        assert!(outcome.plan.refusals.is_empty());
        assert!(outcome.plan.capabilities["shadow"].missing.is_empty());
        let pointer = &outcome.plan.capabilities["shadow"].results["pointer-input"];
        assert_eq!(pointer.status(), CapabilityStatus::Unprobed);
        assert_eq!(pointer.expected_fidelity(), None);
        assert!(pointer
            .mechanism()
            .unwrap_or_default()
            .contains("in-app adapter"));
        let unprobed = &outcome.plan.capabilities["shadow"].unprobed;
        let pointer_unprobed = unprobed
            .iter()
            .find(|entry| entry.capability == CapabilityId::PointerInput)
            .expect("pointer unprobed entry");
        assert_eq!(pointer_unprobed.expected_fidelity, None);
        assert!(unprobed
            .iter()
            .all(|entry| entry.capability != CapabilityId::PointerInput
                || entry.expected_fidelity.is_none()));

        let noncooperating_yaml = unknown_yaml.replace(
            "name: demo\n",
            "name: demo\napp:\n  bundle: ./App.app\n  in_app_adapter: false\n",
        );
        let noncooperating = loaded("noncoop-required", &noncooperating_yaml);
        let refused = build_plan(
            &noncooperating,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                ..PlanOptions::default()
            },
            &inputs_with_script(),
        )
        .expect("plan");
        assert_eq!(refused.exit_code(), 7, "{:?}", refused.plan.refusals);
        assert!(refused
            .plan
            .refusals
            .iter()
            .any(|r| r.code == ErrorCode::CapabilityMissing
                && r.capability == Some(CapabilityId::PointerInput)));

        let cooperating_yaml = unknown_yaml.replace(
            "name: demo\n",
            "name: demo\napp:\n  bundle: ./App.app\n  in_app_adapter: true\n",
        );
        let cooperating = loaded("coop-optional", &cooperating_yaml);
        let allowed = build_plan(
            &cooperating,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                ..PlanOptions::default()
            },
            &inputs_with_script(),
        )
        .expect("plan");
        assert_eq!(allowed.exit_code(), 0, "{:?}", allowed.plan.refusals);
        assert_eq!(
            allowed.plan.capabilities["shadow"].results["pointer-input"].expected_fidelity(),
            Some(CapabilityFidelity::Native)
        );
    }

    #[test]
    fn probe_rebuilds_capability_refusals_and_keeps_option_refusals() {
        let option_yaml = r#"
version: 1
name: demo
app:
  bundle: ./App.app
  in_app_adapter: false
modes:
  allowed: [shadow]
  default: shadow
profiles:
  default:
    golden_home: true
tests:
  - name: pointer
    run: ./tests/a.sh
    requires:
      - capability: pointer-input
        fidelity: native
"#;
        let loaded_option = loaded("probe-refusals", option_yaml);
        let inputs = inputs_with_script();
        let base = build_plan(
            &loaded_option,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(base.exit_code(), 7, "{:?}", base.plan.refusals);
        assert!(base
            .plan
            .refusals
            .iter()
            .any(|r| r.code == ErrorCode::ConfigModeIncompatibleOption));
        assert!(base
            .plan
            .refusals
            .iter()
            .any(|r| r.code == ErrorCode::CapabilityMissing));

        let probe_facts = HostFacts {
            pointer_input: observed(true),
            adapter_handshake: observed(true),
            modes: BTreeMap::from([(
                ModeId::Shadow,
                mode::ModeFacts {
                    enabled: Observation::observed(
                        true,
                        ObservationSource::HostConfig,
                        1_700_000_000,
                    ),
                    ..mode::ModeFacts::default()
                },
            )]),
            ..HostFacts::default()
        };
        let probed = build_plan(
            &loaded_option,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                probe: Some(probe_facts),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(probed.plan.plan_hash, base.plan.plan_hash);
        assert_eq!(probed.exit_code(), 2, "{:?}", probed.plan.refusals);
        assert!(probed
            .plan
            .refusals
            .iter()
            .any(|r| r.code == ErrorCode::ConfigModeIncompatibleOption));
        assert!(!probed
            .plan
            .refusals
            .iter()
            .any(|r| r.code == ErrorCode::CapabilityMissing));
        assert!(probed.plan.capabilities["shadow"].missing.is_empty());
        assert_eq!(
            probed.plan.capabilities["shadow"].results["pointer-input"].fidelity(),
            Some(CapabilityFidelity::Native)
        );

        let mismatch_yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow]
  default: shadow
tests:
  - name: panel
    run: ./tests/a.sh
    requires:
      - capability: physical-panel
        fidelity: native
"#;
        let loaded_mismatch = loaded("probe-adds-refusal", mismatch_yaml);
        let clean_base = build_plan(
            &loaded_mismatch,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(clean_base.exit_code(), 0, "{:?}", clean_base.plan.refusals);
        assert!(clean_base.plan.refusals.is_empty());
        let mismatch_probe = HostFacts {
            physical_panel: observed(mode::PhysicalPanelFacts {
                physical: false,
                builtin: true,
                notch: Some(false),
                display: None,
            }),
            modes: BTreeMap::from([(
                ModeId::Shadow,
                mode::ModeFacts {
                    enabled: Observation::observed(
                        true,
                        ObservationSource::HostConfig,
                        1_700_000_000,
                    ),
                    ..mode::ModeFacts::default()
                },
            )]),
            ..HostFacts::default()
        };
        let flipped = build_plan(
            &loaded_mismatch,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                probe: Some(mismatch_probe),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(flipped.plan.plan_hash, clean_base.plan.plan_hash);
        assert_eq!(flipped.exit_code(), 7, "{:?}", flipped.plan.refusals);
        assert!(flipped
            .plan
            .refusals
            .iter()
            .any(|r| r.code == ErrorCode::CapabilityMissing
                && r.capability == Some(CapabilityId::PhysicalPanel)));
    }

    #[test]
    fn probe_recomputes_single_mode_metadata_without_changing_plan_hash() {
        let yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow]
  default: shadow
tests:
  - name: panel
    run: ./tests/a.sh
    requires: [physical-panel]
"#;
        let loaded = loaded("probe-metadata", yaml);
        let inputs = inputs_with_script();
        let base = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        let base_metadata = base.plan.mode_metadata.as_ref().expect("base metadata");
        assert_eq!(
            base_metadata.capabilities["physical-panel"].status(),
            CapabilityStatus::Unprobed
        );
        assert_eq!(
            base_metadata.capabilities["physical-panel"].expected_fidelity(),
            Some(CapabilityFidelity::Native)
        );
        assert_eq!(
            base_metadata.capabilities["physical-panel"].fidelity(),
            None
        );
        let probe_facts = HostFacts {
            sip_posture: observed(mode::SipPosture::Full),
            physical_panel: observed(mode::PhysicalPanelFacts {
                physical: false,
                builtin: true,
                notch: Some(false),
                display: None,
            }),
            modes: BTreeMap::from([(
                ModeId::Shadow,
                mode::ModeFacts {
                    enabled: Observation::observed(
                        true,
                        ObservationSource::HostConfig,
                        1_700_000_000,
                    ),
                    ..mode::ModeFacts::default()
                },
            )]),
            ..HostFacts::default()
        };
        let probed = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                probe: Some(probe_facts),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(probed.plan.plan_hash, base.plan.plan_hash);
        assert_eq!(probed.exit_code(), 0, "{:?}", probed.errors);
        let missing = &probed.plan.capabilities["shadow"].missing;
        assert!(missing.is_empty());
        assert_eq!(
            probed.plan.matrix[0].tests[0].status,
            MatrixTestStatus::Runnable
        );
        let metadata = probed.plan.mode_metadata.as_ref().expect("probed metadata");
        assert_eq!(metadata.sip.posture, mode::SipPosture::Full);
        assert!(metadata.sip.observed);
        assert_eq!(
            metadata.capabilities["physical-panel"].status(),
            CapabilityStatus::Available
        );
        assert_eq!(
            metadata.capabilities["physical-panel"].fidelity(),
            Some(CapabilityFidelity::Emulated)
        );
        assert_eq!(
            metadata.capabilities["physical-panel"],
            probed.plan.capabilities["shadow"].results["physical-panel"]
        );
        let mut without_metadata = probed.plan.clone();
        without_metadata.mode_metadata = None;
        assert_eq!(
            hash_view(&probed.plan, &inputs.files),
            hash_view(&without_metadata, &inputs.files)
        );
    }

    #[test]
    fn unprobed_probe_facts_stay_honest_unprobed_and_keep_hash() {
        let loaded = loaded("probe-unprobed", &minimal_yaml(""));
        let inputs = inputs_with_script();
        let base = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Bare]),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        let probed = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Bare]),
                probe: Some(HostFacts::unprobed()),
                ..PlanOptions::default()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(probed.plan.plan_hash, base.plan.plan_hash);
        assert_eq!(probed.exit_code(), 0, "{:?}", probed.errors);
        assert!(probed.errors.is_empty());
        let probe = probed.plan.probe.as_ref().unwrap();
        assert_eq!(probe["probed"], false);
        assert_eq!(probe["sip_posture"]["state"], "unprobed");
        assert_eq!(probe["modes"][2]["status"], "unprobed");
        assert!(probed
            .plan
            .warnings
            .iter()
            .any(|warning| warning.contains("unprobed")));
    }

    #[test]
    fn plan_metadata_uses_non_default_environment_values() {
        let yaml = r#"
version: 1
name: demo
environment:
  locale: fr_FR.UTF-8
  timezone: Asia/Jakarta
  keyboard_layout: FR
tests:
  - name: smoke
    run: ./tests/a.sh
"#;
        let loaded = loaded("metadata-env", yaml);
        let outcome = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Twin]),
                ..PlanOptions::default()
            },
            &inputs_with_script(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code(), 0);
        assert_eq!(outcome.plan.environment.locale, "fr_FR.UTF-8");
        assert_eq!(outcome.plan.environment.timezone, "Asia/Jakarta");
        assert_eq!(outcome.plan.environment.keyboard_layout, "FR");
        let metadata = outcome.plan.mode_metadata.as_ref().expect("mode metadata");
        assert_eq!(metadata.environment.locale, "fr_FR.UTF-8");
        assert_eq!(metadata.environment.timezone, "Asia/Jakarta");
        assert_eq!(metadata.environment.keyboard_layout, "FR");
    }

    #[test]
    fn shadow_offline_plan_accepts_declared_physical_panel_environment() {
        let yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: shadow
environment:
  display: physical
tests:
  - name: notch
    run: ./tests/a.sh
    requires: [physical-panel]
"#;
        let loaded = loaded("shadow-panel", yaml);
        let outcome = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Shadow]),
                ..PlanOptions::default()
            },
            &inputs_with_script(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code(), 0, "{:?}", outcome.errors);
    }

    #[test]
    fn retries_reset_home_requires_golden_home_profile() {
        let yaml = r#"
version: 1
name: demo
tests:
  - name: smoke
    run: ./tests/a.sh
    retries:
      max: 1
      on: [timeout]
      reset_home: true
"#;
        let loaded = loaded("reset-home", yaml);
        let outcome = build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Twin]),
                ..PlanOptions::default()
            },
            &inputs_with_script(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code(), 2);
        assert_eq!(
            outcome.plan.refusals[0].code,
            ErrorCode::ConfigRetryPolicyInvalid
        );
    }
}
