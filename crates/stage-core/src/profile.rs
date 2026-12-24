//! Standalone Stage profiles: safe catalogs of trimmable macOS session toggles, resource budgets,
//! deterministic validation and profile hashing. No new dependencies; everything here is pure
//! and testable on Linux.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageKind {
    Twin,
    Shadow,
}

impl StageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StageKind::Twin => "twin",
            StageKind::Shadow => "shadow",
        }
    }
}

impl fmt::Display for StageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StageKind {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "twin" => Ok(StageKind::Twin),
            "shadow" => Ok(StageKind::Shadow),
            other => Err(format!(
                "unknown stage kind '{other}' (expected twin or shadow)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    Lean,
    Realistic,
    Custom,
}

impl Preset {
    pub fn as_str(self) -> &'static str {
        match self {
            Preset::Lean => "lean",
            Preset::Realistic => "realistic",
            Preset::Custom => "custom",
        }
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Preset {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "lean" => Ok(Preset::Lean),
            "realistic" => Ok(Preset::Realistic),
            "custom" => Ok(Preset::Custom),
            other => Err(format!(
                "unknown preset '{other}' (expected lean, realistic or custom)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToggleScope {
    StageOnly,
    MachineWideBlocked,
}

impl ToggleScope {
    pub fn as_str(self) -> &'static str {
        match self {
            ToggleScope::StageOnly => "stage_only",
            ToggleScope::MachineWideBlocked => "machine_wide_blocked",
        }
    }
}

impl fmt::Display for ToggleScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToggleMechanism {
    Launchd,
    Defaults,
    ScriptedGui,
    NeedsAdmin,
}

impl ToggleMechanism {
    pub fn as_str(self) -> &'static str {
        match self {
            ToggleMechanism::Launchd => "launchd",
            ToggleMechanism::Defaults => "defaults",
            ToggleMechanism::ScriptedGui => "scripted_gui",
            ToggleMechanism::NeedsAdmin => "needs_admin",
        }
    }
}

impl fmt::Display for ToggleMechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToggleEffect {
    Live,
    AfterRelogin,
    CreationOnly,
}

impl ToggleEffect {
    pub fn as_str(self) -> &'static str {
        match self {
            ToggleEffect::Live => "live",
            ToggleEffect::AfterRelogin => "after_relogin",
            ToggleEffect::CreationOnly => "creation_only",
        }
    }
}

impl fmt::Display for ToggleEffect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: String,
    pub name: String,
    pub scope: ToggleScope,
    pub mechanism: ToggleMechanism,
    pub effect: ToggleEffect,
    pub estimated_rss_mb: u64,
    pub dependencies: Vec<String>,
    pub verified_macos_build: String,
    pub default_enabled: bool,
    pub description: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceBudget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rss_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_idle_cpu_pct: Option<u64>,
}

fn default_preset() -> Preset {
    Preset::Custom
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageProfile {
    pub name: String,
    pub kind: StageKind,
    #[serde(default = "default_preset")]
    pub preset: Preset,
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub budget: ResourceBudget,
    #[serde(default)]
    pub enabled_toggles: Vec<String>,
    #[serde(default)]
    pub protected_apps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileValidation {
    pub ok: bool,
    pub badges: Vec<String>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub estimated_rss_mb: u64,
    pub profile_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDiff {
    pub hash_a: String,
    pub hash_b: String,
    pub changed_fields: Vec<String>,
    pub toggles_added: Vec<String>,
    pub toggles_removed: Vec<String>,
    pub rss_delta_mb: i64,
}

const VERIFIED_MACOS_BUILD: &str = "26B131";

#[expect(
    clippy::too_many_arguments,
    reason = "catalog entries are declared as flat static rows mirroring catalog columns"
)]
fn catalog_entry(
    id: &str,
    name: &str,
    scope: ToggleScope,
    mechanism: ToggleMechanism,
    effect: ToggleEffect,
    estimated_rss_mb: u64,
    dependencies: &[&str],
    description: &str,
) -> CatalogEntry {
    CatalogEntry {
        id: id.to_owned(),
        name: name.to_owned(),
        scope,
        mechanism,
        effect,
        estimated_rss_mb,
        dependencies: dependencies.iter().map(|dep| (*dep).to_owned()).collect(),
        verified_macos_build: VERIFIED_MACOS_BUILD.to_owned(),
        default_enabled: false,
        description: description.to_owned(),
    }
}

/// The built-in catalog measured on macOS 27.2.1 (26B131), from the Twin trim investigation
/// (`prototypes/trim-proposal.md`). Every entry defaults off; machine-wide toggles are listed
/// only to be explicitly blocked by validation.
pub fn builtin_catalog() -> Vec<CatalogEntry> {
    use ToggleEffect::{AfterRelogin, Live};
    use ToggleMechanism::{Defaults, Launchd, NeedsAdmin, ScriptedGui};
    use ToggleScope::{MachineWideBlocked, StageOnly};

    vec![
        catalog_entry(
            "now_playing",
            "Now Playing / MediaRemote",
            StageOnly,
            Launchd,
            Live,
            2,
            &[],
            "Enables MediaRemote / Now Playing lookups in the stage.",
        ),
        catalog_entry(
            "batteries",
            "Batteries widget",
            StageOnly,
            ScriptedGui,
            Live,
            38,
            &[],
            "Enables the Batteries widget in the stage.",
        ),
        catalog_entry(
            "finder_quicklook",
            "Finder QuickLook",
            StageOnly,
            Launchd,
            AfterRelogin,
            128,
            &[],
            "Enables Finder/QuickLook thumbnail and preview helpers in the stage.",
        ),
        catalog_entry(
            "airdrop_sharing",
            "AirDrop / sharing services",
            StageOnly,
            Launchd,
            AfterRelogin,
            62,
            &[],
            "Enables sharingd/rapportd AirDrop and continuity sharing services in the stage.",
        ),
        catalog_entry(
            "handoff",
            "Handoff",
            StageOnly,
            Launchd,
            AfterRelogin,
            13,
            &["airdrop_sharing"],
            "Enables Handoff user-activity advertising in the stage; requires airdrop_sharing.",
        ),
        catalog_entry(
            "spotlight",
            "Spotlight indexing",
            StageOnly,
            Launchd,
            AfterRelogin,
            114,
            &[],
            "Enables CoreSpotlight indexing and bulk import agents in the stage.",
        ),
        catalog_entry(
            "siri_ai",
            "Siri and Apple Intelligence",
            StageOnly,
            Launchd,
            AfterRelogin,
            325,
            &[],
            "Enables Siri AI and suggestions in the stage.",
        ),
        catalog_entry(
            "media_analysis",
            "Photo media analysis",
            StageOnly,
            Launchd,
            AfterRelogin,
            131,
            &[],
            "Enables mediaanalysisd and photo analysis in the stage.",
        ),
        catalog_entry(
            "widgets",
            "Desktop widgets",
            StageOnly,
            ScriptedGui,
            Live,
            755,
            &[],
            "Enables non-Batteries desktop and Notification Center widgets in the stage.",
        ),
        catalog_entry(
            "icloud_agents",
            "iCloud account agents",
            StageOnly,
            Launchd,
            AfterRelogin,
            138,
            &[],
            "Enables iCloud, Find My and account agents in the stage.",
        ),
        catalog_entry(
            "notifications",
            "Notification delivery",
            StageOnly,
            ScriptedGui,
            Live,
            0,
            &[],
            "Enables notification banner delivery in the stage.",
        ),
        catalog_entry(
            "screen_saver",
            "Screen saver",
            StageOnly,
            Defaults,
            Live,
            82,
            &[],
            "Enables the screen saver and dynamic/aerial wallpaper effects in the stage.",
        ),
        catalog_entry(
            "app_nap",
            "App Nap",
            StageOnly,
            Defaults,
            AfterRelogin,
            0,
            &[],
            "Enables App Nap background throttling in the stage.",
        ),
        catalog_entry(
            "night_shift",
            "Night Shift",
            MachineWideBlocked,
            Defaults,
            Live,
            0,
            &[],
            "Machine-wide display colour temperature; blocked for stages.",
        ),
        catalog_entry(
            "true_tone",
            "True Tone",
            MachineWideBlocked,
            Defaults,
            Live,
            0,
            &[],
            "Machine-wide display adaptation; blocked for stages.",
        ),
        catalog_entry(
            "wifi",
            "Wi-Fi",
            MachineWideBlocked,
            NeedsAdmin,
            Live,
            0,
            &[],
            "Machine-wide network interface; blocked for stages.",
        ),
        catalog_entry(
            "bluetooth",
            "Bluetooth",
            MachineWideBlocked,
            NeedsAdmin,
            Live,
            0,
            &[],
            "Machine-wide Bluetooth radio; blocked for stages.",
        ),
        catalog_entry(
            "volume",
            "System volume",
            MachineWideBlocked,
            Defaults,
            Live,
            0,
            &[],
            "Machine-wide output volume; blocked for stages.",
        ),
        catalog_entry(
            "display_sleep_assertion",
            "Display sleep assertion",
            MachineWideBlocked,
            NeedsAdmin,
            Live,
            0,
            &[],
            "Prevents display sleep machine-wide; blocked for stages.",
        ),
    ]
}

/// Build a profile from a named preset. Custom has no enabled toggles and no resource caps.
pub fn preset_profile(name: &str, kind: StageKind, preset: Preset) -> StageProfile {
    let (enabled_toggles, budget) = match preset {
        Preset::Lean => (
            Vec::new(),
            ResourceBudget {
                max_rss_mb: Some(2500),
                max_idle_cpu_pct: Some(5),
            },
        ),
        Preset::Realistic => (
            vec![
                "now_playing".to_owned(),
                "batteries".to_owned(),
                "finder_quicklook".to_owned(),
                "notifications".to_owned(),
                "spotlight".to_owned(),
            ],
            ResourceBudget {
                max_rss_mb: Some(3800),
                max_idle_cpu_pct: Some(10),
            },
        ),
        Preset::Custom => (Vec::new(), ResourceBudget::default()),
    };
    StageProfile {
        name: name.to_owned(),
        kind,
        preset,
        admin: false,
        budget,
        enabled_toggles,
        protected_apps: Vec::new(),
    }
}

/// Load a profile from TOML or JSON, chosen by file extension.
pub fn load_profile(path: &Path) -> Result<StageProfile> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| Error::Config(format!("profile {}: {error}", path.display())))?;
    let ext = path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase());
    match ext.as_deref() {
        Some("toml") => toml::from_str(&text)
            .map_err(|error| Error::Config(format!("profile {}: {error}", path.display()))),
        Some("json") => serde_json::from_str(&text)
            .map_err(|error| Error::Config(format!("profile {}: {error}", path.display()))),
        _ => Err(Error::Config(format!(
            "profile {}: unsupported extension (use .toml or .json)",
            path.display()
        ))),
    }
}

/// Render a profile as TOML (default) or JSON by file extension.
pub fn render_profile(path: &Path, profile: &StageProfile) -> Result<String> {
    let ext = path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase());
    let text = match ext.as_deref() {
        Some("json") => serde_json::to_string_pretty(profile)
            .map_err(|error| Error::Config(format!("profile json: {error}")))?,
        Some("toml") | None => toml::to_string_pretty(profile)
            .map_err(|error| Error::Config(format!("profile toml: {error}")))?,
        Some(other) => {
            return Err(Error::Config(format!(
                "profile {}: unsupported extension '{other}' (use .toml or .json)",
                path.display()
            )))
        }
    };
    Ok(format!("{text}\n"))
}

/// Save a profile as TOML (default) or JSON by file extension.
pub fn save_profile(path: &Path, profile: &StageProfile) -> Result<()> {
    let text = render_profile(path, profile)?;
    std::fs::write(path, text)?;
    Ok(())
}

fn sorted_strings(values: &[String]) -> Vec<String> {
    let mut sorted = values.to_vec();
    sorted.sort();
    sorted
}

fn fnv1a_128(bytes: &[u8]) -> u128 {
    const OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash = OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn canonical_profile_json(profile: &StageProfile) -> String {
    // serde_json's default map is sorted by key, and the two list fields are sorted first, so
    // field order and toggle order do not affect the hash.
    let canonical = serde_json::json!({
        "admin": profile.admin,
        "budget": {
            "max_idle_cpu_pct": profile.budget.max_idle_cpu_pct,
            "max_rss_mb": profile.budget.max_rss_mb,
        },
        "enabled_toggles": sorted_strings(&profile.enabled_toggles),
        "kind": profile.kind,
        "name": profile.name,
        "preset": profile.preset,
        "protected_apps": sorted_strings(&profile.protected_apps),
    });
    serde_json::to_string(&canonical).unwrap_or_default()
}

fn profile_hash(profile: &StageProfile) -> String {
    format!(
        "{:032x}",
        fnv1a_128(canonical_profile_json(profile).as_bytes())
    )
}

fn estimated_rss(profile: &StageProfile, catalog: &[CatalogEntry]) -> u64 {
    let mut rss = match profile.kind {
        StageKind::Twin => 1650,
        StageKind::Shadow => 0,
    };
    let mut counted = BTreeSet::new();
    for id in &profile.enabled_toggles {
        if !counted.insert(id.as_str()) {
            continue;
        }
        if let Some(entry) = catalog.iter().find(|entry| entry.id == *id) {
            rss += entry.estimated_rss_mb;
        }
    }
    rss
}

/// Validate a profile against the built-in catalog. Structural errors make `ok` false; badges
/// and warnings are informational. The estimated RSS includes the Twin base session (1650 MB)
/// or no base for Shadow, plus each enabled catalog toggle.
pub fn validate_profile(profile: &StageProfile) -> ProfileValidation {
    let catalog = builtin_catalog();
    let mut badges = Vec::new();
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    if profile.name.is_empty() {
        errors.push(String::from("profile name must not be empty"));
    } else if !profile
        .name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        errors.push(format!(
            "profile name '{}' must match [a-z0-9_-]+",
            profile.name
        ));
    }

    let mut seen = BTreeSet::new();
    let mut has_blocked_error = BTreeSet::new();
    for id in &profile.enabled_toggles {
        if !seen.insert(id.as_str()) {
            errors.push(format!("duplicate toggle: {id}"));
            continue;
        }
        match catalog.iter().find(|entry| entry.id == *id) {
            None => errors.push(format!("unknown toggle: {id}")),
            Some(entry) => {
                if entry.scope == ToggleScope::MachineWideBlocked
                    && has_blocked_error.insert(id.as_str())
                {
                    errors.push(format!(
                        "toggle {id} is machine-wide blocked and cannot be enabled in a stage profile"
                    ));
                }
            }
        }
    }

    for entry in &catalog {
        if !profile.enabled_toggles.contains(&entry.id) {
            continue;
        }
        for dependency in &entry.dependencies {
            if !profile.enabled_toggles.contains(dependency) {
                errors.push(format!(
                    "toggle {} requires dependency {} (not enabled)",
                    entry.id, dependency
                ));
            }
        }
    }

    if profile.kind == StageKind::Shadow {
        badges.push(String::from("hidden, not isolated"));
    }
    if profile.admin {
        badges.push(String::from("reduced isolation"));
        warnings.push(String::from(
            "admin=true gives the stage account administrator rights and reduces isolation",
        ));
    }

    let estimated_rss_mb = estimated_rss(profile, &catalog);
    if let Some(max_rss_mb) = profile.budget.max_rss_mb {
        if estimated_rss_mb > max_rss_mb {
            warnings.push(format!(
                "estimated RSS {estimated_rss_mb} MB exceeds budget {max_rss_mb} MB"
            ));
        }
    }

    ProfileValidation {
        ok: errors.is_empty(),
        badges,
        warnings,
        errors,
        estimated_rss_mb,
        profile_hash: profile_hash(profile),
    }
}

/// Diff two profiles: canonical hashes, changed field names, toggle set changes and RSS delta
/// (`b` minus `a`).
pub fn diff_profiles(a: &StageProfile, b: &StageProfile) -> ProfileDiff {
    let catalog = builtin_catalog();
    let mut changed_fields = Vec::new();
    if a.name != b.name {
        changed_fields.push(String::from("name"));
    }
    if a.kind != b.kind {
        changed_fields.push(String::from("kind"));
    }
    if a.preset != b.preset {
        changed_fields.push(String::from("preset"));
    }
    if a.admin != b.admin {
        changed_fields.push(String::from("admin"));
    }
    if a.budget.max_rss_mb != b.budget.max_rss_mb {
        changed_fields.push(String::from("budget.max_rss_mb"));
    }
    if a.budget.max_idle_cpu_pct != b.budget.max_idle_cpu_pct {
        changed_fields.push(String::from("budget.max_idle_cpu_pct"));
    }
    if sorted_strings(&a.enabled_toggles) != sorted_strings(&b.enabled_toggles) {
        changed_fields.push(String::from("enabled_toggles"));
    }
    if sorted_strings(&a.protected_apps) != sorted_strings(&b.protected_apps) {
        changed_fields.push(String::from("protected_apps"));
    }

    let toggles_a: BTreeSet<&str> = a.enabled_toggles.iter().map(String::as_str).collect();
    let toggles_b: BTreeSet<&str> = b.enabled_toggles.iter().map(String::as_str).collect();
    let toggles_added: Vec<String> = toggles_b
        .difference(&toggles_a)
        .map(|value| (*value).to_owned())
        .collect();
    let toggles_removed: Vec<String> = toggles_a
        .difference(&toggles_b)
        .map(|value| (*value).to_owned())
        .collect();

    let rss_a = estimated_rss(a, &catalog) as i64;
    let rss_b = estimated_rss(b, &catalog) as i64;

    ProfileDiff {
        hash_a: profile_hash(a),
        hash_b: profile_hash(b),
        changed_fields,
        toggles_added,
        toggles_removed,
        rss_delta_mb: rss_b - rss_a,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "stage-profile-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        root
    }

    #[test]
    fn catalog_contains_all_seeded_entries_with_expected_scopes_and_rss() {
        let catalog = builtin_catalog();
        for entry in &catalog {
            assert!(!entry.default_enabled, "{} should default off", entry.id);
            assert_eq!(entry.verified_macos_build, "26B131");
        }
        let get = |id: &str| {
            catalog
                .iter()
                .find(|entry| entry.id == id)
                .unwrap_or_else(|| panic!("missing catalog entry {id}"))
        };
        let stage_only = [
            (
                "now_playing",
                2u64,
                ToggleMechanism::Launchd,
                ToggleEffect::Live,
            ),
            (
                "batteries",
                38,
                ToggleMechanism::ScriptedGui,
                ToggleEffect::Live,
            ),
            (
                "finder_quicklook",
                128,
                ToggleMechanism::Launchd,
                ToggleEffect::AfterRelogin,
            ),
            (
                "airdrop_sharing",
                62,
                ToggleMechanism::Launchd,
                ToggleEffect::AfterRelogin,
            ),
            (
                "handoff",
                13,
                ToggleMechanism::Launchd,
                ToggleEffect::AfterRelogin,
            ),
            (
                "spotlight",
                114,
                ToggleMechanism::Launchd,
                ToggleEffect::AfterRelogin,
            ),
            (
                "siri_ai",
                325,
                ToggleMechanism::Launchd,
                ToggleEffect::AfterRelogin,
            ),
            (
                "media_analysis",
                131,
                ToggleMechanism::Launchd,
                ToggleEffect::AfterRelogin,
            ),
            (
                "widgets",
                755,
                ToggleMechanism::ScriptedGui,
                ToggleEffect::Live,
            ),
            (
                "icloud_agents",
                138,
                ToggleMechanism::Launchd,
                ToggleEffect::AfterRelogin,
            ),
            (
                "notifications",
                0,
                ToggleMechanism::ScriptedGui,
                ToggleEffect::Live,
            ),
            (
                "screen_saver",
                82,
                ToggleMechanism::Defaults,
                ToggleEffect::Live,
            ),
            (
                "app_nap",
                0,
                ToggleMechanism::Defaults,
                ToggleEffect::AfterRelogin,
            ),
        ];
        for (id, rss, mechanism, effect) in stage_only {
            let entry = get(id);
            assert_eq!(entry.scope, ToggleScope::StageOnly, "{id}");
            assert_eq!(entry.mechanism, mechanism, "{id}");
            assert_eq!(entry.effect, effect, "{id}");
            assert_eq!(entry.estimated_rss_mb, rss, "{id}");
        }
        assert_eq!(get("handoff").dependencies, vec!["airdrop_sharing"]);
        for id in [
            "night_shift",
            "true_tone",
            "wifi",
            "bluetooth",
            "volume",
            "display_sleep_assertion",
        ] {
            let entry = get(id);
            assert_eq!(entry.scope, ToggleScope::MachineWideBlocked, "{id}");
            assert_eq!(entry.estimated_rss_mb, 0, "{id}");
            assert!(entry.dependencies.is_empty(), "{id}");
        }
        let mut ids: Vec<&str> = catalog.iter().map(|entry| entry.id.as_str()).collect();
        let count = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), count, "catalog ids must be unique");
    }

    #[test]
    fn presets_match_the_contract() {
        let lean = preset_profile("lean-twin", StageKind::Twin, Preset::Lean);
        assert!(lean.enabled_toggles.is_empty());
        assert_eq!(lean.budget.max_rss_mb, Some(2500));
        assert_eq!(lean.budget.max_idle_cpu_pct, Some(5));
        assert_eq!(lean.preset, Preset::Lean);

        let realistic = preset_profile("realistic-twin", StageKind::Twin, Preset::Realistic);
        assert_eq!(
            realistic.enabled_toggles,
            vec![
                "now_playing",
                "batteries",
                "finder_quicklook",
                "notifications",
                "spotlight"
            ]
        );
        assert_eq!(realistic.budget.max_rss_mb, Some(3800));
        assert_eq!(realistic.budget.max_idle_cpu_pct, Some(10));

        let custom = preset_profile("custom-shadow", StageKind::Shadow, Preset::Custom);
        assert!(custom.enabled_toggles.is_empty());
        assert_eq!(custom.budget.max_rss_mb, None);
        assert_eq!(custom.budget.max_idle_cpu_pct, None);
        assert_eq!(custom.kind, StageKind::Shadow);
    }

    #[test]
    fn validation_accepts_clean_profiles_and_reports_estimates_and_badges() {
        let lean = preset_profile("lean-twin", StageKind::Twin, Preset::Lean);
        let result = validate_profile(&lean);
        assert!(result.ok, "{:?}", result.errors);
        assert!(result.errors.is_empty());
        assert!(result.badges.is_empty());
        assert!(result.warnings.is_empty());
        assert_eq!(result.estimated_rss_mb, 1650);
        assert_eq!(result.profile_hash.len(), 32);
        assert!(result
            .profile_hash
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));

        let realistic = preset_profile("realistic-twin", StageKind::Twin, Preset::Realistic);
        let result = validate_profile(&realistic);
        assert!(result.ok, "{:?}", result.errors);
        assert_eq!(result.estimated_rss_mb, 1932);
        assert!(result.warnings.is_empty());

        let shadow = preset_profile("lean-shadow", StageKind::Shadow, Preset::Lean);
        let result = validate_profile(&shadow);
        assert!(result.ok);
        assert_eq!(result.badges, vec!["hidden, not isolated"]);
        assert_eq!(result.estimated_rss_mb, 0);

        let shadow_realistic =
            preset_profile("realistic-shadow", StageKind::Shadow, Preset::Realistic);
        assert_eq!(validate_profile(&shadow_realistic).estimated_rss_mb, 282);

        let mut admin = preset_profile("admin-twin", StageKind::Twin, Preset::Lean);
        admin.admin = true;
        let result = validate_profile(&admin);
        assert!(result.ok);
        assert_eq!(result.badges, vec!["reduced isolation"]);
        assert_eq!(result.warnings.len(), 1);
        assert!(result.warnings[0].contains("admin=true"));
    }

    #[test]
    fn validation_rejects_bad_names_unknown_duplicates_blocked_and_missing_dependencies() {
        let mut profile = preset_profile("", StageKind::Twin, Preset::Custom);
        assert!(!validate_profile(&profile).ok);

        profile.name = "Upper_Case".to_owned();
        assert!(!validate_profile(&profile).ok);

        profile.name = "valid-name_1".to_owned();
        profile.enabled_toggles = vec!["does_not_exist".to_owned()];
        let result = validate_profile(&profile);
        assert!(!result.ok);
        assert!(result.errors.iter().any(|e| e.contains("unknown toggle")));

        profile.enabled_toggles = vec!["batteries".to_owned(), "batteries".to_owned()];
        let result = validate_profile(&profile);
        assert!(!result.ok);
        assert!(result.errors.iter().any(|e| e.contains("duplicate toggle")));

        for blocked in [
            "night_shift",
            "true_tone",
            "wifi",
            "bluetooth",
            "volume",
            "display_sleep_assertion",
        ] {
            profile.enabled_toggles = vec![blocked.to_owned()];
            let result = validate_profile(&profile);
            assert!(!result.ok, "{blocked} must be rejected");
            assert!(
                result
                    .errors
                    .iter()
                    .any(|e| e.contains("machine-wide blocked")),
                "{blocked}: {:?}",
                result.errors
            );
        }

        profile.enabled_toggles = vec!["handoff".to_owned()];
        let result = validate_profile(&profile);
        assert!(!result.ok);
        assert!(result.errors.iter().any(|e| e.contains("airdrop_sharing")));

        profile.enabled_toggles = vec!["handoff".to_owned(), "airdrop_sharing".to_owned()];
        let result = validate_profile(&profile);
        assert!(result.ok, "{:?}", result.errors);
        assert_eq!(result.estimated_rss_mb, 1650 + 13 + 62);
    }

    #[test]
    fn validation_warns_only_when_over_a_set_budget() {
        let mut profile = preset_profile("lean-twin", StageKind::Twin, Preset::Lean);
        assert!(validate_profile(&profile).warnings.is_empty());
        profile.enabled_toggles = vec!["widgets".to_owned(), "siri_ai".to_owned()];
        let result = validate_profile(&profile);
        assert!(result.ok);
        assert_eq!(result.estimated_rss_mb, 1650 + 755 + 325);
        assert_eq!(result.warnings.len(), 1);
        assert!(result.warnings[0].contains("exceeds budget 2500 MB"));

        let mut custom = preset_profile("custom-twin", StageKind::Twin, Preset::Custom);
        custom.enabled_toggles = vec!["widgets".to_owned()];
        let result = validate_profile(&custom);
        assert!(result.ok);
        assert!(result.warnings.is_empty(), "no cap means no budget warning");
    }

    #[test]
    fn hash_is_deterministic_order_independent_and_changes_with_fields() {
        assert_eq!(
            format!("{:032x}", fnv1a_128(b"")),
            "6c62272e07bb014262b821756295c58d"
        );
        let mut a = preset_profile("hash-test", StageKind::Twin, Preset::Realistic);
        a.protected_apps = vec!["Glance".to_owned(), "Discord".to_owned()];
        let hash_a = validate_profile(&a).profile_hash;
        assert_eq!(hash_a, validate_profile(&a).profile_hash);
        assert_eq!(hash_a.len(), 32);

        let mut b = a.clone();
        b.enabled_toggles.reverse();
        b.protected_apps.reverse();
        assert_eq!(hash_a, validate_profile(&b).profile_hash);

        let mut c = a.clone();
        c.enabled_toggles.push("batteries".to_owned());
        // Adding a duplicate still changes the canonical toggle list but not the hash of `a`.
        assert_ne!(hash_a, validate_profile(&c).profile_hash);
        let mut d = a.clone();
        d.name = "hash-test-2".to_owned();
        assert_ne!(hash_a, validate_profile(&d).profile_hash);
        let mut e = a.clone();
        e.admin = true;
        assert_ne!(hash_a, validate_profile(&e).profile_hash);
    }

    #[test]
    fn load_and_save_profiles_roundtrip_in_toml_and_json() {
        let root = temp_path("load");
        let profile = preset_profile("roundtrip", StageKind::Shadow, Preset::Realistic);
        let toml_path = root.join("profile.toml");
        save_profile(&toml_path, &profile).expect("save toml");
        let loaded = load_profile(&toml_path).expect("load toml");
        assert_eq!(loaded, profile);

        let json_path = root.join("profile.json");
        save_profile(&json_path, &profile).expect("save json");
        let loaded = load_profile(&json_path).expect("load json");
        assert_eq!(loaded, profile);

        let custom = preset_profile("custom", StageKind::Twin, Preset::Custom);
        let custom_toml = root.join("custom.toml");
        save_profile(&custom_toml, &custom).expect("save custom toml");
        assert_eq!(load_profile(&custom_toml).expect("load custom"), custom);

        let bad = root.join("profile.yaml");
        std::fs::write(&bad, "name: x").expect("write bad");
        assert!(load_profile(&bad).is_err());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn diff_reports_hashes_changed_fields_toggle_sets_and_rss_delta() {
        let lean = preset_profile("a", StageKind::Twin, Preset::Lean);
        let same = diff_profiles(&lean, &lean);
        assert_eq!(same.hash_a, same.hash_b);
        assert!(same.changed_fields.is_empty());
        assert!(same.toggles_added.is_empty());
        assert!(same.toggles_removed.is_empty());
        assert_eq!(same.rss_delta_mb, 0);

        let realistic = preset_profile("a", StageKind::Twin, Preset::Realistic);
        let diff = diff_profiles(&lean, &realistic);
        assert_ne!(diff.hash_a, diff.hash_b);
        for field in [
            "preset",
            "budget.max_rss_mb",
            "budget.max_idle_cpu_pct",
            "enabled_toggles",
        ] {
            assert!(diff.changed_fields.contains(&field.to_owned()), "{field}");
        }
        assert_eq!(
            diff.toggles_added,
            vec![
                "batteries",
                "finder_quicklook",
                "notifications",
                "now_playing",
                "spotlight"
            ]
        );
        assert!(diff.toggles_removed.is_empty());
        assert_eq!(diff.rss_delta_mb, 282);

        let reverse = diff_profiles(&realistic, &lean);
        assert_eq!(reverse.toggles_removed.len(), 5);
        assert_eq!(reverse.rss_delta_mb, -282);

        let mut b = lean.clone();
        b.name = "b".to_owned();
        b.protected_apps = vec!["Discord".to_owned()];
        b.budget.max_rss_mb = None;
        let diff = diff_profiles(&lean, &b);
        assert!(diff.changed_fields.contains(&"name".to_owned()));
        assert!(diff.changed_fields.contains(&"protected_apps".to_owned()));
        assert!(diff
            .changed_fields
            .contains(&"budget.max_rss_mb".to_owned()));
    }
}
