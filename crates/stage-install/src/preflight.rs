//! `--plan` preflight: every check that execution runs and that a non-root process can observe.
//!
//! Execution of `install-helper` runs as root and stops at the first failed check. `--plan` runs
//! the same checks without root and reports each would-fail one with its remediation, so a
//! printed `bootstrap: sudo ...` line is never one that cannot succeed.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::shellquote::quote_argv;
use stage_macos::signing::SignatureVerifier;

use crate::config::{verify_path_ancestors, InstallConfig};
use crate::plan::InstallVerb;
use crate::runtime::{check_installer_binary, check_layout_file, resolve_policy};

/// Where an explicit install config is placed root-owned before the one-time bootstrap. Defined
/// once; the plan derives the directories to create from this path.
pub const DEFAULT_BOOTSTRAP_CONFIG_PATH: &str =
    "/Library/Application Support/Stage/bootstrap/install-config.json";

/// One preflight check as `--plan` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCheck {
    pub id: String,
    pub ok: bool,
    pub detail: String,
    /// What to do about a failed check; absent when the check passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Set for a root-only check that `--plan` could not run: `ok` then means only "not a
    /// would-fail", and this says why it was not evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_run_reason: Option<String>,
}

impl PlanCheck {
    fn pass(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ok: true,
            detail: detail.into(),
            remediation: None,
            not_run_reason: None,
        }
    }

    fn fail(
        id: impl Into<String>,
        detail: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            ok: false,
            detail: detail.into(),
            remediation: Some(remediation.into()),
            not_run_reason: None,
        }
    }
}

/// Shell steps that make an explicit config acceptable, and the config path the bootstrap
/// command must then use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapPlacement {
    pub config_path: PathBuf,
    pub prerequisite_argv: Vec<Vec<String>>,
}

impl BootstrapPlacement {
    /// The steps as shell-quoted lines for display.
    pub fn prerequisite_commands(&self) -> Vec<String> {
        self.prerequisite_argv
            .iter()
            .map(|argv| quote_argv(argv))
            .collect()
    }
}

/// Place `explicit` for bootstrap. A config that already passes [`check_layout_file`] is used
/// in place; otherwise it is copied root-owned 0444 to [`DEFAULT_BOOTSTRAP_CONFIG_PATH`].
///
/// Only directories that do not exist yet get an `install -d`: that command regroups and
/// rechmods an existing directory, so an existing system directory is never rewritten. An
/// existing ancestor that fails the trust rules is reported by the `bootstrap-config-location` check.
pub fn bootstrap_placement(
    explicit: &Path,
    explicit_acceptable: bool,
    exists: &dyn Fn(&Path) -> bool,
) -> BootstrapPlacement {
    if explicit_acceptable {
        return BootstrapPlacement {
            config_path: explicit.to_path_buf(),
            prerequisite_argv: Vec::new(),
        };
    }
    let dest = Path::new(DEFAULT_BOOTSTRAP_CONFIG_PATH);
    let dest_text = dest.display().to_string();
    let strings = |parts: &[&str]| parts.iter().map(|part| (*part).to_owned()).collect();
    let mut argv: Vec<Vec<String>> = Vec::new();
    // Every directory the default location adds below the system `/Library`.
    let mut dirs: Vec<&Path> = dest
        .ancestors()
        .skip(1)
        .take_while(|dir| dir.parent().is_some_and(|parent| parent != Path::new("/")))
        .collect();
    dirs.reverse();
    for dir in dirs.into_iter().filter(|dir| !exists(dir)) {
        argv.push(strings(&[
            "sudo",
            "install",
            "-d",
            "-o",
            "root",
            "-g",
            "wheel",
            "-m",
            "0755",
            &dir.display().to_string(),
        ]));
    }
    if explicit == dest {
        argv.push(strings(&["sudo", "chown", "root:wheel", &dest_text]));
        argv.push(strings(&["sudo", "chmod", "0444", &dest_text]));
    } else {
        argv.push(strings(&[
            "sudo",
            "install",
            "-o",
            "root",
            "-g",
            "wheel",
            "-m",
            "0444",
            &explicit.display().to_string(),
            &dest_text,
        ]));
    }
    BootstrapPlacement {
        config_path: dest.to_path_buf(),
        prerequisite_argv: argv,
    }
}

fn path_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// What a check run needs to know about this invocation.
pub struct PlanInputs<'a> {
    pub config: &'a InstallConfig,
    pub verb: InstallVerb,
    /// The running installer, which `install-helper` copies to its installed path.
    pub installer_source: &'a Path,
    /// `--config` when given; its file is re-verified by execution.
    pub explicit_config: Option<&'a Path>,
    /// True when the running installer is not already the installed one.
    pub bootstrap: bool,
    pub verifier: &'a dyn SignatureVerifier,
}

/// Whether a non-root process can evaluate a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Evaluated identically by `--plan` and by execution.
    Observable,
    /// Only meaningful as root; `--plan` reports it as not run, with this reason.
    RootOnly(&'static str),
}

/// One entry of the single list of execution checks. `--plan` and execution both iterate
/// [`CHECKS`]; a check cannot be added without choosing its [`Scope`].
#[derive(Debug, Clone, Copy)]
pub struct CheckDef {
    pub id: &'static str,
    pub scope: Scope,
    /// The check primitives this entry stands for. A source-scan test requires every primitive
    /// execution calls to be listed here, so new enforcement cannot bypass the list.
    pub primitives: &'static [&'static str],
}

const ANCESTOR_PATHS: &str = "verify_path_ancestors";

/// The single list of execution checks.
pub const CHECKS: &[CheckDef] = &[
    CheckDef {
        id: "root-invocation",
        scope: Scope::RootOnly("execution must run as root via sudo by the configured owner"),
        primitives: &["check_privileged_invocation"],
    },
    CheckDef {
        id: "config-file",
        scope: Scope::Observable,
        primitives: &["check_layout_file", "verify_explicit_config_path"],
    },
    CheckDef {
        id: "bootstrap-config-location",
        scope: Scope::Observable,
        primitives: &[],
    },
    CheckDef {
        id: "ancestors-installer_path",
        scope: Scope::Observable,
        primitives: &[ANCESTOR_PATHS],
    },
    CheckDef {
        id: "ancestors-helper_dest",
        scope: Scope::Observable,
        primitives: &[ANCESTOR_PATHS],
    },
    CheckDef {
        id: "ancestors-helper_plist_path",
        scope: Scope::Observable,
        primitives: &[ANCESTOR_PATHS],
    },
    CheckDef {
        id: "ancestors-sudoers_path",
        scope: Scope::Observable,
        primitives: &[ANCESTOR_PATHS],
    },
    CheckDef {
        id: "ancestors-trust_anchor_path",
        scope: Scope::Observable,
        primitives: &[ANCESTOR_PATHS],
    },
    CheckDef {
        id: "ancestors-helper_socket_path",
        scope: Scope::Observable,
        primitives: &[ANCESTOR_PATHS],
    },
    CheckDef {
        id: "ancestors-helper_state_dir",
        scope: Scope::Observable,
        primitives: &[ANCESTOR_PATHS],
    },
    CheckDef {
        id: "ancestors-layout_path",
        scope: Scope::Observable,
        primitives: &[ANCESTOR_PATHS],
    },
    CheckDef {
        id: "installer-binary",
        scope: Scope::Observable,
        primitives: &["check_installer_binary", "check_root_owned_path"],
    },
    CheckDef {
        id: "installer-source",
        scope: Scope::Observable,
        primitives: &["read_staged"],
    },
    CheckDef {
        id: "helper-source",
        scope: Scope::Observable,
        primitives: &[],
    },
    CheckDef {
        id: "trust-anchor",
        scope: Scope::Observable,
        primitives: &["resolve_policy", "verify_layout_digest"],
    },
    CheckDef {
        id: "signature-installer",
        scope: Scope::Observable,
        primitives: &["verify_expected", "verify_signatures"],
    },
    CheckDef {
        id: "signature-helper",
        scope: Scope::Observable,
        primitives: &[],
    },
    CheckDef {
        id: "staging-dir",
        scope: Scope::RootOnly("a root-owned 0700 staging directory can only be created by root"),
        primitives: &["create_private_staging_dir", "verify_staged_bytes"],
    },
    CheckDef {
        id: "root-steps",
        scope: Scope::RootOnly("every plan step is re-validated and requires root"),
        primitives: &["plan_preflight_plan"],
    },
    CheckDef {
        id: "installed-state",
        scope: Scope::RootOnly("re-verifies files, modes and the daemon written by this very run"),
        primitives: &[
            "verify_file_spec",
            "verify_plan_files",
            "verify_state_dir",
            "verify_removed_check",
            "check_root_owned_file",
        ],
    },
];

fn install_only(id: &str) -> bool {
    matches!(
        id,
        "installer-source"
            | "helper-source"
            | "trust-anchor"
            | "signature-installer"
            | "signature-helper"
            | "installed-state"
    )
}

fn applies(def: &CheckDef, inputs: &PlanInputs<'_>) -> bool {
    match def.id {
        "config-file" => inputs.explicit_config.is_some(),
        "bootstrap-config-location" => inputs
            .explicit_config
            .is_some_and(|path| check_layout_file(path).is_err()),
        "installer-binary" => !inputs.bootstrap,
        id if install_only(id) => inputs.verb == InstallVerb::InstallHelper,
        _ => true,
    }
}

fn ancestor_path(config: &InstallConfig, name: &str) -> Option<PathBuf> {
    Some(match name {
        "installer_path" => config.installer_path.clone(),
        "helper_dest" => config.helper_dest.clone(),
        "helper_plist_path" => config.helper_plist_path.clone(),
        "sudoers_path" => config.sudoers_path.clone(),
        "trust_anchor_path" => config.trust_anchor_path.clone(),
        "helper_socket_path" => config.helper_socket_path.clone(),
        "helper_state_dir" => config.helper_state_dir.clone(),
        "layout_path" => crate::config::layout_path_for_installer(&config.installer_path),
        _ => return None,
    })
}

fn unknown_check(id: &str) -> StageError {
    StageError::new(
        ErrorCode::HarnessInvariantViolation,
        Phase::Preflight,
        format!("check '{id}' is registered but has no evaluator"),
    )
}

fn source_file(label: &str, path: &Path) -> Result<String, StageError> {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(format!("{label} {} exists", path.display())),
        Ok(_) => Err(StageError::new(
            ErrorCode::HostIoError,
            Phase::Preflight,
            format!("{label} {} is not a regular file", path.display()),
        )),
        Err(error) => Err(StageError::new(
            ErrorCode::HostIoError,
            Phase::Preflight,
            format!("{label} {}: {error}", path.display()),
        )),
    }
}

fn signature(inputs: &PlanInputs<'_>, path: &Path, identifier: &str) -> Result<String, StageError> {
    let policy = resolve_policy(inputs.config, inputs.bootstrap)?;
    policy.verify_expected(inputs.verifier, path, Some(identifier), None)?;
    Ok(format!(
        "{} satisfies the pinned identity (identifier '{identifier}')",
        path.display()
    ))
}

/// Evaluate one observable check. The same code runs under `--plan` and under execution.
fn evaluate(id: &str, inputs: &PlanInputs<'_>) -> Result<String, StageError> {
    let config = inputs.config;
    match id {
        "config-file" => {
            let path = inputs.explicit_config.ok_or_else(|| unknown_check(id))?;
            check_layout_file(path)?;
            Ok(format!(
                "{} is a root-owned 0444 file in a root-only tree",
                path.display()
            ))
        }
        "bootstrap-config-location" => {
            let dest = Path::new(DEFAULT_BOOTSTRAP_CONFIG_PATH);
            verify_path_ancestors("bootstrap_config_path", dest, false)?;
            Ok(format!(
                "existing ancestors of {} are trusted",
                dest.display()
            ))
        }
        "installer-binary" => {
            check_installer_binary(&config.installer_path)?;
            Ok(format!(
                "{} is root-owned 0555",
                config.installer_path.display()
            ))
        }
        "installer-source" => source_file("installer", inputs.installer_source),
        "helper-source" => source_file("helper", &config.helper_source),
        "trust-anchor" => {
            resolve_policy(config, inputs.bootstrap)?;
            Ok(String::from(
                "trust anchor policy resolves for the configured identity",
            ))
        }
        "signature-installer" => signature(
            inputs,
            inputs.installer_source,
            &config.installer_identifier,
        ),
        "signature-helper" => signature(inputs, &config.helper_source, &config.helper_identifier),
        other => match other
            .strip_prefix("ancestors-")
            .and_then(|name| Some((name, ancestor_path(config, name)?)))
        {
            Some((name, path)) => {
                verify_path_ancestors(name, &path, false)?;
                Ok(format!(
                    "existing ancestors of {} are root-owned and not group/other writable",
                    path.display()
                ))
            }
            None => Err(unknown_check(other)),
        },
    }
}

fn remediation(id: &str, inputs: &PlanInputs<'_>) -> String {
    match id {
        "config-file" => match inputs.explicit_config {
            Some(path) => format!(
                "the install config must be a root-owned 0444 file in a root-only tree; run: {}",
                bootstrap_placement(path, false, &path_exists)
                    .prerequisite_commands()
                    .join(" && ")
            ),
            None => String::from("pass the install config with --config"),
        },
        "bootstrap-config-location" => String::from(
            "an existing system directory on the bootstrap path is not root-owned or is group/other writable; fix it by hand (the installer never rewrites existing directories)",
        ),
        "installer-binary" => format!(
            "the installed installer must be root-owned 0555 at {}; re-run the bootstrap",
            inputs.config.installer_path.display()
        ),
        "installer-source" => String::from("run stage-install from the built, signed binary"),
        "helper-source" => String::from("build stage-helper and set helper_source to it"),
        "trust-anchor" => String::from(
            "fix the identity in the install config, or run uninstall-helper to drop the stale root-owned trust anchor",
        ),
        "signature-installer" | "signature-helper" => String::from(
            "sign the binary with the pinned identity and its configured identifier (codesign --options runtime)",
        ),
        other if other.starts_with("ancestors-") => format!(
            "place {} under a root-owned system tree (for example /Library) with no group/other-writable or symlinked ancestor, then update the install config",
            other.trim_start_matches("ancestors-")
        ),
        _ => String::from("see the check detail"),
    }
}

/// Every check that applies to this invocation, in list order.
fn applicable<'a>(inputs: &'a PlanInputs<'_>) -> impl Iterator<Item = &'static CheckDef> + 'a {
    CHECKS.iter().filter(move |def| applies(def, inputs))
}

/// Run every applicable check without root. Observable checks are evaluated; root-only checks
/// are listed as not run, with their reason.
pub fn plan_checks(inputs: &PlanInputs<'_>) -> Vec<PlanCheck> {
    applicable(inputs)
        .map(|def| match def.scope {
            Scope::RootOnly(reason) => PlanCheck {
                id: def.id.to_owned(),
                ok: true,
                detail: format!("not run (root-only): {reason}"),
                remediation: None,
                not_run_reason: Some(reason.to_owned()),
            },
            Scope::Observable => match evaluate(def.id, inputs) {
                Ok(detail) => PlanCheck::pass(def.id, detail),
                Err(error) => {
                    PlanCheck::fail(def.id, error.message.clone(), remediation(def.id, inputs))
                }
            },
        })
        .collect()
}

/// Execution's side of the same list: the first failing observable check stops the install.
pub fn enforce_checks(inputs: &PlanInputs<'_>) -> Result<(), StageError> {
    for def in applicable(inputs).filter(|def| def.scope == Scope::Observable) {
        evaluate(def.id, inputs)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unacceptable_config_is_copied_to_the_default_location_with_quoted_steps() {
        let placement =
            bootstrap_placement(Path::new("/srv/operator/my config.json"), false, &|_| false);
        assert_eq!(
            placement.config_path,
            PathBuf::from(DEFAULT_BOOTSTRAP_CONFIG_PATH)
        );
        assert_eq!(
            placement.prerequisite_commands(),
            vec![
                "sudo install -d -o root -g wheel -m 0755 '/Library/Application Support'"
                    .to_owned(),
                "sudo install -d -o root -g wheel -m 0755 '/Library/Application Support/Stage'"
                    .to_owned(),
                "sudo install -d -o root -g wheel -m 0755 '/Library/Application Support/Stage/bootstrap'"
                    .to_owned(),
                "sudo install -o root -g wheel -m 0444 '/srv/operator/my config.json' '/Library/Application Support/Stage/bootstrap/install-config.json'"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn an_existing_ancestor_never_appears_in_the_emitted_commands() {
        let existing = [
            Path::new("/Library/Application Support"),
            Path::new("/Library/Application Support/Stage"),
        ];
        let placement = bootstrap_placement(Path::new("/srv/operator/c.json"), false, &|dir| {
            existing.contains(&dir)
        });
        let joined = placement.prerequisite_commands().join("\n");
        assert!(
            !joined.contains("install -d -o root -g wheel -m 0755 '/Library/Application Support'")
                && !joined.contains("-m 0755 '/Library/Application Support/Stage'\n"),
            "{joined}"
        );
        assert_eq!(
            placement
                .prerequisite_commands()
                .iter()
                .filter(|line| line.contains("install -d"))
                .count(),
            1,
            "{joined}"
        );
        assert!(joined.contains("-m 0755 '/Library/Application Support/Stage/bootstrap'"));
    }

    #[test]
    fn an_acceptable_config_is_used_in_place() {
        let placement = bootstrap_placement(Path::new("/Library/Stage/c.json"), true, &|_| false);
        assert_eq!(
            placement.config_path,
            PathBuf::from("/Library/Stage/c.json")
        );
        assert!(placement.prerequisite_commands().is_empty());
    }

    #[test]
    fn a_config_already_at_the_default_location_is_chowned_not_copied_onto_itself() {
        let placement =
            bootstrap_placement(Path::new(DEFAULT_BOOTSTRAP_CONFIG_PATH), false, &|_| false);
        let last = placement.prerequisite_commands().len();
        assert_eq!(
            &placement.prerequisite_commands()[last - 2..],
            [
                "sudo chown root:wheel '/Library/Application Support/Stage/bootstrap/install-config.json'",
                "sudo chmod 0444 '/Library/Application Support/Stage/bootstrap/install-config.json'",
            ]
        );
    }

    #[test]
    fn a_config_the_current_user_owns_would_fail_with_the_copy_steps(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = stage_test_support::short_temp_root()?;
        let path = root.path().join("install-config.json");
        stage_platform::store::write_atomic_user(&path, b"{}")?;
        let fixture = fixture(root.path(), Some(&path), false);
        let checks = plan_checks(&fixture.inputs());
        let check = checks
            .iter()
            .find(|check| check.id == "config-file")
            .ok_or("config-file check present")?;
        assert!(!check.ok, "{check:?}");
        let remediation = check
            .remediation
            .clone()
            .ok_or("failed check has a remediation")?;
        assert!(remediation.contains("sudo install -d -o root -g wheel -m 0755"));
        assert!(remediation.contains("sudo install -o root -g wheel -m 0444"));
        Ok(())
    }

    struct Failing;
    impl SignatureVerifier for Failing {
        fn verify_artifact(
            &self,
            _path: &Path,
        ) -> Result<stage_macos::signing::SignatureRecord, StageError> {
            Err(StageError::new(
                ErrorCode::HostCommandFailed,
                Phase::Preflight,
                "no codesign in unit tests",
            ))
        }
    }

    struct Fixture {
        config: InstallConfig,
        explicit: Option<PathBuf>,
        installer: PathBuf,
        bootstrap: bool,
        verifier: Failing,
    }

    impl Fixture {
        fn inputs(&self) -> PlanInputs<'_> {
            PlanInputs {
                config: &self.config,
                verb: InstallVerb::InstallHelper,
                installer_source: &self.installer,
                explicit_config: self.explicit.as_deref(),
                bootstrap: self.bootstrap,
                verifier: &self.verifier,
            }
        }
    }

    fn fixture(root: &Path, explicit: Option<&Path>, bootstrap: bool) -> Fixture {
        let dir = PathBuf::from("/Library/PrivilegedHelperTools/io.stage");
        Fixture {
            config: InstallConfig {
                schema_version: 1,
                owner: String::from("operator"),
                owner_uid: 502,
                installer_path: dir.join("stage-install"),
                helper_source: root.join("stage-helper"),
                helper_dest: dir.join("stage-helper"),
                helper_label: String::from("io.stage.helper"),
                helper_plist_path: PathBuf::from("/Library/LaunchDaemons/io.stage.helper.plist"),
                helper_socket_path: dir.join("helper.sock"),
                helper_state_dir: PathBuf::from("/Library/Application Support/Stage/helper"),
                stage_account: String::from("stageaccount"),
                stage_uid: 503,
                sudoers_path: PathBuf::from("/private/etc/sudoers.d/stage-install"),
                trust_anchor_path: dir.join("trust.json"),
                installer_identifier: String::from("stage-install"),
                helper_identifier: String::from("stage-helper"),
                identity: crate::config::IdentityConfig {
                    name: String::from("Stage Local Signing"),
                    certificate_sha256: "c".repeat(64),
                    designated_requirement: String::from("certificate leaf = H\"cc\""),
                },
            },
            explicit: explicit.map(Path::to_path_buf),
            installer: root.join("stage-install"),
            bootstrap,
            verifier: Failing,
        }
    }

    #[test]
    fn plan_evaluates_every_registered_check_and_marks_the_rest_root_only(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = stage_test_support::short_temp_root()?;
        let config = root.path().join("install-config.json");
        stage_platform::store::write_atomic_user(&config, b"{}")?;
        // Not bootstrap + an unacceptable explicit config make every conditional check apply.
        let fixture = fixture(root.path(), Some(&config), false);
        let inputs = fixture.inputs();
        let checks = plan_checks(&inputs);
        let planned: Vec<&str> = checks.iter().map(|check| check.id.as_str()).collect();
        let registered: Vec<&str> = CHECKS.iter().map(|def| def.id).collect();
        assert_eq!(planned, registered, "plan and execution iterate one list");
        for def in CHECKS {
            let check = checks
                .iter()
                .find(|check| check.id == def.id)
                .ok_or("planned")?;
            match def.scope {
                Scope::RootOnly(reason) => {
                    assert!(!reason.trim().is_empty(), "{} needs a reason", def.id);
                    assert_eq!(check.not_run_reason.as_deref(), Some(reason));
                }
                Scope::Observable => {
                    assert!(check.not_run_reason.is_none(), "{}", def.id);
                    assert!(
                        !check.detail.contains("no evaluator"),
                        "{} is registered observable but has no evaluator",
                        def.id
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn execution_enforces_exactly_the_observable_checks_plan_evaluates(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = stage_test_support::short_temp_root()?;
        let config = root.path().join("install-config.json");
        stage_platform::store::write_atomic_user(&config, b"{}")?;
        let fixture = fixture(root.path(), Some(&config), false);
        let inputs = fixture.inputs();
        let planned_failure = plan_checks(&inputs)
            .into_iter()
            .find(|check| !check.ok)
            .ok_or("a would-fail check")?;
        let error = enforce_checks(&inputs).err().ok_or("execution fails too")?;
        assert_eq!(
            error.message, planned_failure.detail,
            "execution stops at the first check plan reports as would-fail"
        );
        Ok(())
    }

    /// Check primitives called by execution or by `main` that are NOT install preconditions.
    const NOT_PRECONDITIONS: &[(&str, &str)] = &[
        (
            "check_layout_trust",
            "doctor and status report installed trust; not an install gate",
        ),
        (
            "check_layout_trust_with_verifier",
            "doctor and status report installed trust",
        ),
        (
            "verify_install_trust",
            "status verb's post-install trust report",
        ),
        (
            "resolve_config",
            "loads the config the checks then run against",
        ),
        (
            "verify_existing_private_state_dir",
            "approve verb's state directory check",
        ),
        (
            "check_privileged_invocation",
            "listed under root-invocation",
        ),
    ];

    #[test]
    fn every_check_primitive_execution_calls_is_registered_or_explained() {
        let mut called = std::collections::BTreeSet::new();
        for source in [include_str!("runtime.rs"), include_str!("main.rs")] {
            for (index, _) in source.match_indices('(') {
                let head = &source[..index];
                let start = head
                    .rfind(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                    .map_or(0, |at| at + 1);
                let name = &head[start..];
                let before = head[..start].trim_end();
                if before.ends_with("fn") {
                    continue;
                }
                if [
                    "check_",
                    "verify_",
                    "resolve_",
                    "plan_preflight",
                    "create_private_staging",
                    "read_staged",
                ]
                .iter()
                .any(|prefix| name.starts_with(prefix))
                {
                    called.insert(name.to_owned());
                }
            }
        }
        assert!(
            called.contains("verify_path_ancestors"),
            "scan is live: {called:?}"
        );
        let registered: std::collections::BTreeSet<&str> = CHECKS
            .iter()
            .flat_map(|def| def.primitives.iter().copied())
            .chain(NOT_PRECONDITIONS.iter().map(|(name, _)| *name))
            .collect();
        let unregistered: Vec<&String> = called
            .iter()
            .filter(|name| !registered.contains(name.as_str()))
            .collect();
        assert!(
            unregistered.is_empty(),
            "execution calls check primitives missing from preflight::CHECKS (add a CheckDef, observable or root-only with a reason): {unregistered:?}"
        );
    }
}
