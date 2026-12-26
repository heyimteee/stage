//! `--plan` preflight: every check that execution runs and that a non-root process can observe.
//!
//! Execution of `install-helper` runs as root and stops at the first failed check. `--plan` runs
//! the same checks without root and reports each would-fail one with its remediation, so a
//! printed `bootstrap: sudo ...` line is never one that cannot succeed.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use stage_core::shellquote::{quote_arg, quote_argv};
use stage_macos::signing::SignatureVerifier;

use crate::config::{verify_path_ancestors, InstallConfig};
use crate::plan::InstallVerb;
use crate::runtime::{check_layout_file, resolve_policy};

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
}

impl PlanCheck {
    fn pass(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ok: true,
            detail: detail.into(),
            remediation: None,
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
        }
    }
}

/// Shell steps that make an explicit config acceptable, and the config path the bootstrap
/// command must then use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapPlacement {
    pub config_path: PathBuf,
    pub prerequisite_commands: Vec<String>,
}

/// Place `explicit` for bootstrap. A config that already passes [`check_layout_file`] is used
/// in place; otherwise it is copied root-owned 0444 to [`DEFAULT_BOOTSTRAP_CONFIG_PATH`].
///
/// Only directories that do not exist yet get an `install -d`: that command regroups and
/// rechmods an existing directory, so an existing system directory is never rewritten. An
/// existing ancestor that fails the trust rules is reported by [`bootstrap_location_check`].
pub fn bootstrap_placement(
    explicit: &Path,
    explicit_acceptable: bool,
    exists: &dyn Fn(&Path) -> bool,
) -> BootstrapPlacement {
    if explicit_acceptable {
        return BootstrapPlacement {
            config_path: explicit.to_path_buf(),
            prerequisite_commands: Vec::new(),
        };
    }
    let dest = Path::new(DEFAULT_BOOTSTRAP_CONFIG_PATH);
    let dest_text = dest.display().to_string();
    let mut commands = Vec::new();
    // Every directory the default location adds below the system `/Library`.
    let mut dirs: Vec<&Path> = dest
        .ancestors()
        .skip(1)
        .take_while(|dir| dir.parent().is_some_and(|parent| parent != Path::new("/")))
        .collect();
    dirs.reverse();
    for dir in dirs.into_iter().filter(|dir| !exists(dir)) {
        commands.push(quote_argv(&[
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
        commands.push(quote_argv(&["sudo", "chown", "root:wheel", &dest_text]));
        commands.push(quote_argv(&["sudo", "chmod", "0444", &dest_text]));
    } else {
        commands.push(quote_argv(&[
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
        prerequisite_commands: commands,
    }
}

/// What the plan needs to know about this invocation.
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

/// Run every observable execution check. Never touches the filesystem except by reading.
pub fn plan_checks(inputs: &PlanInputs<'_>) -> Vec<PlanCheck> {
    let config = inputs.config;
    let mut checks = Vec::new();
    if let Some(path) = inputs.explicit_config {
        let check = config_file_check(path);
        let accepted = check.ok;
        checks.push(check);
        if !accepted {
            checks.push(bootstrap_location_check());
        }
    }
    let layout = crate::config::layout_path_for_installer(&config.installer_path);
    for (name, path) in [
        ("installer_path", &config.installer_path),
        ("helper_dest", &config.helper_dest),
        ("helper_plist_path", &config.helper_plist_path),
        ("sudoers_path", &config.sudoers_path),
        ("trust_anchor_path", &config.trust_anchor_path),
        ("helper_socket_path", &config.helper_socket_path),
        ("helper_state_dir", &config.helper_state_dir),
        ("layout_path", &layout),
    ] {
        checks.push(match verify_path_ancestors(name, path, false) {
            Ok(()) => PlanCheck::pass(
                format!("ancestors-{name}"),
                format!("existing ancestors of {} are root-owned and not group/other writable", path.display()),
            ),
            Err(error) => PlanCheck::fail(
                format!("ancestors-{name}"),
                error.message.clone(),
                format!(
                    "place {name} under a root-owned system tree (for example /Library) with no group/other-writable or symlinked ancestor, then update the install config"
                ),
            ),
        });
    }
    if inputs.verb == InstallVerb::InstallHelper {
        checks.extend(install_source_checks(inputs));
    }
    checks
}

/// The default bootstrap location must itself sit under trusted ancestors; an existing ancestor
/// that fails is reported, never rewritten.
fn bootstrap_location_check() -> PlanCheck {
    let dest = Path::new(DEFAULT_BOOTSTRAP_CONFIG_PATH);
    match verify_path_ancestors("bootstrap_config_path", dest, false) {
        Ok(()) => PlanCheck::pass(
            "bootstrap-config-location",
            format!("existing ancestors of {} are trusted", dest.display()),
        ),
        Err(error) => PlanCheck::fail(
            "bootstrap-config-location",
            error.message.clone(),
            "an existing system directory on the bootstrap path is not root-owned or is group/other writable; fix it by hand (the installer never rewrites existing directories)",
        ),
    }
}

fn path_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn config_file_check(path: &Path) -> PlanCheck {
    match check_layout_file(path) {
        Ok(_) => PlanCheck::pass(
            "config-file",
            format!(
                "{} is a root-owned 0444 file in a root-only tree",
                path.display()
            ),
        ),
        Err(error) => {
            let placement = bootstrap_placement(path, false, &path_exists);
            PlanCheck::fail(
                "config-file",
                error.message.clone(),
                format!(
                    "the install config must be a root-owned 0444 file in a root-only tree; run: {}",
                    placement.prerequisite_commands.join(" && ")
                ),
            )
        }
    }
}

fn source_check(id: &str, label: &str, path: &Path) -> PlanCheck {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            PlanCheck::pass(id, format!("{label} {} exists", path.display()))
        }
        Ok(_) => PlanCheck::fail(
            id,
            format!("{label} {} is not a regular file", path.display()),
            format!("point the install config at the built {label} binary"),
        ),
        Err(error) => PlanCheck::fail(
            id,
            format!("{label} {}: {error}", path.display()),
            format!("build {label} and set the install config path to it"),
        ),
    }
}

fn install_source_checks(inputs: &PlanInputs<'_>) -> Vec<PlanCheck> {
    let config = inputs.config;
    let mut checks = vec![
        source_check("installer-source", "installer", inputs.installer_source),
        source_check("helper-source", "helper", &config.helper_source),
    ];
    let policy = match resolve_policy(config, inputs.bootstrap) {
        Ok(policy) => {
            checks.push(PlanCheck::pass(
                "trust-anchor",
                "trust anchor policy resolves for the configured identity",
            ));
            policy
        }
        Err(error) => {
            checks.push(PlanCheck::fail(
                "trust-anchor",
                error.message.clone(),
                "fix the identity in the install config, or run uninstall-helper to drop the stale root-owned trust anchor",
            ));
            for id in ["signature-installer", "signature-helper"] {
                checks.push(PlanCheck::fail(
                    id,
                    "not run: the trust anchor policy is unavailable",
                    "resolve the trust-anchor check first",
                ));
            }
            return checks;
        }
    };
    for (id, path, identifier) in [
        (
            "signature-installer",
            inputs.installer_source,
            &config.installer_identifier,
        ),
        (
            "signature-helper",
            &config.helper_source,
            &config.helper_identifier,
        ),
    ] {
        checks.push(
            match policy.verify_expected(inputs.verifier, path, Some(identifier), None) {
                Ok(_) => PlanCheck::pass(
                    id,
                    format!(
                        "{} satisfies the pinned identity (identifier '{identifier}')",
                        path.display()
                    ),
                ),
                Err(error) => PlanCheck::fail(
                    id,
                    error.message.clone(),
                    format!(
                        "sign {} with the pinned identity and identifier '{identifier}' (codesign --options runtime)",
                        quote_arg(&path.display().to_string())
                    ),
                ),
            },
        );
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unacceptable_config_is_copied_to_the_default_location_with_quoted_steps() {
        let placement = bootstrap_placement(Path::new("/Users/me/my config.json"), false, &|_| false);
        assert_eq!(
            placement.config_path,
            PathBuf::from(DEFAULT_BOOTSTRAP_CONFIG_PATH)
        );
        assert_eq!(
            placement.prerequisite_commands,
            vec![
                "sudo install -d -o root -g wheel -m 0755 '/Library/Application Support'"
                    .to_owned(),
                "sudo install -d -o root -g wheel -m 0755 '/Library/Application Support/Stage'"
                    .to_owned(),
                "sudo install -d -o root -g wheel -m 0755 '/Library/Application Support/Stage/bootstrap'"
                    .to_owned(),
                "sudo install -o root -g wheel -m 0444 '/Users/me/my config.json' '/Library/Application Support/Stage/bootstrap/install-config.json'"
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
        let placement = bootstrap_placement(Path::new("/Users/me/c.json"), false, &|dir| {
            existing.contains(&dir)
        });
        let joined = placement.prerequisite_commands.join("\n");
        assert!(
            !joined.contains("install -d -o root -g wheel -m 0755 '/Library/Application Support'")
                && !joined.contains("-m 0755 '/Library/Application Support/Stage'\n"),
            "{joined}"
        );
        assert_eq!(
            placement
                .prerequisite_commands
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
        assert!(placement.prerequisite_commands.is_empty());
    }

    #[test]
    fn a_config_already_at_the_default_location_is_chowned_not_copied_onto_itself() {
        let placement = bootstrap_placement(Path::new(DEFAULT_BOOTSTRAP_CONFIG_PATH), false, &|_| false);
        let last = placement.prerequisite_commands.len();
        assert_eq!(
            &placement.prerequisite_commands[last - 2..],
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
        std::fs::write(&path, b"{}")?;
        let check = config_file_check(&path);
        assert!(!check.ok, "{check:?}");
        let remediation = check.remediation.ok_or("failed check has a remediation")?;
        assert!(remediation.contains("sudo install -d -o root -g wheel -m 0755"));
        assert!(remediation.contains("sudo install -o root -g wheel -m 0444"));
        Ok(())
    }
}
