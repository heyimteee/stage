//! Exact-shape allowlist for every launchctl/ps argv a trim, seed or baseline helper operation
//! may run (bare-security contract §6.2, §6.3). It replaces the token denylist of
//! `ensure_shell_free` for these operations: anything that is not one of the listed shapes is
//! refused, whatever its program or arguments.

use crate::error::{ErrorCode, Phase, StageError};
use crate::security::protected::protected_match;

const LAUNCHCTL: &str = "/bin/launchctl";
const PS: &str = "/bin/ps";

/// Which labels an argv may `disable`. `enable` only needs a valid label and the bound uid:
/// restoring must never be blocked by catalog drift (§0.14).
pub trait DisableAllowlist {
    fn allows_disable(&self, domain: &str, label: &str) -> bool;
}

impl<F: Fn(&str, &str) -> bool> DisableAllowlist for F {
    fn allows_disable(&self, domain: &str, label: &str) -> bool {
        self(domain, label)
    }
}

/// The same character rule as the helper's launchd label validation.
pub fn valid_trim_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= crate::helper::MAX_LABEL_LEN
        && !label.starts_with('.')
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn refuse(argv: &[String], why: &str) -> StageError {
    StageError::new(
        ErrorCode::PolicyHelperOpUnapproved,
        Phase::Preflight,
        format!("trim argv refused ({why}): {argv:?}"),
    )
}

fn domain_target(target: &str, uid: u32) -> Option<&'static str> {
    let (domain, rest) = target.split_once('/')?;
    let domain = match domain {
        "gui" => "gui",
        "user" => "user",
        _ => return None,
    };
    (rest == uid.to_string()).then_some(domain)
}

fn label_target(target: &str, uid: u32) -> Option<(&'static str, &str)> {
    let (domain, rest) = target.split_once('/')?;
    let domain = match domain {
        "gui" => "gui",
        "user" => "user",
        _ => return None,
    };
    let (target_uid, label) = rest.split_once('/')?;
    (target_uid == uid.to_string()).then_some((domain, label))
}

/// Validate one argv against the exhaustive §6.2 shapes for stage `uid` (`>= 502`).
pub fn validate_trim_argv(
    argv: &[String],
    uid: u32,
    allowlist: &dyn DisableAllowlist,
) -> Result<(), StageError> {
    if uid < 502 {
        return Err(refuse(argv, "uid below 502"));
    }
    for arg in argv {
        if arg.is_empty()
            || arg.chars().any(|c| {
                c.is_control() || c.is_whitespace() || "$`;&|<>()*?![]{}\\'\"~".contains(c)
            })
        {
            return Err(refuse(
                argv,
                "empty argument, whitespace or shell metacharacter",
            ));
        }
    }
    let parts: Vec<&str> = argv.iter().map(String::as_str).collect();
    match parts.as_slice() {
        [LAUNCHCTL, "print-disabled", target] if domain_target(target, uid).is_some() => Ok(()),
        [LAUNCHCTL, verb @ ("disable" | "enable"), target] => {
            let Some((domain, label)) = label_target(target, uid) else {
                return Err(refuse(
                    argv,
                    "target is not gui/<stage uid>/L or user/<stage uid>/L",
                ));
            };
            if !valid_trim_label(label) {
                return Err(refuse(argv, "invalid label"));
            }
            if *verb == "disable" {
                if protected_match(label).is_some() {
                    return Err(StageError::new(
                        ErrorCode::PolicyProtectedLabel,
                        Phase::Preflight,
                        format!(
                            "protected login/session/capture label '{label}' cannot be disabled"
                        ),
                    ));
                }
                if !allowlist.allows_disable(domain, label) {
                    return Err(refuse(argv, "label is not in the allowed disable set"));
                }
            }
            Ok(())
        }
        [PS, "-axo", "uid=,pid=,comm="] => Ok(()),
        _ => Err(refuse(argv, "not an allowed trim command shape")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    fn only_example(_domain: &str, label: &str) -> bool {
        label == "com.example.trimmed"
    }

    #[test]
    fn allowed_shapes_pass() {
        for parts in [
            &["/bin/launchctl", "print-disabled", "gui/502"][..],
            &["/bin/launchctl", "print-disabled", "user/502"],
            &["/bin/launchctl", "disable", "gui/502/com.example.trimmed"],
            &["/bin/launchctl", "disable", "user/502/com.example.trimmed"],
            &[
                "/bin/launchctl",
                "enable",
                "gui/502/com.example.anything-else",
            ],
            // Enable never depends on catalog or protected status: restore is never blocked.
            &[
                "/bin/launchctl",
                "enable",
                "gui/502/com.apple.SystemUIServer.agent",
            ],
            &["/bin/ps", "-axo", "uid=,pid=,comm="],
        ] {
            validate_trim_argv(&argv(parts), 502, &only_example).expect("allowed");
        }
    }

    #[test]
    fn shell_env_bootout_system_wrong_uid_and_out_of_set_disables_are_refused() {
        for parts in [
            // Gaps of the token denylist: path-prefixed shells and env pass `ensure_shell_free`.
            &["/bin/sh", "/tmp/script"][..],
            &["/bin/zsh"],
            &["/bin/bash", "x"],
            &[
                "/usr/bin/env",
                "launchctl",
                "disable",
                "gui/502/com.example.trimmed",
            ],
            &["/bin/sh", "-c", "launchctl disable gui/502/x"],
            &["/bin/launchctl", "bootout", "gui/502"],
            &["/bin/launchctl", "disable", "system/com.example.trimmed"],
            &["/bin/launchctl", "disable", "gui/501/com.example.trimmed"],
            &["/bin/launchctl", "disable", "gui/502/com.example.other"],
            &["/bin/launchctl", "disable", "gui/502/com.example.trimmed\n"],
            &[
                "/bin/launchctl",
                "disable",
                "gui/502/com.example.trimmed",
                "extra",
            ],
            &["launchctl", "disable", "gui/502/com.example.trimmed"],
            &["/bin/launchctl", "print-disabled", "system"],
            &["/bin/launchctl", "print-disabled", "gui/503"],
            &["/bin/ps", "-ax"],
            &[],
        ] {
            let error = validate_trim_argv(&argv(parts), 502, &only_example)
                .expect_err(&format!("{parts:?}"));
            assert_eq!(error.code, ErrorCode::PolicyHelperOpUnapproved, "{parts:?}");
        }
    }

    #[test]
    fn protected_disable_is_refused_even_when_the_allowlist_admits_it() {
        let everything = |_: &str, _: &str| true;
        for label in [
            "com.apple.SystemUIServer.agent",
            "COM.APPLE.FINDER",
            "com.apple.cfprefsd.xpc",
        ] {
            let error = validate_trim_argv(
                &argv(&["/bin/launchctl", "disable", &format!("gui/502/{label}")]),
                502,
                &everything,
            )
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::PolicyProtectedLabel, "{label}");
        }
        assert!(validate_trim_argv(
            &argv(&["/bin/launchctl", "print-disabled", "gui/501"]),
            501,
            &everything
        )
        .is_err());
    }
}
