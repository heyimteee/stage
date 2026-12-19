//! Narrow allowlisted stage-helper privileged operation planner and R1/R21 policy validator.
//! The helper never runs a shell: every planned operation is an exact argv vector.

use serde::{Deserialize, Serialize};

use crate::approvals::{ApprovalRequest, ApprovalStatus};
use crate::{Error, Result};

const HELPER_BIN: &str = "/Library/PrivilegedHelperTools/stage-helper";
const RESERVED_ACCOUNTS: [&str; 7] = [
    "root",
    "admin",
    "administrator",
    "daemon",
    "nobody",
    "guest",
    "shared",
];
const TCC_SERVICES: [&str; 3] = ["accessibility", "listen_event", "screen_capture"];
const PROTECTED_BUNDLES: [&str; 2] = ["com.heyimteee.glance", "com.hnc.Discord"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperOp {
    CreateStageAccount {
        account: String,
        uid: u32,
        full_name: String,
        admin: bool,
    },
    RemoveStageAccount {
        account: String,
        uid: u32,
    },
    SeedGoldenHome {
        account: String,
        uid: u32,
        profile_hash: String,
        prelogin_disable_labels: Vec<String>,
    },
    ResetHomeFromGolden {
        account: String,
        uid: u32,
        golden_home_tag: String,
    },
    ApplyFirewallRules {
        uid: u32,
        allow_localhost_only: bool,
    },
    SeedTccApproval {
        account: String,
        uid: u32,
        service: String,
        bundle_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperPlan {
    pub op: HelperOp,
    pub approval_id: Option<String>,
    pub argv: Vec<String>,
    pub summary: String,
    pub requires_approval: bool,
}

fn op_uid(op: &HelperOp) -> u32 {
    match op {
        HelperOp::CreateStageAccount { uid, .. }
        | HelperOp::RemoveStageAccount { uid, .. }
        | HelperOp::SeedGoldenHome { uid, .. }
        | HelperOp::ResetHomeFromGolden { uid, .. }
        | HelperOp::ApplyFirewallRules { uid, .. }
        | HelperOp::SeedTccApproval { uid, .. } => *uid,
    }
}

fn op_account(op: &HelperOp) -> Option<&str> {
    match op {
        HelperOp::CreateStageAccount { account, .. }
        | HelperOp::RemoveStageAccount { account, .. }
        | HelperOp::SeedGoldenHome { account, .. }
        | HelperOp::ResetHomeFromGolden { account, .. }
        | HelperOp::SeedTccApproval { account, .. } => Some(account),
        HelperOp::ApplyFirewallRules { .. } => None,
    }
}

fn valid_account(account: &str) -> bool {
    !account.is_empty()
        && account
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn push_flag(argv: &mut Vec<String>, flag: &str, value: impl Into<String>) {
    argv.push(flag.to_owned());
    argv.push(value.into());
}

fn require_approval(
    op_name: &str,
    approval: Option<&ApprovalRequest>,
    target: &str,
    now_unix: u64,
) -> Result<String> {
    let Some(request) = approval else {
        return Err(Error::Refused(vec![format!(
            "{op_name} requires an Approved ApprovalRequest"
        )]));
    };
    if request.status != ApprovalStatus::Approved {
        return Err(Error::Refused(vec![format!(
            "approval {} is not approved (status {})",
            request.id,
            request.status.as_str()
        )]));
    }
    if request.id.trim().is_empty() {
        return Err(Error::Refused(vec![String::from(
            "approval request id must not be empty",
        )]));
    }
    if now_unix >= request.expires_at_unix {
        return Err(Error::Refused(vec![format!(
            "approval {} is expired",
            request.id
        )]));
    }
    if request.stage.trim() != target.trim() {
        return Err(Error::Refused(vec![format!(
            "approval {} is for stage '{}', not '{}'",
            request.id, request.stage, target
        )]));
    }
    Ok(request.id.trim().to_owned())
}

pub fn plan_helper_op(
    op: HelperOp,
    approval: Option<&ApprovalRequest>,
    now_unix: u64,
) -> Result<HelperPlan> {
    let uid = op_uid(&op);
    if uid < 502 {
        return Err(Error::Refused(vec![format!(
            "uid {uid} is below 502 (console uid 501 and system uids are protected by R1)"
        )]));
    }
    if let Some(account) = op_account(&op) {
        if !valid_account(account) {
            return Err(Error::Refused(vec![format!(
                "invalid stage account name '{account}' (must match [a-z0-9_-]+)"
            )]));
        }
        if RESERVED_ACCOUNTS.contains(&account) {
            return Err(Error::Refused(vec![format!(
                "reserved account '{account}' cannot be used for a stage"
            )]));
        }
    }
    if let HelperOp::SeedTccApproval {
        service, bundle_id, ..
    } = &op
    {
        if !TCC_SERVICES.contains(&service.as_str()) {
            return Err(Error::Refused(vec![format!(
                "unknown TCC service '{service}' (allowed: accessibility, listen_event, screen_capture)"
            )]));
        }
        if bundle_id.trim().is_empty() {
            return Err(Error::Refused(vec![String::from(
                "TCC approval bundle_id must not be empty",
            )]));
        }
        if PROTECTED_BUNDLES.contains(&bundle_id.as_str()) {
            return Err(Error::Refused(vec![format!(
                "protected bundle {bundle_id} is refused for TCC seeding"
            )]));
        }
    }

    let (requires_approval, target) = match &op {
        HelperOp::CreateStageAccount { account, admin, .. } => (*admin, Some(account.as_str())),
        HelperOp::RemoveStageAccount { account, .. } => (true, Some(account.as_str())),
        HelperOp::SeedTccApproval { account, .. } => (true, Some(account.as_str())),
        _ => (false, None),
    };
    let approval_id = if requires_approval {
        Some(require_approval(
            "this helper operation",
            approval,
            target.unwrap_or(""),
            now_unix,
        )?)
    } else {
        None
    };

    let mut argv = vec![HELPER_BIN.to_owned()];
    let summary = match &op {
        HelperOp::CreateStageAccount {
            account,
            uid,
            full_name,
            admin,
        } => {
            argv.push(String::from("create-account"));
            push_flag(&mut argv, "--account", account.clone());
            push_flag(&mut argv, "--uid", uid.to_string());
            push_flag(&mut argv, "--full-name", full_name.clone());
            push_flag(&mut argv, "--admin", if *admin { "true" } else { "false" });
            format!(
                "create stage account {account} (uid {uid}, full name {full_name}, admin={admin})"
            )
        }
        HelperOp::RemoveStageAccount { account, uid } => {
            argv.push(String::from("remove-account"));
            push_flag(&mut argv, "--account", account.clone());
            push_flag(&mut argv, "--uid", uid.to_string());
            format!("remove stage account {account} (uid {uid})")
        }
        HelperOp::SeedGoldenHome {
            account,
            uid,
            profile_hash,
            prelogin_disable_labels,
        } => {
            argv.push(String::from("seed-golden-home"));
            push_flag(&mut argv, "--account", account.clone());
            push_flag(&mut argv, "--uid", uid.to_string());
            push_flag(&mut argv, "--profile-hash", profile_hash.clone());
            for label in prelogin_disable_labels {
                push_flag(&mut argv, "--prelogin-disable", label.clone());
            }
            format!(
                "seed golden home for {account} (uid {uid}, profile {profile_hash}, {} prelogin disable labels)",
                prelogin_disable_labels.len()
            )
        }
        HelperOp::ResetHomeFromGolden {
            account,
            uid,
            golden_home_tag,
        } => {
            argv.push(String::from("reset-home-from-golden"));
            push_flag(&mut argv, "--account", account.clone());
            push_flag(&mut argv, "--uid", uid.to_string());
            push_flag(&mut argv, "--golden-home-tag", golden_home_tag.clone());
            format!("reset home for {account} (uid {uid}) from {golden_home_tag}")
        }
        HelperOp::ApplyFirewallRules {
            uid,
            allow_localhost_only,
        } => {
            argv.push(String::from("apply-firewall-rules"));
            push_flag(&mut argv, "--uid", uid.to_string());
            push_flag(
                &mut argv,
                "--allow-localhost-only",
                if *allow_localhost_only {
                    "true"
                } else {
                    "false"
                },
            );
            format!(
                "apply firewall rules for uid {uid} (allow_localhost_only={allow_localhost_only})"
            )
        }
        HelperOp::SeedTccApproval {
            account,
            uid,
            service,
            bundle_id,
        } => {
            argv.push(String::from("seed-tcc-approval"));
            push_flag(&mut argv, "--account", account.clone());
            push_flag(&mut argv, "--uid", uid.to_string());
            push_flag(&mut argv, "--service", service.clone());
            push_flag(&mut argv, "--bundle-id", bundle_id.clone());
            format!("seed TCC approval {service} for {bundle_id} into {account} (uid {uid})")
        }
    };

    Ok(HelperPlan {
        op,
        approval_id,
        argv,
        summary,
        requires_approval,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::ApprovalKind;

    fn approved(id: &str, stage: &str, expires_at_unix: u64) -> ApprovalRequest {
        ApprovalRequest {
            id: id.to_owned(),
            stage: stage.to_owned(),
            kind: ApprovalKind::HelperAction,
            requested_by: String::from("agent-a"),
            reason: String::from("test"),
            command: String::from("stage-helper"),
            risk_badge: String::from("elevated"),
            created_at_unix: 1,
            expires_at_unix,
            status: ApprovalStatus::Approved,
            decided_by: Some(String::from("owner")),
            decided_at_unix: Some(2),
            decision_note: Some(String::from("ok")),
        }
    }

    fn assert_shell_free(plan: &HelperPlan) {
        assert_eq!(plan.argv[0], HELPER_BIN);
        assert!(
            !plan
                .argv
                .iter()
                .any(|arg| matches!(arg.as_str(), "sh" | "bash" | "zsh" | "-c")),
            "argv must never invoke a shell: {:?}",
            plan.argv
        );
        assert!(plan.argv.iter().all(|arg| !arg.contains('\n')));
    }

    #[test]
    fn helper_ops_serialize_tagged_snake_case() {
        let op = HelperOp::SeedGoldenHome {
            account: String::from("glance-stage"),
            uid: 502,
            profile_hash: String::from("abc"),
            prelogin_disable_labels: vec![String::from("label")],
        };
        let value = serde_json::to_value(&op).expect("json");
        assert_eq!(value["op"], "seed_golden_home");
        assert_eq!(value["account"], "glance-stage");
        assert_eq!(value["uid"], 502);
        let back: HelperOp = serde_json::from_value(value).expect("back");
        assert_eq!(back, op);
    }

    #[test]
    fn every_operation_plans_exact_shell_free_argv_and_approval_requirement() {
        let approval = approved("apr-1", "glance-stage", 1000);

        let create_user = HelperOp::CreateStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
            full_name: String::from("Glance Stage"),
            admin: false,
        };
        let plan = plan_helper_op(create_user.clone(), None, 100).expect("create");
        assert!(!plan.requires_approval);
        assert_eq!(plan.approval_id, None);
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "create-account",
                "--account",
                "glance-stage",
                "--uid",
                "502",
                "--full-name",
                "Glance Stage",
                "--admin",
                "false",
            ]
        );
        assert_eq!(plan.op, create_user);
        assert_shell_free(&plan);

        let create_admin = HelperOp::CreateStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
            full_name: String::from("Glance Stage"),
            admin: true,
        };
        let plan = plan_helper_op(create_admin, Some(&approval), 100).expect("admin create");
        assert!(plan.requires_approval);
        assert_eq!(plan.approval_id.as_deref(), Some("apr-1"));
        assert!(plan.argv.windows(2).any(|w| w == ["--admin", "true"]));
        assert_shell_free(&plan);

        let remove = HelperOp::RemoveStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
        };
        let plan = plan_helper_op(remove, Some(&approval), 100).expect("remove");
        assert!(plan.requires_approval);
        assert_eq!(plan.approval_id.as_deref(), Some("apr-1"));
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "remove-account",
                "--account",
                "glance-stage",
                "--uid",
                "502",
            ]
        );
        assert_shell_free(&plan);

        let seed = HelperOp::SeedGoldenHome {
            account: String::from("glance-stage"),
            uid: 502,
            profile_hash: String::from("deadbeef"),
            prelogin_disable_labels: vec![
                String::from("com.apple.Siri.agent"),
                String::from("com.apple.spotlight"),
            ],
        };
        let plan = plan_helper_op(seed, None, 100).expect("seed golden");
        assert!(!plan.requires_approval);
        assert_eq!(plan.approval_id, None);
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "seed-golden-home",
                "--account",
                "glance-stage",
                "--uid",
                "502",
                "--profile-hash",
                "deadbeef",
                "--prelogin-disable",
                "com.apple.Siri.agent",
                "--prelogin-disable",
                "com.apple.spotlight",
            ]
        );
        assert_shell_free(&plan);

        let reset = HelperOp::ResetHomeFromGolden {
            account: String::from("glance-stage"),
            uid: 502,
            golden_home_tag: String::from("golden-deadbeef0000"),
        };
        let plan = plan_helper_op(reset, None, 100).expect("reset");
        assert!(!plan.requires_approval);
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "reset-home-from-golden",
                "--account",
                "glance-stage",
                "--uid",
                "502",
                "--golden-home-tag",
                "golden-deadbeef0000",
            ]
        );
        assert_shell_free(&plan);

        let firewall = HelperOp::ApplyFirewallRules {
            uid: 502,
            allow_localhost_only: true,
        };
        let plan = plan_helper_op(firewall, None, 100).expect("firewall");
        assert!(!plan.requires_approval);
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "apply-firewall-rules",
                "--uid",
                "502",
                "--allow-localhost-only",
                "true",
            ]
        );
        assert_shell_free(&plan);

        let tcc = HelperOp::SeedTccApproval {
            account: String::from("glance-stage"),
            uid: 502,
            service: String::from("accessibility"),
            bundle_id: String::from("com.heyimteee.glance.dev"),
        };
        let plan = plan_helper_op(tcc, Some(&approval), 100).expect("tcc");
        assert!(plan.requires_approval);
        assert_eq!(plan.approval_id.as_deref(), Some("apr-1"));
        assert_eq!(
            plan.argv,
            vec![
                HELPER_BIN,
                "seed-tcc-approval",
                "--account",
                "glance-stage",
                "--uid",
                "502",
                "--service",
                "accessibility",
                "--bundle-id",
                "com.heyimteee.glance.dev",
            ]
        );
        assert_shell_free(&plan);
    }

    #[test]
    fn uid_below_502_is_refused_for_every_operation() {
        let approval = approved("apr-1", "glance-stage", 1000);
        let ops = vec![
            HelperOp::CreateStageAccount {
                account: String::from("glance-stage"),
                uid: 501,
                full_name: String::from("Stage"),
                admin: false,
            },
            HelperOp::RemoveStageAccount {
                account: String::from("glance-stage"),
                uid: 501,
            },
            HelperOp::SeedGoldenHome {
                account: String::from("glance-stage"),
                uid: 0,
                profile_hash: String::from("h"),
                prelogin_disable_labels: Vec::new(),
            },
            HelperOp::ResetHomeFromGolden {
                account: String::from("glance-stage"),
                uid: 501,
                golden_home_tag: String::from("golden-1"),
            },
            HelperOp::ApplyFirewallRules {
                uid: 1,
                allow_localhost_only: true,
            },
            HelperOp::SeedTccApproval {
                account: String::from("glance-stage"),
                uid: 501,
                service: String::from("accessibility"),
                bundle_id: String::from("com.example.app"),
            },
        ];
        for op in ops {
            let error = plan_helper_op(op, Some(&approval), 100).expect_err("uid refused");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");
            assert!(error.to_string().contains("502"), "{error}");
        }
    }

    #[test]
    fn invalid_and_reserved_accounts_are_refused() {
        for account in [
            "",
            "Upper",
            "bad name",
            "a/b",
            "root",
            "admin",
            "administrator",
            "daemon",
            "nobody",
            "guest",
            "shared",
        ] {
            let op = HelperOp::SeedGoldenHome {
                account: account.to_owned(),
                uid: 502,
                profile_hash: String::from("h"),
                prelogin_disable_labels: Vec::new(),
            };
            let error = plan_helper_op(op, None, 100).expect_err("account refused");
            assert!(matches!(error, Error::Refused(_)), "{account}: {error:?}");
        }
        let good = HelperOp::SeedGoldenHome {
            account: String::from("glance-stage_2"),
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: Vec::new(),
        };
        assert!(plan_helper_op(good, None, 100).is_ok());
        let alice = HelperOp::SeedGoldenHome {
            account: String::from("alice"),
            uid: 502,
            profile_hash: String::from("h"),
            prelogin_disable_labels: Vec::new(),
        };
        assert!(plan_helper_op(alice, None, 100).is_ok());
    }

    #[test]
    fn approval_guards_check_status_expiry_match_and_nonempty_id() {
        let create_admin = HelperOp::CreateStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
            full_name: String::from("Stage"),
            admin: true,
        };
        let remove = HelperOp::RemoveStageAccount {
            account: String::from("glance-stage"),
            uid: 502,
        };
        let tcc = HelperOp::SeedTccApproval {
            account: String::from("glance-stage"),
            uid: 502,
            service: String::from("listen_event"),
            bundle_id: String::from("com.example.app"),
        };

        for op in [create_admin.clone(), remove.clone(), tcc.clone()] {
            let error = plan_helper_op(op.clone(), None, 100).expect_err("missing");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");

            for status in [
                ApprovalStatus::Pending,
                ApprovalStatus::Denied,
                ApprovalStatus::Expired,
            ] {
                let mut request = approved("apr-1", "glance-stage", 1000);
                request.status = status;
                let error = plan_helper_op(op.clone(), Some(&request), 100)
                    .expect_err("status must be approved");
                assert!(matches!(error, Error::Refused(_)), "{status}: {error:?}");
            }

            let expired = approved("apr-1", "glance-stage", 100);
            let error =
                plan_helper_op(op.clone(), Some(&expired), 100).expect_err("expired at boundary");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");

            let mismatch = approved("apr-1", "other-stage", 1000);
            let error =
                plan_helper_op(op.clone(), Some(&mismatch), 100).expect_err("stage mismatch");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");

            let empty_id = approved("  ", "glance-stage", 1000);
            let error = plan_helper_op(op.clone(), Some(&empty_id), 100).expect_err("empty id");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");

            let valid = approved("apr-1", "glance-stage", 1001);
            let plan = plan_helper_op(op, Some(&valid), 100).expect("approved");
            assert!(plan.requires_approval);
            assert_eq!(plan.approval_id.as_deref(), Some("apr-1"));
        }
    }

    #[test]
    fn seed_tcc_rejects_protected_bundles_and_unlisted_services() {
        let approval = approved("apr-1", "glance-stage", 1000);
        for bundle in ["com.heyimteee.glance", "com.hnc.Discord"] {
            let op = HelperOp::SeedTccApproval {
                account: String::from("glance-stage"),
                uid: 502,
                service: String::from("accessibility"),
                bundle_id: bundle.to_owned(),
            };
            let error = plan_helper_op(op, Some(&approval), 100).expect_err("protected bundle");
            assert!(matches!(error, Error::Refused(_)), "{bundle}: {error:?}");
            assert!(error.to_string().contains("protected"));
        }
        for service in ["", "camera", "microphone", "full_disk_access"] {
            let op = HelperOp::SeedTccApproval {
                account: String::from("glance-stage"),
                uid: 502,
                service: service.to_owned(),
                bundle_id: String::from("com.example.app"),
            };
            let error = plan_helper_op(op, Some(&approval), 100).expect_err("unknown service");
            assert!(matches!(error, Error::Refused(_)), "{service}: {error:?}");
        }
        let empty_bundle = HelperOp::SeedTccApproval {
            account: String::from("glance-stage"),
            uid: 502,
            service: String::from("accessibility"),
            bundle_id: String::from("   "),
        };
        assert!(plan_helper_op(empty_bundle, Some(&approval), 100).is_err());

        for service in ["accessibility", "listen_event", "screen_capture"] {
            for bundle in ["com.example.app", "com.heyimteee.glance.dev"] {
                let op = HelperOp::SeedTccApproval {
                    account: String::from("glance-stage"),
                    uid: 502,
                    service: service.to_owned(),
                    bundle_id: bundle.to_owned(),
                };
                let plan = plan_helper_op(op, Some(&approval), 100).expect("allowed");
                assert!(plan.requires_approval);
                assert!(plan.argv.windows(2).any(|w| w == ["--service", service]));
                assert!(plan.argv.windows(2).any(|w| w == ["--bundle-id", bundle]));
            }
        }
    }
}
