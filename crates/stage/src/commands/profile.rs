use crate::*;

pub(crate) fn cmd_profile(
    cli: &Cli,
    action: &ProfileCmd,
    config_path: Option<&Path>,
) -> Result<i32> {
    match action {
        ProfileCmd::Catalog => {
            let catalog = builtin_catalog();
            let v = serde_json::to_value(&catalog)?;
            out(cli, &v, || {
                catalog
                    .iter()
                    .map(|entry| {
                        format!(
                            "{:<24} {:>5} MB  {:<20} {:<12} {:<14} deps={} build={} enabled={} {}",
                            entry.id,
                            entry.estimated_rss_mb,
                            entry.scope,
                            entry.mechanism,
                            entry.effect,
                            if entry.dependencies.is_empty() {
                                "-".to_owned()
                            } else {
                                entry.dependencies.join(",")
                            },
                            entry.verified_macos_build,
                            entry.default_enabled,
                            entry.description
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Ok(0)
        }
        ProfileCmd::Preset {
            preset,
            name,
            kind,
            out: out_path,
        } => {
            let preset = preset.parse::<Preset>().map_err(|error| anyhow!(error))?;
            let kind = kind.parse::<StageKind>().map_err(|error| anyhow!(error))?;
            let profile = preset_profile(name, kind, preset);
            let validation = validate_profile(&profile);
            let text = render_profile(out_path, &profile).map_err(|error| anyhow!(error))?;
            stage_platform::store::write_atomic_user(out_path, text.as_bytes())?;
            let v = json!({
                "profile": profile,
                "validation": validation,
                "path": out_path,
            });
            out(cli, &v, || {
                format!(
                    "wrote {} [{}, preset={}]\nvalidation: ok={} estimated_rss_mb={} hash={}\nbadges: {}\nwarnings: {}\nerrors: {}",
                    out_path.display(),
                    profile.kind,
                    profile.preset,
                    validation.ok,
                    validation.estimated_rss_mb,
                    validation.profile_hash,
                    validation.badges.join("; "),
                    validation.warnings.join("; "),
                    validation.errors.join("; "),
                )
            });
            Ok(0)
        }
        ProfileCmd::Validate { file } => {
            let profile = load_profile(file).map_err(|error| anyhow!(error))?;
            let validation = validate_profile(&profile);
            if !validation.ok {
                return Err(stage_core::Error::Refused(validation.errors.clone()).into());
            }
            let v = serde_json::to_value(&validation)?;
            out(cli, &v, || {
                format!(
                    "profile ok: {}\nbadges: {}\nwarnings: {}\nerrors: {}\nestimated_rss_mb: {}\nprofile_hash: {}",
                    validation.ok,
                    validation.badges.join("; "),
                    validation.warnings.join("; "),
                    validation.errors.join("; "),
                    validation.estimated_rss_mb,
                    validation.profile_hash,
                )
            });
            Ok(0)
        }
        ProfileCmd::Diff { file_a, file_b } => {
            let a = load_profile(file_a).map_err(|error| anyhow!(error))?;
            let b = load_profile(file_b).map_err(|error| anyhow!(error))?;
            let diff = diff_profiles(&a, &b);
            let v = serde_json::to_value(&diff)?;
            out(cli, &v, || {
                format!(
                    "hash_a: {}\nhash_b: {}\nchanged_fields: {}\ntoggles_added: {}\ntoggles_removed: {}\nrss_delta_mb: {}",
                    diff.hash_a,
                    diff.hash_b,
                    diff.changed_fields.join("; "),
                    diff.toggles_added.join("; "),
                    diff.toggles_removed.join("; "),
                    diff.rss_delta_mb,
                )
            });
            Ok(0)
        }
        ProfileCmd::Plan {
            file,
            uid,
            account,
            full_name,
            approval,
        } => {
            let profile = load_profile(file).map_err(|error| anyhow!(error))?;
            if let Some(account) = account {
                let now_unix = now().max(0) as u64;
                let approval_request = match approval {
                    Some(id) => {
                        let cfg = stage_platform::config::load(config_path)?;
                        Some(load_approval_by_id(&approvals_path(&cfg), id, now_unix)?)
                    }
                    None => None,
                };
                let provision = compile_provision_plan(
                    &profile,
                    account,
                    *uid,
                    full_name.as_deref().unwrap_or(""),
                    approval_request.as_ref(),
                    now_unix,
                )?;
                let v = serde_json::to_value(&provision)?;
                out(cli, &v, || format_provision_plan(&provision));
                Ok(0)
            } else {
                if approval.is_some() || full_name.is_some() {
                    bail!("--account is required to include helper steps");
                }
                let plan = compile_apply_plan(&profile, *uid)?;
                let v = serde_json::to_value(&plan)?;
                out(cli, &v, || format_apply_plan(&plan));
                Ok(0)
            }
        }
    }
}

pub(crate) fn format_apply_plan(plan: &ApplyPlan) -> String {
    format!(
        "profile={} hash={} uid={} kind={} estimated_rss_mb={}\nbadges: {}\nwarnings: {}\ndisable_labels ({}): {}\nenable_labels ({}): {}\nsteps: {} manual_steps: {}",
        plan.profile_name,
        plan.profile_hash,
        plan.uid,
        plan.kind,
        plan.estimated_rss_mb,
        plan.badges.join("; "),
        plan.warnings.join("; "),
        plan.disable_labels.len(),
        plan.disable_labels.join(", "),
        plan.enable_labels.len(),
        plan.enable_labels.join(", "),
        plan.steps.len(),
        plan.manual_steps.len(),
    )
}

pub(crate) fn format_provision_plan(plan: &ProvisionPlan) -> String {
    let mut lines = vec![format_apply_plan(&plan.apply_plan)];
    for helper in &plan.helper_plans {
        lines.push(format!(
            "helper: {} (requires_approval={} approval_id={})\nargv: {}",
            helper.summary,
            helper.requires_approval,
            helper.approval_id.as_deref().unwrap_or("-"),
            stage_core::shellquote::quote_argv(&helper.argv)
        ));
    }
    lines.join("\n")
}
