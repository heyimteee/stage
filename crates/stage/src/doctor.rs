use std::path::Path;

use stage_core::doctor::DoctorCheck;
use stage_core::Config;

/// Shared doctor installer-trust check: uses explicit `--install-layout` or
/// `[stage].install_layout`, validates root-owned layout/trust anchor and verifies installer and
/// helper signatures through the stage-install policy.
pub(crate) fn installer_trust_check(
    install_layout_arg: Option<&Path>,
    loaded_config: Option<&Config>,
) -> DoctorCheck {
    let install_layout = install_layout_arg.map(Path::to_path_buf).or_else(|| {
        loaded_config
            .and_then(|cfg| cfg.stage.install_layout.as_deref())
            .map(std::path::PathBuf::from)
    });
    match install_layout {
        Some(layout_path) => match stage_install::check_layout_trust(&layout_path) {
            Ok(()) => DoctorCheck::pass(
                "installer.trust",
                "security",
                "root-owned stage-install binary and layout are trusted (0555 root)",
            ),
            Err(error) => DoctorCheck::fail_summary(
                "installer.trust",
                "security",
                error.code,
                error.message,
                "Re-run the passworded bootstrap command with the signed installer and packaged layout.",
            ),
        },
        None => DoctorCheck::not_checked(
            "installer.trust",
            "security",
            "installer trust not checked; pass --install-layout or set [stage].install_layout, or run stage-install status",
        ),
    }
}
