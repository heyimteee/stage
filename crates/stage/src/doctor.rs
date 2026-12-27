use std::path::Path;

use stage_core::doctor::DoctorCheck;
use stage_core::Config;

/// Shared doctor installer-trust check: uses explicit `--install-layout` or
/// `[stage].install_layout`, delegating the actual trust checks to stage-install's single
/// doctor-check wrapper.
pub(crate) fn installer_trust_check(
    install_layout_arg: Option<&Path>,
    loaded_config: Option<&Config>,
) -> DoctorCheck {
    let install_layout = install_layout_arg.map(Path::to_path_buf).or_else(|| {
        loaded_config
            .and_then(|cfg| cfg.stage.install_layout.as_deref())
            .map(std::path::PathBuf::from)
    });
    stage_install::installer_trust_doctor_check(install_layout.as_deref())
}
