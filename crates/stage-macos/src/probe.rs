use std::sync::Arc;

use serde_json::Value;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::mode::{DisplayDescriptor, DisplayKind, HostFacts, PhysicalPanelFacts};
use stage_core::observe::{Observation, ObservationSource};
use stage_core::sip::{parse_sip_status, SIP_CHECK_ARGV};
use stage_engine::platform::Clock;

use crate::process::{CommandOutput, ProcessRunner};

/// Inputs used by the live probe source. Nothing here is a lab-specific constant: account/uid,
/// console identity and the loopback RFB endpoint all come from host config.
#[derive(Debug, Clone, Default)]
pub struct ProbeConfig {
    pub account: String,
    pub uid: u32,
    pub panel_probe: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionProbe {
    pub present: bool,
    pub login_epoch: Option<u64>,
    pub loginwindow_processes: Vec<String>,
}

fn ps_parse_error(message: impl Into<String>) -> StageError {
    StageError::new(
        ErrorCode::HostCommandFailed,
        Phase::Preflight,
        format!("parse ps output: {}", message.into()),
    )
}

/// Parse `ps -axo uid=,lstart=,comm=` output strictly. Empty/truncated/malformed lines are a
/// parse error instead of looking like an absent session. Login epoch comes from the
/// loginwindow process start timestamp (`lstart`), never from a wall-clock estimate.
pub fn parse_ps_sessions(output: &str, uid: u32) -> Result<SessionProbe, StageError> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Err(ps_parse_error("empty output"));
    }
    let mut probe = SessionProbe::default();
    let mut parsed_lines = 0usize;
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 7 {
            return Err(ps_parse_error(format!(
                "truncated process line with {} fields: '{line}'",
                tokens.len()
            )));
        }
        let line_uid = tokens[0].parse::<u32>().map_err(|_| {
            ps_parse_error(format!("invalid process uid '{}' in '{line}'", tokens[0]))
        })?;
        let epoch = parse_lstart_epoch(&tokens[1..6]).ok_or_else(|| {
            ps_parse_error(format!("invalid lstart date in process line '{line}'"))
        })?;
        parsed_lines += 1;
        if line_uid != uid {
            continue;
        }
        let comm = tokens[6..].join(" ");
        let base = comm.rsplit('/').next().unwrap_or(&comm);
        if base.trim() != "loginwindow" {
            continue;
        }
        probe.present = true;
        probe.loginwindow_processes.push(comm);
        probe.login_epoch = Some(match probe.login_epoch {
            Some(existing) => existing.min(epoch),
            None => epoch,
        });
    }
    if parsed_lines == 0 {
        return Err(ps_parse_error("no process lines observed"));
    }
    Ok(probe)
}

/// Parse `ps -axo uid=,comm=` output strictly.
pub fn parse_ps_uid_comm(output: &str) -> Result<Vec<(u32, String)>, StageError> {
    let mut processes = Vec::new();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let mut parts = line.split_whitespace();
        let uid_text = parts
            .next()
            .ok_or_else(|| ps_parse_error(format!("truncated process line '{line}'")))?;
        let uid = uid_text
            .parse::<u32>()
            .map_err(|_| ps_parse_error(format!("invalid process uid '{uid_text}' in '{line}'")))?;
        let comm = parts.collect::<Vec<_>>().join(" ");
        if comm.is_empty() {
            return Err(ps_parse_error(format!(
                "missing process command in '{line}'"
            )));
        }
        processes.push((uid, comm));
    }
    if processes.is_empty() {
        return Err(ps_parse_error("empty output"));
    }
    Ok(processes)
}

/// One process row parsed from `ps -axo uid=,pid=,args=`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsProcess {
    pub uid: u32,
    pub pid: u32,
    pub args: String,
}

/// Parse `ps -axo uid=,pid=,args=` output strictly.
pub fn parse_ps_processes(output: &str) -> Result<Vec<PsProcess>, StageError> {
    let mut processes = Vec::new();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            return Err(ps_parse_error(format!("truncated process line '{line}'")));
        }
        let uid = tokens[0]
            .parse::<u32>()
            .map_err(|_| ps_parse_error(format!("invalid process uid '{}'", tokens[0])))?;
        let pid = tokens[1]
            .parse::<u32>()
            .map_err(|_| ps_parse_error(format!("invalid process pid '{}'", tokens[1])))?;
        let args = tokens[2..].join(" ");
        if args.is_empty() {
            return Err(ps_parse_error(format!(
                "missing process arguments in '{line}'"
            )));
        }
        processes.push(PsProcess { uid, pid, args });
    }
    if processes.is_empty() {
        return Err(ps_parse_error("empty output"));
    }
    Ok(processes)
}

fn parse_lstart_epoch(tokens: &[&str]) -> Option<u64> {
    if tokens.len() != 5 {
        return None;
    }
    // Drop the locale weekday and parse month/day/time/year in the host local timezone.
    let text = format!("{} {} {} {}", tokens[1], tokens[2], tokens[3], tokens[4]);
    let naive = match chrono::NaiveDateTime::parse_from_str(&text, "%b %e %T %Y") {
        Ok(naive) => naive,
        Err(_) => return None,
    };
    use chrono::TimeZone as _;
    let local = chrono::Local.from_local_datetime(&naive).earliest()?;
    u64::try_from(local.timestamp()).ok()
}
/// Optional probe output field reporting that the configured display tool can create and verify
/// the virtual display. Absent or false never claims support.
pub fn parse_virtual_display_support(output: &str) -> Option<bool> {
    let value: Value = match serde_json::from_str(output.trim()) {
        Ok(value) => value,
        Err(_) => return None,
    };
    value.get("virtual_display_ready").and_then(Value::as_bool)
}

/// Parse the read-only panel probe JSON (geometry, scale, cadence, notch safe area).
fn positive_u32(value: Option<&Value>) -> Option<u32> {
    let number = value?.as_f64()?;
    if number <= 0.0 || !number.is_finite() {
        return None;
    }
    u32::try_from(number.round() as u64).ok()
}

pub fn parse_panel_probe(output: &str) -> Option<PhysicalPanelFacts> {
    let value: Value = match serde_json::from_str(output.trim()) {
        Ok(value) => value,
        Err(_) => return None,
    };
    let width = positive_u32(value.get("width").or_else(|| value.get("width_pt")))?;
    let height = positive_u32(value.get("height").or_else(|| value.get("height_pt")))?;
    let builtin = value
        .get("is_builtin")
        .or_else(|| value.get("builtin"))
        .and_then(Value::as_bool)?;
    let backing_scale = positive_u32(value.get("backing_scale"));
    let refresh_hz = positive_u32(value.get("max_fps").or_else(|| value.get("refresh_hz")));
    let safe_area_top_pt = value
        .get("safe_area_top")
        .or_else(|| value.get("safe_area_top_pt"))
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite())
        .and_then(|value| u32::try_from(value.round().max(0.0) as u64).ok());
    let notch = value
        .get("notch")
        .and_then(Value::as_bool)
        .or_else(|| safe_area_top_pt.map(|top| top > 0));
    let display = DisplayDescriptor {
        kind: DisplayKind::PhysicalPanel,
        physical: true,
        width_pt: Some(width),
        height_pt: Some(height),
        backing_scale,
        refresh_hz,
        safe_area_top_pt,
        notch,
    };
    Some(PhysicalPanelFacts {
        physical: true,
        builtin,
        notch,
        display: Some(display),
    })
}

/// Read-only probe parsing and command adapters. All results are tagged HostProbe; a failed
/// command yields Unprobed rather than an assumed value.
pub fn sip_probe_argv() -> Vec<String> {
    let mut program = String::from("/usr/bin/");
    program.push_str(SIP_CHECK_ARGV[0]);
    vec![program, SIP_CHECK_ARGV[1].to_owned()]
}

pub struct CommandProbeSource {
    runner: Arc<dyn ProcessRunner>,
    platform_supported: bool,
}

impl CommandProbeSource {
    pub fn new(
        runner: Arc<dyn ProcessRunner>,
        _clock: Arc<dyn Clock>,
        platform_supported: bool,
    ) -> Self {
        Self {
            runner,
            platform_supported,
        }
    }

    pub fn system(runner: Arc<dyn ProcessRunner>, _clock: Arc<dyn Clock>) -> Self {
        Self {
            runner,
            platform_supported: cfg!(target_os = "macos"),
        }
    }

    fn run(&self, argv: &[&str]) -> Option<CommandOutput> {
        let owned: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        self.runner.run(&owned, 5_000).ok()
    }

    pub fn probe_os(&self, now: u64) -> Observation<stage_core::evidence_v2::OsFingerprint> {
        if !self.platform_supported {
            return Observation::unprobed();
        }
        let Some(output) = self.run(&["/usr/bin/sw_vers"]) else {
            return Observation::unprobed();
        };
        if !output.success {
            return Observation::unprobed();
        }
        let mut version = None;
        let mut build = None;
        for line in output.stdout.lines() {
            if let Some((key, value)) = line.split_once(':') {
                match key.trim() {
                    "ProductVersion" => version = Some(value.trim().to_owned()),
                    "BuildVersion" => build = Some(value.trim().to_owned()),
                    _ => {}
                }
            }
        }
        let arch = self
            .run(&["/usr/bin/uname", "-m"])
            .filter(|output| output.success)
            .map(|output| output.stdout.trim().to_owned())
            .filter(|value| !value.is_empty());
        Observation::observed(
            stage_core::evidence_v2::OsFingerprint {
                name: Some(String::from("macOS")),
                version,
                build,
                arch,
            },
            ObservationSource::HostProbe,
            now,
        )
    }

    pub fn probe_host_key(&self, now: u64) -> Observation<String> {
        if !self.platform_supported {
            return Observation::unprobed();
        }
        self.run(&["/usr/sbin/sysctl", "-n", "kern.uuid"])
            .and_then(|output| {
                if !output.success {
                    return None;
                }
                let key = output.stdout.trim();
                if key.is_empty() {
                    None
                } else {
                    Some(Observation::observed(
                        key.to_owned(),
                        ObservationSource::HostProbe,
                        now,
                    ))
                }
            })
            .unwrap_or_else(Observation::unprobed)
    }

    pub fn probe_facts(&self, config: &ProbeConfig, now: u64) -> HostFacts {
        if !self.platform_supported {
            return HostFacts::unprobed();
        }
        let mut facts = HostFacts::unprobed();
        let sip_argv = sip_probe_argv();
        let sip_refs: Vec<&str> = sip_argv.iter().map(String::as_str).collect();
        if let Some(output) = self.run(&sip_refs) {
            if output.success {
                let posture = parse_sip_status(&output.stdout);
                facts.sip_posture =
                    Observation::observed(posture, ObservationSource::HostProbe, now);
            }
        }
        let console = crate::console::probe_console_identity(self.runner.as_ref()).ok();
        if let Some(argv) = &config.panel_probe {
            let borrowed: Vec<&str> = argv.iter().map(String::as_str).collect();
            if let Some(output) = self.run(&borrowed) {
                if output.success {
                    if let Some(panel) = parse_panel_probe(&output.stdout) {
                        facts.physical_panel =
                            Observation::observed(panel, ObservationSource::HostProbe, now);
                    }
                    if let Some(ready) = parse_virtual_display_support(&output.stdout) {
                        facts.virtual_display_support =
                            Observation::observed(ready, ObservationSource::HostProbe, now);
                    }
                }
            }
        }
        if let Some(console) = console.as_ref() {
            if let Some(output) = self.run(&["/bin/ps", "-axo", "uid=,comm="]) {
                if output.success {
                    let processes = parse_ps_uid_comm(&output.stdout).ok();
                    if let Some(processes) = processes {
                        let gui = processes.iter().any(|(line_uid, comm)| {
                            *line_uid == console.uid
                                && comm.rsplit('/').next().map(str::trim) == Some("loginwindow")
                        });
                        facts.gui_session =
                            Observation::observed(gui, ObservationSource::HostProbe, now);
                    }
                }
            }
        }
        if let Some(output) = self.run(&["/bin/launchctl", "list"]) {
            if output.success {
                facts.launch_services =
                    Observation::observed(true, ObservationSource::HostProbe, now);
            }
        }
        if let Some(output) = self.run(&["/sbin/route", "-n", "get", "default"]) {
            if output.success {
                facts.external_network =
                    Observation::observed(true, ObservationSource::HostProbe, now);
            }
        }
        if let Some(output) = self.run(&["/usr/bin/locale", "-a"]) {
            if output.success {
                facts.locale_support =
                    Observation::observed(true, ObservationSource::HostProbe, now);
            }
        }
        if let Some(console) = console.as_ref() {
            if !config.account.is_empty() && config.uid >= 502 {
                let observed = crate::console::observe_stage_account(
                    self.runner.as_ref(),
                    &config.account,
                    config.uid,
                    Some(console),
                )
                .is_ok();
                facts.isolated_account =
                    Observation::observed(observed, ObservationSource::HostProbe, now);
            }
        }
        // Capture/input host facts are never inferred from TCP reachability; they become
        // available only from authenticated viewer receipts recorded by the platform.
        facts
    }
}

pub fn probe_host_facts(probe: &CommandProbeSource, config: &ProbeConfig, now: u64) -> HostFacts {
    probe.probe_facts(config, now)
}
