use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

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
    pub console_account: Option<String>,
    pub console_uid: Option<u32>,
    pub rfb_endpoint: Option<(String, u16)>,
    pub panel_probe: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionProbe {
    pub present: bool,
    pub login_epoch: Option<u64>,
    pub has_window_server: bool,
    pub loginwindow_processes: Vec<String>,
}

pub fn parse_ps_sessions(output: &str, uid: u32, now_unix: u64) -> SessionProbe {
    let mut probe = SessionProbe::default();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(line_uid) = parts.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        if line_uid != uid {
            continue;
        }
        let Some(etime) = parts.next() else {
            continue;
        };
        let rest = parts.collect::<Vec<_>>().join(" ");
        let comm = rest.trim();
        let base = comm.rsplit('/').next().unwrap_or(comm);
        let base = base.trim();
        if base == "loginwindow" {
            probe.present = true;
            probe.loginwindow_processes.push(comm.to_owned());
            if let Some(seconds) = parse_etime_seconds(etime) {
                let epoch = now_unix.saturating_sub(seconds);
                probe.login_epoch = Some(match probe.login_epoch {
                    Some(existing) => existing.min(epoch),
                    None => epoch,
                });
            }
        }
        if base == "WindowServer" {
            probe.has_window_server = true;
        }
    }
    probe
}

fn parse_etime_seconds(text: &str) -> Option<u64> {
    let (days, rest) = match text.split_once('-') {
        Some((days, rest)) => (days.parse::<u64>().ok()?, rest),
        None => (0, text),
    };
    let parts: Vec<u64> = rest
        .split(':')
        .map(|part| part.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let seconds = match parts.as_slice() {
        [hours, minutes, seconds] => hours * 3600 + minutes * 60 + seconds,
        [minutes, seconds] => minutes * 60 + seconds,
        [seconds] => *seconds,
        _ => return None,
    };
    Some(days * 86_400 + seconds)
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
    let value: Value = serde_json::from_str(output.trim()).ok()?;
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
        if let Some(argv) = &config.panel_probe {
            let borrowed: Vec<&str> = argv.iter().map(String::as_str).collect();
            if let Some(output) = self.run(&borrowed) {
                if output.success {
                    if let Some(panel) = parse_panel_probe(&output.stdout) {
                        facts.physical_panel =
                            Observation::observed(panel, ObservationSource::HostProbe, now);
                    }
                }
            }
        }
        if let Some(output) = self.run(&["/bin/ps", "-axo", "comm="]) {
            if output.success {
                let gui = output
                    .stdout
                    .lines()
                    .any(|line| line.trim().rsplit('/').next() == Some("WindowServer"));
                facts.gui_session = Observation::observed(gui, ObservationSource::HostProbe, now);
            }
        }
        if let Some(output) = self.run(&["/bin/launchctl", "list"]) {
            if output.success {
                facts.launch_services =
                    Observation::observed(true, ObservationSource::HostProbe, now);
            }
        }
        if let Some(output) = self.run(&["/usr/bin/sw_vers", "-productVersion"]) {
            if output.success {
                let major = output
                    .stdout
                    .trim()
                    .split('.')
                    .next()
                    .and_then(|value| value.parse::<u32>().ok());
                if let Some(major) = major {
                    facts.virtual_display_support =
                        Observation::observed(major >= 14, ObservationSource::HostProbe, now);
                }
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
        // Console identity is a real read-only probe on macOS.
        let console_uid = self
            .run(&["/usr/bin/stat", "-f", "%u", "/dev/console"])
            .filter(|output| output.success)
            .and_then(|output| output.stdout.trim().parse::<u32>().ok());
        let console_account = self
            .run(&["/usr/bin/stat", "-f", "%Su", "/dev/console"])
            .filter(|output| output.success)
            .map(|output| output.stdout.trim().to_owned())
            .filter(|value| !value.is_empty());
        let account_known = !config.account.is_empty() && config.uid >= 502;
        let account_probe = if account_known {
            self.run(&["/usr/bin/id", "-u", &config.account])
        } else {
            None
        };
        if let Some(output) = account_probe {
            let parsed_uid = output
                .stdout
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|_| output.success);
            let console_conflict = console_uid.is_some_and(|uid| uid == config.uid)
                || console_account
                    .as_deref()
                    .is_some_and(|account| account == config.account)
                || config
                    .console_account
                    .as_deref()
                    .is_some_and(|account| account == config.account)
                || config.console_uid.is_some_and(|uid| uid == config.uid);
            let observed = parsed_uid == Some(config.uid) && !console_conflict;
            facts.isolated_account =
                Observation::observed(observed, ObservationSource::HostProbe, now);
        }
        if let Some((host, port)) = &config.rfb_endpoint {
            if let Some(reachable) = probe_loopback_endpoint(host, *port) {
                for fact in [
                    &mut facts.screenshot_capture,
                    &mut facts.recording_capture,
                    &mut facts.pointer_input,
                    &mut facts.keyboard_input,
                    &mut facts.text_input,
                    &mut facts.cursor_readback,
                ] {
                    *fact = Observation::observed(reachable, ObservationSource::HostProbe, now);
                }
            }
        }
        facts
    }
}

fn probe_loopback_endpoint(host: &str, port: u16) -> Option<bool> {
    let normalized = host.trim().trim_start_matches('[').trim_end_matches(']');
    if !matches!(normalized, "localhost" | "127.0.0.1" | "::1") {
        return None;
    }
    let target = format!("{normalized}:{port}");
    let mut addrs: Vec<SocketAddr> = target.to_socket_addrs().ok()?.collect();
    addrs.retain(|addr| addr.ip().is_loopback());
    let addr = addrs.first().copied()?;
    let reachable = TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok();
    Some(reachable)
}

pub fn probe_host_facts(probe: &CommandProbeSource, config: &ProbeConfig, now: u64) -> HostFacts {
    probe.probe_facts(config, now)
}
