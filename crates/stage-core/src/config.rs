use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use crate::{Error, Result};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// Remote-controller transport settings. Absent (or without `ssh_host`) selects local v2.
    #[serde(default)]
    pub mac: Mac,
    /// Local-v2 host transport settings. Never reads the v0 `[mac]` fields.
    #[serde(default)]
    pub local: Local,
    pub stage: Stage,
    /// Shadow stage policy (off by default). Older stage.toml files without a `[shadow]`
    /// section still load through serde's default.
    #[serde(default)]
    pub shadow: ShadowConfig,
}

/// Explicit host topology decision derived only from host config, never from daemon reachability.
/// A `[mac].ssh_host` selects the legacy Linux-to-Mac remote-controller transport for commands
/// that use it; its absence selects the local v2 daemon topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostTopology {
    LocalV2,
    RemoteControllerV0,
}

/// Shadow stage policy. Shadow is off until both `enabled = true` and a per-run consent of at
/// least four non-whitespace characters are supplied. Defaults keep existing configs working.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ShadowConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_shadow_protected_apps")]
    pub protected_apps: Vec<String>,
    #[serde(default = "default_compose_max_age_hours")]
    pub compose_max_age_hours: u64,
    #[serde(default = "default_heartbeat_timeout_secs")]
    pub heartbeat_timeout_secs: u64,
}

impl Default for ShadowConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protected_apps: default_shadow_protected_apps(),
            compose_max_age_hours: default_compose_max_age_hours(),
            heartbeat_timeout_secs: default_heartbeat_timeout_secs(),
        }
    }
}

fn default_shadow_protected_apps() -> Vec<String> {
    vec![String::from("Discord"), String::from("Glance")]
}
fn default_compose_max_age_hours() -> u64 {
    24
}
fn default_heartbeat_timeout_secs() -> u64 {
    15
}

/// Local-v2 host transport. The RFB endpoint is always a loopback address (default
/// `127.0.0.1:5900`); both host and port are overridable in `[local]`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Local {
    #[serde(default = "default_local_rfb_host")]
    pub rfb_host: String,
    #[serde(default = "default_local_rfb_port")]
    pub rfb_port: u16,
}

impl Default for Local {
    fn default() -> Self {
        Self {
            rfb_host: default_local_rfb_host(),
            rfb_port: default_local_rfb_port(),
        }
    }
}

/// Expand a config path using the shared `~/` HOME rule (same as stage-platform config loading).
pub fn expand_path(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

fn default_local_rfb_host() -> String {
    String::from("127.0.0.1")
}

fn default_local_rfb_port() -> u16 {
    default_vnc_port()
}

#[derive(Debug, Clone, Deserialize)]
pub struct Mac {
    /// Present selects remote-controller (v0 SSH transport) topology.
    #[serde(default)]
    pub ssh_host: Option<String>,
    #[serde(default)]
    pub vnc_host: String,
    #[serde(default = "default_vnc_port")]
    pub vnc_port: u16,
    #[serde(default)]
    pub console_user: String,
    /// Relative to the console user's home on the Mac.
    #[serde(default = "default_lab_dir")]
    pub lab_dir: String,
}

impl Default for Mac {
    fn default() -> Self {
        Self {
            ssh_host: None,
            vnc_host: String::new(),
            vnc_port: default_vnc_port(),
            console_user: String::new(),
            lab_dir: default_lab_dir(),
        }
    }
}

impl Mac {
    /// Present configured SSH target, or None for local v2 topology.
    pub fn ssh_target(&self) -> Option<&str> {
        self.ssh_host.as_deref()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Stage {
    pub name: String,
    pub account: String,
    pub uid: u32,
    pub secret_file: String,
    pub shared: String,
    pub evidence: String,
    /// Opt-in: log the stage out after this many minutes with no `stage` activity and no job
    /// running. Unset (the default) means never: the gate flow owns up/down.
    #[serde(default)]
    pub idle_down_minutes: Option<u64>,
    /// Absolute path to the root-owned helper installed for this host (default io.stage layout).
    #[serde(default)]
    pub helper_bin: Option<String>,
    /// Absolute path to the `stage-viewerd` binary (default sibling of the current executable).
    #[serde(default)]
    pub viewerd_bin: Option<String>,
    /// Absolute path to the Stage binary that hosts the spawn gate (`staged` or `stage`; default
    /// is the running executable, which is always installed where the engine runs).
    #[serde(default)]
    pub spawn_gate: Option<String>,
    /// Absolute argv prefix for the shipped read-only panel probe (no environment lookup).
    #[serde(default)]
    pub panel_probe: Option<Vec<String>>,
    /// Safe token identifying the golden-home snapshot tag.
    #[serde(default)]
    pub golden_home_tag: Option<String>,
    /// Safe token identifying the golden-home profile hash.
    #[serde(default)]
    pub profile_hash: Option<String>,
    /// Non-protected login labels to disable in the golden home.
    #[serde(default)]
    pub prelogin_disable_labels: Vec<String>,
    /// Grace window before a viewer disconnect is declared dropped.
    #[serde(default)]
    pub viewer_grace_ms: Option<u64>,
    /// Absolute path to the root-owned install layout JSON used by installer trust checks.
    #[serde(default)]
    pub install_layout: Option<String>,
}

fn validate_safe_token(name: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || value.starts_with('.')
        || !value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
    {
        return Err(Error::Config(format!(
            "{name} must be a safe non-empty token ([A-Za-z0-9._-]+)"
        )));
    }
    Ok(())
}

fn validate_absolute_path(name: &str, value: &str) -> Result<()> {
    if !value.starts_with('/')
        || value.contains('\n')
        || value.contains('\r')
        || value.contains('\0')
        || value.split('/').any(|part| part == "..")
    {
        return Err(Error::Config(format!(
            "{name} must be an absolute safe path"
        )));
    }
    Ok(())
}

fn default_vnc_port() -> u16 {
    5900
}
fn default_lab_dir() -> String {
    "dev/stage-lab".into()
}

/// Strictly parse an RFB host as a loopback endpoint: accepts `localhost`, any loopback IP
/// literal, or a bracketed IPv6 literal only when the brackets wrap the entire address.
pub fn parse_loopback_host(host: &str) -> Option<IpAddr> {
    if host == "localhost" {
        return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let parsed = if host.starts_with('[') || host.ends_with(']') {
        let inner = host.strip_prefix('[')?.strip_suffix(']')?;
        if inner.contains('[') || inner.contains(']') {
            return None;
        }
        match inner.parse::<Ipv6Addr>() {
            Ok(address) => IpAddr::V6(address),
            Err(_) => return None,
        }
    } else {
        match host.parse::<IpAddr>() {
            Ok(address) => address,
            Err(_) => return None,
        }
    };
    parsed.is_loopback().then_some(parsed)
}

impl Config {
    pub fn host_topology(&self) -> HostTopology {
        if self.mac.ssh_host.is_some() {
            HostTopology::RemoteControllerV0
        } else {
            HostTopology::LocalV2
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.local.rfb_host != self.local.rfb_host.trim()
            || parse_loopback_host(&self.local.rfb_host).is_none()
        {
            return Err(Error::Config(
                "local.rfb_host must be a loopback address (127.0.0.1, ::1 or localhost)".into(),
            ));
        }
        if self.local.rfb_port == 0 {
            return Err(Error::Config(
                "local.rfb_port must be a non-zero port".into(),
            ));
        }
        if self.host_topology() == HostTopology::RemoteControllerV0 {
            if !self
                .mac
                .ssh_host
                .as_deref()
                .is_some_and(|host| !host.trim().is_empty())
            {
                return Err(Error::Config(
                    "mac.ssh_host must not be empty when [mac] selects remote-controller topology"
                        .into(),
                ));
            }
            if self.mac.vnc_host.trim().is_empty() {
                return Err(Error::Config(
                    "mac.vnc_host is required for remote-controller topology".into(),
                ));
            }
            if self.mac.console_user.trim().is_empty() {
                return Err(Error::Config(
                    "mac.console_user is required for remote-controller topology".into(),
                ));
            }
            if self.stage.account == self.mac.console_user {
                return Err(Error::Config(
                    "stage.account must differ from mac.console_user".into(),
                ));
            }
        }
        if self.stage.uid < 502 {
            return Err(Error::Config(
                "stage.uid must be >= 502 (never the console or system users)".into(),
            ));
        }
        if !self.stage.shared.starts_with("/Users/Shared/") {
            return Err(Error::Config(
                "stage.shared must live under /Users/Shared/".into(),
            ));
        }
        if let Some(path) = &self.stage.helper_bin {
            validate_absolute_path("stage.helper_bin", path)?;
        }
        if let Some(path) = &self.stage.viewerd_bin {
            validate_absolute_path("stage.viewerd_bin", path)?;
        }
        if let Some(path) = &self.stage.spawn_gate {
            validate_absolute_path("stage.spawn_gate", path)?;
        }
        if let Some(path) = &self.stage.install_layout {
            validate_absolute_path("stage.install_layout", path)?;
        }
        if let Some(argv) = &self.stage.panel_probe {
            let Some(program) = argv.first() else {
                return Err(Error::Config(
                    "stage.panel_probe must contain at least the probe executable".into(),
                ));
            };
            validate_absolute_path("stage.panel_probe[0]", program)?;
            for arg in argv {
                if arg.contains('\n') || arg.contains('\r') || arg.contains('\0') {
                    return Err(Error::Config(
                        "stage.panel_probe arguments must not contain control characters".into(),
                    ));
                }
            }
        }
        if let Some(tag) = &self.stage.golden_home_tag {
            if !crate::helper::valid_golden_home_tag(tag) {
                return Err(Error::Config(
                    "stage.golden_home_tag must be a safe golden-home tag without dot-only components"
                        .into(),
                ));
            }
        }
        if let Some(hash) = &self.stage.profile_hash {
            validate_safe_token("stage.profile_hash", hash)?;
        }
        for label in &self.stage.prelogin_disable_labels {
            validate_safe_token("stage.prelogin_disable_labels", label)?;
        }
        if self.stage.viewer_grace_ms == Some(0) {
            return Err(Error::Config(
                "stage.viewer_grace_ms must be at least 1".into(),
            ));
        }
        Ok(())
    }

    pub fn jobs_dir(&self) -> String {
        format!("{}/jobs", self.stage.shared)
    }
    pub fn results_dir(&self) -> String {
        format!("{}/results", self.stage.shared)
    }
    pub fn apps_dir(&self) -> String {
        format!("{}/apps", self.stage.shared)
    }
    pub fn evidence_root(&self) -> PathBuf {
        PathBuf::from(&self.stage.evidence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = r#"
[mac]
ssh_host = "macbook"
vnc_host = "192.0.2.10"
console_user = "alice"
[stage]
name = "glance"
account = "glance-stage"
uid = 502
secret_file = "~/.secret"
shared = "/Users/Shared/glance-lab"
evidence = "~/.stage/evidence"
"#;

    #[test]
    fn existing_config_without_shadow_defaults_off_and_preserves_everything() {
        let cfg: Config = toml::from_str(OLD).expect("old config");
        assert_eq!(cfg.shadow, ShadowConfig::default());
        assert!(!cfg.shadow.enabled);
        assert_eq!(cfg.shadow.protected_apps, vec!["Discord", "Glance"]);
        assert_eq!(cfg.shadow.compose_max_age_hours, 24);
        assert_eq!(cfg.shadow.heartbeat_timeout_secs, 15);
    }

    #[test]
    fn shadow_section_is_read() {
        let text = format!(
            "{OLD}\n[shadow]\nenabled = true\nprotected_apps = [\"Discord\"]\ncompose_max_age_hours = 6\nheartbeat_timeout_secs = 5\n"
        );
        let cfg: Config = toml::from_str(&text).expect("shadow config");
        assert!(cfg.shadow.enabled);
        assert_eq!(cfg.shadow.protected_apps, vec!["Discord"]);
        assert_eq!(cfg.shadow.compose_max_age_hours, 6);
        assert_eq!(cfg.shadow.heartbeat_timeout_secs, 5);
    }

    #[test]
    fn lifecycle_paths_and_tokens_are_config_driven_and_validated() {
        let valid = format!(
            "{OLD}
helper_bin = \"/Library/PrivilegedHelperTools/io.stage/stage-helper\"
viewerd_bin = \"/opt/stage/stage-viewerd\"
panel_probe = [\"/opt/stage/panel-probe\", \"--json\"]
golden_home_tag = \"golden-1\"
profile_hash = \"stage-default-502\"
prelogin_disable_labels = [\"com.example.prelogin\"]
viewer_grace_ms = 2500
install_layout = \"/Library/PrivilegedHelperTools/io.stage/stage-install.layout.json\"
"
        );
        // Options are appended inside the existing [stage] table.
        let cfg: Config = toml::from_str(&valid).expect("valid config");
        cfg.validate().expect("validated config");
        assert_eq!(
            cfg.stage.helper_bin.as_deref(),
            Some("/Library/PrivilegedHelperTools/io.stage/stage-helper")
        );
        assert_eq!(cfg.stage.viewer_grace_ms, Some(2500));
        for invalid in [
            "helper_bin = \"relative/stage-helper\"",
            "viewerd_bin = \"/opt/../stage-viewerd\"",
            "panel_probe = [\"relative-probe\"]",
            "golden_home_tag = \"../escape\"",
            "prelogin_disable_labels = [\"bad label\"]",
            "viewer_grace_ms = 0",
            "golden_home_tag = \".\"",
            "golden_home_tag = \"..\"",
            "golden_home_tag = \"golden..tag\"",
            "golden_home_tag = \".hidden\"",
        ] {
            let text = format!("{OLD}\n{invalid}\n");
            let cfg: Config = toml::from_str(&text).expect("parse invalid case");
            assert!(
                cfg.validate().is_err(),
                "case must fail validation: {invalid}"
            );
        }
    }

    #[test]
    fn topology_is_derived_explicitly_from_ssh_host_presence_not_a_flag() {
        let remote: Config = toml::from_str(OLD).expect("remote config");
        assert_eq!(remote.host_topology(), HostTopology::RemoteControllerV0);
        assert!(remote.mac.ssh_target().is_some());
        remote.validate().expect("remote config validates");

        let local_text = r#"
[stage]
name = "demo"
account = "stage-user"
uid = 502
secret_file = "~/.secret"
shared = "/Users/Shared/demo-lab"
evidence = "~/.stage/evidence"
legacy_v0 = true
"#;
        let local: Config = toml::from_str(local_text).expect("local config");
        assert_eq!(local.host_topology(), HostTopology::LocalV2);
        assert!(local.mac.ssh_target().is_none());
        local.validate().expect("local config validates");

        let mut invalid: Config = toml::from_str(OLD).expect("remote config");
        invalid.mac.ssh_host = Some(String::new());
        assert!(invalid.validate().is_err());
        let mut missing_vnc: Config = toml::from_str(OLD).expect("remote config");
        missing_vnc.mac.vnc_host.clear();
        assert!(missing_vnc.validate().is_err());
    }

    #[test]
    fn local_v2_section_defaults_to_loopback_and_validates_overrides() {
        let local_text = r#"
[stage]
name = "demo"
account = "stage-user"
uid = 502
secret_file = "~/.secret"
shared = "/Users/Shared/demo-lab"
evidence = "~/.stage/evidence"
"#;
        let cfg: Config = toml::from_str(local_text).expect("local config");
        assert_eq!(cfg.local.rfb_host, "127.0.0.1");
        assert_eq!(cfg.local.rfb_port, 5900);
        assert_eq!(cfg.mac.ssh_target(), None);
        cfg.validate().expect("local defaults validate");

        let overridden: Config = toml::from_str(&format!(
            "{local_text}\n[local]\nrfb_host = \"::1\"\nrfb_port = 5901\n"
        ))
        .expect("local override config");
        assert_eq!(overridden.local.rfb_host, "::1");
        assert_eq!(overridden.local.rfb_port, 5901);
        overridden.validate().expect("loopback override validates");

        let bracketed: Config =
            toml::from_str(&format!("{local_text}\n[local]\nrfb_host = \"[::1]\"\n"))
                .expect("bracketed loopback config");
        bracketed.validate().expect("whole bracketed v6 is valid");

        for (name, override_text) in [
            ("non-loopback", "rfb_host = \"192.0.2.10\"\n"),
            ("empty-host", "rfb_host = \"\"\n"),
            ("padded-host", "rfb_host = \" 127.0.0.1 \"\n"),
            ("unclosed-v6", "rfb_host = \"[::1\"\n"),
            ("double-bracket-v6", "rfb_host = \"[[::1]]\"\n"),
            ("bracketed-v4", "rfb_host = \"[127.0.0.1]\"\n"),
            ("trailing-bracket", "rfb_host = \"::1]\"\n"),
            ("host-port", "rfb_host = \"[::1]:5900\"\n"),
            ("zero-port", "rfb_port = 0\n"),
        ] {
            let cfg: Config = toml::from_str(&format!("{local_text}\n[local]\n{override_text}"))
                .expect("parse override");
            assert!(
                cfg.validate().is_err(),
                "local {name} override must be refused"
            );
        }
        for valid in ["localhost", "127.0.0.1", "::1", "[::1]"] {
            assert!(parse_loopback_host(valid).is_some(), "{valid}");
        }
        for invalid in [
            "[::1",
            "[[::1]]",
            "[127.0.0.1]",
            "::1]",
            "[]",
            "[::1]:5900",
            " 127.0.0.1 ",
            "localhost:5900",
        ] {
            assert!(parse_loopback_host(invalid).is_none(), "{invalid}");
        }
    }
}
