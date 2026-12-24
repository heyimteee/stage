use stage_core::mode::HostFacts;

#[cfg(target_os = "macos")]
pub fn probe_host_facts() -> HostFacts {
    let mut facts = HostFacts::unprobed();
    if let Ok(output) = std::process::Command::new("/usr/bin/csrutil")
        .arg("status")
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            let observed_at_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            facts.sip_posture = stage_core::observe::Observation::observed(
                stage_core::mode::parse_sip_status(&text),
                stage_core::observe::ObservationSource::HostProbe,
                observed_at_unix,
            );
        }
    }
    facts
}

#[cfg(not(target_os = "macos"))]
pub fn probe_host_facts() -> HostFacts {
    HostFacts::unprobed()
}
