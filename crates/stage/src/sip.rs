use stage_core::mode::HostFacts;
#[cfg(target_os = "macos")]
use stage_core::mode::SipPosture;

#[cfg(target_os = "macos")]
pub fn probe_host_facts() -> HostFacts {
    let mut facts = HostFacts::unprobed();
    let Ok(output) = std::process::Command::new("/usr/bin/csrutil")
        .arg("status")
        .output()
    else {
        return facts;
    };
    if !output.status.success() {
        return facts;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let posture = stage_core::mode::parse_sip_status(&text);
    if posture == SipPosture::Unknown {
        return facts;
    }
    let Ok(observed_at_unix) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
    else {
        return facts;
    };
    facts.sip_posture = stage_core::observe::Observation::observed(
        posture,
        stage_core::observe::ObservationSource::HostProbe,
        observed_at_unix,
    );
    facts
}

#[cfg(not(target_os = "macos"))]
pub fn probe_host_facts() -> HostFacts {
    HostFacts::unprobed()
}
