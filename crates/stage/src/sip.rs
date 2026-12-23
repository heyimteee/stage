use stage_core::mode::HostFacts;

pub fn probe_host_facts() -> HostFacts {
    #[allow(unused_mut)]
    let mut facts = HostFacts::offline_report();
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("/usr/bin/csrutil")
            .arg("status")
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                facts.sip_posture = stage_core::mode::parse_sip_status(&text);
            }
        }
    }
    facts
}
