#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use stage_core::mode::{observe, HostFacts, ModeId, ProbeState, SipPosture};
use stage_core::observe::{Observation, ObservationPolicy, ObservationSource};

#[test]
fn simulated_observations_are_distinct_and_never_accepted_as_host_probe() {
    assert_eq!(ObservationSource::Simulated.as_str(), "simulated");
    assert!(ObservationSource::ALL.contains(&ObservationSource::Simulated));
    let simulated = Observation::observed(SipPosture::Full, ObservationSource::Simulated, 10);
    assert_eq!(simulated.value_from(ObservationPolicy::Real), None);
    assert_eq!(
        simulated.value_from(ObservationPolicy::Simulated),
        Some(&SipPosture::Full)
    );
    let facts = HostFacts {
        sip_posture: simulated,
        ..HostFacts::default()
    };
    assert!(!facts.probed(ObservationPolicy::Real));
    assert_eq!(
        observe(ModeId::Twin, &facts, ObservationPolicy::Real).status,
        ProbeState::Unprobed
    );
    assert_eq!(
        serde_json::to_value(&facts).unwrap()["sip_posture"]["source"],
        "simulated"
    );
}
