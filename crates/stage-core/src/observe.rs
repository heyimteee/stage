use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationSource {
    HostProbe,
    HostConfig,
    Stagefile,
    Evidence,
    Operator,
    Simulated,
}

impl ObservationSource {
    pub const ALL: [ObservationSource; 6] = [
        ObservationSource::HostProbe,
        ObservationSource::HostConfig,
        ObservationSource::Stagefile,
        ObservationSource::Evidence,
        ObservationSource::Operator,
        ObservationSource::Simulated,
    ];

    pub const fn is_simulated(self) -> bool {
        matches!(self, ObservationSource::Simulated)
    }

    pub const fn accepted_policy(self) -> Option<ObservationPolicy> {
        match self {
            Self::HostProbe | Self::HostConfig | Self::Operator => Some(ObservationPolicy::Real),
            Self::Simulated => Some(ObservationPolicy::Simulated),
            Self::Stagefile | Self::Evidence => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ObservationSource::HostProbe => "host_probe",
            ObservationSource::HostConfig => "host_config",
            ObservationSource::Stagefile => "stagefile",
            ObservationSource::Evidence => "evidence",
            ObservationSource::Operator => "operator",
            ObservationSource::Simulated => "simulated",
        }
    }
}

impl fmt::Display for ObservationSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Observation sources accepted from a real host-backed platform.
pub const REAL_OBSERVATION_SOURCES: &[ObservationSource] = &[
    ObservationSource::HostProbe,
    ObservationSource::HostConfig,
    ObservationSource::Operator,
];
/// Observation sources accepted from a simulated/fake platform.
pub const SIMULATED_OBSERVATION_SOURCES: &[ObservationSource] = &[ObservationSource::Simulated];

/// Backend-selected observation provenance policy. Real backends accept host
/// observations; simulated backends accept only simulated observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationPolicy {
    Real,
    Simulated,
}

impl ObservationPolicy {
    pub const fn is_simulated(self) -> bool {
        matches!(self, Self::Simulated)
    }

    pub const fn accepts(self, source: ObservationSource) -> bool {
        match self {
            Self::Real => matches!(
                source,
                ObservationSource::HostProbe
                    | ObservationSource::HostConfig
                    | ObservationSource::Operator
            ),
            Self::Simulated => source.is_simulated(),
        }
    }

    pub const fn accepts_config(self, source: ObservationSource) -> bool {
        match self {
            Self::Real => matches!(
                source,
                ObservationSource::HostConfig | ObservationSource::Operator
            ),
            Self::Simulated => source.is_simulated(),
        }
    }

    pub const fn accepts_validation(self, source: ObservationSource) -> bool {
        match self {
            Self::Real => matches!(source, ObservationSource::HostProbe),
            Self::Simulated => source.is_simulated(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Observation<T> {
    Observed {
        value: T,
        source: ObservationSource,
        observed_at_unix: u64,
    },
    #[default]
    Unprobed,
}

impl<T> Observation<T> {
    pub fn observed(value: T, source: ObservationSource, observed_at_unix: u64) -> Self {
        Self::Observed {
            value,
            source,
            observed_at_unix,
        }
    }

    pub const fn unprobed() -> Self {
        Self::Unprobed
    }

    pub const fn is_observed(&self) -> bool {
        matches!(self, Self::Observed { .. })
    }

    pub const fn is_unprobed(&self) -> bool {
        matches!(self, Self::Unprobed)
    }

    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Observed { value, .. } => Some(value),
            Self::Unprobed => None,
        }
    }

    pub fn value_from(&self, policy: ObservationPolicy) -> Option<&T> {
        match self {
            Self::Observed {
                value,
                source: actual,
                ..
            } if policy.accepts(*actual) => Some(value),
            _ => None,
        }
    }

    pub fn value_from_config(&self, policy: ObservationPolicy) -> Option<&T> {
        match self {
            Self::Observed {
                value,
                source: actual,
                ..
            } if policy.accepts_config(*actual) => Some(value),
            _ => None,
        }
    }

    pub fn value_from_validation(&self, policy: ObservationPolicy) -> Option<&T> {
        match self {
            Self::Observed {
                value,
                source: actual,
                ..
            } if policy.accepts_validation(*actual) => Some(value),
            _ => None,
        }
    }

    pub const fn source(&self) -> Option<ObservationSource> {
        match self {
            Self::Observed { source, .. } => Some(*source),
            Self::Unprobed => None,
        }
    }

    pub const fn observed_at_unix(&self) -> Option<u64> {
        match self {
            Self::Observed {
                observed_at_unix, ..
            } => Some(*observed_at_unix),
            Self::Unprobed => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_keeps_unprobed_distinct_from_observed_values_and_serializes_provenance() {
        let unprobed: Observation<bool> = Observation::default();
        assert!(unprobed.is_unprobed());
        assert!(!unprobed.is_observed());
        assert_eq!(unprobed.value(), None);
        assert_eq!(unprobed.source(), None);
        assert_eq!(unprobed.observed_at_unix(), None);
        assert_eq!(
            serde_json::to_value(&unprobed).unwrap(),
            serde_json::json!({"state": "unprobed"})
        );

        let observed = Observation::observed(false, ObservationSource::HostConfig, 42);
        assert!(observed.is_observed());
        assert!(!observed.is_unprobed());
        assert_eq!(observed.value(), Some(&false));
        assert_eq!(observed.source(), Some(ObservationSource::HostConfig));
        assert_eq!(observed.observed_at_unix(), Some(42));
        assert_eq!(observed.value_from(ObservationPolicy::Real), Some(&false));
        assert_eq!(
            observed.value_from_config(ObservationPolicy::Real),
            Some(&false)
        );
        let probe_only = Observation::observed(true, ObservationSource::HostProbe, 43);
        assert_eq!(probe_only.value_from(ObservationPolicy::Real), Some(&true));
        assert_eq!(probe_only.value_from_config(ObservationPolicy::Real), None);
        assert_eq!(observed.value_from(ObservationPolicy::Simulated), None);
        let value = serde_json::to_value(&observed).unwrap();
        assert_eq!(value["state"], "observed");
        assert_eq!(value["value"], false);
        assert_eq!(value["source"], "host_config");
        assert_eq!(value["observed_at_unix"], 42);
        let roundtrip: Observation<bool> = serde_json::from_value(value).unwrap();
        assert_eq!(roundtrip, observed);
    }
}
