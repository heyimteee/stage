//! Bare security core (ticket #9, `docs/plan/areas/bare-security-contract.md`): the compiled
//! protected catalog, the trim-state fence and the exact trim argv allowlist.

pub mod protected;
pub mod trim_argv;
pub mod trim_state;

/// True when any `.`-separated segment of `label` is a UUID (8-4-4-4-12 hex). Such labels are
/// host-specific and never accepted as trim or seed labels (contract §2.1, §0.19).
pub fn has_uuid_segment(label: &str) -> bool {
    label.split('.').any(|segment| {
        let bytes = segment.as_bytes();
        bytes.len() == 36
            && bytes.iter().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    *byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn uuid_segments_are_detected() {
        assert!(super::has_uuid_segment(
            "com.apple.managedcorespotlightd.51F5DAC6-2F23-0DCB-7C47-4B1E337995B9"
        ));
        assert!(!super::has_uuid_segment("com.apple.corespotlightd"));
        assert!(!super::has_uuid_segment("com.example.51F5DAC6-2F23"));
    }
}
