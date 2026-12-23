use crate::mode::SipPosture;

pub const SIP_REQUIREMENT_CUSTOM_WITHOUT_FS: &str = "csrutil enable --without fs";
pub const SIP_CHECK_ARGV: &[&str] = &["csrutil", "status"];
pub const SIP_RECOVERY_INSTRUCTION: &str =
    "From recoveryOS run `csrutil enable --without fs`, then reboot.";
pub const SIP_DO_NOT_RUN_THROUGH_STAGE: &str = "run csrutil through Stage";

pub fn parse_sip_status(text: &str) -> SipPosture {
    let lower = text.to_ascii_lowercase();
    if lower.trim().is_empty() {
        return SipPosture::Unknown;
    }
    if lower.contains("system integrity protection status: disabled") {
        return SipPosture::Disabled;
    }
    let mut recognized = false;
    let mut extended_disabled = false;
    let mut filesystem_disabled = false;
    let mut status_enabled = false;
    for line in lower.lines() {
        let line = line.trim();
        if line.starts_with("system integrity protection status:") {
            recognized = true;
            if line.contains("enabled") {
                status_enabled = true;
            } else if line.contains("disabled") {
                return SipPosture::Disabled;
            } else {
                return SipPosture::Unknown;
            }
        } else if line.starts_with("filesystem protections:") {
            recognized = true;
            if line.contains("disabled") {
                filesystem_disabled = true;
            } else if !line.contains("enabled") {
                return SipPosture::Unknown;
            }
        } else if line.contains(':') {
            if line.contains(": disabled") || line.contains(": not enforced") {
                recognized = true;
                extended_disabled = true;
            } else if line.contains(": enabled") {
                recognized = true;
            }
        }
    }
    if !recognized {
        return SipPosture::Unknown;
    }
    if filesystem_disabled {
        if extended_disabled {
            SipPosture::CustomOther
        } else {
            SipPosture::CustomWithoutFs
        }
    } else if status_enabled || recognized {
        if extended_disabled {
            SipPosture::CustomOther
        } else {
            SipPosture::Full
        }
    } else {
        SipPosture::Unknown
    }
}
