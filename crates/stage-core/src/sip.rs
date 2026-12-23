use crate::mode::SipPosture;

pub const SIP_REQUIREMENT_CUSTOM_WITHOUT_FS: &str = "csrutil enable --without fs";
pub const SIP_CHECK_ARGV: &[&str] = &["csrutil", "status"];
pub const SIP_RECOVERY_INSTRUCTION: &str =
    "From recoveryOS run `csrutil enable --without fs`, then reboot.";
pub const SIP_DO_NOT_RUN_THROUGH_STAGE: &str = "run csrutil through Stage";

pub fn parse_sip_status(text: &str) -> SipPosture {
    let mut header: Option<&str> = None;
    let mut filesystem: Option<&str> = None;
    let mut extended_disabled = false;
    let mut recognized_lines = 0usize;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return SipPosture::Unknown;
        };
        let key = key.trim();
        let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
        let known_key = matches!(
            key,
            "System Integrity Protection status"
                | "Filesystem Protections"
                | "Kernel Code Signing"
                | "Kernel Signature Protections"
                | "Library Validation"
                | "Debugging Restrictions"
                | "DTrace Restrictions"
                | "NVRAM Protections"
                | "BaseSystem Verification"
                | "Apple Internal"
                | "Kext Signing"
                | "Authenticated Root"
                | "Apple Mobile File Integrity"
                | "Configuration"
        );
        if !known_key {
            return SipPosture::Unknown;
        }
        recognized_lines += 1;
        if key == "System Integrity Protection status" {
            if header.is_some() || !matches!(value.as_str(), "enabled" | "disabled") {
                return SipPosture::Unknown;
            }
            header = Some(if value == "enabled" {
                "enabled"
            } else {
                "disabled"
            });
            continue;
        }
        if key == "Configuration" {
            if !value.is_empty() {
                return SipPosture::Unknown;
            }
            continue;
        }
        let parsed = match value.as_str() {
            "enabled" => true,
            "disabled" | "not enforced" => false,
            _ => return SipPosture::Unknown,
        };
        if key == "Filesystem Protections" {
            filesystem = Some(if parsed { "enabled" } else { "disabled" });
        } else if !parsed {
            extended_disabled = true;
        }
    }
    let Some(header) = header else {
        return SipPosture::Unknown;
    };
    if recognized_lines == 0 {
        return SipPosture::Unknown;
    }
    if header == "disabled" {
        return SipPosture::Disabled;
    }
    match filesystem {
        None => SipPosture::Unknown,
        Some("enabled") if !extended_disabled => SipPosture::Full,
        Some("enabled") => SipPosture::CustomOther,
        Some("disabled") if !extended_disabled => SipPosture::CustomWithoutFs,
        Some("disabled") => SipPosture::CustomOther,
        _ => SipPosture::Unknown,
    }
}
