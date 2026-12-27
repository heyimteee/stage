//! Console-side input settings: what the console user's trackpad, mouse and keyboard preferences
//! are, read with shell-free `defaults` argv from the daemon's own (console) account.
//!
//! A stage-account GUI login makes macOS push that account's input preferences into the shared
//! HID driver, which changes the console user's trackpad. The stage account's preferences are
//! therefore made equal to the console user's BEFORE it logs in (`HelperOp::MirrorInputSettings`).

use std::sync::Arc;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::helper::{
    HelperOp, InputPref, InputTarget, InputValue, INPUT_DOMAINS, INPUT_GLOBAL_KEYS,
};
use stage_engine::platform::{HelperClient, HelperOperation, HelperRequest, HelperResult};

use crate::helper::MacHelperClient;
use crate::process::ProcessRunner;

const READ_TIMEOUT_MS: u64 = 10_000;

fn input_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostCommandFailed, Phase::SessionStart, message)
}

/// What was read from the console account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleInput {
    pub host_uuid: String,
    pub prefs: Vec<InputPref>,
    /// Keys present on the console but not mirrored because their value is not a scalar.
    pub skipped: Vec<String>,
}

fn scalar(value: &plist::Value) -> Option<InputValue> {
    match value {
        plist::Value::Boolean(flag) => Some(InputValue::Bool(*flag)),
        plist::Value::Integer(number) => number.as_signed().map(InputValue::Int),
        plist::Value::Real(real) if real.is_finite() => Some(InputValue::Real(real.to_string())),
        _ => None,
    }
}

/// Parse an exported preferences plist and collect its scalar entries, restricted to `only` keys
/// when given. Keys whose value is not a scalar are listed in `skipped`.
pub fn collect_prefs(
    xml: &str,
    target: &InputTarget,
    only: Option<&[&str]>,
    skipped: &mut Vec<String>,
) -> Result<Vec<InputPref>, StageError> {
    let value = plist::Value::from_reader_xml(xml.as_bytes())
        .map_err(|error| input_error(format!("unreadable preferences export: {error}")))?;
    let dict = value
        .as_dictionary()
        .ok_or_else(|| input_error("preferences export is not a dictionary"))?;
    let mut prefs = Vec::new();
    for (key, value) in dict {
        if only.is_some_and(|keys| !keys.contains(&key.as_str())) {
            continue;
        }
        match scalar(value) {
            Some(value) => prefs.push(InputPref {
                target: target.clone(),
                key: key.clone(),
                value,
            }),
            None => skipped.push(format!("{target:?}:{key}")),
        }
    }
    Ok(prefs)
}

fn run_text(runner: &dyn ProcessRunner, argv: &[&str]) -> Result<String, StageError> {
    let owned: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
    let output = runner.run(&owned, READ_TIMEOUT_MS)?;
    if !output.success {
        return Err(input_error(format!(
            "console input probe '{}' failed",
            argv.join(" ")
        )));
    }
    Ok(output.stdout)
}

/// Read the console user's mirrored input preferences. Any unreadable source is an error: an
/// unknown input state must never be mirrored as "nothing".
pub fn read_console_input(runner: &dyn ProcessRunner) -> Result<ConsoleInput, StageError> {
    let host_uuid = run_text(runner, &["/usr/sbin/sysctl", "-n", "kern.uuid"])?
        .trim()
        .to_owned();
    if host_uuid.is_empty() {
        return Err(input_error(
            "console input probe 'sysctl -n kern.uuid' returned empty output",
        ));
    }
    let mut skipped = Vec::new();
    let mut prefs = Vec::new();
    for domain in INPUT_DOMAINS {
        let xml = run_text(runner, &["/usr/bin/defaults", "export", domain, "-"])?;
        prefs.extend(collect_prefs(
            &xml,
            &InputTarget::Domain((*domain).to_owned()),
            None,
            &mut skipped,
        )?);
    }
    let xml = run_text(
        runner,
        &["/usr/bin/defaults", "export", "NSGlobalDomain", "-"],
    )?;
    prefs.extend(collect_prefs(
        &xml,
        &InputTarget::Global,
        Some(INPUT_GLOBAL_KEYS),
        &mut skipped,
    )?);
    let xml = run_text(
        runner,
        &[
            "/usr/bin/defaults",
            "-currentHost",
            "export",
            "NSGlobalDomain",
            "-",
        ],
    )?;
    prefs.extend(collect_prefs(
        &xml,
        &InputTarget::GlobalByHost,
        Some(INPUT_GLOBAL_KEYS),
        &mut skipped,
    )?);
    Ok(ConsoleInput {
        host_uuid,
        prefs,
        skipped,
    })
}

/// The helper client the engine uses: delegates everything to the real channel client, and
/// builds the payload of the pre-login input mirror from the console account's own preferences.
pub struct MirroringHelperClient {
    inner: Arc<MacHelperClient>,
    runner: Arc<dyn ProcessRunner>,
    account: String,
    uid: u32,
}

impl MirroringHelperClient {
    pub fn new(
        inner: Arc<MacHelperClient>,
        runner: Arc<dyn ProcessRunner>,
        account: String,
        uid: u32,
    ) -> Self {
        Self {
            inner,
            runner,
            account,
            uid,
        }
    }
}

impl HelperClient for MirroringHelperClient {
    fn invoke(&self, request: &HelperRequest) -> Result<HelperResult, StageError> {
        if request.operation != HelperOperation::MirrorInputSettings {
            return self.inner.invoke(request);
        }
        let input = read_console_input(self.runner.as_ref())?;
        let op = HelperOp::MirrorInputSettings {
            account: self.account.clone(),
            uid: self.uid,
            host_uuid: input.host_uuid,
            prefs: input.prefs,
        };
        let mut result = self.inner.invoke_op(&op, Phase::SessionStart)?;
        if !input.skipped.is_empty() {
            result.detail = format!(
                "{}; not mirrored (non-scalar): {}",
                result.detail,
                input.skipped.join(", ")
            );
        }
        Ok(result)
    }
}

/// HID driver keys that a stage login can change on the console user's trackpad.
const HID_DRIVER_KEYS: &[&str] = &[
    "Clicking",
    "TrackpadThreeFingerDrag",
    "TrackpadRightClick",
    "Dragging",
    "DragLock",
    "TrackpadScroll",
    "TrackpadMomentumScroll",
];

/// Extract `"Key"=value` pairs for [`HID_DRIVER_KEYS`] from `ioreg -l -w0` text, skipping the
/// factory-defaults dictionaries (`ApplePreferencesDefaultPreferences`). Sorted and deduplicated.
pub fn parse_hid_driver_keys(ioreg: &str) -> Vec<String> {
    let mut found = std::collections::BTreeSet::new();
    for line in ioreg
        .lines()
        .filter(|line| !line.contains("ApplePreferencesDefaultPreferences"))
    {
        for key in HID_DRIVER_KEYS {
            let needle = format!("\"{key}\"=");
            let mut rest = line;
            while let Some(at) = rest.find(&needle) {
                let after = &rest[at + needle.len()..];
                let value: String = after
                    .chars()
                    .take_while(char::is_ascii_alphanumeric)
                    .collect();
                if !value.is_empty() {
                    found.insert(format!("{key}={value}"));
                }
                rest = after;
            }
        }
    }
    found.into_iter().collect()
}

/// The HID-visible input state of the machine, read-only: the trackpad driver's active values
/// and the hidutil key remapping. A probe that cannot run or returns empty output is an error
/// (unknown state), never an empty or clean reading.
pub fn hid_input_state(runner: &dyn ProcessRunner) -> Result<serde_json::Value, StageError> {
    let ioreg = run_text(runner, &["/usr/sbin/ioreg", "-l", "-w0"])?;
    if ioreg.trim().is_empty() {
        return Err(input_error(
            "HID input probe 'ioreg -l -w0' returned empty output",
        ));
    }
    let mapping = run_text(
        runner,
        &["/usr/bin/hidutil", "property", "--get", "UserKeyMapping"],
    )?;
    if mapping.trim().is_empty() {
        return Err(input_error(
            "HID input probe 'hidutil property --get UserKeyMapping' returned empty output",
        ));
    }
    let mut mapping_lines: Vec<&str> = mapping
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    mapping_lines.sort_unstable();
    Ok(serde_json::json!({
        "trackpad_driver": parse_hid_driver_keys(&ioreg),
        "key_mapping": mapping_lines,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::CommandOutput;
    use std::sync::Mutex;

    /// Answers by program name; a missing answer is a failed command.
    struct Scripted {
        answers: Mutex<Vec<(&'static str, Option<String>)>>,
    }

    impl ProcessRunner for Scripted {
        fn run(&self, argv: &[String], _timeout_ms: u64) -> Result<CommandOutput, StageError> {
            let answers = self.answers.lock().expect("script lock");
            let found = answers
                .iter()
                .find(|(program, _)| argv[0].ends_with(program));
            Ok(match found {
                Some((_, Some(text))) => CommandOutput::succeed(text.clone()),
                _ => CommandOutput {
                    success: false,
                    exit_code: Some(1),
                    stdout: String::new(),
                    stderr: String::new(),
                },
            })
        }
    }

    fn scripted(ioreg: Option<&str>, mapping: Option<&str>) -> Scripted {
        Scripted {
            answers: Mutex::new(vec![
                ("ioreg", ioreg.map(str::to_owned)),
                ("hidutil", mapping.map(str::to_owned)),
            ]),
        }
    }

    #[test]
    fn hid_state_changes_when_the_trackpad_driver_or_mapping_change() -> Result<(), StageError> {
        let base = hid_input_state(&scripted(Some("\"Clicking\"=Yes\n"), Some("(null)")))?;
        assert_eq!(
            base,
            hid_input_state(&scripted(Some("\"Clicking\"=Yes\n"), Some("(null)")))?
        );
        assert_ne!(
            base,
            hid_input_state(&scripted(Some("\"Clicking\"=No\n"), Some("(null)")))?
        );
        assert_ne!(
            base,
            hid_input_state(&scripted(Some("\"Clicking\"=Yes\n"), Some("{a=1}")))?
        );
        Ok(())
    }

    #[test]
    fn an_unreadable_or_empty_hid_probe_is_an_error_never_a_clean_reading() {
        assert!(hid_input_state(&scripted(Some("\"Clicking\"=Yes\n"), None)).is_err());
        assert!(hid_input_state(&scripted(None, Some("(null)"))).is_err());
        assert!(hid_input_state(&scripted(Some("   \n"), Some("(null)"))).is_err());
        assert!(hid_input_state(&scripted(Some("\"Clicking\"=Yes\n"), Some(""))).is_err());
        assert!(read_console_input(&Scripted {
            answers: Mutex::new(vec![("sysctl", Some("  \n".to_owned()))]),
        })
        .is_err());
    }

    #[test]
    fn factory_default_dictionaries_are_not_the_driver_state() {
        let ioreg = "\"ApplePreferencesDefaultPreferences\"={\"Clicking\"=No}\n\"Clicking\"=Yes\n";
        assert_eq!(
            parse_hid_driver_keys(ioreg),
            vec![String::from("Clicking=Yes")]
        );
    }

    #[test]
    fn console_scalars_are_collected_and_non_scalars_reported() -> Result<(), StageError> {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>KeyRepeat</key><integer>2</integer>
<key>com.apple.trackpad.scaling</key><real>0.5</real>
<key>com.apple.mouse.tapBehavior</key><true/>
<key>InitialKeyRepeat</key><array><integer>1</integer></array>
<key>Unrelated</key><integer>9</integer>
</dict></plist>"#;
        let mut skipped = Vec::new();
        let prefs = collect_prefs(
            xml,
            &InputTarget::Global,
            Some(INPUT_GLOBAL_KEYS),
            &mut skipped,
        )?;
        assert_eq!(prefs.len(), 3);
        assert!(prefs
            .iter()
            .any(|p| p.key == "KeyRepeat" && p.value == InputValue::Int(2)));
        assert_eq!(skipped.len(), 1);
        Ok(())
    }
}
