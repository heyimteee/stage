//! The one POSIX-shell quoting helper for every human-facing command line Stage prints.
//!
//! Display only: execution stays argv-based and never goes through a shell.

/// Quote one argument so a POSIX shell reads it back as exactly that single word.
///
/// Words made only of characters that are never special to a shell are left bare; everything
/// else (including the empty string) is single-quoted with embedded `'` written as `'\''`.
pub fn quote_arg(value: &str) -> String {
    if value.chars().any(char::is_control) {
        return ansi_c_quote(value);
    }
    let bare = !value.is_empty()
        && value.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(
                    ch,
                    '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-'
                )
        });
    if bare {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

/// Arguments with newlines or control / terminal-escape characters must never reach the terminal
/// raw, so they are shown in ANSI-C `$'...'` form (bash, zsh and ksh read it back exactly; the
/// escapes are `\xHH` bytes, which bash 3.2 accepts). Printable characters stay literal.
fn ansi_c_quote(value: &str) -> String {
    let mut out = String::from("$'");
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            ch if ch.is_control() => {
                let mut buffer = [0_u8; 4];
                for byte in ch.encode_utf8(&mut buffer).bytes() {
                    out.push_str(&format!("\\x{byte:02x}"));
                }
            }
            ch => out.push(ch),
        }
    }
    out.push('\'');
    out
}

/// Render an argv as one copy-pasteable command line.
pub fn quote_argv<S: AsRef<str>>(argv: &[S]) -> String {
    argv.iter()
        .map(|arg| quote_arg(arg.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn quoted_argv_round_trips_through_a_posix_shell() {
        let argv = [
            "/Volumes/some owner/Library/Application Support/Stage/releases/abc/stage-install",
            "--config",
            "/Volumes/o'brien/Library/App Support/it's $HOME `x` \"q\"/install-config.json",
            "install-helper",
            "",
            "-n",
            "a$b",
        ];
        let line = quote_argv(&argv);
        let script = ["printf '%s\\n' ", &line].concat();
        let output = Command::new("sh")
            .args(["-c", &script])
            .output()
            .expect("run sh");
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).expect("utf8");
        let echoed: Vec<&str> = text.lines().collect();
        assert_eq!(echoed, argv);
    }

    #[test]
    fn control_and_terminal_escape_characters_are_never_printed_raw() {
        let argv = [
            "line1\nline2",
            "esc\u{1b}[31mred",
            "bell\u{7}",
            "c1\u{9b}x",
            "q'\\",
        ];
        let line = quote_argv(&argv);
        assert!(
            !line.chars().any(char::is_control),
            "raw control character in {line:?}"
        );
        // ANSI-C quoting is a bash/zsh/ksh form: read it back with bash.
        let script = ["printf '%s\\0' ", &line].concat();
        let output = Command::new("bash")
            .args(["-c", &script])
            .output()
            .expect("run bash");
        let echoed: Vec<String> = output
            .stdout
            .split(|byte| *byte == 0)
            .filter(|chunk| !chunk.is_empty())
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect();
        assert_eq!(echoed, argv);
    }

    #[test]
    fn safe_words_stay_bare() {
        assert_eq!(quote_arg("install-helper"), "install-helper");
        assert_eq!(quote_arg("/usr/bin/sudo"), "/usr/bin/sudo");
        assert_eq!(quote_arg("a b"), "'a b'");
        assert_eq!(quote_arg(""), "''");
    }
}
