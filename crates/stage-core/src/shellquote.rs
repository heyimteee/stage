//! The one POSIX-shell quoting helper for every human-facing command line Stage prints.
//!
//! Display only: execution stays argv-based and never goes through a shell.

/// Quote one argument so a POSIX shell reads it back as exactly that single word.
///
/// Words made only of characters that are never special to a shell are left bare; everything
/// else (including the empty string) is single-quoted with embedded `'` written as `'\''`.
pub fn quote_arg(value: &str) -> String {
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
            "tab\there",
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
    fn safe_words_stay_bare() {
        assert_eq!(quote_arg("install-helper"), "install-helper");
        assert_eq!(quote_arg("/usr/bin/sudo"), "/usr/bin/sudo");
        assert_eq!(quote_arg("a b"), "'a b'");
        assert_eq!(quote_arg(""), "''");
    }
}
