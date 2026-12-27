//! Guard: a seatbelt for agents, not a security boundary. The boundary is that the stage account
//! is not an admin. The guard keeps jobs inside the stage account and away from machine-wide state
//! the console user would feel. Ported from the lab prototype `prototypes/job.py`.

use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Pure reads: no launchctl changes, preference writes, kills, file changes, UI actions.
    Readonly,
    /// Changes inside the stage account.
    Apply,
}

struct Rule {
    re: Regex,
    why: &'static str,
}

#[expect(
    clippy::expect_used,
    reason = "static guard regex patterns are compile-time constants covered by tests"
)]
fn rules(list: &[(&str, &'static str)]) -> Vec<Rule> {
    list.iter()
        .map(|(p, why)| Rule {
            re: Regex::new(p).expect("guard regex"),
            why,
        })
        .collect()
}

fn always() -> &'static [Rule] {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        rules(&[
            (r"\bsudo\b|\bsu\s|\bdoas\b", "privilege escalation"),
            (r"gui/50[01]\b|user/50[01]\b|\bsystem/", "launchd domain other than the stage's own"),
            (
                r"\b(pmset|caffeinate|networksetup|airport|blueutil|scutil|nvram|csrutil|systemsetup|kextload|kmutil|spctl|profiles|fdesetup|diskutil|tmutil)\b",
                "machine-wide power/network/security/disk tool",
            ),
            (r"\b(shutdown|reboot|halt)\b", "power control"),
            (r"\bdscl\b.*-(create|delete|append|change|passwd|merge)", "directory service write"),
            (r"\btccutil\b", "privacy database"),
            (
                r"set\s+volume|SwitchAudioSource|\bbrightness\b|NightShift|CoreBrightness|nowplaying-cli|media-control|MRMediaRemote",
                "shared audio/display/media state",
            ),
            (r"[Dd]iscord", "Discord must never be touched"),
            (r"\b(curl|wget|nc|ssh|scp|rsync)\b", "network access from the stage"),
            (r"/Applications/Glance\.app", "the installed Glance app"),
            (r"\bkillall\b|\bpkill\b", "name-based kill (use a checked PID)"),
            (r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*\s+(/|~|\$HOME)\s*($|[;&|])", "recursive delete of a root"),
        ])
    })
}

fn readonly() -> &'static [Rule] {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        rules(&[
            (
                r"\blaunchctl\s+(disable|enable|bootout|bootstrap|kickstart|kill|unload|load|remove|submit|asuser|setenv|unsetenv|config)\b",
                "launchctl change",
            ),
            (r"\bdefaults\b(\s+-currentHost)?\s+(write|delete|import|rename)\b", "preferences write"),
            (r"\bkill\b", "kill"),
            (
                r"\b(rm|mv|cp|ln|chmod|chown|chflags|touch|mkdir|rmdir|install|ditto|tee|truncate)\b|plutil\s+-(replace|insert|remove|convert)",
                "filesystem change",
            ),
            (r"\b(osascript|mdutil|sfltool|lsregister)\b", "UI/system action"),
            // The macOS `open` command (not Python's open(...)): followed by space and an argument.
            (r"(^|[;&|`]\s*|\s)open\s+[-/\x22'$~A-Za-z]", "UI/system action (open)"),
        ])
    })
}

/// A `>` or `>>` that writes to a real file (not /dev/null, not an fd dup like `2>&1`).
fn file_redirect(code: &str) -> bool {
    let b = code.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == b'\'' || c == b'"' => quote = Some(c),
            None if c == b'>' => {
                let mut j = i + 1;
                if j < b.len() && b[j] == b'>' {
                    j += 1;
                }
                if j < b.len() && b[j] == b'&' {
                    i = j + 1;
                    continue;
                }
                while j < b.len() && b[j] == b' ' {
                    j += 1;
                }
                if !code[j..].starts_with("/dev/null") {
                    return true;
                }
                i = j;
                continue;
            }
            None => {}
        }
        i += 1;
    }
    false
}

/// Returns the list of violations (empty = allowed) and refuses the given console user's home
/// (`/Users/<console_user>` and `~<console_user>`). An empty/unobserved console identity is a
/// refusal/not-checked condition, never a silent pass that disables the dynamic home rule.
pub fn check_for_console_user(script: &str, mode: Mode, console_user: &str) -> Vec<String> {
    let console_user = console_user.trim();
    if console_user.is_empty() {
        return vec![String::from(
            "console identity unavailable: dynamic console-home guard not checked",
        )];
    }
    let escaped = regex::escape(console_user);
    let home_re = Regex::new(&format!(r"/Users/{escaped}\b|~{escaped}\b")).ok();
    let mut hits = Vec::new();
    for (n, line) in script.lines().enumerate() {
        if line.trim_start().starts_with("#!") {
            continue;
        }
        let code = line.split('#').next().unwrap_or("");
        let mut push = |why: &str| {
            hits.push(format!(
                "line {}: {}: {}",
                n + 1,
                why,
                line.trim().chars().take(120).collect::<String>()
            ))
        };
        for r in always() {
            if r.re.is_match(code) {
                push(r.why);
            }
        }
        if let Some(re) = &home_re {
            if re.is_match(code) {
                push("console user's home");
            }
        }
        if mode == Mode::Readonly {
            for r in readonly() {
                if r.re.is_match(code) {
                    push(r.why);
                }
            }
            if file_redirect(code) {
                push("redirect to a file");
            }
        }
    }
    hits
}

fn check_generic(script: &str, mode: Mode) -> Vec<String> {
    let mut hits = Vec::new();
    for (n, line) in script.lines().enumerate() {
        if line.trim_start().starts_with("#!") {
            continue;
        }
        let code = line.split('#').next().unwrap_or("");
        let mut push = |why: &str| {
            hits.push(format!(
                "line {}: {}: {}",
                n + 1,
                why,
                line.trim().chars().take(120).collect::<String>()
            ))
        };
        for r in always() {
            if r.re.is_match(code) {
                push(r.why);
            }
        }
        if mode == Mode::Readonly {
            for r in readonly() {
                if r.re.is_match(code) {
                    push(r.why);
                }
            }
            if file_redirect(code) {
                push("redirect to a file");
            }
        }
    }
    hits
}

/// Generic guard check without a console identity; it checks always/readonly rules only and does
/// not claim dynamic console-home coverage (use [`check_for_console_user`] with an observed name).
pub fn check(script: &str, mode: Mode) -> Vec<String> {
    check_generic(script, mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_allows_reads() {
        let s = "ps -axo user=,rss= | awk '$1==\"glance-stage\"{n++} END{print n}'\nlaunchctl print gui/502 2>&1 | head\nls x >/dev/null 2>&1\n";
        assert!(
            check(s, Mode::Readonly).is_empty(),
            "{:?}",
            check(s, Mode::Readonly)
        );
    }

    #[test]
    fn readonly_refuses_changes() {
        for s in [
            "launchctl disable gui/502/x",
            "defaults write a b c",
            "echo hi > /tmp/x",
            "rm f",
            "osascript -e x",
            "kill 1",
        ] {
            assert!(!check(s, Mode::Readonly).is_empty(), "{s}");
        }
    }

    #[test]
    fn python_open_is_not_the_open_command() {
        assert!(check(
            "python3 -c \"import json; json.load(open('a.json'))\"",
            Mode::Readonly
        )
        .is_empty());
        assert!(!check("open -a TextEdit", Mode::Readonly).is_empty());
        assert!(!check("x; open /Applications/Foo.app", Mode::Readonly).is_empty());
    }

    #[test]
    fn awk_comparison_is_not_a_redirect() {
        assert!(check("awk '$2 > 5 {print}'", Mode::Readonly).is_empty());
    }

    #[test]
    fn always_rules_apply_in_apply_mode() {
        for s in [
            "sudo ls",
            "launchctl print gui/501",
            "killall Dock",
            "pmset -g",
            "curl x",
            "open /Applications/Glance.app",
            "echo discord",
        ] {
            assert!(!check(s, Mode::Apply).is_empty(), "{s}");
        }
        assert!(check(
            "launchctl disable gui/502/com.example; defaults write a b c",
            Mode::Apply
        )
        .is_empty());
    }

    #[test]
    fn dynamic_console_user_home_is_refused_for_alice() {
        for script in [
            "ls /Users/alice/dev",
            "cat ~alice/.zshrc",
            "echo /Users/alice/Library/Preferences",
            "cd ~alice",
        ] {
            let hits = check_for_console_user(script, Mode::Apply, "alice");
            assert!(!hits.is_empty(), "expected refusal for {script}");
            assert!(hits.iter().any(|hit| hit.contains("console user's home")));
        }
        assert!(check_for_console_user("ls /Users/bob/dev", Mode::Apply, "alice").is_empty());
        assert!(check("ls /Users/alice/dev", Mode::Apply).is_empty());
        assert!(!check_for_console_user("ls /Users/alice/dev", Mode::Readonly, "alice").is_empty());
        assert!(!check_for_console_user("echo hi > /tmp/x", Mode::Readonly, "alice").is_empty());
        let unavailable = check_for_console_user("echo hi", Mode::Apply, "");
        assert!(!unavailable.is_empty());
        assert!(unavailable
            .iter()
            .any(|hit| hit.contains("console identity unavailable")));
    }
}
