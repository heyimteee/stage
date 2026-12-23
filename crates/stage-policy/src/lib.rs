#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use regex::Regex;

pub struct RepoFile {
    pub path: String,
    pub text: String,
}

pub struct Repo {
    pub files: Vec<RepoFile>,
    pub paths: BTreeSet<String>,
}

impl Repo {
    pub fn load_git(root: &Path) -> Result<Self, String> {
        let output = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["ls-files", "-z"])
            .output()
            .map_err(|error| format!("run git ls-files: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "git ls-files failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let mut files = Vec::new();
        let mut paths = BTreeSet::new();
        for raw in output.stdout.split(|byte| *byte == 0) {
            if raw.is_empty() {
                continue;
            }
            let path = String::from_utf8(raw.to_vec())
                .map_err(|error| format!("non-UTF-8 tracked path: {error}"))?;
            paths.insert(path.clone());
            let bytes = std::fs::read(root.join(&path))
                .map_err(|error| format!("read tracked file {path}: {error}"))?;
            if bytes.contains(&0) {
                continue;
            }
            match String::from_utf8(bytes) {
                Ok(text) => files.push(RepoFile { path, text }),
                Err(_) => continue,
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Repo { files, paths })
    }
}

pub type Matcher = fn(&Repo, &RepoFile) -> Vec<String>;
pub type Findings = BTreeMap<(String, String), usize>;

pub struct Rule {
    pub id: &'static str,
    pub description: &'static str,
    pub include_policy_crate: bool,
    pub matcher: Matcher,
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "email",
        description: "no email addresses anywhere in tracked files",
        include_policy_crate: false,
        matcher: rule_email,
    },
    Rule {
        id: "home-path",
        description: "/home/<name> paths are personal identifiers (templated forms allowed)",
        include_policy_crate: false,
        matcher: rule_home_path,
    },
    Rule {
        id: "users-path",
        description: "/Users/<name> paths are personal identifiers (/Users/Shared and templated forms allowed)",
        include_policy_crate: false,
        matcher: rule_users_path,
    },
    Rule {
        id: "github-handle",
        description: "GitHub handle only in github.com/<handle>/stage or raw.githubusercontent.com/<handle>/stage URLs",
        include_policy_crate: false,
        matcher: rule_github_handle,
    },
    Rule {
        id: "ssh-alias",
        description: "no host-specific ssh alias (macbook)",
        include_policy_crate: false,
        matcher: rule_ssh_alias,
    },
    Rule {
        id: "tailnet-address",
        description: "no Tailscale CGNAT IPs or .ts.net names",
        include_policy_crate: false,
        matcher: rule_tailnet,
    },
    Rule {
        id: "private-ip",
        description: "no non-documentation, non-loopback IP addresses",
        include_policy_crate: false,
        matcher: rule_private_ip,
    },
    Rule {
        id: "sip-change",
        description: "no csrutil outside parser/deny-pattern locations",
        include_policy_crate: false,
        matcher: rule_sip_change,
    },
    Rule {
        id: "unsafe-code",
        description: "no unsafe outside the allowlisted cursor FFI module",
        include_policy_crate: false,
        matcher: rule_unsafe_code,
    },
    Rule {
        id: "shell-construction",
        description: "no shell-string command construction (bash -s, sh -c, .arg(\"-c\"), eval, os.system, format!-built scripts)",
        include_policy_crate: false,
        matcher: rule_shell_construction,
    },
    Rule {
        id: "hardcoded-product",
        description: "no Glance-specific bundle IDs or glance literals in crates/*/src",
        include_policy_crate: false,
        matcher: rule_hardcoded_product,
    },
    Rule {
        id: "broken-relative-link",
        description: "relative links in tracked Markdown must resolve to tracked files",
        include_policy_crate: false,
        matcher: rule_broken_relative_link,
    },
    Rule {
        id: "durable-writes",
        description: "production durable state writes must go through centralized durable primitives",
        include_policy_crate: false,
        matcher: rule_durable_writes,
    },
    Rule {
        id: "simulated-production",
        description: "production crates must not construct simulated observations",
        include_policy_crate: false,
        matcher: rule_simulated_production,
    },
    Rule {
        id: "workspace-lints",
        description: "every workspace crate uses [lints] workspace = true",
        include_policy_crate: true,
        matcher: rule_workspace_lints,
    },
];

pub fn scan_rule(rule: &Rule, repo: &Repo) -> Findings {
    let mut findings = BTreeMap::new();
    for file in &repo.files {
        if !rule.include_policy_crate && file.path.starts_with("crates/stage-policy/") {
            continue;
        }
        for pattern in (rule.matcher)(repo, file) {
            *findings.entry((file.path.clone(), pattern)).or_insert(0) += 1;
        }
    }
    findings
}

pub fn scan_repo(repo: &Repo) -> BTreeMap<&'static str, Findings> {
    RULES
        .iter()
        .map(|rule| (rule.id, scan_rule(rule, repo)))
        .collect()
}

pub fn parse_baseline(rule_id: &str, text: &str) -> Result<Findings, String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|error| format!("parse baseline for {rule_id}: {error}"))?;
    let Some(table) = value.as_table() else {
        return Err(format!("baseline for {rule_id} is not a table"));
    };
    if let Some(unknown) = table.keys().find(|key| key.as_str() != "finding") {
        return Err(format!(
            "baseline for {rule_id} has unknown key {unknown:?}"
        ));
    }
    let mut findings = BTreeMap::new();
    if let Some(entries) = table.get("finding") {
        let Some(entries) = entries.as_array() else {
            return Err(format!("baseline for {rule_id}: finding is not an array"));
        };
        for (index, entry) in entries.iter().enumerate() {
            let Some(entry) = entry.as_table() else {
                return Err(format!(
                    "baseline for {rule_id}: finding {} is not a table",
                    index + 1
                ));
            };
            if let Some(unknown) = entry
                .keys()
                .find(|key| !matches!(key.as_str(), "path" | "pattern" | "count"))
            {
                return Err(format!(
                    "baseline for {rule_id}: finding {} has unknown key {unknown:?}",
                    index + 1
                ));
            }
            let path = entry
                .get("path")
                .and_then(toml::Value::as_str)
                .ok_or_else(|| {
                    format!("baseline for {rule_id}: finding {} missing path", index + 1)
                })?;
            let pattern = entry
                .get("pattern")
                .and_then(toml::Value::as_str)
                .ok_or_else(|| {
                    format!(
                        "baseline for {rule_id}: finding {} missing pattern",
                        index + 1
                    )
                })?;
            let count = entry
                .get("count")
                .and_then(toml::Value::as_integer)
                .ok_or_else(|| {
                    format!(
                        "baseline for {rule_id}: finding {} missing count",
                        index + 1
                    )
                })?;
            if count <= 0 {
                return Err(format!(
                    "baseline for {rule_id}: finding {} has non-positive count",
                    index + 1
                ));
            }
            let count = usize::try_from(count)
                .map_err(|_| format!("baseline for {rule_id}: count out of range"))?;
            let key = (path.to_owned(), pattern.to_owned());
            if findings.insert(key.clone(), count).is_some() {
                return Err(format!(
                    "baseline for {rule_id}: duplicate entry {} [{}]",
                    key.0, key.1
                ));
            }
        }
    }
    Ok(findings)
}

pub fn render_baseline(_rule_id: &str, findings: &Findings) -> String {
    let mut out = String::new();
    for ((path, pattern), count) in findings {
        out.push_str("[[finding]]\n");
        out.push_str("path = ");
        out.push_str(&toml_quote(path));
        out.push('\n');
        out.push_str("pattern = ");
        out.push_str(&toml_quote(pattern));
        out.push('\n');
        out.push_str("count = ");
        out.push_str(&count.to_string());
        out.push_str("\n\n");
    }
    out
}

fn toml_quote(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

pub fn diff_baseline(current: &Findings, baseline: &Findings) -> Vec<String> {
    let mut keys: BTreeSet<(String, String)> = BTreeSet::new();
    keys.extend(current.keys().cloned());
    keys.extend(baseline.keys().cloned());
    let mut problems = Vec::new();
    for key in keys {
        let cur = current.get(&key).copied().unwrap_or(0);
        let base = baseline.get(&key).copied().unwrap_or(0);
        if cur > base {
            problems.push(format!(
                "NEW violation: {} [{}] x{} (baseline {})",
                key.0, key.1, cur, base
            ));
        } else if cur < base {
            problems.push(format!(
                "stale baseline entry: {} [{}] now x{} (baseline {}); remove or lower the baseline entry",
                key.0, key.1, cur, base
            ));
        }
    }
    problems
}

fn static_regex(cell: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

fn invalid_regex() -> Vec<String> {
    vec![String::from("invalid-policy-regex")]
}

static RE_EMAIL: OnceLock<Option<Regex>> = OnceLock::new();
static RE_HOME: OnceLock<Option<Regex>> = OnceLock::new();
static RE_USERS: OnceLock<Option<Regex>> = OnceLock::new();
static RE_HANDLE: OnceLock<Option<Regex>> = OnceLock::new();
static RE_ALIAS: OnceLock<Option<Regex>> = OnceLock::new();
static RE_TS_HOST: OnceLock<Option<Regex>> = OnceLock::new();
static RE_IPV4: OnceLock<Option<Regex>> = OnceLock::new();
static RE_IPV6_CANDIDATE: OnceLock<Option<Regex>> = OnceLock::new();
static RE_CSRUTIL: OnceLock<Option<Regex>> = OnceLock::new();
static RE_UNSAFE: OnceLock<Option<Regex>> = OnceLock::new();
static RE_SHELL_C: OnceLock<Option<Regex>> = OnceLock::new();
static RE_ARG_C: OnceLock<Option<Regex>> = OnceLock::new();
static RE_EVAL: OnceLock<Option<Regex>> = OnceLock::new();
static RE_OS_SYSTEM: OnceLock<Option<Regex>> = OnceLock::new();
static RE_FORMAT: OnceLock<Option<Regex>> = OnceLock::new();
static RE_BUNDLE: OnceLock<Option<Regex>> = OnceLock::new();
static RE_GLANCE: OnceLock<Option<Regex>> = OnceLock::new();

pub fn match_email(text: &str) -> Vec<String> {
    let Some(re) = static_regex(&RE_EMAIL, r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    else {
        return invalid_regex();
    };
    re.find_iter(text).map(|m| m.as_str().to_owned()).collect()
}

pub fn match_home_path(text: &str) -> Vec<String> {
    let Some(re) = static_regex(&RE_HOME, r"/home/[A-Za-z0-9._-]+") else {
        return invalid_regex();
    };
    re.find_iter(text)
        .map(|m| m.as_str())
        .filter(|matched| {
            let segment = matched.trim_start_matches("/home/");
            segment != "." && segment != ".."
        })
        .map(str::to_owned)
        .collect()
}

pub fn match_users_path(text: &str) -> Vec<String> {
    let Some(re) = static_regex(&RE_USERS, r"/Users/[A-Za-z0-9._-]+") else {
        return invalid_regex();
    };
    re.find_iter(text)
        .map(|m| m.as_str())
        .filter(|matched| matched.trim_start_matches("/Users/") != "Shared")
        .map(str::to_owned)
        .collect()
}

pub fn match_github_handle(text: &str) -> Vec<String> {
    let Some(re) = static_regex(&RE_HANDLE, r"(?i)heyimteee") else {
        return invalid_regex();
    };
    let mut findings = Vec::new();
    for matched in re.find_iter(text) {
        let prefix = text[..matched.start()].to_ascii_lowercase();
        let suffix = text[matched.end()..].to_ascii_lowercase();
        let host_ok = ["raw.githubusercontent.com/", "github.com/"]
            .iter()
            .filter_map(|host| prefix.strip_suffix(host))
            .any(|before| {
                before
                    .chars()
                    .next_back()
                    .is_none_or(|ch| !ch.is_ascii_alphanumeric() && !matches!(ch, '.' | '-' | '_'))
            });
        let host_ok = host_ok && suffix.starts_with("/stage");
        let boundary_ok = if host_ok {
            let rest = &suffix["/stage".len()..];
            match rest.chars().next() {
                Some(ch) => !ch.is_ascii_alphanumeric() && ch != '_' && ch != '-',
                None => true,
            }
        } else {
            false
        };
        if !(host_ok && boundary_ok) {
            findings.push(String::from("heyimteee"));
        }
    }
    findings
}

pub fn match_ssh_alias(text: &str) -> Vec<String> {
    let Some(re) = static_regex(&RE_ALIAS, r"(?i)\bmacbook\b") else {
        return invalid_regex();
    };
    re.find_iter(text)
        .map(|_| String::from("macbook"))
        .collect()
}

fn is_cgnat(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

fn allowed_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 127
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
}

fn allowed_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    ip.is_loopback() || (segments[0] == 0x2001 && segments[1] == 0x0db8)
}

fn ipv4_matches(text: &str) -> Vec<(String, Ipv4Addr)> {
    let Some(re) = static_regex(&RE_IPV4, r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b") else {
        return Vec::new();
    };
    re.find_iter(text)
        .filter_map(|m| {
            m.as_str()
                .parse::<Ipv4Addr>()
                .ok()
                .map(|ip| (m.as_str().to_owned(), ip))
        })
        .collect()
}

pub fn match_tailnet(text: &str) -> Vec<String> {
    let mut findings = Vec::new();
    let Some(host_re) = static_regex(
        &RE_TS_HOST,
        r"(?i)\b[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.ts\.net\b",
    ) else {
        return invalid_regex();
    };
    for matched in host_re.find_iter(text) {
        findings.push(matched.as_str().to_ascii_lowercase());
    }
    for (literal, ip) in ipv4_matches(text) {
        if is_cgnat(ip) {
            findings.push(literal);
        }
    }
    findings
}

pub fn match_private_ip(text: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for (literal, ip) in ipv4_matches(text) {
        if !allowed_ipv4(ip) && !is_cgnat(ip) {
            findings.push(literal);
        }
    }
    let Some(re) = static_regex(&RE_IPV6_CANDIDATE, r"(?i)[0-9a-f:]{2,39}") else {
        return invalid_regex();
    };
    for matched in re.find_iter(text) {
        let candidate = matched.as_str();
        if candidate.matches(':').count() < 2 || !candidate.chars().any(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let nonempty_groups = candidate
            .split(':')
            .filter(|group| !group.is_empty())
            .count();
        if nonempty_groups < 2 {
            continue;
        }
        let before = text[..matched.start()].chars().next_back();
        let after = text[matched.end()..].chars().next();
        let attached = |ch: Option<char>| {
            ch.is_some_and(|value| value.is_ascii_alphanumeric() || value == '_' || value == ':')
        };
        if attached(before) || attached(after) {
            continue;
        }
        let Ok(ip) = candidate.parse::<Ipv6Addr>() else {
            continue;
        };
        let mapped = ip.to_ipv4_mapped();
        if allowed_ipv6(ip) || mapped.is_some_and(allowed_ipv4) {
            continue;
        }
        findings.push(candidate.to_ascii_lowercase());
    }
    findings
}

fn is_sip_parser_path(path: &str) -> bool {
    path.ends_with("/sip.rs") || path.ends_with("/sip_parser.rs")
}

fn is_sip_exempt(path: &str, line: &str) -> bool {
    if is_sip_parser_path(path) {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    lower.contains("|csrutil|") || lower.contains("csrutil|") || lower.contains("|csrutil")
}

pub fn match_sip_change(path: &str, text: &str) -> Vec<String> {
    let Some(re) = static_regex(&RE_CSRUTIL, r"(?i)\bcsrutil\b") else {
        return invalid_regex();
    };
    let mut findings = Vec::new();
    for line in text.lines() {
        if is_sip_exempt(path, line) {
            continue;
        }
        for _ in re.find_iter(line) {
            findings.push(String::from("csrutil"));
        }
    }
    findings
}

fn brace_delta(line: &str) -> i32 {
    let mut delta = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let chars: Vec<char> = line.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if ch == '/' && index + 1 < chars.len() && chars[index + 1] == '/' {
            break;
        }
        match ch {
            '"' => quote = Some('"'),
            '{' => delta += 1,
            '}' => delta -= 1,
            _ => {}
        }
        index += 1;
    }
    delta
}

fn cursor_module_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut first_line = None;
    let mut depth = 0i32;
    for (index, line) in text.lines().enumerate() {
        if first_line.is_none() {
            if line.contains("mod cursor") && line.contains('{') {
                first_line = Some(index);
                depth = brace_delta(line);
                if depth <= 0 {
                    ranges.push((index, index));
                    first_line = None;
                }
            }
        } else {
            depth += brace_delta(line);
            if depth <= 0 {
                if let Some(start) = first_line.take() {
                    ranges.push((start, index));
                }
            }
        }
    }
    if let Some(start) = first_line {
        ranges.push((start, text.lines().count().saturating_sub(1)));
    }
    ranges
}

pub fn match_unsafe(path: &str, text: &str) -> Vec<String> {
    if !path.ends_with(".rs") {
        return Vec::new();
    }
    let Some(re) = static_regex(&RE_UNSAFE, r"\bunsafe\b") else {
        return invalid_regex();
    };
    let allowed = if path == "crates/stage-input/src/main.rs" {
        cursor_module_ranges(text)
    } else {
        Vec::new()
    };
    let mut findings = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if allowed
            .iter()
            .any(|(start, end)| index >= *start && index <= *end)
        {
            continue;
        }
        for _ in re.find_iter(line) {
            findings.push(String::from("unsafe"));
        }
    }
    findings
}

fn parse_string_literal(text: &str, mut index: usize) -> Option<String> {
    let bytes = text.as_bytes();
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    if index >= bytes.len() {
        return None;
    }
    if bytes[index] == b'r' {
        let mut cursor = index + 1;
        let mut hashes = 0;
        while cursor < bytes.len() && bytes[cursor] == b'#' {
            hashes += 1;
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'"' {
            return None;
        }
        let start = cursor + 1;
        let mut scan = start;
        while scan < bytes.len() {
            if bytes[scan] == b'"' {
                let mut matched = 0;
                let mut after = scan + 1;
                while after < bytes.len() && matched < hashes && bytes[after] == b'#' {
                    matched += 1;
                    after += 1;
                }
                if matched == hashes {
                    return Some(text[start..scan].to_owned());
                }
            }
            scan += 1;
        }
        return None;
    }
    if bytes[index] != b'"' {
        return None;
    }
    let mut out = String::new();
    let mut cursor = index + 1;
    while cursor < bytes.len() {
        let ch = text[cursor..].chars().next()?;
        let next = cursor + ch.len_utf8();
        match ch {
            '"' => return Some(out),
            '\\' => {
                let escaped = text[next..].chars().next()?;
                cursor = next + escaped.len_utf8();
                match escaped {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    '\'' => out.push('\''),
                    '0' => out.push('\0'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
                continue;
            }
            other => out.push(other),
        }
        cursor = next;
    }
    None
}

fn is_remote_script_literal(literal: &str) -> bool {
    const STRONG: &[&str] = &[
        "$HOME",
        "$(",
        "${",
        ">/dev/null",
        " && ",
        " || ",
        "bash -s",
        "bash -c",
        "sh -c",
        "set -e",
        "set -u",
        "#!/",
    ];
    if STRONG.iter().any(|needle| literal.contains(needle)) {
        return true;
    }
    let trimmed = literal.trim_start();
    let first = trimmed
        .split(|ch: char| ch.is_whitespace() || ch == ';' || ch == '|' || ch == '&')
        .next()
        .unwrap_or("");
    const COMMANDS: &[&str] = &[
        "set",
        "mkdir",
        "rm",
        "cp",
        "mv",
        "chmod",
        "chown",
        "cat",
        "echo",
        "printf",
        "if",
        "for",
        "while",
        "cd",
        "ps",
        "defaults",
        "xcrun",
        "timeout",
        "date",
        "ssh",
        "curl",
        "osascript",
        "launchctl",
        "kill",
        "python",
        "python3",
    ];
    COMMANDS.contains(&first)
        || (first == "export" && literal.contains('='))
        || first.starts_with("STAGE_UID=")
        || (first.starts_with("P=") || first.starts_with("g=") || first.starts_with("t="))
        || (first.starts_with("{}/") && literal.contains('\n'))
        || first.starts_with("/usr/")
        || first.starts_with("/bin/")
        || first.starts_with("/sbin/")
}

pub fn match_shell_construction(path: &str, text: &str) -> Vec<String> {
    if !(path.ends_with(".rs")
        || path.ends_with(".py")
        || path.ends_with(".sh")
        || path.ends_with(".swift"))
    {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let Some(shell_re) = static_regex(&RE_SHELL_C, r"(?i)\b(sh|bash|zsh|dash|fish)\s+-([sc])\b")
    else {
        return invalid_regex();
    };
    for caps in shell_re.captures_iter(text) {
        let Some(shell) = caps.get(1) else {
            continue;
        };
        let Some(flag) = caps.get(2) else {
            continue;
        };
        findings.push(format!(
            "{} -{}",
            shell.as_str().to_ascii_lowercase(),
            flag.as_str().to_ascii_lowercase()
        ));
    }
    if let Some(re) = static_regex(&RE_ARG_C, r#"\.arg\s*\(\s*["']-c["']\s*\)"#) {
        for _ in re.find_iter(text) {
            findings.push(String::from(".arg(\"-c\")"));
        }
    }
    if let Some(re) = static_regex(&RE_EVAL, r"\beval\b") {
        for _ in re.find_iter(text) {
            findings.push(String::from("eval"));
        }
    }
    if let Some(re) = static_regex(&RE_OS_SYSTEM, r"\bos\.system\b") {
        for _ in re.find_iter(text) {
            findings.push(String::from("os.system"));
        }
    }
    if let Some(re) = static_regex(&RE_FORMAT, r"format!\s*\(") {
        for matched in re.find_iter(text) {
            let Some(literal) = parse_string_literal(text, matched.end()) else {
                continue;
            };
            if is_remote_script_literal(&literal) {
                findings.push(String::from("format!-remote-script"));
            }
        }
    } else {
        return invalid_regex();
    }
    findings
}

fn is_product_source(path: &str) -> bool {
    path.starts_with("crates/") && path.contains("/src/") && path.ends_with(".rs")
}

pub fn match_hardcoded_product(path: &str, text: &str) -> Vec<String> {
    if !is_product_source(path) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let Some(bundle_re) = static_regex(
        &RE_BUNDLE,
        r"com\.heyimteee\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*",
    ) else {
        return invalid_regex();
    };
    for matched in bundle_re.find_iter(text) {
        findings.push(matched.as_str().to_owned());
    }
    let Some(glance_re) = static_regex(&RE_GLANCE, r"(?i)glance") else {
        return invalid_regex();
    };
    for _ in glance_re.find_iter(text) {
        findings.push(String::from("glance"));
    }
    findings
}

fn parse_link_destination(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('<') {
        let end = rest.find('>')?;
        return Some(rest[..end].to_owned());
    }
    raw.split_whitespace().next().map(str::to_owned)
}

fn fence_marker(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start();
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|ch| *ch == first).count();
    if count >= 3 {
        Some((first, count))
    } else {
        None
    }
}

fn markdown_targets(markdown: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    for line in markdown.lines() {
        if let Some((marker, count)) = fence_marker(line) {
            match fence {
                Some((open, open_count)) if marker == open && count >= open_count => fence = None,
                None => fence = Some((marker, count)),
                _ => {}
            }
            continue;
        }
        if fence.is_some() {
            continue;
        }
        let bytes = line.as_bytes();
        let mut index = 0;
        while index + 1 < bytes.len() {
            if bytes[index] == b']' && bytes[index + 1] == b'(' {
                let start = index + 2;
                let mut scan = start;
                let mut depth = 1i32;
                while scan < bytes.len() {
                    match bytes[scan] {
                        b'\\' => scan += 1,
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    scan += 1;
                }
                if scan < bytes.len() && depth == 0 {
                    if let Some(target) = parse_link_destination(&line[start..scan]) {
                        targets.push(target);
                    }
                    index = scan + 1;
                    continue;
                }
            }
            index += 1;
        }
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some(close) = rest.find("]:") {
                let destination = rest[close + 2..].trim_start();
                if let Some(target) = parse_link_destination(destination) {
                    targets.push(target);
                }
            }
        }
    }
    targets
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &text[index + 1..index + 3];
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn resolve_relative(markdown_path: &str, target: &str) -> Option<String> {
    let (rooted, target) = match target.strip_prefix('/') {
        Some(rest) => (true, rest),
        None => (false, target),
    };
    let mut segments: Vec<String> = if rooted {
        Vec::new()
    } else {
        markdown_path
            .rsplit_once('/')
            .map(|(dir, _)| dir)
            .unwrap_or("")
            .split('/')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    };
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            other => segments.push(other.to_owned()),
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

fn tracked_exists(target: &str, tracked: &BTreeSet<String>) -> bool {
    if tracked.contains(target) {
        return true;
    }
    let prefix = format!("{target}/");
    tracked.iter().any(|path| path.starts_with(&prefix))
}

pub fn match_broken_links(
    markdown_path: &str,
    text: &str,
    tracked: &BTreeSet<String>,
) -> Vec<String> {
    if !markdown_path.ends_with(".md") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for raw in markdown_targets(text) {
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        if raw.starts_with("//")
            || raw.chars().position(|ch| ch == ':').is_some_and(|colon| {
                colon > 0
                    && raw[..colon]
                        .chars()
                        .next()
                        .is_some_and(|ch| ch.is_ascii_alphabetic())
                    && raw[..colon]
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '.' | '-'))
            })
        {
            continue;
        }
        let decoded = percent_decode(&raw);
        let without_suffix = decoded.split(['#', '?']).next().unwrap_or("");
        if without_suffix.is_empty() {
            continue;
        }
        let Some(resolved) = resolve_relative(markdown_path, without_suffix) else {
            findings.push(raw);
            continue;
        };
        if !tracked_exists(&resolved, tracked) {
            findings.push(raw);
        }
    }
    findings
}

pub fn match_workspace_lints(path: &str, text: &str) -> Vec<String> {
    if !(path == "Cargo.toml" || path.ends_with("/Cargo.toml")) {
        return Vec::new();
    }
    let Ok(document) = toml::from_str::<toml::Value>(text) else {
        return vec![String::from("invalid-cargo-toml")];
    };
    if document.get("package").is_none() {
        return Vec::new();
    }
    let inherits = document
        .get("lints")
        .and_then(|lints| lints.get("workspace"))
        .and_then(toml::Value::as_bool)
        == Some(true);
    if inherits {
        Vec::new()
    } else {
        vec![String::from("missing-lints-workspace")]
    }
}

fn rule_email(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_email(&file.text)
}

fn rule_home_path(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_home_path(&file.text)
}

fn rule_users_path(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_users_path(&file.text)
}

fn rule_github_handle(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_github_handle(&file.text)
}

fn rule_ssh_alias(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_ssh_alias(&file.text)
}

fn rule_tailnet(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_tailnet(&file.text)
}

fn rule_private_ip(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_private_ip(&file.text)
}

fn rule_sip_change(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_sip_change(&file.path, &file.text)
}

fn rule_unsafe_code(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_unsafe(&file.path, &file.text)
}

fn rule_shell_construction(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_shell_construction(&file.path, &file.text)
}

fn rule_hardcoded_product(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_hardcoded_product(&file.path, &file.text)
}

fn rule_broken_relative_link(repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_broken_links(&file.path, &file.text, &repo.paths)
}

fn rule_durable_writes(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/")
        || !file.path.contains("/src/")
        || file.path.starts_with("crates/stage-testkit/")
    {
        return Vec::new();
    }
    const PRIMITIVE_ALLOWLIST: &[&str] = &[
        "crates/stage-core/src/durable.rs",
        "crates/stage-core/src/evidence_v2.rs",
        "crates/stage-core/src/evidence.rs",
        "crates/stage-core/src/composite.rs",
        "crates/stage-core/src/events.rs",
        "crates/stage-core/src/profile.rs",
        "crates/stage-core/src/approvals.rs",
        "crates/stage-core/src/registry.rs",
        "crates/stage-core/src/job.rs",
        "crates/stage-core/src/lease.rs",
        "crates/stage-core/src/export.rs",
        "crates/stage-engine/src/journal.rs",
        "crates/stage-engine/src/state.rs",
        "crates/stage-engine/src/locks.rs",
        "crates/stage-engine/src/supervisor.rs",
        "crates/stage-engine/src/workspace.rs",
        "crates/stage-project/src/lock.rs",
        "crates/stage/src/daemon.rs",
        "crates/stage/src/main.rs",
    ];
    if PRIMITIVE_ALLOWLIST.contains(&file.path.as_str()) {
        return Vec::new();
    }
    [
        ("fs::write(", "fs::write"),
        ("std::fs::write(", "std::fs::write"),
        ("fs::rename(", "fs::rename"),
        ("std::fs::rename(", "std::fs::rename"),
        ("File::create(", "File::create"),
    ]
    .iter()
    .filter(|(needle, _)| file.text.contains(needle))
    .map(|(_, label)| String::from(*label))
    .collect()
}

fn rule_simulated_production(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/") || !file.path.contains("/src/") {
        return Vec::new();
    }
    if file.path.starts_with("crates/stage-testkit/") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if file.text.contains("observe_simulated") {
        findings.push(String::from("observe_simulated"));
    }
    if file.path != "crates/stage-core/src/observe.rs"
        && file.text.contains("ObservationSource::Simulated")
    {
        findings.push(String::from("ObservationSource::Simulated"));
    }
    findings
}

fn rule_workspace_lints(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_workspace_lints(&file.path, &file.text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(findings: &[String], token: &str) -> usize {
        findings
            .iter()
            .filter(|item| item.as_str() == token)
            .count()
    }

    #[test]
    fn email_matches_addresses_only() {
        assert_eq!(
            match_email("mail alice@example.com now"),
            vec!["alice@example.com"]
        );
        assert!(match_email("not an email: @scope or user@host").is_empty());
    }

    #[test]
    fn home_path_matches_concrete_names_but_not_templates() {
        assert_eq!(match_home_path("ls /home/alice/dev"), vec!["/home/alice"]);
        for text in [
            "ls /home/{user}/dev",
            "ls /home/<user>/dev",
            "ls /home/$USER/dev",
            "ls ~/dev",
        ] {
            assert!(match_home_path(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn users_path_matches_concrete_names_but_not_shared_or_templates() {
        assert_eq!(
            match_users_path("ls /Users/alice/dev"),
            vec!["/Users/alice"]
        );
        for text in [
            "ls /Users/Shared/glance-lab",
            "ls /Users/{account}/dev",
            "ls /Users/<user>/dev",
            "ls /Users/$USER/dev",
            "ls /Users/Shared",
        ] {
            assert!(match_users_path(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn github_handle_allows_only_the_stage_urls() {
        assert_eq!(match_github_handle("by heyimteee"), vec!["heyimteee"]);
        assert_eq!(
            match_github_handle("https://github.com/heyimteee/other"),
            vec!["heyimteee"]
        );
        assert_eq!(
            match_github_handle("https://github.com/heyimteee/stage2"),
            vec!["heyimteee"]
        );
        assert_eq!(
            match_github_handle("https://notgithub.com/heyimteee/stage"),
            vec!["heyimteee"]
        );
        assert_eq!(
            match_github_handle("bundle com.heyimteee.glance"),
            vec!["heyimteee"]
        );
        for text in [
            "https://github.com/heyimteee/stage",
            "https://github.com/heyimteee/stage/issues/1",
            "https://raw.githubusercontent.com/heyimteee/stage/main/assets/logo.svg",
        ] {
            assert!(match_github_handle(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn ssh_alias_matches_host_alias_word_only() {
        assert_eq!(match_ssh_alias("ssh_host = \"macbook\""), vec!["macbook"]);
        assert_eq!(match_ssh_alias("MacBook"), vec!["macbook"]);
        assert!(match_ssh_alias("macbookpro").is_empty());
    }

    #[test]
    fn tailnet_matches_cgnat_and_ts_dot_net_only() {
        let findings = match_tailnet("100.64.1.2 and host.tail1234.ts.net and 100.127.0.9");
        assert_eq!(count(&findings, "100.64.1.2"), 1);
        assert_eq!(count(&findings, "host.tail1234.ts.net"), 1);
        assert_eq!(count(&findings, "100.127.0.9"), 1);
        for text in [
            "127.0.0.1",
            "192.0.2.1",
            "100.63.1.1",
            "100.128.0.1",
            "myname.ts.network",
        ] {
            assert!(match_tailnet(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn private_ip_matches_non_documentation_addresses_only() {
        for text in [
            "192.168.1.20",
            "8.8.8.8",
            "10.0.0.1",
            "0.0.0.0",
            "2001:4860:4860::8888",
            "fd00::1",
        ] {
            assert_eq!(match_private_ip(text), vec![text], "{text}");
        }
        for text in [
            "127.0.0.1",
            "192.0.2.10",
            "198.51.100.7",
            "203.0.113.9",
            "::1",
            "2001:db8::1",
            "100.64.3.4",
            "version 1.2.3",
            "std::env",
            "a::b",
            "px[:, :, 2::-1]",
        ] {
            assert!(match_private_ip(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn sip_change_allows_deny_patterns_and_parser_locations() {
        assert_eq!(
            match_sip_change(
                "crates/stage-core/src/apply.rs",
                "Command::new(\"csrutil\").arg(\"enable\")"
            ),
            vec!["csrutil"]
        );
        assert!(match_sip_change(
            "crates/stage-core/src/guard.rs",
            r#"(r"\b(...|csrutil|...)\b", "deny")"#
        )
        .is_empty());
        assert!(match_sip_change(
            "crates/stage-core/src/sip.rs",
            "parse the csrutil status output"
        )
        .is_empty());
        assert!(
            match_sip_change("crates/stage-core/src/apply.rs", "let csrutil_status = 1;")
                .is_empty()
        );
    }

    #[test]
    fn unsafe_matches_only_outside_the_cursor_module() {
        assert_eq!(
            match_unsafe(
                "crates/stage-core/src/lib.rs",
                "pub unsafe fn f() { unsafe {} }"
            )
            .len(),
            2
        );
        assert!(match_unsafe(
            "crates/stage-input/src/main.rs",
            "mod cursor {\n    unsafe extern \"C\" { fn f(); }\n    pub fn g() { unsafe { f(); } }\n}\n"
        )
        .is_empty());
        assert_eq!(
            match_unsafe(
                "crates/stage-input/src/main.rs",
                "mod cursor {\n    unsafe extern \"C\" { fn f(); }\n}\nmod other { fn g() { unsafe {} } }\n"
            )
            .len(),
            1
        );
        assert!(match_unsafe("crates/stage-core/src/lib.rs", "#![forbid(unsafe_code)]").is_empty());
        assert!(match_unsafe("docs/SPEC.md", "unsafe").is_empty());
    }

    #[test]
    fn shell_construction_matches_every_forbidden_form() {
        assert_eq!(
            match_shell_construction("a.rs", "let s = \"bash -s\";"),
            vec!["bash -s"]
        );
        assert_eq!(
            match_shell_construction("a.rs", "Command::new(\"sh\").args([\"-c\", cmd])"),
            Vec::<String>::new()
        );
        assert_eq!(
            match_shell_construction("a.rs", "\"sh -c foo\""),
            vec!["sh -c"]
        );
        assert_eq!(
            match_shell_construction("a.rs", "cmd.arg(\"-c\")"),
            vec![".arg(\"-c\")"]
        );
        assert_eq!(
            match_shell_construction("a.py", "os.system(\"rm -rf x\")"),
            vec!["os.system"]
        );
        assert_eq!(
            match_shell_construction("a.sh", "eval \"$cmd\""),
            vec!["eval"]
        );
        assert_eq!(
            match_shell_construction("a.rs", "format!(\"rm -rf {path}\")"),
            vec!["format!-remote-script"]
        );
        assert_eq!(
            match_shell_construction("a.rs", "format!(\"set -e; cd {dir}\\n\")"),
            vec!["format!-remote-script"]
        );
        assert!(match_shell_construction("a.rs", "format!(\"hello {name}\")").is_empty());
        assert!(match_shell_construction("a.rs", "format!(\"{}/jobs\", root)").is_empty());
        assert!(match_shell_construction("a.rs", "format!(\"{}/{}/{}\", a, b, c)").is_empty());
        assert_eq!(
            match_shell_construction("a.rs", "format!(\"{}/sessioninfo\\n\", apps)"),
            vec!["format!-remote-script"]
        );
        assert_eq!(
            match_shell_construction("a.rs", "format!(\"export {key}={val}\\n\")"),
            vec!["format!-remote-script"]
        );
        assert!(match_shell_construction("a.rs", "format!(\"export json: {error}\")").is_empty());
        assert_eq!(
            match_shell_construction("a.rs", "format!(\"ssh {host} {cmd}\")"),
            vec!["format!-remote-script"]
        );
        assert!(match_shell_construction("a.rs", "cmd.arg(\"-x\")").is_empty());
        assert!(match_shell_construction("README.md", "`sh -c`").is_empty());
        assert!(match_shell_construction("a.rs", "bashful").is_empty());
    }

    #[test]
    fn hardcoded_product_matches_only_product_sources() {
        let findings = match_hardcoded_product(
            "crates/stage-core/src/helper.rs",
            "const B: &str = \"com.heyimteee.glance\"; let n = \"Glance\";",
        );
        assert_eq!(count(&findings, "com.heyimteee.glance"), 1);
        assert_eq!(count(&findings, "glance"), 2);
        assert_eq!(
            match_hardcoded_product(
                "crates/stage-helper/src/main.rs",
                "\"com.heyimteee.stage.profile\""
            ),
            vec!["com.heyimteee.stage.profile"]
        );
        assert!(
            match_hardcoded_product("crates/stage-helper/tests/helper_cli.rs", "glance").is_empty()
        );
        assert!(match_hardcoded_product("docs/SPEC.md", "Glance").is_empty());
        assert!(match_hardcoded_product("crates/stage-core/src/lib.rs", "Stage").is_empty());
    }

    #[test]
    fn broken_relative_links_check_tracked_targets_and_skip_external_links() {
        let tracked: BTreeSet<String> = [
            "README.md",
            "docs/exists.md",
            "docs/img/logo.png",
            "docs/sub/a.md",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(
            match_broken_links("docs/page.md", "[x](missing.md)", &tracked),
            vec!["missing.md"]
        );
        assert_eq!(
            match_broken_links("docs/page.md", "![img](../missing.png)", &tracked),
            vec!["../missing.png"]
        );
        assert_eq!(
            match_broken_links("docs/page.md", "[ref]: ./nope.md", &tracked),
            vec!["./nope.md"]
        );
        for text in [
            "[x](https://example.com/x)",
            "[x](#section)",
            "[x](exists.md)",
            "![img](img/logo.png)",
            "[dir](sub/)",
            "[root](../README.md)",
            "```\n[x](missing.md)\n```",
        ] {
            assert!(
                match_broken_links("docs/page.md", text, &tracked).is_empty(),
                "{text}"
            );
        }
        assert!(match_broken_links("not-md.txt", "[x](missing.md)", &tracked).is_empty());
    }

    #[test]
    fn workspace_lints_requires_inheritance_in_package_manifests() {
        assert_eq!(
            match_workspace_lints("crates/foo/Cargo.toml", "[package]\nname = \"foo\"\n"),
            vec!["missing-lints-workspace"]
        );
        assert!(match_workspace_lints(
            "crates/foo/Cargo.toml",
            "[package]\nname = \"foo\"\n\n[lints]\nworkspace = true\n"
        )
        .is_empty());
        assert!(match_workspace_lints("Cargo.toml", "[workspace]\nmembers = []\n").is_empty());
        assert_eq!(
            match_workspace_lints(
                "crates/foo/Cargo.toml",
                "[package]\nname = \"foo\"\n\n[lints]\nworkspace = false\n"
            ),
            vec!["missing-lints-workspace"]
        );
    }

    #[test]
    fn baseline_diff_fails_on_new_and_disappeared_violations() {
        let mut baseline = Findings::new();
        baseline.insert(("a.rs".into(), "token".into()), 2);
        let mut current = baseline.clone();
        assert!(diff_baseline(&current, &baseline).is_empty());
        current.insert(("a.rs".into(), "token".into()), 3);
        let problems = diff_baseline(&current, &baseline);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("NEW violation"));
        current.insert(("a.rs".into(), "token".into()), 1);
        let problems = diff_baseline(&current, &baseline);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("stale baseline entry"));
        let empty = Findings::new();
        let problems = diff_baseline(&empty, &baseline);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("now x0"));
    }

    #[test]
    fn baseline_round_trips_and_rejects_bad_entries() {
        let mut findings = Findings::new();
        findings.insert(("crates/a.rs".into(), "macbook".into()), 2);
        let rendered = render_baseline("ssh-alias", &findings);
        let parsed = parse_baseline("ssh-alias", &rendered).expect("parse baseline");
        assert_eq!(parsed, findings);
        assert!(parse_baseline(
            "x",
            "[[finding]]\npath = \"a\"\npattern = \"b\"\ncount = 0\n"
        )
        .is_err());
        assert!(parse_baseline(
            "x",
            "[[finding]]\npath = \"a\"\npattern = \"b\"\ncount = 1\nextra = 1\n"
        )
        .is_err());
    }
}
