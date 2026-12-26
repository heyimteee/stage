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
        id: "private-dir-creation",
        description: "product src may create directories only through the store private-dir primitive",
        include_policy_crate: false,
        matcher: rule_private_dir_creation,
    },
    Rule {
        id: "simulated-production",
        description: "production crates must not construct simulated observations",
        include_policy_crate: false,
        matcher: rule_simulated_production,
    },
    Rule {
        id: "simulated-backend-claims",
        description: "simulated or fake backends must not construct host/configured/operator observations",
        include_policy_crate: false,
        matcher: rule_simulated_backend_claims,
    },
    Rule {
        id: "lock-file-removal",
        description: "lock files must never be removed outside locks.rs holder-record cleanup",
        include_policy_crate: false,
        matcher: rule_lock_file_removal,
    },
    Rule {
        id: "ignored-results",
        description: "underscore-prefixed bindings must not discard must_use or Result values",
        include_policy_crate: false,
        matcher: rule_ignored_results,
    },
    Rule {
        id: "defaulting-results",
        description: "early-signal ratchet: result fallbacks/defaults must only shrink (unwrap_or_default, unwrap_or(0), .ok()?, .ok().flatten(), .flatten(), if let Ok(..) without else)",
        include_policy_crate: true,
        matcher: rule_defaulting_results,
    },
    Rule {
        id: "durable-best-effort",
        description: "best_effort must not wrap durable journal or store writes",
        include_policy_crate: false,
        matcher: rule_durable_best_effort,
    },
    Rule {
        id: "durable-seam-state",
        description: "production code must not reference fault-injection seam state or expose it from durable.rs",
        include_policy_crate: false,
        matcher: rule_durable_seam_state,
    },
    Rule {
        id: "test-socket-timeouts",
        description: "tests configure socket timeouts only in connect/accept helpers before any request or read",
        include_policy_crate: false,
        matcher: rule_test_socket_timeouts,
    },
    Rule {
        id: "test-sleep-sync",
        description: "tests must not use recv_timeout/recv_deadline waits or yield_now/spin_loop busy-spins as disguised sleeps",
        include_policy_crate: false,
        matcher: rule_test_sleep_sync,
    },
    Rule {
        id: "test-subscription-clock",
        description: "wait_ms/heartbeat_ms JSON literals below 2000 ms are only allowed in tests using the manual-clock harness",
        include_policy_crate: false,
        matcher: rule_test_subscription_clock,
    },
    Rule {
        id: "test-runtime-dir",
        description: "test code sets XDG_RUNTIME_DIR only from the shared short runtime-root helper output",
        include_policy_crate: false,
        matcher: rule_test_runtime_dir,
    },
    Rule {
        id: "redactor-constructor",
        description: "boundary redactors are constructed only by process wiring (config.rs) and the redactor core; no env/fallback constructors elsewhere",
        include_policy_crate: false,
        matcher: rule_redactor_constructor,
    },
    Rule {
        id: "workspace-lints",
        description: "every workspace crate uses [lints] workspace = true",
        include_policy_crate: true,
        matcher: rule_workspace_lints,
    },
    Rule {
        id: "console-session-invocation",
        description: "product src must not invoke osascript/AppleScript/Apple Events or loginwindow logout events",
        include_policy_crate: false,
        matcher: rule_console_session_invocation,
    },
    Rule {
        id: "stage-env-selection",
        description: "product source must not select behavior or paths from STAGE_* environment variables outside the documented allowlist",
        include_policy_crate: false,
        matcher: rule_stage_env_selection,
    },
    Rule {
        id: "production-test-seams",
        description: "product source must not expose pub fn ...for_tests or #[doc(hidden)] trust/verification bypass seams",
        include_policy_crate: false,
        matcher: rule_production_test_seams,
    },
    Rule {
        id: "expect-ratchet",
        description: "lint expectation attributes are ratchet-only and must not grow",
        include_policy_crate: true,
        matcher: rule_expect_ratchet,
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
static RE_WAIT_LITERAL: OnceLock<Option<Regex>> = OnceLock::new();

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

fn module_ranges(text: &str, module: &str) -> Vec<(usize, usize)> {
    let header = format!("mod {module}");
    let mut ranges = Vec::new();
    let mut first_line = None;
    let mut depth = 0i32;
    for (index, line) in text.lines().enumerate() {
        if first_line.is_none() {
            if line.contains(&header) && line.contains('{') {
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
    // The only `unsafe` allowed: one named FFI module in each of these files.
    let allowed = match path {
        "crates/stage-input/src/main.rs" => module_ranges(text, "cursor"),
        "crates/stage-platform/src/process.rs" => module_ranges(text, "pidinfo"),
        _ => Vec::new(),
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

/// A leading command word only counts as shell when it is used like a command: the literal is
/// a bare command, spans lines or chains commands, or its next token is a flag, placeholder,
/// path, variable or quote. Prose such as "set permissions on {path}" is not a script.
fn has_shell_operand(trimmed: &str, first: &str) -> bool {
    let rest = &trimmed[first.len()..];
    if rest.is_empty() || rest.starts_with([';', '|', '&']) || trimmed.contains(['\n', ';']) {
        return true;
    }
    let operand = rest.trim_start();
    operand.is_empty() || operand.starts_with(['-', '{', '/', '$', '"', '\'', '~', '.'])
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
    (COMMANDS.contains(&first) && has_shell_operand(trimmed, first))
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

pub fn match_console_session_invocation(path: &str, text: &str) -> Vec<String> {
    if !is_product_source(path) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let Some(re) = static_regex(
        &RE_CONSOLE_SESSION,
        r#"(?i)\b(osascript|nsapplescript|aevtrlgo)\b|tell\s+application\s+"?loginwindow"?|«event\s+aevtrlgo»"#,
    ) else {
        return invalid_regex();
    };
    for line in text.lines() {
        for matched in re.find_iter(line) {
            let token = matched.as_str().to_ascii_lowercase();
            if token.contains("osascript") {
                findings.push(String::from("osascript"));
            } else if token.contains("nsapplescript") {
                findings.push(String::from("nsapplescript"));
            } else {
                findings.push(String::from("loginwindow-logout-event"));
            }
        }
    }
    findings
}

static RE_CONSOLE_SESSION: OnceLock<Option<Regex>> = OnceLock::new();

fn rule_console_session_invocation(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_console_session_invocation(&file.path, &file.text)
}

/// Documented environment selectors retained for CLI compatibility; executable paths, helper
/// binaries, credentials, lifecycle flags and installer layout come from validated config/CLI.
pub const STAGE_ENV_ALLOWLIST: &[&str] = &[
    "STAGE_CONFIG",
    "STAGE_FILE",
    "STAGE_MODE",
    "STAGE_MODES",
    "STAGE_PROFILE",
    "STAGE_HOME",
    "STAGE_SOCKET",
    "STAGE_INPUT_HOST",
    "STAGE_INPUT_SCALE",
    "STAGE_INPUT_POINTS_WIDE",
    "STAGE_INPUT_DEBUG",
];

/// Client inputs of the driver contract (§2.3), allowed only in the CLI entry point.
pub const STAGE_ENV_PATH_SCOPED: &[(&str, &str)] = &[
    ("STAGE_DRIVER_SOCK", "crates/stage-driver/src/main.rs"),
    ("STAGE_DRIVER_TOKEN_FILE", "crates/stage-driver/src/main.rs"),
];

static RE_STAGE_ENV_DIRECT: OnceLock<Option<Regex>> = OnceLock::new();
static RE_STAGE_ENV_WRAPPER: OnceLock<Option<Regex>> = OnceLock::new();

pub fn match_stage_env_selection(path: &str, text: &str) -> Vec<String> {
    if !is_product_source(path) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let Some(direct) = static_regex(
        &RE_STAGE_ENV_DIRECT,
        r#"(?:(?:std::)?env::var(?:_os)?)\s*\(\s*"((?:STAGE_)[A-Z0-9_]+)""#,
    ) else {
        return invalid_regex();
    };
    let Some(wrapper) = static_regex(
        &RE_STAGE_ENV_WRAPPER,
        r#"(?:non_empty_env|env_path)\s*\(\s*"(STAGE_[A-Z0-9_]+)""#,
    ) else {
        return invalid_regex();
    };
    for regex in [direct, wrapper] {
        for caps in regex.captures_iter(text) {
            let Some(name) = caps.get(1) else { continue };
            let name = name.as_str();
            let scoped = STAGE_ENV_PATH_SCOPED
                .iter()
                .any(|(scoped_name, scoped_path)| *scoped_name == name && *scoped_path == path);
            if !STAGE_ENV_ALLOWLIST.contains(&name) && !scoped {
                findings.push(name.to_owned());
            }
        }
    }
    findings
}

fn rule_stage_env_selection(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_stage_env_selection(&file.path, &file.text)
}

const DURABLE_PRIMITIVES_DOC_HIDDEN_ALLOWLIST: &[&str] = &[
    "crates/stage-core/src/evidence_v2.rs",
    "crates/stage-engine/src/journal.rs",
    "crates/stage-engine/src/locks.rs",
    "crates/stage-engine/src/state.rs",
    "crates/stage-engine/src/supervisor.rs",
    "crates/stage-platform/src/store.rs",
    "crates/stage-platform/src/unix.rs",
];

fn cfg_meta_is_test_only(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::NameValue(name_value) => {
            if !name_value.path.is_ident("feature") {
                return false;
            }
            matches!(&name_value.value, syn::Expr::Lit(expr) if matches!(&expr.lit, syn::Lit::Str(value) if value.value() == "test-seams"))
        }
        syn::Meta::List(list) => {
            if !list.path.is_ident("all") {
                return false;
            }
            let Ok(nested) = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            ) else {
                return false;
            };
            nested.iter().any(cfg_meta_is_test_only)
        }
    }
}

fn cfg_exempts_test_seam(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let syn::Meta::List(list) = &attr.meta else {
            return false;
        };
        let Ok(meta) = list.parse_args::<syn::Meta>() else {
            return false;
        };
        cfg_meta_is_test_only(&meta)
    })
}

fn is_security_surface_path(path: &str) -> bool {
    path.starts_with("crates/stage-install/")
        || path.starts_with("crates/stage-helper/")
        || (path.starts_with("crates/stage-macos/src/")
            && path.split('/').any(|segment| {
                matches!(segment, "helper.rs" | "console.rs" | "helper" | "console")
            }))
}

fn has_doc_hidden(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("doc") {
            return false;
        }
        match &attr.meta {
            syn::Meta::List(list) => list.tokens.to_string().contains("hidden"),
            syn::Meta::NameValue(_) | syn::Meta::Path(_) => false,
        }
    })
}

fn is_public(visibility: &syn::Visibility) -> bool {
    matches!(visibility, syn::Visibility::Public(_))
}

fn security_expectation_override_name(path: &str, name: &str, is_field: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    if is_security_surface_path(path)
        && ["uid", "trust", "verify", "insecure", "seam"]
            .iter()
            .any(|token| lower.contains(token))
    {
        return true;
    }
    if lower.contains("expected_") && lower.contains("uid") {
        return true;
    }
    if lower.contains("skip_verify") || lower.starts_with("allow_insecure") {
        return true;
    }
    if lower.ends_with("_for_tests") || lower.contains("_for_tests_") {
        return true;
    }
    if !lower.contains("trust") {
        return false;
    }
    if is_field {
        return true;
    }
    lower.starts_with("with_")
        || lower.starts_with("set_")
        || lower.starts_with("allow_")
        || lower.starts_with("skip_")
        || lower.starts_with("override_")
        || lower.starts_with("trusted_")
        || lower.starts_with("add_")
        || lower.starts_with("enable_")
        || lower.starts_with("disable_")
        || lower.starts_with("unchecked_")
        || lower.starts_with("unsafe_")
        || lower.contains("override")
        || lower.contains("bypass")
        || lower.contains("insecure")
        || lower.contains("seam")
}

fn scoped_item(scope: &str, name: &str) -> String {
    if scope.is_empty() {
        name.to_owned()
    } else {
        format!("{scope}::{name}")
    }
}

fn field_item(container: &str, name: &str) -> String {
    if container.is_empty() {
        name.to_owned()
    } else {
        format!("{container}.{name}")
    }
}

fn type_label(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_else(|| String::from("impl")),
        _ => String::from("impl"),
    }
}

struct ProductionTestSeamScanner<'a> {
    path: &'a str,
    findings: Vec<String>,
}

impl<'a> ProductionTestSeamScanner<'a> {
    fn push(&mut self, pattern: &str, item: &str) {
        if item.is_empty() {
            self.findings.push(String::from(pattern));
        } else {
            self.findings.push(format!("{pattern}:{item}"));
        }
    }

    fn check_doc_hidden_pub_item(
        &mut self,
        attrs: &[syn::Attribute],
        public: bool,
        allow_durable_const: bool,
        item: &str,
    ) {
        if !public || !has_doc_hidden(attrs) || allow_durable_const {
            return;
        }
        self.push("doc-hidden-pub-item", item);
    }

    fn check_public_fn(
        &mut self,
        attrs: &[syn::Attribute],
        public: bool,
        name: &str,
        exempt: bool,
        scope: &str,
    ) {
        if exempt || !public {
            return;
        }
        let item = scoped_item(scope, name);
        self.check_doc_hidden_pub_item(attrs, true, false, &item);
        if security_expectation_override_name(self.path, name, false) {
            self.push("public-security-expectation-override", &item);
        }
    }

    fn check_fields(&mut self, fields: &syn::Fields, inherited_exempt: bool, container: &str) {
        if let syn::Fields::Named(named) = fields {
            self.check_named_fields(named, inherited_exempt, container);
        }
    }

    fn check_named_fields(
        &mut self,
        named: &syn::FieldsNamed,
        inherited_exempt: bool,
        container: &str,
    ) {
        for field in &named.named {
            if inherited_exempt || cfg_exempts_test_seam(&field.attrs) {
                continue;
            }
            if !is_public(&field.vis) {
                continue;
            }
            let Some(ident) = &field.ident else {
                continue;
            };
            let name = ident.to_string();
            if security_expectation_override_name(self.path, &name, true) {
                self.push(
                    "public-security-expectation-override",
                    &field_item(container, &name),
                );
            }
        }
    }

    fn visit_items(&mut self, items: &[syn::Item], inherited_exempt: bool, scope: &str) {
        for item in items {
            match item {
                syn::Item::Mod(module) => {
                    let exempt = inherited_exempt || cfg_exempts_test_seam(&module.attrs);
                    let name = module.ident.to_string();
                    let item_name = scoped_item(scope, &name);
                    self.check_doc_hidden_pub_item(
                        &module.attrs,
                        is_public(&module.vis),
                        false,
                        &item_name,
                    );
                    if let Some((_, items)) = &module.content {
                        self.visit_items(items, exempt, &item_name);
                    }
                }
                syn::Item::Fn(function) => {
                    let exempt = inherited_exempt || cfg_exempts_test_seam(&function.attrs);
                    self.check_public_fn(
                        &function.attrs,
                        is_public(&function.vis),
                        &function.sig.ident.to_string(),
                        exempt,
                        scope,
                    );
                }
                syn::Item::Const(item) => {
                    let exempt = inherited_exempt || cfg_exempts_test_seam(&item.attrs);
                    if exempt || !is_public(&item.vis) {
                        continue;
                    }
                    let name = item.ident.to_string();
                    let item_name = scoped_item(scope, &name);
                    let allow_const = name == "DURABLE_PRIMITIVES"
                        && DURABLE_PRIMITIVES_DOC_HIDDEN_ALLOWLIST.contains(&self.path);
                    self.check_doc_hidden_pub_item(&item.attrs, true, allow_const, &item_name);
                }
                syn::Item::Struct(item) => {
                    let exempt = inherited_exempt || cfg_exempts_test_seam(&item.attrs);
                    let name = item.ident.to_string();
                    let item_name = scoped_item(scope, &name);
                    if !exempt {
                        self.check_doc_hidden_pub_item(
                            &item.attrs,
                            is_public(&item.vis),
                            false,
                            &item_name,
                        );
                    }
                    self.check_fields(&item.fields, exempt, &item_name);
                }
                syn::Item::Enum(item) => {
                    let exempt = inherited_exempt || cfg_exempts_test_seam(&item.attrs);
                    let name = item.ident.to_string();
                    let item_name = scoped_item(scope, &name);
                    if !exempt {
                        self.check_doc_hidden_pub_item(
                            &item.attrs,
                            is_public(&item.vis),
                            false,
                            &item_name,
                        );
                    }
                    for variant in &item.variants {
                        if inherited_exempt || cfg_exempts_test_seam(&variant.attrs) {
                            continue;
                        }
                        let variant_name = variant.ident.to_string();
                        let container = format!("{item_name}::{variant_name}");
                        self.check_fields(&variant.fields, exempt, &container);
                    }
                }
                syn::Item::Union(item) => {
                    let exempt = inherited_exempt || cfg_exempts_test_seam(&item.attrs);
                    let name = item.ident.to_string();
                    let item_name = scoped_item(scope, &name);
                    if !exempt {
                        self.check_doc_hidden_pub_item(
                            &item.attrs,
                            is_public(&item.vis),
                            false,
                            &item_name,
                        );
                    }
                    self.check_named_fields(&item.fields, exempt, &item_name);
                }
                syn::Item::Type(item) => {
                    let exempt = inherited_exempt || cfg_exempts_test_seam(&item.attrs);
                    if !exempt {
                        let name = item.ident.to_string();
                        self.check_doc_hidden_pub_item(
                            &item.attrs,
                            is_public(&item.vis),
                            false,
                            &scoped_item(scope, &name),
                        );
                    }
                }
                syn::Item::Trait(item) => {
                    let exempt = inherited_exempt || cfg_exempts_test_seam(&item.attrs);
                    let name = item.ident.to_string();
                    let item_name = scoped_item(scope, &name);
                    if !exempt {
                        self.check_doc_hidden_pub_item(
                            &item.attrs,
                            is_public(&item.vis),
                            false,
                            &item_name,
                        );
                    }
                    for trait_item in &item.items {
                        match trait_item {
                            syn::TraitItem::Fn(function) => {
                                let fn_exempt = exempt || cfg_exempts_test_seam(&function.attrs);
                                self.check_public_fn(
                                    &function.attrs,
                                    true,
                                    &function.sig.ident.to_string(),
                                    fn_exempt,
                                    &item_name,
                                );
                            }
                            syn::TraitItem::Const(item) => {
                                if exempt || cfg_exempts_test_seam(&item.attrs) {
                                    continue;
                                }
                                let const_name = item.ident.to_string();
                                self.check_doc_hidden_pub_item(
                                    &item.attrs,
                                    true,
                                    false,
                                    &scoped_item(&item_name, &const_name),
                                );
                            }
                            syn::TraitItem::Type(item) => {
                                if exempt || cfg_exempts_test_seam(&item.attrs) {
                                    continue;
                                }
                                let type_name = item.ident.to_string();
                                self.check_doc_hidden_pub_item(
                                    &item.attrs,
                                    true,
                                    false,
                                    &scoped_item(&item_name, &type_name),
                                );
                            }
                            _ => {}
                        }
                    }
                }
                syn::Item::Impl(impl_block) => {
                    let exempt = inherited_exempt || cfg_exempts_test_seam(&impl_block.attrs);
                    let impl_scope = {
                        let base = type_label(&impl_block.self_ty);
                        scoped_item(scope, &base)
                    };
                    for impl_item in &impl_block.items {
                        match impl_item {
                            syn::ImplItem::Fn(function) => {
                                let fn_exempt = exempt || cfg_exempts_test_seam(&function.attrs);
                                self.check_public_fn(
                                    &function.attrs,
                                    is_public(&function.vis),
                                    &function.sig.ident.to_string(),
                                    fn_exempt,
                                    &impl_scope,
                                );
                            }
                            syn::ImplItem::Const(item) => {
                                if exempt || cfg_exempts_test_seam(&item.attrs) {
                                    continue;
                                }
                                let const_name = item.ident.to_string();
                                self.check_doc_hidden_pub_item(
                                    &item.attrs,
                                    is_public(&item.vis),
                                    false,
                                    &scoped_item(&impl_scope, &const_name),
                                );
                            }
                            syn::ImplItem::Type(item) => {
                                if exempt || cfg_exempts_test_seam(&item.attrs) {
                                    continue;
                                }
                                let type_name = item.ident.to_string();
                                self.check_doc_hidden_pub_item(
                                    &item.attrs,
                                    is_public(&item.vis),
                                    false,
                                    &scoped_item(&impl_scope, &type_name),
                                );
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn match_production_test_seams(path: &str, text: &str) -> Vec<String> {
    if !is_product_source(path) {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(text) else {
        return vec![String::from("parse-error")];
    };
    let mut scanner = ProductionTestSeamScanner {
        path,
        findings: Vec::new(),
    };
    scanner.visit_items(&parsed.items, false, "");
    scanner.findings
}

fn rule_production_test_seams(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_production_test_seams(&file.path, &file.text)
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
        || file.path.starts_with("crates/stage-test-support/")
    {
        return Vec::new();
    }
    let parsed = match syn::parse_file(&file.text) {
        Ok(parsed) => parsed,
        Err(_) => return vec![String::from("parse-error")],
    };
    let mut scope = AliasScope::default();
    for item in &parsed.items {
        if let syn::Item::Use(item_use) = item {
            scope.record_use_tree(&item_use.tree);
        }
    }
    let primitives = declared_durable_primitives(&parsed);
    let mut visitor = DurableWriteVisitor {
        scopes: vec![scope],
        file_path: file.path.clone(),
        primitives,
        function: Vec::new(),
        open_options_vars: BTreeSet::new(),
        file_vars: BTreeSet::new(),
        findings: BTreeSet::new(),
    };
    syn::visit::visit_file(&mut visitor, &parsed);
    visitor.findings.into_iter().collect()
}

fn collect_use_globs(prefix: &str, tree: &syn::UseTree, out: &mut BTreeSet<String>) {
    match tree {
        syn::UseTree::Path(path) => {
            let next = if prefix.is_empty() {
                path.ident.to_string()
            } else {
                format!("{prefix}::{}", path.ident)
            };
            collect_use_globs(&next, &path.tree, out);
        }
        syn::UseTree::Glob(_) => {
            out.insert(prefix.to_owned());
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                collect_use_globs(prefix, item, out);
            }
        }
        _ => {}
    }
}

fn collect_use_aliases(prefix: &str, tree: &syn::UseTree, out: &mut BTreeMap<String, String>) {
    match tree {
        syn::UseTree::Path(path) => {
            let ident = path.ident.to_string();
            let next = if prefix.is_empty() {
                ident
            } else {
                format!("{prefix}::{ident}")
            };
            collect_use_aliases(&next, &path.tree, out);
        }
        syn::UseTree::Name(name) => {
            let ident = name.ident.to_string();
            let full = if prefix.is_empty() {
                ident.clone()
            } else {
                format!("{prefix}::{ident}")
            };
            out.insert(ident, full);
        }
        syn::UseTree::Rename(rename) => {
            let ident = rename.ident.to_string();
            let alias = rename.rename.to_string();
            let full = if prefix.is_empty() {
                ident.clone()
            } else {
                format!("{prefix}::{ident}")
            };
            out.insert(alias, full);
        }
        syn::UseTree::Glob(_) => {}
        syn::UseTree::Group(group) => {
            for item in &group.items {
                collect_use_aliases(prefix, item, out);
            }
        }
    }
}

#[derive(Default, Clone)]
struct AliasScope {
    aliases: BTreeMap<String, String>,
    glob_imports: BTreeSet<String>,
}

impl AliasScope {
    fn record_use_tree(&mut self, tree: &syn::UseTree) {
        collect_use_aliases("", tree, &mut self.aliases);
        collect_use_globs("", tree, &mut self.glob_imports);
    }
}

/// Resolve a path through lexical `use` aliases (outer-to-inner scopes) and the glob imports
/// understood by the policy rules. Shared by durable-writes and private-dir-creation.
fn resolve_scoped_path(scopes: &[AliasScope], path: &syn::Path) -> Vec<String> {
    let mut parts: Vec<String> = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    for _ in 0..8 {
        let Some(first) = parts.first().cloned() else {
            break;
        };
        let Some(full) = scopes
            .iter()
            .rev()
            .find_map(|scope| scope.aliases.get(&first))
        else {
            break;
        };
        let mut next: Vec<String> = full.split("::").map(str::to_owned).collect();
        next.extend(parts.iter().skip(1).cloned());
        if next == parts {
            break;
        }
        parts = next;
    }
    let Some(first) = parts.first().cloned() else {
        return parts;
    };
    if parts.len() == 1 {
        if let Some(prefix) = scopes
            .iter()
            .rev()
            .flat_map(|scope| {
                scope.glob_imports.iter().filter(|prefix| {
                    matches!(
                        prefix.as_str(),
                        "std::fs"
                            | "std::fs::File"
                            | "std::fs::OpenOptions"
                            | "tokio::fs"
                            | "std::io"
                    )
                })
            })
            .next()
        {
            return format!("{prefix}::{first}")
                .split("::")
                .map(str::to_owned)
                .collect();
        }
    } else if scopes
        .iter()
        .rev()
        .any(|scope| scope.glob_imports.contains("std::fs"))
        && matches!(
            first.as_str(),
            "File"
                | "OpenOptions"
                | "write"
                | "create"
                | "rename"
                | "remove_file"
                | "remove_dir"
                | "remove_dir_all"
                | "copy"
                | "hard_link"
                | "symlink"
                | "set_permissions"
                | "create_dir"
                | "create_dir_all"
        )
    {
        let rest = parts.join("::");
        parts = format!("std::fs::{rest}")
            .split("::")
            .map(str::to_owned)
            .collect();
    } else if scopes
        .iter()
        .rev()
        .any(|scope| scope.glob_imports.contains("std::io"))
        && first == "Write"
    {
        let rest = parts.join("::");
        parts = format!("std::io::{rest}")
            .split("::")
            .map(str::to_owned)
            .collect();
    }
    parts
}

pub fn durable_primitives(repo: &Repo) -> BTreeSet<(String, String)> {
    let mut primitives = BTreeSet::new();
    for file in &repo.files {
        if !file.path.contains("/src/") || !file.path.starts_with("crates/") {
            continue;
        }
        if !file.text.contains("DURABLE_PRIMITIVES") {
            continue;
        }
        let Ok(parsed) = syn::parse_file(&file.text) else {
            continue;
        };
        for function in declared_durable_primitives(&parsed) {
            primitives.insert((file.path.clone(), function));
        }
    }
    primitives
}

pub fn declared_durable_primitives(parsed: &syn::File) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for item in &parsed.items {
        let syn::Item::Const(item) = item else {
            continue;
        };
        if item.ident != "DURABLE_PRIMITIVES" {
            continue;
        }
        let mut expr = item.expr.as_ref();
        loop {
            expr = match expr {
                syn::Expr::Reference(reference) => reference.expr.as_ref(),
                syn::Expr::Group(group) => group.expr.as_ref(),
                syn::Expr::Paren(paren) => paren.expr.as_ref(),
                other => other,
            };
            if matches!(expr, syn::Expr::Array(_)) {
                break;
            }
            if matches!(
                expr,
                syn::Expr::Reference(_) | syn::Expr::Group(_) | syn::Expr::Paren(_)
            ) {
                continue;
            }
            break;
        }
        let syn::Expr::Array(array) = expr else {
            continue;
        };
        for element in &array.elems {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) = element
            {
                names.insert(text.value());
            }
        }
    }
    names
}

pub fn durable_primitive_functions(parsed: &syn::File) -> BTreeSet<String> {
    struct ObserveCall {
        found: bool,
    }
    impl<'ast> syn::visit::Visit<'ast> for ObserveCall {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = node.func.as_ref() {
                let segments: Vec<String> = path
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect();
                if segments.len() >= 2
                    && segments[segments.len() - 2] == "durable"
                    && segments[segments.len() - 1] == "observe"
                {
                    self.found = true;
                }
            }
            syn::visit::visit_expr_call(self, node);
        }
    }
    struct Finder {
        functions: BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder {
        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            let mut visitor = ObserveCall { found: false };
            syn::visit::Visit::visit_block(&mut visitor, &node.block);
            if visitor.found {
                self.functions.insert(node.sig.ident.to_string());
            }
            syn::visit::visit_item_fn(self, node);
        }
        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            let mut visitor = ObserveCall { found: false };
            syn::visit::Visit::visit_block(&mut visitor, &node.block);
            if visitor.found {
                self.functions.insert(node.sig.ident.to_string());
            }
            syn::visit::visit_impl_item_fn(self, node);
        }
    }
    let mut finder = Finder {
        functions: BTreeSet::new(),
    };
    syn::visit::Visit::visit_file(&mut finder, parsed);
    finder.functions
}

struct DurableWriteVisitor {
    scopes: Vec<AliasScope>,
    file_path: String,
    primitives: BTreeSet<String>,
    function: Vec<String>,
    open_options_vars: BTreeSet<String>,
    file_vars: BTreeSet<String>,
    findings: BTreeSet<String>,
}

impl DurableWriteVisitor {
    fn resolve(&self, path: &syn::Path) -> String {
        resolve_scoped_path(&self.scopes, path).join("::")
    }

    fn record(&mut self, pattern: &str) {
        let function = self.function.last().map(String::as_str).unwrap_or("");
        if self.primitives.contains(function) {
            return;
        }
        self.findings.insert(pattern.to_owned());
    }

    fn expr_is_open_options_builder(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Path(path) => path
                .path
                .get_ident()
                .map(|ident| self.open_options_vars.contains(&ident.to_string()))
                .unwrap_or(false),
            syn::Expr::Call(call) => match call.func.as_ref() {
                syn::Expr::Path(path) => {
                    let resolved = self.resolve(&path.path);
                    resolved.ends_with("OpenOptions::new") || resolved.ends_with("File::options")
                }
                _ => false,
            },
            syn::Expr::MethodCall(method) => {
                let name = method.method.to_string();
                matches!(
                    name.as_str(),
                    "read"
                        | "write"
                        | "append"
                        | "truncate"
                        | "create"
                        | "create_new"
                        | "mode"
                        | "custom_flags"
                ) && self.expr_is_open_options_builder(&method.receiver)
            }
            syn::Expr::Reference(reference) => self.expr_is_open_options_builder(&reference.expr),
            syn::Expr::Try(try_expr) => self.expr_is_open_options_builder(&try_expr.expr),
            syn::Expr::Group(group) => self.expr_is_open_options_builder(&group.expr),
            syn::Expr::Paren(paren) => self.expr_is_open_options_builder(&paren.expr),
            _ => false,
        }
    }

    fn expr_is_file_value(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Path(path) => path
                .path
                .get_ident()
                .map(|ident| self.file_vars.contains(&ident.to_string()))
                .unwrap_or(false),
            syn::Expr::Call(call) => match call.func.as_ref() {
                syn::Expr::Path(path) => {
                    let resolved = self.resolve(&path.path);
                    resolved.ends_with("File::open")
                        || resolved.ends_with("File::create")
                        || resolved.ends_with("File::options")
                }
                _ => false,
            },
            syn::Expr::MethodCall(method) => {
                let name = method.method.to_string();
                match name.as_str() {
                    "open" => self.expr_is_open_options_builder(&method.receiver),
                    "unwrap" | "expect" | "try_clone" => self.expr_is_file_value(&method.receiver),
                    _ => false,
                }
            }
            syn::Expr::Match(match_expr) => {
                self.expr_is_file_value(&match_expr.expr)
                    || match_expr
                        .arms
                        .iter()
                        .any(|arm| self.expr_is_file_value(&arm.body))
            }
            syn::Expr::Block(block) => block
                .block
                .stmts
                .last()
                .map(|statement| match statement {
                    syn::Stmt::Expr(expr, _) => self.expr_is_file_value(expr),
                    _ => false,
                })
                .unwrap_or(false),
            syn::Expr::Try(try_expr) => self.expr_is_file_value(&try_expr.expr),
            syn::Expr::Reference(reference) => self.expr_is_file_value(&reference.expr),
            syn::Expr::Unary(unary) => self.expr_is_file_value(&unary.expr),
            syn::Expr::Group(group) => self.expr_is_file_value(&group.expr),
            syn::Expr::Paren(paren) => self.expr_is_file_value(&paren.expr),
            _ => false,
        }
    }

    fn expr_is_file_derived(&self, expr: &syn::Expr) -> bool {
        self.expr_is_file_value(expr) || self.expr_is_open_options_builder(expr)
    }

    fn type_is_file_or_open_options(&self, ty: &syn::Type) -> (bool, bool) {
        match ty {
            syn::Type::Reference(reference) => self.type_is_file_or_open_options(&reference.elem),
            syn::Type::Group(group) => self.type_is_file_or_open_options(&group.elem),
            syn::Type::Paren(paren) => self.type_is_file_or_open_options(&paren.elem),
            syn::Type::Path(path) => {
                let resolved = self.resolve(&path.path);
                let is_file = resolved == "File" || resolved.ends_with("::File");
                let is_open_options =
                    resolved == "OpenOptions" || resolved.ends_with("::OpenOptions");
                (is_file, is_open_options)
            }
            _ => (false, false),
        }
    }

    fn register_typed_pattern(&mut self, pat: &syn::Pat, ty: &syn::Type) {
        let (is_file, is_open_options) = self.type_is_file_or_open_options(ty);
        let name = match pat {
            syn::Pat::Ident(ident) => Some(ident.ident.to_string()),
            syn::Pat::Type(typed) => match typed.pat.as_ref() {
                syn::Pat::Ident(ident) => Some(ident.ident.to_string()),
                _ => None,
            },
            _ => None,
        };
        if let Some(name) = name {
            if is_file {
                self.file_vars.insert(name);
            } else if is_open_options {
                self.open_options_vars.insert(name);
            }
        }
    }

    fn register_local_binding(&mut self, pat: &syn::Pat, init: Option<&syn::Expr>) {
        if let syn::Pat::Type(typed) = pat {
            self.register_typed_pattern(&typed.pat, &typed.ty);
        }
        let name = match pat {
            syn::Pat::Ident(ident) => Some(ident.ident.to_string()),
            syn::Pat::Type(typed) => match typed.pat.as_ref() {
                syn::Pat::Ident(ident) => Some(ident.ident.to_string()),
                _ => None,
            },
            _ => None,
        };
        let Some(name) = name else { return };
        let Some(init) = init else { return };
        if self.expr_is_open_options_builder(init) {
            self.open_options_vars.insert(name.clone());
        }
        if self.expr_is_file_value(init) {
            self.file_vars.insert(name);
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for DurableWriteVisitor {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.record_use_tree(&node.tree);
        }
        syn::visit::visit_item_use(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.function.push(node.sig.ident.to_string());
        self.open_options_vars.clear();
        self.file_vars.clear();
        for input in &node.sig.inputs {
            if let syn::FnArg::Typed(pat_type) = input {
                self.register_typed_pattern(&pat_type.pat, &pat_type.ty);
            }
        }
        syn::visit::visit_item_fn(self, node);
        self.function.pop();
        self.open_options_vars.clear();
        self.file_vars.clear();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.function.push(node.sig.ident.to_string());
        self.open_options_vars.clear();
        self.file_vars.clear();
        for input in &node.sig.inputs {
            if let syn::FnArg::Typed(pat_type) = input {
                self.register_typed_pattern(&pat_type.pat, &pat_type.ty);
            }
        }
        syn::visit::visit_impl_item_fn(self, node);
        self.function.pop();
        self.open_options_vars.clear();
        self.file_vars.clear();
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        let init = node.init.as_ref().map(|init| init.expr.as_ref());
        self.register_local_binding(&node.pat, init);
        syn::visit::visit_local(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = node.func.as_ref() {
            let resolved = self.resolve(&path.path);
            let last = resolved.rsplit("::").next().unwrap_or("");
            if (resolved.starts_with("std::fs::") || resolved.starts_with("fs::"))
                && matches!(
                    last,
                    "write"
                        | "create"
                        | "rename"
                        | "remove_file"
                        | "remove_dir"
                        | "remove_dir_all"
                        | "copy"
                        | "hard_link"
                        | "symlink"
                        | "set_permissions"
                        | "create_dir"
                        | "create_dir_all"
                )
            {
                self.record(&format!("std::fs::{last}"));
            }
            if resolved.starts_with("tokio::fs::")
                && matches!(
                    last,
                    "write"
                        | "create"
                        | "rename"
                        | "remove_file"
                        | "remove_dir"
                        | "remove_dir_all"
                        | "copy"
                        | "hard_link"
                        | "symlink"
                        | "set_permissions"
                        | "create_dir"
                        | "create_dir_all"
                )
            {
                self.record(&format!("tokio::fs::{last}"));
            }
            if resolved.ends_with("File::create") {
                self.record("File::create");
            }
            if resolved.ends_with("File::options") {
                self.record("File::options");
            }
            if matches!(last, "write" | "write_all" | "write_fmt")
                && resolved.ends_with(&format!("Write::{last}"))
                && node
                    .args
                    .first()
                    .is_some_and(|arg| self.expr_is_file_derived(arg))
            {
                self.record(&format!("std::io::Write::{last}"));
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        let receiver_is_open_options = self.expr_is_open_options_builder(&node.receiver);
        let receiver_is_file = self.expr_is_file_value(&node.receiver);
        if matches!(method.as_str(), "write" | "write_all" | "set_len") && receiver_is_file {
            self.record(&format!("File::{method}"));
        }
        if matches!(
            method.as_str(),
            "write" | "append" | "create" | "create_new" | "truncate"
        ) && receiver_is_open_options
        {
            self.record(&format!("OpenOptions::{method}"));
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = node
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_default();
        let durable_module = self.file_path.starts_with("crates/stage-engine/src/")
            || self.file_path == "crates/stage-core/src/evidence_v2.rs";
        if matches!(name.as_str(), "write" | "writeln") {
            let parsed = syn::parse::Parser::parse2(
                syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated,
                node.tokens.clone(),
            );
            match parsed {
                Ok(expressions) => {
                    if expressions
                        .first()
                        .is_some_and(|first| self.expr_is_file_derived(first))
                    {
                        self.record(if name == "write" {
                            "write!"
                        } else {
                            "writeln!"
                        });
                    }
                }
                Err(_) => {
                    if durable_module {
                        self.record("macro-unparsed");
                    }
                }
            }
            syn::visit::visit_macro(self, node);
            return;
        }
        let known = matches!(
            name.as_str(),
            "json"
                | "format"
                | "vec"
                | "matches"
                | "println"
                | "eprintln"
                | "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "cfg"
                | "include_str"
                | "concat"
                | "stringify"
                | "env"
                | "option_env"
                | "panic"
                | "unreachable"
                | "todo"
                | "unimplemented"
        );
        if !known && durable_module {
            self.record("macro-unparsed");
        }
        syn::visit::visit_macro(self, node);
    }
}

fn rule_simulated_backend_claims(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/") || !file.path.contains("/src/") {
        return Vec::new();
    }
    let lower = file.path.to_ascii_lowercase();
    if !file.path.starts_with("crates/stage-testkit/") && !lower.contains("fake") {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    const PROHIBITED: &[&str] = &[
        "ObservationSource::HostProbe",
        "ObservationSource::HostConfig",
        "ObservationSource::Operator",
        "ObservationPolicy::Real",
        "REAL_OBSERVATION_SOURCES",
    ];
    fn matched(joined: &str) -> Option<&'static str> {
        PROHIBITED
            .iter()
            .find(|needle| joined.ends_with(**needle))
            .copied()
    }
    let mut aliases = BTreeMap::new();
    let mut globs = BTreeSet::new();
    let mut findings = BTreeSet::new();
    for item in &parsed.items {
        if let syn::Item::Use(item_use) = item {
            let mut item_aliases = BTreeMap::new();
            collect_use_aliases("", &item_use.tree, &mut item_aliases);
            for full in item_aliases.values() {
                if let Some(token) = matched(full) {
                    findings.insert(token.to_owned());
                }
            }
            aliases.extend(item_aliases);
            collect_use_globs("", &item_use.tree, &mut globs);
        }
    }
    struct Finder<'a> {
        aliases: &'a BTreeMap<String, String>,
        globs: &'a BTreeSet<String>,
        findings: &'a mut BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder<'_> {
        fn visit_path(&mut self, node: &'ast syn::Path) {
            let segments: Vec<String> = node
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            if !segments.is_empty() {
                let mut candidates = Vec::new();
                let joined = segments.join("::");
                if let Some(full) = self.aliases.get(&segments[0]) {
                    let rest = segments[1..].join("::");
                    if rest.is_empty() {
                        candidates.push(full.clone());
                    } else {
                        candidates.push(format!("{full}::{rest}"));
                    }
                } else {
                    candidates.push(joined.clone());
                }
                if segments.len() == 1 {
                    for glob in self.globs {
                        candidates.push(format!("{glob}::{}", segments[0]));
                    }
                }
                for candidate in candidates {
                    if let Some(token) = matched(&candidate) {
                        self.findings.insert(token.to_owned());
                    }
                }
            }
            syn::visit::visit_path(self, node);
        }
    }
    let mut finder = Finder {
        aliases: &aliases,
        globs: &globs,
        findings: &mut findings,
    };
    syn::visit::Visit::visit_file(&mut finder, &parsed);
    findings.into_iter().collect()
}

fn rule_private_dir_creation(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/")
        || !file.path.contains("/src/")
        || file.path == "crates/stage-platform/src/store.rs"
        || file.path.starts_with("crates/stage-test-support/")
    {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    fn cfg_meta_is_test_only(attr: &syn::Attribute) -> bool {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        fn requires_test_only(meta: &syn::Meta) -> bool {
            match meta {
                syn::Meta::Path(path) => path.is_ident("test"),
                syn::Meta::NameValue(name_value) if name_value.path.is_ident("feature") => {
                    matches!(
                        &name_value.value,
                        syn::Expr::Lit(syn::ExprLit {
                            lit: syn::Lit::Str(text),
                            ..
                        }) if text.value() == "fault-injection"
                    )
                }
                syn::Meta::List(list) if list.path.is_ident("any") => list
                    .parse_args_with(
                        syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                    )
                    .map(|metas| !metas.is_empty() && metas.iter().all(requires_test_only))
                    .unwrap_or(false),
                syn::Meta::List(list) if list.path.is_ident("all") => list
                    .parse_args_with(
                        syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                    )
                    .map(|metas| metas.iter().any(requires_test_only))
                    .unwrap_or(false),
                _ => false,
            }
        }
        attr.parse_args::<syn::Meta>()
            .map(|meta| requires_test_only(&meta))
            .unwrap_or(false)
    }
    fn attrs_are_test_only(attrs: &[syn::Attribute]) -> bool {
        attrs
            .iter()
            .any(|attr| attr.path().is_ident("test") || cfg_meta_is_test_only(attr))
    }
    fn type_path(ty: &syn::Type) -> Option<&syn::Path> {
        match ty {
            syn::Type::Path(path) => Some(&path.path),
            syn::Type::Reference(reference) => type_path(&reference.elem),
            syn::Type::Group(group) => type_path(&group.elem),
            syn::Type::Paren(paren) => type_path(&paren.elem),
            _ => None,
        }
    }
    fn scan_macro_tokens(tokens: proc_macro2::TokenStream, findings: &mut BTreeSet<String>) {
        for token in tokens {
            match token {
                proc_macro2::TokenTree::Ident(ident) => {
                    let text = ident.to_string();
                    if text == "DirBuilder" {
                        findings.insert(String::from("DirBuilder"));
                    }
                    if matches!(text.as_str(), "create_dir" | "create_dir_all")
                        || text.starts_with("mkdir")
                    {
                        findings.insert(format!("dir-creation:{text}"));
                    }
                }
                proc_macro2::TokenTree::Group(group) => {
                    scan_macro_tokens(group.stream(), findings);
                }
                _ => {}
            }
        }
    }
    struct Visitor {
        scopes: Vec<AliasScope>,
        findings: BTreeSet<String>,
    }
    impl Visitor {
        fn push_scope(&mut self) {
            self.scopes.push(AliasScope::default());
        }
        fn pop_scope(&mut self) {
            self.scopes.pop();
        }
        fn record_use(&mut self, tree: &syn::UseTree) {
            if let Some(scope) = self.scopes.last_mut() {
                scope.record_use_tree(tree);
            }
        }
        fn record_type_alias(&mut self, item: &syn::ItemType) {
            let Some(path) = type_path(&item.ty) else {
                return;
            };
            let resolved = resolve_scoped_path(&self.scopes, path).join("::");
            if let Some(scope) = self.scopes.last_mut() {
                scope.aliases.insert(item.ident.to_string(), resolved);
            }
        }
        fn collect_scope_items(&mut self, items: &[syn::Item]) {
            let items: Vec<&syn::Item> = items
                .iter()
                .filter(|item| match item {
                    syn::Item::Use(item_use) => !attrs_are_test_only(&item_use.attrs),
                    syn::Item::Type(item_type) => !attrs_are_test_only(&item_type.attrs),
                    _ => false,
                })
                .collect();
            for item in &items {
                if let syn::Item::Use(item_use) = item {
                    self.record_use(&item_use.tree);
                }
            }
            for item in &items {
                if let syn::Item::Type(item_type) = item {
                    self.record_type_alias(item_type);
                }
            }
        }
        fn collect_block_items(&mut self, block: &syn::Block) {
            let items: Vec<&syn::Item> = block
                .stmts
                .iter()
                .filter_map(|statement| match statement {
                    syn::Stmt::Item(item) => Some(item),
                    _ => None,
                })
                .filter(|item| match item {
                    syn::Item::Use(item_use) => !attrs_are_test_only(&item_use.attrs),
                    syn::Item::Type(item_type) => !attrs_are_test_only(&item_type.attrs),
                    _ => false,
                })
                .collect();
            for item in &items {
                if let syn::Item::Use(item_use) = item {
                    self.record_use(&item_use.tree);
                }
            }
            for item in &items {
                if let syn::Item::Type(item_type) = item {
                    self.record_type_alias(item_type);
                }
            }
        }
        fn record_path(&mut self, path: &syn::Path) {
            let segments = resolve_scoped_path(&self.scopes, path);
            if segments.iter().any(|segment| segment == "DirBuilder") {
                self.findings.insert(String::from("DirBuilder"));
            }
            if let Some(last) = segments.last() {
                if matches!(last.as_str(), "create_dir" | "create_dir_all")
                    || last.starts_with("mkdir")
                {
                    self.findings.insert(format!("dir-creation:{last}"));
                }
            }
        }
    }
    impl<'ast> syn::visit::Visit<'ast> for Visitor {
        fn visit_file(&mut self, node: &'ast syn::File) {
            self.push_scope();
            self.collect_scope_items(&node.items);
            syn::visit::visit_file(self, node);
            self.pop_scope();
        }
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if attrs_are_test_only(&node.attrs) {
                return;
            }
            self.push_scope();
            if let Some((_, items)) = &node.content {
                self.collect_scope_items(items);
            }
            syn::visit::visit_item_mod(self, node);
            self.pop_scope();
        }
        fn visit_block(&mut self, node: &'ast syn::Block) {
            self.push_scope();
            self.collect_block_items(node);
            syn::visit::visit_block(self, node);
            self.pop_scope();
        }
        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if attrs_are_test_only(&node.attrs) {
                return;
            }
            syn::visit::visit_item_fn(self, node);
        }
        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            if attrs_are_test_only(&node.attrs) {
                return;
            }
            syn::visit::visit_impl_item_fn(self, node);
        }
        fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
            if attrs_are_test_only(&node.attrs) {
                return;
            }
            syn::visit::visit_trait_item_fn(self, node);
        }
        fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
            if attrs_are_test_only(&node.attrs) {
                return;
            }
            self.record_use(&node.tree);
            syn::visit::visit_item_use(self, node);
        }
        fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
            if attrs_are_test_only(&node.attrs) {
                return;
            }
            self.record_type_alias(node);
            syn::visit::visit_item_type(self, node);
        }
        fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
            if attrs_are_test_only(&node.attrs) {
                return;
            }
            syn::visit::visit_item_const(self, node);
        }
        fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
            if attrs_are_test_only(&node.attrs) {
                return;
            }
            syn::visit::visit_item_static(self, node);
        }
        fn visit_path(&mut self, node: &'ast syn::Path) {
            self.record_path(node);
            syn::visit::visit_path(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let method = node.method.to_string();
            if matches!(method.as_str(), "create_dir" | "create_dir_all")
                || method.starts_with("mkdir")
            {
                self.findings.insert(format!("dir-creation:{method}"));
            }
            syn::visit::visit_expr_method_call(self, node);
        }
        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            scan_macro_tokens(node.tokens.clone(), &mut self.findings);
            syn::visit::visit_macro(self, node);
        }
        fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
            if attrs_are_test_only(&node.attrs) {
                return;
            }
            scan_macro_tokens(node.mac.tokens.clone(), &mut self.findings);
            syn::visit::visit_item_macro(self, node);
        }
    }
    let mut visitor = Visitor {
        scopes: Vec::new(),
        findings: BTreeSet::new(),
    };
    syn::visit::Visit::visit_file(&mut visitor, &parsed);
    visitor.findings.into_iter().collect()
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

fn rule_lock_file_removal(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/")
        || !file.path.contains("/src/")
        || file.path == "crates/stage-engine/src/locks.rs"
    {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    struct Finder {
        findings: Vec<String>,
    }
    impl Finder {
        fn inspect_arg(&self, expr: &syn::Expr) -> bool {
            match expr {
                syn::Expr::Reference(reference) => self.inspect_arg(&reference.expr),
                syn::Expr::Paren(paren) => self.inspect_arg(&paren.expr),
                syn::Expr::Group(group) => self.inspect_arg(&group.expr),
                syn::Expr::MethodCall(method) => {
                    let method_name = method.method.to_string();
                    if matches!(method_name.as_str(), "path" | "claim_path" | "lock_path")
                        && lockish_expr(&method.receiver)
                    {
                        return true;
                    }
                    self.inspect_arg(&method.receiver)
                }
                syn::Expr::Path(path) => {
                    let name = path
                        .path
                        .segments
                        .last()
                        .map(|segment| segment.ident.to_string())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    name.contains("lock_path")
                        || name.contains("lock_file")
                        || name.contains("claim_path")
                        || name.contains("host_lease")
                }
                syn::Expr::Lit(lit) => match &lit.lit {
                    syn::Lit::Str(text) => {
                        let value = text.value();
                        value.ends_with(".lock") || value.contains("host.lease.json")
                    }
                    _ => false,
                },
                syn::Expr::Call(call) => {
                    if let syn::Expr::Path(path) = call.func.as_ref() {
                        let name = path
                            .path
                            .segments
                            .last()
                            .map(|segment| segment.ident.to_string())
                            .unwrap_or_default();
                        if matches!(name.as_str(), "claim_path" | "lock_path") {
                            return true;
                        }
                    }
                    call.args.iter().any(|arg| self.inspect_arg(arg))
                }
                _ => false,
            }
        }
    }
    fn lockish_expr(expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Reference(reference) => lockish_expr(&reference.expr),
            syn::Expr::Paren(paren) => lockish_expr(&paren.expr),
            syn::Expr::Group(group) => lockish_expr(&group.expr),
            syn::Expr::Path(path) => path
                .path
                .segments
                .last()
                .map(|segment| {
                    let name = segment.ident.to_string().to_ascii_lowercase();
                    name.contains("lock") || name.contains("lease") || name.contains("claim")
                })
                .unwrap_or(false),
            syn::Expr::MethodCall(method) => lockish_expr(&method.receiver),
            syn::Expr::Field(field) => lockish_expr(&field.base),
            _ => false,
        }
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = node.func.as_ref() {
                let name = path
                    .path
                    .segments
                    .last()
                    .map(|segment| segment.ident.to_string())
                    .unwrap_or_default();
                if (name.contains("remove_file") || name == "remove_dir_all")
                    && node.args.iter().any(|arg| self.inspect_arg(arg))
                {
                    self.findings.push(format!("lock-file-removal:{name}"));
                }
            }
            syn::visit::visit_expr_call(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let name = node.method.to_string();
            if name.contains("remove_file") && node.args.iter().any(|arg| self.inspect_arg(arg)) {
                self.findings.push(format!("lock-file-removal:{name}"));
            }
            syn::visit::visit_expr_method_call(self, node);
        }
    }
    let mut finder = Finder {
        findings: Vec::new(),
    };
    syn::visit::Visit::visit_file(&mut finder, &parsed);
    finder.findings
}

fn rule_defaulting_results(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/")
        || !file.path.contains("/src/")
        || file.path.starts_with("crates/stage-testkit/")
    {
        return Vec::new();
    }
    let parsed = match syn::parse_file(&file.text) {
        Ok(parsed) => parsed,
        Err(_) => return vec![String::from("parse-error")],
    };
    struct Finder {
        findings: Vec<String>,
    }
    impl Finder {
        fn record(&mut self, pattern: &str) {
            self.findings.push(pattern.to_owned());
        }
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let name = node.method.to_string();
            if name == "unwrap_or_default" {
                self.record("unwrap_or_default");
            } else if name == "unwrap_or" && node.args.len() == 1 {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Int(value),
                    ..
                }) = &node.args[0]
                {
                    if value.base10_digits() == "0" {
                        self.record("unwrap_or_zero");
                    }
                }
                // `unwrap_or(Value::Null)`: an unknown outcome turned into an empty value.
                if let syn::Expr::Path(path) = &node.args[0] {
                    if path
                        .path
                        .segments
                        .last()
                        .is_some_and(|segment| segment.ident == "Null")
                    {
                        self.record("unwrap_or_null");
                    }
                }
            } else if name == "flatten" {
                let receiver_ok = matches!(
                    node.receiver.as_ref(),
                    syn::Expr::MethodCall(receiver) if receiver.method == "ok"
                );
                if receiver_ok {
                    self.record("ok_flatten");
                } else {
                    self.record("flatten");
                }
            }
            syn::visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_try(&mut self, node: &'ast syn::ExprTry) {
            if let syn::Expr::MethodCall(call) = node.expr.as_ref() {
                if call.method == "ok" {
                    self.record("ok_try");
                }
            }
            syn::visit::visit_expr_try(self, node);
        }

        fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
            if node.else_branch.is_none() {
                if let syn::Expr::Let(let_expr) = node.cond.as_ref() {
                    let is_ok = match let_expr.pat.as_ref() {
                        syn::Pat::TupleStruct(tuple) => tuple
                            .path
                            .segments
                            .last()
                            .is_some_and(|segment| segment.ident == "Ok"),
                        syn::Pat::Struct(strukt) => strukt
                            .path
                            .segments
                            .last()
                            .is_some_and(|segment| segment.ident == "Ok"),
                        _ => false,
                    };
                    if is_ok {
                        self.record("if_let_ok_without_else");
                    }
                }
            }
            syn::visit::visit_expr_if(self, node);
        }
    }
    let mut finder = Finder {
        findings: Vec::new(),
    };
    syn::visit::Visit::visit_file(&mut finder, &parsed);
    finder.findings
}

fn rule_ignored_results(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/") || !file.path.contains("/src/") {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    #[derive(Default)]
    struct Decls {
        functions: BTreeMap<String, bool>,
        types: BTreeMap<String, bool>,
    }
    fn has_must_use(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| attr.path().is_ident("must_use"))
    }
    fn type_is_must_use(ty: &syn::Type) -> bool {
        match ty {
            syn::Type::Reference(reference) => type_is_must_use(&reference.elem),
            syn::Type::Group(group) => type_is_must_use(&group.elem),
            syn::Type::Paren(paren) => type_is_must_use(&paren.elem),
            syn::Type::Path(path) => path
                .path
                .segments
                .last()
                .map(|segment| matches!(segment.ident.to_string().as_str(), "Result" | "Option"))
                .unwrap_or(false),
            syn::Type::ImplTrait(item) => item.bounds.iter().any(|bound| match bound {
                syn::TypeParamBound::Trait(bound) => bound
                    .path
                    .segments
                    .last()
                    .map(|segment| segment.ident == "Future")
                    .unwrap_or(false),
                _ => false,
            }),
            _ => false,
        }
    }
    fn return_is_must_use(sig: &syn::Signature, attrs: &[syn::Attribute]) -> bool {
        if has_must_use(attrs) {
            return true;
        }
        match &sig.output {
            syn::ReturnType::Default => false,
            syn::ReturnType::Type(_, ty) => type_is_must_use(ty),
        }
    }
    impl<'ast> syn::visit::Visit<'ast> for Decls {
        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            let name = node.sig.ident.to_string();
            let must = return_is_must_use(&node.sig, &node.attrs);
            *self.functions.entry(name).or_insert(false) |= must;
            syn::visit::visit_item_fn(self, node);
        }
        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            let name = node.sig.ident.to_string();
            let must = return_is_must_use(&node.sig, &node.attrs);
            *self.functions.entry(name).or_insert(false) |= must;
            syn::visit::visit_impl_item_fn(self, node);
        }
        fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
            self.types
                .insert(node.ident.to_string(), has_must_use(&node.attrs));
            syn::visit::visit_item_struct(self, node);
        }
        fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
            self.types
                .insert(node.ident.to_string(), has_must_use(&node.attrs));
            syn::visit::visit_item_enum(self, node);
        }
        fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
            self.types
                .insert(node.ident.to_string(), has_must_use(&node.attrs));
            syn::visit::visit_item_union(self, node);
        }
    }
    fn under_binding(pat: &syn::Pat) -> bool {
        match pat {
            syn::Pat::Ident(ident) => {
                let name = ident.ident.to_string();
                name.starts_with('_') && name != "_"
            }
            syn::Pat::Type(typed) => under_binding(&typed.pat),
            syn::Pat::Reference(reference) => under_binding(&reference.pat),
            _ => false,
        }
    }
    fn non_must_use_method(name: &str) -> bool {
        matches!(
            name,
            "unwrap"
                | "unwrap_or"
                | "unwrap_or_else"
                | "unwrap_or_default"
                | "expect"
                | "clone"
                | "to_owned"
                | "to_string"
                | "as_str"
                | "len"
                | "is_empty"
                | "iter"
                | "into_iter"
                | "collect"
                | "first"
                | "last"
                | "get"
                | "push"
                | "push_back"
                | "insert"
                | "remove"
                | "retain"
                | "sort"
                | "sort_by"
                | "sort_by_key"
        )
    }
    fn must_use_expr(expr: &syn::Expr, decls: &Decls) -> Option<String> {
        match expr {
            syn::Expr::Reference(reference) => must_use_expr(&reference.expr, decls),
            syn::Expr::Group(group) => must_use_expr(&group.expr, decls),
            syn::Expr::Paren(paren) => must_use_expr(&paren.expr, decls),
            syn::Expr::Call(call) => {
                let syn::Expr::Path(path) = call.func.as_ref() else {
                    return Some(String::from("call"));
                };
                let name = path
                    .path
                    .segments
                    .last()
                    .map(|segment| segment.ident.to_string())?;
                if let Some(must) = decls.types.get(&name) {
                    return must.then(|| name.clone());
                }
                if let Some(must) = decls.functions.get(&name) {
                    if !must {
                        return None;
                    }
                    return Some(name);
                }
                Some(name)
            }
            syn::Expr::MethodCall(method) => {
                let name = method.method.to_string();
                if non_must_use_method(&name) {
                    return None;
                }
                if let Some(false) = decls.functions.get(&name) {
                    return None;
                }
                Some(name)
            }
            syn::Expr::Macro(macro_expr) => {
                let name = macro_expr
                    .mac
                    .path
                    .segments
                    .last()
                    .map(|segment| segment.ident.to_string())?;
                matches!(name.as_str(), "write" | "writeln").then_some(name)
            }
            _ => None,
        }
    }
    let mut decls = Decls::default();
    syn::visit::Visit::visit_file(&mut decls, &parsed);
    struct Finder<'a> {
        decls: &'a Decls,
        findings: Vec<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder<'_> {
        fn visit_local(&mut self, node: &'ast syn::Local) {
            if let Some(init) = &node.init {
                if under_binding(&node.pat) {
                    if let Some(pattern) = must_use_expr(&init.expr, self.decls) {
                        self.findings.push(pattern);
                    }
                }
            }
            syn::visit::visit_local(self, node);
        }
    }
    let mut finder = Finder {
        decls: &decls,
        findings: Vec::new(),
    };
    syn::visit::Visit::visit_file(&mut finder, &parsed);
    finder.findings
}

fn rule_durable_best_effort(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/") || !file.path.contains("/src/") {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    fn is_durable(name: &str) -> bool {
        name.starts_with("commit_")
            || matches!(
                name,
                "append_wal"
                    | "append_synced"
                    | "lifecycle_transition"
                    | "ensure_private_dir"
                    | "write_atomic_private"
                    | "write_atomic_user"
                    | "append_bytes_private"
                    | "sync_file"
                    | "remove_file_if_exists"
                    | "remove_dir_all_if_exists"
                    | "rename_file"
                    | "truncate_file"
                    | "lock_exclusive"
                    | "try_lock_exclusive"
                    | "lock_shared"
            )
    }
    struct Inspector<'a> {
        findings: &'a mut BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Inspector<'_> {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = node.func.as_ref() {
                if let Some(segment) = path.path.segments.last() {
                    let name = segment.ident.to_string();
                    if is_durable(&name) {
                        self.findings.insert(name);
                    }
                }
            }
            syn::visit::visit_expr_call(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let name = node.method.to_string();
            if is_durable(&name) {
                self.findings.insert(name);
            }
            syn::visit::visit_expr_method_call(self, node);
        }
    }
    struct Finder {
        findings: BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = node.func.as_ref() {
                if path
                    .path
                    .segments
                    .last()
                    .is_some_and(|segment| segment.ident == "best_effort")
                {
                    if let Some(first) = node.args.first() {
                        let mut inspector = Inspector {
                            findings: &mut self.findings,
                        };
                        inspector.visit_expr(first);
                    }
                }
            }
            syn::visit::visit_expr_call(self, node);
        }
    }
    let mut finder = Finder {
        findings: BTreeSet::new(),
    };
    syn::visit::Visit::visit_file(&mut finder, &parsed);
    finder.findings.into_iter().collect()
}

fn rule_durable_seam_state(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    const SEAM_NAMES: &[&str] = &[
        "failure_armed",
        "crashing",
        "inject_crash",
        "InjectedCrash",
        "fail_next",
        "fail_next_nth",
        "write_failure_seen",
        "mark_write_failure",
        "begin_operation",
        "allow_unconsumed_finalizer_once",
        "take_unconsumed_finalizer_allowed",
    ];
    fn is_seam_name(name: &str) -> bool {
        SEAM_NAMES.contains(&name)
    }
    fn cfg_meta_is_test_only(attr: &syn::Attribute) -> bool {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        fn requires_test_only(meta: &syn::Meta) -> bool {
            match meta {
                syn::Meta::Path(path) => path.is_ident("test"),
                syn::Meta::NameValue(name_value) if name_value.path.is_ident("feature") => {
                    matches!(
                        &name_value.value,
                        syn::Expr::Lit(syn::ExprLit {
                            lit: syn::Lit::Str(text),
                            ..
                        }) if text.value() == "fault-injection"
                    )
                }
                syn::Meta::List(list) if list.path.is_ident("any") => list
                    .parse_args_with(
                        syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                    )
                    .map(|metas| !metas.is_empty() && metas.iter().all(requires_test_only))
                    .unwrap_or(false),
                syn::Meta::List(list) if list.path.is_ident("all") => list
                    .parse_args_with(
                        syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                    )
                    .map(|metas| metas.iter().any(requires_test_only))
                    .unwrap_or(false),
                _ => false,
            }
        }
        attr.parse_args::<syn::Meta>()
            .map(|meta| requires_test_only(&meta))
            .unwrap_or(false)
    }
    fn attrs_are_test_only(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(cfg_meta_is_test_only)
    }
    fn use_tree_text(tree: &syn::UseTree) -> String {
        match tree {
            syn::UseTree::Path(path) => {
                format!("{}::{}", path.ident, use_tree_text(&path.tree))
            }
            syn::UseTree::Name(name) => name.ident.to_string(),
            syn::UseTree::Rename(rename) => {
                format!("{} as {}", rename.ident, rename.rename)
            }
            syn::UseTree::Glob(_) => String::from("*"),
            syn::UseTree::Group(group) => group
                .items
                .iter()
                .map(use_tree_text)
                .collect::<Vec<_>>()
                .join(","),
        }
    }
    fn type_mentions_seam_state(ty: &syn::Type) -> bool {
        match ty {
            syn::Type::Path(path) => path.path.segments.iter().any(|segment| {
                let name = segment.ident.to_string();
                matches!(
                    name.as_str(),
                    "bool" | "seam" | "InjectedCrash" | "DurableObserver" | "Cell"
                ) || match &segment.arguments {
                    syn::PathArguments::AngleBracketed(arguments) => {
                        arguments.args.iter().any(|argument| match argument {
                            syn::GenericArgument::Type(ty) => type_mentions_seam_state(ty),
                            _ => false,
                        })
                    }
                    _ => false,
                }
            }),
            syn::Type::Reference(reference) => type_mentions_seam_state(&reference.elem),
            syn::Type::Group(group) => type_mentions_seam_state(&group.elem),
            syn::Type::Paren(paren) => type_mentions_seam_state(&paren.elem),
            syn::Type::Tuple(tuple) => tuple.elems.iter().any(type_mentions_seam_state),
            _ => false,
        }
    }
    fn is_public(visibility: &syn::Visibility) -> bool {
        matches!(visibility, syn::Visibility::Public(_))
    }
    if !file.path.starts_with("crates/") || !file.path.contains("/src/") {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    if file.path == "crates/stage-core/src/durable.rs" {
        let mut findings = BTreeSet::new();
        struct BodyRefs<'a> {
            findings: &'a mut BTreeSet<String>,
        }
        impl<'ast> syn::visit::Visit<'ast> for BodyRefs<'_> {
            fn visit_path(&mut self, node: &'ast syn::Path) {
                let segments: Vec<String> = node
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect();
                if segments.iter().any(|segment| segment == "seam") {
                    self.findings
                        .insert(String::from("durable-seam-state:seam"));
                }
                if let Some(last) = segments.last() {
                    if is_seam_name(last) {
                        self.findings.insert(format!("durable-seam-state:{last}"));
                    }
                    if last.starts_with("take_")
                        && (segments.iter().any(|segment| segment == "durable")
                            || matches!(
                                last.as_str(),
                                "take_failure" | "take_unconsumed_finalizer_allowed"
                            ))
                    {
                        self.findings.insert(format!("durable-seam-state:{last}"));
                    }
                }
                syn::visit::visit_path(self, node);
            }
        }
        fn inspect_items(
            items: &[syn::Item],
            test_only_scope: bool,
            findings: &mut BTreeSet<String>,
        ) {
            for item in items {
                match item {
                    syn::Item::Mod(module) => {
                        let test_only = test_only_scope || attrs_are_test_only(&module.attrs);
                        if module.ident == "seam" && !test_only {
                            findings.insert(String::from("durable-seam-api:ungated-seam-module"));
                        }
                        if let Some((_, items)) = &module.content {
                            inspect_items(items, test_only, findings);
                        }
                    }
                    syn::Item::Fn(function) => {
                        let test_only = test_only_scope || attrs_are_test_only(&function.attrs);
                        if test_only {
                            continue;
                        }
                        {
                            let mut refs = BodyRefs {
                                findings: &mut *findings,
                            };
                            syn::visit::Visit::visit_block(&mut refs, &function.block);
                        }
                        if !is_public(&function.vis) {
                            continue;
                        }
                        let name = function.sig.ident.to_string();
                        let returns_state = match &function.sig.output {
                            syn::ReturnType::Default => false,
                            syn::ReturnType::Type(_, ty) => type_mentions_seam_state(ty),
                        };
                        if is_seam_name(&name)
                            || name.starts_with("take_")
                            || name.contains("seam")
                            || returns_state
                        {
                            findings.insert(format!("durable-seam-api:{name}"));
                        }
                    }
                    syn::Item::Impl(item_impl) => {
                        if test_only_scope || attrs_are_test_only(&item_impl.attrs) {
                            continue;
                        }
                        for impl_item in &item_impl.items {
                            if let syn::ImplItem::Fn(method) = impl_item {
                                if attrs_are_test_only(&method.attrs) {
                                    continue;
                                }
                                {
                                    let mut refs = BodyRefs {
                                        findings: &mut *findings,
                                    };
                                    syn::visit::Visit::visit_block(&mut refs, &method.block);
                                }
                                if !is_public(&method.vis) {
                                    continue;
                                }
                                let name = method.sig.ident.to_string();
                                let returns_state = match &method.sig.output {
                                    syn::ReturnType::Default => false,
                                    syn::ReturnType::Type(_, ty) => type_mentions_seam_state(ty),
                                };
                                if is_seam_name(&name)
                                    || name.starts_with("take_")
                                    || name.contains("seam")
                                    || returns_state
                                {
                                    findings.insert(format!("durable-seam-api:{name}"));
                                }
                            }
                        }
                    }
                    syn::Item::Trait(item_trait) => {
                        if test_only_scope || attrs_are_test_only(&item_trait.attrs) {
                            continue;
                        }
                        for trait_item in &item_trait.items {
                            if let syn::TraitItem::Fn(method) = trait_item {
                                if attrs_are_test_only(&method.attrs) {
                                    continue;
                                }
                                if let Some(block) = &method.default {
                                    let mut refs = BodyRefs {
                                        findings: &mut *findings,
                                    };
                                    syn::visit::Visit::visit_block(&mut refs, block);
                                }
                                let name = method.sig.ident.to_string();
                                let returns_state = match &method.sig.output {
                                    syn::ReturnType::Default => false,
                                    syn::ReturnType::Type(_, ty) => type_mentions_seam_state(ty),
                                };
                                if is_seam_name(&name)
                                    || name.starts_with("take_")
                                    || name.contains("seam")
                                    || returns_state
                                {
                                    findings.insert(format!("durable-seam-api:{name}"));
                                }
                            }
                        }
                    }
                    syn::Item::Use(item_use) => {
                        let test_only = test_only_scope || attrs_are_test_only(&item_use.attrs);
                        if test_only {
                            continue;
                        }
                        let text = use_tree_text(&item_use.tree);
                        if text.contains("seam")
                            || SEAM_NAMES.iter().any(|name| text.contains(name))
                            || text.contains("take_")
                        {
                            findings.insert(String::from("durable-seam-api:unsafe-reexport"));
                        }
                    }
                    syn::Item::Const(item_const) => {
                        let test_only = test_only_scope || attrs_are_test_only(&item_const.attrs);
                        if test_only || !is_public(&item_const.vis) {
                            continue;
                        }
                        let name = item_const.ident.to_string();
                        if is_seam_name(&name) || name.contains("SEAM") || name.contains("CRASH") {
                            findings.insert(format!("durable-seam-api:{name}"));
                        }
                    }
                    syn::Item::Static(item_static) => {
                        let test_only = test_only_scope || attrs_are_test_only(&item_static.attrs);
                        if test_only || !is_public(&item_static.vis) {
                            continue;
                        }
                        let name = item_static.ident.to_string();
                        if is_seam_name(&name) || name.contains("SEAM") || name.contains("CRASH") {
                            findings.insert(format!("durable-seam-api:{name}"));
                        }
                    }
                    _ => {}
                }
            }
        }
        inspect_items(&parsed.items, false, &mut findings);
        return findings.into_iter().collect();
    }
    struct Finder {
        findings: BTreeSet<String>,
    }
    impl Finder {
        fn inspect_path(&mut self, path: &syn::Path) {
            let segments: Vec<String> = path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            let joined = segments.join("::");
            let last = segments.last().map(String::as_str).unwrap_or("");
            if segments.iter().any(|segment| segment == "seam") || joined.contains("::seam") {
                self.findings
                    .insert(String::from("durable-seam-state:seam"));
            }
            if is_seam_name(last) {
                self.findings.insert(format!("durable-seam-state:{last}"));
            }
            if last.starts_with("take_")
                && (segments.iter().any(|segment| segment == "durable")
                    || matches!(last, "take_failure" | "take_unconsumed_finalizer_allowed"))
            {
                self.findings.insert(format!("durable-seam-state:{last}"));
            }
        }
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder {
        fn visit_path(&mut self, node: &'ast syn::Path) {
            self.inspect_path(node);
            syn::visit::visit_path(self, node);
        }
        fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
            let text = use_tree_text(&node.tree);
            if text.contains("durable")
                && (text.contains("seam")
                    || SEAM_NAMES.iter().any(|name| text.contains(name))
                    || text.contains("take_"))
            {
                self.findings
                    .insert(String::from("durable-seam-state:import"));
            }
            syn::visit::visit_item_use(self, node);
        }
    }
    let mut finder = Finder {
        findings: BTreeSet::new(),
    };
    syn::visit::Visit::visit_file(&mut finder, &parsed);
    finder.findings.into_iter().collect()
}

fn test_file_scope(path: &str) -> Option<bool> {
    if !path.starts_with("crates/") || !path.ends_with(".rs") {
        return None;
    }
    let mut parts = path.split('/');
    let _ = parts.next();
    let _ = parts.next();
    match parts.next() {
        Some("tests") => Some(true),
        Some("src") => Some(false),
        _ => None,
    }
}

fn meta_marks_test(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::List(list) if list.path.is_ident("any") || list.path.is_ident("all") => list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .map(|metas| metas.iter().any(meta_marks_test))
            .unwrap_or(false),
        _ => false,
    }
}

fn attrs_mark_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("test") {
            return true;
        }
        if attr.path().is_ident("cfg") {
            return attr
                .parse_args::<syn::Meta>()
                .map(|meta| meta_marks_test(&meta))
                .unwrap_or(false);
        }
        false
    })
}

fn shared_socket_helper(name: &str) -> bool {
    matches!(name, "connect" | "accept")
        || name.starts_with("connect_")
        || name.starts_with("accept_")
}

fn no_test_helper(_name: &str) -> bool {
    false
}

fn find_test_method_calls(
    file: &RepoFile,
    methods: &[&str],
    allowed_helper: fn(&str) -> bool,
) -> Vec<String> {
    let Some(integration) = test_file_scope(&file.path) else {
        return Vec::new();
    };
    if !methods.iter().any(|name| file.text.contains(name)) {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    struct Finder<'a> {
        methods: &'a [&'a str],
        findings: &'a mut BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder<'_> {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let name = node.method.to_string();
            if self.methods.contains(&name.as_str()) {
                self.findings.insert(name);
            }
            syn::visit::visit_expr_method_call(self, node);
        }
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = node.func.as_ref() {
                if let Some(last) = path.path.segments.last() {
                    let name = last.ident.to_string();
                    if self.methods.contains(&name.as_str()) {
                        self.findings.insert(name);
                    }
                }
            }
            syn::visit::visit_expr_call(self, node);
        }
    }
    fn inspect_block(block: &syn::Block, methods: &[&str], findings: &mut BTreeSet<String>) {
        let mut finder = Finder { methods, findings };
        syn::visit::Visit::visit_block(&mut finder, block);
    }
    fn inspect_items(
        items: &[syn::Item],
        test_scope: bool,
        methods: &[&str],
        allowed_helper: fn(&str) -> bool,
        findings: &mut BTreeSet<String>,
    ) {
        for item in items {
            match item {
                syn::Item::Mod(module) => {
                    let child_test = test_scope || attrs_mark_test(&module.attrs);
                    if let Some((_, items)) = &module.content {
                        inspect_items(items, child_test, methods, allowed_helper, findings);
                    }
                }
                syn::Item::Fn(function) => {
                    let in_test = test_scope || attrs_mark_test(&function.attrs);
                    let name = function.sig.ident.to_string();
                    if in_test && !allowed_helper(&name) {
                        inspect_block(&function.block, methods, findings);
                    }
                }
                syn::Item::Impl(item_impl) => {
                    let impl_test = test_scope || attrs_mark_test(&item_impl.attrs);
                    for impl_item in &item_impl.items {
                        if let syn::ImplItem::Fn(method) = impl_item {
                            let in_test = impl_test || attrs_mark_test(&method.attrs);
                            let name = method.sig.ident.to_string();
                            if in_test && !allowed_helper(&name) {
                                inspect_block(&method.block, methods, findings);
                            }
                        }
                    }
                }
                syn::Item::Trait(item_trait) => {
                    let trait_test = test_scope || attrs_mark_test(&item_trait.attrs);
                    for trait_item in &item_trait.items {
                        if let syn::TraitItem::Fn(method) = trait_item {
                            let in_test = trait_test || attrs_mark_test(&method.attrs);
                            let name = method.sig.ident.to_string();
                            if in_test && !allowed_helper(&name) {
                                if let Some(block) = &method.default {
                                    inspect_block(block, methods, findings);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut findings = BTreeSet::new();
    inspect_items(
        &parsed.items,
        integration,
        methods,
        allowed_helper,
        &mut findings,
    );
    findings.into_iter().collect()
}

fn rule_test_socket_timeouts(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    find_test_method_calls(
        file,
        &["set_read_timeout", "set_write_timeout"],
        shared_socket_helper,
    )
}

fn rule_test_sleep_sync(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    find_test_method_calls(
        file,
        &["recv_timeout", "recv_deadline", "yield_now", "spin_loop"],
        no_test_helper,
    )
}

fn runtime_helper_output(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::MethodCall(call) => call.method == "runtime_dir",
        syn::Expr::Call(call) => {
            let syn::Expr::Path(path) = call.func.as_ref() else {
                return false;
            };
            path.path
                .segments
                .last()
                .is_some_and(|segment| matches!(segment.ident.to_string().as_str(), "runtime_dir"))
        }
        syn::Expr::Reference(reference) => runtime_helper_output(&reference.expr),
        syn::Expr::Group(group) => runtime_helper_output(&group.expr),
        syn::Expr::Paren(paren) => runtime_helper_output(&paren.expr),
        syn::Expr::Try(try_expr) => runtime_helper_output(&try_expr.expr),
        _ => false,
    }
}

fn runtime_dir_literal(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => text.value() == "XDG_RUNTIME_DIR",
        syn::Expr::Reference(reference) => runtime_dir_literal(&reference.expr),
        syn::Expr::Group(group) => runtime_dir_literal(&group.expr),
        syn::Expr::Paren(paren) => runtime_dir_literal(&paren.expr),
        _ => false,
    }
}

fn block_uses_manual_clock(block: &syn::Block) -> bool {
    struct Finder {
        found: bool,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = node.func.as_ref() {
                if path
                    .path
                    .segments
                    .last()
                    .is_some_and(|segment| segment.ident.to_string().contains("manual_clock"))
                {
                    self.found = true;
                }
            }
            syn::visit::visit_expr_call(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method.to_string().contains("manual_clock") {
                self.found = true;
            }
            syn::visit::visit_expr_method_call(self, node);
        }
    }
    let mut finder = Finder { found: false };
    syn::visit::Visit::visit_block(&mut finder, block);
    finder.found
}

fn low_wait_json_literals(block: &syn::Block) -> BTreeSet<String> {
    const MIN_REAL_WAIT_MS: u64 = 2000;
    struct Finder {
        findings: BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder {
        fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
            if node
                .mac
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "json")
            {
                let text = node.mac.tokens.to_string();
                if let Some(re) = static_regex(
                    &RE_WAIT_LITERAL,
                    r#""(wait_ms|heartbeat_ms)"\s*:\s*([0-9][0-9_]*)"#,
                ) {
                    for captures in re.captures_iter(&text) {
                        let key = &captures[1];
                        let raw = captures[2].replace('_', "");
                        if raw
                            .parse::<u64>()
                            .is_ok_and(|value| value < MIN_REAL_WAIT_MS)
                        {
                            self.findings.insert(format!("{key}<{MIN_REAL_WAIT_MS}"));
                        }
                    }
                }
            }
            syn::visit::visit_expr_macro(self, node);
        }
    }
    let mut finder = Finder {
        findings: BTreeSet::new(),
    };
    syn::visit::Visit::visit_block(&mut finder, block);
    finder.findings
}

fn rule_test_subscription_clock(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    let Some(integration) = test_file_scope(&file.path) else {
        return Vec::new();
    };
    if !file.text.contains("wait_ms") && !file.text.contains("heartbeat_ms") {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    fn inspect_block(block: &syn::Block, findings: &mut BTreeSet<String>) {
        let literals = low_wait_json_literals(block);
        if !literals.is_empty() && !block_uses_manual_clock(block) {
            findings.extend(literals);
        }
    }
    fn inspect_items(items: &[syn::Item], test_scope: bool, findings: &mut BTreeSet<String>) {
        for item in items {
            match item {
                syn::Item::Mod(module) => {
                    let child_test = test_scope || attrs_mark_test(&module.attrs);
                    if let Some((_, items)) = &module.content {
                        inspect_items(items, child_test, findings);
                    }
                }
                syn::Item::Fn(function) => {
                    let in_test = test_scope || attrs_mark_test(&function.attrs);
                    if in_test {
                        inspect_block(&function.block, findings);
                    }
                }
                syn::Item::Impl(item_impl) => {
                    let impl_test = test_scope || attrs_mark_test(&item_impl.attrs);
                    for impl_item in &item_impl.items {
                        if let syn::ImplItem::Fn(method) = impl_item {
                            let in_test = impl_test || attrs_mark_test(&method.attrs);
                            if in_test {
                                inspect_block(&method.block, findings);
                            }
                        }
                    }
                }
                syn::Item::Trait(item_trait) => {
                    let trait_test = test_scope || attrs_mark_test(&item_trait.attrs);
                    for trait_item in &item_trait.items {
                        if let syn::TraitItem::Fn(method) = trait_item {
                            let in_test = trait_test || attrs_mark_test(&method.attrs);
                            if in_test {
                                if let Some(block) = &method.default {
                                    inspect_block(block, findings);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut findings = BTreeSet::new();
    inspect_items(&parsed.items, integration, &mut findings);
    findings.into_iter().collect()
}

fn rule_test_runtime_dir(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    let Some(integration) = test_file_scope(&file.path) else {
        return Vec::new();
    };
    if !file.text.contains("XDG_RUNTIME_DIR") {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    struct Finder<'a> {
        findings: &'a mut BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder<'_> {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method == "env"
                && node.args.len() >= 2
                && runtime_dir_literal(&node.args[0])
                && !runtime_helper_output(&node.args[1])
            {
                self.findings.insert(String::from("env:XDG_RUNTIME_DIR"));
            }
            syn::visit::visit_expr_method_call(self, node);
        }
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = node.func.as_ref() {
                if path
                    .path
                    .segments
                    .last()
                    .is_some_and(|segment| segment.ident == "set_var")
                    && node.args.len() >= 2
                    && runtime_dir_literal(&node.args[0])
                {
                    self.findings
                        .insert(String::from("set_var:XDG_RUNTIME_DIR"));
                }
            }
            syn::visit::visit_expr_call(self, node);
        }
    }
    fn inspect_items(items: &[syn::Item], test_scope: bool, findings: &mut BTreeSet<String>) {
        for item in items {
            match item {
                syn::Item::Mod(module) => {
                    let child_test = test_scope || attrs_mark_test(&module.attrs);
                    if let Some((_, items)) = &module.content {
                        inspect_items(items, child_test, findings);
                    }
                }
                syn::Item::Fn(function) => {
                    let in_test = test_scope || attrs_mark_test(&function.attrs);
                    if in_test {
                        let mut finder = Finder { findings };
                        syn::visit::Visit::visit_block(&mut finder, &function.block);
                    }
                }
                syn::Item::Impl(item_impl) => {
                    let impl_test = test_scope || attrs_mark_test(&item_impl.attrs);
                    for impl_item in &item_impl.items {
                        if let syn::ImplItem::Fn(method) = impl_item {
                            let in_test = impl_test || attrs_mark_test(&method.attrs);
                            if in_test {
                                let mut finder = Finder { findings };
                                syn::visit::Visit::visit_block(&mut finder, &method.block);
                            }
                        }
                    }
                }
                syn::Item::Trait(item_trait) => {
                    let trait_test = test_scope || attrs_mark_test(&item_trait.attrs);
                    for trait_item in &item_trait.items {
                        if let syn::TraitItem::Fn(method) = trait_item {
                            let in_test = trait_test || attrs_mark_test(&method.attrs);
                            if in_test {
                                if let Some(block) = &method.default {
                                    let mut finder = Finder { findings };
                                    syn::visit::Visit::visit_block(&mut finder, block);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut findings = BTreeSet::new();
    inspect_items(&parsed.items, integration, &mut findings);
    findings.into_iter().collect()
}

fn rule_redactor_constructor(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/")
        || !file.path.contains("/src/")
        || matches!(
            file.path.as_str(),
            "crates/stage-core/src/redact.rs" | "crates/stage-platform/src/config.rs"
        )
    {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    struct Finder {
        findings: BTreeSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = node.func.as_ref() {
                let segments: Vec<String> = path
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect();
                let last = segments.last().map(String::as_str).unwrap_or("");
                if matches!(last, "redact_value" | "redact_str") {
                    self.findings.insert(format!("redactor-constructor:{last}"));
                }
                let receiver_is_redactor = segments
                    .iter()
                    .rev()
                    .nth(1)
                    .is_some_and(|previous| previous == "Redactor");
                if last == "boundary_redactor"
                    || (receiver_is_redactor
                        && matches!(
                            last,
                            "new" | "from_env" | "shared_default" | "for_single_user"
                        ))
                {
                    self.findings.insert(format!("redactor-constructor:{last}"));
                }
            }
            syn::visit::visit_expr_call(self, node);
        }
    }
    let mut finder = Finder {
        findings: BTreeSet::new(),
    };
    syn::visit::visit_file(&mut finder, &parsed);
    finder.findings.into_iter().collect()
}

fn rule_workspace_lints(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    match_workspace_lints(&file.path, &file.text)
}

fn rule_expect_ratchet(_repo: &Repo, file: &RepoFile) -> Vec<String> {
    if !file.path.starts_with("crates/") || !file.path.ends_with(".rs") {
        return Vec::new();
    }
    let Ok(parsed) = syn::parse_file(&file.text) else {
        return vec![String::from("parse-error")];
    };
    fn count_meta(meta: &syn::Meta, count: &mut usize) {
        if meta.path().is_ident("expect") {
            *count += 1;
        } else if meta.path().is_ident("cfg_attr") {
            if let syn::Meta::List(list) = meta {
                if let Ok(metas) = list.parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                ) {
                    for nested in metas.into_iter().skip(1) {
                        count_meta(&nested, count);
                    }
                }
            }
        }
    }
    struct Counter {
        count: usize,
    }
    impl Counter {
        fn count_attr(&mut self, attr: &syn::Attribute) {
            if attr.path().is_ident("expect") {
                self.count += 1;
            } else if attr.path().is_ident("cfg_attr") {
                if let Ok(metas) = attr.parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                ) {
                    for meta in metas.into_iter().skip(1) {
                        count_meta(&meta, &mut self.count);
                    }
                }
            }
        }
    }
    impl<'ast> syn::visit::Visit<'ast> for Counter {
        fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
            self.count_attr(attr);
        }
    }
    let mut counter = Counter { count: 0 };
    syn::visit::Visit::visit_file(&mut counter, &parsed);
    vec![String::from("expect-attribute"); counter.count]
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
    fn unsafe_matches_only_outside_the_allowlisted_ffi_modules() {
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
        assert!(match_unsafe(
            "crates/stage-platform/src/process.rs",
            "mod pidinfo {\n    pub fn f() { unsafe {} }\n}\n"
        )
        .is_empty());
        assert_eq!(
            match_unsafe(
                "crates/stage-platform/src/process.rs",
                "mod pidinfo {\n}\nfn g() { unsafe {} }\n"
            )
            .len(),
            1
        );
        assert_eq!(
            match_unsafe(
                "crates/stage-platform/src/unix.rs",
                "mod pidinfo {\n    fn f() { unsafe {} }\n}\n"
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
        for prose in [
            "format!(\"set permissions on short test root {}: {error}\", p)",
            "format!(\"cat names must be unique: {name}\")",
            "format!(\"date of last run was {ts}\")",
        ] {
            assert!(
                match_shell_construction("a.rs", prose).is_empty(),
                "{prose}"
            );
        }
        for script in [
            "format!(\"mkdir -p {dir}\")",
            "format!(\"chmod {mode} {path}\")",
            "format!(\"cat /etc/{name}\")",
            "format!(\"rm\")",
            "format!(\"echo $X\")",
            "format!(\"launchctl print-disabled user/{uid}\\n\")",
        ] {
            assert_eq!(
                match_shell_construction("a.rs", script),
                vec!["format!-remote-script"],
                "{script}"
            );
        }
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
    fn defaulting_results_rule_flags_result_fallbacks_in_product_sources() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let file = RepoFile {
            path: String::from("crates/stage-core/src/example.rs"),
            text: r#"
fn probe(a: Result<u64, ()>, b: Result<Option<u64>, ()>) {
    let _ = a.unwrap_or_default();
    let _ = a.unwrap_or(0);
    let _ = a.unwrap_or(Value::Null);
    let _ = a.unwrap_or(serde_json::Value::Null);
    let _ = a.unwrap_or(other);
    let _ = a.unwrap_or(Null::new());
    let _ = a.ok()?;
    let _ = b.ok().flatten();
    let _ = vec![a].into_iter().flatten().count();
    if let Ok(value) = a { let _ = value; }
    if let Ok(value) = a { let _ = value; } else { let _ = 1; }
}
"#
            .to_owned(),
        };
        let findings = rule_defaulting_results(&repo, &file);
        let count = |token: &str| {
            findings
                .iter()
                .filter(|item| item.as_str() == token)
                .count()
        };
        assert_eq!(count("unwrap_or_default"), 1);
        assert_eq!(count("unwrap_or_zero"), 1);
        assert_eq!(count("unwrap_or_null"), 2);
        assert_eq!(count("ok_try"), 1);
        assert_eq!(count("ok_flatten"), 1);
        assert_eq!(count("flatten"), 1);
        assert_eq!(count("if_let_ok_without_else"), 1);
        let test_file = RepoFile {
            path: String::from("crates/stage-core/tests/example.rs"),
            text: file.text.clone(),
        };
        assert!(rule_defaulting_results(&repo, &test_file).is_empty());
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

#[cfg(test)]
mod durable_policy_tests {
    use super::*;

    fn findings(source: &str) -> Vec<String> {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let file = RepoFile {
            path: String::from("crates/stage-engine/src/engine.rs"),
            text: source.to_owned(),
        };
        rule_durable_writes(&repo, &file)
    }

    #[test]
    fn durable_write_rule_resolves_aliases_and_bypass_forms() {
        assert!(
            findings("use std::fs as f; fn x(){ f::write(\"a\", b\"x\"); }")
                .contains(&String::from("std::fs::write"))
        );
        assert!(
            findings("use std::fs::write as w; fn x(){ w(\"a\", b\"x\"); }")
                .contains(&String::from("std::fs::write"))
        );
        assert!(
            findings("use std::fs::File as F; fn x(){ let _ = F::create(\"a\"); }")
                .contains(&String::from("File::create"))
        );
        assert!(findings("use std::fs::OpenOptions; fn x(){ let _ = OpenOptions::new().append(true).open(\"a\"); }").contains(&String::from("OpenOptions::append")));
        assert!(findings(
            "use std::fs::OpenOptions; fn x(){ let mut o = OpenOptions::new(); o.write(true); }"
        )
        .contains(&String::from("OpenOptions::write")));
        assert!(
            findings("use std::fs::File; fn x(f: File){ let _ = f.set_len(0); }")
                .contains(&String::from("File::set_len"))
        );
        assert!(
            findings("use std::fs; fn x(){ let _ = fs::remove_dir_all(\"a\"); }")
                .contains(&String::from("std::fs::remove_dir_all"))
        );
        assert!(
            findings("use std::fs; fn x(){ let _ = fs::hard_link(\"a\", \"b\"); }")
                .contains(&String::from("std::fs::hard_link"))
        );
    }

    #[test]
    fn raw_write_helper_calling_observe_is_not_exempt() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let helper = RepoFile {
            path: String::from("crates/stage-engine/src/engine.rs"),
            text: String::from(
                "fn sneaky(){ crate::durable::observe(\"fake\"); let _ = std::fs::write(\"a\", b\"x\"); }",
            ),
        };
        let findings = rule_durable_writes(&repo, &helper);
        assert!(
            findings.contains(&String::from("std::fs::write")),
            "raw write helper that calls observe must still be flagged: {findings:?}"
        );
    }

    #[test]
    fn durable_write_rule_allows_only_primitive_items() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let primitive = RepoFile {
            path: String::from("crates/stage-core/src/evidence_v2.rs"),
            text: String::from("const DURABLE_PRIMITIVES: &[&str] = &[\"write_atomic\"]; fn write_atomic(){ let _ = std::fs::rename(\"a\", \"b\"); let _ = std::fs::File::create(\"c\"); crate::durable::observe(\"evidence.write_atomic\"); }"),
        };
        assert!(rule_durable_writes(&repo, &primitive).is_empty());
        let sibling = RepoFile {
            path: String::from("crates/stage-core/src/evidence_v2.rs"),
            text: String::from("fn other(){ let _ = std::fs::write(\"a\", b\"x\"); }"),
        };
        assert!(!rule_durable_writes(&repo, &sibling).is_empty());
    }

    #[test]
    fn durable_best_effort_fixture_flags_journal_and_store_writes() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let file = RepoFile {
            path: String::from("crates/stage-engine/src/fixture.rs"),
            text: String::from(
                "fn x() {\n    stage_core::error::best_effort(self.append_wal(&journal, &entry), \"journal\");\n    stage_core::error::best_effort(stage_platform::store::write_atomic_private(&path, b\"x\", 0o600), \"store\");\n    stage_core::error::best_effort(file.unlock(), \"lock\");\n}",
            ),
        };
        let findings = rule_durable_best_effort(&repo, &file);
        assert_eq!(
            findings,
            vec![
                String::from("append_wal"),
                String::from("write_atomic_private"),
            ],
            "only durable writes wrapped in best_effort must be flagged"
        );
    }

    #[test]
    fn simulated_backend_fixture_resolves_use_aliases_and_source_consts() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let fake = RepoFile {
            path: String::from("crates/stage-testkit/src/fake_fixture.rs"),
            text: String::from(
                "use ObservationSource::{HostProbe as Probe};\nuse stage_core::observe::REAL_OBSERVATION_SOURCES as REAL;\nfn fake() { let _ = Probe; let _ = REAL; let _ = ObservationPolicy::Real; }",
            ),
        };
        let findings = rule_simulated_backend_claims(&repo, &fake);
        assert_eq!(
            findings,
            vec![
                String::from("ObservationPolicy::Real"),
                String::from("ObservationSource::HostProbe"),
                String::from("REAL_OBSERVATION_SOURCES"),
            ],
            "fake backend alias/const claims must be flagged"
        );
    }

    #[test]
    fn lock_file_removal_fixture_flags_engine_unlink() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let engine = RepoFile {
            path: String::from("crates/stage-engine/src/engine.rs"),
            text: String::from(
                "fn release(stage_lock: &StageLock) { let _ = stage_platform::store::remove_file_if_exists(stage_lock.path()); }",
            ),
        };
        let findings = rule_lock_file_removal(&repo, &engine);
        assert_eq!(
            findings,
            vec![String::from("lock-file-removal:remove_file_if_exists")],
            "removing a stage lock path outside locks.rs must be flagged"
        );
        let locks = RepoFile {
            path: String::from("crates/stage-engine/src/locks.rs"),
            text: String::from("fn cleanup(path: &Path) { let _ = fs::remove_file(path); }"),
        };
        assert!(rule_lock_file_removal(&repo, &locks).is_empty());
    }

    #[test]
    fn ignored_results_fixture_flags_underscore_named_result_bindings() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let file = RepoFile {
            path: String::from("crates/stage-engine/src/fixture.rs"),
            text: String::from(
                "fn compute() -> Result<(), String> { Ok(()) }\nfn x() { let _ignored = compute(); let _guard = Guard {}; }",
            ),
        };
        let findings = rule_ignored_results(&repo, &file);
        assert_eq!(
            findings,
            vec![String::from("compute")],
            "underscore-prefixed binding of a Result must be flagged"
        );
    }

    #[test]
    fn durable_seam_state_fixture_blocks_production_refs_and_ungated_api() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let engine = RepoFile {
            path: String::from("crates/stage-engine/src/engine.rs"),
            text: String::from(
                "fn x() {\n    if stage_core::durable::failure_armed() { let _ = stage_core::durable::crashing(); }\n    let _ = stage_core::durable::take_failure(\"b\");\n    let _ = stage_core::durable::seam::observe(\"b\", stage_core::durable::DurableWriteClass::Authoritative);\n}",
            ),
        };
        let findings = rule_durable_seam_state(&repo, &engine);
        assert!(findings.contains(&String::from("durable-seam-state:failure_armed")));
        assert!(findings.contains(&String::from("durable-seam-state:crashing")));
        assert!(findings.contains(&String::from("durable-seam-state:take_failure")));
        assert!(findings.contains(&String::from("durable-seam-state:seam")));
        let api = RepoFile {
            path: String::from("crates/stage-core/src/durable.rs"),
            text: String::from("pub fn failure_armed() -> bool { false }"),
        };
        let findings = rule_durable_seam_state(&repo, &api);
        assert!(findings.contains(&String::from("durable-seam-api:failure_armed")));
        let gated = RepoFile {
            path: String::from("crates/stage-core/src/durable.rs"),
            text: String::from(
                "#[cfg(any(test, feature = \"fault-injection\"))]\npub fn failure_armed() -> bool { false }",
            ),
        };
        assert!(rule_durable_seam_state(&repo, &gated).is_empty());
        let negated = RepoFile {
            path: String::from("crates/stage-core/src/durable.rs"),
            text: String::from(
                "#[cfg(not(any(test, feature = \"fault-injection\")))]\npub fn failure_armed() -> bool { false }",
            ),
        };
        let findings = rule_durable_seam_state(&repo, &negated);
        assert!(
            findings.contains(&String::from("durable-seam-api:failure_armed")),
            "negated cfg must not count as test-only: {findings:?}"
        );
        let helper = RepoFile {
            path: String::from("crates/stage-core/src/durable.rs"),
            text: String::from("fn helper() -> bool { seam::failure_armed() }"),
        };
        let findings = rule_durable_seam_state(&repo, &helper);
        assert!(findings.contains(&String::from("durable-seam-state:seam")));
        assert!(findings.contains(&String::from("durable-seam-state:failure_armed")));
        let negated_helper = RepoFile {
            path: String::from("crates/stage-core/src/durable.rs"),
            text: String::from(
                "#[cfg(not(any(test, feature = \"fault-injection\")))]\nfn helper() -> bool { seam::failure_armed() }",
            ),
        };
        let findings = rule_durable_seam_state(&repo, &negated_helper);
        assert!(findings.contains(&String::from("durable-seam-state:failure_armed")));
        let gated_helper = RepoFile {
            path: String::from("crates/stage-core/src/durable.rs"),
            text: String::from(
                "#[cfg(any(test, feature = \"fault-injection\"))]\nfn helper() -> bool { seam::failure_armed() }",
            ),
        };
        assert!(
            rule_durable_seam_state(&repo, &gated_helper).is_empty(),
            "gated private helper must stay allowed"
        );
        let impl_helper = RepoFile {
            path: String::from("crates/stage-core/src/durable.rs"),
            text: String::from(
                "struct Wrapper; impl Wrapper { fn helper() -> bool { seam::failure_armed() } }",
            ),
        };
        let findings = rule_durable_seam_state(&repo, &impl_helper);
        assert!(findings.contains(&String::from("durable-seam-state:failure_armed")));
        let trait_helper = RepoFile {
            path: String::from("crates/stage-core/src/durable.rs"),
            text: String::from("trait Helper { fn helper() -> bool { seam::failure_armed() } }"),
        };
        let findings = rule_durable_seam_state(&repo, &trait_helper);
        assert!(findings.contains(&String::from("durable-seam-state:failure_armed")));
        let gated_impl = RepoFile {
            path: String::from("crates/stage-core/src/durable.rs"),
            text: String::from(
                "struct Wrapper; #[cfg(any(test, feature = \"fault-injection\"))] impl Wrapper { fn helper() -> bool { seam::failure_armed() } }",
            ),
        };
        assert!(rule_durable_seam_state(&repo, &gated_impl).is_empty());
    }

    #[test]
    fn redactor_constructor_fixture_flags_out_of_wiring_construction() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let bad = RepoFile {
            path: String::from("crates/staged/src/daemon.rs"),
            text: String::from(
                "fn x() { let _ = stage_core::redact::Redactor::from_env(); let _ = Redactor::new(vec![], vec![]); let _ = boundary_redactor(); crate::config::load_with_redactor(None); let _ = redact_value(&v, \"u\", \"/h\"); let _ = stage_core::redact::redact_str(\"t\", \"u\", \"/h\"); }",
            ),
        };
        let findings = rule_redactor_constructor(&repo, &bad);
        assert_eq!(
            findings,
            vec![
                String::from("redactor-constructor:boundary_redactor"),
                String::from("redactor-constructor:from_env"),
                String::from("redactor-constructor:new"),
                String::from("redactor-constructor:redact_str"),
                String::from("redactor-constructor:redact_value"),
            ],
            "constructing or falling back to a redactor outside wiring must be flagged"
        );
        let wiring = RepoFile {
            path: String::from("crates/stage-platform/src/config.rs"),
            text: String::from(
                "fn redactor_for_config() { let _ = Redactor::new(vec![], vec![]); }",
            ),
        };
        assert!(rule_redactor_constructor(&repo, &wiring).is_empty());
    }

    #[test]
    fn simulated_backend_fixture_cannot_claim_host_observations() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let fake = RepoFile {
            path: String::from("crates/stage-testkit/src/lib.rs"),
            text: String::from("fn fake(){ let _ = ObservationSource::HostProbe; }"),
        };
        let findings = rule_simulated_backend_claims(&repo, &fake);
        assert_eq!(
            findings,
            vec![String::from("ObservationSource::HostProbe")],
            "fake backend claiming host-probe observation must be flagged"
        );
        let honest = RepoFile {
            path: String::from("crates/stage-testkit/src/lib.rs"),
            text: String::from("fn fake(){ let _ = ObservationSource::Simulated; }"),
        };
        assert!(rule_simulated_backend_claims(&repo, &honest).is_empty());
        let real = RepoFile {
            path: String::from("crates/stage-engine/src/platform.rs"),
            text: String::from("fn real(){ let _ = ObservationSource::HostProbe; }"),
        };
        assert!(rule_simulated_backend_claims(&repo, &real).is_empty());
    }

    #[test]
    fn expect_ratchet_counts_expect_attributes_but_not_method_calls() {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let file = RepoFile {
            path: String::from("crates/stage-engine/src/engine.rs"),
            text: String::from(
                "#![expect(clippy::expect_used, reason = \"fixture crate\")]\n#[expect(clippy::unwrap_used, reason = \"fixture\")]\nfn one() {}\n#[cfg_attr(test, expect(clippy::panic, reason = \"fixture cfg\"))]\n#[cfg_attr(test, cfg_attr(unix, expect(clippy::panic, reason = \"nested cfg\")))]\nfn two() { let _ = Some(1).expect(\"method call\"); }\n",
            ),
        };
        let findings = rule_expect_ratchet(&repo, &file);
        assert_eq!(findings.len(), 4);
        assert!(findings.iter().all(|item| item == "expect-attribute"));
        let nested = RepoFile {
            path: String::from("crates/stage-engine/src/engine.rs"),
            text: String::from(
                "#[cfg_attr(test, cfg_attr(unix, expect(clippy::panic, reason = \"nested\")))]\nfn nested() {}\n",
            ),
        };
        assert_eq!(rule_expect_ratchet(&repo, &nested).len(), 1);
        let method_only = RepoFile {
            path: String::from("crates/stage-engine/src/engine.rs"),
            text: String::from("fn x() { let _ = Some(1).expect(\"method call\"); }"),
        };
        assert!(rule_expect_ratchet(&repo, &method_only).is_empty());
        let non_rust = RepoFile {
            path: String::from("docs/example.md"),
            text: String::from("#[expect(clippy::unwrap_used, reason = \"docs\")]"),
        };
        assert!(rule_expect_ratchet(&repo, &non_rust).is_empty());
    }
}

#[cfg(test)]
mod durable_policy_tests2 {
    use super::*;
    fn findings(source: &str) -> Vec<String> {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let file = RepoFile {
            path: String::from("crates/stage-engine/src/engine.rs"),
            text: source.to_owned(),
        };
        rule_durable_writes(&repo, &file)
    }
    #[test]
    fn durable_write_rule_catches_extended_bypasses() {
        assert!(findings(
            "use std::fs::File; fn x(){ let _ = File::options().write(true).open(\"a\"); }"
        )
        .contains(&String::from("File::options")));
        assert!(
            findings("use tokio::fs; fn x(){ let _ = fs::write(\"a\", b\"x\"); }")
                .contains(&String::from("tokio::fs::write"))
        );
        assert!(findings("use std::fs::File; fn x(){ let mut f = File::open(\"a\").unwrap(); f.write_all(b\"x\"); }").contains(&String::from("File::write_all")));
        assert!(
            findings("fn x(){ use std::fs::write as w; w(\"a\", b\"x\"); }")
                .contains(&String::from("std::fs::write"))
        );
        assert!(
            findings("use std::fs::*; fn x(){ let _ = write(\"a\", b\"x\"); }")
                .contains(&String::from("std::fs::write"))
        );
        assert!(findings("fn broken( {").contains(&String::from("parse-error")));
        assert!(
            findings("fn x(){ custom_macro!(std::fs::write(\"a\", b\"x\")); }")
                .contains(&String::from("macro-unparsed"))
        );
        assert!(findings("use std::fs::File; use std::io::Write; fn x(){ let mut f = File::create(\"a\").unwrap(); write!(f, \"x\").unwrap(); }").contains(&String::from("write!")));
        assert!(findings("use std::fs::OpenOptions; use std::io::Write; fn x(){ let mut f = OpenOptions::new().write(true).open(\"a\").unwrap(); writeln!(f, \"x\").unwrap(); }").contains(&String::from("writeln!")));
        assert!(findings("use std::fs::File; use std::io::Write; fn x(){ let mut f = File::create(\"a\").unwrap(); std::io::Write::write_all(&mut f, b\"x\").unwrap(); }").contains(&String::from("std::io::Write::write_all")));
        assert!(findings("use std::fs::File; fn x(){ let mut f = File::open(\"a\").unwrap(); let _ = std::io::Write::write(&mut f, b\"x\"); }").contains(&String::from("std::io::Write::write")));
        let opts = findings("use std::fs::OpenOptions; fn x(){ let _ = OpenOptions::new().read(true).write(true).open(\"a\"); }");
        assert!(
            opts.contains(&String::from("OpenOptions::write")),
            "{opts:?}"
        );
        assert!(!opts.contains(&String::from("File::write")), "{opts:?}");
        assert!(findings("fn x(){ use std::io::Write as W; let mut f = std::fs::File::create(\"a\").unwrap(); W::write_all(&mut f, b\"x\").unwrap(); }").contains(&String::from("std::io::Write::write_all")));
    }
}

#[cfg(test)]
mod private_dir_policy_tests {
    use super::*;

    fn findings(path: &str, source: &str) -> Vec<String> {
        let repo = Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        };
        let file = RepoFile {
            path: path.to_owned(),
            text: source.to_owned(),
        };
        rule_private_dir_creation(&repo, &file)
    }

    #[test]
    fn private_dir_rule_rejects_raw_directory_creation_variants() {
        let cases = [
            "fn x(){ std::fs::create_dir_all(\"a\").unwrap(); }",
            "use std::fs; fn x(){ fs::create_dir(\"a\").unwrap(); }",
            "use std::fs as f; fn x(){ f::create_dir_all(\"a\").unwrap(); }",
            "fn x(){ let _ = std::fs::DirBuilder::new(); }",
            "use std::fs::DirBuilder as DB; fn x(){ let _ = DB::new(); }",
            "mod m { use std::fs as f; fn x(){ f::create_dir_all(\"a\").unwrap(); } }",
            "fn x(){ use std::fs as f; f::create_dir_all(\"a\").unwrap(); }",
            "fn x(){ use std::fs::DirBuilder as DB; let _ = DB::new(); }",
            "type B = std::fs::DirBuilder; fn x(){ let _ = B::new(); }",
            "fn x(){ type B = std::fs::DirBuilder; let _ = B::new(); }",
            "use std::fs::DirBuilder as D; type B = D; fn x(){ let _ = B::new(); }",
            "macro_rules! m { () => { std::fs::create_dir_all(\"a\") } }",
            "macro_rules! b { () => { std::fs::DirBuilder::new() } }",
            "m!(std::fs::create_dir_all(\"a\"));",
            "fn x(){ nix::sys::stat::mkdirat(&d, name, mode); }",
            "use nix::sys::stat::mkdirat as md; fn x(){ md(&d, name, mode); }",
        ];
        for case in cases {
            assert!(
                !findings("crates/stage-engine/src/engine.rs", case).is_empty(),
                "red fixture must be rejected: {case}"
            );
        }
    }

    #[test]
    fn private_dir_rule_allows_store_primitive_callers_and_test_only_code() {
        assert!(findings(
            "crates/stage-engine/src/engine.rs",
            "fn x(){ stage_platform::store::ensure_private_dir(path).unwrap(); }"
        )
        .is_empty());
        assert!(findings(
            "crates/stage-engine/src/engine.rs",
            "#[cfg(test)] mod tests { fn helper(){ std::fs::create_dir_all(\"a\").unwrap(); } }"
        )
        .is_empty());
        assert!(findings(
            "crates/stage-platform/src/store.rs",
            "fn x(){ std::fs::create_dir_all(\"a\").unwrap(); }"
        )
        .is_empty());
    }
}

#[cfg(test)]
mod test_hygiene_policy_tests {
    use super::*;

    fn repo() -> Repo {
        Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        }
    }

    #[test]
    fn test_socket_timeout_rule_rejects_late_timeouts_and_allows_shared_helpers() {
        let repo = repo();
        let late = RepoFile {
            path: String::from("crates/foo/tests/contract.rs"),
            text: String::from(
                "fn late(stream: &UnixStream) { stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap(); }",
            ),
        };
        assert_eq!(
            rule_test_socket_timeouts(&repo, &late),
            vec![String::from("set_read_timeout")],
            "integration test calls outside connect/accept helpers must be flagged"
        );
        let late_module = RepoFile {
            path: String::from("crates/foo/src/main.rs"),
            text: String::from(
                "#[cfg(test)] mod tests { fn late(s: &UnixStream) { s.set_write_timeout(Some(Duration::from_secs(1))).unwrap(); } }",
            ),
        };
        assert_eq!(
            rule_test_socket_timeouts(&repo, &late_module),
            vec![String::from("set_write_timeout")],
            "test module calls outside shared helpers must be flagged"
        );
        let late_test_fn = RepoFile {
            path: String::from("crates/foo/src/main.rs"),
            text: String::from(
                "#[test] fn late(s: &UnixStream) { s.set_read_timeout(None).unwrap(); }",
            ),
        };
        assert_eq!(
            rule_test_socket_timeouts(&repo, &late_test_fn),
            vec![String::from("set_read_timeout")],
            "#[test] calls outside shared helpers must be flagged"
        );
        let helper = RepoFile {
            path: String::from("crates/foo/tests/contract.rs"),
            text: String::from(
                "fn connect(p: &Path) -> UnixStream { let stream = UnixStream::connect(p).unwrap(); stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap(); stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap(); stream }",
            ),
        };
        assert!(
            rule_test_socket_timeouts(&repo, &helper).is_empty(),
            "connect helper is the shared timeout setup point"
        );
        let accept = RepoFile {
            path: String::from("crates/foo/tests/contract.rs"),
            text: String::from(
                "fn accept_with_timeouts(l: &UnixListener) -> Option<UnixStream> { let (s, _) = l.accept().ok()?; s.set_read_timeout(Some(Duration::from_secs(5))).ok()?; s.set_write_timeout(Some(Duration::from_secs(5))).ok()?; Some(s) }",
            ),
        };
        assert!(
            rule_test_socket_timeouts(&repo, &accept).is_empty(),
            "accept helper is the shared timeout setup point"
        );
        let production = RepoFile {
            path: String::from("crates/foo/src/client.rs"),
            text: String::from(
                "fn call(s: &UnixStream) { s.set_read_timeout(Some(Duration::from_secs(5))).unwrap(); }",
            ),
        };
        assert!(
            rule_test_socket_timeouts(&repo, &production).is_empty(),
            "production socket setup is outside the test policy"
        );
    }

    #[test]
    fn test_sleep_sync_rule_rejects_disguised_channel_waits() {
        let repo = repo();
        let late = RepoFile {
            path: String::from("crates/foo/tests/contract.rs"),
            text: String::from(
                "fn wait(receiver: Receiver<()>) { let _ = receiver.recv_timeout(Duration::from_millis(400)); }",
            ),
        };
        assert_eq!(
            rule_test_sleep_sync(&repo, &late),
            vec![String::from("recv_timeout")],
            "recv_timeout on a test channel must be flagged as a disguised sleep"
        );
        let spin = RepoFile {
            path: String::from("crates/foo/tests/contract.rs"),
            text: String::from(
                "fn wait(path: &Path) { while !path.exists() { std::thread::yield_now(); std::hint::spin_loop(); } }",
            ),
        };
        assert_eq!(
            rule_test_sleep_sync(&repo, &spin),
            vec![String::from("spin_loop"), String::from("yield_now")],
            "yield_now/spin_loop busy-spin polling in tests must be flagged"
        );
        let module = RepoFile {
            path: String::from("crates/foo/src/lib.rs"),
            text: String::from(
                "#[cfg(test)] mod tests { fn wait(rx: Receiver<()>) { let _ = rx.recv_deadline(Instant::now()); } }",
            ),
        };
        assert_eq!(
            rule_test_sleep_sync(&repo, &module),
            vec![String::from("recv_deadline")],
            "recv_deadline in a test module must be flagged"
        );
        let blocking = RepoFile {
            path: String::from("crates/foo/tests/contract.rs"),
            text: String::from("fn wait(receiver: Receiver<()>) { let _ = receiver.recv(); }"),
        };
        assert!(
            rule_test_sleep_sync(&repo, &blocking).is_empty(),
            "blocking channel synchronization on an observable sender is allowed"
        );
        let production = RepoFile {
            path: String::from("crates/foo/src/lib.rs"),
            text: String::from(
                "fn wait(rx: &Receiver<()>) { let _ = rx.recv_timeout(Duration::from_millis(400)); }",
            ),
        };
        assert!(
            rule_test_sleep_sync(&repo, &production).is_empty(),
            "production code is outside the test policy"
        );
    }
}

#[cfg(test)]
mod test_runtime_dir_policy_tests {
    use super::*;

    fn repo() -> Repo {
        Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        }
    }

    #[test]
    fn test_runtime_dir_rule_rejects_derived_or_literal_paths_and_allows_helper_output() {
        let repo = repo();
        let derived = RepoFile {
            path: String::from("crates/foo/tests/cli.rs"),
            text: String::from(
                "fn run(root: &Path) { Command::new(\"stage\").env(\"XDG_RUNTIME_DIR\", root.join(\"run\")); }",
            ),
        };
        assert_eq!(
            rule_test_runtime_dir(&repo, &derived),
            vec![String::from("env:XDG_RUNTIME_DIR")],
            "derived XDG_RUNTIME_DIR must be rejected"
        );
        let literal = RepoFile {
            path: String::from("crates/foo/src/main.rs"),
            text: String::from(
                "#[cfg(test)] mod tests { fn run() { Command::new(\"stage\").env(\"XDG_RUNTIME_DIR\", \"/tmp/x\"); } }",
            ),
        };
        assert_eq!(
            rule_test_runtime_dir(&repo, &literal),
            vec![String::from("env:XDG_RUNTIME_DIR")],
            "literal XDG_RUNTIME_DIR in a test module must be rejected"
        );
        let set_var = RepoFile {
            path: String::from("crates/foo/tests/cli.rs"),
            text: String::from(
                "fn run(root: &Path) { std::env::set_var(\"XDG_RUNTIME_DIR\", root); }",
            ),
        };
        assert_eq!(
            rule_test_runtime_dir(&repo, &set_var),
            vec![String::from("set_var:XDG_RUNTIME_DIR")],
            "set_var XDG_RUNTIME_DIR must be rejected"
        );
        let helper = RepoFile {
            path: String::from("crates/foo/tests/cli.rs"),
            text: String::from(
                "fn run(root: &ShortTempRoot) { Command::new(\"stage\").env(\"XDG_RUNTIME_DIR\", root.runtime_dir()); }",
            ),
        };
        assert!(
            rule_test_runtime_dir(&repo, &helper).is_empty(),
            "helper runtime_dir output is the allowed source"
        );
        let production = RepoFile {
            path: String::from("crates/foo/src/main.rs"),
            text: String::from(
                "fn run(root: &Path) { Command::new(\"stage\").env(\"XDG_RUNTIME_DIR\", root.join(\"run\")); }",
            ),
        };
        assert!(
            rule_test_runtime_dir(&repo, &production).is_empty(),
            "production code is outside the test policy"
        );
    }
}

#[cfg(test)]
mod test_subscription_clock_policy_tests {
    use super::*;

    fn repo() -> Repo {
        Repo {
            files: Vec::new(),
            paths: BTreeSet::new(),
        }
    }

    #[test]
    fn subscription_clock_rule_requires_manual_clock_below_threshold() {
        let repo = repo();
        let real = RepoFile {
            path: String::from("crates/foo/tests/contract.rs"),
            text: String::from(
                "fn real_test() { let _request = json!({\"op\":\"events.subscribe\",\"params\":{\"wait_ms\":150,\"heartbeat_ms\":40}}); }",
            ),
        };
        assert_eq!(
            rule_test_subscription_clock(&repo, &real),
            vec![
                String::from("heartbeat_ms<2000"),
                String::from("wait_ms<2000"),
            ],
            "short real-clock wait/heartbeat literals must be rejected"
        );
        let module = RepoFile {
            path: String::from("crates/foo/src/main.rs"),
            text: String::from(
                "#[cfg(test)] mod tests { #[test] fn real() { let _ = serde_json::json!({\"params\":{\"wait_ms\": 100}}); } }",
            ),
        };
        assert_eq!(
            rule_test_subscription_clock(&repo, &module),
            vec![String::from("wait_ms<2000")],
            "test module short wait literal without manual clock must be rejected"
        );
        let manual = RepoFile {
            path: String::from("crates/foo/tests/contract.rs"),
            text: String::from(
                "fn manual_test() { let (_h, _clock) = start_harness_with_manual_clock(\"x\"); let _ = json!({\"params\":{\"wait_ms\":150,\"heartbeat_ms\":40}}); }",
            ),
        };
        assert!(
            rule_test_subscription_clock(&repo, &manual).is_empty(),
            "manual-clock harness allows short wait/heartbeat literals"
        );
        let high = RepoFile {
            path: String::from("crates/foo/tests/contract.rs"),
            text: String::from(
                "fn long_test() { let _ = json!({\"params\":{\"wait_ms\":2000,\"heartbeat_ms\":2000}}); }",
            ),
        };
        assert!(
            rule_test_subscription_clock(&repo, &high).is_empty(),
            "threshold values are not flagged for real-clock tests"
        );
        let production = RepoFile {
            path: String::from("crates/foo/src/main.rs"),
            text: String::from(
                "fn production() { let _ = json!({\"params\":{\"wait_ms\":150}}); }",
            ),
        };
        assert!(
            rule_test_subscription_clock(&repo, &production).is_empty(),
            "production code is outside the test policy"
        );
    }
}

#[cfg(test)]
mod console_session_rule_tests {
    use super::match_console_session_invocation;

    #[test]
    fn console_session_rule_flags_osascript_apple_events_and_loginwindow_logout() {
        for text in [
            "Command::new(\"/usr/bin/osascript\").arg(\"-e\");",
            "let script = \"tell application \\\"loginwindow\\\" to «event aevtrlgo»\";",
            "tell application \"loginwindow\" to «event aevtrlgo»",
            "NSAppleScript::new()",
        ] {
            let findings = match_console_session_invocation("crates/stage/src/x.rs", text);
            assert!(!findings.is_empty(), "expected red fixture for: {text}");
        }
        assert!(match_console_session_invocation(
            "crates/stage/src/x.rs",
            "probe loginwindow process via ps -axo uid=,comm="
        )
        .is_empty());
        assert!(
            match_console_session_invocation("docs/notes.md", "osascript is forbidden").is_empty()
        );
    }
}

#[cfg(test)]
mod stage_env_rule_tests {
    use super::*;

    fn file(path: &str, text: &str) -> RepoFile {
        RepoFile {
            path: path.to_owned(),
            text: text.to_owned(),
        }
    }

    #[test]
    fn driver_client_env_is_allowed_only_in_the_cli_entry_point() {
        let read = r#"let a = env_path("STAGE_DRIVER_SOCK"); let b = std::env::var_os("STAGE_DRIVER_TOKEN_FILE");"#;
        assert!(match_stage_env_selection("crates/stage-driver/src/main.rs", read).is_empty());
        assert_eq!(
            match_stage_env_selection("crates/stage-driver/src/agent.rs", read).len(),
            2
        );
        assert_eq!(
            match_stage_env_selection("crates/stage/src/main.rs", read).len(),
            2
        );
    }

    #[test]
    fn stage_env_rule_flags_selection_env_reads_and_allows_documented_selectors() {
        let product = file(
            "crates/stage/src/main.rs",
            r#"
                let a = std::env::var("STAGE_HELPER_BIN");
                let b = std::env::var_os("STAGE_INSTALL_LAYOUT");
                let c = env_path("STAGE_VIEWERD_BIN");
                let d = non_empty_env("STAGE_PROFILE_HASH");
                let ok = std::env::var("STAGE_CONFIG");
                let other = std::env::var("HOME");
                let set = format!("STAGE_MODE={}", 1);
            "#,
        );
        let findings = match_stage_env_selection(&product.path, &product.text);
        assert_eq!(
            findings,
            vec![
                String::from("STAGE_HELPER_BIN"),
                String::from("STAGE_INSTALL_LAYOUT"),
                String::from("STAGE_VIEWERD_BIN"),
                String::from("STAGE_PROFILE_HASH"),
            ]
        );
        let allowed_only = file(
            "crates/stage-input/src/main.rs",
            r#"let _ = std::env::var("STAGE_CONFIG"); let _ = std::env::var("STAGE_INPUT_SCALE");"#,
        );
        assert!(match_stage_env_selection(&allowed_only.path, &allowed_only.text).is_empty());
        let test_file = file(
            "crates/stage/tests/cli_contract.rs",
            r#"let _ = std::env::var("STAGE_HELPER_BIN");"#,
        );
        assert!(match_stage_env_selection(&test_file.path, &test_file.text).is_empty());
    }
}
