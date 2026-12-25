use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Version 2: key/value rules span lines through bounded carry state ([`ScrubCarry`]).
/// Version 3: the redaction contract's line-local classes (env names, HTTP auth/cookies, URL
/// userinfo and signed queries, vendor tokens, JWTs, shell credential flags) and the
/// block-structured carry rules (block scalars, PEM bodies, escaped line breaks).
/// Version 4: `#…` values and block-scalar header tokens are redacted (keeping the key or
/// block pending).
/// Version 5: `-p` after a database client anywhere on the line (any case, after a prompt,
/// trace marker, `sudo`, `exec`, a quoted shell string, `RUN`) is a password flag again; `login` counts
/// only as a registry subcommand (`docker|podman|oras|helm registry login`).
pub const REDACTION_RULES_VERSION: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReport {
    pub rules_version: u32,
    pub applied_at: u64,
    pub counts_by_rule: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKey {
    Secret,
    ApiKey,
    Bearer,
    /// `Authorization:` ended the line: the whole next line is the credential.
    Auth,
}

/// Bounded (O(1)) state threaded between consecutive blocks of one text so streamed
/// redaction equals whole-text redaction.
///
/// * `pending`: the previous non-blank line ended in a key (`password`, `api key:`,
///   `Authorization: Bearer`); the first value on the next non-blank line is the secret.
/// * `open_quote`: a secret's quoted value did not close on its line; following lines are
///   redacted up to the closing quote. There is no line cap: past any cap the only safe
///   behaviour is to keep redacting, and holding the state costs nothing.
/// * `list`: the claimed value was a `-` list item; sibling items are secrets as well.
/// * `names`: account names discovered from `/Users/<name>` paths, redacted from then on.
///
/// A fresh (default) carry is what every non-streaming call starts from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubCarry {
    names: std::collections::BTreeSet<String>,
    pending: Option<PendingKey>,
    open_quote: Option<u8>,
    /// A secret key's value was a YAML list item at this indent: following `-` items at the
    /// same or deeper indent are values too, until a line that is not a list item.
    list: Option<(PendingKey, usize)>,
    /// Bytes already consumed on the current line by a previous block that ended mid-line,
    /// so indentation is measured the same whether or not the text was cut.
    col: usize,
    /// Indentation of the current line (measured at its first non-blank byte), kept across
    /// mid-line block cuts. `None` while the line is still all whitespace.
    line_indent: Option<usize>,
    /// A secret key opened a YAML block scalar at this indent: every more-indented line is
    /// part of the secret.
    block: Option<usize>,
    /// Inside a private-key block: every line up to the END marker is key material.
    pem: bool,
}

impl ScrubCarry {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone)]
pub struct Redactor {
    home_paths: Vec<String>,
    users: Vec<String>,
    user_res: Vec<Regex>,
    host_res: Vec<Regex>,
    known_secrets: Vec<String>,
}

fn bearer_header_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(authorization[^\S\n]*[:=][^\S\n]*bearer[^\S\n]+)[A-Za-z0-9._~+/=-]+").ok()
    })
    .as_ref()
}

fn bearer_any_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bbearer[^\S\n]+[A-Za-z0-9._~+/=-]+").ok())
        .as_ref()
}

fn sk_secret_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bsk[-_][A-Za-z0-9._-]{3,}").ok())
        .as_ref()
}

fn secret_kv_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b([A-Za-z0-9_-]*(?:password|passwd|secret|token|credentials?|private[ _-]?key)[A-Za-z0-9_-]*)("?)([^\S\n]*[:=][^\S\n]*|[^\S\n]+)("[^"\n]*"|'[^'\n]*'|"[^\n]*|'[^\n]*|[^\s,;}\]]+)"#)
            .ok()
    })
    .as_ref()
}

fn api_key_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(x[-_]?api[-_]?keys?|api[ _-]?keys?|apikeys?)\b("?)([^\S\n]*[:=][^\S\n]*|[^\S\n]+)("[^"\n]*"|'[^'\n]*'|"[^\n]*|'[^\n]*|[^\s,;}\]]+)"#)
            .ok()
    })
    .as_ref()
}

/// First value on a continuation line after a key that ended the previous line.
fn pending_value_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^([^\S\n]*(?:[:=][^\S\n]*)?)("[^"\n]*"|'[^'\n]*'|"[^\n]*|'[^\n]*|[^\s,;}\]]+)"#,
        )
        .ok()
    })
    .as_ref()
}

fn pending_bearer_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([^\S\n]*)[A-Za-z0-9._~+/=-]+").ok())
        .as_ref()
}

fn trailing_secret_key_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b[A-Za-z0-9_-]*(?:password|passwd|secret|token|credentials?|private[ _-]?key)[A-Za-z0-9_-]*"?[^\S\n]*[:=]?[^\S\n]*$"#)
            .ok()
    })
    .as_ref()
}

fn trailing_api_key_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:x[-_]?api[-_]?keys?|api[ _-]?keys?|apikeys?)\b"?[^\S\n]*[:=]?[^\S\n]*$"#,
        )
        .ok()
    })
    .as_ref()
}

fn trailing_auth_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\b(?:proxy-)?authorization"?[^\S\n]*[:=]?[^\S\n]*$"#).ok())
        .as_ref()
}

fn escape_break_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\\[nrt]").ok()).as_ref()
}

/// A YAML block-scalar header value (`|`, `>`, `|-`, `>+2`, ...).
fn is_block_header(value: &str) -> bool {
    let mut chars = value.chars();
    matches!(chars.next(), Some('|' | '>'))
        && chars.all(|c| matches!(c, '+' | '-') || c.is_ascii_digit())
}

/// A line that opens a PEM-style private key block that does not close on the same line.
fn opens_pem(line: &str) -> bool {
    line.rfind("-----BEGIN ").is_some_and(|index| {
        let rest = &line[index..];
        rest.contains("PRIVATE KEY") && !rest.contains("-----END")
    })
}

fn trailing_bearer_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bbearer[^\S\n]*$").ok())
        .as_ref()
}

/// Line-local rules of the redaction contract. Each pattern is confined to one line (no
/// pattern contains `\n`), so per-line and whole-text scrubbing are identical.
fn line_rules() -> &'static [(&'static str, Regex, &'static str)] {
    static RULES: OnceLock<Vec<(&'static str, Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        const VALUE_NOT_BLOCK: &str = r#""[^"\n]*"|'[^'\n]*'|[^\s,;}\]"'|>][^\s,;}\]"']*|[|>][^\s,;}\]"']+"#;
        // A bare `|` or `>` is a YAML block-scalar header, not a value (the carry handles it).
        let env = format!(
            r#"(?i)(\b(?:(?:[A-Za-z0-9]+[_-])*(?:pass|pwd|auth|credentials?)|(?:[A-Za-z0-9]+[_-])+key)"?[^\S\n]*[:=][^\S\n]*)(?:{VALUE_NOT_BLOCK})"#
        );
        let table: [(&'static str, String, &'static str); 8] = [
            ("env_secret", env, "${1}<REDACTED>"),
            (
                "http_auth_scheme",
                String::from(
                    r"(?i)(\b(?:proxy-)?authorization[^\S\n]*[:=][^\S\n]*(?:basic|digest|negotiate|ntlm|token|aws4-hmac-sha256)[^\S\n]+)[^\n]+",
                ),
                "${1}<REDACTED>",
            ),
            (
                "http_cookie",
                String::from(r"(?i)(\b(?:set-)?cookie[^\S\n]*[:=][^\S\n]*)[^\n]+"),
                "${1}<REDACTED>",
            ),
            (
                "url_query_secret",
                String::from(
                    r"(?i)([?&;][A-Za-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|signature|credential|sig|code|key)=)[^&\s#\x22']+",
                ),
                "${1}<REDACTED>",
            ),
            (
                "jwt",
                String::from(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
                "<REDACTED>",
            ),
            (
                "vendor_token",
                String::from(
                    r"\b(?:gh[pousr]_[A-Za-z0-9]{6,}|github_pat_[A-Za-z0-9_]{10,}|glpat-[A-Za-z0-9_-]{6,}|xox[abprs]-[A-Za-z0-9-]{6,}|(?:AKIA|ASIA)[A-Z0-9]{12,})",
                ),
                "<REDACTED>",
            ),
            (
                "shell_user_flag",
                String::from(
                    r#"((?:^|[^\S\n])(?:-u|--user)(?:[^\S\n]+|=)['"]?[^\s:'"]+:)[^\s'"]+"#,
                ),
                "${1}<REDACTED>",
            ),
            (
                "shell_p_flag",
                String::from(
                    r#"(?i)((?:^|[\s$#%>+;&|"'`(/])(?:mysql\w*|mariadb\w*|psql|sshpass|mongo\w*|redis-cli|pg_\w+|(?:docker|podman|oras|helm[^\S\n]+registry)[^\S\n]+login)\b[^\n]*?[^\S\n]-p[^\S\n]*)[^\s-]\S*"#,
                ),
                "${1}<REDACTED>",
            ),
        ];
        table
            .into_iter()
            .filter_map(|(name, pattern, replacement)| {
                Regex::new(&pattern)
                    .ok()
                    .map(|regex| (name, regex, replacement))
            })
            .collect()
    })
}

/// URL userinfo (`user:password` before the host): runs before the email rule, which would
/// otherwise take the password and host for an address.
fn url_userinfo_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(@)").ok())
        .as_ref()
}

fn temp_path_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:/private)?(?:/tmp/[^\s"',;)}\]]+|/var/folders/[^\s"',;)}\]]+)"#).ok()
    })
    .as_ref()
}

fn private_host_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b").ok()
    })
    .as_ref()
}

fn email_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").ok())
        .as_ref()
}

fn generic_user_path_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"/(?:Users|home)/([A-Za-z0-9._-]+)").ok())
        .as_ref()
}

fn local_hostname_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.local\b").ok())
        .as_ref()
}

fn external_id_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:sess|session|chat|conv|window|win)[-_][A-Za-z0-9._-]{3,}\b").ok()
    })
    .as_ref()
}

fn sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    // Schema/provenance metadata containers list secret *names* or cleanup flags, not values.
    if matches!(lower.as_str(), "secrets" | "temp_secrets_removed") {
        return false;
    }
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "private_key",
        "apikey",
        "api-key",
        "authorization",
        "credential",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn normalize_identities(home_paths: Vec<String>, users: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut homes: Vec<String> = home_paths
        .into_iter()
        .map(|path| path.trim().trim_end_matches('/').to_owned())
        .filter(|path| !path.is_empty())
        .collect();
    homes.sort_by_key(|path| std::cmp::Reverse(path.len()));
    homes.dedup();
    let mut all_users: Vec<String> = users
        .into_iter()
        .map(|user| user.trim().to_owned())
        .filter(|user| !user.is_empty())
        .collect();
    for home in &homes {
        for prefix in ["/Users/", "/home/"] {
            if let Some(name) = home.strip_prefix(prefix) {
                let name = name.split('/').next().unwrap_or("");
                if !name.is_empty() && name != "Shared" {
                    all_users.push(name.to_owned());
                }
            }
        }
    }
    all_users.sort();
    all_users.dedup();
    (homes, all_users)
}

fn build_user_res(users: &[String]) -> Vec<Regex> {
    users
        .iter()
        .filter_map(|user| Regex::new(&format!(r"(?i)\b{}\b", regex::escape(user))).ok())
        .collect()
}

/// Discover account names and home paths embedded in configured manifest values.
pub fn extract_identities(value: &Value) -> (Vec<String>, Vec<String>) {
    fn visit(text: &str, homes: &mut Vec<String>, users: &mut Vec<String>) {
        if let Some(re) = generic_user_path_re() {
            for caps in re.captures_iter(text) {
                let matched = caps[0].to_owned();
                let name = caps[1].to_owned();
                if name == "Shared" && matched.starts_with("/Users/") {
                    continue;
                }
                if !name.is_empty() {
                    users.push(name);
                    homes.push(matched);
                }
            }
        }
    }
    fn walk(value: &Value, homes: &mut Vec<String>, users: &mut Vec<String>) {
        match value {
            Value::String(text) => visit(text, homes, users),
            Value::Array(items) => {
                for item in items {
                    walk(item, homes, users);
                }
            }
            Value::Object(object) => {
                for item in object.values() {
                    walk(item, homes, users);
                }
            }
            _ => {}
        }
    }
    let mut homes = Vec::new();
    let mut users = Vec::new();
    walk(value, &mut homes, &mut users);
    homes.sort();
    homes.dedup();
    users.sort();
    users.dedup();
    (homes, users)
}

fn bump(counts: &mut BTreeMap<String, u64>, rule: &str, by: u64) {
    if by > 0 {
        *counts.entry(String::from(rule)).or_insert(0) += by;
    }
}

/// True when a quoted value (first byte `"` or `'`) did not close on its line.
fn value_is_unclosed_quote(value: &str) -> Option<u8> {
    let first = *value.as_bytes().first()?;
    if first != b'"' && first != b'\'' {
        return None;
    }
    if value.len() == 1 || value.as_bytes().last() != Some(&first) {
        Some(first)
    } else {
        None
    }
}

fn split_eol(raw: &str) -> (&str, &str) {
    let body_end = raw.strip_suffix('\n').map_or(raw.len(), str::len);
    let body_end = raw[..body_end]
        .strip_suffix('\r')
        .map_or(body_end, str::len);
    raw.split_at(body_end)
}

/// Apply the key/value secret rules line by line, threading `carry` between lines.
fn scrub_secret_lines(
    text: &str,
    carry: &mut ScrubCarry,
    counts: &mut BTreeMap<String, u64>,
) -> String {
    let mut out = String::with_capacity(text.len());
    for raw in text.split_inclusive('\n') {
        let (body, eol) = split_eol(raw);
        if carry.col == 0 {
            carry.line_indent = None;
        }
        scrub_physical_line(body, carry, counts, &mut out);
        out.push_str(eol);
        carry.col = if raw.ends_with('\n') {
            0
        } else {
            carry.col + raw.len()
        };
    }
    out
}

/// One physical line. The JSON escapes `\n`, `\r` and `\t` inside a string count as line
/// breaks for separators and continuations, so the line is scrubbed segment by segment with
/// one carry.
fn scrub_physical_line(
    body: &str,
    carry: &mut ScrubCarry,
    counts: &mut BTreeMap<String, u64>,
    out: &mut String,
) {
    let Some(escapes) = escape_break_re().filter(|re| re.is_match(body)) else {
        scrub_secret_line(body, carry, counts, out);
        return;
    };
    let mut last = 0;
    let mut first = true;
    for found in escapes.find_iter(body) {
        if !first {
            carry.col = 0;
            carry.line_indent = None;
        }
        first = false;
        scrub_secret_line(&body[last..found.start()], carry, counts, out);
        out.push_str(found.as_str());
        last = found.end();
    }
    carry.col = 0;
    carry.line_indent = None;
    scrub_secret_line(&body[last..], carry, counts, out);
}

fn scrub_secret_line(
    body: &str,
    carry: &mut ScrubCarry,
    counts: &mut BTreeMap<String, u64>,
    out: &mut String,
) {
    let trimmed_body = body.trim_start();
    let lead = body.len() - trimmed_body.len();
    let indent = match carry.line_indent {
        Some(known) => known,
        None => {
            if !trimmed_body.is_empty() {
                carry.line_indent = Some(carry.col + lead);
            }
            carry.col + lead
        }
    };
    if trimmed_body.is_empty() {
        // Blank lines keep any pending key, open quote, list, block scalar or key block.
        out.push_str(body);
        return;
    }
    if carry.pem {
        carry.pending = None;
        if body.contains("-----END") {
            carry.pem = false;
            out.push_str(body);
        } else {
            out.push_str(&body[..lead]);
            out.push_str("<REDACTED>");
            bump(counts, "private_key", 1);
        }
        return;
    }
    if carry.open_quote.is_none() {
        if let Some(block_indent) = carry.block {
            if indent > block_indent {
                out.push_str(&body[..lead]);
                out.push_str("<REDACTED>");
                bump(counts, "secret_kv", 1);
                return;
            }
            carry.block = None;
        }
    }
    let mut rest = body;
    let mut pending_kind = None;
    if let Some(quote) = carry.open_quote {
        out.push_str("<REDACTED>");
        bump(counts, "secret_kv", 1);
        match rest.bytes().position(|byte| byte == quote) {
            Some(index) => {
                carry.open_quote = None;
                rest = &rest[index + 1..];
            }
            None => return,
        }
    } else {
        pending_kind = carry.pending.take();
        // An explicit pending key (e.g. after a block cut between `-` and its value) takes
        // priority and leaves the list state alone.
        if let (None, Some((kind, list_indent))) = (pending_kind, carry.list) {
            let is_item = trimmed_body.starts_with('-') && indent >= list_indent;
            // A list of maps: the nested lines hold values as well.
            let nested = indent > list_indent;
            if is_item || nested || trimmed_body.starts_with('#') {
                pending_kind.get_or_insert(kind);
            } else {
                carry.list = None;
            }
        }
    }
    let mut line = rest.to_owned();
    let mut forced_pending = None;
    for (name, regex, replacement) in line_rules() {
        if regex.is_match(&line) {
            bump(counts, name, regex.find_iter(&line).count() as u64);
            line = regex.replace_all(&line, *replacement).into_owned();
        }
    }
    let simple: [(&str, Option<&Regex>, &str); 3] = [
        ("bearer_header", bearer_header_re(), "${1}<REDACTED>"),
        ("bearer", bearer_any_re(), "Bearer <REDACTED>"),
        ("sk_key", sk_secret_re(), "<REDACTED>"),
    ];
    for (name, regex, replacement) in simple {
        let Some(regex) = regex else {
            continue;
        };
        if regex.is_match(&line) {
            bump(counts, name, regex.find_iter(&line).count() as u64);
            line = regex.replace_all(&line, replacement).into_owned();
        }
    }
    for (name, regex) in [("secret_kv", secret_kv_re()), ("api_key", api_key_re())] {
        let Some(regex) = regex else {
            continue;
        };
        if !regex.is_match(&line) {
            continue;
        }
        let mut found = 0u64;
        let mut open = None;
        let mut comment_key = None;
        let mut block_header = false;
        line = regex
            .replace_all(&line, |caps: &regex::Captures| {
                // A bare separator is the key's own `=`/`:` (value on the next line), not a
                // value; leave it for the pending-key state.
                if caps[4].bytes().all(|byte| byte == b':' || byte == b'=') {
                    return caps[0].to_owned();
                }
                // A block-scalar header opens a secret block: the lines under it are the value.
                // The header token itself is redacted too (fail-safe).
                if is_block_header(&caps[4]) {
                    block_header = true;
                    found += 1;
                    return format!("{}{}{}<REDACTED>", &caps[1], &caps[2], &caps[3]);
                }
                // A value starting with `#` may be a comment: the key stays pending for the
                // next line. A bare `#` is left visible; `#text` may be the value itself and is
                // redacted as well (fail-safe).
                if caps[4].starts_with('#') {
                    comment_key = Some(if name == "api_key" {
                        PendingKey::ApiKey
                    } else {
                        PendingKey::Secret
                    });
                    if &caps[4] == "#" {
                        return caps[0].to_owned();
                    }
                    found += 1;
                    return format!("{}{}{}<REDACTED>", &caps[1], &caps[2], &caps[3]);
                }
                found += 1;
                open = value_is_unclosed_quote(&caps[4]);
                format!("{}{}{}<REDACTED>", &caps[1], &caps[2], &caps[3])
            })
            .into_owned();
        bump(counts, name, found);
        if open.is_some() {
            carry.open_quote = open;
        }
        if comment_key.is_some() {
            forced_pending = comment_key;
        }
        if block_header {
            carry.block = Some(indent);
        }
    }
    // The line's own rules ran first: a pending key only claims what is left unredacted.
    let mut unsatisfied = None;
    if let Some(kind) = pending_kind {
        if carry.open_quote.is_none() {
            let (applied, satisfied) = apply_pending(kind, &line, indent, carry, counts);
            line = applied;
            if !satisfied {
                unsatisfied = Some(kind);
            }
        }
    }
    out.push_str(&line);
    if carry.open_quote.is_some() {
        return;
    }
    if opens_pem(&line) {
        // The marker's own words are not a key; the body lines are the secret.
        carry.pem = true;
        carry.pending = None;
        return;
    }
    carry.pending = if trailing_secret_key_re().is_some_and(|re| re.is_match(&line)) {
        Some(PendingKey::Secret)
    } else if trailing_api_key_re().is_some_and(|re| re.is_match(&line)) {
        Some(PendingKey::ApiKey)
    } else if trailing_bearer_re().is_some_and(|re| re.is_match(&line)) {
        Some(PendingKey::Bearer)
    } else if trailing_auth_re().is_some_and(|re| re.is_match(&line)) {
        Some(PendingKey::Auth)
    } else {
        forced_pending.or(unsatisfied)
    };
}

/// Claim the value for a key that ended the previous line. Tokens that are themselves keys
/// (`github:`, `"name":`) or a YAML list marker (`-`) are skipped; the first real value is
/// redacted. Returns the rewritten line and whether a value was found (or the line was
/// already redacted by its own rules).
fn apply_pending(
    kind: PendingKey,
    line: &str,
    indent: usize,
    carry: &mut ScrubCarry,
    counts: &mut BTreeMap<String, u64>,
) -> (String, bool) {
    let re = if matches!(kind, PendingKey::Bearer | PendingKey::Auth) {
        pending_bearer_re()
    } else {
        pending_value_re()
    };
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    if kind == PendingKey::Auth {
        let lead = line.len() - line.trim_start().len();
        if line[lead..].starts_with("<REDACTED>") {
            return (line.to_owned(), true);
        }
        bump(counts, "http_auth", 1);
        return (format!("{}<REDACTED>", &line[..lead]), true);
    }
    loop {
        if rest.trim_start().starts_with("<REDACTED>") {
            out.push_str(rest);
            return (out, true);
        }
        let Some(caps) = re.and_then(|re| re.captures(rest)) else {
            out.push_str(rest);
            return (out, false);
        };
        let lead = caps.get(1).map_or("", |m| m.as_str());
        let value = caps.get(2).map_or("", |m| m.as_str());
        let after = &rest[caps.get(0).map_or(0, |m| m.end())..];
        out.push_str(lead);
        let quoted_key = matches!(value.as_bytes().first(), Some(b'"' | b'\''))
            && after.trim_start().starts_with([':', '=']);
        if value.starts_with('#') {
            // Maybe a comment: the key stays pending for the next line. `#text` may also be
            // the value, so it is redacted (fail-safe); a bare `#` is left visible.
            if value == "#" {
                out.push_str(value);
            } else {
                out.push_str("<REDACTED>");
                bump(
                    counts,
                    if kind == PendingKey::ApiKey {
                        "api_key"
                    } else {
                        "secret_kv"
                    },
                    1,
                );
            }
            out.push_str(after);
            return (out, false);
        }
        if value.ends_with([':', '=']) || value == "-" || quoted_key {
            if value == "-" && !matches!(kind, PendingKey::Bearer | PendingKey::Auth) {
                // Set as soon as the marker is seen: a block cut may fall between the marker
                // and its value.
                carry.list = Some((kind, indent));
            }
            out.push_str(value);
            rest = after;
            continue;
        }
        out.push_str("<REDACTED>");
        let rule = match kind {
            PendingKey::Secret => "secret_kv",
            PendingKey::ApiKey => "api_key",
            PendingKey::Bearer | PendingKey::Auth => "bearer",
        };
        bump(counts, rule, 1);
        if !matches!(kind, PendingKey::Bearer | PendingKey::Auth) {
            carry.open_quote = value_is_unclosed_quote(value);
        }
        out.push_str(after);
        return (out, true);
    }
}

impl Redactor {
    pub fn new(home_paths: Vec<String>, users: Vec<String>) -> Self {
        let (homes, users) = normalize_identities(home_paths, users);
        let user_res = build_user_res(&users);
        Self {
            home_paths: homes,
            users,
            user_res,
            host_res: Vec::new(),
            known_secrets: Vec::new(),
        }
    }

    /// Merge additional home paths and account names into the redactor.
    pub fn with_accounts(mut self, home_paths: Vec<String>, users: Vec<String>) -> Self {
        let mut homes = self.home_paths;
        homes.extend(home_paths);
        let mut all_users = self.users;
        all_users.extend(users);
        let (homes, all_users) = normalize_identities(homes, all_users);
        self.home_paths = homes;
        self.users = all_users;
        self.user_res = build_user_res(&self.users);
        self
    }

    pub fn for_single_user(console_user: &str, home_dir: &str) -> Self {
        let mut homes = Vec::new();
        if !home_dir.trim().is_empty() {
            homes.push(home_dir.trim().to_owned());
        }
        let user = console_user.trim();
        if !user.is_empty() {
            let path = format!("/Users/{user}");
            if !homes.iter().any(|home| home == &path) {
                homes.push(path);
            }
        }
        Self::new(homes, vec![user.to_owned()])
    }

    pub fn with_hostnames(mut self, hosts: Vec<String>) -> Self {
        let mut hosts: Vec<String> = hosts
            .into_iter()
            .map(|host| host.trim().to_owned())
            .filter(|host| !host.is_empty())
            .collect();
        hosts.sort();
        hosts.dedup();
        self.host_res = hosts
            .into_iter()
            .filter_map(|host| Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&host))).ok())
            .collect();
        self
    }

    pub fn with_known_secrets(mut self, secrets: &[String]) -> Self {
        // Every redaction rule is line-local (no pattern or literal contains `\n`), which is
        // what makes per-line and whole-text scrubbing identical. A multi-line secret is
        // therefore registered line by line.
        self.known_secrets.extend(
            secrets
                .iter()
                .flat_map(|secret| secret.lines())
                .map(|line| line.trim().to_owned())
                .filter(|line| !line.is_empty()),
        );
        self.known_secrets
            .sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        self.known_secrets.dedup();
        self
    }

    /// Literal strings (known secrets, home paths) this redactor replaces verbatim.
    pub fn literal_needles(&self) -> Vec<&str> {
        self.known_secrets
            .iter()
            .chain(self.home_paths.iter())
            .map(String::as_str)
            .collect()
    }

    pub fn max_literal_len(&self) -> usize {
        self.literal_needles()
            .iter()
            .map(|needle| needle.len())
            .fold(0, usize::max)
    }

    pub fn scrub_str(&self, text: &str) -> String {
        self.scrub_str_counted_with_extra(text, &[]).0
    }

    pub fn scrub_str_counted(&self, text: &str) -> (String, BTreeMap<String, u64>) {
        self.scrub_str_counted_with_extra(text, &[])
    }

    pub fn scrub_bytes(&self, bytes: &[u8]) -> (Vec<u8>, bool) {
        let mut out = bytes.to_vec();
        let mut changed = false;
        let mut needles: Vec<(&[u8], &[u8])> = Vec::new();
        for secret in &self.known_secrets {
            needles.push((secret.as_bytes(), b"<REDACTED>"));
        }
        for home in &self.home_paths {
            needles.push((home.as_bytes(), b"<HOME>"));
        }
        needles.sort_by_key(|(needle, _)| std::cmp::Reverse(needle.len()));
        for (needle, replacement) in needles {
            if needle.is_empty() || out.len() < needle.len() {
                continue;
            }
            let mut next = Vec::with_capacity(out.len());
            let mut index = 0;
            while index < out.len() {
                if out[index..].starts_with(needle) {
                    next.extend_from_slice(replacement);
                    index += needle.len();
                    changed = true;
                } else {
                    next.push(out[index]);
                    index += 1;
                }
            }
            out = next;
        }
        (out, changed)
    }

    fn extra_user_res_for_value(&self, value: &Value) -> Vec<Regex> {
        let mut names = Vec::new();
        collect_generic_usernames(value, &mut names);
        names.sort();
        names.dedup();
        names
            .into_iter()
            .filter_map(|name| Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&name))).ok())
            .collect()
    }

    /// Scrub one block of a larger text. Blocks must be cut at line boundaries or at token
    /// starts that are not directly after a key (see the streaming cut scan). Key/value state
    /// and account names discovered through `/Users/<name>` or `/home/<name>` paths live in
    /// `carry` and apply to this and every later block; names are never redacted
    /// retroactively in blocks already emitted.
    pub fn scrub_str_counted_carrying(
        &self,
        text: &str,
        carry: &mut ScrubCarry,
    ) -> (String, BTreeMap<String, u64>) {
        self.scrub_inner(text, &[], Some(carry))
    }

    fn scrub_str_counted_with_extra(
        &self,
        text: &str,
        extra_users: &[Regex],
    ) -> (String, BTreeMap<String, u64>) {
        self.scrub_inner(text, extra_users, None)
    }

    fn scrub_inner(
        &self,
        text: &str,
        extra_users: &[Regex],
        carried: Option<&mut ScrubCarry>,
    ) -> (String, BTreeMap<String, u64>) {
        let mut local = ScrubCarry::default();
        let carry = carried.unwrap_or(&mut local);
        let mut counts = BTreeMap::new();
        let mut out = text.to_owned();
        for secret in &self.known_secrets {
            if out.contains(secret) {
                let occurrences = out.matches(secret).count() as u64;
                out = out.replace(secret, "<REDACTED>");
                *counts.entry(String::from("known_secret")).or_insert(0) += occurrences;
            }
        }
        for home in &self.home_paths {
            if !home.is_empty() && out.contains(home) {
                let occurrences = out.matches(home).count() as u64;
                out = out.replace(home, "<HOME>");
                *counts.entry(String::from("home_path")).or_insert(0) += occurrences;
            }
        }
        let mut discovered_users = Vec::new();
        if let Some(path_re) = generic_user_path_re() {
            let replaced = path_re.replace_all(&out, |caps: &regex::Captures| {
                let path = &caps[0];
                let name = &caps[1];
                if name == "Shared" && path.starts_with("/Users/") {
                    return caps[0].to_owned();
                }
                if !name.is_empty() {
                    discovered_users.push(name.to_owned());
                }
                String::from("<HOME>")
            });
            if replaced != out {
                let occurrences = out.matches("/Users/").count() + out.matches("/home/").count();
                out = replaced.into_owned();
                *counts.entry(String::from("generic_user_path")).or_insert(0) +=
                    occurrences.max(1) as u64;
            }
        }
        carry.names.extend(discovered_users.iter().cloned());
        discovered_users = carry.names.iter().cloned().collect();
        for name in discovered_users {
            if let Ok(re) = Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&name))) {
                if re.is_match(&out) {
                    let found = re.find_iter(&out).count() as u64;
                    out = re.replace_all(&out, "<USER>").into_owned();
                    *counts.entry(String::from("user")).or_insert(0) += found;
                }
            }
        }
        if let Some(userinfo) = url_userinfo_re() {
            if userinfo.is_match(&out) {
                let occurrences = userinfo.find_iter(&out).count() as u64;
                out = userinfo
                    .replace_all(&out, "${1}<REDACTED>${2}")
                    .into_owned();
                *counts.entry(String::from("url_userinfo")).or_insert(0) += occurrences;
            }
        }
        if let Some(temp) = temp_path_re() {
            if temp.is_match(&out) {
                let occurrences = temp.find_iter(&out).count() as u64;
                out = temp.replace_all(&out, "<TMP>").into_owned();
                *counts.entry(String::from("temp_path")).or_insert(0) += occurrences;
            }
        }
        if let Some(host) = private_host_re() {
            if host.is_match(&out) {
                let occurrences = host.find_iter(&out).count() as u64;
                out = host.replace_all(&out, "<STAGE_HOST>").into_owned();
                *counts.entry(String::from("host_address")).or_insert(0) += occurrences;
            }
        }
        if let Some(email) = email_re() {
            if email.is_match(&out) {
                let occurrences = email.find_iter(&out).count() as u64;
                out = email.replace_all(&out, "<STAGE_HOST>").into_owned();
                *counts.entry(String::from("email")).or_insert(0) += occurrences;
            }
        }
        for host_re in &self.host_res {
            if host_re.is_match(&out) {
                let occurrences = host_re.find_iter(&out).count() as u64;
                out = host_re.replace_all(&out, "<STAGE_HOST>").into_owned();
                *counts.entry(String::from("hostname")).or_insert(0) += occurrences;
            }
        }
        if let Some(host_re) = local_hostname_re() {
            if host_re.is_match(&out) {
                let occurrences = host_re.find_iter(&out).count() as u64;
                out = host_re.replace_all(&out, "<STAGE_HOST>").into_owned();
                *counts.entry(String::from("hostname")).or_insert(0) += occurrences;
            }
        }
        if let Some(id_re) = external_id_re() {
            if id_re.is_match(&out) {
                let occurrences = id_re.find_iter(&out).count() as u64;
                out = id_re.replace_all(&out, "<ID>").into_owned();
                *counts.entry(String::from("external_id")).or_insert(0) += occurrences;
            }
        }
        for user in self.user_res.iter().chain(extra_users.iter()) {
            if user.is_match(&out) {
                let occurrences = user.find_iter(&out).count() as u64;
                out = user.replace_all(&out, "<USER>").into_owned();
                *counts.entry(String::from("user")).or_insert(0) += occurrences;
            }
        }
        let out = scrub_secret_lines(&out, carry, &mut counts);
        (out, counts)
    }

    pub fn scrub_value(&self, value: &Value) -> Value {
        self.scrub_value_counted(value).0
    }

    fn scrub_value_counted(&self, value: &Value) -> (Value, BTreeMap<String, u64>) {
        let extra_users = self.extra_user_res_for_value(value);
        self.scrub_value_counted_with_extra(value, &extra_users)
    }

    fn redact_sensitive_value(&self, value: &Value, counts: &mut BTreeMap<String, u64>) -> Value {
        match value {
            Value::String(_) | Value::Number(_) => {
                *counts.entry(String::from("sensitive_field")).or_insert(0) += 1;
                Value::String(String::from("<REDACTED>"))
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.redact_sensitive_value(item, counts))
                    .collect(),
            ),
            Value::Object(object) => {
                let mut out = Map::new();
                for (key, item) in object {
                    out.insert(key.clone(), self.redact_sensitive_value(item, counts));
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }

    fn scrub_value_counted_with_extra(
        &self,
        value: &Value,
        extra_users: &[Regex],
    ) -> (Value, BTreeMap<String, u64>) {
        let mut counts = BTreeMap::new();
        let result = match value {
            Value::String(text) => {
                let (out, local) = self.scrub_str_counted_with_extra(text, extra_users);
                merge_counts(&mut counts, local);
                Value::String(out)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| {
                        let (out, local) = self.scrub_value_counted_with_extra(item, extra_users);
                        merge_counts(&mut counts, local);
                        out
                    })
                    .collect(),
            ),
            Value::Object(object) => {
                let mut out = Map::new();
                for (key, item) in object {
                    if sensitive_key(key) {
                        out.insert(key.clone(), self.redact_sensitive_value(item, &mut counts));
                    } else {
                        let (scrubbed, local) =
                            self.scrub_value_counted_with_extra(item, extra_users);
                        merge_counts(&mut counts, local);
                        out.insert(key.clone(), scrubbed);
                    }
                }
                Value::Object(out)
            }
            other => other.clone(),
        };
        (result, counts)
    }

    pub fn scrub_text_values(&self, value: &Value) -> Value {
        let extra_users = self.extra_user_res_for_value(value);
        self.scrub_text_values_with_extra(value, &extra_users)
    }

    fn scrub_text_values_with_extra(&self, value: &Value, extra_users: &[Regex]) -> Value {
        match value {
            Value::String(text) => {
                Value::String(self.scrub_str_counted_with_extra(text, extra_users).0)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.scrub_text_values_with_extra(item, extra_users))
                    .collect(),
            ),
            Value::Object(object) => {
                let mut out = Map::new();
                for (key, item) in object {
                    if sensitive_key(key) {
                        let mut counts = BTreeMap::new();
                        out.insert(key.clone(), self.redact_sensitive_value(item, &mut counts));
                    } else {
                        out.insert(
                            key.clone(),
                            self.scrub_text_values_with_extra(item, extra_users),
                        );
                    }
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }

    pub fn scrub_with_report(&self, value: &Value, applied_at: u64) -> (Value, RedactionReport) {
        let (scrubbed, counts_by_rule) = self.scrub_value_counted(value);
        (
            scrubbed,
            RedactionReport {
                rules_version: REDACTION_RULES_VERSION,
                applied_at,
                counts_by_rule,
            },
        )
    }
}

fn collect_generic_usernames(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            if let Some(re) = generic_user_path_re() {
                for caps in re.captures_iter(text) {
                    let path = &caps[0];
                    let name = &caps[1];
                    if !(name == "Shared" && path.starts_with("/Users/")) && !name.is_empty() {
                        out.push(name.to_owned());
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_generic_usernames(item, out);
            }
        }
        Value::Object(object) => {
            for item in object.values() {
                collect_generic_usernames(item, out);
            }
        }
        _ => {}
    }
}

fn merge_counts(target: &mut BTreeMap<String, u64>, source: BTreeMap<String, u64>) {
    for (key, value) in source {
        *target.entry(key).or_insert(0) += value;
    }
}

pub fn redact_response_value(redactor: &Redactor, value: &Value) -> Value {
    redactor.scrub_text_values(value)
}

/// Redact an API response envelope once at the boundary, treating top-level `result` payloads
/// as structured text and envelope metadata/errors with value-aware redaction.
pub fn redact_envelope_value(redactor: &Redactor, value: Value) -> Value {
    let Value::Object(mut object) = value else {
        return redactor.scrub_value(&value);
    };
    let result = object.remove("result");
    let mut scrubbed = redactor.scrub_value(&Value::Object(object));
    if let Some(result) = result {
        if let Value::Object(ref mut body) = scrubbed {
            body.insert(
                String::from("result"),
                redact_response_value(redactor, &result),
            );
        }
    }
    scrubbed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shared_redactor_scrubs_foreign_paths_accounts_hosts_and_external_ids() {
        let foreign_user_path = format!("/{}/{}/secret.txt", "Users", "foreign-user");
        let foreign_home_path = format!("/{}/{}/secret.txt", "home", "foreign-user");
        let shared_path = format!("/{}/Shared/stage/runs/run-1/workspace", "Users");
        let session_id = format!("{}_{}", "session", "abc123456");
        let window_id = format!("{}-{}", "window", "987654321");
        let host = String::from("build-host-01");
        let input = json!({
            "foreign_user": foreign_user_path,
            "bare_account": format!("account {} ran this", "foreign-user"),
            "foreign_home": foreign_home_path,
            "shared": shared_path,
            "host": format!("connected to {host}"),
            "session": session_id,
            "window": window_id,
        });
        let redactor = Redactor::for_single_user("current-user", "/tmp/current-home")
            .with_hostnames(vec![host.clone()]);
        let scrubbed = redactor.scrub_value(&input);
        let text = serde_json::to_string(&scrubbed).expect("serialize");
        for forbidden in [
            foreign_user_path.as_str(),
            foreign_home_path.as_str(),
            "foreign-user",
            host.as_str(),
            session_id.as_str(),
            window_id.as_str(),
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}: {text}");
        }
        assert_eq!(scrubbed["shared"], shared_path);
        assert!(text.contains("<HOME>"));
        assert!(text.contains("<USER>"));
        assert!(text.contains("<STAGE_HOST>"));
        assert!(text.contains("<ID>"));
    }

    #[test]
    fn shared_redactor_scrubs_url_embedded_paths_and_derived_bare_accounts() {
        let url_user = String::from("url-account");
        let slash_home_user = String::from("slash-home-account");
        let url_home_user = String::from("url-home-account");
        let url_path = format!("file:///{}/{}/secret.txt", "Users", url_user);
        let doubled_home_path = format!("//{}/{}/secret.txt", "home", slash_home_user);
        let url_home_path = format!("file:///{}/{}/secret.txt", "home", url_home_user);
        let input = json!({
            "url_path": url_path,
            "doubled_home_path": doubled_home_path,
            "url_home_path": url_home_path,
            "bare_url_account": format!("reported by {url_user}"),
            "bare_slash_home_account": format!("reported by {slash_home_user}"),
            "bare_url_home_account": format!("reported by {url_home_user}"),
        });
        let redactor = Redactor::for_single_user("current-user", "/tmp/current-home");
        let (scrubbed, report) = redactor.scrub_with_report(&input, 7);
        let text = serde_json::to_string(&scrubbed).expect("serialize");
        for forbidden in [
            url_path.as_str(),
            doubled_home_path.as_str(),
            url_home_path.as_str(),
            url_user.as_str(),
            slash_home_user.as_str(),
            url_home_user.as_str(),
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}: {text}");
        }
        assert!(text.contains("<HOME>"));
        assert!(text.contains("<USER>"));
        assert!(
            report
                .counts_by_rule
                .get("generic_user_path")
                .copied()
                .unwrap_or(0)
                >= 3
        );
    }

    #[test]
    fn shared_redactor_scrubs_all_rule_families_with_report() {
        let user = String::from("local-user");
        let home = format!("/Users/{}", user);
        let email = format!("{}@{}", "person", "example.test");
        let host_a = [192u8, 168, 1, 25]
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(".");
        let host_b = [10u8, 0, 0, 7]
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(".");
        let redactor = Redactor::for_single_user(&user, &home)
            .with_known_secrets(&[String::from("sup3r-known-value")]);
        let input = json!({
            "path": format!("{home}/dev/file.txt"),
            "home": format!("~/.ssh/{user}-secret"),
            "user": format!("{user} ran this"),
            "host": format!("connected to {host_a} and {host_b}"),
            "email": email.clone(),
            "tmp": "/tmp/stage-run-123/file.sock",
            "known": "value=sup3r-known-value",
            "auth": "Authorization: Bearer tok_ABC123",
            "password": "hunter2",
            "note": "password=hunter2 sk-live-999999 api_key=xyz987",
            "safe": "generic text"
        });
        let (scrubbed, report) = redactor.scrub_with_report(&input, 42);
        let text = serde_json::to_string(&scrubbed).expect("serialize");
        for forbidden in [
            home.as_str(),
            user.as_str(),
            host_a.as_str(),
            host_b.as_str(),
            email.as_str(),
            "/tmp/stage-run-123/file.sock",
            "sup3r-known-value",
            "tok_ABC123",
            "hunter2",
            "sk-live-999999",
            "xyz987",
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}: {text}");
        }
        assert_eq!(report.rules_version, REDACTION_RULES_VERSION);
        assert_eq!(report.applied_at, 42);
        assert!(report.counts_by_rule.get("home_path").copied().unwrap_or(0) >= 1);
        assert!(
            report
                .counts_by_rule
                .get("known_secret")
                .copied()
                .unwrap_or(0)
                >= 1
        );
        assert_eq!(scrubbed["password"], "<REDACTED>");
        assert_eq!(scrubbed["safe"], "generic text");
    }

    #[test]
    fn redactor_handles_nested_sensitive_values_and_configured_identities() {
        let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
            .with_accounts(
                vec![format!("/{}/{}", "Users", "fixture-account")],
                vec![
                    String::from("fixture-account"),
                    String::from("stage-account"),
                ],
            )
            .with_known_secrets(&[String::from("config-secret-987654321")]);
        let foreign_fixture_path = format!("/{}/{}", "Users", "fixture-account");
        let input = json!({
            "password": {
                "nested": ["deep-password-secret", {"further": "another-secret"}],
                "flag": true,
                "count": 4
            },
            "api_key": [{"value": "nested-api-token"}, "second-api-token"],
            "note": format!("stage-account and fixture-account used {}/home config-secret-987654321", format!("/{}/{}", "Users", "fixture-account")),
            "temp_secrets_removed": true,
            "safe": "ok"
        });
        let (scrubbed, report) = redactor.scrub_with_report(&input, 9);
        let text = serde_json::to_string(&scrubbed).expect("serialize");
        for forbidden in [
            "deep-password-secret",
            "another-secret",
            "nested-api-token",
            "second-api-token",
            "stage-account",
            "fixture-account",
            foreign_fixture_path.as_str(),
            "config-secret-987654321",
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}: {text}");
        }
        assert_eq!(scrubbed["password"]["nested"][0], "<REDACTED>");
        assert_eq!(scrubbed["password"]["nested"][1]["further"], "<REDACTED>");
        assert_eq!(scrubbed["api_key"][0]["value"], "<REDACTED>");
        assert_eq!(scrubbed["api_key"][1], "<REDACTED>");
        assert_eq!(scrubbed["temp_secrets_removed"], true);
        assert_eq!(scrubbed["safe"], "ok");
        assert!(
            report
                .counts_by_rule
                .get("sensitive_field")
                .copied()
                .unwrap_or(0)
                >= 5
        );
        // text-value variant used for envelopes/data also redacts sensitive nested values.
        let text_scrubbed = redactor.scrub_text_values(&input);
        let text_serialized = serde_json::to_string(&text_scrubbed).expect("serialize");
        assert!(!text_serialized.contains("deep-password-secret"));
        assert!(!text_serialized.contains("nested-api-token"));
        assert_eq!(text_scrubbed["password"]["nested"][0], "<REDACTED>");
        // Manifest/config identity extraction finds home and fixture accounts.
        let identities = json!({
            "environment": {"fixture_home": format!("{}/fixtures", foreign_fixture_path)},
            "profiles": {"default": {"env": {"HOME": format!("/{}/{}", "home", "stage-account")}}}
        });
        let (homes, users) = extract_identities(&identities);
        assert!(homes.iter().any(|home| home == &foreign_fixture_path));
        assert!(users.iter().any(|user| user == "fixture-account"));
        assert!(users.iter().any(|user| user == "stage-account"));
    }
}
