use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use crate::error::{ErrorCode, Phase, StageError};

/// Version 2: key/value rules span lines through bounded carry state ([`ScrubCarry`]).
/// Version 3: the redaction contract's line-local classes (env names, HTTP auth/cookies, URL
/// userinfo and signed queries, vendor tokens, JWTs, shell credential flags) and the
/// block-structured carry rules (block scalars, PEM bodies, escaped line breaks).
/// Version 4: `#…` values and block-scalar header tokens are redacted (keeping the key or
/// block pending).
/// Version 5: `-p` after a database client anywhere on the line (any case, after a prompt,
/// trace marker, `sudo`, `exec`, a quoted shell string, `RUN`) is a password flag again; `login` counts
/// only as a registry subcommand (`docker|podman|oras|helm registry login`).
/// Version 6: `login` counts after any preceding command word (`<tool> login`, `az acr
/// login`, `crane auth login`); a client word may also follow `=`, `:`, `[`, `{` or `,`.
/// Version 7: a temp path keeps its suffix below the temp root's first component
/// (`<TMP>/xdg/state/…`) and never swallows the message's `:` separator.
/// Version 8: `/var/folders` paths at or above the per-user temp dir are redacted whole.
pub const REDACTION_RULES_VERSION: u32 = 8;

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

/// Class of a leak found by the output verifier. Never carries the matching text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeakClass {
    KnownSecret,
    HomePath,
    Account,
    Hostname,
    HostKey,
}

impl LeakClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KnownSecret => "known_secret",
            Self::HomePath => "home_path",
            Self::Account => "account",
            Self::Hostname => "hostname",
            Self::HostKey => "host_key",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Redactor {
    home_paths: Vec<String>,
    users: Vec<String>,
    hosts: Vec<String>,
    known_secrets: Vec<String>,
    rules: Arc<CompiledRules>,
}

/// Observed console + configured stage account names used to build evidence/output redactors.
/// Account names must be strict ASCII identifiers; empty/control/non-printing Unicode identities
/// are refused instead of silently disabling user/home redaction rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedIdentities {
    console_account: String,
    stage_account: String,
}

impl ObservedIdentities {
    pub fn new(
        console_account: impl Into<String>,
        stage_account: impl Into<String>,
    ) -> std::result::Result<Self, String> {
        let console_account = console_account.into();
        let stage_account = stage_account.into();
        for (name, value) in [
            ("console account", console_account.as_str()),
            ("stage account", stage_account.as_str()),
        ] {
            if value.is_empty()
                || value.len() > 128
                || value.starts_with('.')
                || value.starts_with('-')
                || !value
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
            {
                return Err(format!(
                    "{name} must be a safe non-empty ASCII account name, got {value:?}"
                ));
            }
        }
        if console_account.eq_ignore_ascii_case(&stage_account) {
            return Err(String::from(
                "console account and stage account must be distinct identities",
            ));
        }
        Ok(Self {
            console_account,
            stage_account,
        })
    }

    pub fn console_account(&self) -> &str {
        &self.console_account
    }

    pub fn stage_account(&self) -> &str {
        &self.stage_account
    }
}

/// Every rule pattern by name: the input of [`compile_rules`]. A pattern that does not compile
/// is a construction error, never a silently dropped rule.
///
/// Inside `(?i)` patterns, negated classes and `\S` are wrapped in `(?-i:…)`: they hold no
/// letters, so the match is identical, but case-folding a negated Unicode class costs tens of
/// milliseconds per occurrence at compile time (process start-up).
pub fn default_rule_patterns() -> Vec<(&'static str, String)> {
    const VALUE_NOT_BLOCK: &str = r#""(?-i:[^"\n])*"|'(?-i:[^'\n])*'|(?-i:[^\s,;}\]"'|>])(?-i:[^\s,;}\]"'])*|[|>](?-i:[^\s,;}\]"'])+"#;
    // A bare `|` or `>` is a YAML block-scalar header, not a value (the carry handles it).
    let env = format!(
        r#"(?i)(\b(?:(?:[A-Za-z0-9]+[_-])*(?:pass|pwd|auth|credentials?)|(?:[A-Za-z0-9]+[_-])+key)"?(?-i:[^\S\n])*[:=](?-i:[^\S\n])*)(?:{VALUE_NOT_BLOCK})"#
    );
    let table: [(&'static str, &str); 27] = [
        (
            "bearer_header",
            r"(?i)(authorization(?-i:[^\S\n])*[:=](?-i:[^\S\n])*bearer(?-i:[^\S\n])+)[A-Za-z0-9._~+/=-]+",
        ),
        (
            "bearer_any",
            r"(?i)\bbearer(?-i:[^\S\n])+[A-Za-z0-9._~+/=-]+",
        ),
        ("sk_secret", r"(?i)\bsk[-_][A-Za-z0-9._-]{3,}"),
        (
            "secret_kv",
            r#"(?i)\b([A-Za-z0-9_-]*(?:password|passwd|secret|token|credentials?|private[ _-]?key)[A-Za-z0-9_-]*)("?)((?-i:[^\S\n])*[:=](?-i:[^\S\n])*|(?-i:[^\S\n])+)("(?-i:[^"\n])*"|'(?-i:[^'\n])*'|"(?-i:[^\n])*|'(?-i:[^\n])*|(?-i:[^\s,;}\]])+)"#,
        ),
        (
            "api_key",
            r#"(?i)\b(x[-_]?api[-_]?keys?|api[ _-]?keys?|apikeys?)\b("?)((?-i:[^\S\n])*[:=](?-i:[^\S\n])*|(?-i:[^\S\n])+)("(?-i:[^"\n])*"|'(?-i:[^'\n])*'|"(?-i:[^\n])*|'(?-i:[^\n])*|(?-i:[^\s,;}\]])+)"#,
        ),
        // First value on a continuation line after a key that ended the previous line.
        (
            "pending_value",
            r#"^([^\S\n]*(?:[:=][^\S\n]*)?)("[^"\n]*"|'[^'\n]*'|"[^\n]*|'[^\n]*|[^\s,;}\]]+)"#,
        ),
        ("pending_bearer", r"^([^\S\n]*)[A-Za-z0-9._~+/=-]+"),
        (
            "trailing_secret_key",
            r#"(?i)\b[A-Za-z0-9_-]*(?:password|passwd|secret|token|credentials?|private[ _-]?key)[A-Za-z0-9_-]*"?(?-i:[^\S\n])*[:=]?(?-i:[^\S\n])*$"#,
        ),
        (
            "trailing_api_key",
            r#"(?i)\b(?:x[-_]?api[-_]?keys?|api[ _-]?keys?|apikeys?)\b"?(?-i:[^\S\n])*[:=]?(?-i:[^\S\n])*$"#,
        ),
        (
            "trailing_auth",
            r#"(?i)\b(?:proxy-)?authorization"?(?-i:[^\S\n])*[:=]?(?-i:[^\S\n])*$"#,
        ),
        ("trailing_bearer", r"(?i)\bbearer(?-i:[^\S\n])*$"),
        ("escape_break", r"\\[nrt]"),
        ("env_secret", ""),
        (
            "http_auth_scheme",
            r"(?i)(\b(?:proxy-)?authorization(?-i:[^\S\n])*[:=](?-i:[^\S\n])*(?:basic|digest|negotiate|ntlm|token|aws4-hmac-sha256)(?-i:[^\S\n])+)(?-i:[^\n])+",
        ),
        (
            "http_cookie",
            r"(?i)(\b(?:set-)?cookie(?-i:[^\S\n])*[:=](?-i:[^\S\n])*)(?-i:[^\n])+",
        ),
        (
            "url_query_secret",
            r"(?i)([?&;][A-Za-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|signature|credential|sig|code|key)=)(?-i:[^&\s#\x22'])+",
        ),
        (
            "jwt",
            r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        ),
        (
            "vendor_token",
            r"\b(?:gh[pousr]_[A-Za-z0-9]{6,}|github_pat_[A-Za-z0-9_]{10,}|glpat-[A-Za-z0-9_-]{6,}|xox[abprs]-[A-Za-z0-9-]{6,}|(?:AKIA|ASIA)[A-Z0-9]{12,})",
        ),
        (
            "shell_user_flag",
            r#"((?:^|[^\S\n])(?:-u|--user)(?:[^\S\n]+|=)['"]?[^\s:'"]+:)[^\s'"]+"#,
        ),
        (
            "shell_p_flag",
            r#"(?i)((?:^|[\s$#%>+;&|"'`(/=:\[{,])(?:mysql\w*|mariadb\w*|psql|sshpass|mongo\w*|redis-cli|pg_\w+|(?-i:\S)+(?-i:[^\S\n])+login)\b(?-i:[^\n])*?(?-i:[^\S\n])-p(?-i:[^\S\n])*)(?-i:[^\s-])(?-i:\S)*"#,
        ),
        // URL userinfo (`user:password` before the host): runs before the email rule, which
        // would otherwise take the password and host for an address.
        (
            "url_userinfo",
            r"(?i)(\b[a-z][a-z0-9+.-]*://(?-i:[^\s:/@])+:)(?-i:[^\s@/])+(@)",
        ),
        // The temp root plus its first component (the per-run or per-user directory) become
        // `<TMP>`; a shallower `/var/folders` path (the per-user temp dir itself) is redacted
        // whole; the rest of the path stays so an error names its file. A trailing `:` is the
        // message's separator, not part of the path.
        (
            "temp_path",
            r#"(?:/private)?(?:/tmp/[^/\s"',;)}\]:]+(?::[^/\s"',;)}\]:]+)*|/var/folders(?:/[^/\s"',;)}\]:]+){1,3}(?:/[^/\s"',;)}\]:]+(?::[^/\s"',;)}\]:]+)*)?)"#,
        ),
        (
            "private_host",
            r"(?i)\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b",
        ),
        (
            "email",
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        ),
        ("generic_user_path", r"/(?:Users|home)/([A-Za-z0-9._-]+)"),
        (
            "local_hostname",
            r"(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.local\b",
        ),
        (
            "external_id",
            r"(?i)\b(?:sess|session|chat|conv|window|win)[-_][A-Za-z0-9._-]{3,}\b",
        ),
    ];
    table
        .into_iter()
        .map(|(name, pattern)| {
            let pattern = if name == "env_secret" {
                env.clone()
            } else {
                pattern.to_owned()
            };
            (name, pattern)
        })
        .collect()
}

/// Line-local rules of the redaction contract, in order, with their replacements. Each
/// pattern is confined to one line (no pattern contains `\n`), so per-line and whole-text
/// scrubbing are identical.
const LINE_RULES: [(&str, &str); 8] = [
    ("env_secret", "${1}<REDACTED>"),
    ("http_auth_scheme", "${1}<REDACTED>"),
    ("http_cookie", "${1}<REDACTED>"),
    ("url_query_secret", "${1}<REDACTED>"),
    ("jwt", "<REDACTED>"),
    ("vendor_token", "<REDACTED>"),
    ("shell_user_flag", "${1}<REDACTED>"),
    ("shell_p_flag", "${1}<REDACTED>"),
];

/// The compiled redaction rules. Built once per process from [`default_rule_patterns`] and
/// shared by every [`Redactor`]; every field is a compiled pattern, so no scrub path has a
/// rule that may be missing.
#[derive(Debug)]
pub struct CompiledRules {
    bearer_header: Regex,
    bearer_any: Regex,
    sk_secret: Regex,
    secret_kv: Regex,
    api_key: Regex,
    pending_value: Regex,
    pending_bearer: Regex,
    trailing_secret_key: Regex,
    trailing_api_key: Regex,
    trailing_auth: Regex,
    trailing_bearer: Regex,
    escape_break: Regex,
    line: Vec<(&'static str, Regex, &'static str)>,
    url_userinfo: Regex,
    temp_path: Regex,
    private_host: Regex,
    email: Regex,
    generic_user_path: Regex,
    local_hostname: Regex,
    external_id: Regex,
}

fn rules_error(message: String) -> StageError {
    StageError::new(ErrorCode::HarnessInternalError, Phase::Report, message)
}

/// Compile a rule table (see [`default_rule_patterns`]). Every rule must be present and
/// compile; otherwise this is an error naming the rule.
pub fn compile_rules(patterns: &[(&str, String)]) -> Result<CompiledRules, StageError> {
    let compile = |name: &str| -> Result<Regex, StageError> {
        let (_, pattern) = patterns
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .ok_or_else(|| rules_error(format!("redaction rule '{name}' has no pattern")))?;
        Regex::new(pattern).map_err(|error| {
            rules_error(format!("redaction rule '{name}' does not compile: {error}"))
        })
    };
    let mut line = Vec::with_capacity(LINE_RULES.len());
    for (name, replacement) in LINE_RULES {
        line.push((name, compile(name)?, replacement));
    }
    Ok(CompiledRules {
        bearer_header: compile("bearer_header")?,
        bearer_any: compile("bearer_any")?,
        sk_secret: compile("sk_secret")?,
        secret_kv: compile("secret_kv")?,
        api_key: compile("api_key")?,
        pending_value: compile("pending_value")?,
        pending_bearer: compile("pending_bearer")?,
        trailing_secret_key: compile("trailing_secret_key")?,
        trailing_api_key: compile("trailing_api_key")?,
        trailing_auth: compile("trailing_auth")?,
        trailing_bearer: compile("trailing_bearer")?,
        escape_break: compile("escape_break")?,
        line,
        url_userinfo: compile("url_userinfo")?,
        temp_path: compile("temp_path")?,
        private_host: compile("private_host")?,
        email: compile("email")?,
        generic_user_path: compile("generic_user_path")?,
        local_hostname: compile("local_hostname")?,
        external_id: compile("external_id")?,
    })
}

/// The process-wide compiled default rules (compiled on first use, then shared).
pub fn default_rules() -> Result<Arc<CompiledRules>, StageError> {
    static RULES: OnceLock<Result<Arc<CompiledRules>, String>> = OnceLock::new();
    RULES
        .get_or_init(|| {
            compile_rules(&default_rule_patterns())
                .map(Arc::new)
                .map_err(|error| error.message.clone())
        })
        .clone()
        .map_err(rules_error)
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

fn is_word_char(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

/// Replace every `\b{word}\b` occurrence (ASCII case-insensitive, word boundaries as in
/// regex) with `replacement`. A literal matcher: it cannot fail to build.
fn replace_word(text: &str, word: &str, replacement: &str) -> (String, u64) {
    let (Some(first), Some(last)) = (word.chars().next(), word.chars().next_back()) else {
        return (text.to_owned(), 0);
    };
    let (hay, needle) = (text.as_bytes(), word.as_bytes());
    let mut out = String::new();
    let (mut copied, mut index, mut found) = (0, 0, 0u64);
    while index + needle.len() <= hay.len() {
        let end = index + needle.len();
        if text.is_char_boundary(index)
            && text.is_char_boundary(end)
            && hay[index..end].eq_ignore_ascii_case(needle)
            && is_word_char(text[..index].chars().next_back()) != is_word_char(Some(first))
            && is_word_char(text[end..].chars().next()) != is_word_char(Some(last))
        {
            out.push_str(&text[copied..index]);
            out.push_str(replacement);
            found += 1;
            index = end;
            copied = end;
        } else {
            index += 1;
        }
    }
    if found == 0 {
        return (text.to_owned(), 0);
    }
    out.push_str(&text[copied..]);
    (out, found)
}

/// True when `word` occurs in `text` with the same boundaries `replace_word` uses.
fn contains_word(text: &str, word: &str) -> bool {
    let (Some(first), Some(last)) = (word.chars().next(), word.chars().next_back()) else {
        return false;
    };
    let (hay, needle) = (text.as_bytes(), word.as_bytes());
    let mut index = 0;
    while index + needle.len() <= hay.len() {
        let end = index + needle.len();
        if text.is_char_boundary(index)
            && text.is_char_boundary(end)
            && hay[index..end].eq_ignore_ascii_case(needle)
            && is_word_char(text[..index].chars().next_back()) != is_word_char(Some(first))
            && is_word_char(text[end..].chars().next()) != is_word_char(Some(last))
        {
            return true;
        }
        index += 1;
    }
    false
}

/// ASCII-only word-byte predicate for the byte-level leak gate (§5.3): bytes `>= 0x80` count as
/// non-word so the gate errs toward reporting.
fn is_ascii_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_rfc3986_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Maximum byte length of `needle` under any encoding checked by the §5.3 leak gate: UTF-8,
/// UTF-16LE/BE (2 bytes per UTF-16 code unit), percent-encoding (up to 3 bytes per UTF-8 byte),
/// and `\uXXXX` escaping (6 bytes per UTF-16 code unit).
pub fn encoded_literal_max_len(needle: &str) -> usize {
    let utf8 = needle.len();
    let utf16_units = needle.encode_utf16().count();
    utf8.max(utf16_units.saturating_mul(2))
        .max(utf8.saturating_mul(3))
        .max(utf16_units.saturating_mul(6))
}

struct EncodedLiteral {
    class: LeakClass,
    utf8: Vec<u8>,
    utf16_le: Vec<u8>,
    utf16_be: Vec<u8>,
    chars: Vec<(Option<u8>, Vec<u16>)>,
}

impl EncodedLiteral {
    fn new(class: LeakClass, needle: &str) -> Self {
        let mut utf16_buf = [0u16; 2];
        let chars = needle
            .chars()
            .map(|ch| {
                let ascii = if ch.is_ascii() { Some(ch as u8) } else { None };
                let units = ch.encode_utf16(&mut utf16_buf).to_vec();
                (ascii, units)
            })
            .collect();
        let utf16_le = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let utf16_be = needle.encode_utf16().flat_map(u16::to_be_bytes).collect();
        Self {
            class,
            utf8: needle.as_bytes().to_vec(),
            utf16_le,
            utf16_be,
            chars,
        }
    }

    fn matches_percent_at(&self, hay: &[u8], start: usize) -> Option<usize> {
        let mut pos = start;
        for &byte in &self.utf8 {
            if pos >= hay.len() {
                return None;
            }
            if is_rfc3986_unreserved(byte) && hay[pos] == byte {
                pos += 1;
                continue;
            }
            if hay[pos] == b'%' && pos + 2 < hay.len() {
                let hi = hex_nibble(hay[pos + 1])?;
                let lo = hex_nibble(hay[pos + 2])?;
                if (hi << 4) | lo == byte {
                    pos += 3;
                    continue;
                }
            }
            return None;
        }
        Some(pos)
    }

    fn match_unicode_units(hay: &[u8], start: usize, units: &[u16]) -> Option<usize> {
        let mut pos = start;
        for &unit in units {
            if pos + 6 > hay.len() || hay[pos] != b'\\' || hay[pos + 1] != b'u' {
                return None;
            }
            let h0 = u16::from(hex_nibble(hay[pos + 2])?);
            let h1 = u16::from(hex_nibble(hay[pos + 3])?);
            let h2 = u16::from(hex_nibble(hay[pos + 4])?);
            let h3 = u16::from(hex_nibble(hay[pos + 5])?);
            let decoded = (h0 << 12) | (h1 << 8) | (h2 << 4) | h3;
            if decoded != unit {
                return None;
            }
            pos += 6;
        }
        Some(pos)
    }

    fn matches_unicode_escape_at(&self, hay: &[u8], start: usize) -> Option<usize> {
        let mut pos = start;
        for (ascii, units) in &self.chars {
            if pos >= hay.len() {
                return None;
            }
            // Try `\uXXXX` before raw ASCII fallback so literals containing `\` match
            // escapes like `\u005c` instead of consuming the leading backslash as a literal.
            if let Some(next_pos) = Self::match_unicode_units(hay, pos, units) {
                pos = next_pos;
                continue;
            }
            if let Some(byte) = ascii {
                if hay[pos] == *byte {
                    pos += 1;
                    continue;
                }
            }
            return None;
        }
        Some(pos)
    }

    fn found_in(&self, hay: &[u8], min_end: usize) -> bool {
        let first_utf8 = match self.utf8.first().copied() {
            Some(byte) => byte,
            None => return false,
        };
        let first_le = self.utf16_le.first().copied();
        let first_be = self.utf16_be.first().copied();
        let first_unreserved = is_rfc3986_unreserved(first_utf8);
        let first_ascii = self.chars.first().and_then(|(ascii, _)| *ascii);
        for start in 0..hay.len() {
            let byte = hay[start];
            if byte == first_utf8
                && start + self.utf8.len() <= hay.len()
                && start + self.utf8.len() >= min_end
                && hay[start..start + self.utf8.len()] == self.utf8[..]
            {
                return true;
            }
            if first_le == Some(byte)
                && start + self.utf16_le.len() <= hay.len()
                && start + self.utf16_le.len() >= min_end
                && hay[start..start + self.utf16_le.len()] == self.utf16_le[..]
            {
                return true;
            }
            if first_be == Some(byte)
                && start + self.utf16_be.len() <= hay.len()
                && start + self.utf16_be.len() >= min_end
                && hay[start..start + self.utf16_be.len()] == self.utf16_be[..]
            {
                return true;
            }
            if byte == b'%' || (first_unreserved && byte == first_utf8) {
                if let Some(end) = self.matches_percent_at(hay, start) {
                    if end >= min_end {
                        return true;
                    }
                }
            }
            if byte == b'\\' || first_ascii == Some(byte) {
                if let Some(end) = self.matches_unicode_escape_at(hay, start) {
                    if end >= min_end {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn contains_word_bytes(
    hay: &[u8],
    word: &[u8],
    carry_len: usize,
    has_prev: bool,
    is_final: bool,
) -> bool {
    let (Some(&first), Some(&last)) = (word.first(), word.last()) else {
        return false;
    };
    if hay.len() < word.len() {
        return false;
    }
    let first_is_word = is_ascii_word_byte(first);
    let last_is_word = is_ascii_word_byte(last);
    let limit = hay.len() - word.len();
    for start in 0..=limit {
        let end = start + word.len();
        // Matches ending strictly before `carry_len` were already judged with their full
        // right-hand boundary byte on the previous chunk.
        if end < carry_len {
            continue;
        }
        // Matches touching the end of a non-final chunk are deferred until the next chunk or EOF
        // so the right-hand boundary byte is known.
        if !is_final && end == hay.len() {
            continue;
        }
        if !hay[start..end].eq_ignore_ascii_case(word) {
            continue;
        }
        let prev_is_word = if start > 0 {
            is_ascii_word_byte(hay[start - 1])
        } else if has_prev {
            continue;
        } else {
            false
        };
        if prev_is_word == first_is_word {
            continue;
        }
        let next_is_word = if end < hay.len() {
            is_ascii_word_byte(hay[end])
        } else {
            false
        };
        if next_is_word == last_is_word {
            continue;
        }
        return true;
    }
    false
}

/// Chunk-independent streaming leak scanner implementing the §5.3 output gate.
///
/// Retains an overlap carry of `max(max_encoded_literal_len - 1, max_word_len + 1)` bytes
/// between chunks so encoded literals and word-bounded needles straddling chunk cuts are judged
/// identically to whole-entry scanning. Call [`LeakScanner::reset`] between archive entries.
pub struct LeakScanner {
    literals: Vec<EncodedLiteral>,
    words: Vec<(LeakClass, Vec<u8>)>,
    carry_cap: usize,
    carry: Vec<u8>,
    has_prev: bool,
}

impl LeakScanner {
    pub fn new(redactor: &Redactor, extra_literals: &[(LeakClass, &str)]) -> Self {
        let mut literals = Vec::new();
        let mut max_encoded_literal = 0usize;
        for (class, needle) in redactor
            .leak_literals()
            .into_iter()
            .chain(extra_literals.iter().copied())
        {
            if needle.is_empty() {
                continue;
            }
            max_encoded_literal = max_encoded_literal.max(encoded_literal_max_len(needle));
            literals.push(EncodedLiteral::new(class, needle));
        }
        let mut words = Vec::new();
        let mut max_word = 0usize;
        for user in &redactor.users {
            if !user.is_empty() {
                max_word = max_word.max(user.len());
                words.push((LeakClass::Account, user.as_bytes().to_vec()));
            }
        }
        for host in &redactor.hosts {
            if !host.is_empty() {
                max_word = max_word.max(host.len());
                words.push((LeakClass::Hostname, host.as_bytes().to_vec()));
            }
        }
        let literal_carry = max_encoded_literal.saturating_sub(1);
        let word_carry = if max_word > 0 {
            max_word.saturating_add(1)
        } else {
            0
        };
        let carry_cap = literal_carry.max(word_carry);
        Self {
            literals,
            words,
            carry_cap,
            carry: Vec::with_capacity(carry_cap),
            has_prev: false,
        }
    }

    pub fn carry_len(&self) -> usize {
        self.carry_cap
    }

    pub fn has_needles(&self) -> bool {
        !self.literals.is_empty() || !self.words.is_empty()
    }

    pub fn reset(&mut self) {
        self.carry.clear();
        self.has_prev = false;
    }

    pub fn push(&mut self, chunk: &[u8]) -> Option<LeakClass> {
        if chunk.is_empty() {
            return None;
        }
        let prior_len = self.carry.len();
        let prior_has_prev = self.has_prev;
        let combined: Vec<u8>;
        let hay: &[u8] = if prior_len == 0 {
            chunk
        } else {
            let mut buf = Vec::with_capacity(prior_len + chunk.len());
            buf.extend_from_slice(&self.carry);
            buf.extend_from_slice(chunk);
            combined = buf;
            &combined
        };
        if let Some(class) = self.scan(hay, prior_len, prior_has_prev, false) {
            return Some(class);
        }
        if self.carry_cap > 0 {
            if hay.len() > self.carry_cap {
                let start = hay.len() - self.carry_cap;
                let tail = hay[start..].to_vec();
                self.carry = tail;
                self.has_prev = true;
            } else {
                self.carry = hay.to_vec();
                self.has_prev = prior_has_prev;
            }
        }
        None
    }

    pub fn finish(&mut self) -> Option<LeakClass> {
        if self.carry.is_empty() {
            return None;
        }
        let prior_len = self.carry.len();
        let prior_has_prev = self.has_prev;
        let found = self.scan(&self.carry, prior_len, prior_has_prev, true);
        self.reset();
        found
    }

    fn scan(
        &self,
        hay: &[u8],
        carry_len: usize,
        has_prev: bool,
        is_final: bool,
    ) -> Option<LeakClass> {
        if !is_final {
            let min_end = carry_len.saturating_add(1);
            for literal in &self.literals {
                if literal.found_in(hay, min_end) {
                    return Some(literal.class);
                }
            }
        }
        for (class, word) in &self.words {
            if contains_word_bytes(hay, word, carry_len, has_prev, is_final) {
                return Some(*class);
            }
        }
        None
    }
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

/// Discover account names and home paths embedded in configured manifest values.
pub fn extract_identities(value: &Value) -> Result<(Vec<String>, Vec<String>), StageError> {
    let rules = default_rules()?;
    fn visit(re: &Regex, text: &str, homes: &mut Vec<String>, users: &mut Vec<String>) {
        {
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
    fn walk(re: &Regex, value: &Value, homes: &mut Vec<String>, users: &mut Vec<String>) {
        match value {
            Value::String(text) => visit(re, text, homes, users),
            Value::Array(items) => {
                for item in items {
                    walk(re, item, homes, users);
                }
            }
            Value::Object(object) => {
                for item in object.values() {
                    walk(re, item, homes, users);
                }
            }
            _ => {}
        }
    }
    let mut homes = Vec::new();
    let mut users = Vec::new();
    walk(&rules.generic_user_path, value, &mut homes, &mut users);
    homes.sort();
    homes.dedup();
    users.sort();
    users.dedup();
    Ok((homes, users))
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
    rules: &CompiledRules,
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
        scrub_physical_line(rules, body, carry, counts, &mut out);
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
    rules: &CompiledRules,
    body: &str,
    carry: &mut ScrubCarry,
    counts: &mut BTreeMap<String, u64>,
    out: &mut String,
) {
    let escapes = &rules.escape_break;
    if !escapes.is_match(body) {
        scrub_secret_line(rules, body, carry, counts, out);
        return;
    }
    let mut last = 0;
    let mut first = true;
    for found in escapes.find_iter(body) {
        if !first {
            carry.col = 0;
            carry.line_indent = None;
        }
        first = false;
        scrub_secret_line(rules, &body[last..found.start()], carry, counts, out);
        out.push_str(found.as_str());
        last = found.end();
    }
    carry.col = 0;
    carry.line_indent = None;
    scrub_secret_line(rules, &body[last..], carry, counts, out);
}

fn scrub_secret_line(
    rules: &CompiledRules,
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
    for (name, regex, replacement) in &rules.line {
        if regex.is_match(&line) {
            bump(counts, name, regex.find_iter(&line).count() as u64);
            line = regex.replace_all(&line, *replacement).into_owned();
        }
    }
    let simple: [(&str, &Regex, &str); 3] = [
        ("bearer_header", &rules.bearer_header, "${1}<REDACTED>"),
        ("bearer", &rules.bearer_any, "Bearer <REDACTED>"),
        ("sk_key", &rules.sk_secret, "<REDACTED>"),
    ];
    for (name, regex, replacement) in simple {
        if regex.is_match(&line) {
            bump(counts, name, regex.find_iter(&line).count() as u64);
            line = regex.replace_all(&line, replacement).into_owned();
        }
    }
    for (name, regex) in [("secret_kv", &rules.secret_kv), ("api_key", &rules.api_key)] {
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
            let (applied, satisfied) = apply_pending(rules, kind, &line, indent, carry, counts);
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
    carry.pending = if rules.trailing_secret_key.is_match(&line) {
        Some(PendingKey::Secret)
    } else if rules.trailing_api_key.is_match(&line) {
        Some(PendingKey::ApiKey)
    } else if rules.trailing_bearer.is_match(&line) {
        Some(PendingKey::Bearer)
    } else if rules.trailing_auth.is_match(&line) {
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
    rules: &CompiledRules,
    kind: PendingKey,
    line: &str,
    indent: usize,
    carry: &mut ScrubCarry,
    counts: &mut BTreeMap<String, u64>,
) -> (String, bool) {
    let re = if matches!(kind, PendingKey::Bearer | PendingKey::Auth) {
        &rules.pending_bearer
    } else {
        &rules.pending_value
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
        let Some(caps) = re.captures(rest) else {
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
    /// Build a redactor over the process-wide compiled rules. Fails (never weakens) when a
    /// rule pattern does not compile.
    pub fn new(home_paths: Vec<String>, users: Vec<String>) -> Result<Self, StageError> {
        Ok(Self::with_rules(default_rules()?, home_paths, users))
    }

    /// Build a redactor over an explicit compiled rule set (see [`compile_rules`]).
    pub fn with_rules(
        rules: Arc<CompiledRules>,
        home_paths: Vec<String>,
        users: Vec<String>,
    ) -> Self {
        let (homes, users) = normalize_identities(home_paths, users);
        Self {
            home_paths: homes,
            users,
            hosts: Vec::new(),
            known_secrets: Vec::new(),
            rules,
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
        self
    }

    pub fn for_single_user(console_user: &str, home_dir: &str) -> Result<Self, StageError> {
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

    /// Build a redactor from observed console/stage identities plus extra home paths. The
    /// non-empty identity is mandatory so an unavailable observation fails before a redactor can
    /// silently skip user/home rules.
    pub fn for_observed_identities(
        identity: &ObservedIdentities,
        extra_homes: Vec<String>,
    ) -> Result<Self, StageError> {
        let mut homes = extra_homes;
        for account in [identity.console_account(), identity.stage_account()] {
            let home = format!("/Users/{account}");
            if !homes.iter().any(|existing| existing == &home) {
                homes.push(home);
            }
        }
        Self::new(
            homes,
            vec![
                identity.console_account().to_owned(),
                identity.stage_account().to_owned(),
            ],
        )
    }

    pub fn with_hostnames(mut self, hosts: Vec<String>) -> Self {
        let mut hosts: Vec<String> = hosts
            .into_iter()
            .map(|host| host.trim().to_owned())
            .filter(|host| !host.is_empty())
            .collect();
        hosts.sort();
        hosts.dedup();
        self.hosts = hosts;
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

    /// Literal needles of the output leak gate, with their class: known secrets and home
    /// paths. Account names and hostnames are word needles ([`Redactor::find_word_leak`]).
    pub fn leak_literals(&self) -> Vec<(LeakClass, &str)> {
        self.known_secrets
            .iter()
            .map(|secret| (LeakClass::KnownSecret, secret.as_str()))
            .chain(
                self.home_paths
                    .iter()
                    .map(|home| (LeakClass::HomePath, home.as_str())),
            )
            .collect()
    }

    /// First configured account name or hostname that occurs in `text` under the same
    /// word-boundary, ASCII-case-insensitive rule the redactor itself applies. This is the
    /// verifier's independent view of what `scrub_str` must already have removed.
    pub fn find_word_leak(&self, text: &str) -> Option<LeakClass> {
        if self.users.iter().any(|user| contains_word(text, user)) {
            return Some(LeakClass::Account);
        }
        if self.hosts.iter().any(|host| contains_word(text, host)) {
            return Some(LeakClass::Hostname);
        }
        None
    }

    /// Byte-level §5.3 leak gate over a complete slice: checks encoded literal needles
    /// (`known_secrets`, `home_paths`) and ASCII-case-insensitive word-bounded needles (`users`,
    /// `hosts`) with bytes `>= 0x80` treated as non-word.
    pub fn find_leak(&self, bytes: &[u8]) -> Option<LeakClass> {
        self.find_leak_with_extra(bytes, &[])
    }

    /// Like [`Redactor::find_leak`], plus caller-supplied extra literal needles (for example,
    /// `LeakClass::HostKey`).
    pub fn find_leak_with_extra(
        &self,
        bytes: &[u8],
        extra_literals: &[(LeakClass, &str)],
    ) -> Option<LeakClass> {
        let scanner = LeakScanner::new(self, extra_literals);
        for literal in &scanner.literals {
            if literal.found_in(bytes, 1) {
                return Some(literal.class);
            }
        }
        for (class, word) in &scanner.words {
            if contains_word_bytes(bytes, word, 0, false, true) {
                return Some(*class);
            }
        }
        None
    }

    /// Minimum carry overlap in bytes required by chunked §5.3 leak scanning:
    /// `max(max_encoded_literal_len - 1, max_word_len + 1)`.
    pub fn leak_carry_len(&self, extra_literals: &[(LeakClass, &str)]) -> usize {
        LeakScanner::new(self, extra_literals).carry_len()
    }

    /// Longest needle of the whole leak gate (literals, account names, hostnames), in raw UTF-8
    /// bytes. For chunk-overlap sizing use [`Redactor::leak_carry_len`].
    pub fn max_leak_needle_len(&self) -> usize {
        self.leak_literals()
            .iter()
            .map(|(_, needle)| needle.len())
            .chain(self.users.iter().map(String::len))
            .chain(self.hosts.iter().map(String::len))
            .fold(0, usize::max)
    }

    /// True when the gate has no identity at all to look for (an identity-less redactor must
    /// never be mistaken for a clean scan).
    pub fn has_leak_needles(&self) -> bool {
        !(self.known_secrets.is_empty()
            && self.home_paths.is_empty()
            && self.users.is_empty()
            && self.hosts.is_empty())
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

    fn extra_users_for_value(&self, value: &Value) -> Vec<String> {
        let mut names = Vec::new();
        collect_generic_usernames(&self.rules.generic_user_path, value, &mut names);
        names.sort();
        names.dedup();
        names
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
        extra_users: &[String],
    ) -> (String, BTreeMap<String, u64>) {
        self.scrub_inner(text, extra_users, None)
    }

    fn scrub_inner(
        &self,
        text: &str,
        extra_users: &[String],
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
        let rules = &*self.rules;
        let mut discovered_users = Vec::new();
        {
            let path_re = &rules.generic_user_path;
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
            let (replaced, found) = replace_word(&out, &name, "<USER>");
            if found > 0 {
                out = replaced;
                *counts.entry(String::from("user")).or_insert(0) += found;
            }
        }
        {
            let userinfo = &rules.url_userinfo;
            if userinfo.is_match(&out) {
                let occurrences = userinfo.find_iter(&out).count() as u64;
                out = userinfo
                    .replace_all(&out, "${1}<REDACTED>${2}")
                    .into_owned();
                *counts.entry(String::from("url_userinfo")).or_insert(0) += occurrences;
            }
        }
        {
            let temp = &rules.temp_path;
            if temp.is_match(&out) {
                let occurrences = temp.find_iter(&out).count() as u64;
                out = temp.replace_all(&out, "<TMP>").into_owned();
                *counts.entry(String::from("temp_path")).or_insert(0) += occurrences;
            }
        }
        {
            let host = &rules.private_host;
            if host.is_match(&out) {
                let occurrences = host.find_iter(&out).count() as u64;
                out = host.replace_all(&out, "<STAGE_HOST>").into_owned();
                *counts.entry(String::from("host_address")).or_insert(0) += occurrences;
            }
        }
        {
            let email = &rules.email;
            if email.is_match(&out) {
                let occurrences = email.find_iter(&out).count() as u64;
                out = email.replace_all(&out, "<STAGE_HOST>").into_owned();
                *counts.entry(String::from("email")).or_insert(0) += occurrences;
            }
        }
        for host in &self.hosts {
            let (replaced, found) = replace_word(&out, host, "<STAGE_HOST>");
            if found > 0 {
                out = replaced;
                *counts.entry(String::from("hostname")).or_insert(0) += found;
            }
        }
        {
            let host_re = &rules.local_hostname;
            if host_re.is_match(&out) {
                let occurrences = host_re.find_iter(&out).count() as u64;
                out = host_re.replace_all(&out, "<STAGE_HOST>").into_owned();
                *counts.entry(String::from("hostname")).or_insert(0) += occurrences;
            }
        }
        {
            let id_re = &rules.external_id;
            if id_re.is_match(&out) {
                let occurrences = id_re.find_iter(&out).count() as u64;
                out = id_re.replace_all(&out, "<ID>").into_owned();
                *counts.entry(String::from("external_id")).or_insert(0) += occurrences;
            }
        }
        for user in self.users.iter().chain(extra_users.iter()) {
            let (replaced, found) = replace_word(&out, user, "<USER>");
            if found > 0 {
                out = replaced;
                *counts.entry(String::from("user")).or_insert(0) += found;
            }
        }
        let out = scrub_secret_lines(rules, &out, carry, &mut counts);
        (out, counts)
    }

    pub fn scrub_value(&self, value: &Value) -> Value {
        self.scrub_value_counted(value).0
    }

    fn scrub_value_counted(&self, value: &Value) -> (Value, BTreeMap<String, u64>) {
        let extra_users = self.extra_users_for_value(value);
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
        extra_users: &[String],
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
        let extra_users = self.extra_users_for_value(value);
        self.scrub_text_values_with_extra(value, &extra_users)
    }

    fn scrub_text_values_with_extra(&self, value: &Value, extra_users: &[String]) -> Value {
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

fn collect_generic_usernames(re: &Regex, value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            for caps in re.captures_iter(text) {
                let path = &caps[0];
                let name = &caps[1];
                if !(name == "Shared" && path.starts_with("/Users/")) && !name.is_empty() {
                    out.push(name.to_owned());
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_generic_usernames(re, item, out);
            }
        }
        Value::Object(object) => {
            for item in object.values() {
                collect_generic_usernames(re, item, out);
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
    fn observed_identities_reject_empty_control_and_nonprinting_names_and_scrub_both_accounts() {
        for (console, stage) in [
            ("", "stageaccount"),
            ("consoleowner", ""),
            ("console\nuser", "stageaccount"),
            ("consoleowner", "stage\u{202e}user"),
            ("consoleowner", "stage:account"),
            ("consoleowner", "consoleowner"),
        ] {
            assert!(
                ObservedIdentities::new(console, stage).is_err(),
                "identity pair ({console:?}, {stage:?}) must be refused"
            );
        }
        let identity = ObservedIdentities::new("consoleowner", "stageaccount").unwrap();
        let console_home = format!("/{}/{}", "Users", "consoleowner");
        let stage_home = format!("/{}/{}", "Users", "stageaccount");
        let redactor = Redactor::for_observed_identities(&identity, vec![String::from("/opt/run")])
            .expect("redactor")
            .with_known_secrets(&[String::from("sk-configured-secret")]);
        let scrubbed = redactor.scrub_value(&json!({
            "console": format!("consoleowner wrote {console_home}/Library/x"),
            "stage": format!("stageaccount wrote {stage_home}/out"),
            "run": "/opt/run/job.log",
            "secret": "token=sk-configured-secret",
        }));
        let text = serde_json::to_string(&scrubbed).unwrap();
        for forbidden in [
            String::from("consoleowner"),
            String::from("stageaccount"),
            console_home,
            stage_home,
            String::from("/opt/run"),
            String::from("sk-configured-secret"),
        ] {
            assert!(!text.contains(&forbidden), "leaked {forbidden}: {text}");
        }
        assert!(text.contains("<USER>"));
        assert!(text.contains("<HOME>"));
        assert!(text.contains("<REDACTED>"));
    }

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
            .expect("redactor")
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
        let redactor =
            Redactor::for_single_user("current-user", "/tmp/current-home").expect("redactor");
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
            .expect("redactor")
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
            .expect("redactor")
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
        let (homes, users) = extract_identities(&identities).expect("redactor");
        assert!(homes.iter().any(|home| home == &foreign_fixture_path));
        assert!(users.iter().any(|user| user == "fixture-account"));
        assert!(users.iter().any(|user| user == "stage-account"));
    }

    #[test]
    fn find_leak_catches_unicode_escaped_backslash_literals() {
        let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
            .expect("redactor")
            .with_known_secrets(&[String::from("a\\b")]);
        assert_eq!(
            redactor.find_leak(br"\u0061\u005c\u0062"),
            Some(LeakClass::KnownSecret)
        );
        assert_eq!(
            redactor.find_leak(br"a\u005cb"),
            Some(LeakClass::KnownSecret)
        );
        assert_eq!(
            redactor.find_leak(br"a\\u0062"),
            Some(LeakClass::KnownSecret)
        );
        assert_eq!(redactor.find_leak(br"a\u0062"), None);
    }
}
