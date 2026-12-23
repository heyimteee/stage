use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub const REDACTION_RULES_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReport {
    pub rules_version: u32,
    pub applied_at: u64,
    pub counts_by_rule: BTreeMap<String, u64>,
}

#[derive(Debug, Clone)]
pub struct Redactor {
    home_paths: Vec<String>,
    user_res: Vec<Regex>,
    known_secrets: Vec<String>,
}

fn bearer_header_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]+").ok())
        .as_ref()
}

fn bearer_any_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+").ok())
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
        Regex::new(r#"(?i)\b([A-Za-z0-9_-]*(?:password|passwd|secret|token)[A-Za-z0-9_-]*)("?)(\s*[:=]\s*|\s+)("[^"]*"|'[^']*'|[^\s,;}\]]+)"#)
            .ok()
    })
    .as_ref()
}

fn api_key_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(x[-_]?api[-_]?key|api[ _-]?key|apikey)\b("?)(\s*[:=]\s*|\s+)("[^"]*"|'[^']*'|[^\s,;}\]]+)"#)
            .ok()
    })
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

fn sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "authorization",
        "credential",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

impl Redactor {
    pub fn new(home_paths: Vec<String>, users: Vec<String>) -> Self {
        let mut homes: Vec<String> = home_paths
            .into_iter()
            .map(|path| path.trim().trim_end_matches('/').to_owned())
            .filter(|path| !path.is_empty())
            .collect();
        homes.sort_by_key(|path| std::cmp::Reverse(path.len()));
        homes.dedup();
        let user_res = users
            .into_iter()
            .map(|user| user.trim().to_owned())
            .filter(|user| !user.is_empty())
            .filter_map(|user| Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&user))).ok())
            .collect();
        Self {
            home_paths: homes,
            user_res,
            known_secrets: Vec::new(),
        }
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

    pub fn with_known_secrets(mut self, secrets: &[String]) -> Self {
        self.known_secrets = secrets
            .iter()
            .map(|secret| secret.trim().to_owned())
            .filter(|secret| !secret.is_empty())
            .collect();
        self.known_secrets
            .sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        self
    }

    pub fn scrub_str(&self, text: &str) -> String {
        self.scrub_str_counted(text).0
    }

    fn scrub_str_counted(&self, text: &str) -> (String, BTreeMap<String, u64>) {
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
        for user in &self.user_res {
            if user.is_match(&out) {
                let occurrences = user.find_iter(&out).count() as u64;
                out = user.replace_all(&out, "<USER>").into_owned();
                *counts.entry(String::from("user")).or_insert(0) += occurrences;
            }
        }
        let rules: [(&str, Option<&Regex>, &str); 5] = [
            ("bearer_header", bearer_header_re(), "${1}<REDACTED>"),
            ("bearer", bearer_any_re(), "Bearer <REDACTED>"),
            ("sk_key", sk_secret_re(), "<REDACTED>"),
            ("secret_kv", secret_kv_re(), "${1}${2}${3}<REDACTED>"),
            ("api_key", api_key_re(), "${1}${2}${3}<REDACTED>"),
        ];
        for (name, regex, replacement) in rules {
            let Some(regex) = regex else {
                continue;
            };
            if regex.is_match(&out) {
                let occurrences = regex.find_iter(&out).count() as u64;
                out = regex.replace_all(&out, replacement).into_owned();
                *counts.entry(String::from(name)).or_insert(0) += occurrences;
            }
        }
        (out, counts)
    }

    pub fn scrub_value(&self, value: &Value) -> Value {
        self.scrub_value_counted(value).0
    }

    fn scrub_value_counted(&self, value: &Value) -> (Value, BTreeMap<String, u64>) {
        let mut counts = BTreeMap::new();
        let result = match value {
            Value::String(text) => {
                let (out, local) = self.scrub_str_counted(text);
                merge_counts(&mut counts, local);
                Value::String(out)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| {
                        let (out, local) = self.scrub_value_counted(item);
                        merge_counts(&mut counts, local);
                        out
                    })
                    .collect(),
            ),
            Value::Object(object) => {
                let mut out = Map::new();
                for (key, item) in object {
                    if sensitive_key(key) && !item.is_null() {
                        *counts.entry(String::from("sensitive_field")).or_insert(0) += 1;
                        out.insert(key.clone(), Value::String(String::from("<REDACTED>")));
                    } else {
                        let (scrubbed, local) = self.scrub_value_counted(item);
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
        match value {
            Value::String(text) => Value::String(self.scrub_str(text)),
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.scrub_text_values(item))
                    .collect(),
            ),
            Value::Object(object) => {
                let mut out = Map::new();
                for (key, item) in object {
                    out.insert(key.clone(), self.scrub_text_values(item));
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

fn merge_counts(target: &mut BTreeMap<String, u64>, source: BTreeMap<String, u64>) {
    for (key, value) in source {
        *target.entry(key).or_insert(0) += value;
    }
}

pub fn redact_value(value: &Value, console_user: &str, home_dir: &str) -> Value {
    Redactor::for_single_user(console_user, home_dir).scrub_value(value)
}

pub fn redact_str(text: &str, console_user: &str, home_dir: &str) -> String {
    Redactor::for_single_user(console_user, home_dir).scrub_str(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
}
