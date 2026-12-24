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
    host_res: Vec<Regex>,
    known_secrets: Vec<String>,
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
        let mut all_users: Vec<String> = users;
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
        let user_res = all_users
            .into_iter()
            .map(|user| user.trim().to_owned())
            .filter(|user| !user.is_empty())
            .filter_map(|user| Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&user))).ok())
            .collect();
        Self {
            home_paths: homes,
            user_res,
            host_res: Vec::new(),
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

    /// Build a redactor from observed console/stage identities plus extra home paths. The
    /// non-empty identity is mandatory so an unavailable observation fails before a redactor can
    /// silently skip user/home rules.
    pub fn for_observed_identities(
        identity: &ObservedIdentities,
        extra_homes: Vec<String>,
    ) -> Self {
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
        self.host_res = hosts
            .into_iter()
            .filter_map(|host| Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&host))).ok())
            .collect();
        self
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
        self.scrub_str_counted_with_extra(text, &[]).0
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

    fn scrub_str_counted_with_extra(
        &self,
        text: &str,
        extra_users: &[Regex],
    ) -> (String, BTreeMap<String, u64>) {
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
        if let Some(path_re) = generic_user_path_re() {
            let mut discovered_users = Vec::new();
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
            for name in discovered_users {
                if let Ok(re) = Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&name))) {
                    if re.is_match(&out) {
                        let found = re.find_iter(&out).count() as u64;
                        out = re.replace_all(&out, "<USER>").into_owned();
                        *counts.entry(String::from("user")).or_insert(0) += found;
                    }
                }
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
        let extra_users = self.extra_user_res_for_value(value);
        self.scrub_value_counted_with_extra(value, &extra_users)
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
                    if sensitive_key(key) && !item.is_null() {
                        *counts.entry(String::from("sensitive_field")).or_insert(0) += 1;
                        out.insert(key.clone(), Value::String(String::from("<REDACTED>")));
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
                    out.insert(
                        key.clone(),
                        self.scrub_text_values_with_extra(item, extra_users),
                    );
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
}
