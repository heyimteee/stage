use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

use crate::error::ErrorCode;
use crate::profile::Preset;

use super::schema::{
    display_spec_valid, env_key_valid, hook_name_valid, parse_duration_ms, pointer_index,
    pointer_join, profile_name_valid, project_name_valid, string_map, test_name_valid,
    validate_capability_list, validate_relative_path, AppInstall, AppSpec, ArtifactSpec,
    CaptureSelector, Diagnostic, EnvironmentSpec, HookSpec, HooksSpec, ModesSpec,
    NormalizedManifest, PermissionSeed, ProfileSpec, RetryOn, RetrySpec, SecretRef,
    StageProfileRef, TestSpec, WorkspaceSpec, DEFAULT_HOOK_TIMEOUT_MS, DEFAULT_TEST_TIMEOUT_MS,
    MAX_RETRIES, MAX_RETRY_BACKOFF_MS, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS, STAGEFILE_SCHEMA_VERSION,
};
use crate::mode::{AppCooperation, ModeId};

pub struct ValidationResult {
    pub manifest: Option<NormalizedManifest>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ValidationResult {
    pub fn valid(&self) -> bool {
        self.diagnostics.is_empty() && self.manifest.is_some()
    }

    pub fn diagnostics_sorted(&self) -> Vec<Diagnostic> {
        let mut diagnostics = self.diagnostics.clone();
        diagnostics.sort_by(|a, b| {
            (a.pointer.as_str(), a.code.as_str(), a.message.as_str()).cmp(&(
                b.pointer.as_str(),
                b.code.as_str(),
                b.message.as_str(),
            ))
        });
        diagnostics
    }
}

enum GlobCheckError {
    Escape,
    Invalid,
}

#[derive(Debug, Clone)]
enum GlobToken {
    Literal(char),
    Any,
    Star,
    Class {
        matches_dot: bool,
        explicit_dot: bool,
    },
    Alternates(Vec<Vec<GlobToken>>),
}

struct ComponentParser {
    chars: Vec<char>,
    pos: usize,
}

impl ComponentParser {
    fn new(component: &str) -> Self {
        Self {
            chars: component.chars().collect(),
            pos: 0,
        }
    }

    fn parse(mut self) -> Option<Vec<GlobToken>> {
        let tokens = self.parse_sequence(false)?;
        if self.pos == self.chars.len() {
            Some(tokens)
        } else {
            None
        }
    }

    fn parse_sequence(&mut self, in_brace: bool) -> Option<Vec<GlobToken>> {
        let mut tokens = Vec::new();
        while let Some(&ch) = self.chars.get(self.pos) {
            if in_brace && (ch == ',' || ch == '}') {
                break;
            }
            match ch {
                '*' => {
                    while self.chars.get(self.pos) == Some(&'*') {
                        self.pos += 1;
                    }
                    tokens.push(GlobToken::Star);
                }
                '?' => {
                    self.pos += 1;
                    tokens.push(GlobToken::Any);
                }
                '[' => tokens.push(self.parse_class()?),
                '{' => {
                    self.pos += 1;
                    let mut branches = Vec::new();
                    loop {
                        branches.push(self.parse_sequence(true)?);
                        match self.chars.get(self.pos) {
                            Some(',') => self.pos += 1,
                            Some('}') => {
                                self.pos += 1;
                                break;
                            }
                            _ => return None,
                        }
                    }
                    tokens.push(GlobToken::Alternates(branches));
                }
                other => {
                    self.pos += 1;
                    tokens.push(GlobToken::Literal(other));
                }
            }
        }
        Some(tokens)
    }

    fn parse_class(&mut self) -> Option<GlobToken> {
        self.pos += 1;
        let negated = match self.chars.get(self.pos) {
            Some('!') | Some('^') => {
                self.pos += 1;
                true
            }
            _ => false,
        };
        let mut ranges: Vec<(char, char)> = Vec::new();
        let mut first = true;
        let mut in_range = false;
        loop {
            let c = *self.chars.get(self.pos)?;
            if c == ']' && !first {
                self.pos += 1;
                break;
            }
            if c == '[' && !in_range && self.chars.get(self.pos + 1) == Some(&':') {
                if let Some(posix) = self.try_parse_posix() {
                    ranges.extend_from_slice(posix);
                    in_range = false;
                    first = false;
                    continue;
                }
            }
            self.pos += 1;
            match c {
                ']' => ranges.push((']', ']')),
                '-' if first => ranges.push(('-', '-')),
                '-' if in_range => {
                    let last = ranges.last_mut()?;
                    last.1 = '-';
                    if last.1 < last.0 {
                        return None;
                    }
                    in_range = false;
                }
                '-' => in_range = true,
                c => {
                    if in_range {
                        let last = ranges.last_mut()?;
                        last.1 = c;
                        if last.1 < last.0 {
                            return None;
                        }
                    } else {
                        ranges.push((c, c));
                    }
                    in_range = false;
                }
            }
            first = false;
        }
        if in_range {
            ranges.push(('-', '-'));
        }
        let contains_dot = ranges
            .iter()
            .any(|(start, end)| *start <= '.' && '.' <= *end);
        let matches_dot = if negated { !contains_dot } else { contains_dot };
        let explicit_dot = !negated && matches_dot;
        Some(GlobToken::Class {
            matches_dot,
            explicit_dot,
        })
    }

    fn try_parse_posix(&mut self) -> Option<&'static [(char, char)]> {
        let mut idx = self.pos + 2;
        let mut name = String::new();
        loop {
            match self.chars.get(idx).copied() {
                Some(':') if self.chars.get(idx + 1) == Some(&']') => {
                    let ranges = posix_class_ranges(&name)?;
                    self.pos = idx + 2;
                    return Some(ranges);
                }
                Some(c) if c.is_ascii_lowercase() && name.len() < 8 => {
                    name.push(c);
                    idx += 1;
                }
                _ => return None,
            }
        }
    }
}

fn posix_class_ranges(name: &str) -> Option<&'static [(char, char)]> {
    Some(match name {
        "alnum" => &[('0', '9'), ('A', 'Z'), ('a', 'z')],
        "alpha" => &[('A', 'Z'), ('a', 'z')],
        "blank" => &[('\t', '\t'), (' ', ' ')],
        "cntrl" => &[('\x00', '\x1f'), ('\x7f', '\x7f')],
        "digit" => &[('0', '9')],
        "graph" => &[('!', '~')],
        "lower" => &[('a', 'z')],
        "print" => &[(' ', '~')],
        "punct" => &[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
        "space" => &[('\t', '\r'), (' ', ' ')],
        "upper" => &[('A', 'Z')],
        "xdigit" => &[('0', '9'), ('A', 'F'), ('a', 'f')],
        _ => return None,
    })
}

fn apply_sequence(tokens: &[GlobToken], start: &[bool; 6]) -> [bool; 6] {
    let mut states = *start;
    for token in tokens {
        states = match token {
            GlobToken::Literal('.') => {
                let mut next = [false; 6];
                for len in 0..2 {
                    for explicit in 0..2 {
                        if states[len * 2 + explicit] {
                            next[(len + 1) * 2 + 1] = true;
                        }
                    }
                }
                next
            }
            GlobToken::Literal(_) => [false; 6],
            GlobToken::Any
            | GlobToken::Class {
                matches_dot: true, ..
            } => {
                let explicit_dot = matches!(
                    token,
                    GlobToken::Class {
                        explicit_dot: true,
                        ..
                    }
                );
                let mut next = [false; 6];
                for len in 0..2 {
                    for explicit in 0..2 {
                        if states[len * 2 + explicit] {
                            next[(len + 1) * 2 + (explicit | usize::from(explicit_dot))] = true;
                        }
                    }
                }
                next
            }
            GlobToken::Class {
                matches_dot: false, ..
            } => [false; 6],
            GlobToken::Star => {
                let mut next = [false; 6];
                for len in 0..=2 {
                    for explicit in 0..2 {
                        if states[len * 2 + explicit] {
                            for target_len in len..=2 {
                                next[target_len * 2 + explicit] = true;
                            }
                        }
                    }
                }
                next
            }
            GlobToken::Alternates(branches) => {
                let mut merged = [false; 6];
                for branch in branches {
                    let result = apply_sequence(branch, &states);
                    for (index, matched) in result.iter().enumerate() {
                        merged[index] |= *matched;
                    }
                }
                merged
            }
        };
        if !states.iter().any(|matched| *matched) {
            break;
        }
    }
    states
}

fn component_matches_dot_component(component: &str) -> Option<bool> {
    let tokens = ComponentParser::new(component).parse()?;
    let mut start = [false; 6];
    start[0] = true;
    let states = apply_sequence(&tokens, &start);
    Some(states[3] || states[5])
}

fn check_confined_glob(pattern: &str) -> Result<(), GlobCheckError> {
    if pattern.trim().is_empty()
        || pattern.contains('\0')
        || pattern.contains('\n')
        || pattern.contains('\r')
        || pattern.contains('\\')
        || pattern.starts_with('/')
    {
        return Err(GlobCheckError::Escape);
    }
    if globset::GlobBuilder::new(pattern)
        .literal_separator(true)
        .build()
        .is_err()
    {
        return Err(GlobCheckError::Invalid);
    }
    for component in pattern.split('/') {
        if component.is_empty() {
            continue;
        }
        match component_matches_dot_component(component) {
            Some(true) => return Err(GlobCheckError::Escape),
            Some(false) => {}
            None => return Err(GlobCheckError::Invalid),
        }
    }
    Ok(())
}

struct Validator {
    diagnostics: Vec<Diagnostic>,
}

impl Validator {
    fn new() -> Self {
        Self {
            diagnostics: Vec::new(),
        }
    }

    fn push(&mut self, code: ErrorCode, pointer: impl Into<String>, message: impl Into<String>) {
        self.diagnostics
            .push(Diagnostic::new(code, pointer, message));
    }

    fn schema(&mut self, pointer: impl Into<String>, message: impl Into<String>) {
        self.push(ErrorCode::ConfigManifestSchemaInvalid, pointer, message);
    }

    fn expect_object<'v>(
        &mut self,
        value: &'v Value,
        pointer: &str,
    ) -> Option<&'v Map<String, Value>> {
        if let Some(object) = value.as_object() {
            Some(object)
        } else {
            self.schema(pointer, "expected a mapping/object");
            None
        }
    }

    fn expect_string<'v>(&mut self, value: &'v Value, pointer: &str) -> Option<&'v str> {
        match value.as_str() {
            Some(text) => Some(text),
            None => {
                self.schema(pointer, "expected a string");
                None
            }
        }
    }

    fn expect_bool(&mut self, value: &Value, pointer: &str, default: bool) -> bool {
        match value.as_bool() {
            Some(value) => value,
            None => {
                self.schema(pointer, "expected a boolean");
                default
            }
        }
    }

    fn expect_string_array(&mut self, value: &Value, pointer: &str) -> Option<Vec<String>> {
        let Some(array) = value.as_array() else {
            self.schema(pointer, "expected a list of strings");
            return None;
        };
        let mut out = Vec::new();
        for (index, item) in array.iter().enumerate() {
            match item.as_str() {
                Some(text) => out.push(text.to_owned()),
                None => self.schema(pointer_index(pointer, index), "expected a string"),
            }
        }
        Some(out)
    }

    fn check_unknown(
        &mut self,
        object: &Map<String, Value>,
        pointer: &str,
        allowed: &[&str],
        allow_top_extensions: bool,
    ) {
        for key in object.keys() {
            let valid_extension = allow_top_extensions && key.starts_with("x-") && key.len() > 2;
            if !allowed.contains(&key.as_str()) && !valid_extension {
                self.schema(pointer_join(pointer, key), format!("unknown field `{key}`"));
            }
        }
    }

    fn path(&mut self, value: &Value, pointer: &str, allow_root: bool) -> Option<String> {
        let Some(text) = value.as_str() else {
            self.schema(pointer, "expected a relative path string");
            return None;
        };
        match validate_relative_path(text, pointer) {
            (Some(normalized), None) => {
                if !allow_root && normalized == "." {
                    self.schema(pointer, "path must name a project file, not the root");
                    None
                } else {
                    Some(normalized)
                }
            }
            (_, Some(diagnostic)) => {
                self.diagnostics.push(diagnostic);
                None
            }
            _ => None,
        }
    }

    fn executable_path(&mut self, value: &Value, pointer: &str) -> Option<String> {
        let Some(text) = value.as_str() else {
            self.schema(pointer, "expected an executable path string");
            return None;
        };
        if text
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>'))
        {
            self.schema(
                pointer,
                "run must be an executable path plus argv, never a shell command string",
            );
            return None;
        }
        self.path(value, pointer, false)
    }

    fn timeout(
        &mut self,
        value: Option<&Value>,
        pointer: &str,
        default_ms: u64,
        code: ErrorCode,
    ) -> u64 {
        let Some(value) = value else {
            return default_ms;
        };
        let Some(text) = value.as_str() else {
            self.push(
                code,
                pointer,
                "timeout must be a duration string such as 30s, 5m or 1h",
            );
            return default_ms;
        };
        match parse_duration_ms(text) {
            Ok(ms) if (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&ms) => ms,
            Ok(_) => {
                self.push(
                    code,
                    pointer,
                    format!(
                        "configured timeout {text} must be between {}s and 6h",
                        MIN_TIMEOUT_MS / 1000
                    ),
                );
                default_ms
            }
            Err(message) => {
                self.push(code, pointer, message);
                default_ms
            }
        }
    }

    fn validate_profile(&mut self, name: &str, value: &Value, pointer: &str) -> ProfileSpec {
        let mut profile = ProfileSpec::default();
        let Some(object) = self.expect_object(value, pointer) else {
            return profile;
        };
        self.check_unknown(
            object,
            pointer,
            &[
                "requires",
                "stage_profile",
                "golden_home",
                "permissions",
                "env",
            ],
            false,
        );
        if let Some(requires) = object.get("requires") {
            if let Some(list) = validate_capability_list(
                requires,
                &pointer_join(pointer, "requires"),
                &mut self.diagnostics,
            ) {
                profile.requires = list;
            }
        }
        if let Some(stage_profile) = object.get("stage_profile") {
            let sp_pointer = pointer_join(pointer, "stage_profile");
            if let Some(sp_object) = self.expect_object(stage_profile, &sp_pointer) {
                self.check_unknown(sp_object, &sp_pointer, &["preset", "file"], false);
                let mut preset = None;
                let mut file = None;
                if let Some(preset_value) = sp_object.get("preset") {
                    let preset_pointer = pointer_join(&sp_pointer, "preset");
                    if let Some(text) = self.expect_string(preset_value, &preset_pointer) {
                        match text.parse::<Preset>() {
                            Ok(parsed) => preset = Some(parsed),
                            Err(message) => {
                                self.push(ErrorCode::ConfigProfileInvalid, preset_pointer, message);
                            }
                        }
                    }
                }
                if let Some(file_value) = sp_object.get("file") {
                    let file_pointer = pointer_join(&sp_pointer, "file");
                    if let Some(normalized) = self.path(file_value, &file_pointer, false) {
                        let extension_ok = normalized
                            .rsplit('/')
                            .next()
                            .and_then(|name| name.rsplit_once('.').map(|(_, ext)| ext))
                            .map(|ext| ext == "toml" || ext == "json")
                            .unwrap_or(false);
                        if !extension_ok {
                            self.push(
                                ErrorCode::ConfigProfileInvalid,
                                file_pointer,
                                "profile file must use .toml or .json",
                            );
                        }
                        file = Some(normalized);
                    }
                }
                if preset.is_none() && file.is_none() {
                    self.push(
                        ErrorCode::ConfigProfileInvalid,
                        sp_pointer,
                        "stage_profile requires `preset` or `file`",
                    );
                }
                if preset.is_some() || file.is_some() {
                    profile.stage_profile = Some(StageProfileRef { preset, file });
                }
            }
        }
        if let Some(value) = object.get("golden_home") {
            profile.golden_home =
                self.expect_bool(value, &pointer_join(pointer, "golden_home"), false);
        }
        if let Some(value) = object.get("permissions") {
            let permissions_pointer = pointer_join(pointer, "permissions");
            if let Some(array) = value.as_array() {
                for (index, item) in array.iter().enumerate() {
                    let item_pointer = pointer_index(&permissions_pointer, index);
                    match item.as_str() {
                        Some(text) => match text.parse::<PermissionSeed>() {
                            Ok(seed) => profile.permissions.push(seed),
                            Err(message) => self.push(
                                ErrorCode::ConfigManifestSchemaInvalid,
                                item_pointer,
                                message,
                            ),
                        },
                        None => self.schema(item_pointer, "permission must be a string"),
                    }
                }
            } else {
                self.schema(permissions_pointer, "permissions must be a list");
            }
        }
        if let Some(value) = object.get("env") {
            if let Some(env) = string_map(
                value,
                &pointer_join(pointer, "env"),
                &mut self.diagnostics,
                true,
            ) {
                profile.env = env;
            }
        }
        let _ = name;
        profile
    }

    fn validate_modes(&mut self, value: Option<&Value>, pointer: &str) -> ModesSpec {
        let mut modes = ModesSpec {
            allowed: vec![ModeId::Twin],
            default: ModeId::Twin,
            matrix: vec![ModeId::Twin],
        };
        let Some(value) = value else {
            return modes;
        };
        let Some(object) = self.expect_object(value, pointer) else {
            return modes;
        };
        self.check_unknown(object, pointer, &["allowed", "default", "matrix"], false);
        if let Some(allowed_value) = object.get("allowed") {
            let allowed_pointer = pointer_join(pointer, "allowed");
            if let Some(array) = allowed_value.as_array() {
                let mut allowed = Vec::new();
                let mut seen = BTreeSet::new();
                for (index, item) in array.iter().enumerate() {
                    let item_pointer = pointer_index(&allowed_pointer, index);
                    let Some(text) = item.as_str() else {
                        self.schema(item_pointer, "mode must be a string");
                        continue;
                    };
                    match text.parse::<ModeId>() {
                        Ok(mode) => {
                            if !seen.insert(mode) {
                                self.schema(item_pointer, format!("duplicate mode '{text}'"));
                            } else {
                                allowed.push(mode);
                            }
                        }
                        Err(_) => {
                            self.push(
                                ErrorCode::ConfigModeUnknown,
                                item_pointer,
                                format!("unknown mode '{text}'"),
                            );
                        }
                    }
                }
                if allowed.is_empty() {
                    self.schema(
                        allowed_pointer,
                        "modes.allowed must contain at least one mode",
                    );
                } else {
                    modes.allowed = allowed;
                }
            } else {
                self.schema(allowed_pointer, "modes.allowed must be a list");
            }
        }
        if let Some(default_value) = object.get("default") {
            let default_pointer = pointer_join(pointer, "default");
            if let Some(text) = default_value.as_str() {
                match text.parse::<ModeId>() {
                    Ok(mode) => {
                        if modes.allowed.contains(&mode) {
                            modes.default = mode;
                        } else {
                            self.push(
                                ErrorCode::ConfigModeNotAllowed,
                                default_pointer,
                                format!("default mode '{text}' is not in modes.allowed"),
                            );
                        }
                    }
                    Err(_) => self.push(
                        ErrorCode::ConfigModeUnknown,
                        default_pointer,
                        format!("unknown mode '{text}'"),
                    ),
                }
            } else {
                self.schema(default_pointer, "mode must be a string");
            }
        } else if modes.allowed.contains(&ModeId::Twin) {
            modes.default = ModeId::Twin;
        } else if modes.allowed.len() == 1 {
            modes.default = modes.allowed[0];
        } else {
            self.push(
                ErrorCode::ConfigModeAmbiguous,
                pointer_join(pointer, "default"),
                "modes.default is required when Twin is not allowed and multiple modes are allowed",
            );
            modes.default = modes.allowed[0];
        }
        if let Some(matrix_value) = object.get("matrix") {
            let matrix_pointer = pointer_join(pointer, "matrix");
            if let Some(array) = matrix_value.as_array() {
                let mut matrix = Vec::new();
                let mut seen = BTreeSet::new();
                for (index, item) in array.iter().enumerate() {
                    let item_pointer = pointer_index(&matrix_pointer, index);
                    let Some(text) = item.as_str() else {
                        self.schema(item_pointer, "mode must be a string");
                        continue;
                    };
                    match text.parse::<ModeId>() {
                        Ok(mode) => {
                            if !seen.insert(mode) {
                                self.schema(item_pointer, format!("duplicate mode '{text}'"));
                            } else if !modes.allowed.contains(&mode) {
                                self.push(
                                    ErrorCode::ConfigModeNotAllowed,
                                    item_pointer,
                                    format!("matrix mode '{text}' is not in modes.allowed"),
                                );
                            } else {
                                matrix.push(mode);
                            }
                        }
                        Err(_) => self.push(
                            ErrorCode::ConfigModeUnknown,
                            item_pointer,
                            format!("unknown mode '{text}'"),
                        ),
                    }
                }
                if matrix.is_empty() {
                    self.schema(
                        matrix_pointer,
                        "modes.matrix must contain at least one mode",
                    );
                } else {
                    modes.matrix = matrix;
                }
            } else {
                self.schema(matrix_pointer, "modes.matrix must be a list");
            }
        } else {
            modes.matrix = modes.allowed.clone();
        }
        modes
    }

    fn validate_app(&mut self, value: &Value, pointer: &str) -> Option<AppSpec> {
        let object = self.expect_object(value, pointer)?;
        self.check_unknown(
            object,
            pointer,
            &[
                "bundle",
                "bundle_id",
                "executable",
                "launch_args",
                "install",
                "expected_sha256",
                "cooperation",
                "in_app_adapter",
                "adapter",
            ],
            false,
        );
        let bundle = match object.get("bundle") {
            Some(value) => self.path(value, &pointer_join(pointer, "bundle"), false),
            None => {
                self.schema(pointer_join(pointer, "bundle"), "app.bundle is required");
                None
            }
        }?;
        let bundle_id = match object.get("bundle_id") {
            Some(value) => {
                let p = pointer_join(pointer, "bundle_id");
                self.expect_string(value, &p).map(|text| {
                    if text.trim().is_empty()
                        || text
                            .chars()
                            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
                    {
                        self.schema(p, "bundle_id must be a reverse-DNS identifier");
                    }
                    text.to_owned()
                })
            }
            None => None,
        };
        let executable = match object.get("executable") {
            Some(value) => {
                let p = pointer_join(pointer, "executable");
                self.expect_string(value, &p).map(|text| {
                    if text.trim().is_empty()
                        || text.chars().any(|c| c == '/' || c == '\0' || c == '\n')
                    {
                        self.schema(p, "executable must be a file name");
                    }
                    text.to_owned()
                })
            }
            None => None,
        };
        let mut launch_args = Vec::new();
        if let Some(value) = object.get("launch_args") {
            if let Some(args) =
                self.expect_string_array(value, &pointer_join(pointer, "launch_args"))
            {
                launch_args = args;
            }
        }
        let mut install = AppInstall::Copy;
        if let Some(value) = object.get("install") {
            let p = pointer_join(pointer, "install");
            if let Some(text) = self.expect_string(value, &p) {
                match text.parse::<AppInstall>() {
                    Ok(parsed) => install = parsed,
                    Err(message) => self.push(ErrorCode::ConfigManifestSchemaInvalid, p, message),
                }
            }
        }
        let expected_sha256 = match object.get("expected_sha256") {
            Some(Value::Null) | None => None,
            Some(value) => {
                let p = pointer_join(pointer, "expected_sha256");
                self.expect_string(value, &p).and_then(|text| {
                    let trimmed = text.trim();
                    let hex = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
                    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                        self.schema(
                            p,
                            "expected_sha256 must be a 64-character SHA-256 hex digest",
                        );
                        None
                    } else {
                        Some(format!("sha256:{}", hex.to_ascii_lowercase()))
                    }
                })
            }
        };
        let mut cooperation = AppCooperation::Unknown;
        if let Some(value) = object.get("cooperation") {
            let p = pointer_join(pointer, "cooperation");
            match value.as_str().and_then(AppCooperation::from_str_name) {
                Some(parsed) => cooperation = parsed,
                None => self.schema(
                    p,
                    "app.cooperation must be unknown, non_cooperating or in_app_adapter",
                ),
            }
        }
        if let Some(value) = object.get("in_app_adapter") {
            let p = pointer_join(pointer, "in_app_adapter");
            match value {
                Value::Bool(true) => cooperation = AppCooperation::InAppAdapter,
                Value::Bool(false) => cooperation = AppCooperation::NonCooperating,
                Value::String(text) => match AppCooperation::from_str_name(text) {
                    Some(parsed) => cooperation = parsed,
                    None => self.schema(
                        p,
                        "app.in_app_adapter must be a boolean or cooperation name",
                    ),
                },
                _ => self.schema(
                    p,
                    "app.in_app_adapter must be a boolean or cooperation name",
                ),
            }
        }
        if let Some(value) = object.get("adapter") {
            let p = pointer_join(pointer, "adapter");
            match value.as_str().and_then(AppCooperation::from_str_name) {
                Some(parsed) => cooperation = parsed,
                None => self.schema(
                    p,
                    "app.adapter must be unknown, none, non_cooperating or in_app_adapter",
                ),
            }
        }
        Some(AppSpec {
            bundle,
            bundle_id,
            executable,
            launch_args,
            install,
            expected_sha256,
            cooperation,
        })
    }

    fn validate_environment(&mut self, value: Option<&Value>, pointer: &str) -> EnvironmentSpec {
        let mut environment = EnvironmentSpec::default();
        let Some(value) = value else {
            return environment;
        };
        let Some(object) = self.expect_object(value, pointer) else {
            return environment;
        };
        self.check_unknown(
            object,
            pointer,
            &[
                "display",
                "locale",
                "timezone",
                "keyboard_layout",
                "fixture_home",
                "env",
            ],
            false,
        );
        if let Some(value) = object.get("display") {
            let p = pointer_join(pointer, "display");
            if let Some(text) = self.expect_string(value, &p) {
                if display_spec_valid(text) {
                    environment.display = Some(text.to_owned());
                } else {
                    self.schema(
                        p,
                        "display must be `physical` or WIDTHxHEIGHT@REFRESH (e.g. 1800x1169@120)",
                    );
                }
            }
        }
        if let Some(value) = object.get("locale") {
            let p = pointer_join(pointer, "locale");
            if let Some(text) = self.expect_string(value, &p) {
                let valid = !text.is_empty()
                    && text.len() <= 64
                    && text
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'));
                if valid {
                    environment.locale = Some(text.to_owned());
                } else {
                    self.schema(p, "locale must be a POSIX locale such as en_US.UTF-8");
                }
            }
        }
        if let Some(value) = object.get("timezone") {
            let p = pointer_join(pointer, "timezone");
            if let Some(text) = self.expect_string(value, &p) {
                let valid = !text.is_empty()
                    && !text.starts_with('/')
                    && !text.split('/').any(|part| part == "..")
                    && text.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '/' | '.')
                    });
                if valid {
                    environment.timezone = Some(text.to_owned());
                } else {
                    self.schema(p, "timezone must be an IANA zone such as UTC");
                }
            }
        }
        if let Some(value) = object.get("keyboard_layout") {
            let p = pointer_join(pointer, "keyboard_layout");
            if let Some(text) = self.expect_string(value, &p) {
                let valid = !text.is_empty()
                    && text.len() <= 64
                    && text
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
                if valid {
                    environment.keyboard_layout = Some(text.to_owned());
                } else {
                    self.schema(
                        p,
                        "keyboard_layout must be a short layout identifier such as US",
                    );
                }
            }
        }
        if let Some(value) = object.get("fixture_home") {
            environment.fixture_home =
                self.path(value, &pointer_join(pointer, "fixture_home"), true);
        }
        if let Some(value) = object.get("env") {
            if let Some(env) = string_map(
                value,
                &pointer_join(pointer, "env"),
                &mut self.diagnostics,
                true,
            ) {
                environment.env = env;
            }
        }
        environment
    }

    fn validate_secrets(
        &mut self,
        value: Option<&Value>,
        pointer: &str,
    ) -> BTreeMap<String, SecretRef> {
        let mut secrets = BTreeMap::new();
        let Some(value) = value else {
            return secrets;
        };
        let Some(object) = self.expect_object(value, pointer) else {
            return secrets;
        };
        for (env_name, item) in object {
            let env_pointer = pointer_join(pointer, env_name);
            if !env_key_valid(env_name) {
                self.schema(
                    env_pointer.clone(),
                    format!("invalid secret env name '{env_name}'"),
                );
            }
            let Some(secret_object) = self.expect_object(item, &env_pointer) else {
                continue;
            };
            let from_pointer = pointer_join(&env_pointer, "from");
            let Some(from_value) = secret_object.get("from") else {
                self.schema(from_pointer, "secret reference requires `from`");
                continue;
            };
            let Some(from) = self.expect_string(from_value, &from_pointer) else {
                continue;
            };
            match from {
                "host-env" => {
                    self.check_unknown(secret_object, &env_pointer, &["from", "name"], false);
                    let name_pointer = pointer_join(&env_pointer, "name");
                    let name = secret_object.get("name").and_then(|value| {
                        self.expect_string(value, &name_pointer).and_then(|text| {
                            if env_key_valid(text) {
                                Some(text.to_owned())
                            } else {
                                self.schema(name_pointer.clone(), "invalid host env variable name");
                                None
                            }
                        })
                    });
                    if secret_object.get("name").is_none() {
                        self.schema(name_pointer, "host-env secret requires `name`");
                    }
                    if let Some(name) = name {
                        secrets.insert(env_name.clone(), SecretRef::HostEnv { name });
                    }
                }
                "file" => {
                    self.check_unknown(
                        secret_object,
                        &env_pointer,
                        &["from", "path", "mode"],
                        false,
                    );
                    let path_pointer = pointer_join(&env_pointer, "path");
                    let path = match secret_object.get("path") {
                        Some(value) => self.path(value, &path_pointer, false),
                        None => {
                            self.schema(path_pointer, "file secret requires `path`");
                            None
                        }
                    };
                    let mode = match secret_object.get("mode") {
                        Some(value) => {
                            let p = pointer_join(&env_pointer, "mode");
                            self.expect_string(value, &p).and_then(|text| {
                                let valid = (text.len() == 3 || text.len() == 4)
                                    && text.chars().all(|c| matches!(c, '0'..='7'));
                                if valid {
                                    Some(text.to_owned())
                                } else {
                                    self.schema(
                                        p,
                                        "secret file mode must be an octal string such as \"0600\"",
                                    );
                                    None
                                }
                            })
                        }
                        None => None,
                    };
                    if let Some(path) = path {
                        secrets.insert(env_name.clone(), SecretRef::File { path, mode });
                    }
                }
                "keychain" => {
                    self.check_unknown(
                        secret_object,
                        &env_pointer,
                        &["from", "service", "account"],
                        false,
                    );
                    let service_pointer = pointer_join(&env_pointer, "service");
                    let account_pointer = pointer_join(&env_pointer, "account");
                    let service = secret_object.get("service").and_then(|value| {
                        self.expect_string(value, &service_pointer)
                            .filter(|text| !text.trim().is_empty())
                            .map(str::to_owned)
                    });
                    if secret_object.get("service").is_none() {
                        self.schema(service_pointer, "keychain secret requires `service`");
                    }
                    let account = secret_object.get("account").and_then(|value| {
                        self.expect_string(value, &account_pointer)
                            .filter(|text| !text.trim().is_empty())
                            .map(str::to_owned)
                    });
                    if secret_object.get("account").is_none() {
                        self.schema(account_pointer, "keychain secret requires `account`");
                    }
                    if let (Some(service), Some(account)) = (service, account) {
                        secrets.insert(env_name.clone(), SecretRef::Keychain { service, account });
                    }
                }
                other => {
                    self.push(ErrorCode::ConfigSecretProviderUnsupported,
                        from_pointer,
                        format!(
                            "unsupported secret provider '{other}' (expected host-env, file or keychain)"
                        ),
                    );
                }
            }
        }
        secrets
    }

    fn validate_workspace(&mut self, value: Option<&Value>, pointer: &str) -> WorkspaceSpec {
        let mut workspace = WorkspaceSpec::default();
        let Some(value) = value else {
            return workspace;
        };
        let Some(object) = self.expect_object(value, pointer) else {
            return workspace;
        };
        self.check_unknown(object, pointer, &["source", "exclude"], false);
        if let Some(value) = object.get("source") {
            if let Some(source) = self.path(value, &pointer_join(pointer, "source"), true) {
                workspace.source = source;
            }
        }
        if let Some(value) = object.get("exclude") {
            let p = pointer_join(pointer, "exclude");
            if let Some(array) = value.as_array() {
                for (index, item) in array.iter().enumerate() {
                    let item_pointer = pointer_index(&p, index);
                    let Some(pattern) = item.as_str() else {
                        self.schema(item_pointer, "exclude pattern must be a string");
                        continue;
                    };
                    match check_confined_glob(pattern) {
                        Err(GlobCheckError::Escape) => {
                            self.push(
                                ErrorCode::ConfigManifestPathEscape,
                                item_pointer,
                                String::from(
                                    "exclude pattern must be a relative glob inside the project root",
                                ),
                            );
                            continue;
                        }
                        Err(GlobCheckError::Invalid) => {
                            self.schema(item_pointer, String::from("invalid exclude glob pattern"));
                            continue;
                        }
                        Ok(()) => {}
                    }
                    workspace.exclude.push(pattern.to_owned());
                }
            } else {
                self.schema(p, "workspace.exclude must be a list");
            }
        }
        workspace
    }

    fn validate_hook(
        &mut self,
        value: &Value,
        pointer: &str,
        seen_names: &mut BTreeSet<String>,
    ) -> Option<HookSpec> {
        let object = self.expect_object(value, pointer)?;
        self.check_unknown(
            object,
            pointer,
            &["name", "run", "args", "timeout", "requires"],
            false,
        );
        let name = match object.get("name") {
            Some(value) => {
                let p = pointer_join(pointer, "name");
                self.expect_string(value, &p).and_then(|text| {
                    if !hook_name_valid(text) {
                        self.schema(p, "hook name must match [a-z0-9][a-z0-9-]{0,63}");
                        None
                    } else if !seen_names.insert(text.to_owned()) {
                        self.schema(p, format!("duplicate hook name '{text}'"));
                        None
                    } else {
                        Some(text.to_owned())
                    }
                })
            }
            None => {
                self.schema(pointer_join(pointer, "name"), "hook name is required");
                None
            }
        };
        let run = match object.get("run") {
            Some(value) => self.executable_path(value, &pointer_join(pointer, "run")),
            None => {
                self.schema(pointer_join(pointer, "run"), "hook run is required");
                None
            }
        };
        let args = match object.get("args") {
            Some(value) => self
                .expect_string_array(value, &pointer_join(pointer, "args"))
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let timeout_ms = self.timeout(
            object.get("timeout"),
            &pointer_join(pointer, "timeout"),
            DEFAULT_HOOK_TIMEOUT_MS,
            ErrorCode::ConfigTimeoutOutOfRange,
        );
        let requires = match object.get("requires") {
            Some(value) => validate_capability_list(
                value,
                &pointer_join(pointer, "requires"),
                &mut self.diagnostics,
            )
            .unwrap_or_default(),
            None => Vec::new(),
        };
        match (name, run) {
            (Some(name), Some(run)) => Some(HookSpec {
                name,
                run,
                args,
                timeout_ms,
                requires,
            }),
            _ => None,
        }
    }

    fn validate_hooks(&mut self, value: Option<&Value>, pointer: &str) -> HooksSpec {
        let mut hooks = HooksSpec::default();
        let Some(value) = value else {
            return hooks;
        };
        let Some(object) = self.expect_object(value, pointer) else {
            return hooks;
        };
        self.check_unknown(object, pointer, &["setup", "teardown"], false);
        for (field, teardown) in [("setup", false), ("teardown", true)] {
            let Some(value) = object.get(field) else {
                continue;
            };
            let field_pointer = pointer_join(pointer, field);
            let Some(array) = value.as_array() else {
                self.schema(field_pointer, format!("hooks.{field} must be a list"));
                continue;
            };
            let mut seen = BTreeSet::new();
            let mut list = Vec::new();
            for (index, item) in array.iter().enumerate() {
                if let Some(hook) =
                    self.validate_hook(item, &pointer_index(&field_pointer, index), &mut seen)
                {
                    list.push(hook);
                }
            }
            if teardown {
                hooks.teardown = list;
            } else {
                hooks.setup = list;
            }
        }
        hooks
    }

    fn validate_retries(&mut self, value: Option<&Value>, pointer: &str) -> RetrySpec {
        let mut retries = RetrySpec::default();
        let Some(value) = value else {
            return retries;
        };
        let Some(object) = self.expect_object(value, pointer) else {
            return retries;
        };
        self.check_unknown(
            object,
            pointer,
            &["max", "on", "backoff", "reset_home"],
            false,
        );
        if let Some(value) = object.get("max") {
            let p = pointer_join(pointer, "max");
            match value.as_u64() {
                Some(max) if max <= u64::from(MAX_RETRIES) => retries.max = max as u32,
                Some(_) => self.push(
                    ErrorCode::ConfigRetryPolicyInvalid,
                    p,
                    format!("retries.max must be <= {MAX_RETRIES}"),
                ),
                None => self.push(
                    ErrorCode::ConfigRetryPolicyInvalid,
                    p,
                    "retries.max must be an integer 0..=2",
                ),
            }
        }
        if let Some(value) = object.get("on") {
            let p = pointer_join(pointer, "on");
            if let Some(array) = value.as_array() {
                for (index, item) in array.iter().enumerate() {
                    let item_pointer = pointer_index(&p, index);
                    match item {
                        Value::Number(number) => match number.as_u64() {
                            Some(code) if (1..=255).contains(&code) => {
                                retries.on.push(RetryOn::ExitCode(code as u8))
                            }
                            _ => self.push(
                                ErrorCode::ConfigRetryPolicyInvalid,
                                item_pointer,
                                "retry exit code must be an integer 1..=255",
                            ),
                        },
                        Value::String(text) if text == "timeout" => {
                            retries.on.push(RetryOn::Timeout)
                        }
                        _ => self.push(
                            ErrorCode::ConfigRetryPolicyInvalid,
                            item_pointer,
                            "retries.on entries must be exit codes or `timeout`",
                        ),
                    }
                }
            } else {
                self.push(
                    ErrorCode::ConfigRetryPolicyInvalid,
                    p,
                    "retries.on must be a list",
                );
            }
        }
        if let Some(value) = object.get("backoff") {
            let p = pointer_join(pointer, "backoff");
            match value.as_str().map(parse_duration_ms) {
                Some(Ok(ms)) if ms <= MAX_RETRY_BACKOFF_MS => retries.backoff_ms = ms,
                Some(Ok(_)) => self.push(
                    ErrorCode::ConfigRetryPolicyInvalid,
                    p,
                    "retries.backoff must be between 0s and 30s",
                ),
                Some(Err(message)) => {
                    self.push(ErrorCode::ConfigRetryPolicyInvalid, p, message);
                }
                None => self.push(
                    ErrorCode::ConfigRetryPolicyInvalid,
                    p,
                    "retries.backoff must be a duration string",
                ),
            }
        }
        if let Some(value) = object.get("reset_home") {
            retries.reset_home =
                self.expect_bool(value, &pointer_join(pointer, "reset_home"), false);
        }
        retries
    }

    fn validate_artifacts(&mut self, value: Option<&Value>, pointer: &str) -> Vec<ArtifactSpec> {
        let mut artifacts = Vec::new();
        let Some(value) = value else {
            return artifacts;
        };
        let Some(array) = value.as_array() else {
            self.schema(pointer, "artifacts must be a list");
            return artifacts;
        };
        for (index, item) in array.iter().enumerate() {
            let item_pointer = pointer_index(pointer, index);
            let (path_value, required, spec_pointer) = match item {
                Value::String(_) => (item, false, item_pointer.clone()),
                Value::Object(object) => {
                    self.check_unknown(object, &item_pointer, &["path", "required"], false);
                    let path_pointer = pointer_join(&item_pointer, "path");
                    let Some(path) = object.get("path") else {
                        self.schema(path_pointer, "artifact requires `path`");
                        continue;
                    };
                    let required = match object.get("required") {
                        Some(value) => {
                            self.expect_bool(value, &pointer_join(&item_pointer, "required"), false)
                        }
                        None => false,
                    };
                    (path, required, path_pointer)
                }
                _ => {
                    self.schema(
                        item_pointer,
                        "artifact must be a path string or {path, required} object",
                    );
                    continue;
                }
            };
            let Some(path_text) = path_value.as_str() else {
                self.schema(spec_pointer, "artifact path must be a string");
                continue;
            };
            match check_confined_glob(path_text) {
                Err(GlobCheckError::Escape) => {
                    self.push(
                        ErrorCode::ConfigManifestPathEscape,
                        spec_pointer,
                        String::from(
                            "artifact path must be a relative glob inside the project root",
                        ),
                    );
                    continue;
                }
                Err(GlobCheckError::Invalid) => {
                    self.schema(spec_pointer, String::from("invalid artifact glob"));
                    continue;
                }
                Ok(()) => {}
            }
            let normalized = path_text.strip_prefix("./").unwrap_or(path_text).to_owned();
            artifacts.push(ArtifactSpec {
                path: normalized,
                required,
            });
        }
        artifacts
    }

    fn validate_capture_list(
        &mut self,
        value: Option<&Value>,
        pointer: &str,
    ) -> Vec<CaptureSelector> {
        let mut out = Vec::new();
        let Some(value) = value else {
            return out;
        };
        let Some(array) = value.as_array() else {
            self.schema(pointer, "capture selector list must be a list");
            return out;
        };
        for (index, item) in array.iter().enumerate() {
            let p = pointer_index(pointer, index);
            let Some(text) = item.as_str() else {
                self.schema(p, "capture selector must be a string");
                continue;
            };
            match text.parse::<CaptureSelector>() {
                Ok(selector) => out.push(selector),
                Err(message) => self.push(ErrorCode::ConfigManifestSchemaInvalid, p, message),
            }
        }
        out
    }

    fn validate_test(
        &mut self,
        value: &Value,
        pointer: &str,
        seen_names: &mut BTreeMap<String, usize>,
        index: usize,
    ) -> Option<TestSpec> {
        let object = self.expect_object(value, pointer)?;
        self.check_unknown(
            object,
            pointer,
            &[
                "name",
                "run",
                "args",
                "timeout",
                "requires",
                "depends_on",
                "retries",
                "env",
                "artifacts",
                "on_success",
                "on_failure",
                "continue_on_failure",
                "fail_fast",
            ],
            false,
        );
        let name = match object.get("name") {
            Some(value) => {
                let p = pointer_join(pointer, "name");
                self.expect_string(value, &p).and_then(|text| {
                    if !test_name_valid(text) {
                        self.schema(p, "test name must match [a-z0-9][a-z0-9-]{0,63}");
                        None
                    } else if let Some(first) = seen_names.insert(text.to_owned(), index) {
                        self.push(
                            ErrorCode::ConfigDuplicateTestName,
                            p,
                            format!(
                                "duplicate test name '{text}' (first declared at test {first})"
                            ),
                        );
                        Some(text.to_owned())
                    } else {
                        Some(text.to_owned())
                    }
                })
            }
            None => {
                self.schema(pointer_join(pointer, "name"), "test name is required");
                None
            }
        };
        let run = match object.get("run") {
            Some(value) => self.executable_path(value, &pointer_join(pointer, "run")),
            None => {
                self.schema(pointer_join(pointer, "run"), "test run is required");
                None
            }
        };
        let args = match object.get("args") {
            Some(value) => self
                .expect_string_array(value, &pointer_join(pointer, "args"))
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let timeout_ms = self.timeout(
            object.get("timeout"),
            &pointer_join(pointer, "timeout"),
            DEFAULT_TEST_TIMEOUT_MS,
            ErrorCode::ConfigTimeoutOutOfRange,
        );
        let requires = match object.get("requires") {
            Some(value) => validate_capability_list(
                value,
                &pointer_join(pointer, "requires"),
                &mut self.diagnostics,
            )
            .unwrap_or_default(),
            None => Vec::new(),
        };
        let depends_on = match object.get("depends_on") {
            Some(value) => self
                .expect_string_array(value, &pointer_join(pointer, "depends_on"))
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let retries =
            self.validate_retries(object.get("retries"), &pointer_join(pointer, "retries"));
        let env = match object.get("env") {
            Some(value) => string_map(
                value,
                &pointer_join(pointer, "env"),
                &mut self.diagnostics,
                true,
            )
            .unwrap_or_default(),
            None => BTreeMap::new(),
        };
        let artifacts =
            self.validate_artifacts(object.get("artifacts"), &pointer_join(pointer, "artifacts"));
        let on_success = self.validate_capture_list(
            object.get("on_success"),
            &pointer_join(pointer, "on_success"),
        );
        let on_failure = self.validate_capture_list(
            object.get("on_failure"),
            &pointer_join(pointer, "on_failure"),
        );
        let continue_on_failure = match object.get("continue_on_failure") {
            Some(value) => {
                self.expect_bool(value, &pointer_join(pointer, "continue_on_failure"), false)
            }
            None => false,
        };
        let fail_fast = match object.get("fail_fast") {
            Some(value) => self.expect_bool(value, &pointer_join(pointer, "fail_fast"), false),
            None => false,
        };
        Some(TestSpec {
            name: name.unwrap_or_default(),
            run: run.unwrap_or_default(),
            args,
            timeout_ms,
            requires,
            depends_on,
            retries,
            env,
            artifacts,
            on_success,
            on_failure,
            continue_on_failure,
            fail_fast,
        })
    }

    fn validate_dependencies(&mut self, tests: &[TestSpec]) {
        let index_by_name: BTreeMap<&str, usize> = tests
            .iter()
            .enumerate()
            .map(|(index, test)| (test.name.as_str(), index))
            .collect();
        for (index, test) in tests.iter().enumerate() {
            let pointer = pointer_index("/tests", index);
            for (dep_index, dependency) in test.depends_on.iter().enumerate() {
                if dependency != &test.name && !index_by_name.contains_key(dependency.as_str()) {
                    self.push(
                        ErrorCode::ConfigDependencyUnknown,
                        pointer_index(&pointer_join(&pointer, "depends_on"), dep_index),
                        format!(
                            "test '{}' depends on unknown test '{}'",
                            test.name, dependency
                        ),
                    );
                }
            }
        }
        let mut cycles = BTreeSet::new();
        let mut visited = BTreeSet::new();
        for test in tests {
            if !visited.contains(&test.name) {
                let mut stack = Vec::new();
                let mut in_stack = BTreeSet::new();
                self.find_cycles(
                    &test.name,
                    tests,
                    &index_by_name,
                    &mut visited,
                    &mut stack,
                    &mut in_stack,
                    &mut cycles,
                );
            }
        }
        for cycle in cycles {
            let first = cycle
                .split(" -> ")
                .next()
                .and_then(|name| index_by_name.get(name).copied())
                .unwrap_or(0);
            self.push(
                ErrorCode::ConfigDependencyCycle,
                pointer_index(
                    &pointer_join(&pointer_index("/tests", first), "depends_on"),
                    0,
                ),
                format!("dependency cycle: {cycle}"),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn find_cycles(
        &self,
        name: &str,
        tests: &[TestSpec],
        index_by_name: &BTreeMap<&str, usize>,
        visited: &mut BTreeSet<String>,
        stack: &mut Vec<String>,
        in_stack: &mut BTreeSet<String>,
        cycles: &mut BTreeSet<String>,
    ) {
        if visited.contains(name) {
            return;
        }
        if in_stack.contains(name) {
            if let Some(position) = stack.iter().position(|item| item == name) {
                let mut cycle: Vec<String> = stack[position..].to_vec();
                cycle.push(name.to_owned());
                let mut canonical = cycle.clone();
                if canonical.len() > 1 {
                    let mut best = 0usize;
                    for (i, item) in canonical[..canonical.len() - 1].iter().enumerate() {
                        if item < &canonical[best] {
                            best = i;
                        }
                    }
                    let mut rotated = canonical[best..canonical.len() - 1].to_vec();
                    rotated.extend(canonical[..best].to_vec());
                    let mut key: Vec<String> = rotated;
                    key.push(key[0].clone());
                    canonical = key;
                }
                cycles.insert(canonical.join(" -> "));
            }
            return;
        }
        let Some(&index) = index_by_name.get(name) else {
            return;
        };
        in_stack.insert(name.to_owned());
        stack.push(name.to_owned());
        for dependency in &tests[index].depends_on {
            self.find_cycles(
                dependency,
                tests,
                index_by_name,
                visited,
                stack,
                in_stack,
                cycles,
            );
        }
        stack.pop();
        in_stack.remove(name);
        visited.insert(name.to_owned());
    }
}

pub fn validate_value(value: &Value) -> ValidationResult {
    let mut validator = Validator::new();
    let Some(object) = validator.expect_object(value, "/") else {
        return ValidationResult {
            manifest: None,
            diagnostics: validator.diagnostics,
        };
    };
    validator.check_unknown(
        object,
        "/",
        &[
            "version",
            "name",
            "description",
            "app",
            "modes",
            "default_profile",
            "profiles",
            "environment",
            "secrets",
            "workspace",
            "hooks",
            "tests",
        ],
        true,
    );
    let mut extensions = BTreeMap::new();
    for (key, item) in object {
        if key.starts_with("x-") && key.len() > 2 {
            extensions.insert(key.clone(), item.clone());
        }
    }
    let version = match object.get("version") {
        Some(Value::Number(number)) => match number.as_u64() {
            Some(1) => 1u32,
            Some(other) => {
                validator.push(
                    ErrorCode::ConfigManifestVersionUnsupported,
                    "/version",
                    format!("unsupported Stagefile version {other}; expected 1"),
                );
                other.min(u64::from(u32::MAX)) as u32
            }
            None => {
                validator.schema("/version", "version must be an integer");
                STAGEFILE_SCHEMA_VERSION
            }
        },
        Some(_) => {
            validator.schema("/version", "version must be an integer");
            STAGEFILE_SCHEMA_VERSION
        }
        None => {
            validator.schema("/version", "version is required");
            STAGEFILE_SCHEMA_VERSION
        }
    };
    let name = match object.get("name") {
        Some(value) => validator
            .expect_string(value, "/name")
            .map(|text| {
                if !project_name_valid(text) {
                    validator.schema("/name", "name must match [a-z0-9][a-z0-9-]{0,39}");
                }
                text.to_owned()
            })
            .unwrap_or_default(),
        None => {
            validator.schema("/name", "name is required");
            String::new()
        }
    };
    let description = match object.get("description") {
        Some(Value::Null) | None => None,
        Some(value) => validator
            .expect_string(value, "/description")
            .map(str::to_owned),
    };
    let app = object
        .get("app")
        .and_then(|value| validator.validate_app(value, "/app"));
    let modes = validator.validate_modes(object.get("modes"), "/modes");
    let environment = validator.validate_environment(object.get("environment"), "/environment");

    let mut profiles = BTreeMap::new();
    let mut provided_profiles = false;
    if let Some(value) = object.get("profiles") {
        if let Some(profile_map) = validator.expect_object(value, "/profiles") {
            provided_profiles = !profile_map.is_empty();
            for (name, item) in profile_map {
                let pointer = pointer_join("/profiles", name);
                if !profile_name_valid(name) {
                    validator.schema(
                        pointer.clone(),
                        "profile name must match [a-z0-9][a-z0-9_-]{0,31}",
                    );
                }
                let profile = validator.validate_profile(name, item, &pointer);
                profiles.insert(name.clone(), profile);
            }
        }
    }
    let default_profile = match object.get("default_profile") {
        Some(value) => validator
            .expect_string(value, "/default_profile")
            .map(str::to_owned)
            .unwrap_or_else(|| String::from("default")),
        None => String::from("default"),
    };
    if !provided_profiles {
        profiles
            .entry(default_profile.clone())
            .or_insert_with(ProfileSpec::default);
    } else {
        if !profiles.contains_key(&default_profile) {
            validator.push(
                ErrorCode::ConfigProfileUnknown,
                if object.contains_key("default_profile") {
                    "/default_profile"
                } else {
                    "/profiles"
                },
                format!("default_profile '{default_profile}' is not defined in profiles"),
            );
        }
    }

    let secrets = validator.validate_secrets(object.get("secrets"), "/secrets");
    let workspace = validator.validate_workspace(object.get("workspace"), "/workspace");
    let hooks = validator.validate_hooks(object.get("hooks"), "/hooks");

    let mut tests = Vec::new();
    let mut seen_names = BTreeMap::new();
    match object.get("tests") {
        Some(Value::Array(array)) => {
            for (index, item) in array.iter().enumerate() {
                let pointer = pointer_index("/tests", index);
                if let Some(test) = validator.validate_test(item, &pointer, &mut seen_names, index)
                {
                    tests.push(test);
                }
            }
        }
        Some(_) => {
            validator.schema("/tests", "tests must be a list");
        }
        None => {
            validator.schema("/tests", "tests is required");
        }
    }
    validator.validate_dependencies(&tests);
    let mut diagnostics = validator.diagnostics;
    diagnostics.sort_by(|a, b| {
        (a.pointer.as_str(), a.code.as_str(), a.message.as_str()).cmp(&(
            b.pointer.as_str(),
            b.code.as_str(),
            b.message.as_str(),
        ))
    });
    let manifest = NormalizedManifest {
        version,
        name,
        description,
        app,
        modes,
        default_profile,
        profiles,
        environment,
        secrets,
        workspace,
        hooks,
        tests,
        extensions,
    };
    ValidationResult {
        manifest: Some(manifest),
        diagnostics,
    }
}

pub fn validate_source(source: &str) -> ValidationResult {
    match super::schema::parse_yaml(source) {
        Ok(value) => validate_value(&value),
        Err(diagnostic) => ValidationResult {
            manifest: None,
            diagnostics: vec![diagnostic],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_glob_probe_assumption_misclassifies_wildcards() {
        let matcher = globset::GlobBuilder::new("*")
            .literal_separator(true)
            .build()
            .expect("glob")
            .compile_matcher();
        assert!(matcher.is_match("."), "wildcard probe matches dot");
        assert!(matcher.is_match(".."), "wildcard probe matches dotdot");
        assert!(check_confined_glob("*").is_ok());
        assert!(check_confined_glob("**").is_ok());
    }
}
