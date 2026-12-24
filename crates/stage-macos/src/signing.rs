use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::sha256_hex;

use crate::process::{CommandOutput, ProcessRunner};

pub const TRUST_ANCHOR_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureRecord {
    pub signed: bool,
    pub valid: bool,
    #[serde(default)]
    pub identifier: Option<String>,
    #[serde(default)]
    pub identity_name: Option<String>,
    #[serde(default)]
    pub designated_requirement: Option<String>,
    #[serde(default)]
    pub certificate_sha256: Vec<String>,
    #[serde(default)]
    pub cdhash: Option<String>,
    #[serde(default)]
    pub requirement_verified: bool,
    #[serde(default)]
    pub failure: Option<String>,
}

impl SignatureRecord {
    pub fn unsigned() -> Self {
        Self {
            signed: false,
            valid: false,
            identifier: None,
            identity_name: None,
            designated_requirement: None,
            certificate_sha256: Vec::new(),
            cdhash: None,
            requirement_verified: false,
            failure: Some(String::from("artifact is not signed")),
        }
    }

    pub fn signed(
        identifier: impl Into<String>,
        identity_name: impl Into<String>,
        designated_requirement: impl Into<String>,
        certificate_sha256: impl Into<String>,
    ) -> Self {
        Self {
            signed: true,
            valid: true,
            identifier: Some(identifier.into()),
            identity_name: Some(identity_name.into()),
            designated_requirement: Some(designated_requirement.into()),
            certificate_sha256: vec![certificate_sha256.into()],
            cdhash: Some(String::from("0000000000000000000000000000000000000000")),
            requirement_verified: true,
            failure: None,
        }
    }
}

/// Root-owned trust anchor pinned at bootstrap from the existing local Stage identity configured
/// by packaging. `certificate_sha256` is the leaf certificate SHA-256 (64 lowercase hex chars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchor {
    pub schema_version: u32,
    pub identity_name: String,
    pub certificate_sha256: String,
    pub designated_requirement: String,
    #[serde(default)]
    pub layout_sha256: Option<String>,
}

impl TrustAnchor {
    pub fn new(
        identity_name: impl Into<String>,
        certificate_sha256: impl Into<String>,
        designated_requirement: impl Into<String>,
    ) -> Result<Self, StageError> {
        let anchor = Self {
            schema_version: TRUST_ANCHOR_SCHEMA_VERSION,
            identity_name: identity_name.into(),
            certificate_sha256: normalize_certificate_sha256(&certificate_sha256.into())?,
            designated_requirement: designated_requirement.into(),
            layout_sha256: None,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    pub fn validate(&self) -> Result<(), StageError> {
        if self.schema_version != TRUST_ANCHOR_SCHEMA_VERSION {
            return Err(signature_error(
                "unsupported_anchor_schema",
                format!(
                    "trust anchor schema version {} is not supported",
                    self.schema_version
                ),
            ));
        }
        if self.identity_name.trim().is_empty() {
            return Err(signature_error(
                "missing_identity_name",
                "trust anchor identity name must not be empty",
            ));
        }
        normalize_certificate_sha256(&self.certificate_sha256)?;
        if self.designated_requirement.trim().is_empty() {
            return Err(signature_error(
                "missing_designated_requirement",
                "trust anchor designated requirement must not be empty",
            ));
        }
        if let Some(digest) = &self.layout_sha256 {
            normalize_hex_digest(digest, "layout_sha256")?;
        }
        Ok(())
    }

    pub fn with_layout_sha256(mut self, digest: &str) -> Result<Self, StageError> {
        self.layout_sha256 = Some(normalize_hex_digest(digest, "layout_sha256")?);
        self.validate()?;
        Ok(self)
    }

    pub fn normalized(&self) -> Result<Self, StageError> {
        let mut anchor = Self::new(
            self.identity_name.trim(),
            self.certificate_sha256.as_str(),
            self.designated_requirement.trim(),
        )?;
        anchor.layout_sha256 = self
            .layout_sha256
            .as_deref()
            .map(|digest| normalize_hex_digest(digest, "layout_sha256"))
            .transpose()?;
        anchor.validate()?;
        Ok(anchor)
    }
}

fn normalize_hex_digest(raw: &str, name: &str) -> Result<String, StageError> {
    let cleaned: String = raw
        .chars()
        .filter(|ch| !matches!(ch, ':' | ' ' | '\t'))
        .collect::<String>()
        .to_ascii_lowercase();
    if cleaned.len() != 64 || !cleaned.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(signature_error(
            "invalid_digest",
            format!("{name} must be 64 hexadecimal characters"),
        ));
    }
    Ok(cleaned)
}

pub fn normalize_certificate_sha256(raw: &str) -> Result<String, StageError> {
    let cleaned: String = raw
        .chars()
        .filter(|ch| !matches!(ch, ':' | ' ' | '\t'))
        .collect::<String>()
        .to_ascii_lowercase();
    if cleaned.len() != 64 || !cleaned.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(signature_error(
            "invalid_certificate_sha256",
            "identity certificate SHA-256 must be 64 hexadecimal characters",
        ));
    }
    Ok(cleaned)
}

pub fn signature_error(reason: &str, message: impl Into<String>) -> StageError {
    let mut error = StageError::new(
        ErrorCode::PolicyHelperIdentityMismatch,
        Phase::Preflight,
        message,
    );
    error.details = serde_json::json!({
        "reason": reason,
        "identity": "stage-local-code-signing",
    });
    error
}

/// Platform seam for inspecting and validating an artifact code signature.
pub trait SignatureVerifier: Send + Sync {
    fn verify_artifact(&self, path: &Path) -> Result<SignatureRecord, StageError>;

    /// Platform verification against a pinned designated requirement. The default applies the
    /// requirement comparison to a seam record for fakes; macOS overrides this with
    /// `codesign --verify --strict -R=<requirement>`.
    fn verify_with_requirement(
        &self,
        path: &Path,
        requirement: &str,
    ) -> Result<SignatureRecord, StageError> {
        let mut record = self.verify_artifact(path)?;
        record.requirement_verified = record.signed
            && record.valid
            && record.designated_requirement.as_deref() == Some(requirement);
        Ok(record)
    }
}

fn describe_path(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("artifact"))
}

/// Reusable signed-artifact policy for the helper, installer, self-update and future guard.
pub struct SignedArtifactPolicy {
    anchor: TrustAnchor,
}

impl SignedArtifactPolicy {
    pub fn new(anchor: TrustAnchor) -> Result<Self, StageError> {
        let anchor = anchor.normalized()?;
        Ok(Self { anchor })
    }

    pub fn anchor(&self) -> &TrustAnchor {
        &self.anchor
    }

    /// Verify that `path` is a valid code signature satisfying the pinned designated requirement
    /// and leaf certificate SHA-256. Missing, unsigned, tampered, invalid or wrong-identity
    /// artifacts fail closed with `policy.helper_identity_mismatch`.
    pub fn verify(
        &self,
        verifier: &dyn SignatureVerifier,
        path: &Path,
    ) -> Result<SignatureRecord, StageError> {
        self.verify_expected(verifier, path, None, None)
    }

    /// Verify signature, pinned requirement through the platform seam, certificate SHA-256,
    /// identity name, identifier and optional expected CDHash.
    pub fn verify_expected(
        &self,
        verifier: &dyn SignatureVerifier,
        path: &Path,
        expected_identifier: Option<&str>,
        expected_cdhash: Option<&str>,
    ) -> Result<SignatureRecord, StageError> {
        let display = describe_path(path);
        let record = verifier.verify_with_requirement(path, &self.anchor.designated_requirement)?;
        if !record.signed {
            return Err(signature_error(
                "unsigned",
                format!("{display}: artifact is not code signed"),
            ));
        }
        if !record.valid {
            return Err(signature_error(
                "invalid_or_tampered_signature",
                format!(
                    "{display}: code signature failed verification ({})",
                    record
                        .failure
                        .as_deref()
                        .unwrap_or("signed artifact is not valid")
                ),
            ));
        }
        let expected = normalize_certificate_sha256(&self.anchor.certificate_sha256)?;
        let cert_match = record
            .certificate_sha256
            .iter()
            .filter_map(|value| normalize_certificate_sha256(value).ok())
            .any(|value| value == expected);
        if !cert_match {
            return Err(signature_error(
                "wrong_identity",
                format!("{display}: code signature leaf certificate does not match the pinned Stage identity"),
            ));
        }
        if let Some(recorded_name) = record
            .identity_name
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            if recorded_name.trim() != self.anchor.identity_name.trim() {
                return Err(signature_error(
                    "wrong_identity",
                    format!(
                        "{display}: signed by identity '{recorded_name}', not pinned '{}'",
                        self.anchor.identity_name
                    ),
                ));
            }
        }
        if !record.requirement_verified {
            return Err(signature_error(
                "designated_requirement_mismatch",
                format!(
                    "{display}: code signature does not satisfy the pinned designated requirement"
                ),
            ));
        }
        let Some(identifier) = record
            .identifier
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        else {
            return Err(signature_error(
                "missing_identifier",
                format!("{display}: signed artifact has no identifier"),
            ));
        };
        if let Some(expected) = expected_identifier {
            if identifier != expected {
                return Err(signature_error(
                    "identifier_mismatch",
                    format!(
                        "{display}: signed identifier '{identifier}' does not match expected '{expected}'"
                    ),
                ));
            }
        }
        let Some(cdhash) = record
            .cdhash
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        else {
            return Err(signature_error(
                "missing_cdhash",
                format!("{display}: signed artifact has no observed CDHash"),
            ));
        };
        if let Some(expected) = expected_cdhash {
            if !cdhash.eq_ignore_ascii_case(expected) {
                return Err(signature_error(
                    "cdhash_mismatch",
                    format!(
                        "{display}: signed CDHash '{cdhash}' does not match expected '{expected}'"
                    ),
                ));
            }
        }
        Ok(record)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CodeSignMetadata {
    pub identifier: Option<String>,
    pub identity_name: Option<String>,
    pub authorities: Vec<String>,
    pub cdhash: Option<String>,
}

pub fn parse_codesign_metadata(text: &str) -> Result<CodeSignMetadata, String> {
    if text.trim().is_empty() {
        return Err(String::from("empty codesign metadata output"));
    }
    let mut metadata = CodeSignMetadata::default();
    let mut saw_signature = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(value) = trimmed.strip_prefix("Identifier=") {
            let value = value.trim();
            if value.is_empty() {
                return Err(String::from("empty Identifier= value in codesign output"));
            }
            metadata.identifier = Some(value.to_owned());
        } else if let Some(value) = trimmed.strip_prefix("Authority=") {
            let value = value.trim();
            if value.is_empty() {
                return Err(String::from("empty Authority= value in codesign output"));
            }
            metadata.authorities.push(value.to_owned());
        } else if let Some(value) = trimmed.strip_prefix("CDHash=") {
            let value = value.trim();
            if value.is_empty() {
                return Err(String::from("empty CDHash= value in codesign output"));
            }
            metadata.cdhash = Some(value.to_owned());
        } else if let Some(value) = trimmed.strip_prefix("Signature=") {
            saw_signature = true;
            if value.trim().eq_ignore_ascii_case("unsigned") {
                metadata.identity_name = None;
            }
        }
    }
    if metadata.identifier.is_none() && metadata.cdhash.is_none() && !saw_signature {
        return Err(String::from(
            "codesign metadata has no recognized Identifier/CDHash/Signature fields",
        ));
    }
    if metadata.identifier.is_none() {
        return Err(String::from("codesign metadata is missing Identifier="));
    }
    if metadata.cdhash.is_none() {
        return Err(String::from("codesign metadata is missing CDHash="));
    }
    metadata.identity_name = metadata.authorities.first().cloned();
    Ok(metadata)
}

pub fn parse_designated_requirement(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(String::from("empty codesign requirement output"));
    }
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(value) = line.strip_prefix("designated =>") else {
            return Err(format!("unrecognized codesign requirement line '{line}'"));
        };
        let value = value.trim();
        if value.is_empty() {
            return Err(String::from("empty designated requirement value"));
        }
        return Ok(value.to_owned());
    }
    Err(String::from("missing designated => requirement line"))
}
static SIGNING_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// macOS `codesign`/Security verification adapter. Pure parsing lives in
/// `parse_codesign_metadata`/`parse_designated_requirement` and is fixture-tested on Linux.
pub struct MacSignatureVerifier {
    runner: Arc<dyn ProcessRunner>,
    temp_root: PathBuf,
}

impl MacSignatureVerifier {
    pub fn new(runner: Arc<dyn ProcessRunner>, temp_root: PathBuf) -> Self {
        Self { runner, temp_root }
    }

    fn run(&self, argv: &[String]) -> Result<CommandOutput, StageError> {
        self.runner.run(argv, 15_000)
    }

    fn combined(output: &CommandOutput) -> String {
        if output.stderr.trim().is_empty() {
            output.stdout.clone()
        } else if output.stdout.trim().is_empty() {
            output.stderr.clone()
        } else {
            format!("{}\n{}", output.stdout, output.stderr)
        }
    }

    fn verify_internal(
        &self,
        path: &Path,
        requirement: Option<&str>,
    ) -> Result<SignatureRecord, StageError> {
        if !cfg!(target_os = "macos") {
            return Err(signature_error(
                "platform_unsupported",
                "code signature verification requires macOS Security/codesign",
            ));
        }
        let path_text = path.to_string_lossy().into_owned();
        let metadata_output = self.run(&[
            String::from("/usr/bin/codesign"),
            String::from("-dvvv"),
            path_text.clone(),
        ])?;
        let metadata_text = Self::combined(&metadata_output);
        if !metadata_output.success {
            if metadata_text.contains("not signed")
                || metadata_text.contains("code object is not signed")
            {
                return Ok(SignatureRecord::unsigned());
            }
            return Err(StageError::new(
                ErrorCode::HostCommandFailed,
                Phase::Preflight,
                format!(
                    "codesign metadata query failed (exit {:?}): {}",
                    metadata_output.exit_code,
                    metadata_text.trim()
                ),
            ));
        }
        let metadata = parse_codesign_metadata(&metadata_text).map_err(|error| {
            StageError::new(
                ErrorCode::HostCommandFailed,
                Phase::Preflight,
                format!("parse codesign metadata output: {error}"),
            )
        })?;
        let mut verify_argv = vec![
            String::from("/usr/bin/codesign"),
            String::from("--verify"),
            String::from("--strict"),
        ];
        if let Some(requirement) = requirement {
            verify_argv.push(format!("-R={requirement}"));
        }
        verify_argv.push(path_text.clone());
        let verify_output = self.run(&verify_argv)?;
        let valid = verify_output.success;
        let requirement_verified = requirement.is_some() && valid;
        let failure = if valid {
            None
        } else {
            Some(Self::combined(&verify_output))
        };
        let requirement_output = self.run(&[
            String::from("/usr/bin/codesign"),
            String::from("-d"),
            String::from("-r-"),
            path_text.clone(),
        ])?;
        if !requirement_output.success {
            return Err(StageError::new(
                ErrorCode::HostCommandFailed,
                Phase::Preflight,
                format!(
                    "codesign requirement query failed (exit {:?}): {}",
                    requirement_output.exit_code,
                    Self::combined(&requirement_output).trim()
                ),
            ));
        }
        let observed_requirement = parse_designated_requirement(&Self::combined(
            &requirement_output,
        ))
        .map_err(|error| {
            StageError::new(
                ErrorCode::HostCommandFailed,
                Phase::Preflight,
                format!("parse codesign requirement output: {error}"),
            )
        })?;
        let certificate_sha256 = self.extract_certificate_hashes(&path_text)?;
        Ok(SignatureRecord {
            signed: true,
            valid,
            identifier: metadata.identifier,
            identity_name: metadata.identity_name,
            designated_requirement: Some(observed_requirement),
            certificate_sha256,
            cdhash: metadata.cdhash,
            requirement_verified,
            failure,
        })
    }

    fn extract_certificate_hashes(&self, path: &str) -> Result<Vec<String>, StageError> {
        let seq = SIGNING_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let expected_uid = stage_platform::unix::current_uid()?;
        let dir = self
            .temp_root
            .join(format!("certs-{}-{seq}", std::process::id()));
        stage_platform::store::create_private_dir_checked(&dir, expected_uid)?;
        let result = (|| -> Result<Vec<String>, StageError> {
            let prefix = dir.join("cert");
            let prefix_text = prefix.to_string_lossy().into_owned();
            let output = self.run(&[
                String::from("/usr/bin/codesign"),
                String::from("-d"),
                format!("--extract-certificates={prefix_text}"),
                path.to_owned(),
            ])?;
            if !output.success {
                return Err(StageError::new(
                    ErrorCode::HostCommandFailed,
                    Phase::Preflight,
                    format!(
                        "codesign certificate extraction failed (exit {:?}): {}",
                        output.exit_code,
                        output.stderr.trim()
                    ),
                ));
            }
            let mut hashes = Vec::new();
            for index in 0..8u32 {
                let cert_path = PathBuf::from(format!("{prefix_text}{index}"));
                match std::fs::read(&cert_path) {
                    Ok(bytes) => hashes.push(sha256_hex(&bytes)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(signature_error(
                            "certificate_extract_failed",
                            format!("read extracted certificate: {error}"),
                        ));
                    }
                }
            }
            Ok(hashes)
        })();
        let cleanup = stage_platform::store::remove_dir_all_if_exists(&dir);
        match (result, cleanup) {
            (Ok(hashes), Ok(())) => Ok(hashes),
            (Err(error), Ok(())) => Err(error),
            (Ok(_), Err(cleanup_error)) => Err(StageError::new(
                ErrorCode::HostIoError,
                Phase::Preflight,
                format!(
                    "cleanup certificate staging directory failed: {}",
                    cleanup_error.message
                ),
            )),
            (Err(error), Err(cleanup_error)) => {
                let mut combined = error;
                combined.details = serde_json::json!({
                    "cleanup_error": cleanup_error.message,
                });
                Err(combined)
            }
        }
    }
}

impl SignatureVerifier for MacSignatureVerifier {
    fn verify_artifact(&self, path: &Path) -> Result<SignatureRecord, StageError> {
        self.verify_internal(path, None)
    }

    fn verify_with_requirement(
        &self,
        path: &Path,
        requirement: &str,
    ) -> Result<SignatureRecord, StageError> {
        self.verify_internal(path, Some(requirement))
    }
}
