#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test fixtures unwrap signing parser and verifier outcomes"
)]
#![allow(
    clippy::result_large_err,
    reason = "signing contract fixtures surface StageError results directly"
)]

use std::collections::BTreeMap;
use std::path::Path;

use stage_core::error::ErrorCode;
use stage_macos::signing::{
    parse_codesign_metadata, parse_designated_requirement, SignatureRecord, SignatureVerifier,
    SignedArtifactPolicy, TrustAnchor,
};

const CERT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CERT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const IDENTITY: &str = "Stage Local Signing";
const REQUIREMENT: &str = "identifier \"stage-helper\" and certificate leaf = H\"abc\"";

struct FakeVerifier {
    records: BTreeMap<String, SignatureRecord>,
}

impl FakeVerifier {
    fn with(mut self, name: &str, record: SignatureRecord) -> Self {
        self.records.insert(name.to_owned(), record);
        self
    }
}

impl SignatureVerifier for FakeVerifier {
    fn verify_artifact(
        &self,
        path: &Path,
    ) -> Result<SignatureRecord, stage_core::error::StageError> {
        self.records
            .get(&path.display().to_string())
            .cloned()
            .ok_or_else(|| {
                stage_core::error::StageError::new(
                    ErrorCode::HostCommandFailed,
                    stage_core::error::Phase::Preflight,
                    "missing fake signature record",
                )
            })
    }
}

fn anchor(cert: &str) -> TrustAnchor {
    TrustAnchor::new(IDENTITY, cert, REQUIREMENT).unwrap()
}

fn policy() -> SignedArtifactPolicy {
    SignedArtifactPolicy::new(anchor(CERT_A)).unwrap()
}

fn record_valid() -> SignatureRecord {
    SignatureRecord::signed("stage-helper", IDENTITY, REQUIREMENT, CERT_B).with_cert(CERT_A)
}

trait WithCert {
    fn with_cert(self, cert: &str) -> Self;
}

impl WithCert for SignatureRecord {
    fn with_cert(mut self, cert: &str) -> Self {
        self.certificate_sha256 = vec![cert.to_owned()];
        self
    }
}

#[test]
fn signed_artifact_with_pinned_identity_and_requirement_is_accepted() {
    let verifier = FakeVerifier {
        records: BTreeMap::new(),
    }
    .with("/bin/stage-helper", record_valid());
    let verified = policy()
        .verify(&verifier, Path::new("/bin/stage-helper"))
        .unwrap();
    assert!(verified.valid);
    assert_eq!(verified.identifier.as_deref(), Some("stage-helper"));
    assert_eq!(
        verified.designated_requirement.as_deref(),
        Some(REQUIREMENT)
    );
    // Colon- and case-insensitive certificate fingerprints normalize to the same pin.
    let normalized = TrustAnchor::new(
        IDENTITY,
        format!("{}:{}", CERT_A[..32].to_ascii_uppercase(), &CERT_A[32..]),
        REQUIREMENT,
    )
    .unwrap();
    assert_eq!(normalized.certificate_sha256, CERT_A);
}

#[test]
fn unsigned_artifact_is_rejected() {
    let verifier = FakeVerifier {
        records: BTreeMap::new(),
    }
    .with("/bin/unsigned", SignatureRecord::unsigned());
    let error = policy()
        .verify(&verifier, Path::new("/bin/unsigned"))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyHelperIdentityMismatch);
    assert_eq!(error.details["reason"], "unsigned");
}

#[test]
fn tampered_or_invalid_signature_is_rejected() {
    let mut tampered = record_valid();
    tampered.valid = false;
    tampered.failure = Some(String::from("code has been modified"));
    let verifier = FakeVerifier {
        records: BTreeMap::new(),
    }
    .with("/bin/tampered", tampered);
    let error = policy()
        .verify(&verifier, Path::new("/bin/tampered"))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyHelperIdentityMismatch);
    assert_eq!(error.details["reason"], "invalid_or_tampered_signature");
}

#[test]
fn wrong_identity_or_requirement_is_rejected() {
    let wrong_cert = record_valid().with_cert(CERT_B);
    let wrong_requirement = SignatureRecord::signed(
        "stage-helper",
        IDENTITY,
        "identifier \"stage-helper\" and certificate leaf = H\"other\"",
        CERT_A,
    );
    let wrong_name =
        SignatureRecord::signed("stage-helper", "Another Identity", REQUIREMENT, CERT_A);
    let verifier = FakeVerifier {
        records: BTreeMap::new(),
    }
    .with("/bin/wrong-cert", wrong_cert)
    .with("/bin/wrong-req", wrong_requirement)
    .with("/bin/wrong-name", wrong_name);
    for (path, reason) in [
        ("/bin/wrong-cert", "wrong_identity"),
        ("/bin/wrong-req", "designated_requirement_mismatch"),
        ("/bin/wrong-name", "wrong_identity"),
    ] {
        let error = policy().verify(&verifier, Path::new(path)).unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::PolicyHelperIdentityMismatch,
            "{path}"
        );
        assert_eq!(error.details["reason"], reason, "{path}");
    }
    let missing_req = SignatureRecord {
        signed: true,
        valid: true,
        identifier: Some(String::from("stage-helper")),
        identity_name: Some(IDENTITY.to_owned()),
        designated_requirement: None,
        certificate_sha256: vec![CERT_A.to_owned()],
        cdhash: Some(String::from("1111111111111111111111111111111111111111")),
        requirement_verified: false,
        failure: None,
    };
    let verifier = FakeVerifier {
        records: BTreeMap::new(),
    }
    .with("/bin/missing-req", missing_req);
    let error = policy()
        .verify(&verifier, Path::new("/bin/missing-req"))
        .unwrap_err();
    assert_eq!(error.details["reason"], "designated_requirement_mismatch");
    let error = TrustAnchor::new(IDENTITY, "not-a-sha", REQUIREMENT).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyHelperIdentityMismatch);
    assert_eq!(error.details["reason"], "invalid_certificate_sha256");
}

#[test]
fn observed_macos_codesign_output_parses_into_metadata_and_requirement() {
    let text = "Executable=/bin/stage-helper\nIdentifier=stage-helper\nFormat=Mach-O thin (arm64)\nCodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1\nSignature size=1\nAuthority=Stage Local Signing\nAuthority=Local Root\nTeamIdentifier=not set\nSealed Resources=none\nInternal requirements count=1 size=1\nCDHash=abcdef0123456789abcdef0123456789abcdef01\n";
    let metadata = parse_codesign_metadata(text).expect("valid codesign metadata");
    assert_eq!(metadata.identifier.as_deref(), Some("stage-helper"));
    assert_eq!(
        metadata.identity_name.as_deref(),
        Some("Stage Local Signing")
    );
    assert_eq!(metadata.authorities.len(), 2);
    assert_eq!(
        metadata.cdhash.as_deref(),
        Some("abcdef0123456789abcdef0123456789abcdef01")
    );
    let requirement = "designated => identifier \"stage-helper\" and certificate leaf = H\"abc\"\n";
    assert_eq!(
        parse_designated_requirement(requirement).as_deref(),
        Ok(REQUIREMENT)
    );
    assert!(parse_designated_requirement("no requirement here").is_err());
}

#[test]
fn codesign_parsers_reject_empty_malformed_and_truncated_outputs() {
    for (name, output) in [
        ("empty", ""),
        ("malformed", "not codesign output at all\n"),
        ("truncated", "Identifier=stage-helper\n"),
        (
            "missing-id",
            "CDHash=abcdef0123456789abcdef0123456789abcdef01\n",
        ),
    ] {
        assert!(
            parse_codesign_metadata(output).is_err(),
            "codesign metadata {name} must be rejected"
        );
    }
    for (name, output) in [
        ("empty", ""),
        ("malformed", "no requirement here\n"),
        ("truncated", "designated =>\n"),
        ("wrong-field", "Identifier=stage-helper\n"),
    ] {
        assert!(
            parse_designated_requirement(output).is_err(),
            "codesign requirement {name} must be rejected"
        );
    }
}

#[test]
fn policy_checks_identifier_and_cdhash_not_only_requirement_text() {
    let record = record_valid();
    let expected_cd = record.cdhash.clone().unwrap();
    let verifier = FakeVerifier {
        records: BTreeMap::new(),
    }
    .with("/bin/stage-helper", record.clone());
    let ok = policy()
        .verify_expected(
            &verifier,
            Path::new("/bin/stage-helper"),
            Some("stage-helper"),
            Some(&expected_cd),
        )
        .unwrap();
    assert_eq!(ok.identifier.as_deref(), Some("stage-helper"));

    let err = policy()
        .verify_expected(
            &verifier,
            Path::new("/bin/stage-helper"),
            Some("other-identifier"),
            Some(&expected_cd),
        )
        .unwrap_err();
    assert_eq!(err.details["reason"], "identifier_mismatch");
    let err = policy()
        .verify_expected(
            &verifier,
            Path::new("/bin/stage-helper"),
            Some("stage-helper"),
            Some("ffffffffffffffffffffffffffffffffffffffff"),
        )
        .unwrap_err();
    assert_eq!(err.details["reason"], "cdhash_mismatch");

    let mut no_cd = record.clone();
    no_cd.cdhash = None;
    let verifier = FakeVerifier {
        records: BTreeMap::new(),
    }
    .with("/bin/no-cd", no_cd);
    let err = policy()
        .verify(&verifier, Path::new("/bin/no-cd"))
        .unwrap_err();
    assert_eq!(err.details["reason"], "missing_cdhash");

    let mut no_id = record;
    no_id.identifier = None;
    let verifier = FakeVerifier {
        records: BTreeMap::new(),
    }
    .with("/bin/no-id", no_id);
    let err = policy()
        .verify(&verifier, Path::new("/bin/no-id"))
        .unwrap_err();
    assert_eq!(err.details["reason"], "missing_identifier");
}
