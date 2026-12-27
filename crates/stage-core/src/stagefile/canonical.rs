use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::schema::NormalizedManifest;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn sha256_tag(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

pub fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut sorted: Vec<(&String, &Value)> = object.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = Map::new();
            for (key, item) in sorted {
                out.insert(key.clone(), canonicalize(item));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

pub fn canonical_json(value: &Value) -> String {
    serde_json::to_string(&canonicalize(value)).unwrap_or_default()
}

pub fn sha256_json(value: &Value) -> String {
    sha256_tag(canonical_json(value).as_bytes())
}

pub fn manifest_canonical_value(manifest: &NormalizedManifest) -> Value {
    let mut value = serde_json::to_value(manifest).unwrap_or(Value::Null);
    if let Value::Object(ref mut object) = value {
        object.remove("extensions");
        for (key, item) in &manifest.extensions {
            object.insert(key.clone(), canonicalize(item));
        }
    }
    canonicalize(&value)
}

pub fn manifest_sha256(manifest: &NormalizedManifest) -> String {
    sha256_hex(canonical_json(&manifest_canonical_value(manifest)).as_bytes())
}

pub fn schema_digest() -> String {
    let descriptor = serde_json::json!({
        "schema": "stagefile-v1",
        "version": 1,
        "features": [
            "strict-yaml-1.2",
            "unknown-key-rejection",
            "x-extensions",
            "relative-path-confinement",
            "modes-profiles-environment-secrets-workspace-hooks-tests",
            "retry-max-2",
            "timeout-1s-to-6h"
        ]
    });
    sha256_tag(canonical_json(&descriptor).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_is_key_order_independent_and_recursive() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":[{"z":true,"y":null}]}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":[{"y":null,"z":true}],"b":1}"#).unwrap();
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&a), r#"{"a":[{"y":null,"z":true}],"b":1}"#);
        assert_eq!(sha256_json(&a), sha256_json(&b));
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_tag(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn schema_digest_is_stable_lowercase_sha256() {
        let digest = schema_digest();
        assert!(digest.starts_with("sha256:"));
        let hex = digest.trim_start_matches("sha256:");
        assert_eq!(hex.len(), 64);
        assert!(hex
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(digest, schema_digest());
    }
}
