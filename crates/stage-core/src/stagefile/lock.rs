use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::canonical::manifest_sha256;
use super::canonical::schema_digest;
use super::schema::NormalizedManifest;
use crate::mode::CAPABILITY_CATALOG_VERSION;

pub const LOCKFILE_VERSION: u32 = 1;
pub const LOCKFILE_NAME: &str = "Stagefile.lock";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockStatus {
    Current,
    Missing,
    Stale,
}

impl LockStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            LockStatus::Current => "current",
            LockStatus::Missing => "missing",
            LockStatus::Stale => "stale",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lockfile {
    pub lockfile_version: u32,
    pub manifest_sha256: String,
    pub schema_digest: String,
    pub capability_catalog_version: String,
    pub files: BTreeMap<String, String>,
    pub scripts_required: bool,
    pub plan_hash: String,
}

pub fn build_lockfile(
    manifest: &NormalizedManifest,
    files: BTreeMap<String, String>,
    scripts_required: bool,
    plan_hash: String,
) -> Lockfile {
    Lockfile {
        lockfile_version: LOCKFILE_VERSION,
        manifest_sha256: manifest_sha256(manifest),
        schema_digest: schema_digest(),
        capability_catalog_version: String::from(CAPABILITY_CATALOG_VERSION),
        files,
        scripts_required,
        plan_hash,
    }
}

pub fn status_from(
    lock: Option<&Lockfile>,
    manifest: &NormalizedManifest,
    files: &BTreeMap<String, String>,
    scripts_required: bool,
    plan_hash: &str,
) -> LockStatus {
    let Some(lock) = lock else {
        return LockStatus::Missing;
    };
    if lock.lockfile_version != LOCKFILE_VERSION
        || lock.manifest_sha256 != manifest_sha256(manifest)
        || lock.files != *files
        || lock.scripts_required != scripts_required
        || lock.schema_digest != schema_digest()
        || lock.capability_catalog_version != CAPABILITY_CATALOG_VERSION
        || lock.plan_hash != plan_hash
    {
        LockStatus::Stale
    } else {
        LockStatus::Current
    }
}
