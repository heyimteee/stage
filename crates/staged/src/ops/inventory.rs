//! Daemon-maintained evidence inventory.
//!
//! The daemon is the sole writer of evidence. Publishing a bundle, pinning and similar
//! tracked mutations apply a delta whose cost depends only on what changed. Mutations whose
//! effect is not tracked mark the inventory dirty; a serialized full scan (slow validated
//! interval, `--deep`, or dirty) re-derives everything and only commits if no delta landed
//! while it ran.

use super::*;
use crate::daemon::EvidenceInventory;

/// Entries retained per problem list; the `*_total` counters carry the real numbers.
const INVENTORY_LIST_CAP: usize = 100;

fn capped(mut items: Vec<String>) -> (Vec<String>, usize) {
    let total = items.len();
    items.truncate(INVENTORY_LIST_CAP);
    (items, total)
}

fn append_capped(list: &mut Vec<String>, total: &mut usize, extra: Vec<String>) {
    *total += extra.len();
    for item in extra {
        if list.len() < INVENTORY_LIST_CAP {
            list.push(item);
        }
    }
}

fn evidence_root_text(inner: &DaemonInner) -> String {
    inner.roots.evidence_root.display().to_string()
}

fn persist_inventory(inner: &DaemonInner, inventory: &EvidenceInventory) {
    let persist = persist_inventory_with(&inventory_path(inner), inventory, |path, bytes| {
        stage_platform::store::write_derived_view(path, bytes, 0o600)
    });
    stage_core::durable::handle_derived_view_failure("daemon.evidence_inventory_persist", persist);
}

/// Write the inventory with `write`. When the write fails the previous file no longer
/// describes the inventory, so it is removed: a restart then rescans instead of loading a
/// stale snapshot.
fn persist_inventory_with(
    path: &Path,
    inventory: &EvidenceInventory,
    write: impl FnOnce(&Path, &[u8]) -> Result<(), StageError>,
) -> Result<(), StageError> {
    let mut text = serde_json::to_string_pretty(inventory).map_err(|error| {
        StageError::new(
            ErrorCode::HarnessInternalError,
            Phase::Report,
            format!("evidence inventory json: {error}"),
        )
    })?;
    text.push('\n');
    let Err(mut error) = write(path, text.as_bytes()) else {
        return Ok(());
    };
    if let Err(remove) = stage_platform::store::remove_file_if_exists(path) {
        error.message = format!(
            "{}; the stale persisted inventory could not be removed either: {}",
            error.message, remove.message
        );
    }
    Err(error)
}

fn inventory_path(inner: &DaemonInner) -> PathBuf {
    inner.roots.state_root.join("evidence-inventory.json")
}

fn lock_inventory(inner: &DaemonInner) -> std::sync::MutexGuard<'_, EvidenceInventory> {
    inner
        .evidence_inventory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn inventory_snapshot(inner: &DaemonInner) -> EvidenceInventory {
    lock_inventory(inner).clone()
}

pub(crate) fn inventory_is_dirty(inner: &DaemonInner) -> bool {
    lock_inventory(inner).dirty
}

fn apply_delta(inner: &DaemonInner, change: impl FnOnce(&mut EvidenceInventory)) {
    let snapshot = {
        let mut inventory = lock_inventory(inner);
        change(&mut inventory);
        inventory.generation = inventory.generation.saturating_add(1);
        inventory.clone()
    };
    persist_inventory(inner, &snapshot);
}

/// The effect of a mutation is not tracked as a delta; rescan on the next cadence.
pub(crate) fn inventory_mark_dirty(inner: &DaemonInner) {
    apply_delta(inner, |inventory| inventory.dirty = true);
}

fn apply_audit_delta(
    inventory: &mut EvidenceInventory,
    audit: stage_platform::evidence_ops::EvidenceAudit,
) {
    inventory.bundles += audit.bundles;
    inventory.twin += audit.twin;
    inventory.shadow += audit.shadow;
    inventory.bare += audit.bare;
    inventory.composite += audit.composite;
    inventory.bytes = inventory.bytes.saturating_add(audit.bytes);
    append_capped(
        &mut inventory.invalid,
        &mut inventory.invalid_total,
        audit.invalid,
    );
    append_capped(
        &mut inventory.unreadable,
        &mut inventory.unreadable_total,
        audit.unreadable,
    );
    append_capped(
        &mut inventory.symlinks,
        &mut inventory.symlinks_total,
        audit.symlinks,
    );
}

/// Apply the audit of one published bundle directory as a delta (O(that bundle)).
pub(crate) fn inventory_note_bundle(inner: &DaemonInner, bundle_dir: &Path) {
    match std::fs::symlink_metadata(bundle_dir) {
        Ok(meta) if meta.is_dir() => {}
        // Nothing was published (e.g. the run failed before writing a bundle).
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        _ => {
            inventory_mark_dirty(inner);
            return;
        }
    }
    match stage_platform::evidence_ops::audit_bundle_dir(bundle_dir) {
        Ok(audit) => apply_delta(inner, |inventory| apply_audit_delta(inventory, audit)),
        Err(_) => inventory_mark_dirty(inner),
    }
}

/// Length of `path` for a later [`inventory_note_file`]: missing is zero, unknown is `None`.
pub(crate) fn inventory_observed_len(path: &Path) -> Option<u64> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Some(meta.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(0),
        Err(_) => None,
    }
}

pub(crate) fn inventory_note_file(inner: &DaemonInner, path: &Path, before: Option<u64>) {
    let (Some(before), Some(after)) = (before, inventory_observed_len(path)) else {
        inventory_mark_dirty(inner);
        return;
    };
    apply_delta(inner, |inventory| {
        inventory.bytes = inventory.bytes.saturating_add(after).saturating_sub(before);
    });
}

/// Install `fresh` only if no delta landed since the scan started (`started_generation`).
/// Otherwise keep the delta-maintained state, mark it dirty and report `false`.
fn commit_scan_into(
    inventory: &mut EvidenceInventory,
    started_generation: u64,
    mut fresh: EvidenceInventory,
    root: String,
) -> bool {
    if inventory.generation != started_generation {
        inventory.dirty = true;
        return false;
    }
    fresh.generation = started_generation.saturating_add(1);
    fresh.dirty = false;
    fresh.root = root;
    *inventory = fresh;
    true
}

fn commit_scan(inner: &DaemonInner, started_generation: u64, fresh: EvidenceInventory) -> bool {
    let (committed, snapshot) = {
        let mut inventory = lock_inventory(inner);
        let committed = commit_scan_into(
            &mut inventory,
            started_generation,
            fresh,
            evidence_root_text(inner),
        );
        (committed, inventory.clone())
    };
    if committed {
        persist_inventory(inner, &snapshot);
    }
    committed
}

/// Full metadata scan of the evidence tree, serialized and generation-checked.
pub(crate) fn rescan_evidence_inventory(
    inner: &DaemonInner,
    deep: bool,
) -> Result<EvidenceInventory, StageError> {
    let _serialized = inner
        .evidence_scan_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let started_generation = lock_inventory(inner).generation;
    let now_unix = inner.now();
    inner
        .evidence_full_scan_attempt_ms
        .store(inner.clock.now_unix_ms(), Ordering::SeqCst);
    let audit = stage_platform::evidence_ops::audit_evidence_tree(&inner.roots.evidence_root, deep);
    inner.evidence_scan_count.fetch_add(1, Ordering::SeqCst);
    match audit {
        Ok(audit) => {
            let (invalid, invalid_total) = capped(audit.invalid);
            let (unreadable, unreadable_total) = capped(audit.unreadable);
            let (symlinks, symlinks_total) = capped(audit.symlinks);
            let fresh = EvidenceInventory {
                schema_version: 1,
                bundles: audit.bundles,
                twin: audit.twin,
                shadow: audit.shadow,
                bare: audit.bare,
                composite: audit.composite,
                bytes: audit.bytes,
                invalid,
                unreadable,
                symlinks,
                invalid_total,
                unreadable_total,
                symlinks_total,
                scanned_at_unix: now_unix,
                deep,
                error: None,
                generation: 0,
                dirty: false,
                root: String::new(),
            };
            commit_scan(inner, started_generation, fresh);
            Ok(inventory_snapshot(inner))
        }
        Err(error) => {
            let mut failed = inventory_snapshot(inner);
            failed.scanned_at_unix = now_unix;
            failed.deep = deep;
            failed.error = Some(error.message.clone());
            commit_scan(inner, started_generation, failed);
            Err(error)
        }
    }
}

/// Startup: accept the persisted inventory only when it is valid for this evidence root and
/// its bundle counts agree with a readdir of the mode directories; otherwise rescan.
pub(crate) fn load_or_rescan_inventory(inner: &DaemonInner) {
    if let Some(loaded) = load_persisted_inventory(inner) {
        inner.evidence_full_scan_attempt_ms.store(
            loaded.scanned_at_unix.saturating_mul(1000),
            Ordering::SeqCst,
        );
        *lock_inventory(inner) = loaded;
        return;
    }
    inner.rescan_evidence_inventory_logged(false);
}

/// A persisted inventory that is missing, unreadable, unparsable or inconsistent with the tree
/// is never trusted: the caller rescans. Anything other than "not written yet" is reported.
fn load_persisted_inventory(inner: &DaemonInner) -> Option<EvidenceInventory> {
    let path = inventory_path(inner);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            eprintln!(
                "staged: ignoring unreadable evidence inventory {}: {error}",
                path.display()
            );
            return None;
        }
    };
    let loaded: EvidenceInventory = match serde_json::from_str(&text) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!(
                "staged: ignoring unparsable evidence inventory {}: {error}",
                path.display()
            );
            return None;
        }
    };
    if loaded.schema_version != 1
        || loaded.root != evidence_root_text(inner)
        || loaded.error.is_some()
        || loaded.dirty
        || loaded.scanned_at_unix == 0
        || loaded.scanned_at_unix > inner.now()
    {
        return None;
    }
    let (twin, shadow, bare) =
        match stage_platform::evidence_ops::count_bundle_dirs(&inner.roots.evidence_root) {
            Ok(counts) => counts,
            Err(error) => {
                eprintln!(
                    "staged: cannot verify persisted evidence inventory: {}",
                    error.message
                );
                return None;
            }
        };
    if (twin, shadow, bare) != (loaded.twin, loaded.shadow, loaded.bare)
        || loaded.bundles != twin + shadow + bare
    {
        return None;
    }
    Some(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delta_files_unreadable_bundles_as_unreadable_and_counts_composites() {
        let mut inventory = EvidenceInventory::default();
        let audit = stage_platform::evidence_ops::EvidenceAudit {
            bundles: 1,
            twin: 1,
            composite: 1,
            unreadable: vec![String::from("runs/twin/r1")],
            ..Default::default()
        };
        apply_audit_delta(&mut inventory, audit);
        assert_eq!(inventory.unreadable, vec![String::from("runs/twin/r1")]);
        assert_eq!(inventory.unreadable_total, 1);
        assert!(
            inventory.invalid.is_empty() && inventory.invalid_total == 0,
            "an unreadable bundle is not an invalid one: {:?}",
            inventory.invalid
        );
        assert_eq!(inventory.composite, 1);
    }

    #[test]
    fn a_failed_persist_removes_the_stale_file_so_restart_rescans() {
        let root = stage_test_support::ShortTempRoot::new().unwrap();
        let path = root.path().join("evidence-inventory.json");
        stage_platform::store::write_derived_view(&path, b"{\"stale\":true}", 0o600).unwrap();
        let failing = |_: &Path, _: &[u8]| {
            Err(StageError::new(
                ErrorCode::HostIoError,
                Phase::Report,
                "disk full",
            ))
        };
        let error =
            persist_inventory_with(&path, &EvidenceInventory::default(), failing).unwrap_err();
        assert!(error.message.contains("disk full"), "{}", error.message);
        assert!(
            !path.exists(),
            "a failed write must not leave the old file loadable"
        );
        // A failed write with nothing to remove is just the write error.
        let error =
            persist_inventory_with(&path, &EvidenceInventory::default(), failing).unwrap_err();
        assert!(!error.message.contains("removed"), "{}", error.message);
    }

    #[test]
    fn a_scan_that_raced_a_delta_is_discarded_and_marks_dirty() {
        let mut inventory = EvidenceInventory {
            generation: 7,
            bundles: 3,
            ..EvidenceInventory::default()
        };
        let stale_scan = EvidenceInventory {
            bundles: 2,
            ..EvidenceInventory::default()
        };
        // A delta landed (generation 7 -> 8) while the scan that started at 7 was running.
        inventory.generation = 8;
        inventory.bundles = 4;
        assert!(!commit_scan_into(
            &mut inventory,
            7,
            stale_scan,
            String::from("/e")
        ));
        assert_eq!(
            inventory.bundles, 4,
            "the older scan must not overwrite the newer delta"
        );
        assert!(inventory.dirty);
        let fresh = EvidenceInventory {
            bundles: 4,
            ..EvidenceInventory::default()
        };
        assert!(commit_scan_into(
            &mut inventory,
            8,
            fresh,
            String::from("/e")
        ));
        assert_eq!(inventory.generation, 9);
        assert!(!inventory.dirty);
        assert_eq!(inventory.root, "/e");
    }
}
