#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(unsafe_code)]

use serde_json::{json, Value};
use stage_core::error::{CleanupReport, PartialState, RunContext};
use stage_core::evidence_v2::{
    verify_bundle, ArtifactPrivacy, ArtifactWriteOptions, BundleWriter, CleanupRecord,
    EvidenceFingerprint, FingerprintExtensions, Provenance, RunRecord, RunResult, Selection,
    Verdict,
};
use stage_core::mode::{
    BuiltinModeContract, EnvironmentMetadata, HostFacts, ModeContract, ModeFacts, ModeId,
    SipPosture,
};
use stage_core::observe::{Observation, ObservationSource};
use stage_core::redact::Redactor;
use stage_platform::evidence_archive::{
    import_evidence_archive, write_export_file_counted, ExportOptions,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAllocator;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

fn update_peak(live: usize) {
    let mut peak = PEAK_BYTES.load(Ordering::SeqCst);
    while live > peak {
        match PEAK_BYTES.compare_exchange_weak(peak, live, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(actual) => peak = actual,
        }
    }
}

// SAFETY: the implementation delegates every allocation operation to `System` and only tracks
// live byte counts with atomics.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwards the allocator contract unchanged to the system allocator.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE_BYTES.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            update_peak(live);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::SeqCst);
        // SAFETY: forwards the deallocation contract unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwards the zeroed allocation contract unchanged to the system allocator.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            let live = LIVE_BYTES.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            update_peak(live);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwards the reallocation contract unchanged to the system allocator.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                let delta = new_size - layout.size();
                let live = LIVE_BYTES.fetch_add(delta, Ordering::SeqCst) + delta;
                update_peak(live);
            } else {
                LIVE_BYTES.fetch_sub(layout.size() - new_size, Ordering::SeqCst);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

fn reset_peak() -> usize {
    let live = LIVE_BYTES.load(Ordering::SeqCst);
    PEAK_BYTES.store(live, Ordering::SeqCst);
    live
}

fn peak_delta(baseline: usize) -> usize {
    PEAK_BYTES.load(Ordering::SeqCst).saturating_sub(baseline)
}

struct TempRoot(PathBuf);

impl Drop for TempRoot {
    fn drop(&mut self) {
        make_writable(&self.0);
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

fn make_writable(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let mode = if meta.is_dir() { 0o700 } else { 0o600 };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ignored = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                make_writable(&entry.path());
            }
        }
    }
}

fn temp_root(name: &str) -> TempRoot {
    let root = std::env::temp_dir().join(format!(
        "stage-stream-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    TempRoot(root)
}

fn metadata(run_id: &str) -> stage_core::mode::ModeMetadata {
    let contract = BuiltinModeContract::new(ModeId::Twin);
    let facts = HostFacts {
        sip_posture: Observation::observed(
            SipPosture::Full,
            ObservationSource::HostProbe,
            1_790_000_000,
        ),
        ..HostFacts::default()
    }
    .with_mode_facts(
        ModeId::Twin,
        ModeFacts {
            enabled: Observation::observed(true, ObservationSource::HostProbe, 1_790_000_000),
            consent_valid: Observation::unprobed(),
            login_safe_validated: Observation::unprobed(),
        },
    );
    let observation = contract.probe(&facts);
    let ctx = RunContext::new(run_id, "stage.test");
    let environment = EnvironmentMetadata::for_run(run_id, "en_US.UTF-8", "UTC", "US");
    contract.metadata(&ctx, &observation, &environment).unwrap()
}

const SECRET: &str = "stream-secret-canary-0123456789";
const SPACED_SECRET: &str = "spaced secret canary phrase";

fn write_large_fixture(staging_dir: &Path, log_bytes: usize, ndjson_lines: usize) -> (u64, u64) {
    let logs_dir = staging_dir.join("logs/tests");
    fs::create_dir_all(&logs_dir).unwrap();
    let log_path = logs_dir.join("huge.log");
    let mut log = BufWriter::new(File::create(&log_path).unwrap());
    let mut log_written = 0u64;
    let mut line = 0u64;
    while (log_written as usize) < log_bytes {
        let text = format!(
            "log line {line:08} payload=abcdefghijklmnopqrstuvwxyz0123456789 token={SECRET} home=/tmp/local-home/docs/file.txt\n"
        );
        log.write_all(text.as_bytes()).unwrap();
        log_written += text.len() as u64;
        line += 1;
    }
    log.flush().unwrap();
    drop(log);

    // One multi-MB line with no newline: the secrets recur at every kind of offset, so some
    // straddle every candidate cut.
    let one_path = logs_dir.join("oneline.log");
    let mut one = BufWriter::new(File::create(&one_path).unwrap());
    let mut one_written = 0u64;
    let mut word = 0u64;
    while one_written < 3 * 1024 * 1024 {
        let text = match word % 997 {
            0 => format!("token={SECRET} "),
            1 => format!("{SPACED_SECRET} "),
            _ => String::from("alpha beta gamma delta "),
        };
        one.write_all(text.as_bytes()).unwrap();
        one_written += text.len() as u64;
        word += 1;
    }
    one.flush().unwrap();
    drop(one);
    log_written += one_written;

    let nd_path = staging_dir.join("logs/tests/huge.ndjson");
    let mut ndjson = BufWriter::new(File::create(&nd_path).unwrap());
    let mut nd_written = 0u64;
    for index in 0..ndjson_lines {
        let value = json!({
            "level": "info",
            "index": index,
            "message": format!("payload data {index:08} token={SECRET} path=/tmp/local-home/data/{index}.json"),
            "fields": {"user": "stream-user", "note": "abcdefghijklmnopqrstuvwxyz0123456789".repeat(400)}
        });
        let line = format!("{}\n", serde_json::to_string(&value).unwrap());
        ndjson.write_all(line.as_bytes()).unwrap();
        nd_written += line.len() as u64;
    }
    ndjson.flush().unwrap();
    drop(ndjson);
    (log_written, nd_written)
}

#[test]
fn export_and_import_stream_large_text_archive_with_bounded_peak_heap() {
    const PEAK_BOUND_BYTES: usize = 512 * 1024;
    const FIXED_OVERHEAD_BYTES: usize = 2 * 1024 * 1024;

    let root = temp_root("export");
    let target = temp_root("import");
    let run_id = "run-20261220T160000Z-abcdef01";
    let run = RunRecord::new(
        run_id,
        "demo",
        "smoke",
        ModeId::Twin,
        1_790_000_000,
        Selection::default(),
    );
    let redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
        .with_known_secrets(&[String::from(SECRET), String::from(SPACED_SECRET)]);
    let writer = BundleWriter::create(&root.0, run_id, ModeId::Twin, &run, &redactor).unwrap();
    let meta = metadata(run_id);
    let provenance = Provenance::new(run_id, "0.1.0", "sha256:manifest", None, None);
    let fingerprint = EvidenceFingerprint::new(
        meta.clone(),
        FingerprintExtensions {
            backend: stage_core::evidence_v2::BackendIdentity::unknown(),
            os: Observation::unprobed(),
            display_identity: Value::String(String::from("virtual")),
            host_key: Observation::unprobed(),
            sip: Observation::unprobed(),
        },
    );
    writer.write_provenance(&provenance).unwrap();
    writer.write_fingerprint(&fingerprint).unwrap();
    // Also exercise a public text artifact exported through the artifact path.
    let artifact_text = format!(
        "artifact header\n{}\n",
        "artifact payload line\n".repeat(512)
    );
    writer
        .add_artifact(
            Some("smoke"),
            Some(1),
            Some("reports/notes.log"),
            "notes.log",
            "text/plain",
            ArtifactPrivacy::Public,
            artifact_text.as_bytes(),
            ArtifactWriteOptions::default(),
        )
        .unwrap();
    let (log_bytes, ndjson_bytes) = write_large_fixture(writer.staging_dir(), 2 * 1024 * 1024, 300);
    let total_text = log_bytes + ndjson_bytes;
    assert!(
        total_text >= 10 * PEAK_BOUND_BYTES as u64,
        "fixture must be at least 10x the peak bound: {total_text}"
    );
    let cleanup = CleanupReport::not_required();
    let verdict = Verdict::new(
        &run,
        RunResult::Pass,
        meta,
        cleanup.clone(),
        PartialState::none(),
    );
    writer
        .seal(
            &run,
            &verdict,
            &provenance,
            &fingerprint,
            &CleanupRecord::new(run_id, cleanup),
        )
        .unwrap();

    let options = ExportOptions {
        include_logs: true,
        include_artifacts: true,
        ..ExportOptions::default()
    };
    let archive = root.0.join("large-text.stage-export.tar.gz");
    let baseline = reset_peak();
    let (_export, bytes) =
        write_export_file_counted(&root.0, run_id, &archive, &options, &redactor, 100).unwrap();
    let export_peak = peak_delta(baseline);
    let archive_len = fs::metadata(&archive).unwrap().len();
    assert_eq!(bytes, archive_len);
    eprintln!(
        "STREAM PEAK export={} import=? bound={} text_bytes={} archive_bytes={}",
        export_peak, PEAK_BOUND_BYTES, total_text, archive_len
    );
    assert!(
        export_peak < PEAK_BOUND_BYTES + FIXED_OVERHEAD_BYTES,
        "export peak live heap {export_peak} bytes exceeds bound for archive of {total_text} text bytes"
    );

    let baseline = reset_peak();
    let imported = import_evidence_archive(&target.0, &archive, &redactor, 200).unwrap();
    let import_peak = peak_delta(baseline);
    eprintln!(
        "STREAM PEAK export={} import={} bound={}",
        export_peak, import_peak, PEAK_BOUND_BYTES
    );
    assert!(
        import_peak < PEAK_BOUND_BYTES + FIXED_OVERHEAD_BYTES,
        "import peak live heap {import_peak} bytes exceeds bound"
    );
    assert_eq!(imported["verified"], true);
    let imported_dir = target
        .0
        .join("runs/twin")
        .join(imported["run_id"].as_str().unwrap());
    let verified = verify_bundle(&imported_dir).unwrap();
    assert_eq!(verified.result, RunResult::Pass);
    for relative in [
        "logs/tests/huge.log",
        "logs/tests/huge.ndjson",
        "logs/tests/oneline.log",
    ] {
        let file = File::open(imported_dir.join(relative)).unwrap();
        let reader = BufReader::new(file);
        let mut saw_redacted = false;
        for line in reader.lines() {
            let line = line.unwrap();
            assert!(!line.contains(SECRET), "leaked secret in {relative}");
            assert!(
                !line.contains(SPACED_SECRET),
                "leaked spaced secret in {relative}"
            );
            assert!(
                !line.contains("/tmp/local-home"),
                "leaked home in {relative}"
            );
            if line.contains("<REDACTED>") {
                saw_redacted = true;
            }
        }
        assert!(saw_redacted, "missing redaction marker in {relative}");
    }
    assert!(json!(bytes).is_u64());
}
