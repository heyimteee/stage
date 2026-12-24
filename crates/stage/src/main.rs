//! `stage`: CLI + viewer daemon for Stage v0 (see docs/SPEC.md).
#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use stage_core::apply::{compile_apply_plan, compile_provision_plan, ApplyPlan, ProvisionPlan};
use stage_core::approvals::{
    approvals_path, create_request, decide_request, expire_stale, list_requests, ApprovalKind,
    ApprovalStatus,
};
use stage_core::composite::{
    compose, load_twin_evidence, ComposePolicy, CompositeOverall, TwinEvidence,
};
use stage_core::doctor::{DoctorCheck, DoctorReport};
use stage_core::error::{
    from_legacy_error, CleanupReport, ErrorCode, ErrorEnvelope, EvidenceRef, PartialState, Phase,
    Remediation, RemediationStep, RunContext, StageError,
};
use stage_core::events::{append_event, events_path, read_events, EventCategory};
use stage_core::evidence::{list_evidence, Bundle, EvidenceKind};
use stage_core::export::{build_export_bundle, write_export_bundle};
use stage_core::guard::Mode;
use stage_core::helper::{plan_helper_op, HelperOp};
use stage_core::lease::{
    acquire as lease_acquire, lease_path, release as lease_release, status as lease_status,
    LeaseState,
};
use stage_core::mode::{self as mode_contract, CapabilityId, ModeId, SipPosture};
use stage_core::profile::{
    builtin_catalog, diff_profiles, load_profile, preset_profile, save_profile, validate_profile,
    Preset, StageKind,
};
use stage_core::redact::Redactor;
use stage_core::registry::{
    check_concurrency_budget, clone_stage, get_stage, list_stages, register_stage, registry_path,
    transition_stage, StageLifecycleState,
};
use stage_core::shadow::{
    check_shadow_script, evaluate_panel_geometry, is_shadow_frontmost_hijack, shadow_contract_env,
    valid_consent, validate_shadow_preflight, PanelCheck, PanelGeometry, ShadowPreflightInput,
    ShadowVerdict, SHADOW_BADGE, SHADOW_KIND,
};
use stage_core::stagefile::{
    LoadedStagefile, OverrideSource, PlanOptions, PlanOverride, StagefileError,
};
use stage_core::{job, mac, Config};

mod client;
mod sip;

#[derive(Parser)]
#[command(
    name = "stage",
    about = "Hidden macOS test sessions for agents (Stage v0)"
)]
struct Cli {
    /// Config file (default ~/.config/stage/stage.toml or $STAGE_CONFIG)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Machine-readable output
    #[arg(long, global = true)]
    json: bool,
    /// NDJSON event stream ending in a shared result envelope
    #[arg(long, global = true)]
    ndjson: bool,
    /// Local daemon control socket (default $XDG_RUNTIME_DIR/stage/control.sock)
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Owner identity for mutating daemon operations
    #[arg(long, global = true)]
    owner: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Daemon/viewer state, stage session, capture, watchdog
    Status {
        /// Also measure the stage's real memory (footprint; ~10 s)
        #[arg(long)]
        footprint: bool,
    },
    /// Local-only low-cardinality daemon metrics snapshot
    Metrics,
    /// Bring the stage up (log in if needed) with snapshots and watchdog
    Up {
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        stage: Option<String>,
    },
    /// Viewer control without logging the stage in or out: `connect` or `release`
    Viewer {
        #[arg(value_parser = ["connect", "release"])]
        action: String,
    },
    /// Copy the console user's trackpad/mouse/keyboard settings into the stage and re-apply them
    /// (a stage login pushes its own input settings into the shared HID driver; SPEC fact 22)
    MirrorInput,
    /// Log the stage out with snapshots (refuses while a stage job runs, unless --force)
    Down {
        #[arg(long)]
        force: bool,
        #[arg(long)]
        stage: Option<String>,
    },
    /// down + up (refuses while a stage job runs, unless --force)
    Reset {
        #[arg(long)]
        force: bool,
        #[arg(long)]
        stage: Option<String>,
    },
    /// Run a job as the stage account (readonly unless --apply)
    Exec {
        #[arg(long)]
        apply: bool,
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        #[arg(long, default_value = "exec")]
        name: String,
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(last = true)]
        script: Vec<String>,
    },
    /// Screenshot through the viewer
    Shot {
        out: PathBuf,
        #[arg(long, default_value_t = 1)]
        scale: u32,
        #[arg(long)]
        stage: Option<String>,
    },
    Click {
        x: u16,
        y: u16,
        #[arg(long)]
        stage: Option<String>,
    },
    Move {
        x: u16,
        y: u16,
        #[arg(long)]
        stage: Option<String>,
    },
    Drag {
        x1: u16,
        y1: u16,
        x2: u16,
        y2: u16,
        #[arg(long)]
        stage: Option<String>,
    },
    Type {
        text: String,
        #[arg(long)]
        stage: Option<String>,
    },
    Key {
        name: String,
        #[arg(long)]
        stage: Option<String>,
    },
    Combo {
        keys: String,
        #[arg(long)]
        stage: Option<String>,
    },
    /// Unlock the stage's lock screen with the stored stage password (never printed)
    Unlock,
    /// Copy an app/tool already on the Mac into the stage's shared apps folder
    Deploy {
        mac_path: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Console watchdog: start | stop | report
    Watch {
        action: String,
        #[arg(long)]
        since_min: Option<i64>,
    },
    /// Console + stage process snapshot
    Snap { label: String },
    /// Console changes between two snapshots
    Diff { a: String, b: String },
    /// Evidence-wrapped job (apply mode unless --readonly)
    Run {
        name: String,
        #[arg(long)]
        readonly: bool,
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(last = true)]
        script: Vec<String>,
    },
    /// Copy a path that exists on the Mac (console side) into the stage account's home
    Push {
        mac_src: String,
        /// Destination relative to the stage account's home
        dest: String,
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
    },
    /// Rsync a local checkout to the Mac, then into the stage account's home
    SyncSrc {
        local: PathBuf,
        /// Destination relative to the stage account's home (e.g. dev/glance-v13/stage-main)
        dest: String,
    },
    /// Install/refresh the Mac-side helpers (lab dir, runner)
    Install {
        /// Path to the repo's mac/ directory
        #[arg(long, default_value = "mac")]
        mac_dir: PathBuf,
    },
    /// Shadow stage commands (Phase 1; contract and offline checks, no Mac access)
    Shadow {
        #[command(subcommand)]
        action: ShadowCmd,
    },
    /// Compose Twin + Shadow evidence JSON into a certification verdict
    Compose {
        /// Twin (Stage Host) evidence JSON
        #[arg(long)]
        twin: Option<PathBuf>,
        /// Shadow (real-panel) evidence JSON
        #[arg(long)]
        shadow: Option<PathBuf>,
        /// Write the composite verdict JSON here
        #[arg(long)]
        out: Option<PathBuf>,
        /// Maximum age skew between Twin and Shadow evidence, in hours
        #[arg(long)]
        max_age_hours: Option<u64>,
        /// App commit override for real Twin verdict.json bundles without app_commit
        #[arg(long)]
        app_commit: Option<String>,
        /// App binary sha256 override for real Twin verdict.json bundles
        #[arg(long)]
        app_sha256: Option<String>,
    },
    /// R18 generalized Mac lease: status | acquire | release
    Lease {
        #[command(subcommand)]
        action: LeaseCmd,
    },
    /// Standalone Stage profile catalog, presets, validation and diffs
    Profile {
        #[command(subcommand)]
        action: ProfileCmd,
    },
    /// Evidence list, show and prune across Twin, Shadow and composite verdicts
    Evidence {
        #[command(subcommand)]
        action: EvidenceCmd,
    },
    /// R21 durable approvals queue: list, request, approve, deny, expire
    Approvals {
        #[command(subcommand)]
        action: ApprovalsCmd,
    },
    /// Declarative multi-stage registry and lifecycle state machine
    Stages {
        #[command(subcommand)]
        action: StagesCmd,
    },
    /// Read the durable control-plane event stream (cursor replay)
    Events {
        #[arg(long)]
        since: Option<u64>,
        #[arg(
            long,
            value_parser = ["lease", "stage", "run", "approval", "evidence", "mode", "shadow", "helper", "system"]
        )]
        category: Option<String>,
        #[arg(long)]
        stage: Option<String>,
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        follow: bool,
        #[arg(long)]
        wait_ms: Option<u64>,
    },
    /// Low-level run list/show/wait/cancel through the local daemon
    Runs {
        #[command(subcommand)]
        action: RunsCmd,
    },
    /// Bounded local log tail (daemon NDJSON logs or run/event stream)
    Logs {
        #[arg(long, value_parser = ["daemon", "run"])]
        component: Option<String>,
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long)]
        stage: Option<String>,
        #[arg(long)]
        test: Option<String>,
        #[arg(long, value_parser = ["json", "ndjson"])]
        format: Option<String>,
        #[arg(long)]
        follow: bool,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Plan an allowlisted Stage helper privileged operation
    Helper {
        #[command(subcommand)]
        action: HelperCmd,
    },
    /// Local diagnostics (read-only by default; canonical doctor report with --json)
    Doctor {
        #[arg(long, conflicts_with = "online")]
        offline: bool,
        #[arg(long, conflicts_with = "offline")]
        online: bool,
        #[arg(long)]
        deep: bool,
        #[arg(long)]
        mode: Option<String>,
        /// Write a deterministic redacted .stage-diag.tar.gz diagnostic bundle
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Apply only safe user-scope repairs (trash, expired pins, doctor bundle trim)
        #[arg(long)]
        fix: bool,
    },
    /// Report closed capability catalog, modes metadata and availability
    Modes {
        #[arg(long)]
        mode: Option<String>,
    },
    /// Deterministic offline plan for a Stagefile
    Plan {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        modes: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        probe: bool,
        #[arg(long)]
        frozen: bool,
    },
    /// Validate a Stagefile without touching the host
    Validate {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
    },
    /// Write Stagefile.lock with deterministic hashes
    Lock {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        profile: Option<String>,
    },
    /// Run a managed test lifecycle through a mode backend and seal evidence v2
    Test {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
        /// Platform backend selection (explicit; fake requires the dev fake-backend feature)
        #[arg(long)]
        backend: Option<String>,
        /// Optional test names to run (defaults to all tests in plan order)
        tests: Vec<String>,
        /// Comma-separated modes for a managed matrix run
        #[arg(long)]
        modes: Option<String>,
        /// Detach and print the run id without waiting
        #[arg(long)]
        detach: bool,
    },
    /// Legacy hidden alias for the local staged daemon
    #[command(hide = true)]
    Daemon {
        /// Explicit platform backend selection (required; fail closed when omitted)
        #[arg(long)]
        backend: Option<String>,
        /// Forwarded: subscription heartbeat interval override in milliseconds
        #[arg(long)]
        heartbeat_ms: Option<u64>,
        /// Forwarded: maximum concurrent subscriptions override
        #[arg(long)]
        max_subscriptions: Option<usize>,
        /// Forwarded: subscriber queue frame bound override
        #[arg(long)]
        subscriber_queue: Option<usize>,
        /// Forwarded: maximum wait_ms bound override
        #[arg(long)]
        max_wait_ms: Option<u64>,
        /// Forwarded: input ops/sec rate limit override
        #[arg(long)]
        max_input_ops_per_sec: Option<u32>,
    },
}

#[derive(Subcommand)]
enum HelperCmd {
    /// Plan one narrow helper operation and print shell-free argv
    Plan {
        #[arg(
            long,
            value_parser = ["create", "remove", "seed-golden", "reset-home", "firewall", "tcc"]
        )]
        op: String,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        uid: Option<u32>,
        #[arg(long)]
        full_name: Option<String>,
        #[arg(long)]
        admin: bool,
        #[arg(long)]
        profile_hash: Option<String>,
        #[arg(long = "disable-label")]
        disable_label: Vec<String>,
        #[arg(long)]
        golden_tag: Option<String>,
        #[arg(long)]
        allow_localhost_only: bool,
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        bundle_id: Option<String>,
        #[arg(long)]
        approval: Option<String>,
    },
}

#[derive(Subcommand)]
enum RunsCmd {
    /// List persisted and live runs newest-first
    List {
        #[arg(long)]
        stage: Option<String>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Show one run record
    Show { run_id: String },
    /// Wait for a run within bounds
    Wait {
        run_id: String,
        #[arg(long)]
        timeout_ms: Option<u64>,
    },
    /// Request cancellation of a run owned by this owner
    Cancel {
        run_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand)]
enum ApprovalsCmd {
    /// List approval requests (filters by effective status and stage)
    List {
        #[arg(
            long,
            value_parser = ["all", "pending", "approved", "denied", "expired"],
            default_value = "all"
        )]
        status: String,
        #[arg(long)]
        stage: Option<String>,
    },
    /// Create an approval request for a human-only action
    Request {
        #[arg(long)]
        stage: String,
        #[arg(
            long,
            value_parser = [
                "tcc_grant",
                "admin_escalation",
                "gui_setting",
                "login_item",
                "helper_action"
            ]
        )]
        kind: String,
        #[arg(long)]
        by: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        command: String,
        #[arg(long)]
        ttl_mins: u64,
    },
    /// Approve a pending request as a different human actor
    Approve {
        id: String,
        #[arg(long)]
        by: String,
        #[arg(long)]
        note: String,
    },
    /// Deny a pending request as a different human actor
    Deny {
        id: String,
        #[arg(long)]
        by: String,
        #[arg(long)]
        note: String,
    },
    /// Persist Pending -> Expired transitions for expired requests
    Expire,
}

#[derive(Subcommand)]
enum StagesCmd {
    /// List registered stages (active only unless --all)
    List {
        #[arg(long)]
        all: bool,
    },
    /// Show one stage record
    Show { name: String },
    /// Register a new stage from a validated profile
    Create {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
    },
    /// Clone a stage from a source stage's validated profile and golden-home tag
    Clone {
        src: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
    },
    /// Transition a stage through the lifecycle state machine
    Transition {
        name: String,
        #[arg(
            long,
            value_parser = ["running", "stopped", "resetting", "tainted", "destroyed"]
        )]
        to: String,
        #[arg(long)]
        reason: String,
    },
    /// Check running stages against 50 percent of host RAM
    Budget {
        #[arg(long)]
        host_ram_gb: u64,
    },
}

#[derive(Subcommand)]
enum ProfileCmd {
    /// Print the built-in toggle catalog
    Catalog,
    /// Write a preset profile (lean, realistic, custom) as TOML or JSON
    Preset {
        #[arg(value_parser = ["lean", "realistic", "custom"])]
        preset: String,
        #[arg(long)]
        name: String,
        #[arg(long, value_parser = ["twin", "shadow"])]
        kind: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Validate a profile file (TOML or JSON); invalid profiles exit 97
    Validate { file: PathBuf },
    /// Diff two profile files
    Diff { file_a: PathBuf, file_b: PathBuf },
    /// Compile a profile into a shell-free apply plan (and optional provisioning helper plans)
    Plan {
        file: PathBuf,
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        full_name: Option<String>,
        #[arg(long)]
        approval: Option<String>,
    },
}

#[derive(Subcommand)]
enum EvidenceCmd {
    /// List evidence summaries newest-first (v2 sealed + legacy v1 read-only)
    List {
        #[arg(long, value_parser = ["all", "run", "twin", "shadow", "bare", "composite", "legacy"], default_value = "all")]
        kind: String,
        #[arg(long, value_parser = ["shadow", "twin", "bare"])]
        mode: Option<String>,
        #[arg(long)]
        result: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Show one evidence bundle or section
    Show {
        id_or_path: String,
        #[arg(long, value_parser = ["summary", "verdict", "tests", "measurements", "events", "artifacts", "cleanup", "all"], default_value = "summary")]
        section: String,
    },
    /// Verify schema, integrity and path safety of one bundle
    Verify { id_or_path: String },
    /// List artifacts and optionally rehash stored bytes
    Artifacts {
        id_or_path: String,
        #[arg(long)]
        verify: bool,
    },
    /// Show measurement records and quality/not_measured metadata
    Measurements {
        id_or_path: String,
        #[arg(long)]
        test: Option<String>,
    },
    /// Protect one bundle from automatic prune
    Pin {
        id_or_path: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        until: Option<String>,
    },
    /// Remove a retention pin
    Unpin { id_or_path: String },
    /// Prune evidence beyond retention (pins/composites/pending-cleanup protected)
    Prune {
        #[arg(long, value_parser = ["all", "run", "twin", "shadow", "bare", "composite", "legacy"])]
        kind: Option<String>,
        #[arg(long)]
        keep: Option<usize>,
        #[arg(long)]
        keep_completed: Option<usize>,
        #[arg(long)]
        keep_failed: Option<usize>,
        #[arg(long)]
        older_than: Option<String>,
        #[arg(long)]
        max_bytes: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        force: bool,
    },
    /// Export a deterministic redacted evidence bundle (default) or legacy v1 JSON
    Export {
        id_or_path: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, value_parser = ["json", "bundle"])]
        format: Option<String>,
        #[arg(long)]
        include_logs: bool,
        #[arg(long)]
        include_artifacts: bool,
        #[arg(long)]
        include_visual: bool,
        #[arg(long, default_value_t = 50)]
        include_events: usize,
    },
    /// Import a redacted export archive as untrusted imported evidence
    Import {
        file: PathBuf,
        #[arg(long)]
        target: Option<PathBuf>,
    },
}
#[derive(Subcommand)]
enum ShadowCmd {
    /// Print the STAGE_SHADOW app contract environment and badge
    Contract {
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        heartbeat: String,
        #[arg(long)]
        band_top: Option<f64>,
    },
    /// Check shadow.enabled, per-run consent and the script guard without touching the Mac
    Check {
        #[arg(long)]
        consent: String,
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(last = true)]
        script: Vec<String>,
    },
    /// Run a Shadow script on the console real panel with guards and evidence capture
    Run {
        name: String,
        #[arg(long)]
        consent: String,
        #[arg(long)]
        app_commit: String,
        #[arg(long)]
        app_sha256: String,
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
        #[arg(long)]
        band_top: Option<f64>,
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(last = true)]
        script: Vec<String>,
    },
}

#[derive(Subcommand)]
enum LeaseCmd {
    /// Show the current Mac lease (active or expired)
    Status,
    /// Acquire or renew the Mac lease (refuses a live lease held by another owner)
    Acquire {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value_t = 90)]
        ttl_mins: u64,
        #[arg(long)]
        force: bool,
    },
    /// Release the Mac lease (refuses a lease held by another owner)
    Release {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        force: bool,
    },
}

struct ShadowLockGuard<'a> {
    cfg: &'a Config,
    active: bool,
}

impl Drop for ShadowLockGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            if let Err(error) = mac::shadow_lock_release(self.cfg) {
                eprintln!("stage: shadow lock release failed: {error:#}");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_shadow_run(
    cfg: &Config,
    cli: &Cli,
    name: &str,
    consent: &str,
    app_commit: &str,
    app_sha256: &str,
    timeout: u64,
    band_top: Option<f64>,
    file: &Option<PathBuf>,
    script: &[String],
) -> Result<i32> {
    let script_text = script_from(file, script)?;
    if let Err(problems) = check_shadow_script(&script_text) {
        let v = json!({
            "ok": false,
            "refused": true,
            "stage": "shadow",
            "reason": "script_guard",
            "problems": problems,
        });
        out(cli, &v, || {
            format!(
                "shadow run {name}: REFUSED (script guard)\n  {}",
                problems.join("\n  ")
            )
        });
        return Ok(97);
    }

    // Local-first refusal: a disabled config or missing consent must never reach SSH.
    let mut local_problems = Vec::new();
    if !cfg.shadow.enabled {
        local_problems.push(String::from(
            "shadow.enabled is false (Shadow is off by default)",
        ));
    }
    if !valid_consent(consent) {
        local_problems.push(String::from(
            "per-run consent is required (at least 4 non-whitespace characters)",
        ));
    }
    if !local_problems.is_empty() {
        let v = json!({
            "ok": false,
            "refused": true,
            "stage": "shadow",
            "reason": "local_preflight",
            "problems": local_problems,
        });
        out(cli, &v, || {
            format!(
                "shadow run {name}: REFUSED (local preflight)\n  {}",
                local_problems.join("\n  ")
            )
        });
        return Ok(97);
    }

    let preflight = mac::shadow_preflight(cfg)?;
    let input = ShadowPreflightInput {
        config_enabled: true,
        consent: consent.to_owned(),
        watcher_running: preflight["watcher_running"].as_bool().unwrap_or(false),
        watcher_violation: preflight["watcher_violation"].as_bool().unwrap_or(true),
        console_watchdog_alive: preflight["watch_alive"].as_bool().unwrap_or(false),
        active_call_or_device: preflight["active_call_or_device"].as_bool().unwrap_or(true),
        existing_shadow_running: preflight["shadow_lock_present"].as_bool().unwrap_or(true),
    };
    if let Err(problems) = validate_shadow_preflight(&input) {
        let v = json!({
            "ok": false,
            "refused": true,
            "stage": "shadow",
            "reason": "preflight",
            "problems": problems,
            "preflight": preflight,
        });
        out(cli, &v, || {
            format!(
                "shadow run {name}: REFUSED (preflight)\n  {}",
                problems.join("\n  ")
            )
        });
        return Ok(97);
    }

    mac::shadow_lock_acquire(cfg)?;
    let _lock = ShadowLockGuard { cfg, active: true };
    let safe = safe_name(name);
    let bundle = Bundle::create_shadow(cfg, &safe)?;
    bundle.write("script.sh", &script_text)?;
    bundle.write_json("preflight.json", &preflight)?;

    let run_id = format!("shadow-{}-{safe}", stage_core::stamp());
    let (_, home_out) = stage_core::mac::ssh(cfg, "echo $HOME\n")?;
    let home = home_out.trim().to_owned();
    if home.is_empty() {
        bail!("could not read the Mac console user's home");
    }
    let heartbeat = format!("{home}/{}/shadow-heartbeat-{run_id}.txt", cfg.mac.lab_dir);
    let env = shadow_contract_env(&run_id, &heartbeat, band_top);
    let mut remote = String::from("set -u\n");
    for (key, value) in &env {
        remote.push_str(&format!("export {key}={}\n", shell_single_quote(value)));
    }
    remote.push_str(&script_text);

    let tag = format!("shadow-{}-{safe}", stage_core::stamp());
    let before_label = format!("{tag}-a");
    let after_label = format!("{tag}-b");
    let state_before = machine_state(cfg)?;
    let before = mac::snap(cfg, &before_label)?;
    let t0 = now();
    let (script_rc, script_out) = mac::ssh_timeout(cfg, &remote, timeout)?;
    let t1 = now();
    let after = mac::snap(cfg, &after_label)?;
    let diff = mac::diff(cfg, &before_label, &after_label)?;
    let state_after = machine_state(cfg)?;
    let changes = machine_state_changes(&state_before, &state_after);
    let post = mac::shadow_preflight(cfg)?;
    let watch = mac::report(
        cfg,
        Some(t0.saturating_sub(10)),
        Some(t1.saturating_add(10)),
    )?;

    bundle.write("script.out", &script_out)?;
    bundle.write_json("before-snap.json", &before)?;
    bundle.write_json("after-snap.json", &after)?;
    bundle.write_json("console-diff.json", &diff)?;
    bundle.write_json(
        "machine-state.json",
        &json!({"before": &state_before, "after": &state_after, "changes": &changes}),
    )?;
    bundle.write_json("watchdog.json", &watch)?;
    bundle.write_json("post-preflight.json", &post)?;

    let frontmost_hijacked = is_shadow_frontmost_hijack(post["frontmost"]["bundle"].as_str());
    let watcher_violations = u64::from(post["watcher_violation"].as_bool().unwrap_or(true));
    let console_problems: Vec<Value> = watch["problems"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| vec![json!("console watchdog report missing problems")]);
    let watchdog_clean = console_problems.is_empty()
        && watch["verdict"].as_str() == Some("clean")
        && post["watch_alive"].as_bool().unwrap_or(false);
    let console_verdict = if watchdog_clean { "clean" } else { "attention" };
    let panel_checks = match post.get("panel").filter(|value| !value.is_null()) {
        Some(panel) => match serde_json::from_value::<PanelGeometry>(panel.clone()) {
            Ok(geometry) => evaluate_panel_geometry(&geometry),
            Err(error) => vec![PanelCheck {
                name: String::from("panelprobe"),
                passed: false,
                detail: format!("panelprobe JSON: {error}"),
            }],
        },
        None => vec![PanelCheck {
            name: String::from("panelprobe"),
            passed: false,
            detail: post["panel_error"]
                .as_str()
                .unwrap_or("panelprobe returned no panel")
                .to_owned(),
        }],
    };
    let all_panel_ok = !panel_checks.is_empty() && panel_checks.iter().all(|check| check.passed);
    let machine_clean = changes.is_empty();
    let identity_ok = !app_commit.trim().is_empty() && !app_sha256.trim().is_empty();
    let script_ok = script_rc == 0;
    let clean = script_ok
        && watcher_violations == 0
        && !frontmost_hijacked
        && watchdog_clean
        && all_panel_ok
        && machine_clean
        && identity_ok;

    let mut notes = vec![format!(
        "script_rc={script_rc} timeout_s={timeout} heartbeat={heartbeat}"
    )];
    if !identity_ok {
        notes.push(String::from("app_commit or app_binary_sha256 is empty"));
    }
    if !changes.is_empty() {
        notes.push(format!(
            "machine_state_changes={}",
            serde_json::to_string(&changes)?
        ));
    }
    if !console_problems.is_empty() {
        notes.push(format!(
            "console_watchdog_problems={}",
            serde_json::to_string(&console_problems)?
        ));
    }
    notes.push(format!(
        "frontmost_before={} frontmost_after={}",
        preflight["frontmost"], post["frontmost"]
    ));
    if frontmost_hijacked {
        notes.push(format!(
            "shadow frontmost hijack: {}",
            post["frontmost"]["bundle"].as_str().unwrap_or("?")
        ));
    }
    if watcher_violations > 0 {
        notes.push(String::from("hidden watcher reported VIOLATION"));
    }
    if !all_panel_ok {
        notes.push(format!(
            "physical panel checks failed: {}",
            panel_checks
                .iter()
                .filter(|check| !check.passed)
                .map(|check| check.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let finished_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    let verdict = ShadowVerdict {
        kind: SHADOW_KIND.to_owned(),
        run_id,
        app_commit: app_commit.trim().to_owned(),
        app_binary_sha256: app_sha256.trim().to_owned(),
        consent: consent.trim().to_owned(),
        badge: SHADOW_BADGE.to_owned(),
        rc: if clean { 0 } else { 1 },
        console_verdict: console_verdict.to_owned(),
        watcher_violations,
        frontmost_hijacked,
        physical_panel_checks: panel_checks,
        finished_at_unix_ms,
        notes,
    };
    let verdict_value = serde_json::to_value(&verdict)?;
    bundle.write_json("verdict.json", &verdict_value)?;
    let v = json!({
        "ok": clean,
        "exit": if clean { 0 } else { 1 },
        "bundle": bundle.dir,
        "verdict": verdict_value,
    });
    out(cli, &v, || {
        format!(
            "shadow run {name}: {} (exit {})\nbundle: {}\nconsole_verdict={} frontmost_hijacked={} watcher_violations={} physical_panel_checks={}/{}\nnotes: {}",
            if clean { "clean" } else { "FAILED" },
            if clean { 0 } else { 1 },
            bundle.dir.display(),
            verdict.console_verdict,
            verdict.frontmost_hijacked,
            verdict.watcher_violations,
            verdict.physical_panel_checks.iter().filter(|c| c.passed).count(),
            verdict.physical_panel_checks.len(),
            verdict.notes.join("; "),
        )
    });
    Ok(if clean { 0 } else { 1 })
}

fn cmd_profile(cli: &Cli, action: &ProfileCmd, config_path: Option<&Path>) -> Result<i32> {
    match action {
        ProfileCmd::Catalog => {
            let catalog = builtin_catalog();
            let v = serde_json::to_value(&catalog)?;
            out(cli, &v, || {
                catalog
                    .iter()
                    .map(|entry| {
                        format!(
                            "{:<24} {:>5} MB  {:<20} {:<12} {:<14} deps={} build={} enabled={} {}",
                            entry.id,
                            entry.estimated_rss_mb,
                            entry.scope,
                            entry.mechanism,
                            entry.effect,
                            if entry.dependencies.is_empty() {
                                "-".to_owned()
                            } else {
                                entry.dependencies.join(",")
                            },
                            entry.verified_macos_build,
                            entry.default_enabled,
                            entry.description
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Ok(0)
        }
        ProfileCmd::Preset {
            preset,
            name,
            kind,
            out: out_path,
        } => {
            let preset = preset.parse::<Preset>().map_err(|error| anyhow!(error))?;
            let kind = kind.parse::<StageKind>().map_err(|error| anyhow!(error))?;
            let profile = preset_profile(name, kind, preset);
            let validation = validate_profile(&profile);
            save_profile(out_path, &profile).map_err(|error| anyhow!(error))?;
            let v = json!({
                "profile": profile,
                "validation": validation,
                "path": out_path,
            });
            out(cli, &v, || {
                format!(
                    "wrote {} [{}, preset={}]\nvalidation: ok={} estimated_rss_mb={} hash={}\nbadges: {}\nwarnings: {}\nerrors: {}",
                    out_path.display(),
                    profile.kind,
                    profile.preset,
                    validation.ok,
                    validation.estimated_rss_mb,
                    validation.profile_hash,
                    validation.badges.join("; "),
                    validation.warnings.join("; "),
                    validation.errors.join("; "),
                )
            });
            Ok(0)
        }
        ProfileCmd::Validate { file } => {
            let profile = load_profile(file).map_err(|error| anyhow!(error))?;
            let validation = validate_profile(&profile);
            if !validation.ok {
                return Err(stage_core::Error::Refused(validation.errors.clone()).into());
            }
            let v = serde_json::to_value(&validation)?;
            out(cli, &v, || {
                format!(
                    "profile ok: {}\nbadges: {}\nwarnings: {}\nerrors: {}\nestimated_rss_mb: {}\nprofile_hash: {}",
                    validation.ok,
                    validation.badges.join("; "),
                    validation.warnings.join("; "),
                    validation.errors.join("; "),
                    validation.estimated_rss_mb,
                    validation.profile_hash,
                )
            });
            Ok(0)
        }
        ProfileCmd::Diff { file_a, file_b } => {
            let a = load_profile(file_a).map_err(|error| anyhow!(error))?;
            let b = load_profile(file_b).map_err(|error| anyhow!(error))?;
            let diff = diff_profiles(&a, &b);
            let v = serde_json::to_value(&diff)?;
            out(cli, &v, || {
                format!(
                    "hash_a: {}\nhash_b: {}\nchanged_fields: {}\ntoggles_added: {}\ntoggles_removed: {}\nrss_delta_mb: {}",
                    diff.hash_a,
                    diff.hash_b,
                    diff.changed_fields.join("; "),
                    diff.toggles_added.join("; "),
                    diff.toggles_removed.join("; "),
                    diff.rss_delta_mb,
                )
            });
            Ok(0)
        }
        ProfileCmd::Plan {
            file,
            uid,
            account,
            full_name,
            approval,
        } => {
            let profile = load_profile(file).map_err(|error| anyhow!(error))?;
            if let Some(account) = account {
                let now_unix = now().max(0) as u64;
                let approval_request = match approval {
                    Some(id) => {
                        let cfg = stage_platform::config::load(config_path)?;
                        Some(load_approval_by_id(&approvals_path(&cfg), id, now_unix)?)
                    }
                    None => None,
                };
                let provision = compile_provision_plan(
                    &profile,
                    account,
                    *uid,
                    full_name.as_deref().unwrap_or(""),
                    approval_request.as_ref(),
                    now_unix,
                )?;
                let v = serde_json::to_value(&provision)?;
                out(cli, &v, || format_provision_plan(&provision));
                Ok(0)
            } else {
                if approval.is_some() || full_name.is_some() {
                    bail!("--account is required to include helper steps");
                }
                let plan = compile_apply_plan(&profile, *uid)?;
                let v = serde_json::to_value(&plan)?;
                out(cli, &v, || format_apply_plan(&plan));
                Ok(0)
            }
        }
    }
}

fn format_apply_plan(plan: &ApplyPlan) -> String {
    format!(
        "profile={} hash={} uid={} kind={} estimated_rss_mb={}\nbadges: {}\nwarnings: {}\ndisable_labels ({}): {}\nenable_labels ({}): {}\nsteps: {} manual_steps: {}",
        plan.profile_name,
        plan.profile_hash,
        plan.uid,
        plan.kind,
        plan.estimated_rss_mb,
        plan.badges.join("; "),
        plan.warnings.join("; "),
        plan.disable_labels.len(),
        plan.disable_labels.join(", "),
        plan.enable_labels.len(),
        plan.enable_labels.join(", "),
        plan.steps.len(),
        plan.manual_steps.len(),
    )
}

fn format_provision_plan(plan: &ProvisionPlan) -> String {
    let mut lines = vec![format_apply_plan(&plan.apply_plan)];
    for helper in &plan.helper_plans {
        lines.push(format!(
            "helper: {} (requires_approval={} approval_id={})\nargv: {}",
            helper.summary,
            helper.requires_approval,
            helper.approval_id.as_deref().unwrap_or("-"),
            helper.argv.join(" ")
        ));
    }
    lines.join("\n")
}

fn load_approval_by_id(
    path: &Path,
    id: &str,
    now_unix: u64,
) -> Result<stage_core::approvals::ApprovalRequest> {
    let requests = list_requests(path, None, None, now_unix)?;
    match requests.into_iter().find(|request| request.id == id) {
        Some(request) => Ok(request),
        None => {
            Err(stage_core::Error::Refused(vec![format!("approval request {id} not found")]).into())
        }
    }
}

fn record_event(
    cfg: &Config,
    category: EventCategory,
    stage: Option<&str>,
    action: &str,
    actor: Option<&str>,
    ok: bool,
    detail: Value,
) -> Result<()> {
    let now_unix = now().max(0) as u64;
    append_event(
        &events_path(cfg),
        category,
        stage,
        action,
        actor,
        ok,
        detail,
        now_unix,
    )?;
    Ok(())
}

fn required_helper_arg(value: &Option<String>, flag: &str) -> Result<String> {
    match value {
        Some(value) if !value.trim().is_empty() => Ok(value.clone()),
        _ => bail!("{flag} is required for this helper op"),
    }
}

fn deterministic_ctx(operation: &str, mode: Option<String>) -> RunContext {
    RunContext::deterministic(operation).with_mode(mode)
}

fn cli_redactor() -> Redactor {
    let homes = std::env::var("HOME").ok().into_iter().collect();
    let users = ["USER", "LOGNAME"]
        .iter()
        .filter_map(|key| std::env::var(key).ok())
        .collect();
    let mut hosts: Vec<String> = ["HOSTNAME", "HOST"]
        .iter()
        .filter_map(|key| std::env::var(key).ok())
        .filter(|value| !value.trim().is_empty())
        .collect();
    for path in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            let name = text.trim();
            if !name.is_empty() {
                hosts.push(name.to_owned());
            }
        }
    }
    Redactor::new(homes, users).with_hostnames(hosts)
}

fn redact_envelope_value(redactor: &Redactor, value: Value) -> Value {
    let Value::Object(mut object) = value else {
        return redactor.scrub_value(&value);
    };
    let result = object.remove("result");
    let mut scrubbed = redactor.scrub_value(&Value::Object(object));
    if let Some(result) = result {
        if let Value::Object(ref mut body) = scrubbed {
            body.insert(String::from("result"), redactor.scrub_text_values(&result));
        }
    }
    scrubbed
}

fn emit_envelope(
    json: bool,
    ndjson: bool,
    envelope: &ErrorEnvelope,
    human: impl FnOnce(&Value) -> String,
) -> i32 {
    let code = i32::from(envelope.exit_code());
    let redactor = cli_redactor();
    let value = redact_envelope_value(&redactor, envelope.to_json());
    if ndjson {
        let mut value = value;
        if let Value::Object(ref mut body) = value {
            body.insert(String::from("type"), Value::String(String::from("result")));
        }
        println!("{}", serde_json::to_string(&value).unwrap_or_default());
        return code;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    } else if envelope.ok {
        if let Some(result) = value.get("result") {
            println!("{}", human(result));
        }
    } else if let Some(primary) = value
        .get("errors")
        .and_then(Value::as_array)
        .and_then(|errors| errors.first())
    {
        if let Some(code) = primary.get("code").and_then(Value::as_str) {
            eprintln!(
                "stage: [{}] run {}: {}",
                code,
                value.get("run_id").and_then(Value::as_str).unwrap_or("-"),
                primary.get("message").and_then(Value::as_str).unwrap_or("")
            );
        }
        if let Some(summary) = primary
            .get("remediation")
            .and_then(|remediation| remediation.get("summary"))
            .and_then(Value::as_str)
        {
            if !summary.is_empty() {
                eprintln!("  {summary}");
            }
        }
    }
    code
}

fn print_envelope(
    cli: &Cli,
    envelope: &ErrorEnvelope,
    human: impl FnOnce(&Value) -> String,
) -> i32 {
    emit_envelope(cli.json, cli.ndjson, envelope, human)
}

fn failure_envelope(
    operation: &str,
    mode: Option<String>,
    errors: Vec<StageError>,
    result: Option<Value>,
) -> ErrorEnvelope {
    ErrorEnvelope::failure_with(
        deterministic_ctx(operation, mode),
        errors,
        CleanupReport::not_required(),
        PartialState::none(),
        Vec::new(),
        EvidenceRef::default(),
        result,
    )
}

fn stagefile_failure_envelope(
    operation: &str,
    mode: Option<String>,
    error: StagefileError,
) -> ErrorEnvelope {
    failure_envelope(operation, mode, error.errors, error.result)
}

fn parse_mode_arg(text: &str, pointer: &str) -> std::result::Result<ModeId, StagefileError> {
    text.trim().parse::<ModeId>().map_err(|_| {
        StagefileError::single(
            ErrorCode::ConfigModeUnknown,
            pointer,
            format!(
                "unknown mode '{}' (expected shadow, twin or bare)",
                text.trim()
            ),
        )
    })
}

fn parse_mode_list(text: &str) -> std::result::Result<Vec<ModeId>, StagefileError> {
    let parts: Vec<&str> = text
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(StagefileError::single(
            ErrorCode::ConfigOptionConflict,
            "/modes",
            "--modes requires at least one mode",
        ));
    }
    let mut modes = Vec::new();
    for part in parts {
        let mode = parse_mode_arg(part, "/modes")?;
        if !modes.contains(&mode) {
            modes.push(mode);
        }
    }
    Ok(modes)
}

fn plan_manifest_failure(
    operation: &str,
    mode: Option<String>,
    error: StagefileError,
) -> ErrorEnvelope {
    let result = error.result.map(|value| {
        if let Some(diagnostics) = value.get("diagnostics").cloned() {
            json!({
                "plan_version": stage_core::stagefile::PLAN_VERSION,
                "plan_hash": null,
                "valid": false,
                "diagnostics": diagnostics,
            })
        } else {
            value
        }
    });
    failure_envelope(operation, mode, error.errors, result)
}

fn format_plan_human(value: &Value) -> String {
    let mut lines = vec![format!(
        "plan {} hash={} modes={} profile={}",
        value["plan_version"],
        value["plan_hash"].as_str().unwrap_or("-"),
        value["requested"]["modes"]
            .as_array()
            .map(|modes| modes
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","))
            .unwrap_or_default(),
        value["requested"]["profile"].as_str().unwrap_or("-"),
    )];
    if let Some(refusals) = value["refusals"].as_array() {
        for refusal in refusals {
            lines.push(format!(
                "refusal {} {}: {}",
                refusal["code"].as_str().unwrap_or("-"),
                refusal["mode"].as_str().unwrap_or("*"),
                refusal["message"].as_str().unwrap_or("")
            ));
        }
    }
    lines.join("\n")
}

fn discover_manifest(
    explicit: Option<&Path>,
) -> std::result::Result<stage_project::DiscoveredStagefile, StagefileError> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let env_file = std::env::var_os("STAGE_FILE").map(PathBuf::from);
    stage_project::discover_with(explicit, env_file.as_deref(), &cwd)
}

fn manifest_file(file: Option<&Path>) -> std::result::Result<LoadedStagefile, StagefileError> {
    let discovered = discover_manifest(file)?;
    stage_project::load_discovered(discovered)
}

fn discovered_app_cooperation() -> mode_contract::AppCooperation {
    discover_manifest(None)
        .ok()
        .and_then(|discovered| stage_project::load_discovered(discovered).ok())
        .and_then(|loaded| loaded.manifest.app.map(|app| app.cooperation))
        .unwrap_or(mode_contract::AppCooperation::Unknown)
}

fn cmd_modes(cli: &Cli, mode: Option<&str>) -> Result<i32> {
    let probe_facts = sip::probe_host_facts();
    let report = mode_contract::modes_report_with(
        &probe_facts,
        discovered_app_cooperation(),
        mode_contract::ObservationPolicy::Real,
    );
    let report_value = serde_json::to_value(&report).unwrap_or(Value::Null);
    if let Some(mode_text) = mode {
        let mode_id = match parse_mode_arg(mode_text, "/mode") {
            Ok(mode) => mode,
            Err(error) => {
                let envelope = stagefile_failure_envelope("stage.modes", None, error);
                return Ok(print_envelope(cli, &envelope, |_| String::new()));
            }
        };
        if let Some(entry) = report.modes.iter().find(|entry| entry.id == mode_id) {
            if entry.status != mode_contract::ProbeState::Available {
                let code = entry
                    .reason_code
                    .unwrap_or(ErrorCode::CapabilityModeUnavailable);
                let default_remediation = Remediation::for_code(
                    code,
                    format!(
                        "Mode {mode_id} availability status is {}; resolve it and re-run stage modes.",
                        entry.status.as_str()
                    ),
                )
                .step(RemediationStep::stage_command(
                    "modes",
                    &["stage", "modes", "--json"],
                ));
                let remediation = entry.remediation.clone().unwrap_or(default_remediation);
                let error = StageError::new(
                    code,
                    Phase::Preflight,
                    entry.reason.clone().unwrap_or_else(|| {
                        format!("mode {mode_id} status is {}", entry.status.as_str())
                    }),
                )
                .with_id("e1")
                .with_remediation(remediation);
                let envelope = failure_envelope(
                    "stage.modes",
                    Some(mode_id.to_string()),
                    vec![error],
                    Some(report_value.clone()),
                );
                return Ok(print_envelope(cli, &envelope, |_| String::new()));
            }
        }
        let envelope = ErrorEnvelope::success(
            deterministic_ctx("stage.modes", Some(mode_id.to_string())),
            report_value,
            CleanupReport::not_required(),
        );
        return Ok(print_envelope(cli, &envelope, |value| {
            let status = value["modes"]
                .as_array()
                .and_then(|modes| modes.iter().find(|entry| entry["id"] == mode_id.as_str()))
                .and_then(|entry| entry["status"].as_str())
                .unwrap_or("unprobed");
            format!(
                "mode {mode_id} status={status} capabilities={}",
                CapabilityId::ALL.len()
            )
        }));
    }
    let envelope = ErrorEnvelope::success(
        deterministic_ctx("stage.modes", None),
        report_value,
        CleanupReport::not_required(),
    );
    Ok(print_envelope(cli, &envelope, |value| {
        let lines: Vec<String> = value["modes"]
            .as_array()
            .map(|modes| {
                modes
                    .iter()
                    .map(|entry| {
                        format!(
                            "{}: status={} available={}{}",
                            entry["id"].as_str().unwrap_or("?"),
                            entry["status"].as_str().unwrap_or("?"),
                            entry["available"] == true,
                            entry["reason_code"]
                                .as_str()
                                .map(|code| format!(" reason={code}"))
                                .unwrap_or_default()
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        lines.join("\n")
    }))
}

fn cmd_validate(cli: &Cli, file: Option<&Path>) -> Result<i32> {
    let envelope = match manifest_file(file) {
        Ok(loaded) => ErrorEnvelope::success(
            deterministic_ctx("stage.validate", None),
            json!({
                "schema_version": 1,
                "valid": true,
                "name": loaded.manifest.name,
                "manifest": {
                    "path": loaded.display_path,
                    "sha256": loaded.manifest_sha256,
                },
                "capability_catalog_version": mode_contract::CAPABILITY_CATALOG_VERSION,
                "diagnostics": [],
            }),
            CleanupReport::not_required(),
        ),
        Err(error) => stagefile_failure_envelope("stage.validate", None, error),
    };
    Ok(print_envelope(cli, &envelope, |value| {
        format!(
            "Stagefile valid: {} (sha256 {})",
            value["manifest"]["path"]
                .as_str()
                .unwrap_or("Stagefile.yaml"),
            value["manifest"]["sha256"].as_str().unwrap_or("-")
        )
    }))
}

struct PlanRequestFlags<'a> {
    file: Option<&'a Path>,
    mode: Option<&'a str>,
    modes: Option<&'a str>,
    all: bool,
    profile: Option<&'a str>,
}

fn resolve_plan_options(
    loaded: &LoadedStagefile,
    flags: &PlanRequestFlags<'_>,
) -> std::result::Result<PlanOptions, StagefileError> {
    let selector_count =
        u8::from(flags.mode.is_some()) + u8::from(flags.modes.is_some()) + u8::from(flags.all);
    if selector_count > 1 {
        return Err(StagefileError::single(
            ErrorCode::ConfigOptionConflict,
            "/modes",
            "--mode, --modes and --all are mutually exclusive",
        ));
    }
    let mut overrides: Vec<PlanOverride> = Vec::new();
    if flags.file.is_some() || std::env::var_os("STAGE_FILE").is_some() {
        overrides.push(PlanOverride {
            field: String::from("file"),
            source: if flags.file.is_some() {
                OverrideSource::Cli
            } else {
                OverrideSource::Env
            },
            value: json!(loaded.display_path),
        });
    }
    let mut requested: Option<Vec<ModeId>> = None;
    let mut modes_source: Option<OverrideSource> = None;
    if let Some(text) = flags.mode {
        let parsed = parse_mode_arg(text, "/modes")?;
        requested = Some(vec![parsed]);
        modes_source = Some(OverrideSource::Cli);
    } else if let Some(text) = flags.modes {
        requested = Some(parse_mode_list(text)?);
        modes_source = Some(OverrideSource::Cli);
    } else if flags.all {
        requested = Some(loaded.manifest.modes.allowed.clone());
        modes_source = Some(OverrideSource::Cli);
    } else {
        let env_mode = std::env::var("STAGE_MODE")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let env_modes = std::env::var("STAGE_MODES")
            .ok()
            .filter(|value| !value.trim().is_empty());
        if env_mode.is_some() && env_modes.is_some() {
            return Err(StagefileError::single(
                ErrorCode::ConfigOptionConflict,
                "/modes",
                "STAGE_MODE and STAGE_MODES are both set; set only one",
            ));
        }
        if let Some(text) = env_mode {
            requested = Some(vec![parse_mode_arg(&text, "/modes")?]);
            modes_source = Some(OverrideSource::Env);
        } else if let Some(text) = env_modes {
            requested = Some(parse_mode_list(&text)?);
            modes_source = Some(OverrideSource::Env);
        }
    }
    if let (Some(modes), Some(source)) = (&requested, modes_source) {
        overrides.push(PlanOverride {
            field: String::from("modes"),
            source,
            value: json!(modes
                .iter()
                .map(|mode| mode.to_string())
                .collect::<Vec<_>>()),
        });
    }
    let env_profile = std::env::var("STAGE_PROFILE")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let (profile_name, profile_source) = if let Some(name) = flags.profile {
        (Some(name.trim().to_owned()), Some(OverrideSource::Cli))
    } else if let Some(name) = env_profile {
        (Some(name.trim().to_owned()), Some(OverrideSource::Env))
    } else {
        (None, None)
    };
    if let (Some(name), Some(source)) = (&profile_name, profile_source) {
        if name.is_empty() {
            return Err(StagefileError::single(
                ErrorCode::ConfigOptionConflict,
                "/profile",
                "--profile must not be empty",
            ));
        }
        overrides.push(PlanOverride {
            field: String::from("profile"),
            source,
            value: json!(name),
        });
    }
    Ok(PlanOptions {
        modes: requested,
        profile: profile_name,
        overrides,
        probe: None,
        frozen: false,
    })
}

fn requested_mode_context(options: &PlanOptions) -> Option<String> {
    match options.modes.as_deref() {
        Some([mode]) => Some(mode.to_string()),
        _ => None,
    }
}

fn cmd_lock(
    cli: &Cli,
    file: Option<&Path>,
    mode: Option<&str>,
    profile: Option<&str>,
) -> Result<i32> {
    let loaded = match manifest_file(file) {
        Ok(loaded) => loaded,
        Err(error) => {
            let envelope = stagefile_failure_envelope("stage.lock", mode.map(str::to_owned), error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let options = match resolve_plan_options(
        &loaded,
        &PlanRequestFlags {
            file,
            mode,
            modes: None,
            all: false,
            profile,
        },
    ) {
        Ok(options) => options,
        Err(error) => {
            let envelope = stagefile_failure_envelope("stage.lock", mode.map(str::to_owned), error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let mode_context = requested_mode_context(&options);
    let lock = match stage_project::lock_plan(&loaded, &options) {
        Ok(lock) => lock,
        Err(error) => {
            let envelope = stagefile_failure_envelope("stage.lock", mode_context.clone(), error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let lock_path = stage_project::lock_path(&loaded.root);
    if let Err(error) = stage_project::write_lockfile(&lock_path, &lock) {
        let envelope = stagefile_failure_envelope("stage.lock", mode_context.clone(), error);
        return Ok(print_envelope(cli, &envelope, |_| String::new()));
    }
    let mut result = serde_json::to_value(&lock).unwrap_or(Value::Null);
    if let Value::Object(ref mut object) = result {
        object.insert(
            String::from("path"),
            Value::String(String::from("Stagefile.lock")),
        );
        object.insert(
            String::from("manifest_path"),
            Value::String(loaded.display_path.clone()),
        );
    }
    let envelope = ErrorEnvelope::success(
        deterministic_ctx("stage.lock", mode_context),
        result,
        CleanupReport::not_required(),
    );
    Ok(print_envelope(cli, &envelope, |value| {
        format!(
            "wrote Stagefile.lock manifest_sha256={} plan_hash={} files={}",
            value["manifest_sha256"].as_str().unwrap_or("-"),
            value["plan_hash"].as_str().unwrap_or("-"),
            value["files"].as_object().map(|map| map.len()).unwrap_or(0)
        )
    }))
}

struct PlanArgs<'a> {
    file: Option<&'a Path>,
    mode: Option<&'a str>,
    modes: Option<&'a str>,
    all: bool,
    profile: Option<&'a str>,
    probe: bool,
    frozen: bool,
}

fn cmd_plan(cli: &Cli, args: &PlanArgs<'_>) -> Result<i32> {
    let PlanArgs {
        file,
        mode,
        modes,
        all,
        profile,
        probe,
        frozen,
    } = *args;
    let loaded = match manifest_file(file) {
        Ok(loaded) => loaded,
        Err(error) => {
            let envelope = plan_manifest_failure("stage.plan", None, error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let mut options = match resolve_plan_options(
        &loaded,
        &PlanRequestFlags {
            file,
            mode,
            modes,
            all,
            profile,
        },
    ) {
        Ok(options) => options,
        Err(error) => {
            let envelope = plan_manifest_failure("stage.plan", None, error);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    options.probe = probe.then(sip::probe_host_facts);
    options.frozen = frozen;
    let mode_context = requested_mode_context(&options);
    match stage_project::build_plan(&loaded, &options) {
        Ok(outcome) => {
            let mode_context = if outcome.plan.requested.modes.len() == 1 {
                Some(outcome.plan.requested.modes[0].to_string())
            } else {
                mode_context
            };
            let plan_value = serde_json::to_value(&outcome.plan).unwrap_or(Value::Null);
            let envelope = if outcome.errors.is_empty() {
                ErrorEnvelope::success(
                    deterministic_ctx("stage.plan", mode_context),
                    plan_value,
                    CleanupReport::not_required(),
                )
            } else {
                failure_envelope("stage.plan", mode_context, outcome.errors, Some(plan_value))
            };
            Ok(print_envelope(cli, &envelope, format_plan_human))
        }
        Err(error) => {
            let envelope = plan_manifest_failure("stage.plan", None, error);
            Ok(print_envelope(cli, &envelope, |_| String::new()))
        }
    }
}

struct TestArgs<'a> {
    file: Option<&'a Path>,
    mode: Option<&'a str>,
    profile: Option<&'a str>,
    idempotency_key: Option<&'a str>,
    backend: Option<&'a str>,
    tests: &'a [String],
}

fn backend_unavailable_error(
    message: impl Into<String>,
    mode: Option<ModeId>,
    backend: Option<&str>,
) -> StageError {
    let mut error = StageError::new(
        ErrorCode::CapabilityModeUnavailable,
        Phase::Preflight,
        message,
    );
    error.details = json!({
        "mode": mode,
        "backend": backend,
        "available_backends": if cfg!(feature = "fake-backend") { vec!["fake"] } else { Vec::<&str>::new() },
    });
    error
}

#[allow(clippy::result_large_err)]
fn select_backend(
    backend: Option<&str>,
    mode: ModeId,
) -> std::result::Result<stage_engine::platform::PlatformBundle, StageError> {
    match backend {
        Some("fake") => {
            #[cfg(feature = "fake-backend")]
            {
                if mode != ModeId::Twin {
                    return Err(backend_unavailable_error(
                        "fake backend supports only the twin mode and never other modes",
                        Some(mode),
                        Some("fake"),
                    ));
                }
                Ok(stage_testkit::FakePlatform::with_system_clock().bundle())
            }
            #[cfg(not(feature = "fake-backend"))]
            {
                Err(backend_unavailable_error(
                    "fake backend is not compiled into this build; it requires the dev cargo feature 'fake-backend'",
                    Some(mode),
                    Some("fake"),
                ))
            }
        }
        Some(other) => Err(backend_unavailable_error(
            format!("unknown or unavailable platform backend '{other}'"),
            Some(mode),
            Some(other),
        )),
        None => Err(backend_unavailable_error(
            "no platform backend is available for this build; Stage fails closed rather than selecting a backend implicitly",
            Some(mode),
            None,
        )),
    }
}

fn format_test_human(value: &Value) -> String {
    format!(
        "test run {} mode={} result={} cleanup={} bundle={}",
        value["run_id"].as_str().unwrap_or("-"),
        value["mode"].as_str().unwrap_or("-"),
        value["work_result"].as_str().unwrap_or("-"),
        value["cleanup"]["status"].as_str().unwrap_or("-"),
        value["evidence"]["bundle_id"].as_str().unwrap_or("-"),
    )
}

fn cmd_test(cli: &Cli, args: TestArgs<'_>) -> Result<i32> {
    let parsed_mode = match args.mode {
        Some(text) => match parse_mode_arg(text, "/modes") {
            Ok(mode) => Some(mode),
            Err(error) => {
                let envelope = plan_manifest_failure("stage.test", None, error);
                return Ok(print_envelope(cli, &envelope, |_| String::new()));
            }
        },
        None => None,
    };
    let loaded = match manifest_file(args.file) {
        Ok(loaded) => loaded,
        Err(error) => {
            let envelope = plan_manifest_failure(
                "stage.test",
                parsed_mode.map(|mode| mode.to_string()),
                error,
            );
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let mut overrides = Vec::new();
    if args.file.is_some() || std::env::var_os("STAGE_FILE").is_some() {
        overrides.push(PlanOverride {
            field: String::from("file"),
            source: if args.file.is_some() {
                OverrideSource::Cli
            } else {
                OverrideSource::Env
            },
            value: json!(loaded.display_path),
        });
    }
    if let Some(mode) = parsed_mode {
        overrides.push(PlanOverride {
            field: String::from("modes"),
            source: OverrideSource::Cli,
            value: json!([mode.to_string()]),
        });
    }
    if let Some(profile) = args.profile {
        overrides.push(PlanOverride {
            field: String::from("profile"),
            source: OverrideSource::Cli,
            value: json!(profile),
        });
    }
    let options = PlanOptions {
        modes: parsed_mode.map(|mode| vec![mode]),
        profile: args.profile.map(str::to_owned),
        overrides,
        ..PlanOptions::default()
    };
    let outcome = match stage_project::build_plan(&loaded, &options) {
        Ok(outcome) => outcome,
        Err(error) => {
            let envelope = plan_manifest_failure(
                "stage.test",
                parsed_mode.map(|mode| mode.to_string()),
                error,
            );
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    if !outcome.errors.is_empty() {
        let mode_context = if outcome.plan.requested.modes.len() == 1 {
            Some(outcome.plan.requested.modes[0].to_string())
        } else {
            parsed_mode.map(|mode| mode.to_string())
        };
        let plan_value = serde_json::to_value(&outcome.plan).unwrap_or(Value::Null);
        let envelope =
            failure_envelope("stage.test", mode_context, outcome.errors, Some(plan_value));
        return Ok(print_envelope(cli, &envelope, |_| String::new()));
    }
    let plan = outcome.plan;
    let mode = match parsed_mode {
        Some(mode) => mode,
        None if plan.requested.modes.len() == 1 => plan.requested.modes[0],
        None => {
            let stage_error = StageError::new(
                ErrorCode::ConfigModeAmbiguous,
                Phase::Plan,
                "plan requested multiple modes; pass --mode for stage test",
            );
            let envelope = failure_envelope("stage.test", None, vec![stage_error], None);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let run_id =
        stage_core::evidence_v2::new_run_id(now_unix, &format!("{}-{nanos}", std::process::id()));
    let platform_bundle = match select_backend(args.backend, mode) {
        Ok(bundle) => bundle,
        Err(error) => {
            let ctx = RunContext::new(&run_id, "stage.test").with_mode(Some(mode.to_string()));
            let envelope = ErrorEnvelope::failure(
                ctx,
                vec![error],
                CleanupReport::not_required(),
                PartialState::none(),
            );
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, cancel_flag.clone())
        .map_err(|error| anyhow!("install SIGINT handler: {error}"))?;
    signal_hook::flag::register(signal_hook::consts::SIGTERM, cancel_flag.clone())
        .map_err(|error| anyhow!("install SIGTERM handler: {error}"))?;
    let cancel_closure = {
        let flag = cancel_flag.clone();
        Arc::new(move || flag.load(Ordering::SeqCst))
    };
    let backend_identity = platform_bundle.info.backend();
    let engine = stage_engine::engine::Engine::new(
        stage_engine::roots::EngineRoots::from_env(),
        platform_bundle,
    );
    let idempotency_scope = match args.idempotency_key {
        Some(key) => Some(stage_core::api::IdempotencyScope::new(
            stage_platform::unix::current_uid().map_err(|error| anyhow!("read uid: {error:?}"))?,
            "tests.run",
            key,
        )),
        None => None,
    };
    let request = stage_engine::engine::TestRunRequest {
        run_id: run_id.clone(),
        stage: loaded.manifest.name.clone(),
        mode,
        owner: format!("cli:{}", std::process::id()),
        correlation_id: None,
        idempotency_scope,
        loaded: loaded.clone(),
        plan: plan.clone(),
        profile: plan.requested.profile.clone(),
        selection: args.tests.to_vec(),
        lockfile_sha256: plan.lock.sha256.clone(),
        lease_ttl_secs: 3600,
        cancel: Some(cancel_closure),
    };
    match engine.run_test(&request) {
        Ok(outcome) => Ok(print_envelope(cli, &outcome.envelope, format_test_human)),
        Err(error) => {
            let ctx = RunContext::new(&run_id, "stage.test").with_mode(Some(mode.to_string()));
            let envelope = ErrorEnvelope::failure(
                ctx,
                vec![error],
                CleanupReport::not_required(),
                PartialState::none(),
            )
            .with_backend(backend_identity);
            Ok(print_envelope(cli, &envelope, |_| String::new()))
        }
    }
}

fn emit_local_evidence_result(
    cli: &Cli,
    operation: &str,
    mode: Option<String>,
    result: std::result::Result<Value, StageError>,
) -> i32 {
    let ctx = deterministic_ctx(operation, mode);
    let envelope = match result {
        Ok(value) => ErrorEnvelope::success(ctx, value, CleanupReport::not_required()),
        Err(error) => ErrorEnvelope::failure(
            ctx,
            vec![error],
            CleanupReport::not_required(),
            PartialState::none(),
        ),
    };
    print_envelope(cli, &envelope, |value| {
        serde_json::to_string_pretty(value).unwrap_or_default()
    })
}

fn cmd_evidence(cli: &Cli, action: &EvidenceCmd, config_path: Option<&Path>) -> Result<i32> {
    let config_file = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(stage_platform::config::default_path);
    let evidence_root = if config_file.is_file() {
        stage_platform::config::load(Some(&config_file))
            .map(|cfg| cfg.evidence_root())
            .unwrap_or_else(|_| stage_engine::roots::EngineRoots::from_env().evidence_root)
    } else {
        stage_engine::roots::EngineRoots::from_env().evidence_root
    };
    let now_unix = now().max(0) as u64;
    let operation = match action {
        EvidenceCmd::List { .. } => "stage.evidence.list",
        EvidenceCmd::Show { .. } => "stage.evidence.show",
        EvidenceCmd::Verify { .. } => "stage.evidence.verify",
        EvidenceCmd::Artifacts { .. } => "stage.evidence.artifacts",
        EvidenceCmd::Measurements { .. } => "stage.evidence.measurements",
        EvidenceCmd::Pin { .. } => "stage.evidence.pin",
        EvidenceCmd::Unpin { .. } => "stage.evidence.unpin",
        EvidenceCmd::Prune { .. } => "stage.evidence.prune",
        EvidenceCmd::Export { .. } => "stage.evidence.export",
        EvidenceCmd::Import { .. } => "stage.evidence.import",
    };
    let result = match action {
        EvidenceCmd::List {
            kind,
            mode,
            result,
            since,
            limit,
            cursor,
        } => (|| -> std::result::Result<Value, StageError> {
            let parsed_mode = match mode.as_deref() {
                Some(text) => Some(stage_core::evidence_ops::parse_mode_filter(text)?),
                None => None,
            };
            let parsed_result = match result.as_deref() {
                Some(text) => Some(stage_core::evidence_ops::parse_result_filter(text)?),
                None => None,
            };
            let since_unix = match since.as_deref() {
                Some(text) => Some(stage_core::evidence_ops::parse_since(text)?),
                None => None,
            };
            let query = stage_core::evidence_ops::EvidenceQuery {
                kind: if kind == "all" {
                    None
                } else {
                    Some(kind.clone())
                },
                mode: parsed_mode,
                result: parsed_result,
                since_unix,
                limit: *limit,
                cursor: cursor.clone(),
            };
            stage_core::evidence_ops::list_evidence(&evidence_root, &query)
        })(),
        EvidenceCmd::Show {
            id_or_path,
            section,
        } => stage_core::evidence_ops::show_evidence(&evidence_root, id_or_path, section),
        EvidenceCmd::Verify { id_or_path } => {
            stage_core::evidence_ops::verify_evidence(&evidence_root, id_or_path)
        }
        EvidenceCmd::Artifacts { id_or_path, verify } => {
            stage_core::evidence_ops::artifact_evidence(&evidence_root, id_or_path, *verify)
        }
        EvidenceCmd::Measurements { id_or_path, test } => {
            stage_core::evidence_ops::measurement_evidence(
                &evidence_root,
                id_or_path,
                test.as_deref(),
            )
        }
        EvidenceCmd::Pin {
            id_or_path,
            reason,
            until,
        } => stage_core::evidence_ops::pin_evidence(
            &evidence_root,
            id_or_path,
            reason,
            until.as_deref(),
            now_unix,
        ),
        EvidenceCmd::Unpin { id_or_path } => {
            stage_core::evidence_ops::unpin_evidence(&evidence_root, id_or_path)
        }
        EvidenceCmd::Prune {
            kind,
            keep,
            keep_completed,
            keep_failed,
            older_than,
            max_bytes,
            dry_run,
            force,
        } => (|| -> std::result::Result<Value, StageError> {
            let max_age_secs = match older_than.as_deref() {
                Some(text) => Some(stage_core::evidence_ops::parse_duration_secs(text)?),
                None => None,
            };
            let max_bytes = match max_bytes.as_deref() {
                Some(text) => Some(stage_core::evidence_ops::parse_bytes(text)?),
                None => None,
            };
            let options = stage_core::evidence_ops::PruneOptions {
                kind: kind.clone(),
                keep_completed: keep_completed.or(*keep),
                keep_failed: keep_failed.or(*keep),
                max_age_secs,
                max_bytes,
                dry_run: *dry_run,
                force: *force,
            };
            stage_core::evidence_ops::prune_evidence(&evidence_root, &options, now_unix)
        })(),
        EvidenceCmd::Export {
            id_or_path,
            out,
            format,
            include_logs,
            include_artifacts,
            include_visual,
            include_events,
        } => (|| -> std::result::Result<Value, StageError> {
            let redactor = cli_redactor();
            let format = match format.as_deref() {
                Some(value) => value.to_owned(),
                None => {
                    match stage_core::evidence_ops::resolve_bundle(&evidence_root, id_or_path) {
                        Ok(stage_core::evidence_ops::ResolvedBundle::Legacy { .. }) => {
                            String::from("json")
                        }
                        _ => String::from("bundle"),
                    }
                }
            };
            if format == "json" {
                let config_file = config_path
                    .map(Path::to_path_buf)
                    .unwrap_or_else(stage_platform::config::default_path);
                if config_file.is_file() {
                    if let Ok(cfg) = stage_platform::config::load(Some(&config_file)) {
                        let bundle =
                            build_export_bundle(&cfg, id_or_path, *include_events, now_unix)
                                .map_err(|error| {
                                    StageError::new(
                                        ErrorCode::ConfigBundleMissing,
                                        Phase::Report,
                                        format!("{error:#}"),
                                    )
                                })?;
                        write_export_bundle(out, &bundle).map_err(|error| {
                            StageError::new(
                                ErrorCode::HostIoError,
                                Phase::Report,
                                format!("{error:#}"),
                            )
                        })?;
                        return Ok(json!({
                            "schema_version": 1,
                            "format": "json",
                            "written": true,
                            "redacted": true,
                            "export": bundle,
                        }));
                    }
                }
                let resolved =
                    stage_core::evidence_ops::resolve_bundle(&evidence_root, id_or_path)?;
                let verdict_value = match resolved {
                    stage_core::evidence_ops::ResolvedBundle::V2 { verified, .. } => {
                        serde_json::to_value(&verified.verdict).unwrap_or(Value::Null)
                    }
                    stage_core::evidence_ops::ResolvedBundle::Legacy { verdict, .. } => verdict,
                };
                let export = json!({
                    "schema_version": 1,
                    "kind": "stage.evidence.export",
                    "exported_at_unix": now_unix,
                    "source_run_id": id_or_path,
                    "artifact": redactor.scrub_value(&verdict_value),
                    "redacted": true,
                    "rules_version": stage_core::redact::REDACTION_RULES_VERSION,
                });
                let mut text = serde_json::to_string_pretty(&export).map_err(|error| {
                    StageError::new(
                        ErrorCode::HarnessInternalError,
                        Phase::Report,
                        format!("export json: {error}"),
                    )
                })?;
                text.push('\n');
                stage_core::evidence_v2::write_output_file(out, text.as_bytes())?;
                return Ok(json!({
                    "schema_version": 1,
                    "format": "json",
                    "written": true,
                    "redacted": true,
                    "export": export,
                }));
            }
            if format != "bundle" {
                return Err(StageError::new(
                    ErrorCode::RequestInvalid,
                    Phase::Parse,
                    format!("unsupported export format '{format}'"),
                ));
            }
            let options = stage_core::evidence_archive::ExportOptions {
                format: stage_core::evidence_archive::ExportFormat::Bundle,
                include_logs: *include_logs,
                include_artifacts: *include_artifacts,
                include_visual: *include_visual,
                include_events: *include_events,
            };
            let export = stage_core::evidence_archive::write_export_file(
                &evidence_root,
                id_or_path,
                out,
                &options,
                &redactor,
                now_unix,
            )?;
            let bytes = std::fs::metadata(out).map(|meta| meta.len()).unwrap_or(0);
            Ok(json!({
                "schema_version": 2,
                "format": "bundle",
                "run_id": id_or_path,
                "export_id": export.get("export_id"),
                "written": true,
                "redacted": true,
                "bytes": bytes,
                "selection": {
                    "include_logs": include_logs,
                    "include_artifacts": include_artifacts,
                    "include_visual": include_visual,
                    "include_events": include_events,
                },
                "export": export,
            }))
        })(),
        EvidenceCmd::Import { file, target } => (|| -> std::result::Result<Value, StageError> {
            let cwd = std::env::current_dir().map_err(|error| {
                StageError::new(
                    ErrorCode::HostIoError,
                    Phase::Parse,
                    format!("cwd: {error}"),
                )
            })?;
            let file_path = if file.is_absolute() {
                file.clone()
            } else {
                cwd.join(file)
            };
            let target_root = match target {
                Some(target) if target.is_absolute() => target.clone(),
                Some(target) => cwd.join(target),
                None => evidence_root.clone(),
            };
            let redactor = cli_redactor();
            stage_core::evidence_archive::import_evidence_archive(
                &target_root,
                &file_path,
                &redactor,
                now_unix,
            )
        })(),
    };
    Ok(emit_local_evidence_result(cli, operation, None, result))
}
#[allow(clippy::too_many_arguments)]
fn cmd_doctor(
    cli: &Cli,
    config_path: Option<&Path>,
    offline: bool,
    online: bool,
    deep: bool,
    mode_arg: Option<&str>,
    bundle_out: Option<&Path>,
    fix: bool,
) -> Result<i32> {
    let offline = offline && !online;
    let parsed_mode = match mode_arg {
        Some(text) => match parse_mode_arg(text, "/mode") {
            Ok(mode) => Some(mode),
            Err(error) => {
                let envelope = stagefile_failure_envelope("stage.doctor", None, error);
                return Ok(print_envelope(cli, &envelope, |_| String::new()));
            }
        },
        None => None,
    };
    let mut checks = vec![
        DoctorCheck::pass(
            "contract.error_catalog",
            "contract",
            format!(
                "closed catalog entries={}",
                stage_core::error::ERROR_CATALOG.len()
            ),
        ),
        DoctorCheck::pass(
            "contract.capability_catalog",
            "contract",
            format!(
                "catalog version={} capabilities={}",
                mode_contract::CAPABILITY_CATALOG_VERSION,
                CapabilityId::ALL.len()
            ),
        ),
    ];

    let config_file = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(stage_platform::config::default_path);
    let mut loaded_config: Option<Config> = None;
    if config_file.is_file() {
        match stage_platform::config::load(Some(&config_file)) {
            Ok(config) => {
                checks.push(DoctorCheck::pass(
                    "config",
                    "config",
                    "host config is valid",
                ));
                loaded_config = Some(config);
            }
            Err(_) => checks.push(DoctorCheck::fail_summary(
                "config",
                "config",
                ErrorCode::ConfigInvalidToml,
                "host config failed to parse or validate",
                "Fix the user-scope config.toml, then re-run `stage doctor --json`.",
            )),
        }
    } else if config_path.is_some() {
        checks.push(DoctorCheck::fail_summary(
            "config",
            "config",
            ErrorCode::ConfigInvalidToml,
            "explicit host config file was not found",
            "Pass an existing --config path or omit the flag to use the default host config.",
        ));
    } else {
        checks.push(DoctorCheck::warn_summary(
            "config",
            "config",
            Some(ErrorCode::ConfigNotInitialized),
            "host config not initialized; built-in safe defaults apply",
            Some("Run `stage setup` when host runtime configuration is needed."),
        ));
    }

    match discover_manifest(None) {
        Err(error) => {
            let code = error
                .errors
                .first()
                .map(|error| error.code)
                .unwrap_or(ErrorCode::ConfigManifestNotFound);
            if code == ErrorCode::ConfigManifestNotFound {
                checks.push(DoctorCheck::not_run(
                    "stagefile",
                    "stagefile",
                    "no Stagefile discovered in the current tree",
                ));
            } else {
                checks.push(DoctorCheck::fail_summary(
                    "stagefile",
                    "stagefile",
                    code,
                    "Stagefile discovery or validation failed",
                    "Run `stage validate --json` for sorted field diagnostics.",
                ));
            }
        }
        Ok(discovered) => match stage_project::load_discovered(discovered) {
            Ok(loaded) => checks.push(DoctorCheck::pass(
                "stagefile",
                "stagefile",
                format!(
                    "Stagefile valid: name={} tests={} manifest_sha256={}",
                    loaded.manifest.name,
                    loaded.manifest.tests.len(),
                    loaded.manifest_sha256
                ),
            )),
            Err(error) => {
                let code = error
                    .errors
                    .first()
                    .map(|error| error.code)
                    .unwrap_or(ErrorCode::ConfigManifestSchemaInvalid);
                checks.push(DoctorCheck::fail_summary(
                    "stagefile",
                    "stagefile",
                    code,
                    format!("Stagefile has {} diagnostic(s)", error.errors.len()),
                    "Run `stage validate --json` for sorted field diagnostics.",
                ));
            }
        },
    }

    let probe_facts = sip::probe_host_facts();
    let modes_report = mode_contract::modes_report_with(
        &probe_facts,
        discovered_app_cooperation(),
        mode_contract::ObservationPolicy::Real,
    );
    if let Some(mode) = parsed_mode {
        if let Some(entry) = modes_report.modes.iter().find(|entry| entry.id == mode) {
            match entry.status {
                mode_contract::ProbeState::Available => checks.push(
                    DoctorCheck::pass(
                        &format!("mode.{mode}"),
                        "mode",
                        format!("mode {mode} is available"),
                    )
                    .with_details(serde_json::json!({
                        "mode": mode,
                        "status": entry.status.as_str(),
                        "available": entry.available,
                        "capabilities": entry.capabilities,
                    })),
                ),
                mode_contract::ProbeState::Unavailable => {
                    let code = entry
                        .reason_code
                        .unwrap_or(ErrorCode::CapabilityModeUnavailable);
                    let remediation = entry.remediation.clone().unwrap_or_else(|| {
                        Remediation::for_code(
                            code,
                            format!("Resolve why mode {mode} is unavailable."),
                        )
                    });
                    checks.push(
                        DoctorCheck::fail(
                            &format!("mode.{mode}"),
                            "mode",
                            code,
                            entry
                                .reason
                                .clone()
                                .unwrap_or_else(|| format!("mode {mode} is unavailable")),
                            remediation,
                        )
                        .with_details(serde_json::json!({
                            "mode": mode,
                            "status": entry.status.as_str(),
                            "available": entry.available,
                            "capabilities": entry.capabilities,
                        })),
                    );
                }
                mode_contract::ProbeState::Unprobed => {
                    let code = ErrorCode::CapabilityModeUnavailable;
                    let remediation = Remediation::for_code(
                        code,
                        format!("Probe host capabilities for mode {mode} before relying on it."),
                    )
                    .step(RemediationStep::stage_command(
                        "modes",
                        &["stage", "modes", "--mode", mode.as_str(), "--json"],
                    ))
                    .do_not("assume mode availability from offline defaults");
                    checks.push(
                        DoctorCheck::fail(
                            &format!("mode.{mode}"),
                            "mode",
                            code,
                            format!("mode {mode} availability is unprobed on this host"),
                            remediation,
                        )
                        .with_details(serde_json::json!({
                            "mode": mode,
                            "status": entry.status.as_str(),
                            "available": entry.available,
                            "capabilities": entry.capabilities,
                        })),
                    );
                }
            }
        }
    } else {
        let summary = modes_report
            .modes
            .iter()
            .map(|entry| format!("{}={}", entry.id, entry.status.as_str()))
            .collect::<Vec<_>>()
            .join(" ");
        let capability_summary: serde_json::Map<String, Value> = modes_report
            .modes
            .iter()
            .map(|entry| (entry.id.to_string(), serde_json::json!(entry.capabilities)))
            .collect();
        checks.push(
            DoctorCheck::pass("modes.contract", "mode", summary)
                .with_details(serde_json::json!({"capabilities": capability_summary})),
        );
    }

    #[cfg(target_os = "macos")]
    checks.push(DoctorCheck::pass("platform", "host", "macOS host detected"));
    #[cfg(not(target_os = "macos"))]
    checks.push(DoctorCheck::not_checked(
        "platform",
        "host",
        "non-macOS host: macOS session/label probes not run",
    ));

    match &loaded_config {
        Some(config) => {
            let now_unix = now().max(0) as u64;
            let shadow_enabled = config.shadow.enabled;
            let shadow_details = json!({
                "enabled": shadow_enabled,
                "default_off_safe": !shadow_enabled,
            });
            if shadow_enabled {
                checks.push(
                    DoctorCheck::warn_summary(
                        "shadow",
                        "shadow",
                        None,
                        "shadow.enabled is true (opt-in; requires per-run consent)",
                        None,
                    )
                    .with_details(shadow_details),
                );
            } else {
                checks.push(
                    DoctorCheck::pass("shadow", "shadow", "shadow.enabled is false (safe default)")
                        .with_details(shadow_details),
                );
            }

            match lease_status(&lease_path(config), now_unix) {
                Ok(None) => checks.push(
                    DoctorCheck::pass("lease", "lease", "no host lease file present").with_details(
                        json!({
                            "held": false,
                            "state": null,
                            "owner": null,
                            "reason": null,
                            "expires_at_unix": null,
                        }),
                    ),
                ),
                Ok(Some((lease, state))) => {
                    let state_name = match state {
                        LeaseState::Active => "active",
                        LeaseState::Expired => "expired",
                    };
                    let held = state == LeaseState::Active;
                    let details = json!({
                        "held": held,
                        "state": state_name,
                        "owner": lease.owner,
                        "reason": lease.reason,
                        "expires_at_unix": lease.expires_at_unix,
                    });
                    if held {
                        checks.push(
                            DoctorCheck::warn_summary(
                                "lease",
                                "lease",
                                Some(ErrorCode::PolicyLeaseConflict),
                                "host lease is active",
                                Some(
                                    "Wait for the current lease owner to release or expire; never force-release another owner.",
                                ),
                            )
                            .with_details(details),
                        );
                    } else {
                        checks.push(
                            DoctorCheck::pass("lease", "lease", "host lease is expired")
                                .with_details(details),
                        );
                    }
                }
                Err(_) => checks.push(DoctorCheck::fail_summary(
                    "lease",
                    "lease",
                    ErrorCode::ConfigInvalidToml,
                    "host lease file is malformed",
                    "Repair or remove only an expired/malformed lease through the documented lease workflow.",
                )),
            }

            let registry = registry_path(config);
            match list_stages(&registry, true) {
                Ok(stages) => {
                    let destroyed = stages
                        .iter()
                        .filter(|stage| stage.state == StageLifecycleState::Destroyed)
                        .count();
                    match check_concurrency_budget(&registry, 16) {
                        Ok(budget) => {
                            let details = json!({
                                "path": "registry",
                                "count": stages.len(),
                                "destroyed": destroyed,
                                "running": stages.iter().filter(|stage| stage.state == StageLifecycleState::Running).count(),
                                "concurrency_budget_16gb": budget,
                            });
                            if budget.ok {
                                checks.push(
                                    DoctorCheck::pass(
                                        "stages",
                                        "registry",
                                        "stages registry is within budget",
                                    )
                                    .with_details(details),
                                );
                            } else {
                                checks.push(
                                    DoctorCheck::fail_summary(
                                        "stages",
                                        "registry",
                                        ErrorCode::HostDiskPressure,
                                        "stages registry exceeds the 16 GB concurrency budget",
                                        "Stop idle running stages or reduce profile resource budgets.",
                                    )
                                    .with_details(details),
                                );
                            }
                        }
                        Err(_) => checks.push(DoctorCheck::fail_summary(
                            "stages",
                            "registry",
                            ErrorCode::ConfigInvalidToml,
                            "stages registry budget could not be computed",
                            "Inspect the stages registry for malformed records.",
                        )),
                    }
                }
                Err(_) => checks.push(DoctorCheck::fail_summary(
                    "stages",
                    "registry",
                    ErrorCode::ConfigInvalidToml,
                    "stages registry could not be read",
                    "Inspect the stages registry file for malformed JSON.",
                )),
            }

            match list_requests(&approvals_path(config), None, None, now_unix) {
                Ok(requests) => {
                    let pending = requests
                        .iter()
                        .filter(|request| request.status == ApprovalStatus::Pending)
                        .count();
                    let expired = requests
                        .iter()
                        .filter(|request| request.status == ApprovalStatus::Expired)
                        .count();
                    let details = json!({
                        "pending": pending,
                        "expired": expired,
                        "total": requests.len(),
                    });
                    checks.push(
                        DoctorCheck::pass("approvals", "approvals", "approvals queue readable")
                            .with_details(details),
                    );
                }
                Err(_) => checks.push(DoctorCheck::fail_summary(
                    "approvals",
                    "approvals",
                    ErrorCode::ConfigInvalidToml,
                    "approvals queue could not be read",
                    "Inspect the approvals queue file for malformed JSON.",
                )),
            }

            match list_evidence(config, None, None) {
                Ok(items) => {
                    let twin = items
                        .iter()
                        .filter(|item| item.kind == EvidenceKind::Twin)
                        .count();
                    let shadow = items
                        .iter()
                        .filter(|item| item.kind == EvidenceKind::Shadow)
                        .count();
                    let composite = items
                        .iter()
                        .filter(|item| item.kind == EvidenceKind::Composite)
                        .count();
                    let details = json!({
                        "total": items.len(),
                        "twin": twin,
                        "shadow": shadow,
                        "composite": composite,
                    });
                    checks.push(
                        DoctorCheck::pass("evidence", "evidence", "evidence inventory readable")
                            .with_details(details),
                    );
                }
                Err(_) => checks.push(DoctorCheck::fail_summary(
                    "evidence",
                    "evidence",
                    ErrorCode::ConfigInvalidToml,
                    "evidence inventory could not be read",
                    "Inspect the evidence directory for malformed entries.",
                )),
            }

            match read_events(&events_path(config), None, None, None, None) {
                Ok(events) => {
                    checks.push(
                        DoctorCheck::pass("events", "events", "event stream readable")
                            .with_details(json!({"count": events.len()})),
                    );
                }
                Err(_) => checks.push(DoctorCheck::fail_summary(
                    "events",
                    "events",
                    ErrorCode::ConfigInvalidToml,
                    "event stream could not be read",
                    "Inspect the events log for malformed lines.",
                )),
            }

            let pending_dir = config.evidence_root().join("pending-cleanup");
            let pending = std::fs::read_dir(&pending_dir)
                .map(|entries| {
                    entries
                        .filter_map(|entry| entry.ok())
                        .filter(|entry| entry.path().is_file())
                        .count()
                })
                .unwrap_or(0);
            if pending > 0 {
                checks.push(
                    DoctorCheck::fail(
                        "evidence.cleanup",
                        "evidence",
                        ErrorCode::CleanupIncomplete,
                        format!("{pending} pending cleanup marker(s) present"),
                        Remediation::for_code(
                            ErrorCode::CleanupIncomplete,
                            "Run `stage recover` and verify residual state before starting new work.",
                        )
                        .step(RemediationStep::stage_command(
                            "recover",
                            &["stage", "recover"],
                        )),
                    )
                    .with_details(json!({"pending_cleanup_markers": pending})),
                );
            } else {
                checks.push(
                    DoctorCheck::pass("evidence.cleanup", "evidence", "no pending cleanup markers")
                        .with_details(json!({"pending_cleanup_markers": 0})),
                );
            }

            let socket_present = stage_platform::config::socket_path(config).exists();
            if socket_present {
                checks.push(
                    DoctorCheck::pass("daemon.socket", "daemon", "daemon socket present")
                        .with_details(json!({"present": true})),
                );
            } else {
                checks.push(
                    DoctorCheck::warn_summary(
                        "daemon.socket",
                        "daemon",
                        Some(ErrorCode::DaemonUnavailable),
                        "daemon socket not present",
                        Some("Run `stage setup daemon` when daemon functionality is needed."),
                    )
                    .with_details(json!({"present": false})),
                );
            }
        }
        None => {
            for (id, category, message) in [
                (
                    "shadow",
                    "shadow",
                    "shadow safety not checked without host config",
                ),
                (
                    "lease",
                    "lease",
                    "lease state not checked without host config",
                ),
                (
                    "stages",
                    "registry",
                    "stages registry not checked without host config",
                ),
                (
                    "approvals",
                    "approvals",
                    "approvals queue not checked without host config",
                ),
                (
                    "evidence",
                    "evidence",
                    "evidence inventory not checked without host config",
                ),
                (
                    "events",
                    "events",
                    "event stream not checked without host config",
                ),
                (
                    "evidence.cleanup",
                    "evidence",
                    "evidence cleanup markers not checked without host config",
                ),
                (
                    "daemon.socket",
                    "daemon",
                    "daemon socket not checked without host config",
                ),
            ] {
                checks.push(DoctorCheck::not_checked(id, category, message));
            }
        }
    }

    let evidence_root = loaded_config
        .as_ref()
        .map(|cfg| cfg.evidence_root())
        .unwrap_or_else(|| stage_engine::roots::EngineRoots::from_env().evidence_root);
    let state_root = stage_engine::roots::EngineRoots::from_env().state_root;
    let now_unix = now().max(0) as u64;
    // Lockfile consistency and provenance summary.
    match discover_manifest(None).and_then(stage_project::load_discovered) {
        Ok(loaded) => match stage_project::build_plan(&loaded, &PlanOptions::default()) {
            Ok(outcome) => match outcome.plan.lock.status {
                stage_core::stagefile::LockStatus::Current => checks.push(
                    DoctorCheck::pass(
                        "lockfile",
                        "lockfile",
                        "Stagefile.lock matches the manifest, files and plan hash",
                    )
                    .with_details(json!({
                        "status": "current",
                        "plan_hash": outcome.plan.plan_hash,
                        "lockfile_sha256": outcome.plan.lock.sha256,
                    })),
                ),
                stage_core::stagefile::LockStatus::Missing => {
                    checks.push(DoctorCheck::warn_summary(
                        "lockfile",
                        "lockfile",
                        Some(ErrorCode::ConfigLockMissing),
                        "Stagefile.lock is missing; plan has not been pinned",
                        Some("Run `stage lock` to pin manifest/file hashes and plan_hash."),
                    ))
                }
                stage_core::stagefile::LockStatus::Stale => checks.push(DoctorCheck::fail_summary(
                    "lockfile",
                    "lockfile",
                    ErrorCode::ConfigPlanStale,
                    "Stagefile.lock is stale relative to the Stagefile or inputs",
                    "Re-plan and run `stage lock` before running tests.",
                )),
            },
            Err(error) => checks.push(DoctorCheck::warn(
                "lockfile",
                "lockfile",
                Some(
                    error
                        .errors
                        .first()
                        .map(|item| item.code)
                        .unwrap_or(ErrorCode::ConfigStagefileInvalid),
                ),
                "plan could not be built for lockfile verification",
                None,
            )),
        },
        Err(_) => checks.push(DoctorCheck::not_checked(
            "lockfile",
            "lockfile",
            "lockfile/provenance consistency not checked without a valid manifest",
        )),
    }
    match stage_core::evidence_v2::list_bundles(&evidence_root) {
        Ok(bundles) => {
            let unverified = bundles.iter().filter(|item| !item.verified).count();
            if unverified == 0 {
                checks.push(
                    DoctorCheck::pass(
                        "evidence.integrity",
                        "evidence",
                        format!(
                            "{} sealed evidence bundle(s) passed integrity verification",
                            bundles.len()
                        ),
                    )
                    .with_details(json!({"bundles": bundles.len()})),
                );
            } else {
                checks.push(DoctorCheck::fail_summary(
                    "evidence.integrity",
                    "evidence",
                    ErrorCode::HarnessEvidenceIntegrityFailed,
                    format!("{unverified} evidence bundle(s) failed verification"),
                    "Restore corrupted evidence from a trusted copy; do not treat invalid bundles as trusted.",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fn collect_lax(path: &Path, lax: &mut Vec<String>) {
                    let Ok(meta) = std::fs::symlink_metadata(path) else {
                        return;
                    };
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        lax.push(format!(
                            "{} mode={mode:o}",
                            path.file_name()
                                .map(|name| name.to_string_lossy())
                                .unwrap_or_default()
                        ));
                    }
                    if meta.is_dir() {
                        if let Ok(entries) = std::fs::read_dir(path) {
                            for entry in entries.flatten() {
                                collect_lax(&entry.path(), lax);
                            }
                        }
                    }
                }
                let mut lax = Vec::new();
                for summary in &bundles {
                    collect_lax(&summary.path, &mut lax);
                }
                if lax.is_empty() {
                    checks.push(DoctorCheck::pass(
                        "evidence.permissions",
                        "evidence",
                        "evidence root and sealed bundles are private where present",
                    ));
                } else {
                    checks.push(DoctorCheck::fail_summary(
                        "evidence.permissions",
                        "evidence",
                        ErrorCode::HarnessEvidenceIntegrityFailed,
                        format!("evidence permissions are too broad: {}", lax.join(", ")),
                        "Set evidence directories to 0700 and files to 0600.",
                    ));
                }
            }
            #[cfg(not(unix))]
            {
                checks.push(DoctorCheck::pass(
                    "evidence.permissions",
                    "evidence",
                    "evidence permissions checked on POSIX hosts",
                ));
            }
        }
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "evidence.integrity",
            "evidence",
            error.code,
            error.message,
            "Inspect the evidence root for malformed entries.",
        )),
    }
    match stage_platform::disk::free_bytes(&evidence_root) {
        Some(free) if free < 100 * 1024 * 1024 => checks.push(
            DoctorCheck::fail_summary(
                "evidence.free_space",
                "evidence",
                ErrorCode::HostDiskPressure,
                "critical free disk space below evidence root (<100 MiB)",
                "Free disk space before running tests or archiving evidence.",
            )
            .with_details(json!({"free_space_bucket": "critical", "threshold_mib": 100})),
        ),
        Some(free) if free < 1024 * 1024 * 1024 => checks.push(
            DoctorCheck::warn(
                "evidence.free_space",
                "evidence",
                Some(ErrorCode::HostDiskPressure),
                "low free disk space below evidence root (<1 GiB)",
                None,
            )
            .with_details(json!({"free_space_bucket": "low", "threshold_mib": 1024})),
        ),
        Some(_) => checks.push(
            DoctorCheck::pass(
                "evidence.free_space",
                "evidence",
                "sufficient free disk space below evidence root (>=1 GiB)",
            )
            .with_details(json!({"free_space_bucket": "ok", "threshold_mib": 1024})),
        ),
        None => checks.push(DoctorCheck::not_checked(
            "evidence.free_space",
            "evidence",
            "filesystem free-space probe unavailable",
        )),
    }
    let staging = stage_core::evidence_ops::stale_staging_dirs(
        &evidence_root,
        now_unix,
        stage_core::evidence_ops::RETENTION_STAGING_GRACE_SECS,
    );
    let stale_staging = staging
        .iter()
        .filter(|item| item.get("stale").and_then(Value::as_bool) == Some(true))
        .count();
    if stale_staging > 0 {
        checks.push(
            DoctorCheck::fail_summary(
                "evidence.staging",
                "evidence",
                ErrorCode::DaemonStateStale,
                format!("{stale_staging} stale staging run(s) require crash recovery"),
                "Start or restart staged (or run `stage test`) so stale staging is recovered as incomplete evidence.",
            )
            .with_details(json!({"staging": staging})),
        );
    } else {
        checks.push(
            DoctorCheck::pass(
                "evidence.staging",
                "evidence",
                if staging.is_empty() {
                    "no staging entries present"
                } else {
                    "staging entries are fresh and owned"
                },
            )
            .with_details(json!({"staging": staging})),
        );
    }
    match stage_platform::events_v2::EventLog::new(evidence_root.clone())
        .validate_all()
        .and_then(|()| {
            stage_platform::events_v2::EventLog::new(evidence_root.clone()).read_after(
                None,
                &stage_platform::events_v2::EventFilter::default(),
                Some(1),
                200,
            )
        }) {
        Ok(page) => checks.push(
            DoctorCheck::pass(
                "events.retention",
                "events",
                format!(
                    "event seq monotonic through {}; retained_from_seq={}",
                    page.next_seq, page.retained_from_seq,
                ),
            )
            .with_details(json!({
                "next_seq": page.next_seq,
                "retained_from_seq": page.retained_from_seq,
            })),
        ),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "events.retention",
            "events",
            error.code,
            error.message,
            "Inspect the events log and state file for corruption.",
        )),
    }
    let daemon_log_path = state_root.join("logs").join("daemon.ndjson");
    let daemon_logs = stage_core::evidence_ops::read_ndjson_tail(&daemon_log_path, 50);
    match daemon_logs {
        Ok(lines) if daemon_log_path.exists() => checks.push(
            DoctorCheck::pass(
                "daemon.logs",
                "daemon",
                format!("daemon log readable ({} recent line(s))", lines.len()),
            )
            .with_details(json!({"path": "logs/daemon.ndjson", "lines": lines.len()})),
        ),
        Ok(_) => checks.push(DoctorCheck::not_checked(
            "daemon.logs",
            "daemon",
            "no daemon log file present yet",
        )),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "daemon.logs",
            "daemon",
            error.code,
            error.message,
            "Inspect the daemon log permissions.",
        )),
    }
    let health_path = state_root.join("health.json");
    match std::fs::read_to_string(&health_path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
    {
        Some(value) => {
            let status = value
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if status == "ok" {
                checks.push(
                    DoctorCheck::pass("daemon.health", "daemon", "daemon health snapshot is ok")
                        .with_details(json!({"status": status, "last_event_seq": value.get("last_event_seq")})),
                );
            } else if status == "degraded" {
                checks.push(
                    DoctorCheck::warn(
                        "daemon.health",
                        "daemon",
                        Some(ErrorCode::DaemonRecoveryRequired),
                        "daemon health snapshot is degraded",
                        None,
                    )
                    .with_details(json!({"status": status})),
                );
            } else {
                checks.push(
                    DoctorCheck::fail_summary(
                        "daemon.health",
                        "daemon",
                        ErrorCode::DaemonRecoveryRequired,
                        format!("daemon health snapshot is {status}"),
                        "Run `stage doctor --json` and inspect the daemon health checks.",
                    )
                    .with_details(json!({"status": status})),
                );
            }
        }
        None => checks.push(DoctorCheck::not_checked(
            "daemon.health",
            "daemon",
            "no daemon health snapshot present",
        )),
    }
    checks.push(
        DoctorCheck::pass(
            "mode.capabilities",
            "mode",
            "mode capability catalog evaluated from observed host facts",
        )
        .with_details(json!({
            "catalog_version": mode_contract::CAPABILITY_CATALOG_VERSION,
            "modes": modes_report.modes.iter().map(|entry| json!({
                "mode": entry.id.as_str(),
                "status": entry.status.as_str(),
                "available": entry.available,
            })).collect::<Vec<_>>(),
        })),
    );
    let probe_facts_sip = probe_facts.sip_posture.value().copied();
    if offline {
        checks.push(DoctorCheck::not_checked(
            "sip.posture",
            "mode",
            "offline: SIP posture probe not run",
        ));
    } else if let Some(posture) = probe_facts_sip {
        checks.push(
            DoctorCheck::pass(
                "sip.posture",
                "mode",
                format!("observed SIP posture: {}", posture.as_str()),
            )
            .with_details(json!({"posture": posture.as_str()})),
        );
    } else {
        checks.push(DoctorCheck::not_checked(
            "sip.posture",
            "mode",
            "SIP posture probe unavailable on this host",
        ));
    }
    if parsed_mode == Some(ModeId::Bare) {
        if offline || probe_facts_sip.is_none() {
            checks.push(DoctorCheck::not_checked(
                "bare.sip_posture",
                "mode",
                "Bare SIP posture validation requires live macOS host facts",
            ));
        } else if probe_facts_sip == Some(SipPosture::CustomWithoutFs) {
            checks.push(DoctorCheck::pass(
                "bare.sip_posture",
                "mode",
                "Bare SIP posture is custom_without_fs",
            ));
        } else {
            checks.push(
                DoctorCheck::fail(
                    "bare.sip_posture",
                    "mode",
                    ErrorCode::CapabilitySipPostureMismatch,
                    "Bare requires SIP with filesystem protections disabled",
                    Remediation::for_code(
                        ErrorCode::CapabilitySipPostureMismatch,
                        stage_core::sip::SIP_RECOVERY_INSTRUCTION,
                    )
                    .do_not("change SIP through Stage automatically"),
                )
                .with_details(json!({"observed": probe_facts_sip})),
            );
        }
        checks.push(DoctorCheck::not_checked(
            "bare.login_quorum",
            "mode",
            "protected login-quorum profile validation requires the macOS login session",
        ));
    } else {
        checks.push(DoctorCheck::not_checked(
            "bare.sip_posture",
            "mode",
            "Bare not selected; SIP posture check not run",
        ));
        checks.push(DoctorCheck::not_checked(
            "bare.login_quorum",
            "mode",
            "protected login-quorum profile validation requires the macOS login session",
        ));
    }
    for (id, category, message) in [
        (
            "guard.restore",
            "security",
            "restore-guard state probe requires the macOS Stage guard",
        ),
        (
            "display.probe",
            "display",
            "display/panel probe requires the macOS host display",
        ),
        (
            "identity.signing",
            "identity",
            "local self-signed signing identity probe requires macOS keychain access",
        ),
        (
            "tcc.grants",
            "tcc",
            "TCC grant state probe requires the macOS stage session",
        ),
        (
            "helper.install",
            "helper",
            "stage-helper install/signature probe requires the macOS helper boundary",
        ),
    ] {
        checks.push(DoctorCheck::not_checked(id, category, message));
    }
    let failed_runs = stage_core::evidence_ops::latest_failed_runs(&evidence_root, 10);
    if failed_runs.is_empty() {
        checks.push(DoctorCheck::pass(
            "runs.recent_failed",
            "runs",
            "no recent failed/error/incomplete runs",
        ));
    } else {
        checks.push(
            DoctorCheck::warn(
                "runs.recent_failed",
                "runs",
                Some(ErrorCode::TestAssertionFailed),
                format!(
                    "{} recent failed/error/incomplete run(s)",
                    failed_runs.len()
                ),
                None,
            )
            .with_details(json!({"runs": failed_runs})),
        );
    }
    let mut fixes = Vec::new();
    if fix {
        match stage_core::evidence_ops::safe_user_scope_fixes(&evidence_root, now_unix) {
            Ok(applied) => {
                fixes = applied.clone();
                checks.push(
                    DoctorCheck::pass(
                        "fix.apply",
                        "fix",
                        format!("{} safe user-scope repair(s) applied", applied.len()),
                    )
                    .with_details(json!({"fixes": applied})),
                );
            }
            Err(error) => checks.push(DoctorCheck::fail_summary(
                "fix.apply",
                "fix",
                error.code,
                error.message,
                "Inspect evidence root permissions and retry `stage doctor --fix`.",
            )),
        }
    }
    let report = DoctorReport::new(offline, parsed_mode, checks);
    let errors = report.failing_errors(0);
    let warnings = report.warning_errors(0);
    let mut result = report.to_value();
    let report_for_bundle = result.clone();
    if let Some(object) = result.as_object_mut() {
        if !fixes.is_empty() {
            object.insert(String::from("fixes"), json!(fixes));
        }
        object.insert(String::from("deep"), json!(deep));
        if let Some(out) = bundle_out {
            let redactor = cli_redactor();
            let log_tail = stage_core::evidence_ops::read_ndjson_tail(&daemon_log_path, 50)
                .unwrap_or_default();
            let stable_timestamp =
                stage_core::evidence_ops::deterministic_evidence_timestamp(&evidence_root);
            let (entries, redacted_fields) = stage_core::evidence_ops::doctor_bundle_entries(
                &report_for_bundle,
                &redactor,
                stable_timestamp,
                log_tail,
            )
            .map_err(|error| anyhow!(error.message))?;
            let target = if out.to_string_lossy().ends_with('/') || out.is_dir() {
                out.join("doctor.stage-diag.tar.gz")
            } else {
                out.to_path_buf()
            };
            let bytes = stage_core::evidence_archive::write_diagnostic_archive(&target, entries)
                .map_err(|error| anyhow!(error.message))?;
            let pruned = stage_core::evidence_ops::prune_doctor_bundles(
                &evidence_root,
                stage_core::evidence_ops::RETENTION_DOCTOR_BUNDLES,
            )
            .map_err(|error| anyhow!(error.message))?;
            object.insert(
                String::from("bundle"),
                json!({
                    "path": target.to_string_lossy(),
                    "bytes": bytes,
                    "deterministic": true,
                    "redacted": true,
                    "redacted_fields": redacted_fields,
                    "rules_version": stage_core::redact::REDACTION_RULES_VERSION,
                    "excludes": ["visual-artifacts", "raw-logs", "secrets"],
                    "trimmed_doctor_bundles": pruned,
                }),
            );
        }
    }
    let ctx = deterministic_ctx("stage.doctor", parsed_mode.map(|mode| mode.to_string()));
    let envelope = if errors.is_empty() {
        ErrorEnvelope::success_with(
            ctx,
            result,
            CleanupReport::not_required(),
            PartialState::none(),
            warnings,
            EvidenceRef::default(),
        )
    } else {
        ErrorEnvelope::failure_with(
            ctx,
            errors,
            CleanupReport::not_required(),
            PartialState::none(),
            warnings,
            EvidenceRef::default(),
            Some(result),
        )
    };
    Ok(print_envelope(cli, &envelope, |value| {
        let lines: Vec<String> = value["checks"]
            .as_array()
            .map(|checks| {
                checks
                    .iter()
                    .map(|check| {
                        format!(
                            "{:<22} {:<9} {}",
                            check["id"].as_str().unwrap_or("?"),
                            check["status"].as_str().unwrap_or("?"),
                            check["message"].as_str().unwrap_or("")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        lines.join("\n")
    }))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn out(cli: &Cli, v: &Value, human: impl FnOnce() -> String) {
    if cli.json {
        println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
    } else {
        println!("{}", human());
    }
}

pub fn request(cfg: &Config, req: &Value, timeout: Duration) -> Result<Value> {
    let path = stage_platform::config::socket_path(cfg);
    let mut s = UnixStream::connect(&path).with_context(|| {
        format!(
            "daemon not reachable at {} (is `stage daemon` running?)",
            path.display()
        )
    })?;
    s.set_read_timeout(Some(timeout))?;
    s.write_all(format!("{req}\n").as_bytes())?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line)?;
    let v: Value = serde_json::from_str(line.trim()).context("daemon reply")?;
    if v["ok"] != json!(true) {
        bail!("daemon: {}", v["error"].as_str().unwrap_or("unknown error"));
    }
    Ok(v)
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn script_from(file: &Option<PathBuf>, script: &[String]) -> Result<String> {
    if let Some(f) = file {
        return expand_includes(f, 0);
    }
    if script.is_empty() {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        return Ok(s);
    }
    Ok(script.join(" ") + "\n")
}

/// A job file may pull shared setup in with `# stage-include: NAME` (resolved next to the file;
/// plain file names only, nesting up to 4 deep). The job still ships as one script.
fn expand_includes(f: &std::path::Path, depth: u32) -> Result<String> {
    let text = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
    let mut out = String::new();
    for line in text.lines() {
        if let Some(name) = line.trim().strip_prefix("# stage-include:") {
            let name = name.trim();
            if depth >= 4 || name.is_empty() || name.contains('/') || name.starts_with('.') {
                bail!("{}: bad stage-include `{name}`", f.display());
            }
            let inc = f.parent().unwrap_or(std::path::Path::new(".")).join(name);
            out.push_str(&format!("# --- begin {name}\n"));
            out.push_str(&expand_includes(&inc, depth + 1)?);
            out.push_str(&format!("# --- end {name}\n"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
fn wait_runner(cfg: &Config, secs: u64) -> Result<()> {
    let start = Instant::now();
    loop {
        match job::run(cfg, Mode::Readonly, "ping", "id -un\n", 20) {
            Ok(r) if r.rc == 0 && r.output.contains(&cfg.stage.account) => return Ok(()),
            _ if start.elapsed().as_secs() > secs => bail!("runner did not answer within {secs}s"),
            _ => std::thread::sleep(Duration::from_secs(3)),
        }
    }
}

/// Whether the stage's GUI session is locked (sleep/wake or idle locks it).
fn stage_locked(cfg: &Config) -> Result<bool> {
    let r = job::run(
        cfg,
        Mode::Readonly,
        "lockcheck",
        &format!("{}/sessioninfo\n", cfg.apps_dir()),
        30,
    )?;
    Ok(r.output.contains("\"CGSSessionScreenIsLocked\" : \"1\""))
}

/// Unlock the stage if it is locked; verified afterwards.
#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
fn ensure_unlocked(cfg: &Config) -> Result<bool> {
    if !stage_locked(cfg)? {
        return Ok(false);
    }
    for _ in 0..3 {
        request(cfg, &json!({"op":"unlock"}), Duration::from_secs(60))?;
        std::thread::sleep(Duration::from_secs(4));
        if !stage_locked(cfg)? {
            return Ok(true);
        }
    }
    bail!("stage is still locked after 3 unlock attempts")
}

/// Privacy prompts ("X would like to control this Mac") in the stage's foreground change which
/// app owns the menu bar and disturb focus-sensitive tests. Deny every queued one (they cascade
/// 29 pt apart; Deny sits at +413,+149 pt from the dialog's origin) and report how many.
#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
fn clear_prompts(cfg: &Config) -> Result<u32> {
    let mut denied = 0;
    for _ in 0..60 {
        let r = job::run(
            cfg,
            Mode::Readonly,
            "prompts",
            &format!(
                "{}/sessioninfo | grep universalAccessAuthWarn | head -1\n",
                cfg.apps_dir()
            ),
            30,
        )?;
        let Some(at) = r.output.split('@').nth(1) else {
            break;
        };
        let mut it = at
            .trim()
            .trim_end_matches('"')
            .trim_end_matches(',')
            .split(',')
            .map(|v| v.trim().trim_matches('"').parse::<i64>().unwrap_or(-1));
        let (Some(x), Some(y)) = (it.next(), it.next()) else {
            break;
        };
        if x < 0 || y < 0 {
            break;
        }
        request(
            cfg,
            &json!({"op":"click","x":(x + 413) * 2,"y":(y + 149) * 2}),
            Duration::from_secs(30),
        )?;
        std::thread::sleep(Duration::from_millis(1500));
        denied += 1;
    }
    restore_front(cfg)?;
    Ok(denied)
}

/// Persistent system alerts (Login Items & Extensions) stay on the stage's screen even under Do
/// Not Disturb; Notification Center then holds a full-screen layer-23 window whose banners cover
/// the top right and answer WindowServer hit tests there (SPEC fact 19).
fn notifications_onscreen(cfg: &Config) -> Result<bool> {
    let r = job::run(
        cfg,
        Mode::Readonly,
        "notifications",
        &format!(
            "{}/sessioninfo | grep -c 'Notification Center L23 '\n",
            cfg.apps_dir()
        ),
        30,
    )?;
    Ok(r.output.trim().parse::<u32>().unwrap_or(0) > 0)
}

/// When the stage session logged in (its loginwindow's start), as a Unix time.
fn stage_login_epoch(cfg: &Config) -> Result<Option<u64>> {
    let (_, out) = stage_core::mac::ssh(
        cfg,
        &format!(
            // Effective uid: the session's loginwindow has real uid 0 (`ps -U` would miss it).
            "ps -axo uid=,etime=,comm= | awk -v u={} '$1==u && $3 ~ /\\/loginwindow$/ {{print $2; exit}}'\n",
            cfg.stage.uid
        ),
    )?;
    let e = out.trim();
    if e.is_empty() {
        return Ok(None);
    }
    // [[dd-]hh:]mm:ss
    let (days, rest) = match e.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().unwrap_or(0), r),
        None => (0, e),
    };
    let parts: Vec<u64> = rest.split(':').filter_map(|p| p.parse().ok()).collect();
    let secs = match parts.as_slice() {
        [h, m, s] => h * 3600 + m * 60 + s,
        [m, s] => m * 60 + s,
        _ => return Ok(None),
    } + days * 86_400;
    Ok(Some((now().max(0) as u64).saturating_sub(secs)))
}

/// Dismiss the system alerts a stage login re-posts ("App Background Activity", "Extensions
/// Added": they persist even under Do Not Disturb; SPEC fact 19): hover the top alert and click its
/// close button, which sits at the same place for each next alert. Verified by the window list.
#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
fn clear_notifications(cfg: &Config) -> Result<u32> {
    let mut dismissed = 0;
    for _ in 0..25 {
        if !notifications_onscreen(cfg)? {
            break;
        }
        request(
            cfg,
            &json!({"op":"move","x":3200,"y":170}),
            Duration::from_secs(30),
        )?;
        std::thread::sleep(Duration::from_millis(700));
        request(
            cfg,
            &json!({"op":"click","x":2888,"y":96}),
            Duration::from_secs(30),
        )?;
        std::thread::sleep(Duration::from_millis(1200));
        dismissed += 1;
    }
    // Park the pointer away from the notch and the alerts.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "parking the pointer after the alerts were dismissed is best-effort cleanup; failing it would hide the dismissal count"
    )]
    let _ = request(
        cfg,
        &json!({"op":"move","x":1800,"y":1500}),
        Duration::from_secs(30),
    );
    Ok(dismissed)
}

/// A denied or timed-out prompt can leave its windowless server app (AccessibilityUIServer,
/// UserNotificationCenter) as the stage's front app, a false baseline for focus checks. Hand the
/// front back to Finder through LaunchServices (`open -a`; AppleScript would raise an Automation
/// prompt of its own).
fn restore_front(cfg: &Config) -> Result<()> {
    let r = job::run(
        cfg,
        Mode::Apply,
        "front",
        concat!(
            // JXA's ObjC bridge reads NSWorkspace in-process: no Apple events, so no prompt.
            "f=$(osascript -l JavaScript -e 'ObjC.import(\"AppKit\"); ",
            "$.NSWorkspace.sharedWorkspace.frontmostApplication.bundleIdentifier.js' 2>/dev/null)\n",
            "case \"$f\" in *AccessibilityUIServer*|*UserNotificationCenter*|*SecurityAgent*|*CoreServicesUIAgent*)\n",
            "  open -a Finder && echo \"front-restored from $f\";;\nesac\n",
        ),
        30,
    )?;
    if r.output.contains("front-restored") {
        eprintln!("stage: {}", r.output.trim());
    }
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
fn cmd_up(cfg: &Config) -> Result<Value> {
    let tag = stage_core::stamp();
    let state_before = machine_state(cfg)?;
    let before = mac::snap(cfg, &format!("up-{tag}-a"))?;
    if !mac::watch_alive(cfg)? {
        mac::watch_start(cfg, 7 * 86400)?;
    }
    let had_session = mac::stage_session(cfg)?;
    if !had_session {
        mac::event(cfg, "stage-login")?;
    }
    request(cfg, &json!({"op":"connect"}), Duration::from_secs(60))?;
    wait_runner(cfg, 120)?;
    let unlocked = ensure_unlocked(cfg)?;
    // A login pushes the stage's own input settings into the machine-wide HID driver, which
    // changes the console user's trackpad (tap to click, three-finger drag). Mirror theirs and
    // re-apply, every time (they may have changed their settings since the last up).
    let input = mirror_input(cfg).unwrap_or_else(|e| json!({"error": format!("{e:#}")}));
    let notifications = clear_notifications(cfg).unwrap_or(0);
    std::thread::sleep(Duration::from_secs(if had_session { 1 } else { 20 }));
    let after = mac::snap(cfg, &format!("up-{tag}-b"))?;
    let diff = mac::diff(cfg, &format!("up-{tag}-a"), &format!("up-{tag}-b"))?;
    let st = request(cfg, &json!({"op":"status"}), Duration::from_secs(10))?;
    let state_after = machine_state(cfg)?;
    let changes = machine_state_changes(&state_before, &state_after);
    report_machine_state("stage up", &changes);
    Ok(
        json!({"logged_in_now": !had_session, "unlocked": unlocked, "input_settings": input, "notifications_dismissed": notifications, "machine_state_changes": changes, "machine_state": state_after, "before": before, "after": after, "console_diff": diff, "viewer": st}),
    )
}

/// Machine-wide state a stage login, logout or job could change for the console user, read
/// read-only from the console side (SPEC fact 23). Keys whose value differs before/after an
/// operation are reported as `machine_state_changes`. Brightness is recorded, not compared
/// (auto-brightness follows ambient light); Night Shift/True Tone are not readable without a
/// private API and are not monitored.
fn machine_state(cfg: &Config) -> Result<std::collections::BTreeMap<String, String>> {
    let script = format!(
        "set +e\n\
         echo \"volume=$(osascript -e 'get volume settings' 2>/dev/null)\"\n\
         echo \"audio_out=$(system_profiler SPAudioDataType 2>/dev/null | awk '/^        [^ ].*:$/ {{d=$0}} /Default Output Device: Yes/ {{gsub(/^ +|:$/,\"\",d); print d}}')\"\n\
         echo \"audio_in=$(system_profiler SPAudioDataType 2>/dev/null | awk '/^        [^ ].*:$/ {{d=$0}} /Default Input Device: Yes/ {{gsub(/^ +|:$/,\"\",d); print d}}')\"\n\
         echo \"key_mapping=$(hidutil property --get UserKeyMapping 2>/dev/null | awk 'NR>1 {{print $3}}' | sort -u | tr '\\n' ' ')\"\n\
         echo \"trackpad_driver=$(ioreg -l -w0 2>/dev/null | grep -v ApplePreferencesDefaultPreferences | grep -oE '\"(Clicking|TrackpadThreeFingerDrag|TrackpadRightClick|Dragging|DragLock|TrackpadScroll|TrackpadMomentumScroll)\"=[A-Za-z0-9]+' | sort -u | tr '\\n' ' ')\"\n\
         echo \"keyboard_backlight=$(ioreg -l -w0 2>/dev/null | grep -oE '\"KeyboardBacklight\" = [A-Za-z]+' | sort -u | tr '\\n' ' ')\"\n\
         echo \"stage_display_assertions=$(pmset -g assertions | sed -nE 's/.*pid ([0-9]+)\\(([^)]*)\\).*(PreventUserIdleDisplaySleep|PreventDisplaySleep|NoDisplaySleep).*/\\1 \\2 \\3/p' | while read p n a; do [ \"$(ps -o uid= -p $p 2>/dev/null | tr -d ' ')\" = {uid} ] && echo \"$n:$a\"; done | tr '\\n' ' ')\"\n\
         echo \"~brightness_millinits=$(ioreg -r -c AppleARMBacklight -w0 2>/dev/null | grep -oE '\"BrightnessMilliNits\"=\\{{[^}}]*\\}}' | grep -oE '\"value\"=[0-9]+' | head -1)\"\n",
        uid = cfg.stage.uid
    );
    let (_, out) = stage_core::mac::ssh(cfg, &script)?;
    Ok(out
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect())
}

/// Keys that changed between two machine-state snapshots (keys starting with `~` are recorded
/// only).
fn machine_state_changes(
    before: &std::collections::BTreeMap<String, String>,
    after: &std::collections::BTreeMap<String, String>,
) -> Vec<Value> {
    before
        .iter()
        .filter(|(k, _)| !k.starts_with('~'))
        .filter_map(|(k, b)| {
            let a = after.get(k).cloned().unwrap_or_default();
            (a != *b).then(|| json!({"key": k, "before": b, "after": a}))
        })
        .collect()
}

fn report_machine_state(op: &str, changes: &[Value]) {
    for c in changes {
        eprintln!(
            "stage: WARNING {op} changed machine-wide state {}: {} -> {}",
            c["key"].as_str().unwrap_or("?"),
            c["before"].as_str().unwrap_or(""),
            c["after"].as_str().unwrap_or("")
        );
    }
}

/// Input preference domains copied whole, and global keys copied one by one.
const INPUT_DOMAINS: &[&str] = &[
    "com.apple.AppleMultitouchTrackpad",
    "com.apple.driver.AppleBluetoothMultitouch.trackpad",
    "com.apple.AppleMultitouchMouse",
    "com.apple.driver.AppleBluetoothMultitouch.mouse",
];
const INPUT_GLOBAL_KEYS: &[&str] = &[
    "com.apple.mouse.tapBehavior",
    "com.apple.trackpad.scaling",
    "com.apple.trackpad.forceClick",
    "com.apple.swipescrolldirection",
    "com.apple.mouse.scaling",
    "com.apple.mouse.doubleClickThreshold",
    "com.apple.keyboard.fnState",
    "KeyRepeat",
    "InitialKeyRepeat",
];

/// Read the console user's input settings (over ssh, read-only), write the same into the stage
/// account, and re-apply them from inside the stage session with activateSettings, so the shared
/// HID driver ends up with the console user's values again.
fn mirror_input(cfg: &Config) -> Result<Value> {
    // Console side: one line per item. D <domain> <hex plist> | G <scope> <key> <type> <value> | U ...
    let mut read = String::from("set -u\n");
    for d in INPUT_DOMAINS {
        read.push_str(&format!(
            "if defaults read {d} >/dev/null 2>&1; then printf 'D {d} %s\\n' \"$(defaults export {d} - | xxd -p | tr -d '\\n')\"; else echo 'U {d}'; fi\n"
        ));
    }
    for (scope, flag) in [("g", ""), ("h", "-currentHost ")] {
        for k in INPUT_GLOBAL_KEYS {
            read.push_str(&format!(
                "t=$(defaults {flag}read-type -g {k} 2>/dev/null | awk '{{print $NF}}'); if [ -n \"$t\" ]; then printf 'G {scope} {k} %s %s\\n' \"$t\" \"$(defaults {flag}read -g {k})\"; else echo 'N {scope} {k}'; fi\n"
            ));
        }
    }
    let (_, out) = stage_core::mac::ssh(cfg, &read)?;
    let mut job = String::from("set -u\n");
    let (mut domains, mut keys) = (0, 0);
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["D", d, hex]
                if INPUT_DOMAINS.contains(d) && hex.chars().all(|c| c.is_ascii_hexdigit()) =>
            {
                job.push_str(&format!("echo {hex} | xxd -r -p | defaults import {d} -\n"));
                domains += 1;
            }
            ["U", d] if INPUT_DOMAINS.contains(d) => {
                job.push_str(&format!("defaults delete {d} 2>/dev/null\n"))
            }
            ["G", scope, k, t, v] if INPUT_GLOBAL_KEYS.contains(k) => {
                let flag = if *scope == "h" { "-currentHost " } else { "" };
                let ty = match *t {
                    "integer" => "-int",
                    "float" => "-float",
                    "boolean" => "-bool",
                    _ => continue,
                };
                let v = if ty == "-bool" {
                    if *v == "1" {
                        "true"
                    } else {
                        "false"
                    }
                } else {
                    v
                };
                if !v
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    continue;
                }
                job.push_str(&format!("defaults {flag}write -g {k} {ty} {v}\n"));
                keys += 1;
            }
            ["N", scope, k] if INPUT_GLOBAL_KEYS.contains(k) => {
                let flag = if *scope == "h" { "-currentHost " } else { "" };
                job.push_str(&format!("defaults {flag}delete -g {k} 2>/dev/null\n"));
            }
            _ => {}
        }
    }
    job.push_str("/System/Library/PrivateFrameworks/SystemAdministration.framework/Resources/activateSettings -u >/dev/null 2>&1; echo \"activate rc=$?\"\n");
    job.push_str("defaults read com.apple.AppleMultitouchTrackpad Clicking 2>/dev/null | sed 's/^/stage Clicking=/'\n");
    job.push_str("defaults read com.apple.AppleMultitouchTrackpad TrackpadThreeFingerDrag 2>/dev/null | sed 's/^/stage TrackpadThreeFingerDrag=/'\n");
    let r = job::run(cfg, Mode::Apply, "mirror-input", &job, 60)?;
    // Verify on the driver itself: its active values (not the factory defaults dictionary) must
    // equal the console user's preferences.
    let check = "set -u\n\
        want_tap=$(defaults read com.apple.AppleMultitouchTrackpad Clicking 2>/dev/null || echo 0)\n\
        want_drag=$(defaults read com.apple.AppleMultitouchTrackpad TrackpadThreeFingerDrag 2>/dev/null || echo 0)\n\
        act=$(ioreg -l -w0 2>/dev/null | grep -v ApplePreferencesDefaultPreferences | grep -oE '\"(Clicking|TrackpadThreeFingerDrag)\"=[A-Za-z0-9]+' | sort -u | tr '\\n' ' ')\n\
        echo \"want Clicking=$want_tap TrackpadThreeFingerDrag=$want_drag; driver $act\"\n";
    let (_, verify) = stage_core::mac::ssh(cfg, check)?;
    let verify = verify.trim().to_string();
    let want = |k: &str| verify.contains(&format!("{k}=1"));
    let has = |k: &str, v: &str| verify.contains(&format!("\"{k}\"={v}"));
    let matches = ["Clicking", "TrackpadThreeFingerDrag"].iter().all(|k| {
        let (yes, no) = (has(k, "Yes") || has(k, "1"), has(k, "No") || has(k, "0"));
        if want(k) {
            yes && !no
        } else {
            no && !yes
        }
    });
    if !matches {
        eprintln!("stage: WARNING the trackpad driver does not match the console user's settings: {verify}");
    }
    Ok(
        json!({"domains": domains, "global_keys": keys, "stage": r.output.trim(), "driver_matches_console": matches, "driver": verify}),
    )
}

/// Stage jobs still running (the runner's per-job shells), by pid. Read from the console side
/// with ps, so it works whatever state the stage session is in.
pub fn running_jobs(cfg: &Config) -> Result<Vec<String>> {
    let (_, out) = stage_core::mac::ssh(
        cfg,
        &format!(
            "ps -U {} -o pid=,command= | awk '$2==\"/bin/sh\" && $3 ~ /glance-lab\\/results\\/.*\\.sh$/ {{print $1\" \"$3}}'\n",
            cfg.stage.uid
        ),
    )?;
    Ok(out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

#[expect(
    clippy::disallowed_methods,
    reason = "production wait and retry polling backoff"
)]
fn cmd_down(cfg: &Config, force: bool) -> Result<Value> {
    if !force {
        let jobs = running_jobs(cfg)?;
        if !jobs.is_empty() {
            bail!(
                "refusing to log the stage out: {} job(s) still running ({}); wait, or --force",
                jobs.len(),
                jobs.join(", ")
            );
        }
    }
    let tag = stage_core::stamp();
    let state_before = machine_state(cfg)?;
    let before = mac::snap(cfg, &format!("down-{tag}-a"))?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort viewer disconnect before logout; logout must proceed even if the daemon is not running"
    )]
    let _ = request(cfg, &json!({"op":"disconnect"}), Duration::from_secs(20));
    if mac::stage_session(cfg)? {
        mac::event(cfg, "stage-logout")?;
        let script = "( sleep 2; osascript -e 'tell application \"loginwindow\" to «event aevtrlgo»' ) >/dev/null 2>&1 &\necho logout-scheduled\n";
        job::run(cfg, Mode::Apply, "logout", script, 30)?;
        let t = Instant::now();
        while mac::stage_session(cfg)? {
            if t.elapsed().as_secs() > 90 {
                bail!("stage session still present 90 s after logout");
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    }
    std::thread::sleep(Duration::from_secs(5));
    let after = mac::snap(cfg, &format!("down-{tag}-b"))?;
    let diff = mac::diff(cfg, &format!("down-{tag}-a"), &format!("down-{tag}-b"))?;
    let changes = machine_state_changes(&state_before, &machine_state(cfg)?);
    report_machine_state("stage down", &changes);
    Ok(
        json!({"before": before, "after": after, "console_diff": diff, "machine_state_changes": changes}),
    )
}

fn footprint(cfg: &Config) -> Result<Value> {
    let s = format!(
        "P=$(ps -axo uid=,pid= | awk '$1=={}{{print $2}}' | tr '\\n' ' ')\nfootprint --noCategories $P 2>/dev/null | awk '/Summary Footprint/{{print $3, $4}}'\n",
        cfg.stage.uid
    );
    let r = job::run(cfg, Mode::Readonly, "footprint", &s, 120)?;
    Ok(json!(r.output.trim()))
}

fn command_operation(cmd: &Cmd) -> &'static str {
    match cmd {
        Cmd::Modes { .. } => "stage.modes",
        Cmd::Plan { .. } => "stage.plan",
        Cmd::Validate { .. } => "stage.validate",
        Cmd::Lock { .. } => "stage.lock",
        Cmd::Test { .. } => "stage.test",
        Cmd::Doctor { .. } => "stage.doctor",
        _ => "stage",
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let json_requested = args.iter().any(|arg| arg == "--json");
    let ndjson_requested = args.iter().any(|arg| arg == "--ndjson");
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error) => {
            use clap::error::ErrorKind;
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                if let Err(print_error) = error.print() {
                    eprintln!("failed to print CLI output: {print_error}");
                    std::process::exit(1);
                }
                std::process::exit(if error.use_stderr() { 2 } else { 0 });
            }
            let message = error.to_string();
            let stage_error =
                StageError::new(ErrorCode::ConfigUsageInvalid, Phase::Parse, message).with_id("e1");
            let envelope = ErrorEnvelope::failure(
                RunContext::deterministic("stage.cli"),
                vec![stage_error],
                CleanupReport::not_required(),
                PartialState::none(),
            );
            let code = emit_envelope(json_requested, ndjson_requested, &envelope, |_| {
                String::new()
            });
            std::process::exit(code);
        }
    };
    let code = match real_main(&cli) {
        Ok(code) => code,
        Err(error) => {
            let (errors, result) =
                if let Some(stagefile_error) = error.downcast_ref::<StagefileError>() {
                    (
                        stagefile_error.errors.clone(),
                        stagefile_error.result.clone(),
                    )
                } else if let Some(legacy_error) = error.downcast_ref::<stage_core::Error>() {
                    (vec![from_legacy_error(legacy_error)], None)
                } else {
                    let message = format!("{error:#}");
                    let stage_error = if message.contains("capture-broken") {
                        StageError::new(ErrorCode::ViewerCaptureBroken, Phase::Viewer, message)
                    } else if message.contains("not_up") || message.contains("not up") {
                        StageError::new(ErrorCode::SessionNotUp, Phase::Preflight, message)
                    } else if message.contains("daemon not reachable") {
                        StageError::new(ErrorCode::DaemonUnavailable, Phase::Preflight, message)
                    } else {
                        StageError::new(ErrorCode::HarnessInternalError, Phase::Report, message)
                    };
                    (vec![stage_error], None)
                };
            let envelope = ErrorEnvelope::failure_with(
                RunContext::deterministic(command_operation(&cli.cmd)),
                errors,
                CleanupReport::not_required(),
                PartialState::none(),
                Vec::new(),
                EvidenceRef::default(),
                result,
            );
            emit_envelope(cli.json, cli.ndjson, &envelope, |_| String::new())
        }
    };
    std::process::exit(code);
}

fn daemon_envelope_exit(value: &Value) -> i32 {
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        return 0;
    }
    let Some(errors) = value.get("errors").and_then(Value::as_array) else {
        return 5;
    };
    let classes: Vec<&str> = errors
        .iter()
        .filter_map(|error| error.get("class").and_then(Value::as_str))
        .collect();
    if classes.contains(&"cleanup_failure") {
        return 70;
    }
    let Some(primary) = errors.first() else {
        return 5;
    };
    if let Some(code) = primary.get("code").and_then(Value::as_str) {
        if let Some(entry) = stage_core::error::lookup_code(code) {
            if entry.exit != 0 {
                return i32::from(entry.exit);
            }
        }
    }
    primary
        .get("class")
        .and_then(Value::as_str)
        .and_then(stage_core::error::ErrorClass::from_name)
        .map(|class| i32::from(class.default_exit_code()))
        .unwrap_or(5)
}

fn print_daemon_response(cli: &Cli, value: Value, human: impl FnOnce(&Value) -> String) -> i32 {
    let redactor = cli_redactor();
    let value = redact_envelope_value(&redactor, value);
    let exit = daemon_envelope_exit(&value);
    if cli.ndjson {
        let mut line = value;
        if let Value::Object(ref mut object) = line {
            object.insert(String::from("type"), Value::String(String::from("result")));
        }
        println!("{}", serde_json::to_string(&line).unwrap_or_default());
        return exit;
    }
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
        return exit;
    }
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        let result = value.get("result").cloned().unwrap_or(Value::Null);
        println!("{}", human(&result));
    } else if let Some(primary) = value
        .get("errors")
        .and_then(Value::as_array)
        .and_then(|errors| errors.first())
    {
        eprintln!(
            "stage: [{}] {}",
            primary.get("code").and_then(Value::as_str).unwrap_or("-"),
            primary.get("message").and_then(Value::as_str).unwrap_or("")
        );
    }
    exit
}

fn split_csv(text: &str) -> Vec<Value> {
    text.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| Value::String(item.to_owned()))
        .collect()
}

fn attach_client_manifest_location(params: &mut serde_json::Map<String, Value>) {
    if let Ok(cwd) = std::env::current_dir() {
        params.insert(
            String::from("cwd"),
            json!(cwd.to_string_lossy().into_owned()),
        );
    }
    if let Some(file) = std::env::var_os("STAGE_FILE") {
        if !file.is_empty() {
            params.insert(
                String::from("file"),
                json!(PathBuf::from(file).to_string_lossy().into_owned()),
            );
        }
    }
}

fn try_daemon_command(cli: &Cli) -> Result<Option<i32>> {
    let Some(client) = client::DaemonClient::connect(cli.socket.as_deref(), cli.owner.as_deref())
    else {
        return Ok(None);
    };
    match &cli.cmd {
        Cmd::Modes { mode } => {
            let mut params = serde_json::Map::new();
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            let value = client.call("modes.list", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                let modes = result["modes"].as_array().cloned().unwrap_or_default();
                modes
                    .iter()
                    .map(|entry| {
                        format!(
                            "{}: available={}",
                            entry["id"].as_str().unwrap_or("?"),
                            entry["available"] == true
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })))
        }
        Cmd::Plan {
            file,
            mode,
            modes,
            all,
            profile,
            probe,
            frozen,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(file) = file {
                params.insert(
                    String::from("file"),
                    json!(file.to_string_lossy().into_owned()),
                );
            }
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            if let Some(modes) = modes {
                params.insert(String::from("modes"), Value::Array(split_csv(modes)));
            }
            if *all {
                params.insert(String::from("modes"), Value::Array(Vec::new()));
            }
            if let Some(profile) = profile {
                params.insert(String::from("profile"), json!(profile));
            }
            params.insert(String::from("probe"), json!(probe));
            params.insert(String::from("frozen"), json!(frozen));
            let value = client.call("plan.resolve", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!(
                    "plan {} hash={}",
                    result["name"].as_str().unwrap_or("-"),
                    result["plan_hash"].as_str().unwrap_or("-")
                )
            })))
        }
        Cmd::Doctor {
            offline,
            online,
            deep,
            mode,
            bundle,
            fix,
        } => {
            let mut params = serde_json::Map::new();
            params.insert(String::from("offline"), json!(*offline));
            params.insert(String::from("online"), json!(*online));
            params.insert(String::from("deep"), json!(*deep));
            params.insert(String::from("fix"), json!(*fix));
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            if let Some(path) = bundle {
                let resolved = if path.is_absolute() {
                    path.clone()
                } else {
                    std::env::current_dir()?.join(path)
                };
                params.insert(
                    String::from("bundle"),
                    json!(resolved.to_string_lossy().into_owned()),
                );
            }
            let value = client.call("doctor", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                result["checks"]
                    .as_array()
                    .map(|checks| {
                        checks
                            .iter()
                            .map(|check| {
                                format!(
                                    "{:<24} {:<10} {}",
                                    check["id"].as_str().unwrap_or("?"),
                                    check["status"].as_str().unwrap_or("?"),
                                    check["message"].as_str().unwrap_or("")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_else(|| {
                        format!("doctor: {}", result["kind"].as_str().unwrap_or("reported"))
                    })
            })))
        }
        Cmd::Test {
            file,
            mode,
            modes,
            profile,
            idempotency_key,
            backend,
            tests,
            detach,
        } => {
            if backend.is_some() {
                return Ok(None);
            }
            let mut params = serde_json::Map::new();
            if let Some(file) = file {
                params.insert(
                    String::from("file"),
                    json!(file.to_string_lossy().into_owned()),
                );
            }
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            if let Some(modes) = modes {
                params.insert(String::from("modes"), Value::Array(split_csv(modes)));
            }
            if let Some(profile) = profile {
                params.insert(String::from("profile"), json!(profile));
            }
            if !tests.is_empty() {
                params.insert(
                    String::from("tests"),
                    Value::Array(tests.iter().map(|item| json!(item)).collect()),
                );
            }
            params.insert(String::from("wait"), json!(!detach));
            let mut response = client.call_with(
                "tests.run",
                Value::Object(params),
                side_owner(cli).as_deref(),
                idempotency_key.as_deref(),
                None,
            );
            if !detach {
                response = client.wait_for_run(response);
            }
            Ok(Some(print_daemon_response(cli, response, |result| {
                format!(
                    "run {} mode={} result={} cleanup={}",
                    result["run_id"].as_str().unwrap_or("-"),
                    result["mode"].as_str().unwrap_or("-"),
                    result["result"]
                        .as_str()
                        .or_else(|| result["work_result"].as_str())
                        .unwrap_or("-"),
                    result["cleanup"]["status"].as_str().unwrap_or("-"),
                )
            })))
        }
        Cmd::Events {
            since,
            category,
            stage,
            run_id,
            limit,
            follow,
            wait_ms,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(since) = since {
                params.insert(String::from("since_seq"), json!(since));
            }
            if let Some(category) = category {
                params.insert(String::from("category"), json!(category));
            }
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            if let Some(run_id) = run_id {
                params.insert(String::from("run_id"), json!(run_id));
            }
            if let Some(limit) = limit {
                params.insert(String::from("limit"), json!(limit));
            }
            if *follow {
                if let Some(wait_ms) = wait_ms {
                    params.insert(String::from("wait_ms"), json!(wait_ms));
                }
                let mut last_is_error = false;
                let last = client.stream_subscribe(Value::Object(params), |frame| {
                    println!("{}", serde_json::to_string(frame).unwrap_or_default());
                    last_is_error = frame.get("type").and_then(Value::as_str) == Some("error");
                    true
                });
                if last.get("type").and_then(Value::as_str) == Some("error") {
                    return Ok(Some(1));
                }
                if last.is_null() && last_is_error {
                    return Ok(Some(1));
                }
                return Ok(Some(0));
            }
            let value = client.call("events.list", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                serde_json::to_string_pretty(result).unwrap_or_default()
            })))
        }
        Cmd::Runs { action } => {
            let value = match action {
                RunsCmd::List {
                    stage,
                    mode,
                    limit,
                    cursor,
                } => {
                    let mut params = serde_json::Map::new();
                    if let Some(stage) = stage {
                        params.insert(String::from("stage"), json!(stage));
                    }
                    if let Some(mode) = mode {
                        params.insert(String::from("mode"), json!(mode));
                    }
                    if let Some(limit) = limit {
                        params.insert(String::from("limit"), json!(limit));
                    }
                    if let Some(cursor) = cursor {
                        params.insert(String::from("cursor"), json!(cursor));
                    }
                    client.call("runs.list", Value::Object(params))
                }
                RunsCmd::Show { run_id } => client.call("runs.show", json!({"run_id": run_id})),
                RunsCmd::Wait { run_id, timeout_ms } => {
                    let mut params = serde_json::Map::new();
                    params.insert(String::from("run_id"), json!(run_id));
                    if let Some(timeout_ms) = timeout_ms {
                        params.insert(String::from("timeout_ms"), json!(timeout_ms));
                    }
                    let response = client.call("runs.wait", Value::Object(params));
                    if timeout_ms.is_none() {
                        client.wait_for_run(response)
                    } else {
                        response
                    }
                }
                RunsCmd::Cancel { run_id, reason } => {
                    let mut params = serde_json::Map::new();
                    params.insert(String::from("run_id"), json!(run_id));
                    if let Some(reason) = reason {
                        params.insert(String::from("reason"), json!(reason));
                    }
                    client.call("runs.cancel", Value::Object(params))
                }
            };
            Ok(Some(print_daemon_response(cli, value, |result| {
                serde_json::to_string_pretty(result).unwrap_or_default()
            })))
        }
        Cmd::Logs {
            component,
            run_id,
            stage,
            test,
            format,
            follow,
            limit,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(component) = component {
                params.insert(String::from("component"), json!(component));
            }
            if let Some(run_id) = run_id {
                params.insert(String::from("run_id"), json!(run_id));
            }
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            if let Some(test) = test {
                params.insert(String::from("test"), json!(test));
            }
            if let Some(limit) = limit {
                params.insert(String::from("limit"), json!(limit));
            }
            if let Some(format) = format {
                params.insert(String::from("format"), json!(format));
            }
            if *follow {
                params.insert(String::from("follow"), json!(true));
            }
            let value = client.call("logs.tail", Value::Object(params));
            if format.as_deref() == Some("ndjson") {
                let redactor = cli_redactor();
                let value = redact_envelope_value(&redactor, value);
                let exit = daemon_envelope_exit(&value);
                if let Some(lines) = value
                    .get("result")
                    .and_then(|result| result.get("lines"))
                    .and_then(Value::as_array)
                {
                    for line in lines {
                        println!("{}", serde_json::to_string(line).unwrap_or_default());
                    }
                } else if value.get("ok").and_then(Value::as_bool) != Some(true) {
                    eprintln!("{}", serde_json::to_string(&value).unwrap_or_default());
                }
                return Ok(Some(exit));
            }
            Ok(Some(print_daemon_response(cli, value, |result| {
                result["lines"]
                    .as_array()
                    .map(|lines| {
                        lines
                            .iter()
                            .map(|line| {
                                line["message"]
                                    .as_str()
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| {
                                        serde_json::to_string(line).unwrap_or_default()
                                    })
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default()
            })))
        }
        Cmd::Metrics => {
            let value = client.call("daemon.metrics", json!({}));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!(
                    "metrics: runs={} evidence_runs={} local_only={}",
                    result["counters"]
                        .as_array()
                        .and_then(|items| items
                            .iter()
                            .find(|item| item["name"] == "stage.runs.total"))
                        .and_then(|item| item["value"].as_u64())
                        .unwrap_or(0),
                    result["gauges"]
                        .as_array()
                        .and_then(|items| items
                            .iter()
                            .find(|item| item["name"] == "stage.evidence.runs"))
                        .and_then(|item| item["value"].as_u64())
                        .unwrap_or(0),
                    result["local_only"].as_bool().unwrap_or(true),
                )
            })))
        }
        Cmd::Status { .. } => {
            let value = client.call("daemon.health", json!({}));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!(
                    "daemon {} pid={} uptime={}s",
                    result["status"].as_str().unwrap_or("unknown"),
                    result["pid"].as_u64().unwrap_or(0),
                    result["uptime_s"].as_u64().unwrap_or(0)
                )
            })))
        }
        Cmd::Up { mode, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            let value = client.call("stages.up", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!("stage state={}", result["state"].as_str().unwrap_or("-"))
            })))
        }
        Cmd::Down { force, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            } else {
                attach_client_manifest_location(&mut params);
            }
            params.insert(String::from("force"), json!(force));
            let value = client.call("stages.down", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!("stage state={}", result["state"].as_str().unwrap_or("-"))
            })))
        }
        Cmd::Reset { force, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            } else {
                attach_client_manifest_location(&mut params);
            }
            params.insert(String::from("force"), json!(force));
            let value = client.call("stages.reset", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!("stage state={}", result["state"].as_str().unwrap_or("-"))
            })))
        }
        Cmd::Shot { out, scale, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("selector"), json!("screenshot"));
            params.insert(String::from("scale"), json!(scale));
            let value = client.call("shots.capture", Value::Object(params));
            if value.get("ok").and_then(Value::as_bool) == Some(true) {
                if let Some(relative) = value
                    .get("result")
                    .and_then(|result| result.get("artifact_path"))
                    .and_then(Value::as_str)
                {
                    let source = stage_engine::roots::EngineRoots::from_env()
                        .evidence_root
                        .join(relative);
                    if let Ok(bytes) = std::fs::read(&source) {
                        stage_platform::store::write_atomic_user(out, &bytes)
                            .map_err(|error| anyhow!(error.message))?;
                    }
                }
            }
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!(
                    "captured {} ({} bytes)",
                    result["artifact_path"].as_str().unwrap_or("-"),
                    result["bytes"].as_u64().unwrap_or(0)
                )
            })))
        }
        Cmd::Click { x, y, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("x"), json!(x));
            params.insert(String::from("y"), json!(y));
            let value = client.call("input.click", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("clicked")
            })))
        }
        Cmd::Move { x, y, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("x"), json!(x));
            params.insert(String::from("y"), json!(y));
            let value = client.call("input.move", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("moved")
            })))
        }
        Cmd::Drag {
            x1,
            y1,
            x2,
            y2,
            stage,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("x"), json!(x1));
            params.insert(String::from("y"), json!(y1));
            params.insert(String::from("x2"), json!(x2));
            params.insert(String::from("y2"), json!(y2));
            let value = client.call("input.drag", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("dragged")
            })))
        }
        Cmd::Type { text, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("text"), json!(text));
            let value = client.call("input.type", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("typed")
            })))
        }
        Cmd::Key { name, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("key"), json!(name));
            let value = client.call("input.key", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("key pressed")
            })))
        }
        Cmd::Combo { keys, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("keys"), Value::Array(split_csv(keys)));
            let value = client.call("input.combo", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("combo pressed")
            })))
        }
        Cmd::Evidence { action } => match action {
            EvidenceCmd::List {
                kind,
                mode,
                result,
                since,
                limit,
                cursor,
            } => {
                let mut params = serde_json::Map::new();
                if kind != "all" {
                    params.insert(String::from("kind"), json!(kind));
                }
                if let Some(mode) = mode {
                    params.insert(String::from("mode"), json!(mode));
                }
                if let Some(result) = result {
                    params.insert(String::from("result"), json!(result));
                }
                if let Some(since) = since {
                    params.insert(String::from("since"), json!(since));
                }
                params.insert(String::from("limit"), json!(limit));
                if let Some(cursor) = cursor {
                    params.insert(String::from("cursor"), json!(cursor));
                }
                let value = client.call("evidence.list", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Show {
                id_or_path,
                section,
            } => {
                let value = client.call(
                    "evidence.show",
                    json!({"id": id_or_path, "section": section}),
                );
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Verify { id_or_path } => {
                let value = client.call("evidence.verify", json!({"id": id_or_path}));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Artifacts { id_or_path, verify } => {
                let value = client.call(
                    "evidence.artifacts",
                    json!({"id": id_or_path, "verify": verify}),
                );
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Measurements { id_or_path, test } => {
                let mut params = serde_json::Map::new();
                params.insert(String::from("id"), json!(id_or_path));
                if let Some(test) = test {
                    params.insert(String::from("test"), json!(test));
                }
                let value = client.call("evidence.measurements", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Pin {
                id_or_path,
                reason,
                until,
            } => {
                let mut params = serde_json::Map::new();
                params.insert(String::from("id"), json!(id_or_path));
                params.insert(String::from("reason"), json!(reason));
                if let Some(until) = until {
                    params.insert(String::from("until"), json!(until));
                }
                let value = client.call("evidence.pin", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Unpin { id_or_path } => {
                let value = client.call("evidence.unpin", json!({"id": id_or_path}));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Prune {
                kind,
                keep,
                keep_completed,
                keep_failed,
                older_than,
                max_bytes,
                dry_run,
                force,
            } => {
                let mut params = serde_json::Map::new();
                if let Some(kind) = kind {
                    params.insert(String::from("kind"), json!(kind));
                }
                if let Some(keep) = keep {
                    params.insert(String::from("keep"), json!(keep));
                }
                if let Some(keep) = keep_completed {
                    params.insert(String::from("keep_completed"), json!(keep));
                }
                if let Some(keep) = keep_failed {
                    params.insert(String::from("keep_failed"), json!(keep));
                }
                if let Some(older) = older_than {
                    params.insert(String::from("older_than"), json!(older));
                }
                if let Some(bytes) = max_bytes {
                    params.insert(String::from("max_bytes"), json!(bytes));
                }
                params.insert(String::from("dry_run"), json!(*dry_run));
                params.insert(String::from("confirm"), json!(!*dry_run));
                params.insert(String::from("force"), json!(*force));
                let value = client.call("evidence.prune", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Export {
                id_or_path,
                out,
                format,
                include_logs,
                include_artifacts,
                include_visual,
                include_events,
            } => {
                let mut params = serde_json::Map::new();
                params.insert(String::from("id"), json!(id_or_path));
                params.insert(String::from("out"), json!(out.to_string_lossy()));
                if let Some(format) = format {
                    params.insert(String::from("format"), json!(format));
                }
                params.insert(String::from("include_logs"), json!(include_logs));
                params.insert(String::from("include_artifacts"), json!(include_artifacts));
                params.insert(String::from("include_visual"), json!(include_visual));
                params.insert(String::from("include_events"), json!(include_events));
                let value = client.call("evidence.export", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Import { file, target } => {
                let cwd = std::env::current_dir()?;
                let file_path = if file.is_absolute() {
                    file.clone()
                } else {
                    cwd.join(file)
                };
                let mut params = serde_json::Map::new();
                params.insert(
                    String::from("file"),
                    json!(file_path.to_string_lossy().into_owned()),
                );
                if let Some(target) = target {
                    let resolved = if target.is_absolute() {
                        target.clone()
                    } else {
                        cwd.join(target)
                    };
                    params.insert(
                        String::from("target"),
                        json!(resolved.to_string_lossy().into_owned()),
                    );
                }
                let value = client.call("evidence.import", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
        },
        Cmd::Approvals { action } => match action {
            ApprovalsCmd::List { status, .. } => {
                let mut params = serde_json::Map::new();
                if status != "all" {
                    params.insert(String::from("status"), json!(status));
                }
                let value = client.call("approvals.list", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            ApprovalsCmd::Request {
                stage,
                kind,
                by,
                reason,
                ..
            } => {
                let value = client.call_with(
                    "approvals.request",
                    json!({"kind": kind, "summary": reason, "stage": stage}),
                    Some(by),
                    None,
                    None,
                );
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            ApprovalsCmd::Approve { id, by, .. } => {
                let value = client.call_with(
                    "approvals.approve",
                    json!({"approval_id": id}),
                    Some(by),
                    None,
                    None,
                );
                Ok(Some(print_daemon_response(cli, value, |_| String::new())))
            }
            ApprovalsCmd::Deny { id, by, .. } => {
                let value = client.call_with(
                    "approvals.deny",
                    json!({"approval_id": id}),
                    Some(by),
                    None,
                    None,
                );
                Ok(Some(print_daemon_response(cli, value, |_| String::new())))
            }
            _ => Ok(None),
        },
        Cmd::Stages { action } => match action {
            StagesCmd::List { .. } => {
                let value = client.call("stages.list", json!({}));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            StagesCmd::Show { name } => {
                let value = client.call("stages.show", json!({"stage": name}));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            _ => Ok(None),
        },
        Cmd::Lease {
            action: LeaseCmd::Status,
        } => {
            let value = client.call("leases.status", json!({}));
            Ok(Some(print_daemon_response(cli, value, |result| {
                serde_json::to_string_pretty(result).unwrap_or_default()
            })))
        }
        _ => Ok(None),
    }
}

fn side_owner(cli: &Cli) -> Option<String> {
    cli.owner.clone()
}

fn run_staged_alias(cli: &Cli) -> Result<i32> {
    let Cmd::Daemon {
        backend,
        heartbeat_ms,
        max_subscriptions,
        subscriber_queue,
        max_wait_ms,
        max_input_ops_per_sec,
    } = &cli.cmd
    else {
        bail!("run_staged_alias is only valid for `stage daemon`");
    };
    let Some(backend) = backend.as_deref().filter(|value| !value.trim().is_empty()) else {
        bail!(
            "stage daemon requires explicit --backend (fail closed; no implicit backend selection)"
        );
    };
    let exe = std::env::current_exe()?;
    let candidate = exe
        .parent()
        .map(|dir| dir.join("staged"))
        .ok_or_else(|| anyhow!("cannot locate sibling staged binary"))?;
    if !candidate.is_file() {
        bail!(
            "staged daemon binary not found at {}; install staged beside stage (no legacy daemon fallback exists)",
            candidate.display()
        );
    }
    let mut command = std::process::Command::new(&candidate);
    command.args(["--backend", backend]);
    if let Some(socket) = &cli.socket {
        command.arg("--socket").arg(socket);
    }
    if let Some(value) = heartbeat_ms {
        command.args(["--heartbeat-ms", &value.to_string()]);
    }
    if let Some(value) = max_subscriptions {
        command.args(["--max-subscriptions", &value.to_string()]);
    }
    if let Some(value) = subscriber_queue {
        command.args(["--subscriber-queue", &value.to_string()]);
    }
    if let Some(value) = max_wait_ms {
        command.args(["--max-wait-ms", &value.to_string()]);
    }
    if let Some(value) = max_input_ops_per_sec {
        command.args(["--max-input-ops-per-sec", &value.to_string()]);
    }
    let status = command.status()?;
    Ok(status.code().unwrap_or(5))
}

fn real_main(cli: &Cli) -> Result<i32> {
    if matches!(cli.cmd, Cmd::Daemon { .. }) {
        return match run_staged_alias(cli) {
            Ok(code) => Ok(code),
            Err(error) => {
                let message = format!("{error:#}");
                let stage_error =
                    StageError::new(ErrorCode::ConfigUsageInvalid, Phase::Parse, message);
                let envelope = failure_envelope("stage.daemon", None, vec![stage_error], None);
                Ok(print_envelope(cli, &envelope, |_| String::new()))
            }
        };
    }
    if let Some(code) = try_daemon_command(cli)? {
        return Ok(code);
    }
    if let Cmd::Evidence { action } = &cli.cmd {
        return cmd_evidence(cli, action, cli.config.as_deref());
    }
    if matches!(cli.cmd, Cmd::Metrics) {
        let error = StageError::new(
            ErrorCode::DaemonUnavailable,
            Phase::Preflight,
            "daemon metrics require the local daemon (start staged)",
        );
        let envelope = failure_envelope("stage.metrics", None, vec![error], None);
        return Ok(print_envelope(cli, &envelope, |_| String::new()));
    }
    if let Cmd::Logs {
        component,
        run_id,
        stage,
        test,
        format,
        follow: _,
        limit,
    } = &cli.cmd
    {
        let component = component.as_deref().unwrap_or("daemon");
        if component == "daemon" {
            let state_root = stage_engine::roots::EngineRoots::from_env().state_root;
            let path = state_root.join("logs").join("daemon.ndjson");
            let lines = stage_core::evidence_ops::read_ndjson_tail(&path, limit.unwrap_or(50))
                .unwrap_or_default();
            let ctx = deterministic_ctx("stage.logs", None);
            let value = json!({
                "schema_version": 1,
                "component": "daemon",
                "lines": lines,
                "count": lines.len(),
                "redacted": true,
            });
            let envelope = ErrorEnvelope::success(ctx, value, CleanupReport::not_required());
            if format.as_deref() == Some("ndjson") {
                let redactor = cli_redactor();
                let redacted = redact_envelope_value(&redactor, envelope.to_json());
                if let Some(lines) = redacted
                    .get("result")
                    .and_then(|result| result.get("lines"))
                    .and_then(Value::as_array)
                {
                    for line in lines {
                        println!("{}", serde_json::to_string(line).unwrap_or_default());
                    }
                }
                return Ok(0);
            }
            return Ok(print_envelope(cli, &envelope, |value| {
                value["lines"]
                    .as_array()
                    .map(|lines| {
                        lines
                            .iter()
                            .map(|line| {
                                line["message"]
                                    .as_str()
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| {
                                        serde_json::to_string(line).unwrap_or_default()
                                    })
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default()
            }));
        }
        let _ = (run_id, stage, test);
        let error = StageError::new(
            ErrorCode::DaemonUnavailable,
            Phase::Preflight,
            "run logs require the local daemon",
        );
        let envelope = failure_envelope("stage.logs", None, vec![error], None);
        return Ok(print_envelope(cli, &envelope, |_| String::new()));
    }
    if let Cmd::Profile { action } = &cli.cmd {
        return cmd_profile(cli, action, cli.config.as_deref());
    }
    if let Cmd::Doctor {
        offline,
        online,
        deep,
        mode,
        bundle,
        fix,
    } = &cli.cmd
    {
        return cmd_doctor(
            cli,
            cli.config.as_deref(),
            *offline,
            *online,
            *deep,
            mode.as_deref(),
            bundle.as_deref(),
            *fix,
        );
    }
    if let Cmd::Modes { mode } = &cli.cmd {
        return cmd_modes(cli, mode.as_deref());
    }
    if let Cmd::Validate { file } = &cli.cmd {
        return cmd_validate(cli, file.as_deref());
    }
    if let Cmd::Lock {
        file,
        mode,
        profile,
    } = &cli.cmd
    {
        return cmd_lock(cli, file.as_deref(), mode.as_deref(), profile.as_deref());
    }
    if let Cmd::Test {
        file,
        mode,
        profile,
        idempotency_key,
        backend,
        tests,
        ..
    } = &cli.cmd
    {
        return cmd_test(
            cli,
            TestArgs {
                file: file.as_deref(),
                mode: mode.as_deref(),
                profile: profile.as_deref(),
                idempotency_key: idempotency_key.as_deref(),
                backend: backend.as_deref(),
                tests,
            },
        );
    }
    if let Cmd::Plan {
        file,
        mode,
        modes,
        all,
        profile,
        probe,
        frozen,
    } = &cli.cmd
    {
        return cmd_plan(
            cli,
            &PlanArgs {
                file: file.as_deref(),
                mode: mode.as_deref(),
                modes: modes.as_deref(),
                all: *all,
                profile: profile.as_deref(),
                probe: *probe,
                frozen: *frozen,
            },
        );
    }
    let cfg = stage_platform::config::load(cli.config.as_deref())?;
    match &cli.cmd {
        Cmd::Profile { .. } => bail!("profile command must be handled before loading config"),
        Cmd::Doctor { .. } => bail!("doctor command must be handled before loading config"),
        Cmd::Modes { .. } => bail!("modes command must be handled before loading config"),
        Cmd::Plan { .. } => bail!("plan command must be handled before loading config"),
        Cmd::Validate { .. } => bail!("validate command must be handled before loading config"),
        Cmd::Lock { .. } => bail!("lock command must be handled before loading config"),
        Cmd::Test { .. } => bail!("test command must be handled before loading config"),
        Cmd::Evidence { .. } => bail!("evidence command must be handled before loading config"),
        Cmd::Approvals { action } => {
            let path = approvals_path(&cfg);
            let now_unix = now().max(0) as u64;
            match action {
                ApprovalsCmd::List { status, stage } => {
                    let filter = if status == "all" {
                        None
                    } else {
                        Some(
                            status
                                .parse::<ApprovalStatus>()
                                .map_err(|error| anyhow!(error))?,
                        )
                    };
                    let requests = list_requests(&path, filter, stage.as_deref(), now_unix)?;
                    let v = serde_json::to_value(&requests)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
                ApprovalsCmd::Request {
                    stage,
                    kind,
                    by,
                    reason,
                    command,
                    ttl_mins,
                } => {
                    let kind = kind
                        .parse::<ApprovalKind>()
                        .map_err(|error| anyhow!(error))?;
                    let request = create_request(
                        &path,
                        stage,
                        kind,
                        by,
                        reason,
                        command,
                        ttl_mins.saturating_mul(60),
                        now_unix,
                    )?;
                    record_event(
                        &cfg,
                        EventCategory::Approval,
                        Some(request.stage.as_str()),
                        "request",
                        Some(request.requested_by.as_str()),
                        true,
                        json!({"request": &request}),
                    )?;
                    let v = serde_json::to_value(&request)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
                ApprovalsCmd::Approve { id, by, note } => {
                    let request = decide_request(&path, id, true, by, note, now_unix)?;
                    record_event(
                        &cfg,
                        EventCategory::Approval,
                        Some(request.stage.as_str()),
                        "approve",
                        request.decided_by.as_deref().or(Some(by.as_str())),
                        true,
                        json!({"request": &request}),
                    )?;
                    let v = serde_json::to_value(&request)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
                ApprovalsCmd::Deny { id, by, note } => {
                    let request = decide_request(&path, id, false, by, note, now_unix)?;
                    record_event(
                        &cfg,
                        EventCategory::Approval,
                        Some(request.stage.as_str()),
                        "deny",
                        request.decided_by.as_deref().or(Some(by.as_str())),
                        true,
                        json!({"request": &request}),
                    )?;
                    let v = serde_json::to_value(&request)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
                ApprovalsCmd::Expire => {
                    let expired = expire_stale(&path, now_unix)?;
                    record_event(
                        &cfg,
                        EventCategory::Approval,
                        None,
                        "expire",
                        None,
                        true,
                        json!({"expired": expired}),
                    )?;
                    let v = json!({"expired": expired, "path": path});
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
            }
        }
        Cmd::Stages { action } => {
            let path = registry_path(&cfg);
            let now_unix = now().max(0) as u64;
            match action {
                StagesCmd::List { all } => {
                    let stages = list_stages(&path, *all)?;
                    let v = serde_json::to_value(&stages)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
                StagesCmd::Show { name } => {
                    let stage = get_stage(&path, name)?;
                    let v = serde_json::to_value(&stage)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
                StagesCmd::Create {
                    profile,
                    account,
                    uid,
                } => {
                    let profile = load_profile(profile)?;
                    let stage = register_stage(&path, &profile, account, *uid, now_unix)?;
                    record_event(
                        &cfg,
                        EventCategory::Stage,
                        Some(stage.name.as_str()),
                        "create",
                        None,
                        true,
                        json!({"stage": &stage}),
                    )?;
                    let v = serde_json::to_value(&stage)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
                StagesCmd::Clone {
                    src,
                    name,
                    account,
                    uid,
                } => {
                    let stage = clone_stage(&path, src, name, account, *uid, now_unix)?;
                    record_event(
                        &cfg,
                        EventCategory::Stage,
                        Some(stage.name.as_str()),
                        "clone",
                        None,
                        true,
                        json!({"stage": &stage, "source": src}),
                    )?;
                    let v = serde_json::to_value(&stage)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
                StagesCmd::Transition { name, to, reason } => {
                    let target = to
                        .parse::<StageLifecycleState>()
                        .map_err(|error| anyhow!(error))?;
                    let stage = transition_stage(&path, name, target, reason, now_unix)?;
                    record_event(
                        &cfg,
                        EventCategory::Stage,
                        Some(stage.name.as_str()),
                        "transition",
                        None,
                        true,
                        json!({"stage": &stage, "to": target.as_str(), "reason": reason}),
                    )?;
                    let v = serde_json::to_value(&stage)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(0)
                }
                StagesCmd::Budget { host_ram_gb } => {
                    let check = check_concurrency_budget(&path, *host_ram_gb)?;
                    let v = serde_json::to_value(&check)?;
                    out(cli, &v, || {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    });
                    Ok(if check.ok { 0 } else { 1 })
                }
            }
        }
        Cmd::Lease { action } => {
            let path = lease_path(&cfg);
            let now_unix = now().max(0) as u64;
            match action {
                LeaseCmd::Status => {
                    let current = lease_status(&path, now_unix)?;
                    let v = match &current {
                        None => json!({
                            "held": false,
                            "state": null,
                            "path": path,
                            "lease": null,
                        }),
                        Some((lease, state)) => json!({
                            "held": *state == stage_core::lease::LeaseState::Active,
                            "state": state,
                            "path": path,
                            "lease": lease,
                        }),
                    };
                    out(cli, &v, || match current {
                        None => format!("no Mac lease ({})", path.display()),
                        Some((lease, state)) => format!(
                            "Mac lease {:?}: owner={} reason={} acquired={} expires={} ({})",
                            state,
                            lease.owner,
                            lease.reason,
                            lease.acquired_at_unix,
                            lease.expires_at_unix,
                            path.display()
                        ),
                    });
                    Ok(0)
                }
                LeaseCmd::Acquire {
                    owner,
                    reason,
                    ttl_mins,
                    force,
                } => {
                    let lease = lease_acquire(
                        &path,
                        owner,
                        reason,
                        ttl_mins.saturating_mul(60),
                        now_unix,
                        *force,
                    )?;
                    record_event(
                        &cfg,
                        EventCategory::Lease,
                        None,
                        "acquire",
                        Some(owner.as_str()),
                        true,
                        json!({"lease": &lease, "ttl_mins": ttl_mins}),
                    )?;
                    let v = json!({"ok": true, "path": path, "lease": lease});
                    out(cli, &v, || {
                        format!(
                            "Mac lease acquired: owner={} reason={} expires={} ({})",
                            lease.owner,
                            lease.reason,
                            lease.expires_at_unix,
                            path.display()
                        )
                    });
                    Ok(0)
                }
                LeaseCmd::Release { owner, force } => {
                    lease_release(&path, owner, *force)?;
                    record_event(
                        &cfg,
                        EventCategory::Lease,
                        None,
                        "release",
                        Some(owner.as_str()),
                        true,
                        json!({"owner": owner}),
                    )?;
                    let v = json!({"ok": true, "path": path, "released": true});
                    out(cli, &v, || {
                        format!("Mac lease released ({})", path.display())
                    });
                    Ok(0)
                }
            }
        }
        Cmd::Helper { action } => match action {
            HelperCmd::Plan {
                op,
                account,
                uid,
                full_name,
                admin,
                profile_hash,
                disable_label,
                golden_tag,
                allow_localhost_only,
                service,
                bundle_id,
                approval,
            } => {
                let now_unix = now().max(0) as u64;
                let uid = uid.ok_or_else(|| anyhow!("--uid is required"))?;
                let helper_op = match op.as_str() {
                    "create" => HelperOp::CreateStageAccount {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                        full_name: full_name.clone().unwrap_or_default(),
                        admin: *admin,
                    },
                    "remove" => HelperOp::RemoveStageAccount {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                    },
                    "seed-golden" => HelperOp::SeedGoldenHome {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                        profile_hash: required_helper_arg(profile_hash, "--profile-hash")?,
                        prelogin_disable_labels: disable_label.clone(),
                    },
                    "reset-home" => HelperOp::ResetHomeFromGolden {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                        golden_home_tag: required_helper_arg(golden_tag, "--golden-tag")?,
                    },
                    "firewall" => HelperOp::ApplyFirewallRules {
                        uid,
                        allow_localhost_only: *allow_localhost_only,
                    },
                    "tcc" => HelperOp::SeedTccApproval {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                        service: required_helper_arg(service, "--service")?,
                        bundle_id: required_helper_arg(bundle_id, "--bundle-id")?,
                    },
                    other => bail!("unknown helper op: {other}"),
                };
                let loaded_approval = match approval {
                    Some(id) => Some(load_approval_by_id(&approvals_path(&cfg), id, now_unix)?),
                    None => None,
                };
                let plan = plan_helper_op(helper_op, loaded_approval.as_ref(), now_unix)?;
                let v = serde_json::to_value(&plan)?;
                out(cli, &v, || {
                    format!("{}\nargv: {}", plan.summary, plan.argv.join(" "))
                });
                Ok(0)
            }
        },
        Cmd::Events {
            since,
            category,
            stage,
            limit,
            ..
        } => {
            let category_filter = match category {
                Some(value) => Some(
                    value
                        .parse::<EventCategory>()
                        .map_err(|error| anyhow!(error))?,
                ),
                None => None,
            };
            let events = read_events(
                &events_path(&cfg),
                *since,
                category_filter,
                stage.as_deref(),
                *limit,
            )?;
            let v = serde_json::to_value(&events)?;
            out(cli, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
            Ok(0)
        }
        Cmd::Shadow { action } => match action {
            ShadowCmd::Contract {
                run_id,
                heartbeat,
                band_top,
            } => {
                let env = shadow_contract_env(run_id, heartbeat, *band_top);
                let mut object = serde_json::Map::new();
                for (key, value) in &env {
                    object.insert((*key).to_owned(), Value::String(value.clone()));
                }
                let v = json!({
                    "kind": SHADOW_KIND,
                    "badge": SHADOW_BADGE,
                    "env": Value::Object(object),
                });
                out(cli, &v, || {
                    let mut lines: Vec<String> = env
                        .iter()
                        .map(|(key, value)| format!("export {key}={}", shell_single_quote(value)))
                        .collect();
                    lines.push(format!("# badge: {SHADOW_BADGE}"));
                    lines.join("\n")
                });
                Ok(0)
            }
            ShadowCmd::Run {
                name,
                consent,
                app_commit,
                app_sha256,
                timeout,
                band_top,
                file,
                script,
            } => cmd_shadow_run(
                &cfg, cli, name, consent, app_commit, app_sha256, *timeout, *band_top, file, script,
            ),
            ShadowCmd::Check {
                consent,
                file,
                script,
            } => {
                let script_text = script_from(file, script)?;
                // Offline check only: live watcher/watchdog/call/device/existing-run guards are
                // probed on the Mac at run time; the local check assumes those pass and still
                // enforces config, consent and the static script guard.
                let input = ShadowPreflightInput {
                    config_enabled: cfg.shadow.enabled,
                    consent: consent.clone(),
                    watcher_running: true,
                    watcher_violation: false,
                    console_watchdog_alive: true,
                    active_call_or_device: false,
                    existing_shadow_running: false,
                };
                let mut problems = validate_shadow_preflight(&input).err().unwrap_or_default();
                if let Err(guard) = check_shadow_script(&script_text) {
                    problems.extend(guard);
                }
                let refused = !problems.is_empty();
                let v = json!({
                    "ok": !refused,
                    "refused": refused,
                    "shadow_enabled": cfg.shadow.enabled,
                    "consent_valid": valid_consent(consent),
                    "badge": SHADOW_BADGE,
                    "script_chars": script_text.chars().count(),
                    "problems": problems,
                    "note": "offline check: live watcher, watchdog, call/device and existing-run guards are evaluated on the Mac",
                });
                out(cli, &v, || {
                    if refused {
                        format!("shadow check: REFUSED\n  {}", problems.join("\n  "))
                    } else {
                        format!(
                            "shadow check: ok (offline checks; live guards evaluated on the Mac) [{SHADOW_BADGE}]"
                        )
                    }
                });
                Ok(if refused { 97 } else { 0 })
            }
        },
        Cmd::Compose {
            twin,
            shadow,
            out: out_path,
            max_age_hours,
            app_commit,
            app_sha256,
        } => {
            let twin_ev: Option<TwinEvidence> = match twin {
                Some(path) => Some(
                    load_twin_evidence(path, app_commit.as_deref(), app_sha256.as_deref())
                        .map_err(|error| anyhow!(error))?,
                ),
                None => None,
            };
            let shadow_ev: Option<ShadowVerdict> = match shadow {
                Some(path) => {
                    let text = std::fs::read_to_string(path)
                        .with_context(|| format!("read shadow evidence {}", path.display()))?;
                    Some(
                        serde_json::from_str(&text)
                            .with_context(|| format!("parse shadow evidence {}", path.display()))?,
                    )
                }
                None => None,
            };
            let hours = max_age_hours.unwrap_or(cfg.shadow.compose_max_age_hours);
            let policy = ComposePolicy {
                max_age_secs: hours.saturating_mul(3600),
            };
            let verdict = compose(twin_ev.as_ref(), shadow_ev.as_ref(), &policy);
            if let Some(path) = out_path {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(path, serde_json::to_string_pretty(&verdict)?)
                    .with_context(|| format!("write {}", path.display()))?;
            }
            let v = serde_json::to_value(&verdict)?;
            out(cli, &v, || {
                let overall = match verdict.overall {
                    CompositeOverall::Certified => "certified",
                    CompositeOverall::Incomplete => "incomplete",
                    CompositeOverall::Failed => "failed",
                };
                format!(
                    "overall: {overall}\napp_commit: {}\napp_binary_sha256: {}\ntwin_run_id: {}\nshadow_run_id: {}\ntwin_proved: {}\nshadow_proved: {}\nnot_proved: {}\nproblems: {}",
                    verdict.app_commit,
                    verdict.app_binary_sha256,
                    verdict.twin_run_id,
                    verdict.shadow_run_id,
                    verdict.twin_proved.join("; "),
                    verdict.shadow_proved.join("; "),
                    verdict.not_proved.join("; "),
                    verdict.problems.join("; "),
                )
            });
            Ok(if verdict.overall == CompositeOverall::Certified {
                0
            } else {
                1
            })
        }
        Cmd::Daemon { .. } => bail!("stage daemon alias is handled before command dispatch"),
        Cmd::Runs { .. } => bail!("runs command requires the local daemon"),
        Cmd::Logs { .. } => bail!("logs command requires the local daemon"),
        Cmd::Metrics => bail!("metrics command requires the local daemon"),
        Cmd::Status { footprint: fp } => {
            let viewer = request(&cfg, &json!({"op":"status"}), Duration::from_secs(10))
                .unwrap_or_else(|e| json!({"error": format!("{e:#}")}));
            let session = mac::stage_session(&cfg)?;
            let watch = mac::report(&cfg, Some(now() - 600), None)?;
            let jobs = running_jobs(&cfg).unwrap_or_default();
            let mut v = json!({"stage": cfg.stage.name, "session": session, "running_jobs": jobs,
                               "idle_down_minutes": cfg.stage.idle_down_minutes,
                               "viewer": viewer, "console_last_10min": watch});
            if *fp {
                v["stage_footprint"] = footprint(&cfg)?;
            }
            out(cli, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
            Ok(0)
        }
        Cmd::Up { .. } => {
            let v = cmd_up(&cfg)?;
            out(cli, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
            Ok(0)
        }
        Cmd::Down { force, .. } => {
            let v = cmd_down(&cfg, *force)?;
            out(cli, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
            Ok(0)
        }
        Cmd::Reset { force, .. } => {
            let d = cmd_down(&cfg, *force)?;
            let u = cmd_up(&cfg)?;
            let v = json!({"down": d, "up": u});
            out(cli, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
            Ok(0)
        }
        Cmd::Exec {
            apply,
            timeout,
            name,
            file,
            script,
        } => {
            let s = script_from(file, script)?;
            let r = job::run(
                &cfg,
                if *apply { Mode::Apply } else { Mode::Readonly },
                name,
                &s,
                *timeout,
            )?;
            if cli.json {
                println!(
                    "{}",
                    json!({"ok": r.rc == 0, "rc": r.rc, "id": r.id, "output": r.output})
                );
            } else {
                print!("{}", r.output);
            }
            Ok(r.rc.clamp(0, 255))
        }
        Cmd::Shot {
            out: path, scale, ..
        } => {
            let abs = std::path::absolute(path)?;
            let req = json!({"op":"shot","scale":scale,"path":abs});
            // Connect (up to ~50 s on a cold agent) plus one capture.
            let v = match request(&cfg, &req, Duration::from_secs(150)) {
                // A viewer reconnected after an idle disconnect can get a capture agent that no
                // longer finds the stage's virtual display (SPEC fact 4): re-login once and retry.
                Err(e) if format!("{e:#}").contains("capture-broken") => {
                    eprintln!(
                        "stage: capture broken after reconnect; resetting the stage session once"
                    );
                    cmd_down(&cfg, false)?;
                    cmd_up(&cfg)?;
                    request(&cfg, &req, Duration::from_secs(150))?
                }
                other => other?,
            };
            out(cli, &v, || {
                format!(
                    "{} (nonblack {:.3})",
                    v["png_path"].as_str().unwrap_or(""),
                    v["nonblack"].as_f64().unwrap_or(0.0)
                )
            });
            Ok(0)
        }
        Cmd::Click { x, y, .. } => simple(cli, &cfg, json!({"op":"click","x":x,"y":y})),
        Cmd::Move { x, y, .. } => simple(cli, &cfg, json!({"op":"move","x":x,"y":y})),
        Cmd::Drag { x1, y1, x2, y2, .. } => simple(
            cli,
            &cfg,
            json!({"op":"drag","x1":x1,"y1":y1,"x2":x2,"y2":y2}),
        ),
        Cmd::Type { text, .. } => simple(cli, &cfg, json!({"op":"type","text":text})),
        Cmd::Key { name, .. } => simple(cli, &cfg, json!({"op":"key","name":name})),
        Cmd::Combo { keys, .. } => simple(cli, &cfg, json!({"op":"combo","keys":keys})),
        Cmd::Unlock => simple(cli, &cfg, json!({"op":"unlock"})),
        Cmd::Deploy { mac_path, name } => {
            let n = name.clone().unwrap_or_else(|| {
                Path::new(mac_path)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default()
            });
            let r = mac::deploy(&cfg, mac_path, &n)?;
            out(cli, &json!({"ok": true, "result": r.trim()}), || {
                r.trim().to_string()
            });
            Ok(0)
        }
        Cmd::Watch { action, since_min } => {
            let v = match action.as_str() {
                "start" => json!(mac::watch_start(&cfg, 7 * 86400)?.trim()),
                "stop" => json!(mac::watch_stop(&cfg)?.trim()),
                "report" => mac::report(&cfg, since_min.map(|m| now() - m * 60), None)?,
                other => bail!("watch: unknown action {other} (start|stop|report)"),
            };
            out(cli, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
            Ok(0)
        }
        Cmd::Snap { label } => {
            let v = mac::snap(&cfg, label)?;
            out(cli, &v, || v.to_string());
            Ok(0)
        }
        Cmd::Diff { a, b } => {
            let v = mac::diff(&cfg, a, b)?;
            out(cli, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
            Ok(0)
        }
        Cmd::Run {
            name,
            readonly,
            timeout,
            file,
            script,
        } => {
            let s = script_from(file, script)?;
            if !mac::stage_session(&cfg)? {
                bail!("the stage is down (logged out); bring it up first (`stage up`, or run through the gate flow, which owns up/down)");
            }
            // The viewer must be connected while the job runs (SPEC fact 24); the daemon then keeps
            // it for as long as any job runs.
            request(&cfg, &json!({"op":"connect"}), Duration::from_secs(150))
                .context("connect the viewer before the job")?;
            // A session whose viewer was ever dropped is tainted even when captures look live
            // again: its display state differs (a run on a revived session failed graphics-memory
            // checks a fresh login passes; SPEC fact 25). So is a dead display (black captures).
            // Either is reset once before the job.
            let st = request(&cfg, &json!({"op":"status"}), Duration::from_secs(10))
                .unwrap_or(json!({}));
            let live = st["capture_ok"] != json!(false);
            let login = stage_login_epoch(&cfg).ok().flatten();
            let since = st["connected_since"].as_u64();
            let revived = matches!((login, since), (Some(l), Some(c)) if c > l + 120);
            if !live || revived {
                eprintln!(
                    "stage: resetting the stage once before the job ({}; login={login:?} viewer_since={since:?})",
                    if !live {
                        "its display is not live"
                    } else {
                        "its viewer was reconnected after login"
                    }
                );
                cmd_down(&cfg, false)?;
                cmd_up(&cfg)?;
            }
            let b = Bundle::create(&cfg, name)?;
            b.write("script.sh", &s)?;
            if ensure_unlocked(&cfg)? {
                b.write(
                    "unlocked.txt",
                    "the stage was locked and was unlocked before this run\n",
                )?;
            }
            let state_before = machine_state(&cfg).unwrap_or_default();
            let denied_before = clear_prompts(&cfg)?;
            let alerts_before = clear_notifications(&cfg).unwrap_or(0);
            if alerts_before > 0 {
                b.write("alerts-before.txt", &format!("{alerts_before} system alert(s) were on the stage's screen before this run and were dismissed\n"))?;
            }
            if denied_before > 0 {
                b.write("prompts-before.txt", &format!("{denied_before} privacy prompt(s) were on the stage's screen before this run and were denied\n"))?;
            }
            let tag = b
                .dir
                .file_name()
                .map(|s| {
                    s.to_string_lossy()
                        .replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "")
                })
                .unwrap_or_default();
            mac::snap(&cfg, &format!("{tag}-a"))?;
            let t0 = now();
            let r = job::run(
                &cfg,
                if *readonly {
                    Mode::Readonly
                } else {
                    Mode::Apply
                },
                name,
                &s,
                *timeout,
            );
            let t1 = now();
            mac::snap(&cfg, &format!("{tag}-b"))?;
            let diff = mac::diff(&cfg, &format!("{tag}-a"), &format!("{tag}-b"))?;
            let watch = mac::report(&cfg, Some(t0), Some(t1 + 10))?;
            let (rc, output, jid) = match &r {
                Ok(j) => (j.rc, j.output.clone(), j.id.clone()),
                Err(e) => (-1, format!("{e:#}"), String::new()),
            };
            b.write("output.txt", &output)?;
            let denied_after = clear_prompts(&cfg).unwrap_or(0);
            let notifications = notifications_onscreen(&cfg).unwrap_or(false);
            let state_changes = match machine_state(&cfg) {
                Ok(after) if !state_before.is_empty() => {
                    machine_state_changes(&state_before, &after)
                }
                _ => Vec::new(),
            };
            report_machine_state(&format!("stage run {name}"), &state_changes);
            if !state_changes.is_empty() && watch["console_input_windows"].as_u64().unwrap_or(0) > 0
            {
                eprintln!(
                    "stage: note: the console user was active during this run ({} x 10 s with input); \
                     check the system log for who made the change before attributing it to the stage \
                     (e.g. volume keys log 'volumeDown (builtin' in ControlCenter)",
                    watch["console_input_windows"]
                );
            }
            let console = if watch["windows"].as_u64().unwrap_or(0) == 0 {
                "not-measured (run shorter than one 10 s watchdog window)".to_string()
            } else {
                watch["verdict"].as_str().unwrap_or("?").to_string()
            };
            let v = json!({"name": name, "job_id": jid, "rc": rc, "started": t0, "ended": t1,
                           "console_watchdog": watch, "console_verdict": console, "console_diff": diff,
                           "stage_prompts_before": denied_before, "stage_prompts_during": denied_after,
                           "stage_notifications_onscreen": notifications,
                           "machine_state_changes": state_changes,
                           "bundle": b.dir});
            b.write_json("verdict.json", &v)?;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort retention cleanup after the verdict was written; failing the run now would hide its result"
            )]
            let _ = Bundle::prune(&cfg, 30);
            out(cli, &v, || {
                format!(
                    "{output}\n--- stage run {name}: rc={rc}, console={console}{}{}, bundle={}",
                    if state_changes.is_empty() {
                        String::new()
                    } else {
                        format!(
                            ", MACHINE STATE CHANGED ({} key(s); see warnings)",
                            state_changes.len()
                        )
                    },
                    if notifications {
                        ", STAGE NOTIFICATIONS ON SCREEN (they cover the top right; see SPEC fact 19)"
                    } else {
                        ""
                    },
                    b.dir.display()
                )
            });
            Ok(if rc == 0 { 0 } else { 1 })
        }
        Cmd::Push {
            mac_src,
            dest,
            timeout,
        } => {
            let v = push(&cfg, mac_src, dest, *timeout)?;
            out(cli, &v, || v["result"].as_str().unwrap_or("").to_string());
            Ok(0)
        }
        Cmd::SyncSrc { local, dest } => {
            let name = safe_name(dest);
            let mac_dest = format!("{}/src/{name}", cfg.mac.lab_dir);
            mac::ssh(&cfg, &format!("mkdir -p \"$HOME/{mac_dest}\"\n"))?;
            let worktree = local.join(".git").is_file();
            let mut excludes = vec![
                "target/",
                "dist/",
                "dist-quick/",
                "node_modules/",
                "tools/vsession/build/",
            ];
            if worktree {
                excludes.push(".git");
            }
            mac::rsync_to_mac(&cfg, local, &mac_dest, &excludes)?;
            if worktree {
                // A linked worktree's .git is a pointer to this machine; ship a standalone clone's
                // .git (HEAD at the worktree's commit) so git works inside the stage.
                let tmp =
                    std::env::temp_dir().join(format!("stage-gitclone-{}", std::process::id()));
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort removal of a stale temp clone; a leftover directory makes the following git clone fail with its own error"
                )]
                let _ = std::fs::remove_dir_all(&tmp);
                let st = std::process::Command::new("git")
                    .args(["clone", "-q", "--no-checkout", "--no-hardlinks"])
                    .arg(local)
                    .arg(&tmp)
                    .status()?;
                if !st.success() {
                    bail!("git clone of worktree {} failed", local.display());
                }
                let head = std::process::Command::new("git")
                    .arg("-C")
                    .arg(local)
                    .args(["rev-parse", "HEAD"])
                    .output()?;
                let head = String::from_utf8_lossy(&head.stdout).trim().to_string();
                run_git_in(&tmp, &["update-ref", "HEAD", &head])?;
                run_git_in(&tmp, &["read-tree", "HEAD"])?;
                mac::ssh(&cfg, &format!("g=\"$HOME/{mac_dest}/.git\"; [ -f \"$g\" ] && rm -f \"$g\"; mkdir -p \"$g\"\n"))?;
                let r =
                    mac::rsync_to_mac(&cfg, &tmp.join(".git"), &format!("{mac_dest}/.git"), &[]);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of the temporary clone; the rsync result is returned separately"
                )]
                let _ = std::fs::remove_dir_all(&tmp);
                r?;
            }
            let home = mac::ssh(&cfg, "echo $HOME\n")?.1.trim().to_string();
            let v = push(&cfg, &format!("{home}/{mac_dest}"), dest, 1800)?;
            out(cli, &v, || v["result"].as_str().unwrap_or("").to_string());
            Ok(0)
        }
        Cmd::Viewer { action } => {
            let op = if action == "connect" {
                "connect"
            } else {
                "release"
            };
            let v = request(&cfg, &json!({"op": op}), Duration::from_secs(150))?;
            out(cli, &v, || v.to_string());
            Ok(0)
        }
        Cmd::MirrorInput => {
            let v = mirror_input(&cfg)?;
            out(cli, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
            Ok(0)
        }
        Cmd::Install { mac_dir } => {
            let r = mac::install(&cfg, mac_dir)?;
            // Swap the runner atomically (a running sh keeps reading the old inode).
            let s = format!(
                "cp {apps}/runner.sh \"$HOME/Library/glance-lab/runner.sh.new\" && chmod 700 \"$HOME/Library/glance-lab/runner.sh.new\" && mv \"$HOME/Library/glance-lab/runner.sh.new\" \"$HOME/Library/glance-lab/runner.sh\" && echo runner-updated\n",
                apps = cfg.apps_dir()
            );
            let j = job::run(&cfg, Mode::Apply, "install-runner", &s, 60);
            let v = json!({"mac": r.trim(), "runner": j.map(|j| j.output.trim().to_string()).unwrap_or_else(|e| format!("not updated: {e}"))});
            out(cli, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
            Ok(0)
        }
    }
}

fn safe_name(dest: &str) -> String {
    dest.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn run_git_in(repo: &Path, args: &[&str]) -> Result<()> {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .status()
        .with_context(|| format!("run git {} in {}", args.join(" "), repo.display()))?;
    if !status.success() {
        bail!(
            "git {} in {} failed ({status})",
            args.join(" "),
            repo.display()
        );
    }
    Ok(())
}

/// xfer + stage-side atomic replace of $HOME/<dest>.
fn push(cfg: &Config, mac_src: &str, dest: &str, timeout: u64) -> Result<Value> {
    if dest.is_empty()
        || dest.starts_with('/')
        || dest.split('/').any(|p| p == ".." || p.is_empty())
        || dest.contains('\'')
    {
        bail!("push: destination must be a plain relative path inside the stage home");
    }
    let name = safe_name(dest);
    let x = mac::stage_xfer(cfg, mac_src, &name)?;
    let script = format!(
        "set -e\nd=\"$HOME/{dest}\"\n\
         busy=$(/usr/sbin/lsof -a -d cwd -u \"$(id -un)\" -Fpn 2>/dev/null | awk -v d=\"$d\" '/^p/ {{p=substr($0,2)}} /^n/ {{n=substr($0,2); if (n==d || index(n, d \"/\")==1) print p}}' | sort -u | tr '\\n' ' ')\n\
         if [ -n \"$busy\" ]; then echo \"refusing to replace $d: in use by pid(s) $busy(a running job works in it)\" >&2; exit 75; fi\n\
         mkdir -p \"$(dirname \"$d\")\"\nrm -rf \"$d.tmp\"\nditto '{x}' \"$d.tmp\"\nfor k in dist dist-quick target tools/vsession/build tools/vsession/peer/dist tools/vsession/dylib/build tools/vsession/user-input/build; do if [ -d \"$d/$k\" ] && [ ! -e \"$d.tmp/$k\" ]; then mkdir -p \"$(dirname \"$d.tmp/$k\")\"; mv \"$d/$k\" \"$d.tmp/$k\"; fi; done\nrm -rf \"$d\"\nmv \"$d.tmp\" \"$d\"\necho \"pushed $d ($(du -sh \"$d\" | cut -f1))\"\n"
    );
    let r = job::run(cfg, Mode::Apply, "push", &script, timeout);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort transfer cleanup; the push job result (including failure) is returned separately"
    )]
    let _ = mac::clear_xfer(cfg, &name);
    let r = r?;
    if r.rc != 0 {
        bail!("push job failed (rc {}): {}", r.rc, r.output.trim());
    }
    Ok(json!({"ok": true, "result": r.output.trim()}))
}

fn simple(cli: &Cli, cfg: &Config, req: Value) -> Result<i32> {
    let v = request(cfg, &req, Duration::from_secs(60))?;
    out(cli, &v, || "ok".into());
    Ok(0)
}

// Shared bits for the daemon module.
pub struct Shared {
    pub want_up: AtomicBool,
    /// Last time a request needed the viewer; the daemon disconnects after an idle linger.
    pub last_use: Mutex<Instant>,
    pub reconnects: AtomicU64,
    pub viewer: Mutex<Option<stage_rfb::Viewer>>,
    pub state: Mutex<Value>,
}

pub fn shared() -> Arc<Shared> {
    Arc::new(Shared {
        want_up: AtomicBool::new(false),
        last_use: Mutex::new(Instant::now()),
        reconnects: AtomicU64::new(0),
        viewer: Mutex::new(None),
        state: Mutex::new(json!({})),
    })
}

pub fn listener(path: &Path) -> Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(anyhow!(
                "another daemon is already listening on {}",
                path.display()
            ));
        }
        std::fs::remove_file(path)?;
    }
    Ok(UnixListener::bind(path)?)
}

pub fn set_state(sh: &Shared, k: &str, v: Value) {
    if let Ok(mut s) = sh.state.lock() {
        s[k] = v;
    }
}

pub fn ordering() -> Ordering {
    Ordering::SeqCst
}

#[cfg(test)]
mod include_tests {
    #[test]
    fn includes_expand_next_to_the_file_and_refuse_paths() {
        let d = std::env::temp_dir().join(format!("stage-inc-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("env.sh"), "export A=1\n").unwrap();
        std::fs::write(
            d.join("job.sh"),
            "set -u\n# stage-include: env.sh\necho $A\n",
        )
        .unwrap();
        let s = super::expand_includes(&d.join("job.sh"), 0).unwrap();
        assert!(s.contains("export A=1") && s.contains("echo $A"));
        std::fs::write(d.join("bad.sh"), "# stage-include: ../x\n").unwrap();
        assert!(super::expand_includes(&d.join("bad.sh"), 0).is_err());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn git_in_reports_nonzero_exit() {
        let d = std::env::temp_dir().join(format!(
            "stage-git-in-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&d).unwrap();
        let error = super::run_git_in(
            &d,
            &[
                "update-ref",
                "HEAD",
                "0000000000000000000000000000000000000000",
            ],
        )
        .expect_err("not a git repository");
        assert!(error.to_string().contains("update-ref"), "{error}");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn record_event_reports_append_failure() {
        let root = std::env::temp_dir().join(format!(
            "stage-record-event-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let blocker = root.join("not-a-directory");
        std::fs::write(&blocker, "x").unwrap();
        let mut cfg = stage_platform::config::load(Some(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../stage.example.toml"),
        ))
        .expect("load example config");
        cfg.stage.evidence = blocker.to_string_lossy().into_owned();
        let error = super::record_event(
            &cfg,
            stage_core::events::EventCategory::Stage,
            None,
            "create",
            None,
            true,
            serde_json::json!({}),
        )
        .expect_err("unwritable events path");
        assert!(
            error.downcast_ref::<stage_core::Error>().is_some(),
            "{error}"
        );
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }
}
