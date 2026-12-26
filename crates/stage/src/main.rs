#![forbid(unsafe_code)]
//! `stage`: CLI + viewer daemon for Stage v0 (see docs/SPEC.md).

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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
use stage_core::evidence::Bundle;
use stage_core::export::{build_export_bundle, write_export_bundle};
use stage_core::guard::Mode;
use stage_core::helper::{plan_helper_op, HelperOp};
use stage_core::lease::{
    acquire as lease_acquire, lease_path, release as lease_release, status as lease_status,
    LeaseState,
};
use stage_core::mode::{self as mode_contract, CapabilityId, ModeId, SipPosture};
use stage_core::profile::{
    builtin_catalog, diff_profiles, load_profile, preset_profile, render_profile, validate_profile,
    Preset, StageKind,
};
use stage_core::redact::{redact_envelope_value, Redactor};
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
mod commands;
mod doctor;
mod selftest;
mod setup;
mod sip;

use commands::*;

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
        /// Root-owned install layout JSON to verify for installer trust
        #[arg(long)]
        install_layout: Option<PathBuf>,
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
    /// Provision local setup artifacts: per-user daemon LaunchAgent or stage account
    Setup {
        #[command(subcommand)]
        action: SetupCmd,
    },
    /// Opt-in lab-Mac acceptance selftest: provision(verify) -> up -> shot -> input -> down
    Selftest {
        /// Explicit opt-in required to run acceptance side effects
        #[arg(long)]
        enable_selftest: bool,
        /// Stage name to use (defaults to host config / manifest name)
        #[arg(long)]
        stage: Option<String>,
        /// Mode to exercise (lab acceptance requires twin)
        #[arg(long, default_value = "twin")]
        mode: String,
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
enum SetupCmd {
    /// Install, plan or remove the per-user `staged` LaunchAgent
    Daemon {
        /// Render the exact plan without executing (dry-run)
        #[arg(long)]
        plan: bool,
        /// Alias for --plan
        #[arg(long)]
        dry_run: bool,
        /// Remove the LaunchAgent and socket plan
        #[arg(long)]
        uninstall: bool,
        /// Remove artifacts from a failed install (rollback)
        #[arg(long)]
        rollback: bool,
        /// Launchd label (from config/env when omitted)
        #[arg(long)]
        label: Option<String>,
        /// Backend passed to `staged`
        #[arg(long)]
        backend: Option<String>,
        /// Path to the staged binary
        #[arg(long)]
        program: Option<PathBuf>,
        /// Control socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// LaunchAgents directory override
        #[arg(long)]
        launch_agents_dir: Option<PathBuf>,
    },
    /// Provision, plan, verify or remove the stage account and golden home via helper plans
    Account {
        /// Render the exact helper steps without executing (dry-run)
        #[arg(long)]
        plan: bool,
        /// Alias for --plan
        #[arg(long)]
        dry_run: bool,
        /// Remove/rollback the stage account (requires helper approval)
        #[arg(long)]
        uninstall: bool,
        /// Roll back a failed provision by removing the created account
        #[arg(long)]
        rollback: bool,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        uid: Option<u32>,
        #[arg(long)]
        full_name: Option<String>,
        #[arg(long)]
        profile_hash: Option<String>,
        #[arg(long)]
        golden_tag: Option<String>,
        #[arg(long = "disable-label")]
        disable_label: Vec<String>,
    },
}

#[derive(Subcommand)]
enum HelperCmd {
    /// Plan one narrow helper operation and print shell-free argv
    Plan {
        #[arg(
            long,
            value_parser = [
                "create",
                "remove",
                "seed-golden",
                "reset-home",
                "verify-account",
                "verify-account-absent",
                "verify-golden",
                "snapshot-baseline",
                "restore-baseline",
                "verify-baseline",
                "logout-stage-session",
                "firewall",
                "tcc"
            ]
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

fn ensure_private_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            stage_platform::store::ensure_private_dir(parent)?;
        }
    }
    Ok(())
}

fn create_bundle(cfg: &Config, name: &str, shadow: bool) -> Result<Bundle> {
    let root = cfg
        .evidence_root()
        .join(if shadow { "shadow" } else { "runs" });
    let dir = root.join(format!("{}-{}", stage_core::stamp(), name));
    stage_platform::store::ensure_private_dir(&dir)?;
    Ok(Bundle { dir })
}

fn run_job(
    cfg: &Config,
    mode: Mode,
    name: &str,
    script: &str,
    timeout_s: u64,
) -> Result<job::JobResult> {
    stage_platform::store::ensure_private_dir(&job::audit_dir(cfg))?;
    Ok(job::run(cfg, mode, name, script, timeout_s)?)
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
    let path = events_path(cfg);
    ensure_private_parent(&path)?;
    let now_unix = now().max(0) as u64;
    append_event(&path, category, stage, action, actor, ok, detail, now_unix)?;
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

static CLI_CONFIG: OnceLock<Config> = OnceLock::new();
static CLI_REDACTOR: OnceLock<Redactor> = OnceLock::new();
static EMERGENCY_REDACTOR: OnceLock<Redactor> = OnceLock::new();

fn configured_config() -> Option<&'static Config> {
    CLI_CONFIG.get()
}

fn configured_redactor() -> &'static Redactor {
    if let Some(redactor) = CLI_REDACTOR.get() {
        return redactor;
    }
    EMERGENCY_REDACTOR.get_or_init(|| {
        // No redactor means nothing may be printed: exit with the code only (fail closed).
        stage_platform::config::neutral_redactor().unwrap_or_else(|error| {
            eprintln!("stage: {}", error.code);
            std::process::exit(i32::from(error.code.exit()))
        })
    })
}

enum InitFailure {
    Config(Box<StageError>),
    Stagefile(StagefileError),
}

fn init_cli_process(cli: &Cli) -> std::result::Result<(), InitFailure> {
    let loaded = stage_platform::config::load_optional_with_redactor(cli.config.as_deref())
        .map_err(|e| InitFailure::Config(Box::new(e)))?;
    // Fresh install: no configured identities yet, so only generic rules (and any Stagefile
    // identities below) apply; commands that need a stage config report that themselves.
    let (cfg, mut redactor) = match loaded {
        Some((cfg, redactor)) => (Some(cfg), redactor),
        None => (
            None,
            stage_platform::config::neutral_redactor()
                .map_err(|e| InitFailure::Config(Box::new(e)))?,
        ),
    };
    // Commands that consume the Stagefile report its failure in their own result shape; every
    // other command fails here rather than silently running with a weaker redactor.
    let owns_manifest = matches!(
        cli.cmd,
        Cmd::Modes { .. }
            | Cmd::Plan { .. }
            | Cmd::Validate { .. }
            | Cmd::Lock { .. }
            | Cmd::Test { .. }
            | Cmd::Doctor { .. }
    );
    match discover_manifest(None) {
        // No Stagefile in scope: nothing to layer onto the redactor.
        Err(error)
            if error
                .errors
                .iter()
                .all(|e| e.code == ErrorCode::ConfigManifestNotFound) => {}
        Err(_) if owns_manifest => {}
        Err(error) => return Err(InitFailure::Stagefile(error)),
        Ok(discovered) => match stage_project::load_discovered(discovered) {
            Ok(loaded) => {
                match stage_platform::config::redactor_with_manifest(
                    redactor.clone(),
                    &loaded.manifest,
                    &loaded.root,
                ) {
                    Ok(layered) => redactor = layered,
                    // An unreadable configured secret is never a weaker redactor, whichever
                    // command owns the manifest.
                    Err(error) => return Err(InitFailure::Config(Box::new(error))),
                }
            }
            Err(_) if owns_manifest => {}
            Err(error) => return Err(InitFailure::Stagefile(error)),
        },
    }
    if let Some(cfg) = cfg {
        CLI_CONFIG.get_or_init(|| cfg);
    }
    CLI_REDACTOR.get_or_init(|| redactor);
    Ok(())
}

fn emit_envelope(
    json: bool,
    ndjson: bool,
    envelope: &ErrorEnvelope,
    human: impl FnOnce(&Value) -> String,
) -> i32 {
    emit_envelope_with_redactor(configured_redactor(), json, ndjson, envelope, human)
}

fn emit_envelope_with_redactor(
    redactor: &Redactor,
    json: bool,
    ndjson: bool,
    envelope: &ErrorEnvelope,
    human: impl FnOnce(&Value) -> String,
) -> i32 {
    let code = i32::from(envelope.exit_code());
    let value = redact_envelope_value(redactor, envelope.to_json());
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
    client::verify_daemon_peer(&s, &path)?;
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

fn command_operation(cmd: &Cmd) -> &'static str {
    match cmd {
        Cmd::Modes { .. } => "stage.modes",
        Cmd::Plan { .. } => "stage.plan",
        Cmd::Validate { .. } => "stage.validate",
        Cmd::Lock { .. } => "stage.lock",
        Cmd::Test { .. } => "stage.test",
        Cmd::Doctor { .. } => "stage.doctor",
        Cmd::Setup { .. } => "stage.setup",
        Cmd::Selftest { .. } => "stage.selftest",
        _ => "stage",
    }
}

fn command_failure_envelope(cli: &Cli, error: &anyhow::Error) -> ErrorEnvelope {
    let (errors, result) = if let Some(stagefile_error) = error.downcast_ref::<StagefileError>() {
        (
            stagefile_error.errors.clone(),
            stagefile_error.result.clone(),
        )
    } else if let Some(legacy_error) = error.downcast_ref::<stage_core::Error>() {
        (vec![from_legacy_error(legacy_error)], None)
    } else if let Some(stage_error) = error.chain().find_map(|cause| {
        cause
            .downcast_ref::<stage_core::error::StageError>()
            .cloned()
    }) {
        (vec![stage_error], None)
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
    ErrorEnvelope::failure_with(
        RunContext::deterministic(command_operation(&cli.cmd)),
        errors,
        CleanupReport::not_required(),
        PartialState::none(),
        Vec::new(),
        EvidenceRef::default(),
        result,
    )
}

fn main() {
    stage_engine::spawn_gate::dispatch_if_gate_invocation();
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
            let envelope = command_failure_envelope(&cli, &error);
            emit_envelope(cli.json, cli.ndjson, &envelope, |_| String::new())
        }
    };
    std::process::exit(code);
}

fn daemon_errors(response: &Value) -> Vec<StageError> {
    if let Some(errors) = response.get("errors").and_then(Value::as_array) {
        let parsed: Vec<StageError> = errors
            .iter()
            .filter_map(|value| serde_json::from_value::<StageError>(value.clone()).ok())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
        if let Some(first) = errors.first() {
            let code = first
                .get("code")
                .and_then(Value::as_str)
                .and_then(ErrorCode::from_code)
                .unwrap_or(ErrorCode::HarnessInternalError);
            let message = first
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("daemon operation failed")
                .to_owned();
            return vec![StageError::new(code, Phase::Report, message)];
        }
    }
    vec![StageError::new(
        ErrorCode::HarnessInternalError,
        Phase::Report,
        "daemon operation failed without a canonical error",
    )]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandTopologyClass {
    /// Offline/local utility or an operation with a local state path; daemon preferred when present.
    Local,
    /// Host transport/lifecycle: remote-controller config uses v0, local v2 uses the daemon.
    HostTransport,
    /// Meaningful only against the local v2 daemon; invalid with remote-controller config.
    LocalDaemonOnly,
}

fn command_topology_class(cmd: &Cmd) -> CommandTopologyClass {
    match cmd {
        Cmd::Runs { .. } | Cmd::Logs { .. } | Cmd::Selftest { .. } | Cmd::Daemon { .. } => {
            CommandTopologyClass::LocalDaemonOnly
        }
        Cmd::Status { .. }
        | Cmd::Up { .. }
        | Cmd::Viewer { .. }
        | Cmd::MirrorInput
        | Cmd::Down { .. }
        | Cmd::Reset { .. }
        | Cmd::Exec { .. }
        | Cmd::Shot { .. }
        | Cmd::Click { .. }
        | Cmd::Move { .. }
        | Cmd::Drag { .. }
        | Cmd::Type { .. }
        | Cmd::Key { .. }
        | Cmd::Combo { .. }
        | Cmd::Unlock
        | Cmd::Deploy { .. }
        | Cmd::Watch { .. }
        | Cmd::Snap { .. }
        | Cmd::Diff { .. }
        | Cmd::Run { .. }
        | Cmd::Push { .. }
        | Cmd::SyncSrc { .. }
        | Cmd::Install { .. } => CommandTopologyClass::HostTransport,
        Cmd::Shadow {
            action: ShadowCmd::Run { .. },
        } => CommandTopologyClass::HostTransport,
        _ => CommandTopologyClass::Local,
    }
}

fn load_optional_topology_config(cli: &Cli) -> Result<Option<Config>> {
    let path = cli
        .config
        .clone()
        .unwrap_or_else(stage_platform::config::default_path);
    if !path.is_file() && cli.config.is_none() {
        return Ok(None);
    }
    Ok(configured_config().cloned())
}

fn topology_error_envelope(cli: &Cli, code: ErrorCode, message: String) -> i32 {
    let operation = command_operation(&cli.cmd);
    let error = StageError::new(code, Phase::Preflight, message);
    let envelope = failure_envelope(operation, None, vec![error], None);
    print_envelope(cli, &envelope, |_| String::new())
}

fn daemon_unavailable_exit(cli: &Cli) -> i32 {
    topology_error_envelope(
        cli,
        ErrorCode::DaemonUnavailable,
        format!(
            "staged daemon is unavailable for {}; start the local v2 daemon (`staged` via `stage setup daemon`) or configure remote-controller [mac].ssh_host",
            command_operation(&cli.cmd)
        ),
    )
}

fn config_conflict_exit(cli: &Cli, message: String) -> i32 {
    topology_error_envelope(cli, ErrorCode::ConfigOptionConflict, message)
}

fn reject_remote_local_daemon_only(cli: &Cli) -> Result<Option<i32>> {
    let Some(cfg) = load_optional_topology_config(cli)? else {
        return Ok(None);
    };
    if cfg.host_topology() == stage_core::config::HostTopology::RemoteControllerV0 {
        return Ok(Some(config_conflict_exit(
            cli,
            format!(
                "{} is a local-v2-daemon operation but host config selects remote-controller [mac].ssh_host; remove ssh_host for local v2 or use the remote-controller command",
                command_operation(&cli.cmd)
            ),
        )));
    }
    Ok(None)
}

fn real_main(cli: &Cli) -> Result<i32> {
    if let Err(failure) = init_cli_process(cli) {
        let operation = command_operation(&cli.cmd);
        let envelope = match failure {
            InitFailure::Config(error) => failure_envelope(operation, None, vec![*error], None),
            InitFailure::Stagefile(error) => stagefile_failure_envelope(operation, None, error),
        };
        return Ok(print_envelope(cli, &envelope, |_| String::new()));
    }
    let topology_class = command_topology_class(&cli.cmd);
    let mut preloaded_config: Option<Config> = None;
    if topology_class == CommandTopologyClass::LocalDaemonOnly {
        if let Some(code) = reject_remote_local_daemon_only(cli)? {
            return Ok(code);
        }
    }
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
    if topology_class == CommandTopologyClass::HostTransport {
        let loaded = load_optional_topology_config(cli)?;
        let topology = loaded
            .as_ref()
            .map(Config::host_topology)
            .unwrap_or(stage_core::config::HostTopology::LocalV2);
        match topology {
            stage_core::config::HostTopology::RemoteControllerV0 => {
                // Topology is derived from config, never from daemon reachability: v0 transport
                // commands run legacy paths even if a local daemon happens to be present.
                preloaded_config = loaded;
            }
            stage_core::config::HostTopology::LocalV2 => match try_daemon_command(cli)? {
                Some(code) => return Ok(code),
                None => {
                    if client::DaemonClient::connect(cli.socket.as_deref(), cli.owner.as_deref())?
                        .is_none()
                    {
                        return Ok(daemon_unavailable_exit(cli));
                    }
                    return Ok(config_conflict_exit(
                            cli,
                            format!(
                                "{} has no local-v2 daemon operation; configure remote-controller [mac].ssh_host or use the v2 test/daemon workflow",
                                command_operation(&cli.cmd)
                            ),
                        ));
                }
            },
        }
    } else if topology_class == CommandTopologyClass::LocalDaemonOnly
        && matches!(cli.cmd, Cmd::Runs { .. })
    {
        if let Some(code) = try_daemon_command(cli)? {
            return Ok(code);
        }
        return Ok(daemon_unavailable_exit(cli));
    } else if let Some(code) = try_daemon_command(cli)? {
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
        follow,
        limit,
    } = &cli.cmd
    {
        if *follow {
            let error = StageError::new(
                ErrorCode::RequestInvalid,
                Phase::Parse,
                "logs --follow is not implemented; use `stage events --follow` for live events",
            );
            let envelope = failure_envelope("stage.logs", None, vec![error], None);
            return Ok(print_envelope(cli, &envelope, |_| String::new()));
        }
        let component = component
            .as_deref()
            .unwrap_or(stage_core::api::DEFAULT_LOG_COMPONENT);
        if component == "daemon" {
            let state_root = stage_engine::roots::EngineRoots::from_env().state_root;
            let path = state_root.join("logs").join("daemon.ndjson");
            let lines =
                match stage_platform::evidence_ops::read_ndjson_tail(&path, limit.unwrap_or(50)) {
                    Ok(lines) => lines,
                    Err(error) => {
                        let envelope = failure_envelope("stage.logs", None, vec![error], None);
                        return Ok(print_envelope(cli, &envelope, |_| String::new()));
                    }
                };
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
                let redacted = redact_envelope_value(configured_redactor(), envelope.to_json());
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
        install_layout,
        bundle,
        fix,
    } = &cli.cmd
    {
        return cmd_doctor(
            cli,
            DoctorArgs {
                offline: *offline,
                online: *online,
                deep: *deep,
                mode_arg: mode.as_deref(),
                install_layout_arg: install_layout.as_deref(),
                bundle_out: bundle.as_deref(),
                fix: *fix,
            },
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
    if let Cmd::Setup { action } = &cli.cmd {
        return Ok(setup::cmd_setup(cli, action));
    }
    if let Cmd::Selftest {
        enable_selftest,
        stage,
        mode,
    } = &cli.cmd
    {
        return Ok(selftest::run_selftest(
            cli,
            *enable_selftest,
            stage.as_deref(),
            mode,
        ));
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
    let cfg = match preloaded_config {
        Some(cfg) => cfg,
        None => configured_config()
            .cloned()
            .ok_or_else(|| anyhow!("CLI config state not initialized"))?,
    };
    match &cli.cmd {
        Cmd::Profile { .. } => bail!("profile command must be handled before loading config"),
        Cmd::Doctor { .. } => bail!("doctor command must be handled before loading config"),
        Cmd::Modes { .. } => bail!("modes command must be handled before loading config"),
        Cmd::Plan { .. } => bail!("plan command must be handled before loading config"),
        Cmd::Validate { .. } => bail!("validate command must be handled before loading config"),
        Cmd::Lock { .. } => bail!("lock command must be handled before loading config"),
        Cmd::Test { .. } => bail!("test command must be handled before loading config"),
        Cmd::Setup { .. } => bail!("setup command must be handled before loading config"),
        Cmd::Selftest { .. } => bail!("selftest command must be handled before loading config"),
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
                    ensure_private_parent(&path)?;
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
                    ensure_private_parent(&path)?;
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
                    ensure_private_parent(&path)?;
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
                    ensure_private_parent(&path)?;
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
                    ensure_private_parent(&path)?;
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
                    ensure_private_parent(&path)?;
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
                    ensure_private_parent(&path)?;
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
                    ensure_private_parent(&path)?;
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
                    "verify-account" => HelperOp::VerifyStageAccount {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                    },
                    "verify-account-absent" => HelperOp::VerifyStageAccountAbsent {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                    },
                    "verify-golden" => HelperOp::VerifyGoldenHome {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                        golden_home_tag: required_helper_arg(golden_tag, "--golden-tag")?,
                    },
                    "snapshot-baseline" => HelperOp::SnapshotBaseline {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                    },
                    "restore-baseline" => HelperOp::RestoreBaseline {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                    },
                    "verify-baseline" => HelperOp::VerifyBaseline {
                        account: required_helper_arg(account, "--account")?,
                        uid,
                    },
                    "logout-stage-session" => HelperOp::LogoutStageSession {
                        account: required_helper_arg(account, "--account")?,
                        uid,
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
                    format!(
                        "{}\nargv: {}",
                        plan.summary,
                        stage_core::shellquote::quote_argv(&plan.argv)
                    )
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
                let text = serde_json::to_string_pretty(&verdict)?;
                stage_platform::store::write_atomic_user(path, text.as_bytes())?;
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
            let r = run_job(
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
            let b = create_bundle(&cfg, name, false)?;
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
            let r = run_job(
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
            let j = run_job(&cfg, Mode::Apply, "install-runner", &s, 60);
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
    let r = run_job(cfg, Mode::Apply, "push", &script, timeout);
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
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let has_parent = !parent.as_os_str().is_empty();
    if has_parent {
        stage_platform::store::ensure_private_dir(parent)
            .map_err(|error| anyhow!("{}: {}", error.code.as_str(), error.message))?;
    }
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(anyhow!(
                "another daemon is already listening on {}",
                path.display()
            ));
        }
        if has_parent {
            stage_platform::store::verify_private_dir(parent)
                .map_err(|error| anyhow!("{}: {}", error.code.as_str(), error.message))?;
        }
        std::fs::remove_file(path)?;
    }
    if has_parent {
        stage_platform::store::verify_private_dir(parent)
            .map_err(|error| anyhow!("{}: {}", error.code.as_str(), error.message))?;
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
    fn machine_state_parser_rejects_empty_malformed_and_truncated_outputs() {
        let valid = "volume=50\naudio_out=Built-in\naudio_in=BuiltIn\nkey_mapping=\ntrackpad_driver=\nkeyboard_backlight=1\nstage_display_assertions=\n~brightness_millinits=500\n";
        let parsed = super::parse_machine_state_output(valid).expect("valid machine state");
        assert_eq!(parsed.get("volume").map(String::as_str), Some("50"));
        for (name, output) in [
            ("empty", ""),
            ("truncated", "volume=50\naudio_out=BuiltIn\n"),
            ("malformed", "volume=50\nnot-a-key-value\n"),
            ("unknown", format!("{valid}extra=1\n").as_str()),
        ] {
            assert!(
                super::parse_machine_state_output(output).is_err(),
                "machine state {name} must be rejected"
            );
        }
    }

    #[test]
    fn record_event_reports_append_failure() {
        let base = if cfg!(target_os = "macos") {
            std::path::PathBuf::from("/private/tmp")
        } else {
            std::path::PathBuf::from("/tmp")
        };
        let root = base.join(format!(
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
            error
                .chain()
                .find_map(|cause| cause.downcast_ref::<stage_core::error::StageError>())
                .is_some(),
            "{error}"
        );
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;
    use std::sync::Mutex;

    fn accept_with_timeouts(listener: &UnixListener) -> Option<UnixStream> {
        let (stream, _) = listener.accept().ok()?;
        // Configure timeouts immediately after accept, before any request or read.
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .ok()?;
        Some(stream)
    }

    #[test]
    fn foreign_daemon_peer_is_canonical_policy_peer_denied_without_local_fallback() {
        let root = stage_test_support::short_temp_root().unwrap();
        let socket = root.join("control.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let received: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let server_received = Arc::clone(&received);
        let server = std::thread::spawn(move || {
            let Some(mut stream) = accept_with_timeouts(&listener) else {
                return;
            };
            let mut buffer = [0u8; 64];
            let read = stage_core::io_retry::read(&mut stream, &mut buffer).unwrap_or(0);
            server_received
                .lock()
                .unwrap()
                .extend_from_slice(&buffer[..read]);
        });
        // The test owns its config: it never reads the developer's HOME or STAGE_CONFIG.
        let config = root.join("stage.toml");
        std::fs::write(
            &config,
            format!(
                "[mac]\nssh_host = \"lab-host\"\nvnc_host = \"192.0.2.10\"\nvnc_port = 5900\nconsole_user = \"console-user\"\nlab_dir = \"dev/stage-lab\"\n[stage]\nname = \"demo\"\naccount = \"stage-user\"\nuid = 502\nsecret_file = \"{secret}\"\nshared = \"/Users/Shared/demo-lab\"\nevidence = \"{evidence}\"\n[shadow]\nenabled = false\n",
                secret = root.join("secret").display(),
                evidence = root.join("evidence").display(),
            ),
        )
        .unwrap();
        let expected = stage_platform::unix::current_uid().unwrap().wrapping_add(1);
        client::set_expected_uid_override(Some(expected));
        let cli = Cli::try_parse_from([
            "stage",
            "--json",
            "--config",
            config.to_str().unwrap(),
            "--socket",
            socket.to_str().unwrap(),
            "modes",
        ])
        .unwrap();
        let result = real_main(&cli);
        client::set_expected_uid_override(None);
        let error = result.expect_err("foreign daemon must fail instead of running offline modes");
        let envelope = command_failure_envelope(&cli, &error);
        assert!(!envelope.ok);
        assert_eq!(envelope.errors[0].code, ErrorCode::PolicyPeerDenied);
        assert_eq!(envelope.exit_code(), 97);
        assert_eq!(envelope.operation, "stage.modes");
        assert!(envelope.errors[0].message.contains("peer uid"));
        server.join().unwrap();
        assert!(
            received.lock().unwrap().is_empty(),
            "foreign daemon must receive no hello or request bytes"
        );
        drop(root);
    }
}
