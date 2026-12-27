# Area 04 — Runtime, Daemon, Session, Account and Concurrency Architecture

Status: planning draft. Grounded in the current Stage workspace (`crates/stage`, `crates/stage-core`,
`crates/stage-helper`, `crates/stage-input`, `crates/stage-rfb`, `mac/`) and `docs/SPEC.md`.

## 1. Scope and objectives

This area owns the production runtime that turns a validated manifest and mode profile into a
running, observable and deterministically disposable test environment on a macOS host. It covers:

- crate, module and process boundaries between CLI, daemon, viewer/capture, engine, macOS backend
  and privileged helper;
- the mode-backend interface used by Shadow, Twin and Bare without mode branches above it;
- explicit lifecycle state machines, operation journal and idempotence;
- host/stage/viewer/workspace leases, locks and ownership;
- stage account provisioning, golden-home reset and teardown;
- session login/logout and login-quorum safety, including the Bare recovery guard;
- generic process/job supervision with timeouts, signals and cancellation;
- workspace/fixture lifecycle;
- crash/restart reconciliation;
- multi-stage concurrency and the single console panel;
- cleanup ordering and post-cleanup verification;
- migration from the current single-stage `stage daemon` / `stage` CLI.

Outcomes required: no operation can silently leave a logged-in stage, a dropped viewer, an
unrestored label override, an orphan process, a held lease or a half-cleaned workspace; every
mutation is attributable to an operation ID and recoverable after a daemon or host restart; every
mode is independently runnable through the same operations.

## 2. Non-goals and deferred items

- No GUI; only stable RPC/CLI/JSON contracts a future GUI will consume.
- No SIP modification by Stage; Bare onboarding only verifies and reports posture.
- No remote multi-host scheduler, distributed queue or SSH control plane in v1: the runtime is
  macOS-host-only and local. All runtime processes run on the Mac; Linux remains CI/dev for
  `stage-core`/fake backends only. Remote access, if ever added, is a separate transport feature.
- No automatic OS update handling beyond drift detection in `stage doctor`.
- No change to `stage-rfb` wire protocol or ARD authentication here.
- No app-specific hooks (reference profiles live in Area 03/09, not the runtime core).

## 3. Normative requirements

- **R1** The daemon MUST be the only owner of live lifecycle state; CLI and future GUI MUST be
  stateless clients of daemon operations (local pure helpers excepted).
- **R2** Every mutating operation MUST have a unique `op_id` and optional client
  `idempotency_key`; repeating the same key MUST return the existing operation/result without
  re-executing side effects.
- **R3** State transitions MUST follow Section 4.3. Invalid transitions MUST fail with
  `lifecycle.invalid_transition` before any external side effect.
- **R4** A transition MUST hold the per-stage lock; host-wide mutating steps MUST also hold the
  host lease. Lease conflict MUST return `policy.lease_conflict` with holder metadata and lock
  contention `daemon.busy`, never block indefinitely.
- **R5** `ready` and `running` MUST imply a healthy session binding for the stage and a connected,
  verified viewer owned by the current daemon/viewer epoch, except Shadow, where they imply a
  passing preflight, active console watch and held shadow lock.
- **R6** No job/target MAY start unless state is `ready` or `running` and the session/viewer epoch
  matches the one recorded at readiness.
- **R7** All profiles MUST reject any Area 06 protected login-quorum/session/capture label and
  runtime process identity at validation and again at apply time. Bare MUST hold an operator
  consent record, a verified baseline snapshot and the pre-login restore guard on any failed
  login before any further login attempt.
- **R8** Stage MUST NEVER act on the console account, console session, console documents or
  user-installed apps except through declared, read-only Shadow/watch probes.
- **R9** Privileged operations MUST go through the allowlisted helper/guard protocol; no raw root
  shell, no shell interpolation, no automatic admin escalation.
- **R10** Cleanup MUST run in the fixed order of Section 4.12 and end with verification; partial
  cleanup MUST be reported as `cleanup.incomplete`, never as success.
- **R11** Daemon restart MUST NOT silently log a stage in or out, and MUST NOT claim health it has
  not re-verified.
- **R12** All external calls (local RFB, helper, process wait) MUST have explicit timeouts and
  cancellation; no unbounded wait. No network listener or remote shell is part of the runtime.

## 4. Contracts and data models

### 4.1 Crate, module and process boundaries

| Unit | Kind | Responsibilities | Must not |
|---|---|---|---|
| `stage-core` (existing) | pure library | config, manifest/profile types, errors, state enums, lease/lock algorithms, registry, approvals, guard, evidence schemas, RPC DTOs | perform network/process I/O or contain platform calls |
| `stage-engine` (new crate) | pure orchestration library | operation journal, lifecycle reducer, scheduler/capacity, workspace/fixture lifecycle, cleanup planner, supervisor contract, traits for backends/probes/helpers | call macOS directly; hold global state |
| `stage-macos` (new crate) | platform backend | account/session provider, launchd/SIP/quorum probes, trim apply/restore, TCC permission setup/seeding, viewer/input driver over `stage-rfb`, helper client, console read-only probes | touch console user/apps; own lifecycle state |
| `staged` (new binary crate, replacing in-CLI daemon) | per-user daemon process on the Mac (LaunchAgent) | RPC server, host scheduler, engine host, operation journal owner, spawns/supervises `stage-viewerd` | block on unbounded I/O; hold root |
| `stage-viewerd` (new binary) | per-stage viewer process on the Mac | owns exactly one RFB/Screen Sharing connection and capture/input, exposes local control socket, re-attachable across daemon restarts | decide logins/logouts or leases |
| `stage` CLI (existing binary) | local client | argument parsing, thin RPC calls, local pure helpers, exit-code mapping | keep hidden lifecycle state |
| `stage-driver` / `stage-driverd` (Area 05) | local client + in-session per-run agent | driver protocol/CLI; runs as target account for launch/AX/capture/input | hold leases or root |
| `stage-helper` (existing) | macOS privileged LaunchDaemon | allowlisted account, home, label, TCC and firewall ops via plans and approvals | root shell; arbitrary argv |
| `stage-guard` (new, shipped with helper) | root pre-login LaunchDaemon | reads Area 06 journal/baseline and runs `restore-trim` before loginwindow on boot/on demand | network, tests, arbitrary labels |
| `stage-input` (existing) | in-session internal tool/library | real HID/input warm-up and actions inside the stage session | drive sessions/accounts |
| `stage-rfb` (existing) | library | RFB client, auth, framebuffer, input encoding | lifecycle decisions |

Module boundaries inside `stage-engine`: `ops` (journal/idempotence), `lifecycle` (reducer),
`locks` (lease/lock traits), `scheduler` (capacity + console exclusivity), `supervisor`,
`workspace`, `fixtures`, `cleanup`, `recovery`, `backend` (traits).

### 4.2 Daemon and CLI split

- `staged` listens on a per-user Unix socket
  (`$XDG_RUNTIME_DIR/stage/control.sock`, fallback under state dir, mode 0600). One daemon per
  macOS host/user session owns all stages; a legacy `<name>.sock` endpoint is served as a
  compatibility alias during migration.
- Operation request: `{"op","id","idempotency_key","owner","params"}` plus mandatory `hello`
  negotiation (Area 07 protocol v2). Result/failure responses use the single Area 01/07 envelope
  (`ok`, `id`, `protocol_version`, `result` or `errors[]`/`primary_error_id`/`error`/`error_code`
  compatibility) plus `op_id`, `state`, event cursor.
- Mutations return an `op_id` and terminal snapshot immediately unless `wait:true` (bounded wait);
  long jobs stream as NDJSON events from a cursor.
- The CLI renders human text client-side; JSON is the daemon DTO verbatim. Viewer ops are
  forwarded by `staged` to `stage-viewerd`; the daemon remains the policy gate.

### 4.3 Lifecycle state machine

Persisted per stage (`StageRuntime`, schema versioned) and mirrored into the registry summary:

```json
{
  "schema_version": 1,
  "stage": "demo",
  "state": "ready",
  "epoch": 12,
  "active_op": null,
  "session": {"login_epoch": 1760000000, "taint": []},
  "viewer": {"generation": 3, "owner_pid": 8102, "connected_since": 1760000010, "capture_ok": true},
  "profile_hash": "…",
  "sip_posture": "full",
  "bare_guard": {"baseline_hash": "…", "restored": true},
  "last_error": null,
  "updated_at_unix": 1760000010
}
```

States and meaning:

| State | Meaning | Accepts jobs |
|---|---|---|
| `idle` | registered/provisioned, no session and no cleanup pending | no |
| `down` | confirmed no session, no viewer, labels baseline, locks released | no |
| `starting` | operation in progress toward a usable environment | no |
| `up` | session (or Shadow binding) and viewer established, readiness not yet proven | no |
| `ready` | all readiness probes passed; idle and healthy | yes |
| `running` | one or more targets/jobs executing; capture/input still allowed | yes |
| `stopping` | down/reset/destroy cleanup in progress | no (drain first) |
| `failed` | operation or health check failed; reason/step recorded; no jobs | no |
| `recovering` | repair/reset/restore in progress | no |

Transitions (guards in parentheses; every transition emits `stage.transitioned` with from/to/op):

| From | To | Trigger / guard |
|---|---|---|
| `idle` | `starting` | `up` (preflight + validated manifest) |
| `idle` | `stopping` | `destroy` |
| `idle` | `recovering` | `repair` (re-provision golden home) |
| `down` | `starting` | `up` |
| `down` | `recovering` | `reset` / `recover` |
| `down` | `stopping` | `destroy` |
| `starting` | `up` | session acquired and viewer attached |
| `up` | `ready` | all readiness probes pass within timeout |
| `starting`/`up` | `failed` | preflight, login, viewer or probe failure |
| `starting`/`up` | `recovering` | failure class requires rollback/reset (e.g. login-quorum abort) |
| `ready` | `running` | first job/target admitted |
| `ready` | `stopping` | `down` / `reset` / `destroy` (stage lock, lease; no active jobs) |
| `ready` | `failed` | health violation (viewer drop, capture broken, taint, quorum loss) |
| `ready` | `recovering` | auto-reset policy on recoverable taint |
| `running` | `ready` | last job exited; session still healthy |
| `running` | `failed` | job infrastructure failure or health violation |
| `running` | `stopping` | `down --force` after supervisor cancellation and explicit human/approved force |
| `running` | `recovering` | forced reset policy |
| `stopping` | `down` | cleanup order complete and verified |
| `stopping` | `idle` | destroy verified and record deregistered |
| `stopping` | `failed` | cleanup verification failed (`cleanup.incomplete`) |
| `failed` | `recovering` | `recover`/`reset` |
| `failed` | `stopping` | `down` or `destroy` |
| `recovering` | `down` | recovery finished with no session |
| `recovering` | `ready` | recovery re-established and verified session (reset path) |
| `recovering` | `failed` | recovery failed, including failed Bare restore |

Invariants: (I1) one active op per stage, enforced by stage lock; (I2) an op from a stale daemon
epoch cannot mutate state; (I3) `ready`/`running` imply viewer generation or Shadow preflight
valid; (I4) `running` implies at least one live supervised entry in the process ledger; (I5)
`down` implies verified absence of session, viewer, stage processes and non-baseline labels; (I6)
`failed` always carries `error_code`, failed step and `retryable`; (I7) transitions are persisted
atomically before external side effects advance to the next phase.

### 4.4 Leases, locks and ownership

| Lock | Scope | File/mechanism | Held by | Notes |
|---|---|---|---|---|
| Host lease | host-wide mutations, Shadow runs, login/logout, profile apply | `host.lease.json` atomic write (generalizes legacy `mac.lease.json`) | operation | owner `<stage>:<op_id>`, reason, TTL, expiry; same-owner renew; conflicts return `policy.lease_conflict` |
| Stage lock | per-stage transitions | `locks/stage-<name>.lock` (`flock`) | operation | non-blocking; holder info in file; released on process death |
| Viewer ownership | per-stage RFB connection | `stage-viewerd` PID/epoch file + control socket | viewer process | daemon re-attaches by epoch; new viewer refused while lease live |
| Shadow console lock | single console-panel use | existing shadow lock semantics | shadow op | mutually exclusive with any other stage transition on host |
| Workspace lock | per-stage workspace mutation | `workspaces/<stage>/.lock` | job/cleanup | prevents fixture/sync replacing live cwd |
| Helper operation | idempotent privileged op | helper ledger `helper-ledger.jsonl` keyed by `op_id` | `stage-helper` | repeat returns recorded result |

Ownership rules: lock acquisition order is host → stage → workspace (never reversed); lock wait
timeouts are explicit and return `policy.lease_conflict` (host lease) or `daemon.busy`
(stage/workspace lock) with holder, expiry and remediation; locks are never implicitly stolen
except lease TTL expiry after a probe confirms the holder is dead and no stage
session/job exists; the process ledger (`processes.jsonl`) records pid, pgid, start time, argv hash
and owner op so PID reuse can never cause a wrong kill.

### 4.5 Mode backend interface

```rust
pub trait ModeBackend {
    fn mode(&self) -> Mode;
    fn capabilities(&self) -> CapabilitySet;
    fn check_plan(&self, plan: &ModePlan) -> Result<(), Vec<RuleViolation>>;
    fn prepare(&self, ctx: &OpCtx) -> Result<PreparedMode, StageError>;
    fn acquire_session(&self, ctx: &OpCtx, p: &PreparedMode) -> Result<SessionBinding, StageError>;
    fn verify_ready(&self, ctx: &OpCtx, s: &SessionBinding) -> Result<Readiness, StageError>;
    fn start_viewer(&self, ctx: &OpCtx, s: &SessionBinding) -> Result<ViewerBinding, StageError>;
    fn teardown(&self, ctx: &OpCtx, s: Option<&SessionBinding>) -> Result<TeardownReport, StageError>;
    fn recover(&self, ctx: &OpCtx, fault: &Fault) -> Result<RecoveryPlan, StageError>;
    fn verify_clean(&self, ctx: &OpCtx) -> Result<CleanVerify, StageError>;
}
```

Backends implement only session acquisition, display/input plumbing, capability checks and
profile/SIP enforcement (Area 02). The engine never branches on mode; it evaluates declarative
capability requirements before `starting`.

### 4.6 Account provisioning, reset and golden home

Provisioning is a durable sub-machine on the stage record: `absent → planned → account_created →
golden_seeded → runner_installed → provisioned`; any failure → `provision_failed` with no automatic
retry. Steps compile to idempotent helper ops (`create-account`, `seed-golden-home`,
`reset-home-from-golden`, `verify-account`, `verify-golden-home`); a repeat where account/uid match
returns `already_done`. Stages never touch the console account, reserved/system names, or admin
rights without an explicit approval. Golden home is a deterministic snapshot
(`golden_home_tag` + manifest hash) captured at provisioning; reset replaces the stage home from
it and re-applies profile/runner. Live state, logs and secrets never enter golden home. Reset and
destroy require a `down` or drained stage and verify via helper. Login credentials live outside
the repo in the host secret locator (macOS Keychain preferred, owner-only 0600 file fallback
referenced by host config) and never enter logs, events or evidence.

### 4.7 Session login/logout, login-quorum safety and Bare recovery guard

- `ProtectedCatalog` (single source Area 06, versioned per macOS build) enumerates labels and
  runtime process identities that MUST stay enabled (including proven
  `com.apple.SystemUIServer.agent`, loginwindow, WindowServer and session/capture services).
  Profile validation, trim compilation, helper execution and pre-apply checks reject any
  disable/bootout request that intersects it; unknown labels are rejected, not assumed safe.
- Login sequence: verify SIP posture/consent/login-safe record for Bare → verify protected-safe
  profile → snapshot relevant launchd state (Bare/Twin via helper `snapshot-baseline`) → apply
  toggles via helper (`apply-trim`; Bare uses valid operator consent record as authorization) →
  request session login → wait for session present (effective-uid probe) → verify quorum services
  and session stability for a settle window → `up`. Any timeout, immediate logout, missing quorum
  service or `SystemUIServer`-style login abort transitions to `recovering`, not a blind retry.
- Bare recovery guard: `stage-guard` (root LaunchDaemon shipped with `stage-helper`) owns the
  durable journal and baseline snapshot hash and runs before loginwindow on boot/on demand. Before
  any Bare trim is applied, the helper records a restorable baseline snapshot (`baseline_hash`)
  plus exact inverse argv plans. On login failure, recovery runs `restore-trim` (an allowlisted
  safety op allowed without human approval but always audited), verifies the restored hash
  against baseline, then transitions to `failed` with `session.login_quorum_failed` (details
  `restored: true`) or `cleanup.label_restore_failed`; remediation is
  `stage recover --mode bare --restore` then `stage doctor --fix`/`--json`. A second login attempt
  is allowed only after verified restore and at most once per operation. Stage never attempts to
  fix SIP or edit protected labels individually.
- Logout sequence: stop jobs/capture → restore baseline labels/verify → request logout → wait for
  session absence with timeout → verify no residual stage processes/watchdogs/baseline drift.
  Logout failure is never ignored.
- Shadow has no login/logout; `acquire_session` returns a console binding after preflight and the
  shadow lock, and teardown only stops its own watcher and releases the lock.

### 4.8 Viewer and capture ownership

`stage-viewerd` per stage is started by the daemon once session binding exists. It owns the single
persistent RFB connection, exposes `status`, `shot`, and input ops over a 0600 Unix socket, and
writes generation/session/login-epoch metadata. The daemon records the viewer generation at
`ready`. If the viewer process exits, the connection drops, capture turns black, or reconnection
would occur after the drop, the session is marked tainted (`viewer.dropped`, `viewer.capture_broken`) and
the stage transitions to `failed`; recovery is a reset, not a silent reconnect. Because the viewer
is a separate process, a `staged` restart can re-attach to the same viewer generation and keep the
session healthy if it reconnects within the viewer socket grace window.

### 4.9 Generic process and job supervisor

```rust
pub struct ProcessSpec {
    pub argv: Vec<String>,          // no implicit shell
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub timeout: Duration,
    pub kill_grace: Duration,       // SIGTERM → wait → SIGKILL
    pub output_limit_bytes: Option<u64>,
    pub scope: ProcessScope,        // Host | StageSession
}
pub struct ProcessResult {
    pub exit: Option<i32>,            // None when killed by signal
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration: Duration,
    pub output_ref: ArtifactRef,
}
```

Host processes run in their own process group with argv-exact spawn, bounded output and deadline
timer. Stage-session jobs use the existing runner queue protocol (atomic job file, result rc file)
extended with a cancel marker and per-job ID; supervisor cancellation writes the marker, waits the
grace period, then terminates only ledger-verified PIDs in the stage account. On timeout, cancel
and daemon shutdown the supervisor escalates SIGTERM → grace → SIGKILL for the process group and
records `timed_out`/`cancelled`. Every spawn is written to the process ledger before execution and
reaped/verified on restart.

### 4.10 Workspace and fixture lifecycle

Namespaces: canonical run root `/Users/Shared/stage/runs/<run_id>/` (`workspace/`, `artifacts/`,
`home/`, `tmp/`, `app-data/`, `fixtures/`, `driver/`, `meta/environment.json`) with
stage-account ACLs, plus host-side evidence staging under `<evidence_root>/staging/<run_id>/`
(Area 09). Lifecycle: `create → seed (workspace source + fixture_home into home/) → apply
(sync/build artifacts, cwd-safe) → run → archive artifacts → prune/remove`. A run workspace is
immutable during execution; sync refuses while a tracked process has cwd inside the destination.
Temp secrets and fixture credentials are removed on every terminal path. Fixture resets happen
only from clean templates; drift is reported as `fixture_dirty`.

### 4.11 Crash/restart recovery and idempotence

The journal (`journal.jsonl`, fsync/atomic append) records op create, phase start/end and state
transitions. On daemon start: load registry + journal → find non-terminal ops → mark their epoch
stale → read-only probe actual state (session present, viewer process/socket, labels/baseline,
process ledger liveness) → classify: resumable (cleanup steps can complete), needs-reset (session
or viewer tainted), or clean (`down`). Recovery never logs in automatically. `stopping` ops resume
cleanup idempotently; `starting`/`up` ops roll back to `down` or `recovering`; `ready`/`running`
stages stay intact only if viewer re-attach succeeds, otherwise tainted → `failed`/`recovering`
according to configured policy. Every recovery step is idempotent and keyed by `op_id`.

### 4.12 Cleanup ordering and verification

Fixed order on `down`, `reset` and `destroy`: (1) stop admitting jobs, cancel/drain tracked
processes; (2) stop capture/input and close viewer process; (3) restore labels/profile toggles to
baseline and verify; (4) log out and verify session absence; (5) stop Stage-started
watchdogs/probes; (6) archive artifacts, remove temporary secrets and workspaces per retention;
(7) run verification probes (no session, no viewer, no ledger-live stage process, baseline labels,
console snapshot diff, machine-state changes); (8) release shadow/stage locks and the host lease
only after steps 3/4/7 proved safe; otherwise retain the host lease with `attention_required`;
(9) persist final state/evidence. A step failure does not abort later safety steps; the op ends
`failed` with `cleanup.incomplete` and the list of failed steps. Evidence finalization still runs
when cleanup fails.

### 4.13 Concurrency, multiple stages and the console panel

- One daemon schedules N stages. Admission checks the host RAM budget against running/starting
  estimates (existing `check_concurrency_budget` logic) plus mode-specific floor.
- Host-wide steps (login, logout, profile apply/restore, watchdog control) hold the host lease;
  steady-state jobs only hold their stage lock and viewer ownership, so multiple stages can run
  jobs concurrently within budget.
- Console exclusivity: Shadow runs and any Shadow preflight hold the console lock and exclude all
  other transitions (a stage login causes a WindowServer stall burst that would contaminate
  panel/stall measurements). Only one stage may be in a host-mutating transition at a time.
- Duplicate client requests sharing an idempotency key join the existing operation; conflicting
  operations on a locked stage return `daemon.busy` or `policy.lease_conflict` with holder and
  expiry.

### 4.14 Privileged helper boundary

`stage-helper` and `stage-guard` are launchd daemons on macOS (minimal TCB, signed pinned). The
daemon submits `HelperRequest { op_id, op, args, plan_hash, approval_id?, consent_hash?,
expires_at }`; the helper recompiles/validates the plan through `stage-core::helper` and the Area
06 catalog, checks plan hash, approvals/consent, expiry and op-id idempotence, then executes an
argv array without a shell and records the result in its ledger. Canonical allowlisted ops:
`create-account`, `remove-account`, `seed-golden-home`, `reset-home-from-golden`,
`apply-firewall`, `seed-tcc-approval`, `snapshot-baseline`, `apply-trim`, `restore-trim`,
`verify-account`, `verify-golden-home`, `guard-status`, `uninstall` (signed local control).
`restore-trim` is a pre-approved safety op allowed without human approval (guard/owner always);
Bare `apply-trim` is authorized by a valid operator-created consent record bound to disclosure/
posture/profile/catalog/build, while non-Bare policy changes still use human approvals. The
helper never accepts arbitrary labels/commands, never edits SIP, and refuses non-macOS
`--execute` (existing behavior). Human-only approval/force operations use local TTY confirmation
bound to the action digest (Area 06/07/08); agents/MCP cannot self-approve.

## 5. Failure handling and edge cases

| Fault | Detection | Response / state |
|---|---|---|
| Login aborts / session never starts | session probe timeout, quorum probe miss | `recovering`: Bare/Twin restore labels, verify, `failed` with `session.start_failed`/`session.login_quorum_failed`; no retry loop |
| Bare restore fails | helper error or baseline hash mismatch | `failed` `cleanup.label_restore_failed`; host lease retained, `stage recover --mode bare --restore` / `stage doctor --fix` remediation |
| Viewer drop/capture black | viewer process exit, `capture_ok=false` | mark taint, `failed` `viewer.dropped`/`viewer.capture_broken`; reset required |
| Daemon crash mid-op | stale journal, epoch mismatch | reconcile by probe; rollback or resume cleanup; idempotent replay; report `daemon.restarted`/`daemon.state_stale` |
| Helper timeout/refusal | bounded helper RPC, exit 97 | op `failed` with refusal list (`policy.helper_op_unapproved`/`policy.approval_*`); no partial retry without new plan; safety rollback attempted where applicable |
| Job timeout/cancel | supervisor deadline/cancel | SIGTERM → grace → SIGKILL, ledger check, `timeout.test`/`cancel.requested` |
| Lease conflict | atomic read/compare | `policy.lease_conflict` with holder, reason, expiry; no side effects |
| SIP posture mismatch | preflight probe | `capability.sip_posture_mismatch` before any mutation |
| SIP posture changes mid-run | periodic/phase probe + start/end compare | taint/restore, `host.sip_posture_changed`, no pass |
| Disk pressure / output flood | output limits, preflight free-space check | `host.disk_pressure`; bounded logs, op fails cleanly, workspace cleanup preserves evidence |
| Cleanup step failure | post-step probe | continue remaining steps, `cleanup.incomplete`, retain host lease if session/labels unverified, finalize evidence |

## 6. Implementation plan (grounded in current Stage)

1. **`stage-core`**: add lifecycle enum/transition table (migrating `registry.rs` states:
   `Created→idle`, `Running→ready/running`, `Stopped→down`, `Resetting→recovering`,
   `Tainted→failed`, `Destroyed→idle`), operation/journal types, extended lease fields
   (`schema_version`, scope, holder), protected-quorum hook, sorted plan outputs from `apply.rs`.
2. **`stage-engine`**: reducer, journal, lock manager (reuse `lease.rs` atomic protocol),
   supervisor, workspace/fixture lifecycle, recovery reconciler, cleanup planner against traits;
   Linux-testable with temp dirs.
3. **`stage-viewerd` and `stage-guard`**: extract the viewer loop and ops from
   `crates/stage/src/daemon.rs` into `stage-viewerd` with a 0600 Unix socket, reusing
   `stage-rfb::Viewer` and `stage-input`; implement `stage-guard` pre-login restore daemon with
   Area 06 journal semantics.
4. **Daemon/CLI split**: move `daemon.rs` into `crates/staged` (protocol v2 envelope, capabilities,
   ops/wait/events) mapping existing ops from `daemon.rs`/`rpc.rs` onto engine operations; make
   `crates/stage/src/main.rs` a thin local client; replace `stage-daemon@.service` with a macOS
   LaunchAgent for `staged` (legacy `stage daemon` hidden alias).
5. **`stage-macos`**: port `mac.rs`, `job.rs` runner protocol and helper calls behind traits;
   implement session/quorum/SIP probes, viewer binding, Bare recovery guard and helper RPC client;
   extend `crates/stage-helper` with the canonical allowlist ops (`snapshot-baseline`,
   `apply-trim`, `restore-trim`, `verify-account`, `verify-golden-home`, `guard-status`) and package
   `stage-guard`.
6. **Scheduler/concurrency**: capacity via existing `check_concurrency_budget`, console lock and
   host-lease acquisition points.
7. **Migration**: keep legacy socket/CLI aliases for one release, remove in-CLI daemon and
   single-stage `[stage]` assumptions in `config.rs`; document macOS-local conversion in the
   onboarding area.

Sequencing dependencies: steps 1–2 first (pure, testable), then 3–4 (viewer + daemon), then 5
(macOS backend), then 6–7. Areas 02, 06, 07 and 09 consume the contracts defined here.

## 7. Test and acceptance plan

- **Unit/property (Linux)**: exhaustive transition matrix, idempotent replay, lock races and TTL
  expiry, supervisor timeout/cancel escalation, cleanup planner partial failure, journal replay at
  every phase.
- **Fake-backend scenarios**: fakes for `ModeBackend`, `AccountProvider`, `SessionProvider`,
  `ViewerDriver`, `HelperClient`, `Probe`, `Clock`: login abort, black frames, viewer drop, helper
  refusal/timeout, PID reuse, daemon crash at each phase, Shadow/capacity contention.
- **Helper tests**: existing CLI tests plus baseline snapshot/restore idempotence, plan-hash
  mismatch refusal, unapproved op refusal, ledger replay.
- **macOS acceptance**: provision → `up` → test → `down` per mode; repeated `down → up → down`
  and fresh-login cycles for Bare (≥10); kill viewer/daemon mid-start and mid-down, sleep/wake,
  disk pressure; probe for zero leaked session/processes/labels/locks; forced login-quorum failure
  proves `stage-guard`/`restore-trim` restores baseline before next login; cleanup order and lease
  retention tested for each failed step.
- **Exit criteria**: all transition tests pass; fault matrix leaves no leaked resources; daemon
  restart during `ready` re-attaches to same viewer generation within grace without taint (else
  taints deterministically); Bare survives ≥10 down/up cycles without manual repair; cleanup
  verification is clean on every normal and forced path.

## 8. Sprint mapping

| Sprint | Deliverable in this area |
|---|---|
| 0 | Freeze lifecycle states/transitions, operation/journal schema, protected-quorum hook, Bare restore-guard contract and baseline snapshot plan; enumerate invariants with tests stubs |
| 1 | `stage-core` extensions, `stage-engine` reducer/journal/supervisor/workspace, `stage-macos` trait adapters and fakes; mode backend contract wired |
| 2 | `staged` daemon RPC v2 with ops/idempotency/events; `stage-viewerd` process; CLI thin client; detach/follow; crash reconciliation |
| 3 | Provisioning/reset/golden-home sub-machine via helper; install/uninstall lifecycle; Bare recovery flow and doctor repair |
| 4 | Mode-parity runtime guarantees (workspace/input/session normalization hooks), capability admission before `starting` |
| 5 | Fault injection, soak, cleanup property tests, restart/recovery hardening, resource budgets, security review of helper/locks |
| 6 | Packaging of `staged`/`stage-viewerd`/`stage-driver`/`stage-helper`/`stage-guard`, clean uninstall, config/socket migration notes from internal single-stage daemon |

## 9. Risks, resolved decisions and dependencies

- **Dependencies**: Area 02 (capability/mode contract shaping `ModeBackend`), Area 06 (exact
  protected label set, SIP posture checks, helper allowlist/threat model), Area 07 (RPC envelope,
  error codes, NDJSON event schema), Area 09 (evidence schema for operations/journal and redaction),
  Area 10 (fault matrix and soak gates), Area 03 (manifest/fixture model).
- **Resolved decisions:** (1) `stage-viewerd` may survive a `staged` restart and be re-attached
  by generation within the viewer grace window (<10 s) without tainting only if health probes
  verify the same viewer/session; otherwise the session is tainted (`viewer.dropped`); (2)
  `restore-trim` is a pre-approved safety op executed by the guard/helper without human approval,
  always journaled/audited; `apply-trim` for Bare uses the operator consent record; all other
  privileged ops follow approvals; (3) default concurrency uses the existing host RAM budget with
  one host-mutating transition at a time; stage uid allocation starts at 502 distinct from console;
  (4) stage credentials use macOS Keychain by default with a 0600 locator-file fallback; no secret
  vault; (5) `stage-input` remains an internal HID/input helper/library used by `stage-macos`;
  (6) an unresolved `cleanup.incomplete` retains the host lease until `stage recover`/operator
  intervention verifies baseline/session absence; no automatic lease release on timeout.
