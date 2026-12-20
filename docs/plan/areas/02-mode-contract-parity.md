# Area 2 — Mode contracts, capability negotiation and cross-mode behavior parity

Status: planning artifact (Sprint 0 contract freeze target). Grounded in `crates/stage-core`
(`shadow`, `composite`, `lease`, `job`, `profile`, `apply`, `helper`, `evidence`, `registry`),
`crates/stage` and `docs/SHADOW-SPEC.md`.

## 1. Scope and objectives

Own one formal contract, `ModeContract`, for the three modes — **Shadow**, **Twin** and **Bare** —
and the invariants that make an unchanged test definition behave identically in all three. The
only intentional differences are **memory class**, **isolation level** and **SIP posture**; every
other difference is a negotiated capability and/or declared metadata.

Outcomes:

- One engine path above the mode boundary; mode-specific code is limited to session acquisition,
  display/input plumbing, capability probing and trim enforcement.
- Explicit capability negotiation with fail-closed `capability.missing` / `capability.mode_unavailable`
  results and **no silent fallback**.
- A canonical test environment (workspace, env, viewport/coordinates, TCC, clipboard,
  notifications, input, locale, loopback network) that produces the same functional result in
  every mode.
- Independent per-mode verdicts, optional matrix comparison, and evidence schema v2 shared by all
  modes.
- A login-safe Bare mode that can never disable the protected login-quorum/session/capture label
  set (including the proven-required `com.apple.SystemUIServer.agent`), plus a restore guard and
  repeated cycle validation before Bare is offered.

## 2. Non-goals and deferred items

- GUI (mode picker, matrix viewer, live diagnostics) is deferred; GUI consumes the same
  `stage modes --json`, `stage plan --mode`, RPC and evidence schemas defined here.
- No new privileged helper surface here; the allowlisted helper ops and trim catalog belong to
  Area 6, called through the contract defined in §4.8.
- No per-session virtual audio route in this phase: `audio-output` is declared unavailable in all
  modes (not silently skipped).
- No automatic SIP changes, account creation or trim application from mode selection.
- No concurrency-by-default between modes: matrix runs sequence modes under one lease unless a
  later explicit budget/parallelism contract is approved.

## 3. Normative requirements

- **R1 (one contract):** tests, scripts, env names, workspace layout, commands, exit semantics
  and artifact schema MUST be identical across modes. Tests MUST NOT branch on mode.
- **R2 (declared differences only):** mode, isolation, SIP, memory class, display geometry and
  capabilities MUST be exported as metadata/negotiation; only memory, isolation and SIP (and
  capabilities derived from them, such as `physical-panel`) may differ between modes.
- **R3 (no silent fallback):** selecting a mode MUST execute exactly that mode. If it is
  unavailable, unsupported or lacks a required capability, Stage MUST fail before changing state
  with `capability.mode_unavailable`/`capability.missing` (or policy refusal where noted); it MUST NOT pick
  another mode, disable a capability, auto-enable Shadow/Bare, auto-change SIP, or report a skipped
  test as pass.
- **R4 (each mode stands alone):** each mode MUST produce a valid verdict for the scope it
  supports; matrix comparison is optional and MUST NOT make one mode's pass certify another.
- **R5 (protected quorum):** Bare profiles and apply/restore paths MUST reject every label in the
  protected login-quorum/session/capture set, including the proven-required
  `com.apple.SystemUIServer.agent`. No flag, profile, admin setting or approval may override this.
- **R6 (Bare opt-in/login safety):** Bare MUST be off by default, require explicit opt-in and
  `csrutil enable --without fs` verification, and MUST pass repeated fresh-login validation before
  being advertised available; a restore guard MUST restore baseline labels before the next login
  if apply or login fails.
- **R7 (honest output):** unmet requirements are `capability.missing` / `not_applicable`, never
  pass. Existing Shadow local-first refusals (config disabled, missing consent, guard hit) keep
  exit 97 with zero host side effects.
- **R8 (deterministic cleanup):** every mode MUST release its lease, session/viewer, temporary
  files and test-scoped clipboard/notification state on every exit path, including timeout/crash.

## 4. Contracts and data models

### 4.1 Mode descriptor and differences

```rust
pub enum ModeId { Shadow, Twin, Bare }

pub struct ModeDescriptor {
    pub id: ModeId,
    pub isolation: Isolation,      // ConsoleSession | DedicatedAccount
    pub sip: SipPosture,           // Full | WithoutFs (required posture)
    pub memory: MemoryClass,       // IncrementalOnConsole | Session ~1.6-1.8GB | Target ~0.5GB
    pub opt_in: OptIn,             // None | ConfigAndConsent(Shadow) | ConfigOptIn(Bare)
    pub declared_capabilities: BTreeSet<CapabilityId>,
}
```

| Mode | Isolation | Observed SIP posture | Memory metadata | Backend |
|---|---|---|---|---|
| Shadow | `console_session` (real physical panel, hidden/non-activating, not isolated) | reported (any recognized posture; `full-sip` capability only when observed `full`) | incremental on console (+30–100 MB class) | `ShadowBackend` (`ConsoleSessionBackend`) |
| Twin | `dedicated_account` (separate Aqua session) | reported (any recognized posture; `full-sip` capability only when observed `full`; allowed on `custom_without_fs` hosts with observed false) | 0 at rest; ~1.6–1.8 GB active (Lean) | `TwinBackend` → shared `AccountSessionBackend` (standard profile catalog; no Bare-only trim) |
| Bare | `dedicated_account` (separate Aqua session) | `custom_without_fs` (`csrutil enable --without fs`; required, verified) | target ≤550 MB active (interim ≤600 MB; login-safe measurement required before availability) | `BareBackend` → same `AccountSessionBackend` with validated login-safe trim + restore guard |

`full-sip` is an observed capability value, not a hard availability gate for Shadow/Twin: on a
`custom_without_fs` host they still run, report `sip.posture="custom_without_fs"`, and any test
declaring `requires: [full-sip]` fails closed with `capability.missing`. Bare is the only mode
with a hard SIP requirement (`custom_without_fs`), explicit operator opt-in/consent, a
login-safe profile record, and the restore guard. SIP posture enum is
`full | custom_without_fs | custom_other | disabled | unknown`.

**Twin/Bare sharing:** both wrap one `AccountSessionBackend` parameterized by
`SessionProfile::Twin` (standard catalog profile toggles with protected floor, no Bare-only
aggressive trim) vs `SessionProfile::Bare` (validated login-safe trim + restore guard). They share
account/session lifecycle, virtual display, viewer/capture, runner, job transport and workspace.
**Shadow** is a separate `ConsoleSessionBackend`: no account login, no virtual display, no viewer;
it uses the console session, physical panel, console watchdog, hidden watcher, per-run consent and
the `STAGE_SHADOW` app contract. Above the trait, orchestration, planning, environment
construction, evidence and verdict logic are shared.

### 4.2 Capability model

Capabilities are a closed, versioned catalog (unknown IDs are validation errors, never ignored).
Observed capabilities are authoritative at runtime; declared capabilities are for planning.

| Capability ID | Shadow | Twin | Bare | Notes |
|---|---|---|---|---|
| `gui` | yes | yes | yes | Aqua session available |
| `app-launch` | yes | yes | yes | launch/attach/terminate/state/events through same driver API |
| `app-foreground` | no | yes | yes | foreground activation; Shadow hidden never activates/raises |
| `capture-screenshot` | yes | yes | yes | logical-point regions; Shadow window content may require Screen Recording grant |
| `capture-recording` | yes | yes | yes | optional; effective fps/codec metadata declares backend limits (Twin/Bare sampled ≤15 fps) |
| `ax` | yes | yes | yes | AX tree/query/inspect/action/set_value/focus via same API; Shadow works hidden/background |
| `pointer-input` | no | yes | yes | same grammar/coords; Shadow hidden never moves console cursor or delivers blind input |
| `keyboard-input` | no | yes | yes | same key names/keycodes; Shadow hidden uses AX operations only |
| `input-unicode` | no | yes | yes | non-ASCII text input; Shadow uses AX `set_value` when needed |
| `real-cursor` | no | yes | yes | real HID pointer/readback in isolated session viewer (not console cursor) |
| `clipboard` | yes | yes | yes | UTF-8 read/write/clear; starts empty; Shadow snapshots/restores console pasteboard |
| `notifications` | yes | yes | yes | test-scoped post/observe/clear; no residual banners; consoles' DND unchanged |
| `notifications-dismiss` | no | yes | yes | dismiss arbitrary pre-existing/system banners; Shadow owns only test-posted notifications |
| `locale` | yes | yes | yes | launch env/args only; never writes global preferences |
| `network-loopback` | yes | yes | yes | fixture servers on `127.0.0.1` ephemeral ports only |
| `external-network` | no | no | no | blocked by policy/guard in every mode |
| `audio-output` | no | no | no | unavailable in all modes until an isolated per-session route exists |
| `isolated-session` | no | yes | yes | separate test account/session |
| `tcc-isolated` | no | yes | yes | deterministic per-test TCC seeding in isolated account (approval-gated) |
| `full-sip` | observed | observed | no | true only when host SIP posture is `full`; never assumed |
| `physical-panel` | observed | no | no | Shadow only when read-only panel probe confirms built-in physical panel |
| `hardware-notch` | observed | no | no | Shadow only when built-in panel reports hardware notch geometry |
| `virtual-display` | no | yes | yes | canonical `1800x1169@2x@120` virtual display |
| `bare-trim` | no | no | yes | validated, login-safe trim profile active |

Capabilities are a closed, versioned catalog (v1 above); unknown IDs are validation errors, never
ignored. Observed capabilities are authoritative at runtime; declared capabilities are for
planning. Driver ops (Area 05) use only these IDs: pointer/keyboard ops require
`pointer-input`/`keyboard-input`, AX requires `ax`, non-ASCII text requires `input-unicode`,
dismissing arbitrary banners requires `notifications-dismiss`, foreground activation requires
`app-foreground`, recording requires `capture-recording`; the remaining ops map to `app-launch`,
`capture-screenshot`, `clipboard`, `notifications`, `locale`, `gui` or `ax`. `input-targeted` is
experimental and not in the v1 catalog (tests cannot request it). `Shadow` additionally carries
`STAGE_SHADOW*` app-contract environment for window level/activation (injected into the target
app process only; tests/scripts MUST NOT read or receive it). `stage modes --json` reports declared
and observed availability with reason codes and remediation.

### 4.3 Metadata schema

Written to `$STAGE_WORKSPACE/meta/environment.json`, returned by `stage plan --mode M` and stored
in evidence `mode`. Contains no personal identifiers or secrets.

```json
{
  "schema_version": 1,
  "mode": "bare",
  "run_id": "run-20261220T120000Z-a1b2c3d4",
  "isolation": {"level": "dedicated_account", "dedicated_account": true, "separate_session": true},
  "sip": {"posture": "custom_without_fs", "required": "csrutil enable --without fs", "observed": true},
  "memory": {"class": "low", "target_active_mb": 550, "estimated_active_mb": null, "at_rest_mb": 0},
  "display": {
    "width_pt": 1800, "height_pt": 1169, "backing_scale": 2, "refresh_hz": 120,
    "physical": false, "safe_area_top_pt": 0, "notch": false
  },
  "capabilities": {
    "gui": {"available": true, "observed": true},
    "physical-panel": {"available": false, "observed": false,
      "reason_code": "capability.missing", "detail": "virtual display"}
  },
  "environment": {"workspace": "...", "artifacts": "...", "locale": "en_US.UTF-8",
                  "timezone": "UTC", "keyboard_layout": "US"},
  "warnings": []
}
```

### 4.4 Negotiation, preflight and no-fallback

Negotiation order (all before any `up`/test side effect):

1. Parse mode and validate Stagefile `modes.allowed` contains it (else `config.mode_not_allowed`, exit 2).
2. Compute requirements: test `requires` ∩ observed capabilities after cheap live probes.
   Missing → `capability.missing` (exit 7), with
   `{missing:[{capability, reason_code, remediation}]}`.
3. Mode availability:
   - **Shadow:** `[shadow].enabled=true`; per-run consent trimmed length ≥ 4; script guard clean;
     hidden watcher running/no violation; console watchdog alive; no active call/device; no Shadow
     lock; built-in panel probe succeeds; lease free. Refusals are policy/guard (`exit 97`,
     before any host mutation).
   - **Twin:** account/uid ≥ 502 provisioned and distinct from console; runner installed and
     stage profile valid; workspace writable; lease free. Host SIP is reported, not assumed:
     `full-sip` observed false on a `custom_without_fs` host, and Twin remains available while
     tests requiring `full-sip` receive `capability.missing`.
   - **Bare:** `[bare].enabled=true` (default false) with a per-machine operator consent record in
     `onboarding.json` bound to disclosure version/hash, observed posture `custom_without_fs`,
     profile hash (legacy + canonical), catalog hash and macOS build; SIP probe reports
     filesystem protections disabled with other protections intact; validated login-safe trim
     record matching profile/catalog/build (macOS updates invalidate it); protected quorum
     intact; account/runner ready; lease free. Missing/disabled consent →
     `policy.consent_missing` (97); wrong SIP or no valid login-safe record/profile →
     `capability.sip_posture_mismatch` or `capability.mode_unavailable` (7) or
     `policy.protected_label` (97) with recovery guidance. Stage never edits SIP.
4. Acquire the host lease (`lease.rs`, legacy `mac.lease.json` compatibility; extend `Lease` with
   optional `mode`/`run_id`) and verify no other active session of a different mode. If another
   mode is up, `up --mode X` refuses (`policy.mode_conflict`, exit 97) unless the caller first
   runs `stage down` (or explicit `--replace`, which records the old mode teardown before starting
   X).

`stage test --modes shadow,twin,bare --all` preflights each requested mode independently; an
unavailable mode is recorded as `unavailable` and makes the matrix `incomplete` (never silently
omitted). Exit is the primary error class (capability 7 unless cleanup failure 70); per-mode
results remain in evidence. A test whose `requires` are unmet in a mode gets
`capability.missing`/`not_applicable` in that matrix cell and is excluded from parity comparison.

### 4.5 `requires` declaration and `capability.missing`

```yaml
tests:
  - name: notch-layout
    run: ./tests/notch.sh
    requires: [gui, physical-panel]
    timeout: 2m
```

- Default `requires: []`; validation rejects unknown capability IDs at Stagefile load.
- `stage plan --mode M` outputs per-test `satisfied`/`missing` and exits 7 if any requested test
  has a missing requirement.
- `stage test --mode M TEST` with unmet requirement exits 7 before launching anything. Never
  downgrades, skips with exit 0, or substitutes another mode.
- In a matrix, `capability.missing` is a declared non-result: it is not a mode failure, does not
  count as pass, and is listed in `MatrixVerdict.declared_differences`.

### 4.6 Canonical test environment

All modes create the same layout under the shared run root:

```
/Users/Shared/stage/runs/<run_id>/
  workspace/  artifacts/  home/  tmp/  app-data/  fixtures/  driver/  meta/environment.json
```

`home/` is `$STAGE_FIXTURE_HOME` and `HOME`, seeded from project `environment.fixture_home` plus
clean defaults; `workspace/` is the synced project; `artifacts/` is `$STAGE_ARTIFACTS` for
captures/diagnostics; `driver/` holds the run Unix socket and 0600 token file. Evidence bundles
live host-side under `<evidence_root>/` (`staging/<run_id>/` then `runs/<mode>/<run_id>/`, Area 09),
not inside the shared run root.

| Concern | Canonical contract (identical) | Mode-specific mechanism (metadata only) |
|---|---|---|
| Workspace paths | Same absolute run root under `/Users/Shared/stage/runs/<run_id>/` for all modes; cwd = `$STAGE_WORKSPACE`; direct outputs → `$STAGE_ARTIFACTS`; declared artifact globs resolve under `$STAGE_WORKSPACE`; prepared/cleaned deterministically | ownership/ACL setup differs; paths do not |
| Env vars | `STAGE_RUN_ID`, `STAGE_CORRELATION_ID`, `STAGE_TEST_NAME`, `STAGE_TIMEOUT_SECS`, `STAGE_WORKSPACE`, `STAGE_ARTIFACTS`, `STAGE_FIXTURE_HOME`, `STAGE_APP_DATA`, `STAGE_TMPDIR`, `STAGE_LOCALE`, `STAGE_DISPLAY_WIDTH_PT/HEIGHT_PT/SCALE/REFRESH_HZ`, `STAGE_DRIVER`, `STAGE_DRIVER_SOCK`, `STAGE_DRIVER_TOKEN_FILE` (path only); `HOME=$STAGE_FIXTURE_HOME`, `TMPDIR=$STAGE_TMPDIR`, `LANG=LC_ALL=$STAGE_LOCALE`, `TZ`; tests never receive `STAGE_MODE` or any mode-specific variable | Shadow target-app launch hook adds `STAGE_SHADOW=1`, `STAGE_SHADOW_RUN_ID`, `STAGE_SHADOW_HEARTBEAT`, `STAGE_SHADOW_BADGE` to the app process only (tests must not read/receive them); mode metadata only in `meta/environment.json` |
| Display/coordinates | Logical points, origin top-left of target display; input coordinates in points converted by backend; screenshot pixels = points × `backing_scale`; viewport geometry from `display` metadata (Twin/Bare canonical `1800x1169@2x@120` virtual; Shadow reports real built-in panel) | physical vs virtual, notch/`safe_area_top`, refresh observed; tests needing exact physical geometry declare `physical-panel` |
| Physical panel | `panelprobe.swift` read-only checks (`physical_builtin_panel`, `promotion_refresh_hz`, `hardware_notch_geometry`, `dock_menubar_visible_frame`) recorded via `ShadowVerdict`/v2 evidence; unavailable elsewhere | Shadow only; declared via capability |
| TCC/permissions | Same permission-state probe API; permission names `accessibility`, `screen_recording`, `input_monitoring`, `automation`; no privacy prompt may appear during a run (counted; prompts fail/taint a run); tests needing seeded grants declare `tcc-isolated` | Twin/Bare seed isolated account TCC via helper/approval; Shadow uses console session and cannot modify TCC |
| Clipboard | UTF-8 read/write/clear; starts empty per test; non-text types return identical unsupported error; cleared at end | Shadow snapshots and restores console plain-text pasteboard around the run |
| Notifications | Same test-scoped post/observe/clear API; starts clean; no residual banner; `stage_notifications_onscreen=false` in verdict; arbitrary system-banner dismissal requires `notifications-dismiss` | Shadow uses test-scoped delivery/observation only and never alters console DND |
| Keyboard/input | Same grammar/keycodes/readiness probe when capability is declared; pointer/keyboard/foreground/real-cursor ops require `pointer-input`/`keyboard-input`/`app-foreground`/`real-cursor`; Shadow hidden uses `ax` only and never moves console cursor or activates/raises | viewer/RFB HID (Twin/Bare) vs AX actions (all modes) |
| Locale/timezone/layout | `environment.locale` (default `en_US.UTF-8`), `timezone` (default UTC) and `keyboard_layout` (default US) applied via env/launch arguments (`-AppleLocale`/`-AppleLanguages`/TZ) and reported in `session.info`; never writes `NSGlobalDomain` | same mechanism in every mode |
| Audio/network | Loopback fixtures only on `127.0.0.1`; external network refused by guard; audio unavailable in all modes (`capability.missing`) | none |
| Timeout/signals | Same timeout, SIGTERM→grace→SIGKILL, rc/verdict mapping, cleanup obligations | same engine logic |

### 4.7 Lifecycle, exit codes, evidence and verdicts

Shared engine lifecycle (Area 04 owns the canonical state machine):

```
idle -> starting -> up -> ready -> running -> ready ... -> stopping -> down
           \-> failed -> recovering -> down | ready
```

Negotiation/preflight (steps in §4.4) run before `starting` or as guarded pre-mutation substeps;
there are no separate state names. Lifecycle operations (`up/down/reset/test/exec/shot`) are
mode-scoped by CLI/RPC but share the same daemon state, lease and evidence code. `down`/`reset`
refuse while a job runs unless an explicit human/approved `--force` cancels the supervisor first
(Area 04/07); cleanup reports residual processes, labels, lease and viewer state.

Exit codes are exactly Area 01 §4.3 (same in all modes): `0` success/clean, `1` product test
failure, `2` user/config/usage, `3` legacy `session.not_up`, `4` legacy `viewer.capture_broken`,
`5` harness, `6` environment default, `7` capability/mode/SIP availability, `8` reserved, `9`
cancelled (clean cleanup) or `70` cleanup failure, `70` cleanup failure/incomplete, `97`
policy/approval/guard/lease/mode conflict, `98` timeout. There is no exit 76 or 130. `stage test`
exits 0 iff verdict `pass` and cleanup verified; single-mode product failure exits 1; the
payload's own exit code is preserved as `rc` in evidence.

Evidence schema v2 is owned by Area 09 (`runs/<mode>/<run_id>/` directories; `run.json`,
`verdict.json`, `fingerprint.json`, `provenance.json`, `events.ndjson`, optional
`measurements.json`/`artifacts/`/`screenshots/`/`video/`, `cleanup.json`, `integrity.json`).
Area 2's parity fields are a projection of that bundle: `verdict.json` carries `run_id`, `mode`,
`result` (`pass|fail|error|not_run|timeout|cancelled|incomplete`), `rc`, `tests[]` with
`requirements`/`capability_results`/attempts/flake/artifact refs, `checks[]`, canonical `errors[]`/
`warnings[]`, `cleanup` (`required,status,verified,steps,residual`), `partial_state`,
`console_verdict`, and `mode_metadata` (the §4.3 document, also in `fingerprint.json`). `cleanup`
on success is `{required, status:"clean", verified:true, ...}`, never `{ok,problems}`. Legacy v1
`TwinEvidence`/`ShadowVerdict`/`composite` loaders remain read-only adapters.

Evidence paths: v2 bundles under `<evidence_root>/runs/<mode>/<run_id>/`; matrices under
`runs/matrix/<matrix_id>.json`; legacy Twin `runs/<stamp>-<name>/`, Shadow
`shadow/<stamp>-<name>/` and `composite-*.json` remain readable. `run_id` uses the Area 01
format `run-<UTC yyyymmddThhmmssZ>-<8 hex>`. `ModeVerdict` is independent
(`overall: pass|fail|error|not_run|timeout|cancelled|incomplete|unavailable`, `not_proved`,
`problems`, run ids); `unavailable` is the mode-level presentation of `not_run` before execution.
Optional `MatrixVerdict` compares only cells actually executed in ≥2 modes:

```json
{
  "schema_version": 2,
  "kind": "matrix",
  "overall": "parity_pass | parity_fail | incomplete",
  "modes": {"shadow": {"overall": "pass"}, "twin": {"overall": "pass"}, "bare": {"overall": "unavailable"}},
  "tests": [{"name": "settings-flow", "cells": {"shadow": {"status": "pass", "rc": 0},
    "twin": {"status": "pass", "rc": 0}, "bare": {"status": "not_run", "reason": "capability.mode_unavailable"}}, "parity": "matched"}],
  "declared_differences": [{"test": "notch-layout", "modes": ["twin", "bare"], "status": "not_run",
    "reason": "capability.missing", "capabilities": ["physical-panel"]}]
}
```

Legacy `composite::compose` (Twin + Shadow certification) remains unchanged; a future adapter can
feed v2 mode verdicts to it. Neither mode verdict depends on another mode.

### 4.8 Protected login quorum and Bare login-safe validation

Verified root cause: disabling `com.apple.SystemUIServer.agent` makes `loginwindow` abort with
`SystemUIServerLoginFail` ("Failed to launch quorum of system applications, logging out
immediately") before a user session starts; `screensharingd` then times out. Bare profiles are
allowlist-only; arbitrary label lists are rejected.

Protected set: the single source of truth is Area 06's compiled, versioned
`ProtectedCatalog` / `PROTECTED_LOGIN_QUORUM_LABELS` in `stage-core` (and its macOS-build quorum
artifact), not a second hardcoded list here. It contains the proven-required
`com.apple.SystemUIServer.agent`, the login quorum/system UI and session essentials seeded from
`KEEP_FLOOR_LABELS`, Screen Sharing/capture services, accessibility/input security services, and
the generic Stage runner label; loginwindow/WindowServer are protected as runtime process
identities. Area 06 owns the full catalog, matching rules and per-build enumeration; Area 02
consumes it for mode/preflight/evidence and never allows an unverified label to be trimmable.

Rules:

1. `profile validate`, `profile plan`/`apply`, the helper and preflight all reject any protected
   label (exact match after normalization; wildcard/broad `com.apple.*` patterns rejected);
   violation is `Error::Refused` (exit 97), never warning.
2. Only catalog toggles with verified `stage_only` scope may disable labels; any `com.apple.*`
   label not explicitly allowlisted is rejected by default.
3. Protected labels are enforced at compile time, apply time (helper defense in depth) and
   restore time; no profile/admin/approval bypass exists.
4. Shadow ignores launchd trim toggles entirely; Twin does not accept Bare-only aggressive trim;
   `bare` mode requires a validated `kind=bare` login-safe profile.
5. **Restore guard:** before apply, snapshot relevant override state and persist a restore journal;
   on any apply failure, timeout, login failure or `SystemUIServerLoginFail` detection, the
   allowlisted `restore-trim` safety op (no approval gate) restores baseline labels before the
   next login attempt and marks the stage `failed`/recovering until fresh login succeeds. Never
   requires manual terminal repair for ordinary operation (`stage recover --mode bare --restore`
   is the on-demand path).
6. **Consent and login-safe validation procedure:** operator-initialized Bare consent is stored
   in `onboarding.json` bound to disclosure version/hash, posture `custom_without_fs`, profile
   hash/catalog hash and macOS build; agents/automation cannot create it. Validation: host probes
   SIP == `custom_without_fs` and verified macOS build → validate profile/protected-set → apply
   trim → fresh login → verify session (effective-uid `loginwindow`, Aqua/WindowServer session,
   `SystemUIServer` running, capture service ready, no `SystemUIServerLoginFail`) → `down` →
   verify cleanup/baseline → repeat at least 3 cycles in CI acceptance and ≥10 cycles in
   soak/release (Area 10) with zero aborts. Only then record `login_safe: true` with profile
   hash + build in onboarding state; macOS updates invalidate it. Evidence stores only consent
   presence/salted digest, never raw prose.
7. Stage MUST NOT run `csrutil`; onboarding/recovery prose lives with Areas 6/8.

### 4.9 `ModeContract` interface

`ModeContract` is the pure discovery/negotiation contract; the runtime lifecycle trait
`ModeBackend` (Area 04 §4.5) owns prepare/acquire/verify/viewer/teardown/recover. Implementations
reference the same descriptor/capability types, so there is one capability model and one lifecycle
engine:

```rust
pub trait ModeContract {
    fn descriptor(&self) -> ModeDescriptor;
    fn probe(&self, host: &HostFacts) -> ModeObservation;          // observed availability + caps
    fn negotiate(&self, req: &RequirementSet, obs: &ModeObservation) -> RequirementCheck;
    fn validate_plan(&self, plan: &ModePlan) -> Result<(), Vec<RuleViolation>>;
    fn metadata(&self, run: &RunContext, obs: &ModeObservation) -> Result<ModeMetadata, ModeError>;
}
```

`ModeError` carries `{code, class, remediation, retryable, details}` using Area 01's dotted codes
and exit mapping. Trait and all pure types live in `stage-core` (Linux-testable); platform
implementations live in `stage-macos`/engine. Existing `guard::Mode` (Readonly/Apply) is unrelated
and is renamed `GuardMode` to avoid collision with `ModeId`.

## 5. Failure handling and edge cases

| Case | Detection | Behavior / cleanup / message |
|---|---|---|
| Capability missing | requirement ∩ observed before `up`/run | exit 7 `capability.missing`, list each missing capability + remediation; no side effects; matrix cell `not_applicable`/`not_run` |
| Mode unavailable / opt-in off / wrong SIP | preflight (`stage modes`, `plan`, `up`) | exit 7 `capability.mode_unavailable`/`capability.sip_posture_mismatch` or exit 97 `policy.consent_missing`/`policy.shadow_disabled`; guidance to `stage doctor`, SIP recovery docs; no fallback |
| Another mode active | session/lease record mode mismatch | exit 97 `policy.mode_conflict`; require `stage down` or explicit `--replace` teardown |
| Shadow guard/consent/console busy | `validate_shadow_preflight` + local-first checks | exit 97 before any host mutation; existing watcher/lock untouched |
| Shadow console disturbance | watcher violation, frontmost hijack, prompts/notifications, machine-state diff | fail verdict, restore state, release lock, evidence lists problems |
| Protected label in profile | validate/plan/helper/preflight | exit 97 `policy.protected_label`; report label and category; never apply |
| Bare login abort (`SystemUIServerLoginFail`) | post-login session check + loginwindow log probe | taint session, `restore-trim` baseline labels before next login, fail `session.login_quorum_failed` with `details.restored`; fresh login validation required; failed restore → `cleanup.label_restore_failed` (70) |
| Timeout/crash/interrupted cleanup | runner timeout/signal/lock recovery | same signals; timeout 98, cancel 9 if cleanup clean else 70; kill only checked PIDs, restore labels, logout, release lease only after verified, report cleanup problems |
| Lease conflict | `lease.rs` active other owner | exit 97 `policy.lease_conflict`; flow never touches session/labels |
| Capability drift mid-run | periodic/re-probe or start/end SIP mismatch | mark run `error`/`session.tainted` or `host.sip_posture_changed`, restore/cleanup, do not reinterpret as pass |
| Legacy evidence read | schema v1 loader | adapt fields; never rewrite old bundles |

## 6. Implementation plan

1. **Core contract (`crates/stage-core/src/mode.rs`, new):** `ModeId`, `CapabilityId`,
   `ModeDescriptor`, `CapabilityMatrix`, `ModeObservation`, `ModeMetadata`, `RequirementSet`,
   negotiation, no-fallback policy, `ModeContract` trait, and evidence projection/view types;
   `RunEvidenceV2`/`ModeVerdict`/`MatrixVerdict` serialization lives in Area 09's evidence-v2
   module and is schema-tested there. Re-export from `lib.rs`.
2. **Profiles (`profile.rs`, `apply.rs`, `helper.rs`, `security` catalog):** add `StageKind::Bare`
   (derives, presets, badges, hashes; estimated memory null/`not_measured` until login-safe
   measurement); export/protect the Area 06 `ProtectedCatalog` labels; reject protected labels in
   `validate_profile`, `compile_apply_plan` and `plan_helper_op`; generic Stage runner label.
3. **Mode adapters (Sprint 1):** `AccountSessionBackend` implementing `TwinBackend`/`BareBackend`;
   `ShadowBackend` wrapping existing `shadow.rs` preflight/contract/verdict and `panelprobe`;
   capability probes (SIP via `csrutil status` read-only, session/login probe, panel probe).
   Reuse `crates/stage-core::job` for transport, `lease.rs` for serialization, `registry.rs` for
   state mapping, `evidence.rs` for listing/pruning (add Bare + v2 paths).
4. **Engine/CLI/daemon:** shared planning/environment/workspace builder; `stage modes`,
   `stage plan --mode`, `stage up --mode`, `stage test --mode/--modes`, `stage exec --mode`,
   optional matrix comparison over evidence; daemon/RPC ops return the same schemas (Area 7).
   Extend `stage.shadow` commands to share negotiation while preserving legacy exit 97/local-first.
5. **Bare safety:** implement login-safe validator + restore guard hooks (Area 6 helper
   `apply-trim` authorized by valid consent, `restore-trim` always allowed safety op); expose
   `login_safe`, profile hash, build in `stage modes`/evidence.
6. **Normalization:** display viewport/coordinate conversion, canonical env/workspace, clipboard
   save/restore, notifications, TCC probe, locale/timezone/layout launch args, input readiness —
   implemented in driver/backends (Area 5) against this contract.
7. **Parity suite:** Linux unit tests for pure contract/capability/profile/negotiation; macOS
   acceptance suite for real modes and Bare cycles (Area 10 harness).

Sequencing dependency: freeze contract and protected-label/enum rules in Sprint 0 → pure models
in Sprint 1 → backend adapters/CLI → normalization + parity in Sprint 4. Keep `shadow.rs` and
`composite.rs` backward-compatible rather than rewriting their v1 tests.

## 7. Test and acceptance plan

**Interface checklist (per mode provider):** descriptor matches §4.1; observed capabilities
implement §4.2; metadata validates against §4.3; negotiation has no side effects; preflight
refusals carry stable code/remediation; workspace/env match §4.6; timeout/cleanup matches §4.7;
evidence validates schema v2; protected-label and opt-in checks enforced; legacy tests unchanged.

**Parity test catalog** (same fixture/app suite run in every mode unless noted):

| ID | Test | Assertion |
|---|---|---|
| P1 | Workspace/env parity | same canonical `/Users/Shared/stage/runs/<run_id>/` paths, `cwd`, `HOME`/`TMPDIR`/locale/timezone env, directory layout, no `STAGE_MODE`/Shadow vars in tests; mode metadata only in `environment.json` |
| P2 | Viewport/coordinates | same logical-point input and screenshot geometry contract; fixture target hit matches for declared capability; `physical-panel` test passes Shadow when panel probe observes it, `capability.missing` Twin/Bare |
| P3 | Keyboard/pointer/input | `pointer-input`/`keyboard-input`/`input-unicode` text/keys/scroll/combo produce same fixture output in Twin/Bare; Shadow declares those capabilities missing; AX operations (`ax`) produce same effect in all modes; readiness probe works; no console input leak |
| P4 | Clipboard | empty start, read/write/clear, non-text unsupported; Shadow snapshots/restores console pasteboard snapshot |
| P5 | Notifications | test-scoped post/observe/clear returns same event in all modes; arbitrary dismissal (`notifications-dismiss`) only Twin/Bare; no residual banner, consoles' DND/state unchanged |
| P6 | TCC/permissions | permission probe schema identical; `tcc-isolated` passes Twin/Bare, `capability.missing` Shadow; any prompt fails run |
| P7 | Locale | fixture sees configured locale/format/timezone/layout in all modes even with different console setting; no global defaults write |
| P8 | Exit/timeout/signal | payload rc recorded identically; timeout → 98 and cleanup; SIGINT/SIGTERM → 9 if cleanup clean else 70; Stage exit mapping identical |
| P9 | Evidence schema parity | all bundles validate Area 09 v2 layout; only `mode_metadata`/capability fields differ; artifact schema/hashes comparable |
| P10 | Capability negotiation | static `stage plan` and runtime missing capability for `physical-panel`/`hardware-notch`/`virtual-display`/`app-foreground`/`pointer-input`/`keyboard-input`/`input-unicode`/`real-cursor`/`notifications-dismiss` (as applicable), `tcc-isolated` (Shadow), `full-sip` (Bare, or Shadow/Twin on custom_without_fs), `bare-trim` (Shadow/Twin), `audio-output` (all); unknown capability rejected at load |
| P11 | No silent fallback | disabled Shadow/consent missing/Bare disabled/wrong SIP/mode unavailable/capability mismatch: exact canonical code/exit, no test execution, no session/label/helper side effects, other modes untouched |
| P12 | Bare login safety | validator/compiler/helper reject `com.apple.SystemUIServer.agent` + every protected label; restore guard on simulated failure; ≥3 repeated down/up fresh-login cycles in CI acceptance (≥10 soak/release) with no `SystemUIServerLoginFail`, healthy session, clean machine state; memory measured login-safe |
| P13 | Lifecycle/lease | mode conflict refuses without teardown; `--replace`/`down` cleans old mode; lease conflict 97; matrix sequences modes under one lease and leaves nothing residual |
| P14 | Network/audio | loopback fixture passes all modes; external network refused; audio capability missing identically |
| P15 | Legacy compatibility | existing `shadow.rs`/`composite.rs`/lease/job tests pass; v1 evidence and `composite::compose` still work |

**Acceptance criteria:** all modes implement one `ModeContract` with no mode branching above it;
sample suite runs unchanged in Shadow, Twin, Bare with identical functional outcomes except
declared `capability.missing`; parity catalog green (Linux unit + macOS acceptance); every mode
verdict independently valid and matrix optional/incomplete on unavailable mode; no-silent-fallback
tests prove zero side effects; Bare protected-quorum rejection and repeated login cycles pass;
restore guard verified by fault injection; stage never modifies SIP; existing exit codes/Shadow
local-first behavior preserved; evidence v2 and legacy evidence both validate; zero personal
identifiers in evidence/logs.

## 8. Sprint mapping

| Sprint | Area 2 deliverables |
|---|---|
| 0 | Freeze `ModeContract`, descriptor/capability catalog, metadata schema, evidence v2; enumerate protected login-quorum rules with Area 6; login-safe Bare validation procedure; Bare login cycles pass; contract doc ready |
| 1 | Implement `stage-core::mode`, `StageKind::Bare`, shared `AccountSessionBackend` vs `ShadowBackend`, canonical workspace/env; `modes`/`plan`/`up --mode`; sample app/test unchanged in all modes |
| 2 | Expose modes/capabilities/plan/metadata/error codes over RPC/NDJSON/CLI (with Areas 1/7); optional matrix command contract |
| 3 | Mode onboarding: Twin provisioning, Bare opt-in/SIP disclosure/recovery guidance and verification (with Areas 6/8) |
| 4 | Normalize display/TCC/clipboard/notifications/input/locale; build full cross-mode conformance suite and capability-failure tests; measure Bare memory in login-safe state |
| 5 | Fault injection for login-quorum failure/restore guard, lease/mode conflicts, SIP change mid-run, capability drift; protected-label audit; repeated Bare down/up soak |
| 6 | Release gates/documentation/migration; mode matrix green as release evidence; generic examples with no product-specific dependencies |

## 9. Risks, resolved decisions and dependencies

**Dependencies:** Area 1 owns final error codes/exit table (no exit 76/130); Area 3 owns Stagefile schema for
`modes`/`environment`/`requires`; Area 4 owns daemon session/lease sequencing, lifecycle states and
`ModeBackend` runtime interface; Area 5 owns driver normalization (display/input/clipboard/
notifications/TCC); Area 6 owns trim catalog, protected catalog, helper `restore-trim` op and
protected-label audit; Area 7 owns RPC/NDJSON/MCP shapes; Area 9 owns evidence bundle layout/
field naming/retention/privacy; Area 10 owns conformance harness and Mac acceptance runs.

**Resolved decisions and residual risks:**

1. **Twin on a `custom_without_fs` host:** allowed; observed `full-sip=false` is declared metadata
   and tests requiring `full-sip` get `capability.missing`. No silent downgrade.
2. **Shadow side-effect capabilities:** clipboard read/write/clear is available in Shadow with
   console pasteboard snapshot/restore under per-run consent; notifications are test-scoped
   post/observe/clear only (`notifications-dismiss` unavailable); preflight requires console idle
   and watcher/watchdog clean. Pointer/keyboard/foreground activation are unavailable in Shadow
   hidden mode (tests use `ax` or receive `capability.missing`/`not_applicable`).
3. **Protected quorum/capture list:** single source is Area 06's compiled catalog (including
   proven `com.apple.SystemUIServer.agent`); Area 06 enumerates per-build in Sprint 0 before Bare.
4. **SIP probe parsing/builds:** Area 06 parser/versioning; unsupported/unknown output fails
   closed; macOS updates invalidate login-safe records and trigger revalidation.
5. **Bare identity:** explicit `ModeId::Bare`/`StageKind::Bare`, sharing `AccountSessionBackend`
   with Twin but with consent + login-safe trim/restore guard.
6. **Capability-missing semantics:** single-mode/missing requirement exits 7 with
   `capability.missing`; matrix cell `not_applicable`/`not_run` with matrix `overall: incomplete`
   and primary class exit 7 unless cleanup 70; never exit 0.
7. **`guard::Mode` naming collision:** rename existing enum to `GuardMode` during implementation.
8. **Audio:** remains unavailable in all modes until an isolated per-session audio route exists;
   added later only as a catalogued capability, not a hidden mode difference.
9. **Driver transport:** local run-root Unix socket on the macOS host (no SSH/network forward in
   v1; see Area 05/08).
