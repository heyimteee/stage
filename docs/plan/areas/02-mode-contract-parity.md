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
- **R2 (declared differences only):** mode, isolation, SIP, memory class, display geometry/fidelity
  and capability results MUST be exported as metadata/negotiation. Modes differ only in memory,
  isolation and SIP posture; capability availability derives from observed host facts, never the
  mode. Fidelity (`native`/`emulated`) is recorded per run from delivery mechanism + observed host
  facts + app cooperation, never looked up from the mode.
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
| Shadow | `console_session` (real physical panel; never takes cursor/keyboard focus or shows on screen; not isolated) | reported (any recognized posture; `full-sip` capability only when observed `full`) | incremental on console (+30–100 MB class) | `ShadowBackend` (`ConsoleSessionBackend`) |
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
the mode-neutral in-app adapter contract with its authenticated local input adapter (Accessibility
actions for other apps). Virtual displays present the built-in panel geometry, backing scale, 120 Hz
refresh and notch safe area; panel/notch facts delivered by that mechanism or synthesized geometry
are recorded as emulated unless observed from the real built-in panel. Above the trait,
orchestration, planning, environment construction, evidence and verdict logic are shared.

### 4.2 Capability model

One closed, versioned capability catalog applies to every mode; unknown IDs or fidelity values
are validation errors, never ignored. Each capability result is a tri-state
`{status: available|unavailable|unprobed, fidelity, expected_fidelity, mechanism, observation_source, reason}`:
`available`/`unavailable` require an accepted host observation, while presentation/design alone
yields `unprobed` with `expected_fidelity`, derived from cheap live host facts and how the capability was actually delivered in that run
(delivery mechanism + observed host facts + app cooperation). The mode contributes only its
presentation (console panel vs virtual display); fidelity is never a property or lookup of the
mode, and any mode can yield either label. Evidence records the per-capability result and
per-operation fidelity events when the mechanism varies within a run. A capability is `none`
(unavailable) only when no mechanism exists on the host/app at all, never because of the
selected mode; where the native mechanism would break isolation or Shadow coexistence, Stage
delivers the same feature through an emulated mechanism and labels it. Default `requires` accept
emulated delivery (labelled); `fidelity: native` is opt-in, and when the run's delivery
mechanism/observation yields emulation (or none), the requirement fails with `capability.missing`
and a clear reason and never passes on emulation.

| Capability ID | Availability (host fact) | Delivery mechanisms and resulting fidelity | Notes |
|---|---|---|---|
| `gui` | host has an Aqua GUI session | native: Aqua session (console or dedicated) | console or dedicated session |
| `app-launch` | host supports LaunchServices | native: LaunchServices/`posix_spawn` | launch/attach/terminate/state/events through same driver API |
| `app-foreground` | host has an Aqua GUI session | native: real system activation in the app's own isolated session; emulated: app made active/key inside its own process via the in-app adapter (NSApp/NSWindow state as the app sees it) without system activation, so the owner's frontmost/key app never changes; none: non-cooperating app with no non-intrusive mechanism (clear reason) | foreground activation |
| `capture-screenshot` | host supports capture | native: direct window/display capture or viewer framebuffer of the rendered surface; emulated: synthesized/resampled capture | logical-point regions; console window content may require Screen Recording grant; isolated display via RFB |
| `capture-recording` | host supports recording | native: direct capture; emulated: sampled/resampled below observed cadence; effective fps/codec is a performance fact with recorded fidelity | optional |
| `ax` | host AX permission available | native: AXUIElement query/action/set_value/focus; AX used for pointer/keyboard/text delivery is emulated input (see rows below) | works hidden/background |
| `pointer-input` | host pointer input available | native: viewer HID in a viewer-owned session, or authenticated in-app AppKit dispatch via the in-app adapter in any mode; emulated: AX action on a non-cooperating app; none: non-cooperating app with no non-intrusive mechanism (clear reason) | same grammar/coords; never system-wide or private per-process event injection |
| `keyboard-input` | host keyboard input available | native: viewer HID, or in-app dispatch/IME via the in-app adapter in any mode; emulated: AX action/text set on a non-cooperating app; none: non-cooperating app with no non-intrusive mechanism (clear reason) | same key names/keycodes; never system-wide or private per-process event injection |
| `input-unicode` | host text input/IME available | native: viewer HID, or in-app text input/IME via the in-app adapter in any mode; emulated: AX `set_value`/text action; none: non-cooperating app with no non-intrusive mechanism (clear reason) | non-ASCII text input |
| `real-cursor` | host HID pointer/readback available | native: real HID pointer/readback in a viewer-owned session; emulated: app-local pointer position/hover/readback via the in-app adapter, never moving the console cursor; none: non-cooperating app with no non-intrusive mechanism (clear reason) | real cursor pointer/readback checks |
| `clipboard` | host pasteboard available | native: system pasteboard read/write/clear with snapshot/restore | UTF-8; starts empty; console pasteboard snapshotted/restored |
| `notifications` | host notification service available | native: test-scoped delivery/observation | starts clean; no residual banners; console DND unchanged |
| `notifications-dismiss` | host notification service available | native: dismiss banners in the test's own session; emulated: dismiss only test-created banners in a shared session, never the owner's; none: no dismissable mechanism (clear reason) | dismiss pre-existing/test-scoped banners |
| `locale` | host locale support | native: launch env/args | never writes global preferences |
| `network-loopback` | host loopback available | native: fixture servers on `127.0.0.1` ephemeral ports | loopback only |
| `external-network` | refused by policy/guard | none: no mode permits external network | policy refusal in every presentation |
| `audio-output` | no isolated per-session audio route observed | none: no route available | unavailable until an isolated route exists |
| `isolated-session` | dedicated test account/session provisioned | native: dedicated account session; none: console session is the owner's session (clear reason) | separate test account/session |
| `tcc-isolated` | host TCC plus owner-approved setup/helper seeding | native: owner-approved `stage permissions` setup grants in a shared session (real grants), or helper-seeded grants in an isolated account (approval-gated); emulated: denied/not-determined state in a shared session via the in-app adapter (app reports the test's requested permission state to its own code; tests app handling, not OS enforcement); none: non-cooperating app (clear reason) | tests needing OS enforcement require `fidelity: native`; isolated accounts keep native helper seeding |
| `full-sip` | observed host SIP posture is `full` | native: observed `full`; none: any other posture (never assumed) | false on `custom_without_fs` hosts (including required Bare hosts) |
| `physical-panel` | host can present a panel (built-in panel or virtual display available) | native: read-only probe of the real built-in panel actually presented; emulated: virtual display or synthesized geometry matching built-in size, scale, 120 Hz and notch safe area; none: no panel surface available | host without a built-in panel can still supply emulated geometry; native fidelity required by tests needing real hardware |
| `hardware-notch` | notch geometry available from host hardware or presentation | native: read-only probe of real hardware notch geometry; emulated: notch safe area supplied by virtual display or synthesized geometry (including on a notchless Mac in any presentation); none: neither available | native fidelity required by tests needing real hardware; fails clear reason on a notchless host and never passes on emulation |
| `virtual-display` | host supports virtual displays | native: virtual display created in a session; none: presentation uses the built-in panel without a virtual display (reason) | canonical `1800x1169@2x@120` virtual display presents built-in geometry; panel/notch facts derived from it are emulated |
| `bare-trim` | validated login-safe trim profile observed active | native: validated trim profile active; none: no validated trim active (reason) | login-safe trim profile active |

Capabilities are a closed, versioned catalog (v1 above); unknown IDs are validation errors, never
ignored. Driver ops (Area 05) use only these IDs: pointer/keyboard ops require
`pointer-input`/`keyboard-input`, AX requires `ax`, non-ASCII text requires `input-unicode`,
dismissing arbitrary banners requires `notifications-dismiss`, foreground activation requires
`app-foreground`, recording requires `capture-recording`; the remaining ops map to `app-launch`,
`capture-screenshot`, `clipboard`, `notifications`, `locale`, `gui` or `ax`. `input-targeted` is
experimental and not in the v1 catalog (tests cannot request it), and Shadow never uses
system-wide or private per-process event injection. The in-app adapter contract is usable by a
cooperating app in any mode; its environment variables use the `STAGE_SHADOW*` names (set only
for the target app process; tests/scripts MUST NOT read or receive them). `stage modes --json` reports
per-capability `{status, fidelity, expected_fidelity, mechanism, observation_source, reason}` with
remediation; default `requires` accept emulated delivery, while a manifest requirement for
`fidelity: native` is opt-in and is checked against the delivered/observed result, never passing
on emulation.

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
    "fidelity": "emulated", "mechanism": "virtual display matching built-in panel",
    "observation_source": "display descriptor probe",
    "physical": false, "safe_area_top_pt": 38, "notch": true
  },
  "capabilities": {
    "gui": {"status": "available", "fidelity": "native", "expected_fidelity": null,
      "mechanism": "dedicated Aqua session", "observation_source": "session probe", "reason": null},
    "physical-panel": {"status": "available", "fidelity": "emulated", "expected_fidelity": null,
      "mechanism": "virtual display matching built-in panel geometry, scale, 120 Hz and notch safe area",
      "observation_source": "display descriptor probe", "reason": null}
  },
  "environment": {"workspace": "...", "artifacts": "...", "locale": "en_US.UTF-8",
                  "timezone": "UTC", "keyboard_layout": "US"},
  "warnings": []
}
```

### 4.4 Negotiation, preflight and no-fallback

> **Simulated backend provenance:** a simulated/fake backend accepts only
> `ObservationSource::Simulated` facts (real backends accept `host_probe`,
> `host_config` and `operator`; the two policies are never mixed). Available
> capability results resolved from simulated facts report
> `observation_source: "simulated"` and `fidelity: null` — never `native` or
> `emulated`. A `{capability, fidelity: native}` requirement is refused on a
> simulated backend with the canonical `capability.missing` error.



Negotiation order (all before any `up`/test side effect):

1. Parse mode and validate Stagefile `modes.allowed` contains it (else `config.mode_not_allowed`, exit 2).
2. Compute requirements: test `requires` (capability IDs or `{capability, fidelity: native}`) ∩
   observed capability results after cheap live probes. Missing host fact or unmet native
   fidelity → `capability.missing` (exit 7), with
   `{missing:[{capability, required_fidelity, status, observed_fidelity?, expected_fidelity?, mechanism, observation_source, reason_code, remediation}]}`.
   Permission preflight runs before app launch: every required Stage/app permission must already
   be granted (via owner-approved setup or isolated-account seeding); otherwise fail before
   launch with `capability.tcc_grant_missing` (exit 7) and remediation "run the permission setup"
   (`stage permissions`). Real runs never prompt.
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
    requires:
      - gui
      - capability: physical-panel
        fidelity: native
    timeout: 2m
```

- Default `requires: []`; entries are a capability ID (accepts emulated delivery, labelled) or
  `{capability, fidelity: native}` (opt-in); validation rejects unknown capability IDs or
  fidelity values at Stagefile load.
- `stage plan --mode M` outputs per-test `satisfied`/`missing` with observed fidelity and exits 7
  if any requested test has a missing requirement or unmet native-fidelity requirement.
- `stage test --mode M TEST` with unmet requirement exits 7 with a clear reason before launching
  anything. Never downgrades to emulation, skips with exit 0, or substitutes another mode.
- In a matrix, `capability.missing` is a declared non-result: it is not a mode failure, does not
  count as pass, and is listed in `MatrixVerdict.declared_differences` with required/observed
  fidelity.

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
| Env vars | `STAGE_RUN_ID`, `STAGE_CORRELATION_ID`, `STAGE_TEST_NAME`, `STAGE_TIMEOUT_SECS`, `STAGE_WORKSPACE`, `STAGE_ARTIFACTS`, `STAGE_FIXTURE_HOME`, `STAGE_APP_DATA`, `STAGE_TMPDIR`, `STAGE_LOCALE`, `STAGE_DISPLAY_WIDTH_PT/HEIGHT_PT/SCALE/REFRESH_HZ`, `STAGE_DRIVER`, `STAGE_DRIVER_SOCK`, `STAGE_DRIVER_TOKEN_FILE` (path only); `HOME=$STAGE_FIXTURE_HOME`, `TMPDIR=$STAGE_TMPDIR`, `LANG=LC_ALL=$STAGE_LOCALE`, `TZ`; tests never receive `STAGE_MODE` or any mode-specific variable | in-app adapter launch hook (usable in every mode) adds `STAGE_SHADOW=1`, `STAGE_SHADOW_RUN_ID`, `STAGE_SHADOW_HEARTBEAT`, `STAGE_SHADOW_BADGE` to the app process only (tests must not read/receive them) and enables the authenticated local adapter; mode metadata only in `meta/environment.json` |
| Display/coordinates | Logical points, origin top-left of target display; input coordinates in points converted by backend; screenshot pixels = points × `backing_scale`; viewport geometry from `display` metadata (panel facts record geometry/scale/refresh, mechanism, observation source and fidelity; real built-in panel probe yields native readings, virtual-display/synthesized geometry yields emulated matching size/scale/120 Hz/notch safe area; refresh is whatever cadence was observed) | panel/notch/refresh/performance facts carry `fidelity` + `mechanism`; tests needing exact physical geometry declare `physical-panel` with `fidelity: native` |
| Physical panel | `panelprobe.swift` read-only checks (`physical_builtin_panel`, `promotion_refresh_hz`, `hardware_notch_geometry`, `dock_menubar_visible_frame`) recorded with mechanism, observation source and fidelity: real built-in panel probe yields native; virtual-display/synthesized notch safe area yields emulated even on a notchless Mac; unavailable only when no panel surface can be supplied | fidelity/mechanism in metadata/evidence; native-fidelity requirement fails with a clear reason when only emulation is delivered and never passes on emulation |
| TCC/permissions | Same permission-state probe API; permission names `accessibility`, `screen_recording`, `input_monitoring`, `automation`; before real runs a separate owner-initiated setup step (`stage permissions`, onboarding or `stage doctor` remediation) triggers macOS prompts for Stage's own permissions (Accessibility for AX actions and frontmost/key observation, Screen Recording for capture, Input Monitoring for the listen-only owner-input detector) and the app under test's declared permissions; owner-approved grants are real (`native`); real runs preflight every required grant, refuse before launch with remediation "run the permission setup", and any prompt appearing during a run fails the run (counted; never clicked); tests needing seeded grants declare `tcc-isolated` | shared session: owner-approved grants are native; denied/not-determined cannot be seeded natively (not-determined would prompt mid-run) and are emulated through the in-app adapter (app reports the test's requested permission state to its own code; tests app handling, not OS enforcement; OS enforcement requires `fidelity: native`; none for non-cooperating apps). Isolated accounts keep native helper/approval seeding. TCC grants bind to code signatures: app launched via LaunchServices as its own responsible process (not attributed to Stage/terminal); setup detects ad-hoc-signed apps (grants reset each rebuild) and recommends a stable signing identity (Apple Development or local self-signed), never hiding it |
| Clipboard | UTF-8 read/write/clear; starts empty per test; non-text types return identical unsupported error; cleared at end | Shadow snapshots and restores console plain-text pasteboard around the run |
| Notifications | Same test-scoped post/observe/clear API; starts clean; no residual banner; `stage_notifications_onscreen=false` in verdict; arbitrary system-banner dismissal requires `notifications-dismiss` | Shadow uses test-scoped delivery/observation only and never alters console DND; dismissal is emulated for test-created banners in a shared session and never dismisses owner banners |
| Keyboard/input | Same grammar/keycodes/readiness probe; pointer/keyboard/input-unicode/foreground/real-cursor results report `{status, fidelity, expected_fidelity, mechanism, observation_source, reason}`; delivery mechanisms: viewer HID and authenticated in-app adapter dispatch are native, AX actions for pointer/keyboard/text are emulated, and in-app adapter foreground/real-cursor state is emulated without touching the owner's focus or cursor; non-cooperating apps with no non-intrusive mechanism report `none` with a clear reason; Shadow never moves the console cursor, takes keyboard focus, or uses system-wide or private per-process event injection | per-operation fidelity events record which mechanism delivered each op |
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
    "reason": "capability.missing", "capabilities": ["physical-panel"],
    "required_fidelity": "native", "status": "unprobed", "expected_fidelity": "emulated", "observed_fidelity": null}]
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
| Capability missing | requirement ∩ observed before `up`/run | exit 7 `capability.missing`, list each missing capability with required/observed fidelity + reason + remediation; no side effects; matrix cell `not_applicable`/`not_run` |
| Required permission not granted | permission preflight before app launch | exit 7 `capability.tcc_grant_missing` with service/requester and remediation "run the permission setup" (`stage permissions`); no app launch; prompt during run fails the run |
| Native fidelity required | requirement `fidelity: native` ∩ delivered `emulated`/`none` | exit 7 `capability.missing` with clear reason naming the mechanism (e.g. virtual-display/synthesized geometry or AX input delivery); never passes on emulation |
| Mode unavailable / opt-in off / wrong SIP | preflight (`stage modes`, `plan`, `up`) | exit 7 `capability.mode_unavailable`/`capability.sip_posture_mismatch` or exit 97 `policy.consent_missing`/`policy.shadow_disabled`; guidance to `stage doctor`, SIP recovery docs; no fallback |
| Another mode active | session/lease record mode mismatch | exit 97 `policy.mode_conflict`; require `stage down` or explicit `--replace` teardown |
| Shadow guard/consent/preflight | `validate_shadow_preflight` + local-first checks | exit 97 before any host mutation; existing watcher/lock untouched; no console-idle requirement |
| Shadow coexistence violation | per-run observation: cursor position, frontmost/key app, on-screen window list (plus watcher violation, prompts/notifications, machine-state diff) | fail verdict, restore state, release lock, evidence lists problems |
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
   save/restore, notifications, owner-approved permission setup/preflight probe and code-signature
   guidance, locale/timezone/layout launch args, input readiness — implemented in
   driver/backends (Areas 5/8) against this contract.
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
| P1 | Workspace/env parity | same canonical `/Users/Shared/stage/runs/<run_id>/` paths, `cwd`, `HOME`/`TMPDIR`/locale/timezone env, directory layout, no `STAGE_MODE`/in-app adapter vars in tests; mode metadata only in `environment.json` |
| P2 | Viewport/coordinates | same logical-point input and screenshot geometry contract; fixture target hit matches for observed capability; panel/notch/refresh facts record fidelity, mechanism and observation source from actual delivery (real built-in panel probe yields native; virtual display/synthesized geometry yields emulated); a `fidelity: native` requirement fails with a clear reason when only emulation is delivered and never passes on emulation |
| P3 | Keyboard/pointer/input | `pointer-input`/`keyboard-input`/`input-unicode`/`app-foreground`/`real-cursor` produce same fixture output across viewer HID or in-app adapter dispatch (native click/typing; emulated foreground/real-cursor state) and AX fallback for non-cooperating apps (emulated pointer/keyboard/text); non-cooperating apps with no non-intrusive mechanism report `none` with clear reason; AX operations produce same effect; readiness probe works; Shadow verifies cursor/focus unchanged and owner frontmost/key app unchanged; per-op fidelity events record mechanisms; no system-wide or private per-process event injection |
| P4 | Clipboard | empty start, read/write/clear, non-text unsupported; Shadow snapshots/restores console pasteboard snapshot |
| P5 | Notifications | test-scoped post/observe/clear returns same event in all modes; arbitrary dismissal (`notifications-dismiss`) is native in the test's own session and emulated for test-created banners in a shared session (never owner banners); no residual banner, consoles' DND/state unchanged |
| P6 | TCC/permissions | permission probe schema identical; separate owner-initiated setup (`stage permissions`/onboarding/doctor) grants Stage's Accessibility/Screen Recording/Input Monitoring and app declared permissions natively; real runs preflight every grant, refuse before launch without setup, and any prompt fails run; `tcc-isolated` is native for owner-approved grants and isolated-account helper seeding, emulated via in-app adapter for denied/not-determined in shared session (app-handling only), none for non-cooperating apps, and `fidelity: native` enforces OS enforcement; LaunchServices responsible-process request attribution and ad-hoc-signing detection/recommendation covered |
| P7 | Locale | fixture sees configured locale/format/timezone/layout in all modes even with different console setting; no global defaults write |
| P8 | Exit/timeout/signal | payload rc recorded identically; timeout → 98 and cleanup; SIGINT/SIGTERM → 9 if cleanup clean else 70; Stage exit mapping identical |
| P9 | Evidence schema parity | all bundles validate Area 09 v2 layout; only `mode_metadata`/capability fields (fidelity, mechanism, observation source) differ; artifact schema/hashes comparable |
| P10 | Capability negotiation | static `stage plan` and runtime `capability.missing` only when no mechanism exists on host/app or an opt-in native-fidelity requirement is unmet (`physical-panel`/`hardware-notch` `fidelity: native` fails with clear reason when the delivered mechanism yields emulated/none, never passes on emulation); every result reports `{status, fidelity, expected_fidelity, mechanism, observation_source, reason}`; default requirements accept emulated delivery, `fidelity: native` is opt-in; `full-sip` follows observed host posture; `tcc-isolated` reports native/emulated/none results per mechanisms (shared-session denied/not-determined emulated; helper-seeded isolated accounts native; non-cooperating app none); missing grants fail preflight with `capability.tcc_grant_missing` and "run the permission setup"; unknown capability or fidelity rejected at load |
| P11 | No silent fallback | disabled Shadow/consent missing/Bare disabled/wrong SIP/mode unavailable/capability mismatch: exact canonical code/exit, no test execution, no session/label/helper side effects, other modes untouched |
| P12 | Bare login safety | validator/compiler/helper reject `com.apple.SystemUIServer.agent` + every protected label; restore guard on simulated failure; ≥3 repeated down/up fresh-login cycles in CI acceptance (≥10 soak/release) with no `SystemUIServerLoginFail`, healthy session, clean machine state; memory measured login-safe |
| P13 | Lifecycle/lease | mode conflict refuses without teardown; `--replace`/`down` cleans old mode; lease conflict 97; matrix sequences modes under one lease and leaves nothing residual |
| P14 | Network/audio | loopback fixture passes all modes; external network refused; audio capability missing identically |
| P15 | Legacy compatibility | existing `shadow.rs`/`composite.rs`/lease/job tests pass; v1 evidence and `composite::compose` still work |

**Acceptance criteria:** all modes implement one `ModeContract` with no mode branching above it;
sample suite runs unchanged in Shadow, Twin, Bare with identical functional outcomes except
recorded fidelity and host-fact capability results (native-fidelity requirements fail with clear
reason and never pass on emulation); parity catalog green (Linux unit + macOS acceptance); every mode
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
2. **Coexistence and capability fidelity:** Shadow runs with the owner actively using the Mac;
   there is no console-idle preflight, and per-run observation verifies the cursor, keyboard
   focus/frontmost/key app and on-screen window-list guarantees. The mode-neutral in-app adapter
   contract is usable by a cooperating app in any mode: it gives native click/typing in-process
   and emulated foreground (in-app active/key state as the app sees it), real-cursor (app-local
   position/readback) and test-created notification dismissal without touching the owner's cursor,
   focus or banners. Other apps receive Accessibility actions (emulated for pointer/keyboard/text);
   where no non-intrusive mechanism exists the result is `none` with a clear reason, and Shadow
   never uses system-wide or private per-process event injection. Clipboard read/write/clear
   snapshots/restores the console pasteboard under per-run consent; notifications are test-scoped
   only (`notifications-dismiss` emulated for test-created banners in a shared session, never
   owner banners). Virtual-display and synthesized panel/notch geometry yields emulated facts
   (including a notch safe area on a notchless Mac in any presentation), while a real built-in
   panel probe yields native facts; fidelity and mechanism are recorded per run and never looked
   up from the mode. Default requirements accept emulated delivery; `fidelity: native` is opt-in
   and fails with a clear reason when the run delivers only emulation, never passing on emulation.
3. **Protected quorum/capture list:** single source is Area 06's compiled catalog (including
   proven `com.apple.SystemUIServer.agent`); Area 06 enumerates per-build in Sprint 0 before Bare.
4. **SIP probe parsing/builds:** Area 06 parser/versioning; unsupported/unknown output fails
   closed; macOS updates invalidate login-safe records and trigger revalidation.
5. **Bare identity:** explicit `ModeId::Bare`/`StageKind::Bare`, sharing `AccountSessionBackend`
   with Twin but with consent + login-safe trim/restore guard.
6. **Capability-missing semantics:** single-mode missing host fact or unmet native-fidelity
   requirement exits 7 with `capability.missing` and clear reason; matrix cell
   `not_applicable`/`not_run` with matrix `overall: incomplete` and primary class exit 7 unless
   cleanup 70; never exit 0 and never pass on emulation.
7. **`guard::Mode` naming collision:** rename existing enum to `GuardMode` during implementation.
8. **Audio:** remains unavailable in all modes until an isolated per-session audio route exists;
   added later only as a catalogued capability, not a hidden mode difference.
9. **Driver transport:** local run-root Unix socket on the macOS host (no SSH/network forward in
   v1; see Area 05/08).
10. **Permission setup and `tcc-isolated`:** owner-initiated `stage permissions` setup (also
    onboarding/`doctor` remediation) triggers macOS prompts for Stage's own permissions
    (Accessibility for AX and frontmost/key observation, Screen Recording for capture, Input
    Monitoring for the listen-only owner-input detector) and app declared permissions; approvals
    yield native grants. Real runs preflight grants and never prompt; a prompt fails the run.
    Shared-session denied/not-determined are emulated through the in-app adapter (app handling,
    not OS enforcement; `fidelity: native` requires enforcement; none for non-cooperating apps);
    isolated accounts keep native helper seeding. App TCC requests run via LaunchServices as the
    app's own responsible process; ad-hoc-signed apps warn (grants reset per rebuild) and setup
    recommends a stable signing identity.
