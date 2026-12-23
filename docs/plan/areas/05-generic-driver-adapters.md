# Area 5 — Generic macOS app driver, driver API and test-adapter contract

Status: planning artifact for the grand plan. GUI is out of scope; every driver capability is
reachable through CLI, Unix-socket RPC and the in-stage client library so a future GUI can be a
thin consumer.

## 1. Scope and objectives

This area owns the mode-neutral surface that launches, observes and drives **arbitrary macOS
apps** (plus test harnesses that embed them) identically in Shadow, Twin and Bare. It covers:

- a single versioned driver command contract (JSON over a run-scoped socket) and its Rust client;
- coordinate/display normalization across the console built-in panel and virtual-display
  presentations (panel/notch/refresh fidelity recorded per run from mechanism and observation,
  never looked up from the mode);
- input, capture, clipboard, window, Accessibility (AX), notification, lifecycle and permission
  primitives with one capability catalog reporting `{available, fidelity, mechanism,
  observation_source, reason, observed}` from observed host facts and how each capability was
  delivered;
- deterministic wait/assertion primitives and machine-readable driver events;
- test-adapter API: shell tests first, optional XCTest/UI-test, pytest and webview adapters;
- an in-memory Linux fake driver and fixture-backed contract tests.

Outcomes: a test only sees app bundle, driver ops and observed capability results; a test whose
requirement is unavailable from an observed host fact or that requires `fidelity: native` when
only emulation is observed fails before the test runs with `capability.missing` and a clear
reason/remediation; no mode-specific branch exists in tests; the driver never needs broad root
or a mutable global state; every operation leaves no held button, key, app, recorder or socket
behind.

## 2. Non-goals and deferred items

- GUI panels, live-view controls, accessibility-tree inspectors (deferred; consume RPC only).
- Cross-machine driving: the driver targets one Mac session per run.
- Web-driver general browsing, mobile, Windows/Linux target apps (pytest adapter only runs tests
  on macOS; fake driver is for Stage's own tests, not target emulation).
- Native plugin loading into the privileged helper. Adapters are built-in or out-of-process stdio
  executables; never loaded into daemons as shared objects.
- Pixel-perfect visual diffing and OCR/vision assertions (a future adapter can consume screenshots).
- `input-targeted` (CGEventPostToPid / private per-process pointer delivery) is not in the v1
  capability catalog and is unavailable in every mode; Shadow never uses system-wide or private
  per-process event injection, and future support requires a catalog version bump and measured
  parity.
- WebView adapter is specified as a contract stub only (last priority).

## 3. Normative requirements

- **R1** Every driver operation MUST be available with the same op name, argument schema, result
  schema and error codes in Shadow, Twin and Bare whenever its requirement is satisfied by
  observed host facts and delivered fidelity/mechanism. Tests MUST NOT branch on mode.
- **R2** Capabilities with no mechanism on the host/app (`none`) or opt-in unmet
  `fidelity: native` requirements MUST fail before app launch with `capability.missing` (listing
  required/observed fidelity, mechanism, observation source, reason, available capabilities and
  remediation). Default requirements accept labelled emulated delivery; silent downgrade of
  opt-in native fidelity to emulation is forbidden.
- **R3** All coordinates in the contract are logical points, top-left origin, display-local.
  Raw framebuffer pixels, AX/CG window globals and NSScreen bottom-left coordinates MUST NOT leak
  across the API.
- **R4** Input semantics are atomic per high-level op: a failed/aborted click, drag, key press or
  type MUST release every button/modifier it pressed before returning. Held state exists only
  inside an explicit `input.sequence` and MUST be released at sequence end, cancellation, client
  disconnect or run cleanup.
- **R5** In Shadow the driver MUST NOT take or move the console cursor, take keyboard focus or
  change the frontmost/key app, or show a window on screen, and MUST NOT click Notification
  Center/Control Center or system prompts. The mode-neutral in-app adapter contract is usable by
  a cooperating app in any mode: it delivers native click and typing in-process (AppKit event
  dispatch, hit-testing, first responder, text input and IME) with no cursor, focus or TCC change,
  plus emulated foreground (in-app active/key state as the app sees it), real-cursor (app-local
  position/hover/readback) and test-created notification dismissal without touching the owner's
  focus, cursor or banners. Any other app receives Accessibility actions (emulated for
  pointer/keyboard/text); where no non-intrusive mechanism exists the result is `none` with a
  clear reason, and the driver never uses system-wide or private per-process event injection.
- **R6** The driver MUST NOT modify TCC databases, SIP, launchd labels, preferences or helper
  approvals. Missing permissions return `capability.tcc_grant_missing`; seeding goes only through
  the approved helper/approvals path (Area 6).
- **R7** App termination MUST verify PID *and* start identity recorded at launch/attach, MUST send
  graceful termination first, and MUST NOT use name-based kills. Attach is allowed only to PIDs
  owned by the run or explicitly allowlisted bundles with uid match.
- **R8** The run socket MUST be a local Unix socket in a 0700 run dir (0600 socket) — no network
  listener — and require a per-run 256-bit token delivered by a 0600 file (never argv or
  env-visible secret values).
- **R9** Typed text, clipboard contents and window titles MUST NOT be persisted in evidence by
  default; text ops accept `sensitive:true`, evidence stores length/hash only.
- **R10** Every wait MUST have a finite deadline on a monotonic clock and return the last
  observation on timeout. No unbounded polling or default-infinite waits.

## 4. Contracts and data models

### 4.1 Transport and envelope

New crate `stage-driver` (OS-neutral, `#![forbid(unsafe_code)]`) owns wire types and the client.
Each run exposes one Unix socket under the shared run root
(`/Users/Shared/stage/runs/<run_id>/driver/sock`, 0700 dir/0600 socket, local-only — no network
listener, no SSH/tunnel in v1). Test processes get `STAGE_DRIVER` (driver CLI path),
`STAGE_DRIVER_SOCK`, `STAGE_DRIVER_TOKEN_FILE` (0600 file containing a per-run 256-bit token),
`STAGE_RUN_ID`, `STAGE_CORRELATION_ID`, `STAGE_WORKSPACE`; there is no mode variable in test
env. Twin/Bare's in-session `stage-driverd` and Shadow's console-side driver agent (including
the authenticated local adapter for cooperating apps under the mode-neutral in-app adapter
contract) serve the protocol; the daemon issues a signed/validated policy+token into the run dir
before launch and seals the returned journal into evidence. No `0.0.0.0` bind.

Request/response are one JSON object per line with correlation id; streaming ops
(`events.poll`, recording progress) use NDJSON chunks.

```json
{"v":1,"id":"c17","run_id":"run-20261220T120000Z-a1b2c3d4","op":"pointer.click",
 "args":{"target":{"point":{"x":412,"y":280}},"button":"left","count":1,"modifiers":[]},
 "timeout_ms":5000}
```

Success: `{"v":1,"id":"c17","ok":true,"result":{...},"elapsed_ms":14}`.
Failure: `{"v":1,"id":"c17","ok":false,"error":{"schema_version":1,"code":"capability.missing",
"class":"capability_failure","severity":"error","phase":"preflight",
"message":"pointer.click requires native fidelity, but the app does not honor the in-app adapter contract; only emulated AX delivery is available and Shadow will not touch the owner's cursor",
"retryable":false,"retry":{"eligible":false,"max_attempts":0,"backoff":"none","reason":"capability_absent"},
"remediation":{"summary":"Add the in-app adapter contract to the app, drop the native-fidelity requirement to accept emulated AX delivery, or run in a session whose viewer owns the cursor.",
  "agent_action":"stop","human_required":false,"steps":[],"do_not":["switch modes silently","move the console cursor"]},
"context":{"mode":"shadow","operation":"pointer.click"},
"details":{"required":{"capability":"pointer-input","fidelity":"native"},"available":["ax","capture-screenshot"],"observed":{"available":true,"fidelity":"emulated","mechanism":"Accessibility action","observation_source":"driver dispatch","reason":"app does not honor the in-app adapter contract","observed":true}}}}`.
Codes are Area 01 dotted catalog codes: `capability.missing`,
`capability.tcc_grant_missing`, `driver.not_found`, `driver.stale_ref`,
`driver.invalid_argument`, `driver.conflict`, `policy.guard_refused`, `session.not_up`,
`session.tainted`, `test.app_crashed`, `test.app_hung`, `viewer.capture_broken`,
`timeout.operation`, `timeout.test`, `test.adapter_failed`, `harness.invariant_violation`.

### 4.2 Display and coordinate model

`session.info` returns the immutable display descriptor, selected once per run:

```json
{"display":{"ref":"d:1","kind":"physical","native":true,"fidelity":"native",
  "frame_pt":{"x":0,"y":0,"w":1800,"h":1169},
  "visible_frame_pt":{"x":0,"y":0,"w":1800,"h":1130},
  "backing_scale":2,"pixel_size":{"w":3600,"h":2338},"refresh_hz":120,
  "safe_area_top_pt":38,"aux_top_left_w_pt":790,"aux_top_right_w_pt":790,
  "simulated":false}}
```

A virtual-display descriptor reports `kind:"virtual"`, `native:false` and `fidelity:"emulated"`
with the built-in panel's size, backing scale, 120 Hz refresh and notch safe area supplied to the
app (same `safe_area_top_pt`/auxiliary geometry as the host built-in panel); a profile's
simulated-notch setting is never reported as hardware. A real panel descriptor comes from the
existing `mac/panelprobe.swift`; its factual readings are `native` unless a value was synthesized,
and a notch safe area supplied on a notchless Mac is `emulated` in any presentation. Refresh
fidelity follows the observed cadence. Every panel, notch, refresh and performance fact records
its fidelity, mechanism and observation source; a test requiring `fidelity: native` fails with a
clear reason when only emulation is delivered and never passes on emulation. Invariants:
point `(0,0)` is the display frame's top-left; valid points lie in `frame_pt`; pixel conversion is
`round((p - frame.origin) * backing_scale)` and back with `floor`/half-up rounding pinned by
fixture tests; window/AX bounds are converted from global top-left points by subtracting
`frame.origin`; windows outside the target display return `off_target_display` with their
normalized bounds. Screenshot regions use logical points and return pixel dimensions + scale.

### 4.3 Command surface

| Group | Ops | Result highlights |
|---|---|---|
| Session | `session.info`, `capabilities.get`, `run.close` | mode-neutral `display`, capabilities, locale/timezone/keyboard layout, workspace; `run.close` releases held state, stops recording, stale refs |
| App lifecycle | `app.launch`, `app.attach`, `app.terminate`, `app.state`, `app.events` | `app_ref`, `pid` (opaque to tests), bundle id, state `launching/running/not_responding/exited/crashed/terminated`, exit signal/code, launch elapsed ms |
| Capture | `capture.screenshot`, `recording.start`, `recording.stop` | PNG path + sha256 + pixel dims; recording manifest with frame timestamps and effective fps |
| Pointer | `pointer.move`, `pointer.click`, `pointer.drag`, `pointer.scroll`, `pointer.sequence` | atomic; logical points; button, count, modifiers, duration ms, wheel dx/dy in logical lines |
| Keyboard | `key.press`, `key.combo`, `key.down`, `key.up`, `text.type`, `text.set` | US key names or single ASCII chars (`stage-rfb::keysym` names), modifiers canonical order; non-ASCII `text.type` requires `input-unicode`; `text.set` uses `ax` |
| Clipboard | `clipboard.read`, `clipboard.write`, `clipboard.clear` | text, byte length, sha256; writes bounded 1 MiB; UTF-8 only |
| Windows | `windows.list`, `windows.get` | run-scoped `window_ref`, owner `app_ref`, layer, logical bounds, alpha, on_screen, is_key/main, optional title only for owned apps; newest-first then stable by ref |
| Accessibility | `ax.tree`, `ax.query`, `ax.inspect`, `ax.action`, `ax.set_value`, `ax.focus` | opaque `element_ref` (`ax:<run>:<n>`), role/subrole/title/identifier/value/enabled/frame, deterministic pre-order DFS, depth/node caps, `driver.stale_ref` |
| Wait/assert | `wait.for`, `assert.that` | predicate DSL below; structured `{passed, elapsed_ms, polls, last}` |
| Notifications | `notifications.post`, `notifications.list`, `notifications.clear`, `notifications.dismiss` | test-scoped post/observe/clear in all modes; arbitrary dismissal (`notifications.dismiss`) requires `notifications-dismiss` (native in the test's own session; emulated for test-created banners in a shared session, never owner banners) |
| Permissions | `permissions.status` | per-service `accessibility`, `screen_recording`, `input_monitoring`, `automation` states `granted/denied/not_determined/unknown` without prompting; real runs preflight grants and refuse before launch with "run `stage permissions`" remediation |
| Events | `events.poll` | ordered driver events (`app.launching`, `app.exited`, `permission_missing`, `viewer.capture_broken`, `assert.failed`) |

`wait.for` conditions: `app.running`, `app.frontmost`, `app.exited`, `window.exists`,
`window.gone`, `window.state`, `ax.exists`, `ax.value`, `ax.enabled`, `screen.changed`
(region + threshold), `clipboard.equals` (hash), `notification.appears`, `file.exists` (workspace
only). Arguments: `{condition, args, timeout_ms, poll_ms (default 100, capped), description}`.
`assert.that` is `wait.for` with `timeout_ms:0` and returns a named assertion record placed in the
evidence bundle by the adapter/engine.

### 4.4 Input delivery and parity

Semantic input is compiled to the mechanism appropriate to the presentation, target app
cooperation and permission; the op contract is identical and fidelity is recorded per operation
(with events when the mechanism varies within a run):

| Backend | Used when | Mechanism | Fidelity | Notes |
|---|---|---|---|---|
| `viewer_rfb` | viewer-owned session | persistent RFB viewer (`stage-rfb`) pointer/keysym; existing `stage-input` warm-up proof | native | HID-level events in the session; framebuffer pixels from display transform; no TCC grant; viewer connection adds one status item, so coordinate reads happen on the same connection |
| `inapp` | any presentation, app honors the in-app adapter contract | authenticated local adapter in the target app: AppKit event dispatch, hit-testing, first responder, text input/IME, NSApp/NSWindow activation state, app-local pointer position/readback | native for click/typing/input; emulated for foreground/real-cursor | in-process delivery with no cursor, focus or TCC change; made active/key inside its own process without system activation so the owner's frontmost/key app never changes; never moves the console cursor |
| `ax` | any session with AX permission; fallback when HID/in-app input is unavailable | AXUIElement actions/set_value/focus | native for AX tree/query/action; emulated for pointer/keyboard/text synthesized through AX | works hidden/background; no cursor or activation; operations undeliverable without touching owner cursor/focus fail with a clear reason; `text.set` uses AX |
| `test_native` | adapters with their own input (`xcuitest`) | test runner drives app | recorded per adapter mechanism | driver only launches/observes/captures; `input.owner` prevents double-driving |
| `session_hid` | not offered in v1 | CGEventPost inside console session | none | would activate target/move owner cursor; system-wide or private per-process event injection is never used |

Keyboard layout/timezone/locale are fixed per run from the Stagefile `environment`
(`keyboard_layout` default US, `locale` default en_US.UTF-8, `timezone` default UTC) and reported
in `session.info` plus launch env/args; isolated-account sessions never write global preferences.
Non-ASCII text uses `input-unicode` delivered via in-app adapter/IME or HID (native) or AX
`set_value` (emulated); otherwise `driver.invalid_argument`/`capability.missing` as appropriate.
Parity requires that for any op/capability available, the app-visible effect, result schema and
failure codes match; fidelity/mechanism differences are recorded per operation, never inferred
from the mode.

### 4.5 Lifecycle, crash detection and permissions

An in-session agent (`stage-driverd`) runs as the target account in the session. Isolated-account
sessions start it as a launchd agent for the run; the console presentation starts it as the
console user tied to the run's lifetime (no resident console daemon). `app.launch` accepts bundle
path/id, argv, allowlisted env (the in-app adapter launch hook adds its `STAGE_SHADOW*` contract
env; test scripts never see it), working dir inside the workspace, activation
(`hidden|background|foreground`; `foreground` requires `app-foreground`, delivered natively in an
isolated session or emulated via in-app adapter state without taking owner focus, and `none` with
a clear reason for a non-cooperating app), stdout/stderr files, `requires` (default accepts
emulated delivery; `fidelity: native` is opt-in) and timeout. Cooperating apps in any presentation
connect the authenticated local in-app adapter. The agent launches the app via LaunchServices as
its own responsible process (so TCC requests are attributed to the app, never Stage or a terminal)
and records PID + start time + audit token, and observes
termination via process wait/NSWorkspace. `exited` exit code 0 is normal; signal/crash
termination reason yields `crashed` and looks up crash reports under the target account's
DiagnosticReports (paths/hashes only). Attach verifies uid, bundle id allowlist and lease policy.
`terminate` sends graceful quit, waits `grace_ms`, then signals only the verified process group
identity; escalation beyond SIGKILL returns `policy.guard_refused`.

Permissions: before dispatch, ops check `permissions.status` for the initiating binary identity
(driver agent for HID/capture, target app for AX of its own UI, test runner for AX inspection)
using canonical service names `accessibility`, `screen_recording`, `input_monitoring`,
`automation`; probes are read-only (`CGPreflight*`-style). Before real runs, a separate
owner-initiated setup step (`stage permissions`, onboarding, or `stage doctor` remediation)
triggers the macOS prompts for every permission needed: Stage's own (Accessibility for AX actions
and frontmost/key observation, Screen Recording for capture, Input Monitoring for the listen-only
owner-input detector) and the app under test's declared permissions. The owner approves; resulting
grants are real (`native`). Real runs never show a prompt: preflight checks every required
permission is already granted and refuses before app launch with `capability.tcc_grant_missing`
(service, requester, setup flow) and remediation "run the permission setup"; a prompt appearing
during a run fails the run and is never clicked. Isolated-account grants also keep native seeding
via `stage-helper seed-tcc-approval` with R21 approval. In a shared session, owner-approved grants
are native; denied/not-determined states cannot be seeded natively (not-determined would prompt
mid-run) and are delivered emulated through the in-app adapter (the app reports the test's
requested permission state to its own code; emulation tests the app's permission handling, not OS
enforcement, and tests needing enforcement require `fidelity: native`); `none` only for
non-cooperating apps. TCC grants bind to code signatures: the app under test is launched via
LaunchServices as its own responsible process (requests are not attributed to Stage or a
terminal); the setup step detects an ad-hoc-signed app under test (grants reset each rebuild) and
recommends a stable signing identity (Apple Development or a local self-signed identity), never
hiding it.

### 4.6 Capability declarations

Every mode publishes results from the one closed Area 02 capability catalog; tests declare
`requires` (capability ID, default accepting emulated delivery; or `{capability, fidelity: native}`
opt-in). Validation runs at plan time and again when the driver socket starts. Every driver op
maps to the canonical capability IDs (no op-level or underscore names). Each result is
`{available, fidelity, mechanism, observation_source, reason, observed}` where fidelity reflects
how the operation was actually delivered in the run (mechanism + observed host facts + app
cooperation), never a mode lookup; `none` only when no mechanism exists on the host/app at all:

| Driver op group | Required capability ID | Availability (host fact) | Delivery mechanisms → fidelity |
|---|---|---|---|
| `app.launch`/`attach`/`terminate`/`state`/`events` | `app-launch` | host LaunchServices | native: LaunchServices/`posix_spawn` |
| foreground activation | `app-foreground` | host Aqua session | native: real system activation in the app's own isolated session; emulated: app active/key inside its own process via in-app adapter (NSApp/NSWindow state as the app sees it) without system activation, owner frontmost/key app unchanged; none: non-cooperating app with no non-intrusive mechanism (clear reason) |
| `capture.screenshot` | `capture-screenshot` | host capture support | native: direct window/display/viewer-framebuffer capture; emulated: synthesized/resampled; console window content may need Screen Recording |
| `recording.start/stop` | `capture-recording` | host recording support | native: direct capture; emulated: sampled below observed cadence (effective fps/codec recorded with fidelity) |
| `ax.*`, `text.set` | `ax` | host AX permission | native: AX tree/query/action/set_value/focus; AX-delivered pointer/keyboard/text is emulated input |
| `pointer.*` | `pointer-input` | host pointer input | native: viewer HID or in-app adapter dispatch in any mode; emulated: AX action on non-cooperating app; none: no non-intrusive mechanism without owner cursor/focus (clear reason) |
| `key.*`, ASCII `text.type` | `keyboard-input` | host keyboard input | native: viewer HID or in-app adapter dispatch/IME in any mode; emulated: AX action/text set; none: no non-intrusive mechanism (clear reason) |
| non-ASCII `text.type` | `input-unicode` | host text input/IME | native: viewer HID or in-app adapter/IME in any mode; emulated: AX `set_value`; none: no non-intrusive mechanism (clear reason) |
| `clipboard.read/write/clear` | `clipboard` | host pasteboard | native: system pasteboard with console snapshot/restore and hashed evidence |
| `notifications.post/list/clear` | `notifications` | host notification service | native: test-scoped delivery/observation; console DND unchanged |
| `notifications.dismiss` | `notifications-dismiss` | host notification service | native: dismiss banners in the test's own session; emulated: dismiss only test-created banners in a shared session, never the owner's; none: no dismissable mechanism (clear reason) |
| `windows.*`, `wait.for`, `assert.that`, `events.poll`, `session.info`, `permissions.status` | `gui` (with op-subject capability where applicable) | host Aqua session | native: Aqua/display/query APIs |
| real HID pointer/readback checks | `real-cursor` | host HID pointer/readback | native: real HID pointer/readback in viewer-owned session; emulated: app-local pointer position/hover/readback via in-app adapter, never moving console cursor; none: non-cooperating app with no non-intrusive mechanism (clear reason) |
| panel / notch / virtual display | `physical-panel`, `hardware-notch`, `virtual-display` | panel/notch geometry can be presented; host supports virtual display | native: real built-in panel/hardware-notch probe; emulated: virtual display or synthesized geometry/safe area (including on a notchless Mac in any presentation); virtual-display none when built-in panel is presented without one |
| full SIP / isolated session / TCC seeding / Bare trim | `full-sip`, `isolated-session`, `tcc-isolated`, `bare-trim` | observed host SIP posture `full`; dedicated account provisioned; owner-approved setup or helper TCC seeding; validated trim observed active | full-sip: native when observed `full`; isolated-session: native dedicated account, none console session; tcc-isolated: native owner-approved grants (shared session) and helper-seeded isolated account, emulated denied/not-determined via in-app adapter in shared session (app handling, not enforcement; `fidelity: native` for enforcement), none non-cooperating app; bare-trim: native when active, none otherwise |

`capabilities.get` returns `{mode, backend, display, capabilities:{id:{available, fidelity,
mechanism, observation_source, reason, observed}}}` and per-op events record fidelity/mechanism
when it varies within a run. Tests whose requirements match observed host facts and delivered
fidelity/mechanism run unchanged across all three modes; pointer/keyboard/text ops use viewer HID
or in-app adapter dispatch (native) where available and AX (emulated) otherwise; foreground,
real-cursor and notification dismissal use their emulated mechanisms for cooperating/shared
sessions and report `none` with clear reason only when no non-intrusive mechanism exists.
Default requirements accept emulated delivery; `fidelity: native` is opt-in, with clear-reason
`capability.missing` when unmet. `input-targeted` is not in v1, and no mode uses system-wide or
private per-process event injection.

### 4.7 Test adapters and plugin API

Tests run as jobs inside the target session, never on the Linux host. Built-in adapters compile a
Stagefile test entry into an in-session process plus a result parser; all receive the same
`RunContext` (workspace, driver socket/token, artifact dir, timeout, required capabilities).

```ts
interface TestAdapter {
  id: "shell" | "xctest" | "xcuitest" | "pytest" | "webview";
  probe(host): {available, version?, missing_tools[]};
  plan(target, stagefile): {argv, env_allowlist, cwd, input_owner: "driver"|"adapter"};
  parse(resultDir, exitCode, journal): {outcome, cases[], artifacts[]};
}
```

- **shell** (default, mandatory in Sprint 1): `run: ./tests/smoke.sh` is an executable path
  invoked directly via argv as the target account (kernel shebang `/bin/sh` allowed; no
  `/bin/sh -c` wrapper or shell expansion), managed by `stage test`'s lifecycle; scripts never
  call `stage up/down` or acquire leases. The script uses the bundled macOS `stage-driver` CLI
  (`$STAGE_DRIVER app launch ...`, `stage-driver ax query ... --json`,
  `stage-driver wait app.running --timeout 20s`). Exit 0 = pass, 1 = product failure, 7 =
  capability/mode missing, 97 = policy refusal, 98 = timeout, 70 = cleanup failure; stderr and
  NDJSON journal become evidence.
- **xctest**: `xctestrun`/scheme, `xcodebuild test-without-building` with a small injected
  `XCTestObservation` helper that connects to `STAGE_DRIVER_SOCK`, launches the target app with
  `app.launch`, and exports `.xcresult` parsed to JUnit-like cases. Probe requires Xcode.
- **xcuitest**: `input_owner:"adapter"`; Stage supplies session/display, launch environment and
  artifact capture; XCUITest drives the app. Requires a foreground/visible test session; in
  console presentation it fails with a clear reason unless it can run without taking owner focus
  or the cursor.
- **pytest**: workspace virtualenv executes `python -m pytest --junitxml`; bundled pure-Python
  `stage_driver` client implements the same NDJSON protocol; probe requires Python/pytest.
- **webview**: contract stub; connects only to a declared app-exposed WebKit inspector port,
  requires bundle marker and explicit `webview` block; not in early milestones.
- **External adapters**: `stage-adapter-<id>` on PATH speaking one JSON request per line on stdio
  for `probe`/`plan`/`parse`; no shared library loading, no root, no console secrets in env.

## 5. Failure handling and edge cases

- **Capability or permission failure before launch**: no app is spawned; result carries
  `capability.missing` (or `capability.tcc_grant_missing` with service/requester and remediation
  "run the permission setup"), required list and remediation; verdict marks the test not run
  (never pass).
- **Viewer drop / capture black** (viewer-backed presentation): `viewer.capture_broken` or `session.tainted`;
  driver stops dispatch, releases held state, engine marks session tainted and offers the
  existing reset path. No automatic silent reconnect loop inside a running test.
- **Agent crash / socket loss**: client sees `session.tainted`/`session.not_up`; daemon tears
  down the run, kills only verified launched PIDs, removes sockets/tokens; evidence records the
  last acknowledged op.
- **App crash/hang**: exit is reported as `test.app_crashed` with recent driver ops and
  screenshot; waits fail fast with `test.app_crashed`/`test.app_hung` rather than burning the
  timeout; `not_responding` is reported from a liveness probe after a bounded hang window.
- **Stale refs**: any window/ax token invalid after window close, app restart or `run.close`
  returns `driver.stale_ref`; restarting an app invalidates all refs from the prior instance.
- **Stuck input on timeout/cancel/disconnect**: `run.close`, socket EOF or sequence cancellation
  releases buttons/keys through the backend's release path; RFB releases with zero mask; AX
  actions are single-shot.
- **Permission prompt/sheet appears**: real runs never prompt (preflight refuses missing grants
  before launch); if a system-owned prompt/sheet appears during a run, the driver detects it,
  never clicks it, records `capability.tcc_grant_missing`/`driver.conflict`, and the run fails
  in every mode (Shadow also treats it as a coexistence contract violation).
- **Clipboard in Shadow**: write snapshots prior plain-text/limited representations and restores
  on `run.close`; if restore fails, evidence flags it loudly and cleanup reports failure.
- **Clock/rounding edges**: DST/locale clock changes never affect waits (monotonic); off-display
  or rounded-to-edge points clamp only when within one point of the frame, else
  `driver.invalid_argument`.

## 6. Implementation plan

| Component | Location | Notes |
|---|---|---|
| Driver wire types, capability vocabulary, coordinate transforms, ref table, predicate evaluator, `Driver` trait, `FakeDriver`, NDJSON client | new `crates/stage-driver` | Pure Rust, `#![forbid(unsafe_code)]`, shared by daemon, CLI and adapters |
| Daemon driver policy/token issue, run-dir socket path, evidence hooks | `crates/staged`, `stage-core` config/evidence/events | Local Unix socket only (no tunnel/network); reuse guard allowlist for env/argv; reuse `stage-rfb` viewer for viewer-backed capture/pointer/keys |
| In-session agent `stage-driverd` (LaunchServices launch/attach, AX, CGWindow, SCK capture, clipboard, notifications, permissions) | new `mac/driver/` Swift package built on Mac; no privileged bits | Speaks the same JSON protocol; serves the run-root socket; policy enforced by daemon-issued plan + repeated agent-side checks |
| In-stage CLI `stage-driver` | binary in `crates/stage-driver` (macOS build artifact) | Shell adapter and humans use same commands via `$STAGE_DRIVER` |
| Baseline probes | extend `mac/tools/` (`winlist.swift`, `e2probe.swift`) into agent probes; reuse `mac/panelprobe.swift` | Display descriptor identical to Shadow evidence schema |
| Adapters | new `crates/stage-adapters` (built-in descriptors/parsers) + `mac/adapters/xctest` helper + `adapters/python/stage_driver` | Shell first; xctest/pytest next; webview stub |
| Generic example | `examples/notes-app/` (small non-Glance AppKit app with window, text field, button, menu, optional crash flag) + `Stagefile.yaml` + `tests/smoke.sh` + `tests/interaction.sh` | Proves product is app-agnostic |
| Evidence integration | `DriverRecord` block in verdicts: capabilities, display, app launch/exit, assertion results, driver op summary, permission events | Redacts text/clipboard; Area 9 owns schema placement |

Sequencing: freeze schemas/capability catalog and `FakeDriver` first; then local socket +
isolated-session RFB backend + agent launch/AX/window so the shell adapter and example pass in
Twin; then the mode-neutral in-app adapter and AX fallback; then
recording, notifications, clipboard edge cases; then optional adapters. Dependency boundaries: Areas 1/2 provide error codes and capability vocabulary; Area 3
parses `requires`/adapter fields; Area 4 owns run lifecycle and cleanup leases; Area 6 owns
TCC approval/helper seeding; Area 7 exposes `driver.*` RPC/MCP ops and client tokens; Area 9 owns
evidence placement/redaction; Area 10 owns conformance/fault suites.

## 7. Test and acceptance plan

- **Linux unit**: coordinate transforms (scale 1/2/3, notch/aux areas, negative global origin,
  window partially off-display, rounding half-up), predicate evaluator with fake clock, ref
  staleness, capability dispatch refusal before side effects, held-input release invariants,
  schema goldens, redaction (text/clipboard absent from serialized evidence), adapter parsers on
  fixture `.xcresult`/JUnit/journal files, `FakeDriver` full command table.
- **Linux integration**: daemon + `FakeDriver` over real Unix socket; token rejection (wrong
  token, wrong peer, bad perms); `capability.missing` exit before launch; timeout/cancel emits
  `run.close`; NDJSON ordering; CLI and adapter round trips; client disconnect releases held state.
- **macOS acceptance (generic example app, each of Twin/Bare/Shadow)**: permission setup triggers
  all Stage/app prompts, owner-approved grants preflight cleanly, missing grants refuse before
  launch with "run the permission setup", no prompt appears during runs, shared-session
  denied/not-determined `tcc-isolated` works emulated via in-app adapter (none for
  non-cooperating apps; `fidelity: native` enforcement only), isolated accounts keep native
  helper seeding, and ad-hoc-signed app detection recommends a stable identity; launch hidden,
  window list/get, AX tree/query/action/set, screenshot + region pixel assertion, wait
  conditions, clipboard read/write rules, test-scoped notifications, crash detection, terminate
  cleanup (no orphan PID), viewer-drop mid-run, `run.close` after client kill; pointer
  move/click/drag/scroll,
  typing and combos, Unicode, foreground, real-cursor and notification dismissal delivered via
  viewer HID/system mechanisms or the mode-neutral in-app adapter (native click/typing; emulated
  foreground/real-cursor/dismissal) and AX fallback/emulated mechanisms on non-cooperating apps
  (emulated for pointer/keyboard/text), producing the same fixture output; non-cooperating apps
  with no non-intrusive mechanism return `none` with a clear reason and leave
  cursor/frontmost/on-screen window list untouched; a native-fidelity requirement fails with a
  clear reason when only emulation is delivered; panel/notch/refresh/performance facts record
  fidelity, mechanism and observation source; Twin vs Bare parity run must produce identical
  normalized results.
- **Exit criteria**: every op in §4.3 has a `FakeDriver` unit test and a macOS acceptance case or
  explicit host-fact/native-fidelity failure; the same shell interaction test passes in all modes
  using capabilities available from observed host facts and delivered mechanisms, with fidelity
  and mechanism recorded rather than assumed from mode; no leaked processes, sockets, tokens,
  held input, permission prompts or console state changes after failures; capability and
  permission refusals occur before any app launch in 100% of negative tests.

## 8. Sprint mapping

- **Sprint 0**: publish this contract, capability catalog/results, display/coordinate schema and
  error mapping; land `stage-driver` types + `FakeDriver` skeleton and fixtures.
- **Sprint 1**: `stage-driver` crate complete, local run-root socket/router, isolated-session
  RFB backend, in-session agent for launch/AX/window/clipboard/capture, shell adapter, mode-neutral
  in-app adapter + AX fallback, generic example proving basic parity across mechanisms.
- **Sprint 2**: `driver.*` RPC v2 ops, NDJSON event stream, `stage-driver` CLI distribution,
  detached run support and machine-readable capability/plan discovery.
- **Sprint 3**: xctest and pytest adapters, host probes (Xcode/Python/toolchains), permission
  onboarding and approvals integration, example projects usable without Glance.
- **Sprint 4**: full parity normalization (display, input, clipboard, notifications, locale,
  recording), cross-mode conformance suite for driver/adapters.
- **Sprint 5**: fault injection (agent/viewer crash, app crash, timeouts, stale refs, cleanup),
  security review (token handling, path containment, TCC least privilege), soak of repeated
  launch/drive/cleanup.
- **Sprint 6**: universal signed in-stage driver/agent packaging, adapter templates, migration
  notes, clean uninstall of sockets/binaries.

## 9. Risks, resolved decisions and dependencies

- **In-app adapter and Shadow input parity**: the in-app adapter contract is a mode-neutral
  delivery mechanism usable by a cooperating app in any mode; it provides native click/typing
  in-process and emulated foreground/real-cursor/test-created notification dismissal without
  touching the owner's cursor, focus or banners. Other apps receive Accessibility actions
  (emulated for pointer/keyboard/text); where no non-intrusive mechanism exists the result is
  `none` with a clear reason, and system-wide or private per-process event injection is never
  used. `input-targeted` is excluded from the v1 capability catalog. Fidelity is recorded per
  operation, not assumed from the mode.
- **Permission seeding identity**: TCC grants bind to code signatures; the app under test must
  launch via LaunchServices as its own responsible process, and ad-hoc-signed apps warn because
  grants reset each rebuild (setup recommends a stable Apple Development or local self-signed
  identity). Owner-initiated `stage permissions` setup handles shared-session prompts; real runs
  preflight and never prompt. Over-broad seeding is forbidden; isolated-account approval UX
  depends on Areas 6 and 8.
- **Screen Recording on modern macOS**: SCK capture needs permission and prompts only in the
  owner-initiated permission setup; real runs preflight it and never prompt. Viewer framebuffer
  capture avoids it, so direct window-specific capture/recording may still need setup or yield a
  distinct mechanism/fidelity; record it and validate before promising recording parity.
- **Transport**: local run-root Unix socket (0600 dir/socket, per-run token file, no network/SSH)
  fits the macOS-host-only v1 runtime and Area 4 lifecycle; the token/policy manifest is written
  before launch and the socket removed on cleanup.
- **Two implementations**: Swift agent vs Rust contract can drift. Contract fixtures and a shared
  conformance runner against both `FakeDriver` and the real agent mitigate this.
- **AX tree scale/latency**: deep trees may be slow; caps and deterministic ordering are
  specified, but measured limits on large apps are needed.
- **Privacy in Shadow**: console window titles, clipboard and notifications belong to the real
  user; defaults must minimize exposure and avoid persisting raw content.
- **Resolved decisions**: recording and notification capture land in Sprint 3/4 before full
  parity gates; `text.type` non-ASCII requires `input-unicode` delivered via in-app adapter/IME
  or HID (native) or AX `set_value` (emulated as appropriate), never pasteboard injection; default
  requirements accept labelled emulated delivery, `fidelity: native` is opt-in; the
  `capability.missing` envelope/verdict shape (including fidelity, mechanism and observation
  source) is Area 01/02/09 canonical.
