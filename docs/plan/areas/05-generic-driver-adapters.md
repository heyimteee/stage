# Area 5 — Generic macOS app driver, driver API and test-adapter contract

Status: planning artifact for the grand plan. GUI is out of scope; every driver capability is
reachable through CLI, Unix-socket RPC and the in-stage client library so a future GUI can be a
thin consumer.

## 1. Scope and objectives

This area owns the mode-neutral surface that launches, observes and drives **arbitrary macOS
apps** (plus test harnesses that embed them) identically in Shadow, Twin and Bare. It covers:

- a single versioned driver command contract (JSON over a run-scoped socket) and its Rust client;
- coordinate/display normalization across the Shadow real physical panel and the Twin/Bare
  virtual display;
- input, capture, clipboard, window, Accessibility (AX), notification, lifecycle and permission
  primitives with honest per-mode capability declarations;
- deterministic wait/assertion primitives and machine-readable driver events;
- test-adapter API: shell tests first, optional XCTest/UI-test, pytest and webview adapters;
- an in-memory Linux fake driver and fixture-backed contract tests.

Outcomes: a test only sees app bundle, driver ops and declared capabilities; selecting a mode that
lacks a declared capability fails before the test runs with `capability.missing` and a remediation;
no mode-specific branch exists in tests; the driver never needs broad root or a mutable global
state; every operation leaves no held button, key, app, recorder or socket behind.

## 2. Non-goals and deferred items

- GUI panels, live-view controls, accessibility-tree inspectors (deferred; consume RPC only).
- Cross-machine driving: the driver targets one Mac session per run.
- Web-driver general browsing, mobile, Windows/Linux target apps (pytest adapter only runs tests
  on macOS; fake driver is for Stage's own tests, not target emulation).
- Native plugin loading into the privileged helper. Adapters are built-in or out-of-process stdio
  executables; never loaded into daemons as shared objects.
- Pixel-perfect visual diffing and OCR/vision assertions (a future adapter can consume screenshots).
- `input-targeted` (CGEventPostToPid / hidden-mode pointer delivery) is not in the v1 capability
  catalog and is unavailable in every mode; future support requires a catalog version bump and
  measured parity.
- WebView adapter is specified as a contract stub only (last priority).

## 3. Normative requirements

- **R1** Every driver operation MUST be available with the same op name, argument schema, result
  schema and error codes in Shadow, Twin and Bare wherever the capability is declared. Tests MUST
  NOT branch on mode.
- **R2** Unsupported capabilities MUST fail before app launch with `capability.missing` (listing
  required, available, mode, remediation). Silent backend fallback or downgrade is forbidden.
- **R3** All coordinates in the contract are logical points, top-left origin, display-local.
  Raw framebuffer pixels, AX/CG window globals and NSScreen bottom-left coordinates MUST NOT leak
  across the API.
- **R4** Input semantics are atomic per high-level op: a failed/aborted click, drag, key press or
  type MUST release every button/modifier it pressed before returning. Held state exists only
  inside an explicit `input.sequence` and MUST be released at sequence end, cancellation, client
  disconnect or run cleanup.
- **R5** The driver MUST NOT activate or raise an app in Shadow hidden mode, MUST NOT move the
  console cursor, and MUST NOT click Notification Center/Control Center or system prompts.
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
env. Twin/Bare's in-session `stage-driverd` and Shadow's console-side driver agent serve the
protocol; the daemon issues a signed/validated policy+token into the run dir before launch and
seals the returned journal into evidence. No `0.0.0.0` bind.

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
"message":"Shadow hidden mode cannot deliver pointer input to an app",
"retryable":false,"retry":{"eligible":false,"max_attempts":0,"backoff":"none","reason":"capability_absent"},
"remediation":{"summary":"Use ax.action or run a mode declaring pointer-input.",
  "agent_action":"stop","human_required":false,"steps":[],"do_not":["switch modes silently"]},
"context":{"mode":"shadow","operation":"pointer.click"},
"details":{"required":"pointer-input","available":["ax","capture-screenshot"]}}}`.
Codes are Area 01 dotted catalog codes: `capability.missing`,
`capability.tcc_grant_missing`, `driver.not_found`, `driver.stale_ref`,
`driver.invalid_argument`, `driver.conflict`, `policy.guard_refused`, `session.not_up`,
`session.tainted`, `test.app_crashed`, `test.app_hung`, `viewer.capture_broken`,
`timeout.operation`, `timeout.test`, `test.adapter_failed`, `harness.invariant_violation`.

### 4.2 Display and coordinate model

`session.info` returns the immutable display descriptor, selected once per run:

```json
{"display":{"ref":"d:1","kind":"physical","native":true,
  "frame_pt":{"x":0,"y":0,"w":1800,"h":1169},
  "visible_frame_pt":{"x":0,"y":0,"w":1800,"h":1130},
  "backing_scale":2,"pixel_size":{"w":3600,"h":2338},"refresh_hz":120,
  "safe_area_top_pt":38,"aux_top_left_w_pt":790,"aux_top_right_w_pt":790,
  "simulated":false}}
```

Twin/Bare report `kind:"virtual"`, `native:false`, `safe_area_top_pt:0`, null auxiliary areas and
`simulated:false`; a profile's simulated-notch setting is never reported as hardware. Shadow
reports the real panel descriptor produced by the existing `mac/panelprobe.swift`. Invariants:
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
| Notifications | `notifications.post`, `notifications.list`, `notifications.clear`, `notifications.dismiss` | test-scoped post/observe/clear in all modes; arbitrary dismissal (`notifications.dismiss`) requires `notifications-dismiss` (Twin/Bare only) |
| Permissions | `permissions.status` | per-service `accessibility`, `screen_recording`, `input_monitoring`, `automation` states `granted/denied/not_determined/unknown` without prompting |
| Events | `events.poll` | ordered driver events (`app.launching`, `app.exited`, `permission_missing`, `viewer.capture_broken`, `assert.failed`) |

`wait.for` conditions: `app.running`, `app.frontmost`, `app.exited`, `window.exists`,
`window.gone`, `window.state`, `ax.exists`, `ax.value`, `ax.enabled`, `screen.changed`
(region + threshold), `clipboard.equals` (hash), `notification.appears`, `file.exists` (workspace
only). Arguments: `{condition, args, timeout_ms, poll_ms (default 100, capped), description}`.
`assert.that` is `wait.for` with `timeout_ms:0` and returns a named assertion record placed in the
evidence bundle by the adapter/engine.

### 4.4 Input delivery and parity

Semantic input is compiled to one backend per mode; the op contract is identical:

| Backend | Modes | Mechanism | Declared notes |
|---|---|---|---|
| `viewer_rfb` | Twin, Bare | persistent RFB viewer (`stage-rfb`) pointer/keysym; existing `stage-input` warm-up proof | HID-level events in the isolated session; framebuffer pixels from display transform; no TCC grant; viewer connection adds one status item, so coordinate reads happen on the same connection |
| `ax` | All with `ax` capability/permission | AXUIElement actions/set_value/focus | Works on hidden/background apps; no cursor or activation; preferred Shadow path; `text.set` uses AX |
| `test_native` | Adapters with their own input (`xcuitest`) | test runner drives app | Driver only launches/observes/captures; `input.owner` prevents double-driving |
| `session_hid` | Not offered in v1 | CGEventPost inside console session | Would activate target/move console cursor; violates Shadow hidden contract and is not a declared mode capability |

Keyboard layout/timezone/locale are fixed per run from the Stagefile `environment`
(`keyboard_layout` default US, `locale` default en_US.UTF-8, `timezone` default UTC) and reported
in `session.info` plus launch env/args; Twin/Bare never write global preferences. Non-ASCII text
uses `input-unicode` only where declared; otherwise `driver.invalid_argument`/`capability.missing`
as appropriate. Parity requires that for any op/capability declared in two modes, the app-visible
effect, result schema and failure codes match; only latency and capture transport may differ.

### 4.5 Lifecycle, crash detection and permissions

An in-session agent (`stage-driverd`) runs as the target account in the session. Twin/Bare start
it as a launchd agent for the run; Shadow starts it as the console user tied to the run's
lifetime (no resident console daemon). `app.launch` accepts bundle path/id, argv, allowlisted env
(the Shadow target-app hook adds `STAGE_SHADOW*`; test scripts never see it), working dir inside
the workspace, activation (`hidden|background|foreground`; `foreground` requires
`app-foreground`), stdout/stderr files, `requires` and timeout. The agent spawns through
LaunchServices/`posix_spawn` in the session, records PID + start time + audit token, and observes
termination via process wait/NSWorkspace. `exited` exit code 0 is normal; signal/crash
termination reason yields `crashed` and looks up crash reports under the target account's
DiagnosticReports (paths/hashes only). Attach verifies uid, bundle id allowlist and lease policy.
`terminate` sends graceful quit, waits `grace_ms`, then signals only the verified process group
identity; escalation beyond SIGKILL returns `policy.guard_refused`.

Permissions: before dispatch, ops check `permissions.status` for the initiating binary identity
(driver agent for HID/capture, target app for AX of its own UI, test runner for AX inspection).
Twin/Bare grants are seeded only via `stage-helper seed-tcc-approval` with R21 approval using
canonical service names `accessibility`, `screen_recording`, `input_monitoring`, `automation`;
Shadow never prompts or changes TCC and uses existing console grants. `CGPreflight*`-style probes
are read-only; `capability.tcc_grant_missing` includes service, requester, and whether an
approval flow exists.

### 4.6 Capability declarations

Profiles/modes publish the closed Area 02 capability catalog; tests declare `requires`.
Validation runs at plan time and again when the driver socket starts. Every driver op maps to
the canonical capability IDs (no op-level or underscore names):

| Driver op group | Required capability ID | Shadow (hidden) | Twin | Bare |
|---|---|---|---|---|
| `app.launch`/`attach`/`terminate`/`state`/`events` | `app-launch` | yes | yes | yes |
| foreground activation | `app-foreground` | no | yes | yes |
| `capture.screenshot` | `capture-screenshot` | yes (window content may need Screen Recording) | yes (display via RFB) | yes |
| `recording.start/stop` | `capture-recording` | yes (with Screen Recording) | yes (sampled ≤15 fps) | yes |
| `ax.*`, `text.set` | `ax` | yes (Accessibility) | yes (seeded) | yes |
| `pointer.*` | `pointer-input` | no | yes | yes |
| `key.*`, ASCII `text.type` | `keyboard-input` | no | yes | yes |
| non-ASCII `text.type` | `input-unicode` | no | yes | yes |
| `clipboard.read/write/clear` | `clipboard` | yes (console snapshot/restore, hashed evidence) | yes (stage pasteboard) | yes |
| `notifications.post/list/clear` | `notifications` | yes (test-scoped only) | yes | yes |
| `notifications.dismiss` | `notifications-dismiss` | no | yes | yes |
| `windows.*`, `wait.for`, `assert.that`, `events.poll`, `session.info`, `permissions.status` | `gui` (with op-subject capability where applicable) | yes | yes | yes |
| real HID pointer/readback checks | `real-cursor` | no | yes | yes |
| built-in physical panel / notch / virtual display | `physical-panel`, `hardware-notch`, `virtual-display` | observed / observed / no | no / no / yes | no / no / yes |
| full SIP / isolated session / TCC seeding / Bare trim | `full-sip`, `isolated-session`, `tcc-isolated`, `bare-trim` | observed / no / no / no | observed / yes / yes / no | no / yes / yes / yes |

`capabilities.get` returns `{mode, declared:[...], unavailable:[{id,reason}], backend, display}`.
Tests using only `app-launch`, `ax.*`, `wait`, `capture-screenshot`, `clipboard`,
`notifications` (test-scoped) and `app.state` run unchanged across all three modes; pointer/
keyboard/foreground tests run in Twin/Bare and receive `capability.missing` in Shadow until a
separately approved non-hidden Shadow variant exists. `input-targeted` is not in v1.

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
  artifact capture; XCUITest drives the app. Not offered in Shadow.
- **pytest**: workspace virtualenv executes `python -m pytest --junitxml`; bundled pure-Python
  `stage_driver` client implements the same NDJSON protocol; probe requires Python/pytest.
- **webview**: contract stub; connects only to a declared app-exposed WebKit inspector port,
  requires bundle marker and explicit `webview` block; not in early milestones.
- **External adapters**: `stage-adapter-<id>` on PATH speaking one JSON request per line on stdio
  for `probe`/`plan`/`parse`; no shared library loading, no root, no console secrets in env.

## 5. Failure handling and edge cases

- **Capability or permission failure before launch**: no app is spawned; result carries
  `capability.missing` (or `capability.tcc_grant_missing`), required list and remediation;
  verdict marks the test not run (never pass).
- **Viewer drop / capture black** (Twin/Bare): `viewer.capture_broken` or `session.tainted`;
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
- **Permission prompt/sheet appears**: driver detects a system-owned modal window in the session
  and returns `capability.tcc_grant_missing`/`driver.conflict`; it never clicks it. In Shadow, any
  prompt aborts the run as a contract violation (existing Shadow notification/prompt policy).
- **Clipboard in Shadow**: write snapshots prior plain-text/limited representations and restores
  on `run.close`; if restore fails, evidence flags it loudly and cleanup reports failure.
- **Clock/rounding edges**: DST/locale clock changes never affect waits (monotonic); off-display
  or rounded-to-edge points clamp only when within one point of the frame, else
  `driver.invalid_argument`.

## 6. Implementation plan

| Component | Location | Notes |
|---|---|---|
| Driver wire types, capability vocabulary, coordinate transforms, ref table, predicate evaluator, `Driver` trait, `FakeDriver`, NDJSON client | new `crates/stage-driver` | Pure Rust, `#![forbid(unsafe_code)]`, shared by daemon, CLI and adapters |
| Daemon driver policy/token issue, run-dir socket path, evidence hooks | `crates/staged`, `stage-core` config/evidence/events | Local Unix socket only (no tunnel/network); reuse guard allowlist for env/argv; reuse `stage-rfb` viewer for Twin/Bare capture/pointer/keys |
| In-session agent `stage-driverd` (LaunchServices launch/attach, AX, CGWindow, SCK capture, clipboard, notifications, permissions) | new `mac/driver/` Swift package built on Mac; no privileged bits | Speaks the same JSON protocol; serves the run-root socket; policy enforced by daemon-issued plan + repeated agent-side checks |
| In-stage CLI `stage-driver` | binary in `crates/stage-driver` (macOS build artifact) | Shell adapter and humans use same commands via `$STAGE_DRIVER` |
| Baseline probes | extend `mac/tools/` (`winlist.swift`, `e2probe.swift`) into agent probes; reuse `mac/panelprobe.swift` | Display descriptor identical to Shadow evidence schema |
| Adapters | new `crates/stage-adapters` (built-in descriptors/parsers) + `mac/adapters/xctest` helper + `adapters/python/stage_driver` | Shell first; xctest/pytest next; webview stub |
| Generic example | `examples/notes-app/` (small non-Glance AppKit app with window, text field, button, menu, optional crash flag) + `Stagefile.yaml` + `tests/smoke.sh` + `tests/interaction.sh` | Proves product is app-agnostic |
| Evidence integration | `DriverRecord` block in verdicts: capabilities, display, app launch/exit, assertion results, driver op summary, permission events | Redacts text/clipboard; Area 9 owns schema placement |

Sequencing: freeze schemas/capability matrix and `FakeDriver` first; then local socket + Twin/Bare
RFB backend + agent launch/AX/window so the shell adapter and example pass in Twin; then Shadow
capability-limited path; then recording, notifications, clipboard edge cases; then optional
adapters. Dependency boundaries: Areas 1/2 provide error codes and capability vocabulary; Area 3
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
- **macOS acceptance (generic example app, each of Twin/Bare/Shadow)**: launch hidden, window
  list/get, AX tree/query/action/set, screenshot + region pixel assertion, wait conditions,
  clipboard read/write rules, test-scoped notifications, crash detection, terminate cleanup (no
  orphan PID), viewer-drop mid-run, `run.close` after client kill. Twin/Bare add pointer
  move/click/drag/scroll, typing and combos, Unicode, real-cursor; Shadow asserts `pointer.*`
  returns `capability.missing` and leaves cursor/frontmost untouched. Twin vs Bare parity run
  must produce identical normalized results.
- **Exit criteria**: every op in §4.3 has a `FakeDriver` unit test and a macOS acceptance case or
  explicit mode skip; the same shell interaction test passes in all modes using only common
  capabilities, with a documented capability-only difference; no leaked processes, sockets,
  tokens, held input, permission prompts or console state changes after failures; capability and
  permission refusals occur before any app launch in 100% of negative tests.

## 8. Sprint mapping

- **Sprint 0**: publish this contract, capability matrix, display/coordinate schema and error
  mapping; land `stage-driver` types + `FakeDriver` skeleton and fixtures.
- **Sprint 1**: `stage-driver` crate complete, local run-root socket/router, Twin/Bare RFB
  backend, in-session agent for launch/AX/window/clipboard/capture, shell adapter, generic
  example proving basic parity across Twin/Bare and capability-limited Shadow.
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

- **Shadow input parity**: hidden/non-activating Shadow cannot deliver ordinary pointer/keyboard
  input without breaking its contract. `input-targeted` is excluded from the v1 capability
  catalog; Shadow tests use AX/lifecycle/capture/clipboard/test-scoped notifications only and
  receive `capability.missing` for pointer/keyboard/foreground/real-cursor requirements.
- **Permission seeding identity**: TCC grants bind to binary identity; each target app and the
  test runner may need approvals. Over-broad seeding is forbidden; approval UX depends on Areas 6
  and 8.
- **Screen Recording on modern macOS**: SCK capture needs permission and may prompt; Twin/Bare
  RFB capture avoids it, so window-specific capture/recording may be capability-limited or
  approval-gated. Validate before promising recording parity.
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
  parity gates; `text.type` non-ASCII requires `input-unicode` (Twin/Bare) or `ax.set_value`
  (Shadow), never pasteboard injection; the `capability.missing` envelope/verdict shape is
  Area 01/02/09 canonical.
