# Stage Grand Plan — From Internal Tool to General macOS Testing Software

Status: draft for product-defining sprint extension. GUI is intentionally deferred from the
first implementation slices; every GUI capability must remain reachable through CLI/RPC/agent
surfaces.

## 1. Purpose

Stage begins as an internal macOS test-session mechanism for Glance. The product goal is a
general-purpose testing runtime for macOS applications and GUI workflows:

- one declarative test definition runs unchanged in every supported mode;
- the only intentional differences between modes are **memory consumption**, **isolation
  level**, and **SIP posture**;
- every mode is independently useful;
- the core is project-agnostic; Glance becomes a reference profile, not a hardcoded dependency;
- the software is reliable, recoverable and first-class for both human developers and AI
  agents.

## 2. Verified Bare-mode finding

The optimization test proved that Filesystem Protections being disabled unlocks the
previously failed launchd operations (`bootout` returned 0 for 45/46 labels; footprint fell
from ~1.7 GB in-session baseline to ~475 MB before the login fix).

It also exposed the original Bare failure precisely. After `stage down`, Screen Sharing login
failed because the Bare label set disabled `com.apple.SystemUIServer.agent`:

```text
loginwindow ... ERROR | Failed to launch quorum of system applications, logging out immediately.
SessionLogoutManager ... directLogoutReason:SystemUIServerLoginFail
screensharingd ... uid not found
```

With no completed user session, `screensharingd` repeatedly requested
`com.apple.screensharing.agent` in the absent user domain and timed out.

Consequences for the product:

1. Bare must never disable a protected login-quorum label set. `com.apple.SystemUIServer.agent`
   is proven required; the full quorum list must be enumerated and enforced by the profile
   validator.
2. Bare trimming must be a validated profile, not an arbitrary label list.
3. Bare must pass repeated `down -> up -> down` and fresh-login tests before it is offered.
4. A recovery path must exist if a profile apply leaves login broken (restore overrides before
   the next login); ordinary Bare operation must not depend on manual terminal repair.
5. Bare remains explicit opt-in with clear SIP/isolation/memory disclosure.

Before starting implementation, restore the test machine to its baseline launchd state and
full SIP. Do not leave experimental overrides or a lowered SIP configuration in place.

## 3. Product principles

1. **One behavior contract.** Test scripts, environment variables, commands, artifacts and
   exit codes are identical across modes. A test never branches on the Stage mode.
2. **Differences are declared, not hidden.** Mode, isolation, SIP, display capability and
   memory class are explicit metadata and capability negotiation.
3. **Each mode stands alone.** Shadow, Twin and Bare each produce a valid verdict for the
   scope they support. Cross-mode matrix runs are optional.
4. **Fail closed with guidance.** Unsupported modes/capabilities fail before running tests,
   with a machine-readable code and actionable remediation.
5. **No unsafe automation.** Stage never modifies SIP itself and never removes protected
   login/session/capture services.
6. **Agent-first and scriptable.** Every operation has deterministic JSON/NDJSON and stable
   exit semantics. Interactive output is a client convenience, never required.
7. **General by design.** Core concepts are app bundle, test command, fixture, artifact and
   capability. Glance-specific gates live in a reference profile/plugin.

## 4. Modes

| Mode | Isolation | SIP | Memory profile | Display | Standalone use |
|---|---|---|---|---|---|
| Shadow | Existing console session; never takes cursor/keyboard focus or shows on screen | Any recognized posture reported; `full-sip` capability only when observed full | ~30-100 MB incremental | Built-in physical panel | Real-panel verification, performance/memory checks, fast local iteration |
| Twin | Dedicated hidden Aqua account/session | Any recognized posture reported; allowed on `custom_without_fs` with `full-sip` observed false | 0 MB at rest; ~1.6-1.8 GB active | Virtual display matching built-in panel size, scale, 120 Hz and notch safe area | Isolated functional/regression runs, secure default |
| Bare | Dedicated hidden Aqua account/session with validated aggressive trim | Required `csrutil enable --without fs` (`custom_without_fs`), verified read-only | Target ≤550 MB active (interim ≤600 MB; login-safe measurement required before availability) | Virtual display matching built-in panel size, scale, 120 Hz and notch safe area | Low-memory isolated local runs, explicit operator opt-in |

Stage gives tests a real macOS: native performance and every native feature of the host (native
click and typing, the real notch, the built-in panel, ProMotion, capture, clipboard, notifications).
Modes differ only in isolation level and SIP posture; they never differ in what a test can do. Every
mode provides the full Stage feature set, and in every mode the owner keeps using the Mac
undisturbed. A capability may be unavailable only because of an observed host fact (for example a
Mac without a notch), never because of the selected mode. This principle supersedes any
mode-specific capability difference elsewhere in the plan.

The console session presents the built-in panel; isolated sessions present a virtual display
matching its size, backing scale, 120 Hz refresh and notch safe area. Fidelity (`native` or
`emulated`) is never a property or lookup of the mode: it records how a capability was actually
delivered in that run from the delivery mechanism, observed host facts and app cooperation. For
example, in-app dispatch through the mode-neutral in-app adapter contract is native while an
Accessibility action on a non-cooperating app is emulated; RFB HID is native while virtual-display
or synthesized notch geometry is emulated (including a notch safe area supplied on a notchless Mac
in any presentation); refresh value and fidelity follow the observed cadence (Shadow records
whatever cadence was observed). Where the native mechanism would break isolation or Shadow
coexistence, Stage delivers the same feature through an emulated mechanism (labelled) instead of
making it unavailable; `none` occurs only when no mechanism exists on the host/app at all.
Default requirements accept emulated delivery; `fidelity: native` is opt-in. Every panel, notch,
refresh and performance fact in evidence records its fidelity and mechanism; a test that requires native
fidelity fails with a clear reason when the run can only deliver emulation and never passes on
emulation. v1 runtime is macOS-host-only/local (Linux is dev/CI for core/fake tests only).

## 5. Declarative Stagefile

```yaml
version: 1
name: my-app

app:
  bundle: ./build/My App.app
  bundle_id: com.example.myapp

modes:
  allowed: [shadow, twin, bare]
  default: twin

environment:
  display: 1800x1169@120
  locale: en_US.UTF-8
  fixture_home: ./fixtures/home

tests:
  - name: settings-flow
    run: ./tests/settings.sh
    timeout: 5m
    requires: [gui, clipboard]
    artifacts: [reports/, screenshots/]
    on_failure: [screenshot]
```

CLI shape:

```sh
stage init
stage modes
stage doctor
stage plan --mode bare
stage up --mode twin              # explicit interactive/advanced session
stage test --mode twin settings-flow   # managed: plan → lease → up → tests → evidence → down
stage test --modes shadow,twin,bare --all
stage exec --mode bare -- ./scripts/check.sh   # requires ready stage
stage shot --mode twin out.png
stage logs --follow
stage evidence show latest
stage down
```

The manifest is the source of truth. CLI, agent API and future GUI operate on the same daemon
state and schemas. Test scripts are executable argv entries run by `stage test`; they never call
`stage up`/`down` or acquire leases and never receive `STAGE_MODE` or mode-specific env vars.

## 6. Interaction surfaces

- **Declarative Stagefile + CLI** for developers and CI.
- **Agent surface**:
  - `--json` / NDJSON events on every command;
  - `stage modes`, `stage plan`, `stage doctor` for discovery;
  - stable exit codes and error taxonomy with `code`, `remediation`, `retryable`;
  - atomic/idempotent lifecycle operations and lease/lock conflict reporting;
  - local Unix-socket RPC + MCP tool definitions over the same operations;
  - no interactive prompts in non-interactive mode.
- **GUI (deferred)**: thin daemon client for mode selection, sessions, live view, logs,
  artifacts, doctor and recovery guidance. It must never maintain separate state or duplicate
  configuration logic.

## 7. Architecture

| Layer | Responsibility |
|---|---|
| `stage-engine` | Mode-neutral lifecycle, manifest/test execution, environment contract, events, evidence, leases, cleanup |
| `stage-core` | Pure contracts: modes/capabilities, Stagefile/plan, errors/redaction, lifecycle types, RPC/evidence schemas |
| `stage-macos` | Local macOS backend: session/account providers, capture/input driver, TCC permission setup/seeding, window/AX/process probes, SIP/doctor capability probes |
| Mode backends | `ShadowBackend`, `TwinBackend`, `BareBackend` implementing Area 04 `ModeBackend` against the Area 02 `ModeContract` capability/negotiation model |
| Driver | Local run-root Unix-socket `stage-driver`/`stage-driverd`; same commands in every mode: screenshot, click/move/drag, key/type, scroll, clipboard, AX/window inspection, wait, notification |
| Processes | `staged` (user daemon), `stage-viewerd`, `stage-driverd`, `stage-helper` and `stage-guard` (signed root LaunchDaemons), local `stage` CLI |
| Profiles/plugins | Generic app/shell tests; optional XCTest/UI-test/pytest/webview adapters; Glance gate definitions as a bundled reference plugin |
| Clients | CLI, local Unix RPC, stdio MCP, future GUI |

Mode-specific code is limited to session acquisition, display/input plumbing, capability
probing and trim profile enforcement. Everything above that is shared.

## 8. Behavior-parity requirements

- Same workspace layout, environment variables, artifact schema and exit codes.
- Same app launch, test hooks, timeout, signal handling and cleanup guarantees.
- Normalized clipboard, notifications, keyboard/input, permissions/TCC, locale and display
  coordinate APIs.
- Owner-initiated permission setup is a separate mode-neutral step (`stage permissions`, onboarding
  or `stage doctor` remediation): it triggers macOS prompts for Stage's own permissions
  (Accessibility for AX actions and frontmost/key observation, Screen Recording for capture, Input
  Monitoring for the listen-only owner-input detector) and the app under test's declared
  permissions; owner approvals become real (`native`) grants. Real runs preflight-check every
  required grant and refuse before launch with remediation "run the permission setup"; a prompt
  appearing during a run fails the run. `tcc-isolated`: owner-approved grants are native in shared
  sessions; denied/not-determined states cannot be seeded natively there (not-determined would
  prompt mid-run) and are emulated through the in-app adapter for app-handling tests (none for
  non-cooperating apps; OS enforcement requires `fidelity: native`); isolated accounts keep native
  helper seeding. TCC grants bind to code signatures: the app is launched via LaunchServices as
  its own responsible process, and setup detects ad-hoc-signed apps (grants reset each rebuild)
  and recommends a stable signing identity (Apple Development or local self-signed), never hiding
  it.
- One capability catalog for every mode; each result is `{status: available|unavailable|unprobed,
  fidelity, expected_fidelity, mechanism, observation_source, reason}` from observed host facts and how the capability
  was delivered (mechanism + host facts + app cooperation; mode contributes only presentation).
  Fidelity is never looked up from the mode; `none` means no mechanism exists on the host/app at
  all. Default requirements accept emulated delivery (labelled); `fidelity: native` is opt-in and
  fails fast with a clear reason when only emulation is delivered, never passing on emulation.
- A cross-mode conformance suite runs the same tests in Shadow, Twin and Bare and asserts
  identical functional outcomes except recorded fidelity/mechanism and host-fact capability
  results.

## 9. Reliability and security

- Protected login-quorum/session/capture labels cannot be disabled by profiles.
- Bare profile validation runs before apply; a restore guard ensures baseline labels return
  even if a session start fails.
- No automatic SIP changes; Bare onboarding gives explicit Recovery instructions and verifies
  state afterward.
- Least-privilege helper only for allowlisted privileged operations; no broad root shell.
- Deterministic cleanup on every path: stage down, kill only checked PIDs, restore labels,
  release leases, remove temporary secrets, report diagnostics.
- Fault injection and soak tests are release gates: daemon restart, viewer drop, crash,
  timeout, SIP change mid-run, interrupted cleanup, disk pressure.

## 10. Sprint plan

### Sprint 0 — Stabilize lab and freeze contract
- Restore baseline launchd state and full SIP on the test Mac.
- Enumerate protected login-quorum labels; validate login-safe Bare profile through repeated
  down/up cycles; add restore-guard design.
- Write the Mode Behavior Contract, capability matrix and evidence schema v2.
- Exit: Bare login cycle passes repeatedly; no residual overrides/processes/lease; contract
  ready for implementation.

### Sprint 1 — Extract engine and mode providers
- Refactor into engine + `ModeContract` providers; move Glance-specific behavior to a
  reference profile.
- Implement generic app/test target model, `Stagefile` parser/validator/lock, `stage modes`,
  `stage plan`, `stage doctor`, and the mode-neutral driver.
- Exit: a small generic sample app + suite runs unchanged in Shadow, Twin and Bare with
  identical test outcomes and evidence structure.

### Sprint 2 — Runtime API, CLI and agent surface
- Daemon RPC v2, NDJSON events, error taxonomy, stable schemas, idempotent lifecycle.
- Full CLI; MCP tool definitions; artifact/evidence queries; detached runs and follow.
- Exit: an agent can discover modes, plan, start, run, inspect and clean up without human
  interaction.

### Sprint 3 — Developer onboarding and lifecycle
- `stage init` templates, setup/doctor workflows including owner-initiated `stage permissions`
  setup and code-signature guidance, test-account provisioning, daemon/helper
  install/update/uninstall, guided Bare Recovery flow and verification.
- Generic example projects that do not depend on Glance.
- Exit: clean install -> init -> run -> inspect -> uninstall works for a new user.

### Sprint 4 — Cross-mode behavior parity
- Normalize display, permissions, clipboard, notifications, input, locale, workspace and
  timeout/exit handling.
- Build cross-mode conformance suite and capability-failure tests.
- Exit: parity matrix green across all three modes; Bare memory measured in login-safe state.

### Sprint 5 — Reliability, security and hardening
- Fault injection, soak tests, cleanup property tests, daemon restart/recovery, resource
  budgets, security review, protected-label audit, log redaction.
- Exit: soak/chaos gates pass; no leaked sessions/processes/labels/leases; threat model
  documented.

### Sprint 6 — Packaging, beta and release
- Universal packaging signed with a local stable self-signed code-signing identity created/reused
  at install (grants persist across updates; no Developer ID or notarization), installation
  channels, clean uninstall (offers to remove the identity), generic examples, migration notes
  from internal Stage, beta feedback loop.
- Exit: clean-machine install-to-uninstall acceptance; beta findings resolved; product has
  zero Glance-specific dependencies.

## 11. Resolved cross-area contract decisions

The ten area artifacts were cross-checked and normalized to one contract set:

1. **Errors/exit codes (Area 01 authoritative):** dotted canonical codes only; `0` pass, `1`
   product, `2` user/config, `3` legacy `session.not_up`, `4` legacy `viewer.capture_broken`, `5`
   harness, `6` environment, `7` capability/mode/SIP, `8` reserved, `9` cancelled, `70` cleanup
   failure (preserves work verdict, outranks for exit), `97` policy/approval/lease/mode/consent,
   `98` timeout. No exit 76/130. Signals exit 9 if cleanup verified else 70. Every CLI `--json`,
   RPC v2 and MCP error uses the same Area 01 envelope; NDJSON ends in a `type:"result"` envelope.
2. **Capabilities (Area 02 closed catalog):** one closed ID set (`gui`, `app-launch`,
   `app-foreground`, `capture-screenshot`, `capture-recording`, `ax`, `pointer-input`,
   `keyboard-input`, `input-unicode`, `real-cursor`, `clipboard`, `notifications`,
   `notifications-dismiss`, `locale`, `network-loopback`, `external-network`, `audio-output`,
   `isolated-session`, `tcc-isolated`, `full-sip`, `physical-panel`, `hardware-notch`,
   `virtual-display`, `bare-trim`). One capability model applies to all modes: each result is
   `{status: available|unavailable|unprobed, fidelity, expected_fidelity, mechanism, observation_source, reason}`
   from observed host facts and how the capability was actually delivered (mechanism + host facts
   + app cooperation; the mode contributes only its presentation). Fidelity is never a property
   or lookup of the mode; any mode can yield either label, recorded per capability in evidence
   and per operation in events when the mechanism varies within a run. A capability is `none`
   (unavailable) only when no mechanism exists on the host/app at all, never because of the mode;
   where the native mechanism would break isolation or Shadow coexistence, Stage delivers the same
   feature through an emulated mechanism and labels it. Default requirements accept emulated
   delivery (labelled); `fidelity: native` is opt-in and fails with a clear reason when the run
   delivers only emulation, never passing on emulation. Virtual-display and synthesized
   panel/notch geometry yields emulated facts while a real built-in panel probe yields native
   facts; refresh fidelity follows observed cadence. The mode-neutral in-app adapter contract is
   usable by a cooperating app in any mode: it gives native in-app click/typing and emulated foreground
   (in-app active/key state as the app sees it), real-cursor (app-local position/readback) and
   test-created notification dismissal without touching the owner's cursor, focus or banners.
   Other apps receive Accessibility actions (emulated for pointer/keyboard/text); where no
   non-intrusive mechanism exists the result is `none` with a clear reason, and shadow/console
   runs never use system-wide or private per-process event injection. Driver op names map to
   these IDs; `input-targeted` is excluded from v1.
3. **Environment/paths:** canonical env (no `STAGE_MODE` or mode vars in test processes;
   `STAGE_ARTIFACTS`, `STAGE_DRIVER`, `STAGE_DRIVER_SOCK`, `STAGE_DRIVER_TOKEN_FILE`,
   `STAGE_RUN_ID`, `STAGE_CORRELATION_ID`, etc.); run root
   `/Users/Shared/stage/runs/<run_id>/{workspace,artifacts,home,tmp,app-data,fixtures,driver,meta}`;
   evidence bundles under host `<evidence_root>/staging/` then `runs/<mode>/<run_id>/`.
4. **Stagefile/test flow:** `Stagefile.yaml` only (no project `stage.toml`); executable-path argv
   tests; `stage test` managed one-shot lifecycle, scripts never call `stage up/down`; retries
   explicit max 2 with attempts/flake recorded; teardown failure is `cleanup.teardown_failed`
   exit 70 preserving work result; secrets `host-env`/`file`/`keychain` via host config;
   lockfile `lockfile_version` + SHA-256 `plan_hash`.
5. **Runtime/security:** macOS-host-only local v1; `staged` + `stage-viewerd` +
   `stage-driverd` + signed `stage-helper` and pre-login `stage-guard`; local
   `$XDG_RUNTIME_DIR/stage/control.sock`; single 9-state lifecycle (Area 04); canonical cleanup
   order restores labels and verifies session before logout, retains host lease on unverified
   cleanup, finalizes evidence even on failure; protected catalog single-sourced in Area 06
   (SystemUIServer proven required); Bare requires operator consent record in `onboarding.json`,
   login-safe record per build, `restore-trim` safety op, ≥3 CI/≥10 soak cycles;
   target memory ≤550 MB (interim ≤600 MB until measured); human approvals local TTY phrase,
   never MCP/agent self-approved; helper allowlist includes `snapshot-baseline`, `apply-trim`,
   `restore-trim`, `verify-account`, `verify-golden-home`, `guard-status`, etc. Stage is signed
   with a local stable self-signed code-signing identity created/reused at install (owner's login
   keychain or Stage-owned keychain) so TCC grants persist across updates; upgrade re-signs with
   the same identity, uninstall offers to remove it, `doctor` reports identity presence/validity
   and grant state; no Developer ID or notarization.
6. **Evidence/API:** evidence v2 canonical layout/verdict/cleanup/partial_state/results; run IDs
   `run-<UTC>-<8hex>`; matrices under `runs/matrix/`; SIP posture enum
   `full|custom_without_fs|custom_other|disabled|unknown`; protocol v2 hello, managed `tests.run`,
   RPC/MCP CLI op naming, stdio-only MCP, no exec/force/approvals via MCP; human-only ops local
   TTY; event retention 90 days/100 MiB archives; imported evidence not certifiable; doctor exit
   follows failing-check class.
7. **Resolved policy questions:** Twin allowed on `custom_without_fs` with observed `full-sip:
   false`; Shadow runs with the owner active (no console-idle preflight) and verifies the
   cursor/focus/on-screen guarantees per run, with console pasteboard snapshot/restore and
   test-scoped notifications only (`notifications-dismiss` emulated for test-created banners in
   the shared session, never dismissing owner banners); permissions use the separate
   owner-initiated setup step (real runs preflight and never prompt; shared-session denied/
   not-determined `tcc-isolated` is emulated via the in-app adapter, native enforcement is
   `fidelity: native`, isolated accounts keep native helper seeding); app TCC requests run via
   LaunchServices as the app's own responsible process with ad-hoc-signing warnings;
   `restore-trim` pre-approved safety op; `stage-viewerd` re-attach within grace without taint;
   Bare consent operator-only; retention/deps approved; area plans contain no open cross-area
   blockers.
8. **Forward note for #13 (signed packaging/self-update):** ticket #5 bootstraps the privileged
   helper via a root-owned minimal `stage-install` (`install-helper`, `uninstall-helper`,
   `status`, each `--plan`) and one passworded `sudo` bootstrap that installs a
   `visudo -cf`-validated `/etc/sudoers.d/<label>` drop-in granting NOPASSWD only for that
   installer binary and those three verbs. Trust comes from a reusable `SignedArtifactPolicy`
   pinning the local Stage identity's certificate SHA-256 and designated requirement recorded in
   a root-owned trust anchor; #5 accepts an existing identity by config. Ticket #13 creates and
   manages the local self-signed identity, reuses `SignedArtifactPolicy` for packaged helper
   install/self-update, and removes the scoped sudoers drop-in path as part of that migration.

## 12. Sub-plan areas

This grand plan is expanded by ten scoped planning documents under `docs/plan/areas/`:

1. `01-error-model.md` — Error taxonomy, failure semantics and recovery UX.
2. `02-mode-contract-parity.md` — Mode contracts, capability negotiation and cross-mode parity.
3. `03-stagefile-declarative.md` — Stagefile schema, planning and execution semantics.
4. `04-runtime-architecture.md` — Daemon, session, account, lifecycle and concurrency architecture.
5. `05-generic-driver-adapters.md` — Generic macOS app driving and test adapter contract.
6. `06-security-sip-trim-safety.md` — Trust boundaries, SIP/Bare safety and protected trim catalog.
7. `07-agent-api-protocol.md` — Machine-readable API, RPC, NDJSON and MCP interface.
8. `08-cli-onboarding-lifecycle.md` — CLI workflows, onboarding, installation and recovery UX.
9. `09-evidence-observability.md` — Evidence bundles, diagnostics, metrics, retention and privacy.
10. `10-reliability-conformance.md` — Conformance suite, fault injection, soak and performance QA.

## 13. Immediate next actions

1. Keep the lab at verified baseline/full SIP; the restore guard (`stage-guard`) design is
   approved and must be implemented/tested before any live Bare apply test.
2. Approve/implement the protected login-quorum catalog and validate the login-safe Bare profile
   with repeated cycles and measured memory target before advertising Bare.
3. Implement Stagefile schema + mode capability contract + error envelope before further
   mode-specific code.
4. Build the cross-mode conformance suite as the first CI gate; keep all artifacts generic and
   free of personal identifiers.
