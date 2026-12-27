# Area 10 — Reliability, cross-mode conformance, fault injection, soak and performance QA

## 1. Scope and objectives

This area owns the evidence that Stage is trustworthy in every mode. It defines the test
pyramid, CI matrix, cross-mode conformance suite, lifecycle/cleanup property tests,
fault-injection and recovery harness, Bare login-quorum safety tests, soak and performance
methodology, evidence/diagnostics validation, package lifecycle tests, security regression
gates, and per-sprint release gates.

Outcomes this area MUST guarantee:

1. One declarative test suite produces identical functional verdicts and evidence structure in
   Shadow, Twin and Bare, differing only in declared mode metadata (memory, isolation, SIP,
   display class) and recorded per-run capability fidelity/mechanism/host-fact results.
2. Every lifecycle operation is idempotent, recoverable after process death, and leaves no
   leaked session, process, lease, temporary secret, LaunchAgent label override or socket behind.
3. Bare can never lock out login: protected login-quorum labels (including
   `com.apple.SystemUIServer.agent`) are statically rejected by validation and never applied in
   any live test; every Bare failure has an automatic restore path.
4. Failures are injected deliberately on Linux against a fake backend and on a dedicated Mac
   lab, with measurable pass/fail assertions rather than manual inspection.
5. Performance and memory numbers are reproducible, calibrated against noise, and gated by
   explicit per-mode budgets.

Current repo grounding: tests exist across `stage-core`, `stage`, `stage-helper`,
`stage-rfb` (including an in-process fake RFB server in `crates/stage-rfb/tests/fake_server.rs`)
and `stage-helper` CLI tests; there is no CI workflow and no fault/soak/conformance harness yet.
Two concrete gaps are already visible: `KEEP_FLOOR_LABELS` in
`crates/stage-core/src/apply.rs` is a 15-label trim floor, not a login-quorum set, and does **not**
include `com.apple.SystemUIServer.agent` (Area 06's protected catalog replaces it as the source of
truth); and `stage_core::job::run` removes a queued job on timeout but has no path to terminate a
job process tree that already started. QA runs on Linux fakes and a local macOS lab only (v1 has no
remote runtime).

## 2. Non-goals and deferred items

- GUI (`stage-app`) test design; this area only validates the CLI/RPC/data contracts the GUI
  will consume.
- Redesigning the mode contract, Stagefile semantics, error taxonomy, evidence schema or Bare
  catalog — owned by Areas 02, 03, 01, 09 and 06 respectively. This area tests and gates them.
- Testing arbitrary third-party apps or Glance-specific release gates; the conformance fixture
  is a generic sample app. The reference profile is one optional smoke case, not a release
  dependency.
- Real-world network, power-loss or hardware fault campaigns beyond the matrix in §5.2.
- Multi-host distributed CI; a single serialized Mac lab runner is sufficient.

## 3. Normative requirements

- **R-QA-1 (parity):** The same conformance suite and fixture app MUST run in all modes with
  identical case IDs, exit codes, workspace layout, env names and evidence fields. Declared
  differences MUST live in a single allowlist (`mode_metadata`, per-capability
  fidelity/mechanism/observation source, host-fact results); fidelity is a run-delivery property,
  never a mode lookup.
- **R-QA-2 (honesty):** Missing/not-run checks MUST be reported as `not_run`, never `pass`. A
  suite or gate with any `fail`, `error` or missing required case MUST exit non-zero.
- **R-QA-3 (isolation of tests):** Linux tests MUST pass with no SSH, VNC, root or Mac. macOS
  tests MUST run only on a designated lab host/account, never the primary console user's data,
  under the R18 lease, with a pre-test baseline snapshot.
- **R-QA-4 (no quorum risk):** No test or profile validator may disable a protected login-quorum
  label on a real Mac. Quorum rejection MUST be unit-tested with fixture label sets; live tests
  use only non-quorum labels and synthetic failure triggers.
- **R-QA-5 (recovery first):** A durable restore guard MUST exist before any Bare apply test
  runs. Every cleanup MUST be journaled before mutation and reconciled idempotently on next
  start, `up`, `down`, `status` or `doctor`.
- **R-QA-6 (no masking):** Retries MUST NOT mask test flakes in correctness gates. Any retry MUST
  be annotated as infra-only, counted and reported.
- **R-QA-7 (privacy):** Test fixtures, golden files, collected diagnostics and CI logs MUST
  contain zero personal identifiers, real home paths, hostnames, private IPs, tokens or raw
  session IDs. Redaction is itself a gated test.
- **R-QA-8 (determinism):** Property and fault tests MUST use seeded randomness, fake clocks and
  bounded polling; failures MUST print the seed and injected fault ID.

## 4. Contracts and data models

### 4.1 QA artifacts (owned here)

All JSON schemas are versioned (`schema_version: 1`) and validated by golden/schema tests.

**Conformance result (`conformance.json`)**

```json
{
  "schema_version": 1,
  "suite_version": "1",
  "mode": "twin",
  "contract_version": "1",
  "app": {"name": "sample-app", "commit": "<commit>", "sha256": "<sha256>"},
  "host": {"os_build": "<build>", "arch": "arm64", "budget_class": "lab"},
  "cases": [{
    "id": "env.contract",
    "requirement": "R-QA-1",
    "status": "pass",           // pass | fail | skip | not_run
    "expected": {"exit_code": 0},
    "actual": {"exit_code": 0},
    "skip_reason": null,
    "duration_ms": 120
  }],
  "summary": {"pass": 30, "fail": 0, "skip": 2, "not_run": 0},
  "declared_differences": ["display.class", "display.fidelity", "sip.posture", "memory.class"]
}
```

**Fault plan (`fault-plan.json`)**

```json
{
  "id": "F-DAEMON-KILL-MIDJOB",
  "target": "daemon",
  "inject": {"trigger": "job.running", "action": "sigkill", "delay_ms": 500},
  "expected": {"error_code": "cleanup.incomplete", "retryable": true},
  "invariants": ["no_duplicate_job", "want_up_reflects_reality", "lease_not_lost"],
  "recovery": {"steps": ["restart_daemon", "stage status --json", "stage down"]},
  "host_profile": "linux-fake",       // linux-fake | mac-lab
  "cleanup_assert": ["baseline_labels", "no_stage_procs", "no_temp_files", "shared_lease_free"]
}
```

**Cleanup/lifecycle journal:** append-only JSONL at
`<state_root>/lifecycle/<op-id>.jsonl` written before each destructive step (`intent`) and after
completion (`done`) with `idempotency_key`, `resource_kind` (`pid`/`label`/`lease`/`socket`/
`account`/`file`), `owner_uid`, `value`, `started_at`, `result`. `stage down`, `doctor` and
recovery reconcile journals; a journal with unresolved entries is `cleanup.incomplete`.

**Protected quorum set:** Area 06's versioned compiled catalog keyed by macOS build containing
required labels/process identities, including `com.apple.SystemUIServer.agent` and the rest of the
login-window/session/capture quorum. `KEEP_FLOOR_LABELS` is a legacy trim floor and MUST NOT
satisfy this role.

**Benchmark result (`bench.json`):** `mode`, `workload`, `profile_hash`, `host`, `samples[]`,
`rss_mb`, `phys_footprint_mb`, `peak_mb`, `median_mb`, `p95_mb`, `noise_pct`, `budget_mb`,
`verdict`, `a_a_control_verdict`.

**Error codes consumed from Area 01:** `capability.missing`, `viewer.capture_broken`,
`cleanup.incomplete`, `daemon.state_stale`, `policy.lease_conflict`, `host.disk_pressure`,
`capability.sip_posture_mismatch`, `policy.protected_label`, `session.account_locked`,
`host.sip_posture_changed`, `not_run` is a result/status not a code, and there is no
`recovery_required` code (blocked ops return stored `cleanup.*` code/state). Exact names are owned
by Area 01; tests assert stable `code` + `class` + exit + remediation.

### 4.2 Lifecycle invariants to assert

For every operation `op ∈ {up, down, reset, run, test, lease, install, upgrade, uninstall}`:
applying `op` twice has the same observable state as once (except timestamped evidence);
applying `op` after a crash at any journal step reaches the same terminal state via reconcile;
cleanup is a total function over partial states; and every state transition emits exactly one
durable event with monotonic `seq`.

## 5. Failure handling and edge cases

### 5.1 Fault-injection matrix

Each row has a Linux fake-backend automated test and, where marked, a mac-lab acceptance test.

| ID | Fault | Injection point | Required behavior / detection | Cleanup & evidence |
|---|---|---|---|---|
| F1 | Daemon killed mid-job | SIGKILL daemon during `test`/`run` | Client detects disconnect with `daemon.state_stale`/`cleanup.incomplete`; restarted daemon reads persisted state, reports job state truthfully, never duplicates jobs | Reconcile journal; release only owned lease when verified; evidence notes daemon restart |
| F2 | Daemon restart | SIGTERM + restart with active lease/viewer | Socket recreated; live daemon conflict refused; stale socket removed only after connect fails; state re-derived from disk | No orphan socket/pid files; `doctor` clean |
| F3 | Viewer drop / black frame / reconnect | Close RFB, return black frames, reconnect >120 s | Session marked `viewer.capture_broken`/tainted; one reset before job; gap <10 s; fail closed if still broken | Bundle records reset count/reason; no "pass" from black capture |
| F4 | Job timeout | Job sleeps past `timeout` | Exit 98 (`timeout.test`); queued job removed; **running process tree terminated by checked stage-UID PID** (gap to fix in `job::run`); evidence timeout state | No stage UID process survives past grace; journal done |
| F5 | Crash during apply / cleanup | Kill helper or CLI between journal steps | `stage-guard`/`restore-trim` restores baseline labels; reconcile resumes from last journal entry; no partial SIP/profile assumed | `cleanup.incomplete` with exact remaining step; `doctor --fix` offers reconcile |
| F6 | Disk pressure | Small scratch filesystem or ENOSPC at evidence write | Preflight headroom check (`host.disk_pressure` before mutate); verdict write fails closed; cleanup actions still succeed without new large allocations; bounded evidence/prune | Truncated/partial verdict never listed as valid; no success verdict |
| F7 | Stale socket / lock / lease | Dead PID socket, shadow lock, expired lease | Socket reclaimed only after liveness check; stale lock/expired lease reclaimed by documented rule; live holder refusal (97 / `policy.lease_conflict`) | Refusal never mutates other owner's lease/stage |
| F8 | SIP/mode changed mid-run | Toggle SIP posture or mode metadata after start | Each run records start/end capability; mismatch fails closed with `host.sip_posture_changed`; Stage never changes SIP; remediation explains restore | Evidence records both observations; no silent fallback mode |
| F9 | Interrupted cleanup | SIGINT/SIGTERM/SIGKILL during `down` | Trap triggers once; second attempt idempotent; next `up`/`doctor` reconciles; exit distinguishes test verdict (1) from cleanup failure (70) and clean cancel (9) | Journal proves label/process/lease restoration |
| F10 | Account lockout / auth failure | Wrong stage credential, auth refused, lockout flag | `up` fails with `session.account_locked`, no retry storm, never touches console account, lease retained/released safely | Remediation names reset path; no queued job executes at next login |
| F11 | Capability/fidelity mismatch | Require `physical-panel`/`hardware-notch` with opt-in `fidelity: native` when the delivered mechanism yields emulated, `full-sip` when observed host posture is not full, or a capability with no mechanism on the host/app at all (`none`) | `capability.missing` (exit 7) with measured `{status, fidelity, expected_fidelity, mechanism, observation_source, reason}` before running any test; never passes on emulation | Zero test execution, zero artifact claims |
| F12 | Shadow mid-run interference | Existing lock, watcher violation, call active, hijack | Refusal 97 before any host mutation (local-first) or abort + verdict; lock released in all paths | Shadow verdict records reason; no lingering lock |

### 5.2 Bare login-quorum safety testing and recovery harness

Trigger: legacy `KEEP_FLOOR_LABELS` omits `com.apple.SystemUIServer.agent`, which is proven to
cause `SystemUIServerLoginFail` logout. Testing strategy:

1. **Static safety (default, risk-free):** validator/profile/apply-compiler tests assert any
   profile or catalog entry mapping to a protected quorum label is rejected with
   `policy.protected_label` (exit 97); property-generate arbitrary label lists and assert no
   emitted plan contains `bootout`/`disable` for quorum labels; assert the Area 06 quorum artifact
   includes `com.apple.SystemUIServer.agent`, is non-empty, versioned and fails closed if the
   macOS build is unknown. Also assert protected labels cannot be removed by trim diff or custom
   profiles.
2. **Restore-guard harness (prerequisite for live Bare):** a durable intent record is written
   before apply; the signed `stage-guard` LaunchDaemon (least-privilege allowlisted
   `restore-trim`, no shell; shipped with `stage-helper`) restores captured baseline
   overrides/labels before the next login attempt, independent of an Aqua session. Tests run
   against synthetic/temporary labels first on Linux, then on the lab Mac using only non-quorum
   labels, including a forced session-start failure (deliberately wrong stage credential or
   terminated login) to prove baseline restoration before the next login. Operator consent must
   exist in `onboarding.json`; tests never create consent.
3. **Live quorum cycle (dedicated lab Mac only):** never intentionally disable a quorum label.
   Validate the candidate Bare profile by `up → verify session + Finder/Dock/SystemUIServer
   present + loginwindow quorum → run fixture → down` repeated ≥3 cycles in CI acceptance and
   ≥10 cycles in soak/release, with a fresh-login check, asserting zero
   `SystemUIServerLoginFail`/logout and no residual overrides.
4. **Recovery channel:** dedicated disposable test Mac; local console/local terminal access
   (recovery SSH is optional and system-level only), `stage-guard` LaunchDaemon, and a documented
   Recovery Mode/single-user runbook in repository docs (no secrets). Kill switch: stop apply,
   restore baseline labels, verify baseline snapshot, log out stage, release lease. Test suite
   aborts without applying anything if the restore guard, baseline snapshot or valid operator
   consent is missing.
5. **Never lock out:** no quorum label is ever in a live apply plan; no test reboots while
   overrides exist; Bare live tests require explicit operator consent + host lease + verified
   `custom_without_fs` posture recorded beforehand; guard/restore-trim fault injection is a
   release gate.

## 6. Implementation plan

- **`crates/stage-testkit` (new, dev/test only):** fake `ModeContract` backends for
  Shadow/Twin/Bare, fake clock, temp state/evidence root (reuse `temp_cfg` patterns in
  `daemon.rs` tests), fault-injecting wrapper for daemon/job/helper/disk/socket, deterministic
  IDs, fixture-app simulator, and a minimal generic sample app under `examples/sample-app`.
  Keep product crates free of test hooks; injection via wrapper processes/env seams.
- **`crates/stage-conformance` (new test binary, `stage-conformance`):** reads a Stagefile-like
  suite manifest, runs the same cases against any mode through CLI/RPC, emits
  `conformance.json` and golden evidence; Linux fake mode and mac-lab mode share the case code.
- **`stage-core` additions:** `validate` module for schema/golden validation; `quorum.rs` (or
  consume Area 06's artifact loader) with protected-label deny list; lifecycle journal +
  `reconcile` module consumed by lifecycle commands; `bench` helper for RSS/footprint sampling
  parsing; `job::run` fix to terminate checked stage-UID PIDs on timeout; evidence listing/
  doctor to report unreadable bundles explicitly rather than silently skipping.
- **`stage` CLI / `staged` daemon changes:** journal writes around `up`/`down`/`reset`,
  `tests.run` and helper cleanup; `doctor` gains `--deep` validation; daemon reconciles journal
  on start; stable error codes from Area 01.
- **Harness scripts:** `scripts/qa/linux.sh` (fmt, clippy `-D warnings`, `cargo test
  --workspace`, conformance on fake backends, proptest seeds, schema/golden checks);
  `scripts/qa/mac-lab.sh` (lease acquire, baseline snapshot, integration + fault subset, baseline
  diff, always cleanup trap); `scripts/qa/soak.sh`; `scripts/qa/bench.sh`. CI workflow uses
  generic runner labels and no private host data; self-hosted macOS runner reads connection
  details from secrets, never committed config.
- **Reuse:** `stage-rfb/tests/fake_server.rs` (extend with drop/black/slow modes),
  `stage-helper/tests/helper_cli.rs` style for process-level failure tests, `mac/lab.sh`
  snap/diff/watch/report, `profiles/glance/run-gates.sh` trap/lease pattern generalized into
  fixture runner, `export.rs` redaction tests, `shadow.rs`/`composite.rs` golden cases.

## 7. Test and acceptance plan

### 7.1 Test pyramid and CI matrix

| Tier | Where | Content | Gate |
|---|---|---|---|
| L0 static/schema | Linux CI | Unit tests, golden JSON schemas (Stagefile, ModeContract, evidence v2, errors, NDJSON), guard R1–R8, protected labels/quorum, shell-free argv, redaction, identifier scan, `cargo fmt/clippy/deny` | Every PR, blocking |
| L1 component/property | Linux CI | `stage-core` unit + proptest (seeded), daemon Unix-socket ops, fake RFB, helper CLI, fault F1/F2/F4/F6/F7/F9/F10/F11 on fake backend | Every PR, blocking |
| L2 conformance (fake) | Linux CI | Full catalog in §7.2 across fake Shadow/Twin/Bare; parity diff and declared-difference allowlist | Every PR, blocking |
| L3 macOS integration/acceptance | Self-hosted mac-lab, serialized | Real mode smoke, conformance suite (full schedule), package install/upgrade/uninstall, clean-machine acceptance | Every merge to main; release candidates full |
| L4 chaos/soak/bench | mac-lab, scheduled and release-gated | Fault matrix mac rows, 8–24 h soak, Bare ≥10-cycle quorum, 5-sample benchmarks | Nightly (short), weekly/release (full) |

Linux CI MUST complete in <15 min; macOS L3 in <60 min; no personal identifiers in logs.

### 7.2 Cross-mode conformance suite catalog

Same cases in all modes; emulated delivery is the labelled result where the native mechanism would
break isolation or console coexistence, `none` only when no mechanism exists on the host/app at
all, and default requirements accept emulated delivery while `fidelity: native` is opt-in:

| Case group | Cases | Parity assertion |
|---|---|---|
| Environment contract | common env allowlist (`STAGE_RUN_ID`, workspace, fixture home, tmp, artifacts, driver socket/token path, locale/timezone/layout), no `STAGE_MODE`/in-app adapter vars in test process, no console secrets | Normalized env identical; mode metadata only in `meta/environment.json` |
| App lifecycle | launch, foreground-ready signal, exit codes 0/1/42, stdout/stderr capture, crash signal (SIGSEGV), timeout exit 98 | Identical rc/output contract |
| Artifacts & workspace | file creation, artifact collection paths, permissions, evidence bundle layout | Same schema and relative paths |
| Driver / input parity | screenshot geometry class, click/type/key/scroll via viewer HID/in-app adapter (native) and AX fallback (emulated for pointer/keyboard/text), in-app adapter conformance in all modes (cooperating app native click/typing; emulated foreground/real-cursor/test-created dismissal), clipboard, test-scoped notification/dismiss, AX/window probe, wait | Normalized functional result equal; geometry/fidelity/mechanism/observation source declared; non-cooperating apps with no non-intrusive mechanism report `none` with clear reason |
| Permissions/TCC | owner-initiated `stage permissions` setup triggers Stage's Accessibility/Screen Recording/Input Monitoring and app declared prompts; real runs preflight all grants, refuse before launch with "run the permission setup", and never prompt (a prompt fails the run); `tcc-isolated`: native owner-approved grants and isolated helper seeding, emulated denied/not-determined via in-app adapter in shared session (app handling only; none non-cooperating app; `fidelity: native` enforcement), LaunchServices responsible process and ad-hoc app signing detection/stable-identity recommendation | Same grant/preflight/result contract and fidelity/mechanism labels across modes; isolated TCC seeding leaves system/console TCC unchanged; no prompt during runs |
| Guard/policy | console-home access, `sudo`, protected app, launchctl other domain, name-based kill | Same refusal code 97 (`policy.*`) in all modes |
| Capability negotiation | `physical-panel`/`hardware-notch`/refresh opt-in `fidelity: native` requirements, `full-sip`, absent host facts, non-cooperating app with no non-intrusive mechanism | `capability.missing` with required/observed fidelity, mechanism, observation source, reason before execution; zero artifacts; default accepts emulated delivery, never passes emulation as native |
| Failure & cleanup | failing test, timeout, interrupt, crash leaves no workspace/process leak | No residual processes, files, session |
| Evidence | verdict schema, `not_run` honesty, composite composition rules, per-op fidelity events | Byte-equal schema keys; declared mode metadata and capability mechanism/fidelity |
| Console coexistence | console-presentation checks: per-run observation of the three coexistence guarantees (never takes/moves cursor, never takes keyboard focus or changes frontmost/key app, never shows on screen) and console preflight refusals | console-presentation manifest section, not skipped silently; in-app adapter conformance covered under Driver / input parity for all modes |

### 7.3 Lifecycle/idempotence/cleanup property tests

Proptest-generated operation sequences over `{up, down, reset, run, lease acquire/release,
approvals request/decide/expire, evidence prune, crash-at-step}` with invariants: idempotence of
duplicate ops; journal reconcile converges from any crash point; no operation touches console
UID/reserved account; lease never released by non-owner; approvals never self-approved/decided
twice; event sequence monotonic and complete; temp files/secrets count zero after terminal state;
cleanup failure never converts a failing test into a pass. Run 10k cases per PR on Linux fake
backend and a fixed-seed 1k subset on Mac acceptance.

### 7.4 Soak, endurance and flake policy

- **Soak:** nightly Linux fake 2 h and release 24 h mixed workload; mac-lab Twin 8 h (release
  24 h) repeated up/test/down; Bare 8 h active + ≥10 login cycles (release ≥50); Shadow bounded
  2 h with the owner active, verifying the three console coexistence guarantees (never takes or
  moves cursor; never takes keyboard focus or changes frontmost/key app; never shows on screen)
  by observation per run. Invariants: those three guarantees hold every run; zero leaked stage
  processes/labels/leases/sockets/overrides; console snapshot diff empty; watchdog clean; daemon
  RSS/FD/thread growth bounded (<5% or zero monotonic leak over 100 cycles); evidence tree bounded
  by retention; every cycle emits complete evidence. Any invariant failure fails the soak with
  the seed/time of first divergence.
- **Flake policy:** correctness gates have zero retry budget; a flaky test is quarantined with an
  issue link and expiry (≤5 working days) and cannot count as passed in a release gate; timing
  metrics require A/A calibration and report distributions, not single samples; all failures
  upload seed, fault ID, logs and bundle under evidence retention.

### 7.5 Memory and performance methodology and budgets

Method: same host build/hardware recorded; profile hash and app sha256 fixed; measure with
`stage status --footprint`/`footprint --noCategories` and UID-filtered `ps` RSS sampled at 1 s,
plus console watchdog; samples at rest (before login), idle after 60 s, scripted workload steady
state, peak; ≥5 runs per point, report median and noise; A/A control run first to reject a
noisy host; never count console-user memory toward Stage. Initial gate budgets (calibrate in
Sprint 4/5, recorded in `bench.json`):

| Mode | At rest | Active memory | Other budgets |
|---|---|---|---|
| Shadow | ≤1 MB logged-in stage footprint (0 GUI session) | +30–100 MB incremental RSS; 0 MB owned graphics memory | never cursor/focus/on-screen (three guarantees verified by observation), frontmost clean, machine state unchanged |
| Twin | 0 MB logged-in GUI session | ≤2000 MB Lean active (baseline ~1.6–1.8 GB; warn >10% over recorded same-build baseline) | idle CPU ≤5% Lean, ≤10% Realistic; up latency ≤120 s warm; down cleanup ≤90 s |
| Bare | 0 MB at rest | login-safe target ≤550 MB active (measure first; interim ≤600 MB) | ≥10 login cycles clean; protected labels intact; idle CPU ≤5% |

Performance tests are regression detection on Stage-host runs unless explicitly certified;
absolute memory ceilings only on the designated host (consistent with the existing composite
rule). Control-plane RPC p95 <50 ms on Linux; evidence prune/list <1 s for 100 bundles.

### 7.6 Evidence, diagnostics, packaging and security gates

- **Evidence validation:** schema + golden tests for all verdict kinds, NDJSON envelopes, error
  objects and `export` redaction canaries (fake paths/tokens, never real); assert atomic
  verdict writes, monotonic timestamps, `not_run` honesty, `console_verdict=clean` requires
  samples, composite cannot certify with missing half or age/commit mismatch, corrupt bundles are
  surfaced by `doctor --deep` (fix current silent skip), prune/retention idempotent.
- **Package lifecycle:** universal package signed with a local stable self-signed code-signing
  identity created/reused at install (no Developer ID or notarization); tests on a clean
  disposable user/snapshot: install → config init → permissions → doctor → smoke run → upgrade
  from previous version (config/evidence/lease/approval compatibility, idempotent reinstall,
  re-sign with the same identity preserving TCC grants, helper/guard/daemon upgrade) → uninstall
  (removes binaries/units/LaunchDaemons/stage accounts pending opt-in, preserves evidence by
  default, offers identity removal; `--purge` removes it) → assert no orphan processes/files/labels
  and baseline restored. Signature/permission checks (`codesign --verify --strict`, identity
  presence/validity and grant state reported by `doctor`, helper/guard root-only, configs 0600);
  no Glance-specific dependency or reference-profile label in generic package.
- **Security/regression gates:** full R1–R8/guard regression corpus; R23 redaction; protected
  apps/bundles/labels; uid<502; console-home dynamic check; helper fail-closed on non-macOS,
  approvals self/double/expired refusal, lease wrong-owner refusal, socket 0600/no network
  listener, audit binary/source scan that only doctor reads SIP status and nothing invokes
  `csrutil` to change state; dependency audit/deny and pinned toolchain; fuzz parsers
  (Stagefile, RPC, evidence, RFB) with bounded corpora; every fixed bug adds a regression test.

### 7.7 Release gates per sprint

| Sprint | Gate (all blocking) |
|---|---|
| 0 | Lab baseline/full SIP snapshot recorded; quorum artifact enumerates protected labels incl. `com.apple.SystemUIServer.agent`; validator rejects fixture quorum labels; repeated Bare down/up login-safe cycle passes; restore-guard design/harness tests pass; zero residual overrides/processes/leases |
| 1 | Linux CI (L0–L2) green; fake backends run generic sample suite identically in three modes; schema v2 goldens; guard suite; no Glance dependency in generic path |
| 2 | RPC/NDJSON/error conformance; lifecycle + idempotence property suite; daemon restart/stale-socket tests; agent end-to-end on Linux fake green |
| 3 | Clean install→init→doctor→run→inspect→upgrade→uninstall acceptance on clean test host; Bare recovery flow dry-run/restore test; zero personal identifiers in package/logs |
| 4 | Real Mac conformance parity matrix green across Shadow/Twin/Bare; capability-mismatch tests; Bare memory measured in login-safe state; evidence schema equality |
| 5 | Full fault matrix green (Linux + mac-lab); 24 h soak + Bare ≥10 cycles; cleanup property tests; benchmark budgets pass with A/A control; security/protected-label/redaction audit clean; threat-model tests |
| 6 | Release candidate: local-self-signed clean-machine install/permissions/upgrade/uninstall (same identity re-sign, identity/grant persistence, identity-removal offer); migration; zero Glance-specific dependencies audit; full conformance + fault subset + soak/bench rerun; all beta findings resolved or explicitly accepted |

**Area exit criteria:** conformance suite covers ≥30 catalog cases with 100% pass/declared skip
in all three modes; 12 fault classes each have automated assertions; property suite 10k cases
green; 24 h soak and Bare ≥10-cycle gate green with zero leaks; budgets met or waived in
writing; all failure paths recover without manual terminal repair.

## 8. Sprint mapping

- **Sprint 0:** baseline/quorum artifact, static validator tests, restore-guard harness design
  and synthetic tests, first login-cycle protocol and recovery runbook.
- **Sprint 1:** `stage-testkit`, fake backends, `stage-conformance` v1, schema/golden suite,
  Linux CI workflow, generic sample app.
- **Sprint 2:** RPC/NDJSON/error conformance, idempotence/lifecycle/journal property tests,
  daemon restart/stale socket on fake backend, agent non-interactive flow tests.
- **Sprint 3:** install/upgrade/uninstall tests, onboarding/doctor tests, Bare recovery harness
  tests and lab validation.
- **Sprint 4:** real-Mac cross-mode parity suite, capability-failure tests, Bare login-safe
  memory measurement, evidence schema parity.
- **Sprint 5:** full fault-injection matrix, soak, cleanup property tests, benchmarks
  calibrated with A/A, security/redaction/protected-label audit, threat-model verification.
- **Sprint 6:** local-self-signed packaging clean-machine acceptance (identity create/reuse/re-sign/
  removal, TCC grant persistence, permission setup), upgrade/migration, release candidate full
  gate, zero-Glance-dependency audit.

## 9. Risks, resolved decisions and dependencies

- **Dependencies:** Area 02 (`ModeContract`/capability model and fake backend trait), Area 01
  (error codes/exit semantics), Area 04 (journal/reconciliation hooks in lifecycle and daemon),
  Area 06 (quorum artifact, restore-guard helper op, Bare profile), Area 09 (evidence schema v2
  and diagnostics). QA needs stable interfaces early in Sprint 1; until then harness codes
  against fixture traits.
- **Resolved decisions:** (1) live Bare safety uses Area 06 `stage-guard` LaunchDaemon +
  allowlisted `restore-trim` (no human approval, audited) + journal/baseline snapshot + operator
  consent in `onboarding.json`; static quorum validation and restore-guard fault injection are
  required before any live Bare test; (2) macOS L3/L4 runs on a dedicated self-hosted lab Mac
  runner when available; if not provisioned, a documented manual lab gate with identical
  artifacts/commands/criteria is allowed only for release candidates and still blocks release
  until recorded; (3) Bare active-memory gate is target ≤550 MB (interim ≤600 MB until first
  login-safe measurement), recorded in `bench.json`; Bare is not advertised available/certified
  until measured in login-safe state; (4) all runtime/qa commands are local to the Mac; Linux
  CI runs only pure core/fake-backend tests.
- **Risks:** longest-running tests (soak/fault) can disturb the console if isolation is weak —
  mitigated by dedicated lab host, lease, baseline snapshots, restore guard and trap-based
  cleanup; timing benchmarks are noisy — mitigated by A/A controls and regression-relative
  assertions; test-only seams could leak into product — mitigated by separate testkit crate and
  process-level fault injection.
