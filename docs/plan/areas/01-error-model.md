# Area 01 — Error model, failure semantics and recovery UX

Status: implementation-oriented plan for Stage as general macOS testing software (Shadow, Twin,
Bare). Planning only. Paths are repo-relative; examples use generic identifiers only.

## 1. Scope and objectives

This area owns the single failure contract shared by CLI, daemon RPC/NDJSON, MCP tools, evidence,
events, tests and a future GUI:

- a closed failure taxonomy (`class`), stable machine codes (`code`), phases and severities;
- the versioned JSON error envelope and the CLI exit-code policy derived from it;
- strict separation of product/test, harness, environment/infrastructure, capability/SIP,
  user/config, policy refusal, timeout, cancellation and cleanup failures;
- multi-error aggregation, precedence and non-blocking warnings;
- retry eligibility, fail-fast boundaries, and prohibition of blind retries and silent mode
  fallback;
- cleanup/partial-state reporting (including when cleanup fails or is unverifiable);
- human remediation text rules and structured, shell-free agent remediation;
- correlation IDs, redaction and cross-mode error conformance.

Every failure must reach every consumer as the same redacted, versioned record. An agent must be
able to decide programmatically to stop, fix input, wait/retry, escalate, or recover the host.
Failed cleanup must never appear as `ok: true` or be hidden behind a test result.

## 2. Non-goals and deferred items

- GUI presentation, localization, analytics/telemetry and multi-host aggregation. The deferred
  GUI consumes the same envelope and MUST NOT invent codes, remap classes or maintain state.
- Implementing recovery operations (Areas 04/06/08) or mapping arbitrary app output into rich
  domain verdicts; adapters report product failures and keep raw output in restricted artifacts.
- Localized human messages. The English `message` is canonical.

## 3. Normative requirements

- **EN-1** Every failure on CLI (`--json`/NDJSON), RPC, MCP and evidence uses one
  `schema_version: 1` envelope with `errors[]` and `primary_error_id`. Human stderr output renders
  this record and never forms a second error path.
- **EN-2** `code` is stable and namespaced (`domain.reason`); `class` is a closed enum. Clients
  branch on `code`, roll up on `class`; unknown codes with a known class are handled by class;
  unknown classes MUST be treated as `harness_failure`, never success.
- **EN-3** Exit code is a pure function of the primary error (4.3). `ok: true` implies exit 0,
  no fatal/error entries in `errors[]`, and cleanup status `not_required`, `clean`, or
  `degraded` with `verified: true`.
- **EN-4** Cleanup runs on every exit path (success, product/harness/environment failure, timeout,
  cancel, panic recovery). Steps are idempotent, ordered, individually recorded and verified;
  skipped steps declare why.
- **EN-5** Cleanup failure is a first-class failure: `class: cleanup_failure`, exit 70, and when
  residual state remains `partial_state.present: true`, `safe_to_retry: false` until recovery is
  verified. It outranks other errors for exit and `primary_error_id`.
- **EN-6** Stage MUST NOT silently fall back between modes, downgrade display/SIP requirements or
  substitute another mode because the requested one is unavailable. Every envelope echoes the
  requested mode; capability failures occur before any host mutation.
- **EN-7** Stage MUST NOT automatically change SIP, disable protected login-quorum/session/capture
  labels, run privileged operations without approval, or retry a failed test without an explicit
  declared bounded policy.
- **EN-8** Fail fast before mutation on parse, validation, planning, capability, guard, lease and
  approval errors. Once a test starts, artifact collection and cleanup still run on failure.
- **EN-9** Product failure never masquerades as harness/environment failure or vice versa. Harness
  failure makes a result untrustworthy and is never auto-retried.
- **EN-10** Every non-warning error has a redacted `message`, structured `remediation` and a
  `retry` decision with reason. Product failures reference evidence and artifacts, not auto-fixes.
- **EN-11** All error text, context, events and evidence-derived errors are redacted by default
  (Section 4.5): no secrets, credentials, personal paths, user/host identifiers or raw external
  session/chat/window IDs.
- **EN-12** One `run_id` identifies an invocation and propagates to jobs, events, evidence, logs
  and child errors. Conditional retries create a new `run_id` with `attempt` and `attempt_of`.
- **EN-13** Multi-error envelopes sort deterministically; `errors[0]` matches `primary_error_id`.
  Warnings never change exit code or verdict.
- **EN-14** Human remediation is imperative, specific, names the expected post-state, includes
  `do_not` warnings for forbidden shortcuts, and never pipes remote content to a shell. Structured
  steps use argv arrays, never shell strings.
- **EN-15** Errors are mode-conformant: an identical injected fault yields identical `code`,
  `class`, exit, retry decision, `agent_action` and message template across Shadow, Twin and Bare;
  only observed host-fact or delivered-fidelity/mechanism differences add `capability.*` codes.

## 4. Contracts and data models

### 4.1 Taxonomy: classes, phases, severities

`class` = ownership/consequence; `code` = concrete condition; `phase` = pipeline location
(`parse`, `validate`, `plan`, `preflight`, `lease`, `session_start`, `viewer`, `execute`,
`artifact`, `cleanup`, `restore`, `report`).

| Class | Meaning | Default verdict |
|---|---|---|
| `product_failure` | App under test failed its own check, crashed or hung | `fail` |
| `harness_failure` | Stage bug, adapter/runner/driver/fixture fault, protocol/schema violation | `error` |
| `environment_failure` | Host/daemon/session/viewer/disk/OS/helper/evidence infrastructure | `error` |
| `capability_failure` | Mode/opt-in or SIP prerequisite, panel/display, TCC, delivered fidelity/mechanism or hardware ability absent | `not_run` |
| `user_error` | Usage, Stagefile/config schema, selector or option error | `not_run` |
| `policy_refusal` | Guard, policy, approval, lease, protected-label or privilege refusal | `not_run` |
| `timeout` | Operation, test or job exceeded its deadline | `timeout` |
| `cancelled` | Explicit cancel, shutdown or superseding request | `cancelled` |
| `cleanup_failure` | Cleanup/restore/verification failed; residual state possible | Work verdict preserved |

Severity is `fatal` (state safety, partial state possible), `error` (clean failure) or `warning`
(non-blocking; never changes exit/verdict). Preflight failures (`parse`..`lease`) prove no
Stage-initiated host mutation.

### 4.2 Error envelope schemas

Failure envelope (RPC/CLI `--json`/final NDJSON/evidence error object):

```json
{
  "schema_version": 1,
  "ok": false,
  "run_id": "run-20261220T101502Z-a1b2c3d4",
  "parent_run_id": null,
  "correlation_id": "caller-opaque-7",
  "operation": "stage.test",
  "mode": "bare",
  "attempt": 1,
  "errors": [{
    "id": "e1",
    "code": "capability.sip_posture_mismatch",
    "class": "capability_failure",
    "severity": "fatal",
    "phase": "preflight",
    "ts_unix_ms": 1797761702000,
    "message": "Bare requires SIP with filesystem protections disabled; Stage never changes SIP automatically.",
    "retryable": false,
    "retry": {
      "eligible": false, "max_attempts": 0, "backoff": "none",
      "requires": [], "reason": "SIP posture needs a human action and reboot"
    },
    "remediation": {
      "summary": "Set the Bare-compatible SIP posture manually, reboot, then re-plan.",
      "agent_action": "escalate_human",
      "human_required": true, "requires_sudo": false, "requires_reboot": true,
      "docs_ref": "docs/recovery.md#bare-sip-posture",
      "steps": [
        {"id": "check", "kind": "command", "argv": ["csrutil", "status"],
         "mutates": false, "expect": {"stdout_contains": "Filesystem Protections: disabled"}},
        {"id": "sip", "kind": "human",
         "instruction": "From recoveryOS run `csrutil enable --without fs`, then reboot."},
        {"id": "retry", "kind": "stage_command", "argv": ["stage", "plan", "--mode", "bare"],
         "after_step": "sip"}
      ],
      "do_not": ["run csrutil through Stage", "substitute Twin or Shadow silently"]
    },
    "context": {"mode": "bare", "operation": "stage.test", "phase": "preflight"},
    "details": {"required_sip": "filesystem_protections_disabled"}
  }],
  "primary_error_id": "e1",
  "warnings": [],
  "cleanup": {"required": false, "status": "not_required", "verified": true, "steps": [], "residual": {}},
  "partial_state": {"present": false, "safe_to_retry": true, "blocks": [], "summary": "No host state was modified.", "recovery": []},
  "evidence": {"bundle_id": null, "redacted": true},
  "error": "Bare requires SIP with filesystem protections disabled; Stage never changes SIP automatically.",
  "error_code": "error"
}
```

Compatibility and envelope reuse: `error` aliases the primary `message`; `error_code` is a legacy
coarse hint (`"refused"` iff primary class is `policy_refusal`, else `"error"`). New clients read
`errors[]`. `errors[]` holds `fatal`/`error` entries; `warnings[]` holds `warning` entries in the
same `StageError` shape and never affects exit, primary selection or verdict. Success envelopes
carry `schema_version`, `ok: true`, `run_id`, `operation`, `mode`, `attempt`, optional `result`
(the operation payload), optional `warnings[]`, `cleanup`, `partial_state`, `evidence`; no
`errors`/`error`. This is the single result/error envelope for CLI `--json`, CLI final NDJSON
`type:"result"` line, and RPC v2 (which adds `id`/`protocol_version` and carries the payload in
`result`); RPC requests carry `request_id` (echoed as `correlation_id`) and optional idempotency
key. MCP `tools/call` returns `isError: true` with this error envelope in `structuredContent` on
failure. The deferred GUI consumes the same records.

- `retry`: `eligible`, `max_attempts` (0 when ineligible), `backoff` (`none`|`bounded_exponential`),
  `requires` subset of `cleanup_verified`, `same_lease_owner`, `fresh_session`,
  `remediation_complete`, `no_partial_state`; `reason` required when ineligible.
- `remediation`: `summary`, `agent_action` (`stop`, `fix_and_retry`, `retry_after_backoff`,
  `escalate_human`, `inspect_evidence`, `run_recovery`), `human_required`, `requires_sudo`,
  `requires_reboot`, `docs_ref`, `steps[]`, `do_not[]`. Step `kind` is `command` (read-only,
  `mutates: false`), `stage_command`, `human` (text instruction; all OS mutations live here),
  `doc`, `inspect_evidence` or `request_approval`.
- `context` is allowlisted (mode, stage, test, adapter, operation, phase, attempt, duration, OS
  build, exit status, signal, lease owner label, approval id). `details` is bounded scrubbed JSON.

Cleanup, partial state and aggregation schemas:

```json
{
  "cleanup": {
    "required": true, "status": "failed", "verified": false,
    "steps": [
      {"step": "stop_jobs", "status": "ok", "duration_ms": 240},
      {"step": "stop_viewer", "status": "ok", "duration_ms": 110},
      {"step": "restore_launchd_labels", "status": "failed",
       "error_code": "cleanup.label_restore_failed", "error_id": "e1",
       "detail": "2 protected labels remain overridden"},
      {"step": "logout", "status": "skipped", "detail": "blocked until labels restore"}
    ],
    "residual": {
      "session_present": false, "viewer_connected": false, "lease_held": true,
      "jobs_running": [], "labels_restored": false, "temp_secrets_removed": true,
      "machine_state_drift": []
    }
  },
  "partial_state": {
    "present": true, "safe_to_retry": false, "blocks": ["stage.up", "stage.test"],
    "summary": "Bare launchd label overrides were not fully restored; recover before another run.",
    "recovery": [
      {"id": "recover", "kind": "stage_command", "argv": ["stage", "recover", "--mode", "bare", "--restore"]},
      {"id": "doctor", "kind": "stage_command", "argv": ["stage", "doctor", "--json"]}
    ]
  }
}
```

`cleanup.status` is `not_required`, `clean`, `degraded` (only verified non-safety warnings) or
`failed`. Step status is `ok`, `failed`, `skipped`, `not_applicable`. `null` in `residual` means
unprobed and forces `verified: false`. `partial_state.blocks` lists operations refused until
recovery succeeds. Cleanup restores labels and verifies session absence before logout; the host
lease is retained whenever session absence or baseline restoration cannot be proved (step
failures continue where safe but never release the lease on unverified state).

### 4.3 Exit-code policy and precedence

| Exit | Meaning |
|---|---|
| 0 | Success (cleanup `not_required`, `clean`, or verified `degraded`) |
| 1 | `product_failure` |
| 2 | `user_error` (usage, Stagefile/config, selector, option conflict) |
| 3 | `environment_failure` code `session.not_up` (legacy stable) |
| 4 | `environment_failure` code `viewer.capture_broken` (legacy stable) |
| 5 | `harness_failure` |
| 6 | `environment_failure` default (daemon, host, disk, helper, other session) |
| 7 | `capability_failure` (mode/SIP/display/panel/TCC/hardware) |
| 8 | Reserved; never emitted |
| 9 | `cancelled` |
| 70 | `cleanup_failure` (matches existing gate-flow cleanup convention) |
| 97 | `policy_refusal` (guard, approval, lease, protected label, privilege) |
| 98 | `timeout` (legacy stable) |

Signal cancel (SIGINT/SIGTERM) runs the cancel path then exits 9 if cleanup is clean, else 70.
`stage-helper` uses the same envelope/codes (non-macOS execute refusal 97).

Aggregation sort key for `errors[]`:
`(severity_rank, class_rank, phase_order, code, id)` with severity `fatal < error` and class rank
`cleanup_failure(1) < policy_refusal(2) < capability_failure(3) < environment_failure(4) <
harness_failure(5) < timeout(6) < cancelled(7) < user_error(8) < product_failure(9)`. The first
entry becomes primary.
Cleanup failure therefore outranks everything for exit and `primary_error_id`; the work verdict
(`fail`/`error`) stays a separate field in the run/evidence result. Warnings never affect exit.

### 4.4 Canonical code catalog

Stable additive API; renames require a schema bump. Exit is the class exit with documented 3/4
overrides. Retry: `never`, `conditional` (only via `retry.eligible` plus verified preconditions),
or `declared` (manifest opt-in required).

| Code | Class | Exit | Retry | Trigger |
|---|---|---|---|---|
| `config.invalid_toml` / `config.stagefile_invalid` | user_error | 2 | never | Host config parse failure; Stagefile generic schema failure; `details.diagnostics[]` field pointers |
| `config.manifest_not_found` / `config.manifest_ambiguous` | user_error | 2 | never | No unambiguously discovered Stagefile; list searched roots/candidates |
| `config.manifest_parse_error` / `config.manifest_schema_invalid` / `config.manifest_version_unsupported` / `config.manifest_path_escape` | user_error | 2 | never | YAML/schema/path/version rejection before any plan or run |
| `config.mode_not_allowed` / `config.mode_unknown` / `config.mode_ambiguous` | user_error | 2 | never | Mode not in `modes.allowed`, unknown mode value, or no explicit/default mode |
| `config.mode_incompatible_option` / `config.option_conflict` / `config.usage_invalid` | user_error | 2 | never | Incompatible profile/environment option (e.g. golden_home/stage_profile toggles in console session), conflicting flags, CLI usage |
| `config.stage_not_found` / `config.run_not_found` / `config.not_initialized` | user_error | 2 | never | Unknown stage/run, or project not initialized |
| `config.profile_unknown` / `config.profile_invalid` / `config.duplicate_test_name` | user_error | 2 | never | Profile resolution/validation, duplicate test slugs |
| `config.secret_missing` / `config.secret_provider_unsupported` / `config.dependency_unknown` / `config.dependency_cycle` | user_error | 2 | never | Unresolvable secret reference, invalid/cyclic test DAG |
| `config.timeout_out_of_range` / `config.retry_policy_invalid` / `config.plan_stale` / `config.lock_missing` / `config.bundle_missing` | user_error | 2 | never | Bounds/privacy/plan lock or missing app bundle refusal; rerun `stage lock`/fix manifest |
| `config.interactive_required` | user_error | 2 | never | Required prompt/TTY input in non-interactive mode; no prompt emitted |
| `policy.guard_refused` | policy_refusal | 97 | never | Script/operation guard rule |
| `policy.protected_label` | policy_refusal | 97 | never | Profile/catalog requests protected login-quorum/session/capture label |
| `policy.console_user_target` / `policy.sip_mutation_forbidden` | policy_refusal | 97 | never | Console user/app touch; Stage changing SIP |
| `policy.approval_required` / `.approval_denied` / `.approval_expired` | policy_refusal | 97 | never | R21 approval state; `details.approval_id` |
| `policy.self_approval` | policy_refusal | 97 | never | Approver equals requester (case-insensitive) |
| `policy.lease_conflict` / `policy.lease_owner_mismatch` | policy_refusal | 97 | never | Host lease held by another owner / release by non-owner; wait for expiry/release then issue a new request |
| `policy.mode_conflict` / `policy.peer_denied` | policy_refusal | 97 | never | Another mode active on the stage; RPC peer uid/socket policy denial |
| `policy.config_scope_violation` / `policy.helper_identity_mismatch` | policy_refusal | 97 | never | Project config attempts host/privileged keys; helper signature/identity mismatch |
| `policy.helper_op_unapproved` | policy_refusal | 97 | never | Outside helper allowlist or approval invalid |
| `policy.shadow_disabled` / `policy.consent_missing` | policy_refusal | 97 | never | Shadow off by default or per-run consent absent; Bare operator consent missing/invalidated |
| `capability.missing` | capability_failure | 7 | never | Generic missing capability or unmet native fidelity; `details.missing[]` lists `{capability, required_fidelity, observed_fidelity, mechanism, observation_source, reason}` |
| `capability.mode_unavailable` / `capability.sip_posture_mismatch` | capability_failure | 7 | never | Requested mode unsupported on host / Bare requires `custom_without_fs` posture |
| `capability.login_quorum_required` | capability_failure | 7 | never | Required quorum labels would need disabling |
| `capability.physical_panel_missing` / `.real_cursor_unavailable` / `.display_geometry_mismatch` / `.hardware_probe_unavailable` | capability_failure | 7 | never | Capability unavailable from observed host facts or delivered fidelity/mechanism (never mode lookup); emulation never satisfies native fidelity |
| `capability.tcc_grant_missing` | capability_failure | 7 | never | Required Stage/app TCC permission not already granted; preflight refuses before launch with remediation "run the permission setup" (`stage permissions`) or isolated-account approval request; prompts during runs fail the run |
| `session.not_up` | environment_failure | 3 | conditional | Stage session absent (legacy stable) |
| `session.locked` / `session.account_locked` / `session.tainted` | environment_failure | 6 | conditional/never | Locked session, account lockout/auth refusal (never retry storm), viewer-dropped tainted session (reset first) |
| `session.login_quorum_failed` | environment_failure | 6 | never | loginwindow aborts (e.g. `SystemUIServerLoginFail`); `details.restored` records whether restore guard cleaned baseline |
| `session.start_failed` / `.logout_failed` / `.drift` | environment_failure | 6 | conditional | Start/logout failure; golden-home/machine-state drift |
| `viewer.disconnected` | environment_failure | 6 | conditional | Viewer absent (pre-run reconnect only, verified) |
| `viewer.capture_broken` | environment_failure | 4 | never | Black/invalid framebuffer; reset recovery |
| `viewer.dropped` | environment_failure | 6 | never | Viewer dropped mid-session; taint, no rerun |
| `viewer.input_not_live` | environment_failure | 6 | conditional | Input readback failed; never blind-type |
| `daemon.unavailable` / `daemon.busy` / `daemon.restarted` / `daemon.state_stale` | environment_failure | 6 | conditional | Socket absent, lock busy, or reset/mid-op state drift (reconcile before retry) |
| `daemon.timeout` | timeout | 98 | conditional | RPC deadline; reconcile state before retry |
| `daemon.protocol_unsupported` / `daemon.event_log_unavailable` | environment_failure | 6 | never | Protocol version mismatch (no downgrade) / event log unavailable (fail closed) |
| `daemon.recovery_required` | environment_failure | 6 | conditional | A failed operation left durable state pending and in-process recovery failed (for example storage remains unwritable); details name the pending op and failing boundary; restore write access then retry |
| `daemon.idempotency_conflict` | user_error | 2 | never | Same idempotency key with different payload or ambiguous mutation |
| `daemon.rate_limited` / `events.cursor_expired` | environment_failure | 6 | conditional | Caller must honor `retry_after_ms` / resync with fresh cursor; never blind retry |
| `request.invalid` / `request.unknown_op` | user_error | 2 | never | Malformed RPC/NDJSON request or unsupported operation |
| `lifecycle.invalid_transition` | policy_refusal | 97 | never | Operation is invalid in the current stage state; no side effects |
| `host.disk_pressure` / `host.command_failed` / `host.helper_unavailable` / `host.evidence_write_failed` / `host.io_error` | environment_failure | 6 | never/conditional | Local disk, OS command, helper unavailable, evidence write, or CLI/host I/O failure |
| `host.sip_posture_changed` | environment_failure | 6 | never | SIP posture changed mid-run; taint session, restore baseline, re-plan |
| `test.assertion_failed` / `test.app_crashed` / `test.app_hung` | product_failure | 1 | declared only | Target check failed, crashed or unresponsive |
| `test.artifact_missing` / `test.fixture_failed` / `test.adapter_failed` / `test.setup_failed` / `test.artifact_digest_mismatch` | harness_failure | 5 | never | Artifact/fixture/adapter/setup contract failure, digest mismatch |
| `driver.not_found` / `driver.stale_ref` | product_failure | 1 | never | Target app/window/AX ref missing or stale after app/run change |
| `driver.invalid_argument` | user_error | 2 | never | Malformed driver op/coordinate/timeout argument |
| `driver.conflict` | environment_failure | 6 | never | Driver cannot proceed (e.g. permission sheet/system-owned modal or input conflict); no blind input |
| `driver.protocol_unsupported` | harness_failure | 5 | never | Driver client and agent share no protocol version (no downgrade); update the CLI/client or the agent so their ranges overlap |
| `harness.internal_error` / `.invariant_violation` / `.evidence_schema_invalid` / `.evidence_integrity_failed` / `.evidence_input_changed` / `.app_changed_mid_run` / `.evidence_redaction_failed` | harness_failure | 5 | never | Stage defect, R1–R8/ModeContract breach, invalid/tampered evidence, input/app drift mid-run, redaction failure |
| `evidence.artifact_budget_exceeded` | harness_failure | — | never | Warning severity only; truncation marker, never changes exit/verdict |
| `timeout.operation` / `timeout.test` | timeout | 98 | conditional/declared | Stage op deadline; test deadline only with explicit `retries.on` timeout |
| `timeout.cleanup` | cleanup_failure | 70 | never | Cleanup step deadline expired |
| `cancel.requested` / `cancel.shutdown` | cancelled | 9 | never | API/user cancel, signal, or daemon/host shutdown |
| `cleanup.incomplete` / `cleanup.teardown_failed` / `cleanup.job_stop_failed` / `.logout_failed` / `.label_restore_failed` / `.viewer_disconnect_failed` / `.lease_release_failed` / `.secret_removal_failed` / `.verification_failed` | cleanup_failure | 70 | never | Per-step cleanup/teardown failure or unverified residual state |

Exit code 76, exit code 130 and undotted short code names are not part of the contract. A
standalone own-lease release failure during an otherwise complete down still yields exit 70 with
`residual.lease_held: true`; callers must propagate the envelope rather than preserving an earlier
gate exit code. For a mixed-mode matrix, usable modes run and per-mode errors aggregate; a missing
capability/mode contributes `capability.*` (primary exit 7 unless cleanup failure makes it 70),
while the matrix/evidence keeps each mode's independent result. `stage test` for a single mode
exits 1 on a product test failure; the payload's own exit code is retained as `rc` in evidence.

### 4.5 Correlation IDs and redaction

`run_id` = `run-<UTC yyyymmddThhmmssZ>-<8 lowercase hex>`, created per invocation by CLI/daemon
and exported as `STAGE_RUN_ID` / `STAGE_CORRELATION_ID` to jobs; copied into every event detail,
evidence `verdict.json`, error and test artifact metadata. Matrix modes get distinct `run_id`s
under a `parent_run_id`; each retry is a new run with `attempt_of`. `correlation_id` is an
optional caller opaque token (validated/redacted) echoed in responses/events. Daemon events record
`run_id`, `operation`, `error_code`, `error_class`.

Redaction runs before any sink (stdout/stderr, RPC, events, evidence error fields, exports) using
patterns from `crates/stage-core/src/export.rs`, extended for errors: home paths → `<HOME>`,
user/console names → `<USER>`, host/VNC addresses → `<STAGE_HOST>`, bearer/`sk-`/API-key/password/
token/secret key-values → `<REDACTED>`, temp paths → `<TMP>`, external session/chat/window IDs →
`<ID>`. Raw upstream/test output goes only into restricted evidence artifacts (mode 0600),
referenced by `evidence.bundle_id`, never into the envelope. If evidence cannot be written, the
CLI still emits the envelope to stdout/stderr with `evidence.redacted: true` and
`host.evidence_write_failed`.

## 5. Failure handling and edge cases

### 5.1 Phase behavior and fail-fast boundaries

Preflight errors (`user_error`, `policy_refusal`, `capability_failure`, lease, guard) never mutate
host state: no session, lease, helper, label, process or file change; cleanup is `not_required`.
During execution,
product failures stop the test but still collect declared artifacts/screenshots and run full
cleanup. Harness failures abort and mark the result `error` (not `fail`/`pass`). Only the declared
pre-run session-reset transition recovers an environment condition (emitted as an event, not a
test retry). Timeouts/cancellation kill only tracked Stage PIDs/job IDs, then clean up; neither
becomes pass. The final envelope is always emitted; evidence-write failure never suppresses stdout.

### 5.2 Mode, SIP, login-quorum and capability cases

- **Mode:** unavailable → `capability.mode_unavailable` (or specific capability code) before host
  access, echoes `mode` and `details.available_modes`; never substitutes. No mode/default →
  `config.mode_ambiguous`. Missing host fact or unmet native fidelity for `requires` (e.g.
  `physical-panel` with `fidelity: native` when the delivered mechanism is a virtual display)
  → `capability.missing` (7, `not_run`) with clear reason, never passing on emulation or a
  silent Shadow run. Mixed-capability matrices run each usable mode and aggregate per-mode
  errors; no requested mode is dropped. The matrix JSON keeps independent per-mode results; a
  missing capability/mode yields exit 7 unless cleanup failure outranks it (70).
- **Bare SIP:** missing declared posture → `capability.sip_posture_mismatch` (7),
  `requires_reboot: true`, read-only `csrutil status` probe plus human recoveryOS instruction.
  Stage never runs `csrutil` or edits SIP.
- **Protected labels:** requesting `com.apple.SystemUIServer.agent` or any protected
  login-quorum/session/capture label → `policy.protected_label` (97) at validation, naming the
  label and rule reference.
- **Login quorum failure / restore guard:** failure after apply (e.g. `SystemUIServerLoginFail`)
  → `session.login_quorum_failed`; restore guard re-bootstraps and verifies baseline labels.
  Restored → `session.login_quorum_failed` with `details.restored: true`, cleanup `clean`, exit 6.
  Restore fails → `cleanup.label_restore_failed` primary (exit 70),
  `partial_state.present: true`, `safe_to_retry: false`, blocks `stage.up`/`stage.test`, host lease
  retained, recovery `stage recover --mode bare --restore` then `stage doctor --json`; evidence
  records residual labels.
- **Shadow:** disabled/consent missing → `policy.shadow_disabled` / `policy.consent_missing` (97)
  before host access.

### 5.3 Daemon, viewer, lease, permission and helper cases

- **Daemon:** socket unavailable → `daemon.unavailable` with manual start guidance; never secretly
  spawned. Handshake mismatch → `daemon.protocol_unsupported`, no downgrade. Mid-op disconnect →
  `daemon.restarted`; reconcile via idempotency key/read before conditional retry, else
  `safe_to_retry: false`.
- **Viewer:** pre-run disconnect may reconnect once via explicit viewer op if preconditions hold;
  mid-session drop → `viewer.dropped`, tainted session, no retry, cleanup. Black frame →
  `viewer.capture_broken` (4), reset recovery. Failed input readback → `viewer.input_not_live`;
  never send blind input.
- **Lease:** conflict → `policy.lease_conflict` (97) before any stage action with holder owner
  label, expiry and reason; never auto-reclaim/force; `retryable: false` with a remediation
  `wait` step only, and a new request after release/expiry. Wrong-owner release →
  `policy.lease_owner_mismatch`. Own-lease cleanup failure → `cleanup.lease_release_failed` (70,
  residual `lease_held: true`). Corrupt lease fails closed with recovery guidance.
- **Approvals/TCC/helper:** missing grant for driving → `capability.tcc_grant_missing` (7)
  before app launch with remediation `run_permission_setup` (`stage permissions`, or onboarding/
  doctor) in shared sessions or `request_approval` / helper seeding in isolated accounts; a
  prompt appearing during a run fails the run and is never clicked; approval
  required/denied/expired/self-approval → `policy.*` (97) with `approval_id`. Missing helper →
  `host.helper_unavailable`; unapproved op → 97; helper failure maps to cleanup/environment codes
  without exposing argv secrets.

### 5.4 Cleanup, partial state and aggregation

Cleanup sequence (idempotent; independent steps continue after a failure, and the host lease is
not released until baseline labels and session absence are verified):
1. stop new work, stop tracked jobs by checked PIDs; 2. stop capture/input and disconnect viewer;
3. restore launchd labels/overrides/profile toggles to baseline and verify; 4. logout/reset
session and verify absence; 5. stop Stage-started watchdogs/probes; 6. archive artifacts/remove
temporary secrets/workspaces (best-effort bounded); 7. verify residual state with read-only
probes (no session/viewer/ledger-live process, baseline labels, console/machine state);
8. release shadow/stage locks and the host lease only when steps 3/4/7 proved safe (otherwise
retain the lease and mark `cleanup.incomplete`); 9. finalize evidence and emit the envelope.
Step failure never aborts later safety steps or evidence finalize.

Verification failure → `cleanup.verification_failed`. Any failed/unverified step sets cleanup
`failed`, appends a `cleanup.*` error in class `cleanup_failure` with `severity: fatal`, and makes
it primary (exit 70); prior work verdict remains in the result/evidence. Example: test assertion failure (`e2`,
`product_failure`) plus label restore failure (`e1`, `cleanup_failure`, fatal) →
`primary_error_id: "e1"`, exit 70, `errors` ordered `[e1, e2]`, `partial_state.present: true`,
`blocks: ["stage.up", "stage.test"]`, both errors in evidence and final NDJSON event. A passing
test with failed cleanup is not `ok: true` and exits 70.

`stage recover` (Area 08) is the only repair entry point: retries idempotent cleanup/recovery
steps with verification, emits events, and clears blocks only when probes confirm baseline.
Blocked operations return the stored cleanup state/code and never start new work.

### 5.5 Retry policy and no blind retries

| Class | Retry rule |
|---|---|
| `product_failure` | Never automatic. An explicit Stagefile `retries` policy may re-run on listed exit codes/timeouts, `max <= 2`, with every attempt recorded and `flake`/`passed_after_retry` set. |
| `harness_failure`, `capability_failure`, `cancelled` | Never automatic or via Stagefile; harness/capability/cancel errors fail closed. New run only after fix or new invocation. |
| `user_error` | Never until caller fixes inputs. |
| `policy_refusal` | Never automatic; resolve approval/lease/mode conflict, then issue a new request. Lease conflict waits for expiry/release via remediation, not retry budget. |
| `environment_failure` | Only conditional codes, `eligible: true`, preconditions satisfied (`cleanup_verified`, `fresh_session`, `same_lease_owner`, etc.), `attempt < max_attempts` (cap 2), bounded jittered backoff, idempotency reconciliation. Never after ambiguous mutation. |
| `timeout` | Only `timeout.test` when Stagefile `retries.on` includes `timeout` and `retries.max <= 2`, session reset/verified fresh, no cleanup failure. Never `timeout.cleanup` as a test retry. |
| `cleanup_failure` | Never retry work; only `stage recover`/`stage down`, then a new run. |

No hidden CLI/daemon retries of state mutations; only reads or same-key idempotent requests may
transparently reconnect. Every retry emits an event with new `run_id`, `attempt`, `attempt_of`
and the previous retry decision. Harness, policy, capability, cancelled and cleanup errors, and
ineligible product/environment/timeout errors MUST serialize `retryable: false`, `max_attempts:
0`. A declared product retry generates new attempt/evidence records and the run carries the
flake flag; correctness certification gates do not count flake-tainted runs as clean.

### 5.6 Remediation text rules

- **Human:** `stage: [code] run <run_id>: <what happened and why Stage stopped>`; imperative
  next action; expected post-state; at most five steps; never raw stack traces or secrets.
  Forbidden advice: lowering SIP, disabling protected labels, editing Stage internals, force-
  releasing another owner's lease, running privileged shells, or switching mode silently. Product
  failures point to evidence/artifacts and the failing check, not Stage changes.
- **Agent:** `agent_action` drives flow: `fix_and_retry` only for corrected `user_error`;
  `retry_after_backoff` only when `retry.eligible`; `run_recovery` only for partial state;
  `escalate_human` when `human_required` or OS/SIP/approval action is one-way;
  `inspect_evidence` for product failures; otherwise `stop`. `steps[]` is ordered; only
  `command` (read-only), `stage_command` and `request_approval` are executable; mutating OS
  actions are `human` text.

## 6. Implementation plan

| Location | Change |
|---|---|
| `crates/stage-core/src/error.rs` (new) | `ErrorClass`, `Severity`, `Phase`, `StageError`, `RetryPolicy`, `Remediation`, `CleanupReport`, `PartialState`, `ErrorEnvelope`, `RunContext`; catalog constants, exit mapping, deterministic aggregation/precedence, builders, serde. OS-neutral, no `unsafe`. |
| `crates/stage-core/src/redact.rs` (new, extracted from `export.rs`) | Shared scrubber for envelope, events, evidence and export; allowlisted context; `export.rs` reuses it. |
| `crates/stage-core/src/lib.rs` | Keep legacy `thiserror` variants for compatibility; `From<Error> for StageError` mapping (`Config` split by typed subvariant into user vs policy, `Refused` → `policy_refusal`, `Timeout` → `timeout.*`, `Command` → `environment_failure`, `Io` classified) plus coded constructors; one serializer (`ErrorEnvelope`). |
| `guard.rs`, `profile.rs`, `lease.rs`, `approvals.rs`, `helper.rs`, `registry.rs` | Replace free-form refusal strings with coded errors (`policy.protected_label`, `policy.lease_conflict`, `policy.self_approval`, …), preserving legacy text where tests rely on it; validation emits structured diagnostics. |
| `crates/stage-core/src/cleanup.rs` (new) | Declarative `CleanupPlan`/step runner: per-step timeout, continue-on-independent-failure, verification hooks, residual collection; consumed by lifecycle (Area 04). |
| `crates/stage-core/src/job.rs` | Propagate `STAGE_RUN_ID`/correlation; map job timeout/refusal to `timeout.*`/`session.not_up`; require adapter context for product classification. |
| `crates/stage-core/src/rpc.rs` | Protocol v2 handshake and envelope parsing; typed errors keep `code/class/retry/remediation`; v1 `error_code:"refused"` compatibility window; unsupported version fails closed. |
| `crates/staged` (new daemon crate, replacing `crates/stage/src/daemon.rs`) | `error_reply`/success use envelope with `run_id`/cleanup; events include error code/class; idempotency metadata for mutating ops. |
| `crates/stage/src/main.rs` | Central handler builds envelope for all paths including clap usage errors (`try_parse`, detect `--json` → exit 2), signal handling → cancel path then cleanup (9 or 70), exit solely from envelope, human renderer from same record. |
| `crates/stage-helper/src/main.rs` / `stage-guard` | Same envelope on `--json`; retain 97/98/70 mappings; remediation for unapproved operations; guard restore status uses `cleanup.*` codes. |
| `evidence.rs`, `events.rs`, `export.rs` | Verdict schema v2 embeds `run_id`, `result`, `errors`, `cleanup`, `partial_state`; events add error code/class; export uses shared redactor. Coordinate with Area 09. |
| `docs/error-catalog.md` | Generated from catalog constants and drift-tested. |

Sequencing: freeze taxonomy/schema/exit policy in Sprint 0; add `error.rs`, redactor, coded core
errors in Sprint 1; daemon/CLI/MCP envelopes and exit policy in Sprint 2; human remediation and
recovery/onboarding wording in Sprint 3; cross-mode conformance in Sprint 4; fault injection and
redaction hardening in Sprint 5; packaging/docs checks in Sprint 6. Platform crates return facts
and probes; `stage-core` classifies and renders; CLI only renders.

## 7. Test and acceptance plan

**Unit/contract (`stage-core`):** golden JSON fixtures and roundtrip; every catalog code maps to
its declared class/exit; aggregation order permutation-invariant; cleanup failure always primary;
warnings never alter exit/verdict; retry invariants (harness/policy/capability/cancel/cleanup
ineligible with `max_attempts: 0`; product/timeout require explicit Stagefile policy; retry
requires `cleanup_verified`); redaction snapshot suite with synthetic secrets/home paths/user names/host
addresses/session-like IDs (zero leaks); remediation schema checks (no shell strings, `command`
read-only); generated catalog drift check.

**CLI/RPC/helper contract:** `--json` parse errors emit envelope with exit 2; Stagefile invalid
exit 2 with field diagnostics; policy refusals exit 97 and legacy `error_code:"refused"`; timeout
98; cleanup 70; cancel 9; capture broken 4; session not up 3; daemon raw JSON-lines envelope for
every error op with `run_id` echo; protocol mismatch no downgrade; `DaemonClient` typed mapping;
helper envelope/exits; faulted evidence write still prints envelope with
`host.evidence_write_failed`; NDJSON final `type:"result"` line matches process exit and stdout
envelope. RPC failure and MCP `isError` structuredContent carry the same envelope/object.

**Cross-mode conformance:** identical injected faults (lease conflict, daemon unavailable, test
assertion, cancel, cleanup failure, policy refusal) in Shadow/Twin/Bare yield identical `code`,
`class`, exit, retry decision, `agent_action` and message template (only `context.mode` differs).
Capability cases: Bare without SIP → 7 with no host access; Shadow disabled → 97 before Mac;
`physical-panel` `fidelity: native` where only emulation is delivered → 7 with clear reason;
absent host fact → 7; undeliverable cursor/focus operation in Shadow → 7 with clear reason;
no-fallback assertion verifies no session/labels exist after refusal; mixed-capability matrix
reports per-mode errors without silent skip and never passes emulation as native.

**macOS acceptance / fault injection:** protected-label profile → 97 before apply; forced login
quorum failure → restore guard cleans (`session.login_quorum_failed`, details.restored=true,
exit 6) or failed restore → `cleanup.label_restore_failed` (70) with residual labels, blocks, and
`stage recover --mode bare --restore` clearing after verified baseline; repeated down/up cycles
clean; viewer drop mid-run → no test retry; black frame → 4; dead input → no input sent; daemon
kill/restart mid-op → reconcile or partial state, no duplicate mutation; helper/transport loss →
cleanup or partial state; disk full → fallback envelope; SIGINT → 9 if clean else 70; per-step
cleanup fault injection (job stop, viewer stop, label restore, logout, lease release, secret
removal, verification) each yields 70, explicit failed step, recovery steps and no residual.

**Acceptance exit criteria:** every catalog code covered by contract tests; cross-mode error
matrix green; zero redaction leaks; every cleanup step has an injected-failure test; no path
reports `ok: true` with failed/unverified cleanup; `cargo test -p stage-core` and CLI/daemon/
helper suites pass with `cargo clippy --all-targets -- -D warnings`.

## 8. Sprint mapping

| Sprint | Delivered |
|---|---|
| 0 — Contract freeze | Class taxonomy, code catalog, envelope v1, exit policy, precedence/retry matrices, cleanup/partial-state schema, redaction rules, golden fixtures. |
| 1 — Engine/providers | `error.rs`, shared redactor, cleanup runner skeleton, coded errors in guard/profile/lease/approvals/helper/registry, core tests. |
| 2 — API/CLI/MCP | RPC v2 envelopes, daemon integration, CLI central handler/usage/signal paths, helper envelope, legacy `error_code` compatibility, NDJSON parity. |
| 3 — Onboarding/recovery | Human remediation renderer, recovery hints for init/doctor/Bare recovery, generated error catalog docs, approval remediation steps. |
| 4 — Parity | Cross-mode error conformance suite, capability/no-fallback assertions, normalized product/harness/timeout behavior. |
| 5 — Hardening | Per-step cleanup fault injection, redaction audit, daemon restart/idempotency reconciliation, soak residual checks. |
| 6 — Packaging/release | Generated docs/schema checks in packaging, export contract verification, no app-specific error codes, clean-install diagnostics acceptance. |

## 9. Risks, resolved decisions and dependencies

Risks: dual error paths during migration (mitigate with `ErrorEnvelope` as sole serializer and one
legacy conversion boundary); exit 70 on cleanup failure changes legacy scripts that preserved a
gate exit (mitigate by preserving work verdict in JSON and coordinating Areas 08/10);
misclassification at product/harness/environment boundaries (mitigate with adapter context and
boundary tests); redaction gaps in free-form stderr (mitigate by never embedding raw output in
envelopes); agents retrying capability/policy errors (mitigate with invariants and
`agent_action`).

Resolved cross-area decisions (all reflected in Areas 02–10):
(1) cleanup failure always outranks product failure for exit code (70) while the work verdict and
prior errors remain in JSON/evidence; (2) mixed-capability matrices run usable modes and
aggregate unavailable-mode errors with primary class exit (capability 7 unless cleanup 70);
(3) timeout remains exit 98; cleanup failure 70; no exit 76/130; (4) MCP failures return
`isError: true` with the same error envelope object in `structuredContent`; (5) raw unredacted
diagnostics are never emitted in envelopes, only restricted 0600 local artifacts; (6) errors use
dotted names only (Area 01 catalog) and warnings never affect exit/verdict.

Dependencies: **Area 02** (capability IDs, mode properties, `capability.missing`, no fallback);
**Area 03** (Stagefile diagnostics, `requires`, timeout/retry declarations, mode defaults);
**Area 04** (lifecycle state machine, daemon restart/idempotency, leases, viewer/cleanup
sequencing); **Area 05** (adapter product/harness boundary, artifact collection); **Area 06**
(protected label catalog, SIP probes, restore guard, approvals, trust boundaries); **Area 07**
(RPC v2/NDJSON/MCP envelope and structured error content); **Area 08** (CLI rendering, exit
propagation, onboarding and `stage recover`); **Area 09** (verdict schema v2, event fields,
redaction/export, evidence fallback); **Area 10** (fault injection, soak, cross-mode conformance
harness, release gates).
