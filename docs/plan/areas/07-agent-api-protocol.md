# Area 7 — Agent-first machine API, RPC, NDJSON events and MCP interface

Status: planning draft. Area 7 is the single machine contract through which agents, CI, scripts and
the deferred GUI drive every Stage capability in Shadow, Twin and Bare.

## 1. Scope and objectives

- Own the complete agent-facing surface: CLI `--json`/NDJSON output, local Unix-socket JSON-RPC,
  durable event cursors/subscriptions, and MCP tools. All map to the same daemon operations and
  schemas as the future GUI.
- Guarantee an LLM/agent can execute **discover → plan → up → run → inspect → down** in every mode
  with zero interactive prompts, deterministic exit semantics and machine-readable recovery.
- Make failures explicit and actionable: one error envelope carrying a stable code, retryability,
  remediation steps and structured details; unsupported modes/capabilities fail before side effects;
  no silent mode, lease, approval or SIP fallback.
- Keep the surface local-only and least-authority: no network listener, no raw root operations, no
  silent privilege/SIP changes, no self-approval.

## 2. Non-goals and deferred items

- GUI screens and visual state; the GUI is only a client of the contracts defined here.
- Remote/TCP/HTTP daemon exposure, multi-host fan-out and cloud job queues.
- A general remote shell: `exec` is a guarded stage-account job, not host privilege escalation.
- Automatic SIP changes, protected-label bypass, broad privileged helpers.
- MCP sampling/elicitation/roots, agent-initiated approval decisions, or any tool that prompts a
  human. Interactive UX belongs to Area 8; approval UI belongs to the GUI/human plane.

## 3. Normative requirements

- **MUST** expose one operation registry with identical semantics and schemas across CLI, RPC and
  MCP; clients never duplicate mode/planning/policy logic.
- **MUST NOT** prompt in machine mode (`--json`, non-TTY, RPC, MCP). Missing mandatory inputs,
  consent or approval fail with a structured error and remediation.
- **MUST** require explicit mode selection: from the caller, or the Stagefile default; otherwise
  return `config.mode_ambiguous`. Never infer a fallback mode.
- **MUST** validate mode, capability requirements, SIP prerequisites and Stagefile during `plan`
  and again at execution entry, before any session/login/apply side effect.
- **MUST** use the single Area 01 result/error envelope on CLI `--json`, RPC v2 and MCP
  `structuredContent`: success carries `ok:true` + `result` + cleanup/partial_state/evidence;
  failure carries `ok:false` with `errors[]`/`primary_error_id`/`error`/`error_code` and never
  omits the error object; a check that did not run is never reported as passed.
- **MUST** version the protocol and every persisted/shared resource (`schema_version`,
  `protocol_version`); version mismatch fails closed with supported versions listed.
- **MUST** restrict the daemon socket to the owning uid (0700 directory, 0600 socket,
  `SO_PEERCRED`/`LOCAL_PEERCRED` same-uid check) at
  `$XDG_RUNTIME_DIR/stage/control.sock`; no network transport exists in v1.
- **MUST** require an owner identity for mutating operations, enforce stage/host leases, and report
  conflicting holders without stealing unless an explicitly human-approved force is present.
- **MUST** support idempotency keys for retryable mutations; duplicate keys with identical params
  return the recorded result without re-execution; key reuse with different params is
  `daemon.idempotency_conflict` (exit 2).
- **MUST** make event replay cursor-based and gap-free (`seq` strictly monotonic). Subscriber loss
  never cancels a run unless `cancel_on_disconnect: true` was explicitly requested.
- **MUST NOT** auto-approve, auto-force, change SIP, disable protected login-quorum/session/capture
  services, or expose those operations as MCP tools. Human-only ops require local interactive TTY
  confirmation bound to the action digest (Area 06/08), never agent-supplied identity or MCP.
- **MUST** enforce bounded limits (request size, page size, subscriptions, in-flight runs,
  timeouts); overload returns `daemon.rate_limited` with `retry_after_ms`, never unbounded
  buffering.
- **MUST** redact secrets, credentials, password files and raw config paths from all
  machine output, event payloads and MCP content (Area 6/9 policy).
- **SHOULD** keep all protocol/op/schema logic in OS-neutral `stage-core` so Linux tests cover it.
- **MUST** provide managed one-shot test execution (`tests.run`, CLI `stage test`, MCP
  `stage_test`) that plans, leases, ensures a mode session, executes selected tests, captures
  evidence, and cleans up/down; low-level lifecycle/run ops remain available for explicit
  interactive/advanced workflows. Test scripts never call lifecycle operations.

## 4. Contracts and data models

### 4.1 Transport and surface matrix

| Surface | Transport | Framing | Use |
|---|---|---|---|
| CLI | process stdout/stderr | one JSON document (`--json`) or NDJSON (`--ndjson`, `events --follow`) | scripts and agents |
| RPC | `$XDG_RUNTIME_DIR/stage/control.sock` Unix socket (legacy `<name>.sock` aliases during migration) | one JSON request line, one reply line per connection; subscriptions use dedicated streaming connection | daemon, GUI, MCP server |
| Events | same Unix socket + durable `<evidence_root>/events.jsonl` | NDJSON frames (`ack`, `event`, `heartbeat`, `end`) | live timeline and replay |
| MCP | `stage-mcp serve --stdio` child process (JSON-RPC 2.0 on stdin/stdout) | MCP `initialize`, `tools/list`, `tools/call` | LLM agents |

MCP proxies only to the local daemon socket; it never opens a listener. All runtime processes are
local to the macOS host; no TCP/HTTP/SSH transport exists in v1. The deferred GUI uses the same
RPC/event frames and holds no separate state.

### 4.2 Envelopes and versioning

Unary RPC request:

```json
{
  "op": "tests.run",
  "id": "c17-4",
  "protocol": 2,
  "idempotency_key": "flow7-run-settings-1",
  "owner": "agent-checkout",
  "params": {
    "stage": "my-app", "mode": "twin", "test": "settings-flow",
    "timeout_ms": 300000, "wait": false
  }
}
```

Success (Area 01 envelope + RPC identity fields; `result` is the op payload):
`{"schema_version":1,"ok":true,"protocol_version":2,"id":"c17-4","run_id":"run-20261220T120000Z-a1b2c3d4","operation":"tests.run","mode":"twin","attempt":1,"result":{...},"warnings":[],"cleanup":{"required":true,"status":"clean","verified":true,"steps":[],"residual":{}},"partial_state":{"present":false,"safe_to_retry":true,"blocks":[],"summary":"","recovery":[]},"evidence":{"bundle_id":"run-20261220T120000Z-a1b2c3d4","redacted":true}}`.
Failure uses the same envelope with `ok:false`, `errors[]`, `primary_error_id`, `error` message
alias, `error_code` legacy hint (`"refused"` for `policy_refusal`, else `"error"`), and cleanup/
partial_state fields; `id` echoes the request. MCP `tools/call` uses `isError:true` with this
envelope object in `structuredContent` plus a text summary.

`hello` is mandatory on a new client connection before other ops: request
`{"op":"hello","protocol":2,"client":{"name":"agent-runner","version":"1.0"}}`; response includes
`protocol_version`, `min_supported`, `daemon_instance_id`, `schemas` (map of schema name to
version), `capabilities` (feature flags such as `events.cursor`, `runs.detach`, `idempotency`,
`tests.run`), `ops` (descriptor ids), `limits`, and `modes` summary. Unsupported major versions
return `daemon.protocol_unsupported` (exit 6) without executing the op. Minor versions are
additive; clients must ignore unknown fields, and removed/renamed fields require a major bump.
Protocol v1 clients are accepted for one major release on legacy v1 ops only.

### 4.3 Error object and exit mapping

```json
{
  "schema_version": 1,
  "ok": false,
  "protocol_version": 2,
  "id": "c17-4",
  "run_id": "run-20261220T120000Z-a1b2c3d4",
  "operation": "tests.run",
  "mode": "twin",
  "attempt": 1,
  "errors": [{
    "id": "e1",
    "code": "capability.missing",
    "class": "capability_failure",
    "severity": "error",
    "phase": "preflight",
    "message": "physical-panel requires native fidelity, but the delivered mechanism in this run yields emulated",
    "retryable": false,
    "retry": {"eligible": false, "max_attempts": 0, "backoff": "none",
              "requires": [], "reason": "capability_absent"},
    "remediation": {
      "summary": "Drop the native-fidelity requirement, accept recorded emulated fidelity, or run where a real built-in panel probe delivers native facts.",
      "agent_action": "stop",
      "human_required": false, "requires_sudo": false, "requires_reboot": false,
      "docs_ref": "docs/modes.md#capabilities",
      "steps": [{"id": "modes", "kind": "stage_command", "argv": ["stage", "modes", "--json"]},
                {"id": "plan", "kind": "stage_command", "argv": ["stage", "plan", "--mode", "twin"]}],
      "do_not": ["switch mode silently", "treat emulation as native"]
    },
    "context": {"mode": "twin", "operation": "tests.run"},
    "details": {"required": [{"capability": "physical-panel", "fidelity": "native"}],
                "observed": {"available": true, "fidelity": "emulated", "mechanism": "virtual display matching built-in panel",
                             "observation_source": "display descriptor probe"}}
  }],
  "primary_error_id": "e1",
  "warnings": [],
  "cleanup": {"required": false, "status": "not_required", "verified": true, "steps": [], "residual": {}},
  "partial_state": {"present": false, "safe_to_retry": true, "blocks": [], "summary": "No host state modified.", "recovery": []},
  "evidence": {"bundle_id": null, "redacted": true},
  "error": "physical-panel requires native fidelity, but the delivered mechanism in this run yields emulated",
  "error_code": "error"
}
```

Codes, classes and CLI exit codes are owned by Area 01 §4.3/§4.4; this area never renames them.
Relevant RPC/MCP mappings:

| Canonical Area 01 codes | Exit | Retryable | Meaning |
|---|---|---|---|
| `request.invalid`, `request.unknown_op`, `config.mode_ambiguous`, `config.mode_not_allowed`, `config.run_not_found`, `config.usage_invalid` | 2 | no | malformed/unsupported request or explicit mode/selector missing |
| `daemon.unavailable`, `daemon.restarted`, `daemon.state_stale`, `daemon.busy` | 6 | conditional | socket absent/restarting/state drift; reconcile/recovers per retry eligibility |
| `daemon.protocol_unsupported`, `daemon.event_log_unavailable` | 6 | no | version mismatch / fail-closed event append |
| `daemon.recovery_required` | 6 | conditional | pending failed op needs in-process recovery; details name op and failing boundary; restore write access then retry |
| `daemon.idempotency_conflict` | 2 | no | same key, different payload |
| `policy.peer_denied`, `policy.mode_conflict`, `policy.lease_conflict`, `policy.approval_required`/`denied`/`expired`, `policy.self_approval`, `policy.guard_refused`, `lifecycle.invalid_transition` | 97 | no | ownership/policy/approval/lease/precondition gate; lease conflict carries holder/expiry + wait remediation |
| `capability.missing`, `capability.mode_unavailable`, `capability.sip_posture_mismatch` | 7 | no | capability/mode/SIP prerequisite absent before side effects |
| `session.not_up` | 3 | conditional | stage/session not ready |
| `viewer.capture_broken` | 4 | no | capture broken; reset required |
| `session.tainted`, `viewer.dropped`, `host.sip_posture_changed` | 6 | no | tainted/drifted session; reset/re-plan |
| `timeout.operation`, `timeout.test` | 98 | conditional/declared | timeout |
| `cancel.requested`, `cancel.shutdown` | 9 | no | cancellation; cleanup failure outranks to 70 |
| `cleanup.incomplete`, `cleanup.*` | 70 | no | cleanup/verification failed; work result preserved |
| `daemon.rate_limited` | 6 | yes (honor `retry_after_ms`) | bounded load shedding |
| `events.cursor_expired` | 6 | no (resync) | cursor below retained floor |
| `config.stagefile_invalid`, `config.plan_stale`, `harness.*` | 2 / 5 | no | see Area 01 catalog |
| `harness.internal_error`, `harness.evidence_schema_invalid` | 5 | no | Stage/internal/evidence integrity failure |

`details` carries machine fields (`holder`, `expires_at_unix`, `required`, `available_modes`,
`request_id`, `retry_after_ms`, `run_id`). `remediation` follows Area 01 (`summary`,
`agent_action`, `human_required`, `requires_sudo`, `requires_reboot`, `docs_ref`, `steps[]`,
`do_not[]`); `steps[]` kinds are `command` (read-only), `stage_command`, `human`, `doc`,
`inspect_evidence`, `request_approval` using argv arrays, never shell strings.

### 4.4 Resource model and operation catalog

Resources: `Mode`, `Plan`, `Stage`, `Session`, `Run`, `Artifact`, `Lease`, `Approval`, `Event`.
All carry `schema_version`. Key shapes:

```json
// Mode (modes.list item)
{"mode":"bare","isolation":"dedicated_account","sip":"custom_without_fs","display":"virtual",
 "display_fidelity":"emulated","display_mechanism":"virtual display matching built-in panel",
 "memory_class":"low","capabilities":["gui","app-launch","ax","virtual-display","bare-trim"],
 "capability_results":{"gui":{"status":"available","fidelity":"native","expected_fidelity":null,"mechanism":"dedicated Aqua session","observation_source":"session probe","reason":null}},
 "available":false,"blockers":["policy.consent_missing"],
 "badges":["low-memory","bare-opt-in"],"missing_capabilities":[]}

// Plan (plan.resolve result — Area 03 plan-v1 schema embedded/wrapped)
{"plan_version":1,"plan_hash":"sha256:...","manifest":{"path":"Stagefile.yaml","sha256":"..."},
 "requested":{"modes":["twin"],"profile":"default"},
 "modes":{"allowed":["shadow","twin","bare"],"default":"twin"},
 "tests":[{"name":"settings-flow","run":"tests/settings.sh","requires":["gui","clipboard"]}],
 "capabilities":{"twin":{"supported":true,"missing":[]}},
 "matrix":[...],"refusals":[],"warnings":[]}

// Run
{"schema_version":1,"run_id":"run-20261220T120000Z-a1b2c3d4","stage":"my-app","mode":"twin",
 "test":"settings-flow","owner":"agent-checkout","state":"running",
 "started_at_unix":0,"timeout_ms":300000,"event_seq":412,
 "result":null,"artifacts":[]}
```

| Group | Ops (RPC; CLI mirrors; MCP subset) | Notes |
|---|---|---|
| Discovery | `hello`, `modes.list`, `plan.resolve`, `doctor`, `leases.status`, `stages.list`, `stages.show`, `runs.list`, `runs.show`, `approvals.list`, `evidence.list`, `evidence.show`, `events.list` | read-only, side-effect free, local only |
| Lifecycle | `stages.up`, `stages.down`, `stages.reset` | owner + lease + explicit mode; idempotent by natural state/key; `down --force` is human-only |
| Tests/exec (managed) | `tests.run` | one-shot management: plan → lease → ensure session → setup/tests → evidence → cleanup/down; CLI `stage test` and MCP `stage_test` map here; scripts never call lifecycle |
| Tests/exec (low-level) | `runs.start` (`test` name or `exec`), `runs.wait`, `runs.cancel`, `logs.tail` | requires `ready` stage for runs; `exec` is guarded stage-account job, not MCP v1; owner; detach/cancel supported |
| Capture/input | `shots.capture`, `input.click`, `input.move`, `input.drag`, `input.type`, `input.key`, `input.combo` | require ready/running stage, verified viewer/capability; input is not idempotent |
| Evidence/approvals | `evidence.export`, `approvals.request` | approvals list is read-only for agents |
| Human-only | `approvals.approve`, `approvals.deny`, `leases.acquire --force`, `stages.down --force`, `helper.apply*` | excluded from MCP/RPC agent calls; local interactive TTY confirmation bound to action digest (Area 06/08) |

`plan.resolve` accepts an inline Stagefile or path plus optional `mode`/`stage`; it never mutates.
If a capability is unavailable from observed host facts or requires `fidelity: native` while the
run delivers only emulation, it returns `ok:false` with `capability.missing`, required/observed
fidelity, mechanism, observation source and clear reason (never passes on emulation).
`stages.up` with a different mode than the running session refuses (`policy.mode_conflict`) rather
than reconfiguring silently. Optional `matrix compare` consumes evidence (Area 09), not a
separate hidden state.

### 4.5 Events, cursors and subscriptions

Event schema (`schema_version: 2`) extends the existing durable `StageEvent`:

```json
{"schema_version":2,"seq":412,"ts_unix":1790000000,"event_id":"evt-...",
 "type":"run.phase","category":"run","stage":"my-app","mode":"twin",
 "run_id":"run-20261220T120000Z-a1b2c3d4","run_seq":17,"test":"settings-flow",
 "action":"phase","actor":"agent-checkout","ok":true,"severity":"info",
 "code":null,"error_class":null,"correlation_id":"corr-01",
 "message":"run phase","data":{"phase":"running"}}
```

- `seq` is a strictly monotonic durable cursor. Categories extend the existing set additively:
  `lease`, `stage`, `run`, `approval`, `evidence`, `mode`, `shadow`, `helper`, `system`.
- `events.list {since_seq, category?, stage?, run_id?, limit<=200}` returns
  `{"events":[...],"next_seq":N,"has_more":bool,"retained_from_seq":M}`.
- `events.subscribe {since_seq, filter, wait_ms<=30000}` is a streaming op on its own connection:
  server sends `{"type":"ack","next_seq":M,"retained_from_seq":R}`, then `event` frames and
  `heartbeat` every 15 s; stream ends on `wait_ms` with `{"type":"end","next_seq":N}` and can be
  resumed. If `since_seq < retained_from_seq`, return `events.cursor_expired` with a fresh cursor.
- Delivery is at-least-once; consumers dedupe on `seq`. Slow subscribers get a bounded queue and
  are disconnected with `events.cursor_expired`/`retry_after_ms` instead of blocking producers.
- Mutations write their event before returning (fail closed with `daemon.event_log_unavailable`); event
  retention is owned by Area 9 and exposed as `retained_from_seq`.

### 4.6 Peer auth, identity, idempotency and ownership

- The daemon checks peer uid; `client.name` is advisory metadata, not authorization. Op policy
  classifies each op `read`, `agent_mutate`, `owner_mutate` or `human_only`; MCP serves only the
  first three subsets.
- `idempotency_key` is scoped by `(peer uid, op)` and a canonical hash of params, stored in a
  bounded daemon ledger (default 24 h or max run timeout + 24 h). Replay returns
  `{"replayed":true,...}` and never re-executes a job, input event or screenshot.
- Mutating ops require `owner`. Host lease (`host.lease.json`, legacy `mac.lease.json`
  compatibility) serializes host use; a per-stage lock serializes lifecycle. `policy.lease_conflict`
  includes `holder`, `expires_at_unix`, `retryable: false`, and a `wait` remediation; the caller
  waits explicitly or inspects, never auto-retries. Renewal follows the owning run; releasing
  another owner's lease or stopping a stage with active jobs is refused unless an explicit
  human-approved force is present (local TTY confirmation).

### 4.7 Detach, wait, cancellation and timeout

- `tests.run` is the managed one-shot op (default `wait:true` CLI, `wait:false` MCP/async RPC);
  it validates mode/plan, acquires the lease, ensures a compatible session, runs selected tests,
  writes evidence, and cleans up/down even on failure. `runs.start` is the low-level op requiring
  an existing `ready` stage and takes `wait` (default `true` for CLI, `false` for RPC/MCP),
  `timeout_ms`, `cancel_on_disconnect` (default `false`) and optional `idempotency_key`.
- With `wait:false` these return `{run_id, state, event_seq}` immediately; `runs.wait {run_id,
  timeout_ms}` reattaches and returns the final result or `state:"running"` plus cursor.
  `stage test --detach` / MCP `stage_test` return a run id and never prompt.
- `runs.cancel {run_id, owner, reason}` requests cooperative cancel then kills only checked PIDs
  Stage started (never by name/uid); result reports `cancel.requested`, cancelled work and
  cleanup status; cleanup failure yields `cleanup.incomplete` (exit 70).
- Run timeout is enforced by the daemon/worker, not the client connection. Timeout yields
  `timeout.test` (exit 98 unless cleanup fails) and cancellation exit 9 when cleanup verifies;
  cleanup failure is `cleanup.incomplete` (exit 70) and never reported as a test pass.
- Disconnecting a follower expires neither the run nor the lease. A waiter that reconnects uses
  `runs.wait` or `events.subscribe` from its last `seq`.

### 4.8 MCP mapping

`stage-mcp` implements MCP over stdio with JSON-RPC 2.0: `initialize` (protocol version, server
info, `tools` capability only), `notifications/initialized`, `ping`, `tools/list`,
`tools/call`. No sampling/elicitation; tools never prompt.

- Tool set: `stage_modes`, `stage_plan`, `stage_doctor`, `stage_status`, `stage_up`, `stage_test`,
  `stage_run_wait`, `stage_cancel`, `stage_down`, `stage_shot`, `stage_click`, `stage_type`,
  `stage_key`, `stage_logs`, `stage_events`, `stage_evidence_list`, `stage_evidence_show`,
  `stage_approvals_list`, `stage_approvals_request`. `stage_test` uses `tests.run` managed
  lifecycle (defaults detached via MCP and returns a `run_id`); agents poll/reconnect with
  `stage_runs_show`/`stage_run_wait`. `stage_click`/`stage_type`/`stage_key` require observed
  capability results and fidelity: they use the mode-neutral in-app adapter when the app honors
  it (native click/typing; emulated foreground/real-cursor state where needed), viewer HID in a
  viewer-owned session, and Accessibility actions (emulated for pointer/keyboard/text) otherwise;
  where no non-intrusive mechanism exists the result is `none`, and an opt-in requirement for
  `fidelity: native` when only emulation is available fails with `capability.missing` and a clear
  reason (never system-wide or private per-process event injection; never passes on emulation).
- Input schemas are generated from the same Rust/serde types as RPC and snapshot-tested; every
  tool declares `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`,
  `openWorldHint:false`). `stage_down`/`stage_cancel` are destructive; discovery tools read-only.
- Successful calls return both a short text summary and `structuredContent` matching the Area 01
  result envelope; failures return `isError:true` with the same Area 01 error envelope in
  structured content and a text summary. JSON-RPC protocol errors are reserved for bad JSON,
  unknown method/tool (-32601) and schema-invalid params (-32602).
- `exec`, `apply:true`, `force`, permission setup (`stage permissions`), approval decisions and
  helper/SIP operations are not MCP tools.
  `stage_test` references Stagefile test names; arbitrary scripts are not accepted through MCP
  in v1. Bare runs require an existing valid operator consent recorded through local setup;
  MCP cannot create consent.
- Resource/tool list pagination uses opaque `next_cursor`; tool definitions are deterministic.

### 4.9 Limits

Defaults (configurable, reported in `hello.limits` and `doctor`): 1 MiB max request/event frame;
`limit<=200` per list/event page; 30 s max `wait_ms`/default RPC request timeout; 8 in-flight
requests per client; 4 concurrent subscriptions per daemon, 6 concurrent runs bounded by RAM
budget; max run timeout configurable (default 6 h matching Stagefile max); 20 input ops/s;
bounded idempotency ledger and event ring. Overload returns `daemon.rate_limited` with
`retry_after_ms`; daemon never buffers unbounded output.

## 5. Failure handling and edge cases

| Scenario | Detection | Response / recovery |
|---|---|---|
| Daemon stopped/missing socket | connect error | `daemon.unavailable` (exit 6), conditional/retryable per area 01, remediation start LaunchAgent; no implicit fallback or local state |
| Daemon restarts mid-run | persisted run + worker record; reconcile on startup | unverifiable run becomes `incomplete`/`daemon.restarted`, never pass; emit event; agent runs `doctor`, `status`, then `recover`/`down`/`reset` |
| Follower drops/timeout | stream EOF / `wait_ms` expiry | run continues; resume via cursor; only `cancel_on_disconnect:true` cancels |
| Cursor older than retention | `since_seq < retained_from_seq` | `events.cursor_expired` (exit 6) with current cursor + list snapshot |
| Duplicate request / lost reply | same idempotency key | replay stored result with `replayed:true`; differing params → `daemon.idempotency_conflict` (2) |
| Concurrent agents | active lease/stage lock | `policy.lease_conflict`/`daemon.busy` with holder and wait guidance; no force |
| Mode/capability mismatch | plan/start preflight | `capability.missing`/`capability.tcc_grant_missing`/`config.mode_not_allowed`/`capability.mode_unavailable` before login/apply; details include required/observed fidelity, mechanism, observation source; remediation lists viable options/host facts or "run the permission setup" (`stage permissions`), never passes on emulation |
| Bare selected but SIP not custom | read-only SIP probe in `doctor`/preflight | `capability.sip_posture_mismatch` (7) or `policy.consent_missing` (97), manual remediation only; never invokes SIP changes |
| Tainted session / capture broken | viewer/session health | `session.tainted`/`viewer.capture_broken` (exit 6/4); remediation explicit `stages.reset` |
| Timeout / cancel during cleanup | worker deadline/signal | `timeout.*` (98) / `cancel.*` (9) plus cleanup block; if children/labels/lease remain → `cleanup.incomplete` (70), run not passed |
| Event log write fails | append returns error | mutation refused before side effect (`daemon.event_log_unavailable`, 6) |
| Malformed/oversized NDJSON | parser/frame limit | one `request.invalid` error frame, close connection without partial mutation |
| Approval pending/expired/self-approval | approvals queue check | `policy.approval_required`/`approval_denied`/`approval_expired` (97); MCP never decides |

## 6. Implementation plan

Ground in the current repo: `crates/stage-core/src/rpc.rs` (v1 JSON-lines client, `hello`,
control-plane ops), `crates/stage/src/daemon.rs` (`DAEMON_OPS`, dispatch, `error_code`
refused/error), `events.rs` (append/read `events.jsonl`), `lease.rs`, `registry.rs`,
`approvals.rs`, and `crates/stage/src/main.rs` (`--json`, exit mapping). Refactor into one shared
op layer rather than adding parallel CLI/MCP logic; move daemon dispatch into `crates/staged`.

| Component | Change |
|---|---|
| `crates/stage-core/src/api/` (new) | Pure envelope/resource/error types, remediation steps matching Area 01, op descriptors with policy class/schemas, `ModeInfo`/`Plan`/`Run`/`Artifact`/`Event` v2, cursor/limit structs, JSON Schema generation and snapshot fixtures |
| `crates/stage-core/src/idempotency.rs` (new) | Bounded atomic ledger keyed by `(peer uid, op, canonical params)`, TTL, replay/conflict semantics, file persistence under state/evidence root |
| `crates/stage-core/src/events.rs` | Add `schema_version`, extended categories, cursor page API, retained floor, stream frame types; keep v1 read compatibility |
| `crates/stage-core/src/rpc.rs` | Protocol v2 client: hello negotiation, typed methods for modes/plan/doctor/lifecycle/tests/runs/input/logs/evidence, streaming subscriber parser, error envelope decoding with exit mapping |
| `crates/staged` (new daemon binary) | Split dispatch into `ops` adapters that enforce policy, owner/lease, idempotency, limits and event-before-response; add run manager (managed `tests.run`, detach/wait/cancel/timeout/reconcile), subscriber fan-out with polling fallback, peer-credential check, strict `control.sock` permissions |
| `crates/stage/src/main.rs` | Global `--json` result/error envelope v2 and `--ndjson`; `events --follow`; `logs --follow`; `runs list/show/wait/cancel`; `--detach/--wait`, `--idempotency-key`, `--timeout`; no TTY prompts in machine mode; stable exit-code mapping |
| `crates/stage-mcp/` (new binary, `stage-mcp`) | Stdio MCP JSON-RPC 2.0 server; tool registry generated from shared op descriptors; annotations, schema snapshots, structuredContent, error envelope mapping, pagination; no force/exec/approval-decide tools |
| Config/docs | `[api]` limit overrides; socket path contract `$XDG_RUNTIME_DIR/stage/control.sock`; protocol/op/schema version policy; agent workflow docs and tool descriptions |

Sequencing: define `api/` envelopes + op descriptors and snapshot tests first (Sprint 0/1), wire
existing `hello`, `profiles.*`, `leases.*`, `stages.*`, `approvals.list`, `evidence.list`,
`events.list` through the shared layer while adding `modes.list`, `plan.resolve`, `doctor`
(Sprint 1), then add lifecycle/managed `tests.run`/run/input/log ops, subscriptions, idempotency,
detach and the MCP server (Sprint 2). Onboarding and recovery ops follow in Sprint 3.

## 7. Test and acceptance plan

Linux unit/integration (temp dirs and Unix sockets, no Mac/SSH):

- Golden snapshot tests for every op descriptor, resource schema, error object and MCP input
  schema; schema backward-compatibility check for additive minor changes.
- Real-socket RPC round-trip for every op; error mapping and exit-code table; unknown op/malformed
  JSON/protocol mismatch; peer-uid rejection and socket permission tests.
- Idempotency: duplicate key replay, concurrent duplicates, param-conflict, ledger TTL/restart;
  lease/lock conflict, same-owner renewal, no silent steal.
- Events: replay/subscribe/resume across `seq`, heartbeat, cursor-expired, slow subscriber
  disconnect, daemon restart with persistent log, event-write-failure fail-closed.
- Runs: detach + `runs.wait`, `cancel_on_disconnect` default false, cancel/timeout kill-check,
  cleanup-incomplete reporting, client disconnect/reconnect.
- Rate limits and page bounds; redaction scan (no secrets/paths in output/events/MCP).
- MCP conformance harness: `initialize`, `tools/list`, `tools/call` for every tool, schema
  validation, annotations, `isError` error shape, pagination, no human prompts, default-deny for
  exec/force/approvals.
- End-to-end scripted agent workflow (temp config, fake mode backend where needed):
  discover → plan → managed `tests.run` or up → runs.start → shot/logs → evidence → down, with
  one injected failure recovery (`policy.lease_conflict`, `capability.missing`, timeout +
  `cleanup.incomplete`) and cursor resume; zero prompts, stable JSON envelope, identical results
  across modes except recorded capability fidelity/mechanism and host-fact results.

Exit criteria: all protocol/MCP tests pass on Linux; every op has schema + error + idempotency (if
mutating) coverage; an MCP client can complete the sample workflow without human interaction or
retries outside the documented remediation actions.

## 8. Sprint mapping

| Sprint | Area 7 delivery |
|---|---|
| 0 | Freeze protocol v2, error/event/resource schemas, op policy classes, versioning rules and fixtures; sign off with Areas 1/2/3/9 |
| 1 | Shared `api/` layer, `hello` negotiation, explicit-mode/wired ops: `modes.list`, `plan.resolve`, `doctor`, status/evidence/events/leases/approvals reads; CLI JSON v2 |
| 2 | Full RPC v2 operations, lifecycle/test/exec/shots/input/logs, NDJSON subscriptions, cursor replay, idempotency, owner leases, detach/wait/cancel/timeout, `stage-mcp` tool server, sample agent workflow |
| 3 | Onboarding/init/doctor recovery and approval-request tools; human-only op separation; generic example workflow via MCP |
| 4 | Capability negotiation parity and identical cross-mode contracts/errors; mode-explicit capability tests |
| 5 | Peer-auth hardening, rate limits/backpressure, ledger durability, fault injection (daemon restart, disk full, slow subscriber), redaction and soak gates |
| 6 | MCP conformance suite, `stage-mcp` packaging/signing, protocol migration notes, deprecation policy and final docs |

## 9. Risks, resolved decisions and dependencies

Dependencies: Area 1 (error codes/remediation), Area 2 (mode capability metadata), Area 3
(Stagefile/plan semantics), Area 4 (daemon lifecycle/run/lease architecture), Area 5 (input/capture
ops), Area 6 (human approvals and SIP/protected policy), Area 9 (event/evidence schema and
retention), Area 10 (fault-injection/conformance harness).

Risks: opaque or unstable error shapes would force agents to parse prose; unbounded subscriptions
or logs could exhaust daemon memory; MCP tool descriptions/schemas drifting from RPC; clients
retrying non-idempotent input; detached runs outliving leases; same-uid peers bypassing "human"
gating if human-only ops are not actually separated.

Resolved decisions:
1. MCP transport is stdio-only for v1 (`stage-mcp serve --stdio`); any later HTTP transport is
   a separate opt-in feature.
2. `exec` is not exposed through MCP v1 (Stagefile test names only); guarded RPC `runs.start`
   with `exec` remains for local callers.
3. CLI `test` defaults to foreground managed `tests.run`; RPC/MCP default detached/async and
   return a run id, with `runs.wait`/events resume. Documented in Area 08 CLI contract.
4. Event retention/cursor floor is Area 09 (events 90 days / bounded archives); clients receive
   `events.cursor_expired` with fresh cursor.
5. Human presence for approvals/force/helper ops is local interactive TTY confirmation phrased to
   the action digest (Area 06/08); RPC/MCP cannot approve or force; future GUI adds a local
   equivalent. `restore-trim` is the only no-approval safety op (guard/owner).
6. Protocol v1 RPC is accepted for one major release on legacy v1 ops only; v2 op names are
   canonical and v1 calls are mapped through a compatibility adapter. Daemon/service name is
   `staged` (Unix socket `control.sock`), with legacy `stage daemon` alias for one release.
6. How long protocol v1 RPC compatibility is retained, and whether v2 `op` names alias v1 ops.
