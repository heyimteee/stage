# Area 9 — Evidence bundles, observability, diagnostics, metrics, retention and privacy

Status: planning artifact for the Stage general macOS testing software. This area owns the durable
record of what happened, how to inspect and share it safely, and how it is bounded over time. It
consumes contracts from error taxonomy, mode/capability, Stagefile/lockfile, runtime daemon, driver
and agent API areas; it must not duplicate their policy logic.

## 1. Scope and objectives

Own:

- The **run evidence bundle** written for every run in every mode (Shadow, Twin, Bare), one schema
  and directory layout, with per-test results distinct from the run result and error/cleanup state.
- **Provenance and fingerprinting**: immutable input hashes/lockfile identity, app artifact/code-signing identity,
  Stage build and local self-signed signing identity, TCC grant state, mode/isolation/SIP/capability/display fingerprints.
- **Measurements** (memory, processes, timing) with method/unit/quality metadata so values remain
  comparable and "not measured" is never confused with zero/pass.
- **Atomic, immutable, integrity-checked writes**; artifact capture policy; failure evidence when
  tests, cleanup or the daemon fail.
- **NDJSON event streams** with correlation IDs, daemon health/logs and local-only metrics.
- **Doctor diagnostics bundles**, query APIs for CLI/agents/RPC (and therefore the deferred GUI).
- **Retention, prune, pin, export/import**, and **redaction/secret scrubbing** with a zero-personal-
  identifier guarantee for anything labelled exportable/shareable.

Outcomes:

1. Any run can be explained from its bundle without the original shell or live Mac.
2. A consumer can deterministically distinguish test outcome, infrastructure failure, refusal,
   timeout, skipped/not-run work, and cleanup failure.
3. Evidence is immutable after finalization, verifiable offline, safe to retain indefinitely by
   default, and safe to export/share with one flag.
4. All operations are observable through stable JSON/NDJSON contracts and work when the daemon is
   down or a run crashed.

## 2. Non-goals and deferred items

- GUI screens for evidence browsing, live timeline and doctor views. Only define the data/RPC
  contracts the GUI will call.
- External telemetry, crash reporting, remote metrics/OTLP/Prometheus network endpoints. Metrics and
  logs are local-only; no outbound network is added.
- Video encoding/transcoding. Capture accepts adapter-produced files (mp4/frames) as optional
  artifacts; Stage does not encode.
- Full cryptographic signing/PKI of evidence. Integrity manifests detect corruption/mutation;
  authenticity is host-local trust plus the imported-evidence trust boundary. Signing is a future
  extension slot (`integrity.signature = null`).
- Database indexing. Bundles and JSONL are the source of truth; any index/cache is derived and
  disposable.

## 3. Normative requirements

- **MUST** write one v2 bundle per accepted run in every mode with identical schemas and fields;
  only fingerprint values and recorded capability availability/fidelity/mechanism/observation
  source/host-fact results differ by run.
- **MUST** finalize a bundle atomically; a reader never sees a partially written `verdict.json`.
- **MUST** make finalized bundles immutable: no post-seal writes; changes are new events/records.
- **MUST** record the work `result` from explicit test results (Area 1/2 semantics) separately from
  errors, cleanup and partial state; zero selected tests is an error, never `pass`.
- **MUST** record `not_measured` with a reason code instead of a numeric value, and never count it
  as passed.
- **MUST** record cleanup failures as first-class `cleanup_failure` errors (exit 70) and
  daemon/transport failures as evidence; preserve the work result, set `cleanup`/`partial_state`,
  write a durable `needs_cleanup` marker, and never describe the run as clean/certifiable until
  cleanup is verified.
- **MUST** scrub home paths, account names, host/SSH identifiers, emails, private addresses, tokens
  and password/secret/token key-value pairs from logs, events, metrics, doctor bundles and exports.
- **MUST** exclude screenshots/video from exports and doctor bundles by default (visual capture may
  contain unrelated content), and require an explicit `--include-visual` acknowledgement.
- **MUST** keep legacy v1 evidence readable; never rewrite or delete legacy bundles during listing,
  reading or compatibility work.
- **MUST NOT** store raw Stage account passwords, `secret_file` contents, consent prose, or raw
  environment secret values in evidence, events, logs or metrics.
- **SHOULD** redact at write time for text logs/events and re-run the redactor on export/import as
  defence in depth.
- **SHOULD** bound every unbounded field (log tails, stdout, artifact size/count, event history) with
  explicit truncation markers.

## 4. Contracts and data models

### 4.1 Evidence root layout and compatibility namespace

```
<evidence_root>/
  runs/
    shadow/<run_id>/               # finalized v2 bundles, one directory per mode
    twin/<run_id>/
    bare/<run_id>/
    matrix/<matrix_id>.json        # optional cross-mode MatrixVerdict (Area 2)
  staging/<run_id>/                # in-progress assembly; never listed as completed
  composites/<composite_id>.json   # Twin+Shadow composite verdicts (v2)
  exports/<export_id>/             # optional staged export artifacts
  pins.json                        # pins (mutable control data, not inside bundles)
  pending-cleanup/<run_id>.json    # durable cleanup-failure markers
  events-state.json                # rotation/seq/retained-floor checkpoint
  events.jsonl                     # v1 path retained; v2 lines are additive-compatible
  legacy (read-only): runs/<stamp>-<name>/, shadow/<stamp>-<name>/, composite-*.json, joblog/
  legacy controls: mac.lease.json (imported into host.lease.json), stages.json, approvals.json
```

Rationale: v2 uses `runs/<mode>/<run_id>/` so old Stage binaries — which scan direct children of
`runs/` for `verdict.json` and would misclassify a Bare or Shadow v2 bundle as Twin — see a mode
directory with no direct verdict and skip it. New readers merge legacy (`runs/<stamp>-<name>/`,
`shadow/`) and v2, labelling each summary `schema: "v1"|"v2"`. Legacy directories are detected by
the absence of a mode subdirectory.

`run_id` follows Area 1: `run-<UTC yyyymmddThhmmssZ>-<8 lowercase hex>`, max 64 chars; slug/name is
stored in `run.json` (not a personal identifier). Directory name equals `run_id`. Area 2 consumes
this canonical `runs/<mode>/<run_id>/` layout; `<stamp>-<name>` is legacy v1 only.

### 4.2 Bundle contents

| Path | Required | Content |
|---|---|---|
| `run.json` | yes | Identity, state, mode, timestamps, selection, correlation/group IDs, file refs, schema versions. |
| `verdict.json` | on finalize | Work `result`, `errors`/`warnings`, per-test results, checks, `cleanup`, `partial_state`, degraded list, legacy-compat fields. |
| `provenance.json` | yes | Stage build, lockfile/manifest/profile hashes, app commit/bundle/executable hashes, fixtures, inputs. |
| `fingerprint.json` | yes | Mode, isolation, SIP start/end posture, capabilities, display, OS/host key. |
| `measurements.json` | optional | Normalized measurements with method/unit/quality metadata. |
| `events.ndjson` | yes | Per-run event stream (`run_seq` monotonic). |
| `logs/` | optional | `run.log`, `tests/<test_id>.stdout.log`, `tests/<test_id>.stderr.log`, command transcripts; tail-bounded. |
| `artifacts/manifest.json` + files | optional | Declared outputs/reports with id, path, media type, bytes, sha256, privacy class, redaction, truncation. |
| `screenshots/`, `video/` | optional | Visual artifacts, privacy class `sensitive-visual`; never exported by default. |
| `capture.json` | yes when outside test path | Artifact-capture policy decisions, skipped captures and capture failures. |
| `cleanup.json` | yes on finalize | Per-action cleanup results (session, processes, lease, labels, temp secrets) and failures. |
| `diagnostics/` | on failure | Daemon health/log tail, disk state, recovery notes, doctor slice when captured. |
| `integrity.json` | yes on seal | SHA-256 manifest of every bundle file except itself. |

All JSON files carry top-level `schema_version: 2` and a `kind` discriminator. Schema changes are
additive within major version; readers ignore unknown fields and reject unsupported major versions
with code `harness.evidence_schema_invalid`.

### 4.3 `run.json`, `verdict.json`, per-test results and run result

Minimal `run.json`:

```json
{
  "schema_version": 2, "kind": "run",
  "run_id": "run-20261220T153000Z-a1b2c3d4",
  "name": "settings-flow", "state": "completed", "mode": "twin", "stage": "example-app",
  "created_at": "2026-12-20T15:30:00Z", "started_at": "2026-12-20T15:30:01Z",
  "ended_at": "2026-12-20T15:31:02Z", "duration_ms": 61000,
  "correlation_id": "corr-01", "request_id": "req-…",
  "parent_run_id": null, "attempt": 1, "attempt_of": null,
  "selection": {"all": false, "tests": ["settings-flow"], "plan_hash": "<hash>",
                "lockfile_sha256": "<hex>"},
  "files": {"verdict": "verdict.json", "provenance": "provenance.json",
            "fingerprint": "fingerprint.json", "measurements": "measurements.json",
            "events": "events.ndjson", "artifacts": "artifacts/manifest.json",
            "capture": "capture.json", "cleanup": "cleanup.json", "integrity": "integrity.json"}
}
```

`verdict.json` core (fields aligned with Area 1 error envelope and Area 2 v2 evidence shape):

```json
{
  "schema_version": 2, "kind": "run_verdict", "run_id": "run-20261220T153000Z-a1b2c3d4",
  "mode": "twin", "test": "settings-flow",
  "app": {"commit": "<sha>", "binary_sha256": "<sha256>"},
  "result": "fail",
  "errors": [{
    "id": "e1", "code": "test.assertion_failed", "class": "product_failure",
    "severity": "error", "phase": "execute", "ts_unix_ms": 1797761702000,
    "message": "settings flow mismatch", "retryable": false,
    "retry": {"eligible": false, "max_attempts": 0, "backoff": "none", "reason": "assertion"},
    "remediation": {"summary": "inspect screenshot and test log", "agent_action": "inspect_evidence",
                    "human_required": false, "steps": [], "do_not": []},
    "context": {"test": "settings-flow", "attempt": 1}, "details": {}
  }],
  "warnings": [],
  "summary": {"total": 2, "passed": 1, "failed": 1, "errored": 0,
              "timed_out": 0, "skipped": 0, "not_run": 0, "interrupted": 0},
  "tests": [{
    "test_id": "settings-flow", "name": "settings-flow", "adapter": "shell",
    "status": "fail", "exit_code": 1, "signal": null,
    "started_at": "…Z", "ended_at": "…Z", "duration_ms": 41200,
    "requirements": ["gui", "clipboard"],
    "capability_results": [{"id": "gui", "status": "available", "fidelity": "native",
                            "expected_fidelity": null, "mechanism": "Aqua GUI session",
                            "observation_source": "host_probe", "reason": null}],
    "attempts": [{"attempt": 1, "status": "fail", "exit_code": 1,
                  "artifact_ids": ["a-001"], "errors": ["e1"]}],
    "flake": false, "passed_after_retry": false,
    "measurement_ids": ["m-001"], "artifact_ids": ["a-002"],
    "log_refs": ["logs/tests/settings-flow.stdout.log"],
    "skipped_reason": null
  }],
  "checks": [
    {"id": "console_watchdog", "name": "console_watchdog", "status": "pass",
     "passed": true, "detail": "…"},
    {"id": "isolation_invariants", "status": "pass", "passed": true},
    {"id": "cleanup", "status": "pass", "passed": true},
    {"id": "bundle_integrity", "status": "pass", "passed": true}
  ],
  "cleanup": {"required": true, "status": "clean", "verified": true,
              "steps": [], "residual": {}},
  "partial_state": {"present": false, "safe_to_retry": true, "blocks": [], "recovery": []},
  "degraded": [],
  "mode_metadata": {"schema_version": 1, "mode": "twin", "…": "Area 2 §4.3 fields"},
  "rc": 1, "console_verdict": "clean", "overall": null
}
```

Test status enum: `pass`, `fail`, `error`, `timeout`, `skipped`, `not_run`, `interrupted`. Only a
test that actually executed and met its assertions is `pass`; `skipped` is permitted only for a
declared dependency skip allowed by the Stagefile policy (recorded with
`skipped_reason`, e.g. `dependency_failed`, `test.setup_failed`); host-fact capability or
native-fidelity refusals are `not_run`; `not_run` occurs
after an earlier infrastructure abort. Attempts are recorded individually; a pass after an earlier
failure sets `flake: true`/`passed_after_retry: true` while the final test status uses the last
attempt (Area 3).

Run `result` derivation is deterministic in `stage-core` and aligned with Area 1's failure classes
and Area 2's `ModeVerdict` adapter:

| Run `result` | Conditions | Exit / cleanup semantics |
|---|---|---|
| `pass` | At least one test selected; every selected test `pass` or policy-allowed `skipped`; required invariant checks pass; bundle integrity sealed. `clean` (result pass AND no errors AND cleanup verified) is required for certification. | 0; any cleanup error still yields exit 70 with work result preserved. |
| `fail` | Any test `fail`; product assertion failure. Invariant/protected-service breach is a `harness_failure` error (`error`/`incomplete` primary) and blocks clean pass. | 1 (`product_failure`); timeout keeps 98. |
| `error` | Stage infrastructure/harness could not execute or complete the run (daemon/transport/probe/harness failure, lockfile/app/SIP changed mid-run). Tests are `not_run` where not executed. | Area 1 class exit (5/6/7/98). |
| `not_run` | Preflight capability/policy/user refusal after a run was requested (including `capability.missing`, mode unavailable, disabled Shadow/Bare, lease conflict before mutation); no test ran. | Area 1 class exit (2/7/97); mapped to `unavailable` where Area 2 calls for it. |
| `timeout` | Run-level deadline exceeded; test-level timeout is a test `timeout` with run `fail`/98. | 98 |
| `cancelled` | Explicit cancel/shutdown/superseding request. | 9 if cleanup clean, else 70 |
| `incomplete` | Run was interrupted/crashed and recovered from staging, or mandatory evidence sections could not be sealed. Preserved data remains readable; never treated as pass. | non-zero; mapped by Area 1. |

Cleanliness/error aggregation follows Area 1: `cleanup_failure` is a first-class error (exit 70)
that preserves the work `result`; `partial_state` records residual state; error order/precedence and
exit codes come from the Area 1 `errors[]` aggregation rule (cleanup outranks other errors for exit).
`degraded[]`/`warnings[]` record non-fatal issues (optional artifact truncated, diagnostics slice
unavailable) and never change exit or verdict; required artifact capture failure is an error.
Top-level `rc`/`console_verdict` remain for v1 summary readers; `overall` is reserved for
composites. Envelopes reference this bundle via `evidence.bundle_id = run_id`.

### 4.4 Provenance, hashes and lockfile

`provenance.json` records:

- Stage: `stage_version`, `stage_source_commit`, `stage_binary_sha256`, `protocol_version`,
  `daemon_version`.
- Inputs: `lockfile.lockfile_version`, `lockfile.sha256`, `manifest_sha256`, `plan_hash` (Area 3),
  selected test canonical hashes, fixture ids + content hashes, Stagefile/profile tuple. The
  lockfile is Area 3's integrity pin (manifest/file hashes + `plan_hash`), not the resolved plan;
  provenance records its hash and may embed the canonical normalized plan snapshot (`plan.resolved`,
  ≤64 KiB) for offline verification. Re-hash the lockfile/manifest at end; mismatch yields
  `harness.evidence_input_changed` (class `harness_failure`, exit 5). Secret references are
  recorded by name/hash only, never values (Area 3).
- App: `bundle_id`, `CFBundleVersion`/short version, `executable_sha256`, optional
  `bundle_tree_sha256`, `source_commit` and `source_dirty` (honest, not a secret). Hash before and
  after run; mismatch yields `harness.app_changed_mid_run` (`error`).
- Profile: existing deterministic 32-char `profile_hash` (FNV-1a 128-bit) plus
  `profile_canonical_sha256` for collision resistance; keep the legacy hash algorithm unchanged so
  existing profiles/registry records remain comparable.
- Invocation: redacted command name, argument **hash** (not raw args), env variable **names** only
  (never values), correlation IDs.

Use SHA-256 for all file/artifact/integrity hashes (`sha256:<hex>` or plain lowercase hex with an
`algorithm` field); do not use the legacy FNV hash for integrity. Hashes of redacted export content
are computed on the exported bytes and are not comparable to local hashes; mark `redacted: true`
rather than publishing hashes of secret-bearing originals.

### 4.5 Mode, SIP, isolation, capability and display fingerprints

`fingerprint.json` embeds the Area 2 §4.3 `mode_metadata` document unchanged as `mode_metadata`
(so `$STAGE_WORKSPACE/meta/environment.json`, `stage plan --mode M` and evidence all share one
shape) plus Stage provenance extensions:

```json
{
  "schema_version": 2, "mode_contract_version": 1,
  "mode_metadata": {
    "schema_version": 1, "mode": "bare",
    "isolation": {"level": "dedicated_account", "dedicated_account": true,
                  "separate_session": true},
    "sip": {"posture": "custom_without_fs", "required": "csrutil enable --without fs", "observed": true, "parser_version": 1},
    "memory": {"class": "low", "target_active_mb": 550, "estimated_active_mb": null, "at_rest_mb": 0},
    "display": {"width_pt": 1800, "height_pt": 1169, "backing_scale": 2, "refresh_hz": 120,
                "fidelity": "emulated", "mechanism": "virtual display matching built-in panel",
                "observation_source": "display descriptor probe",
                "physical": false, "safe_area_top_pt": 38, "notch": true},
    "capabilities": {
      "gui": {"status": "available", "fidelity": "native", "expected_fidelity": null,
              "mechanism": "dedicated Aqua session", "observation_source": "session probe",
              "reason": null},
      "physical-panel": {"status": "available", "fidelity": "emulated", "expected_fidelity": null,
                         "mechanism": "virtual display matching built-in panel geometry, scale, 120 Hz and notch safe area",
                         "observation_source": "display descriptor probe", "reason": null}
    },
    "environment": {"workspace": "<STAGE_WORKSPACE>", "artifacts": "<STAGE_ARTIFACTS>",
                    "locale": "en_US.UTF-8"},
    "warnings": []
  },
  "extensions": {
    "sip_observed": {
      "start": {"posture": "custom_without_fs", "filesystem_protections_disabled": true,
                "authenticated_root": "enabled", "raw_status_sha256": "<hex>"},
      "end": {"posture": "custom_without_fs", "filesystem_protections_disabled": true,
              "authenticated_root": "enabled", "raw_status_sha256": "<hex>"},
      "changed_mid_run": false,
      "bare_opt_in_acknowledged": true,
      "profile_canonical_sha256": "<hex>", "login_safe_profile_hash": "<hex>",
      "protected_label_set_version": 1
    },
    "os": {"name": "macOS", "version": "…", "build": "…", "arch": "arm64"},
    "display_identity": {"kind": "virtual", "is_builtin": false,
                         "visible_frame": {"x": 0, "y": 0, "w": 1800, "h": 1169}},
    "host_key": "<opaque local installation id>"
  }
}
```

Every capability result records `{status, fidelity, expected_fidelity, mechanism, observation_source,
reason}`; when the mechanism varies within a run (e.g. in-app dispatch vs AX fallback), driver
events record per-operation fidelity, mechanism and observation source. `mode_metadata` is
authoritative for behavior parity and contains no personal identifiers or secrets (Area 2). Never
record raw `csrutil` output if it can vary with host config; record
normalized fields and a hash. `host_key` is a random locally generated installation identifier
stored outside evidence, not a hostname, serial, MAC address or account name. Shadow records
`kind: "shadow"` and badge metadata through the existing ShadowVerdict adapter; v2 consent is
recorded as `consent_present: true`, `consent_chars_bucket: ">=4"`, `consent_sha256` (salted with
`run_id`) — never raw consent prose. V2 composite validation accepts this metadata; legacy v1
bundles keep their existing raw field.

### 4.6 Measurements

`measurements.json` entries:

```json
{
  "schema_version": 2, "measurements": [{
    "measurement_id": "m-001", "name": "stage.footprint_mb", "value": 1811.0,
    "unit": "MB", "aggregation": "peak", "quality": "measured",
    "probe": "stage.proc.footprint", "probe_version": 1,
    "method": "footprint --noCategories over stage uid processes",
    "sample_count": 3, "sampling_interval_ms": 5000,
    "window": {"started_at": "…Z", "ended_at": "…Z"},
    "scope": {"test_id": "settings-flow", "process_scope": "stage-uid"},
    "source": "mac", "clock": "monotonic",
    "uncertainty": {"kind": "none"}, "metadata": {"host_load": "unknown"}
  }]
}
```

Rules: `quality` ∈ `measured|estimated|not_measured`; `not_measured` has `value: null` and
`not_measured_reason` (e.g. `run_shorter_than_window`, `capability.missing`, `probe_failed`).
Units are explicit (`MB`, `ms`, `count`, `percent`, `Hz`). Memory records aggregation (peak/rss
sum/footprint), sampling window and process scope; timing records durations from a monotonic clock
plus wall timestamps, sample count and aggregation; process measurements record count/sampling
method. Thresholds/rules are separate records referencing `measurement_id` so raw values are never
rewritten into pass/fail. Labels/metadata do not contain personal identifiers; exported measurements
keep method metadata but omit host paths.

### 4.7 Atomic writes, immutability and integrity

- While running, assemble under `staging/<run_id>/`; each JSON write is temp file in the same
  directory + fsync + atomic rename. Append-only files (`events.ndjson`, logs) are line-flushed and
  never rewritten.
- Finalize: flush/fsync files, write `verdict.json`, `cleanup.json`, then compute and write
  `integrity.json` (sorted paths, byte sizes, SHA-256; excludes itself and temp files), fsync the
  directory, then atomically rename `staging/<run_id>` → `runs/<mode>/<run_id>`. A published bundle
  is sealed (read-only files where supported; writer API refuses mutation).
- Integrity verification rejects: missing/extra files, path traversal/symlinks, hash/size mismatch,
  unsupported schema major, duplicate IDs. `integrity.json` has `signature: null` extension slot.
  A truncated/unsealed verdict is never listed as valid (Area 10).
- `run.json` state progression: `open` → (`not_run` | `running` | `finalizing`) → `completed` /
  `error` / `incomplete`; phase checkpoints are atomic updates in staging only.
- Recovery on daemon/CLI start scans `staging/`: entries with live owner heartbeat are left; stale
  entries (no live PID/heartbeat beyond grace, default 10 min) are recovered into
  `runs/<mode>/<run_id>/` with `result: incomplete`, `partial_state.present: true`, a `recovery`
  block (reason, recovered_at, last known phase), and preserved logs/artifacts, or surfaced as
  suppressed if unreadable. Recovery never deletes evidence; clients see
  `daemon.state_stale`/`cleanup.incomplete` details where applicable (Area 10 F1).

### 4.8 Artifact capture policy

Stagefile test/run policy (Area 3) supports `on_failure` and `on_success` selectors; artifact kinds
are declared outputs, `logs`, `screenshot`, `screen-recording` (optional capability), and
`diagnostics`. Artifact globs are project-relative under `$STAGE_WORKSPACE` (no traversal/symlink
escape) and are collected after each attempt and linked in that attempt. Resolution order on
finalize:

1. Capture declared artifacts (`on_success`/`on_failure`, explicit paths/globs) under
   `artifacts/`, enforcing per-file and per-bundle byte/count caps; budget overflow emits
   `evidence.artifact_budget_exceeded` warning(s) with truncation markers (Area 3).
2. On failure/timeout, additionally attempt a screenshot and stdout/stderr tails even when declared
   artifacts failed, respecting capability (mode display drivers) and privacy class.
3. Write `capture.json` with each rule decision: `captured`, `skipped` (`not_requested`,
   `capability.missing`, `size_limit`, `not_found`), or `failed` (`capture_unavailable`,
   `capability.tcc_grant_missing`, `host.io_error`, remediation). A missing screenshot is recorded
   honestly, never synthesized. A required artifact missing fails the attempt (Area 3).
4. Defaults: logs tail 2 MiB per stream (head+tail markers), single artifact 32 MiB, bundle
   artifacts 256 MiB; video disabled by default and bounded when enabled. Caps are configurable;
   policy declares whether a required artifact capture failure is an error or degrades it.

Artifacts are assigned `artifact_id`, written atomically and recorded with final SHA-256. Visual
artifacts are tagged `privacy_class: "sensitive-visual"`, and Shadow capture must prefer minimal
proof crops/diagnostic screenshots rather than full-console recordings.

### 4.9 NDJSON event stream and correlation IDs

Global stream remains `<evidence_root>/events.jsonl`, extended additively to the Area 7 v2 schema
(v1 lines are readable as a prefix):

```json
{"schema_version":2,"seq":412,"ts_unix":1797780602,"ts":"2026-12-20T15:30:02Z",
 "event_id":"evt-…","type":"test.finished","category":"run","stage":"example-app",
 "mode":"twin","run_id":"run-20261220T153000Z-a1b2c3d4","run_seq":17,
 "test":"settings-flow","action":"finish","actor":null,"ok":true,"severity":"info",
 "code":null,"error_class":null,"correlation_id":"corr-01","request_id":"req-…",
 "message":"test finished","duration_ms":41200,"data":{"status":"pass","exit_code":0},
 "detail":{"status":"pass","exit_code":0}}
```

Categories are exactly the Area 7 additive set: `lease`, `stage`, `run`, `approval`, `evidence`,
`mode`, `shadow`, `helper`, `system`. Test/cleanup events use category `run` with types
`run.started`, `run.phase`, `test.started`, `test.finished`, `artifact.captured`,
`run.cleanup_failed`, `run.finalized`; daemon/doctor/metrics use `system`; prune/export/import/
verification use `evidence`. `data` is canonical; `detail` mirrors it for legacy v1 readers and is
omitted when identical aliasing is provided by the reader. Keep v1 fields `seq`, `ts_unix`,
`category`, `stage`, `action`, `actor`, `ok`; readers ignore added fields.

Every run writes `events.ndjson` with `run_seq` starting at 1; control-plane events mirror key
lifecycle transitions into the global stream with `run_id`/`run_seq`; if mirroring fails, append
`run.event_mirror_failed` to the run stream and increment `stage_event_append_errors_total` — never
fail the run for a mirror write. Mutation events are written before returning where the operation
contract requires it (Area 7); `daemon.event_log_unavailable` fails closed for control mutations.

Correlation IDs: `run_id` per invocation (`run-<UTC yyyymmddThhmmssZ>-<8hex>` per Area 1, exported
as `STAGE_RUN_ID`); `correlation_id` optional caller opaque token (`[A-Za-z0-9._-]{1,64}`), echoed
in responses/events and exported as `STAGE_CORRELATION_ID`; `request_id` per CLI/RPC call;
`parent_run_id`/`attempt_of` for matrix and retry runs; child jobs receive `STAGE_RUN_ID`,
`STAGE_TEST_NAME`, `STAGE_CORRELATION_ID` (never secret values). Global append is serialized with an
exclusive lock file and a monotonic sequence floor from `events-state.json`; a torn trailing line on
crash is preserved in `events.corrupt-<ts>` with an `events.recovered` marker, never silently
dropped. Rotation by size (default 50 MiB active + 5 archives, 90-day retention) keeps `seq`
strictly monotonic across archives; archives record their seq range and the reader exposes
`retained_from_seq` (Area 7 `events.list`/`events.subscribe`; a cursor below the floor returns
`events.cursor_expired` with a fresh cursor). Delivery is at-least-once; consumers dedupe on `seq`;
subscriber frames are `ack`, `event`, `heartbeat`, `end`. `stage events --follow` uses the daemon's
`events.subscribe`; no daemon → tail files and report `daemon.unavailable` warning.

### 4.10 Daemon health, logs and local metrics

- RPC: `daemon.health`, `daemon.metrics`, `events.subscribe`; CLI: `stage status --json`
  (includes daemon health; `stage doctor --json` for full checks),
  `stage logs [--component daemon|run] [--run ID] [--test ID] [--follow] [--format ndjson]`,
  `stage metrics [--json]`.
- Health snapshot (also written atomically to runtime state every 5 s, never evidence):
  `{schema_version, status: ok|degraded|unhealthy, build, protocol_version, pid, started_at,
  uptime_s, stage, socket_ok, viewer: {wanted, connected, connected_since, reconnects,
  capture_ok, last_error}, last_event_seq, checks: [{id, status: pass|warn|fail|not_checked,
  code, message, remediation}], stale_after_ms}`. Health answers locally without network; degraded
  when viewer is wanted but disconnected, event writes fail, or health data is stale.
- Daemon logs: structured NDJSON `<state_root>/stage/logs/daemon.ndjson` (10 MiB × 5
  rotation), fields timestamp/level/component/event/run_id/correlation_id/code/message, redacted at
  write; stderr remains a human fallback under launchd. Run-linked daemon log tails are copied into
  failed-run `diagnostics/` when available.
- Metrics snapshot: local-only counters and histograms with low-cardinality labels only (`kind`,
  `mode`, `result`, `error_class`, no run/test IDs or paths): runs/tests by result, duration
  histograms, capture/cleanup failure counts, daemon reconnects, event append errors, evidence
  bytes/counts, prune/export counts, disk free. No network listener; reset on restart with
  `started_at`/`restart_count` exposed.

### 4.11 Doctor diagnostics bundle

`stage doctor [--offline | --online | --deep] [--mode M] [--bundle OUT] [--json]` diagnostics
checks are read-only: they never start a stage, change SIP, mutate labels, or repair anything.
`--fix` (Area 8 CLI) may apply only safe user-scope repairs through explicit confirmed operations,
never SIP/session/account/helper mutation. `doctor.json` (schema_version 2, kind `doctor`) is a
result envelope with `checks[]`: `{id, category, status: pass|warn|fail|not_run|not_checked, code,
message, remediation, retryable, duration_ms, evidence_ref}` covering: config validity and redacted
summary; daemon socket/health/log tail; lease state; stage registry/budget/approvals; evidence
inventory, permissions, free space, stale staging/partial bundles, orphaned cleanup markers; events
parse health/seq continuity/retention floor; lockfile/provenance consistency; mode contract and
capability probes; Bare SIP posture + protected login-quorum profile validation; restore-guard
state; display probe; Stage local self-signed identity presence/validity and TCC grant state;
helper/install version/signature; recent failed-run summaries.
`--offline` performs local checks only and marks Mac checks `not_checked`; `--deep` runs the deeper
integrity/read-only checks (Area 10). `--bundle OUT` writes a deterministic, redacted
`.stage-diag.tar.gz` (staged + atomic rename) containing `doctor.json`, `manifest.json` (hashes) and
`redaction.json`; it excludes visual artifacts, raw logs beyond bounded redacted tails, and any
secret/personal identifier. Exit mapping follows Area 01/08: a failing check exits with the
highest-precedence check error class (e.g. 2 config, 6 daemon/lease, 7 capability/SIP, 97
security/policy), doctor's own harness failure exits 5; warnings never change exit; usage exits 2.
Threshold: `--fix` is owned by Area 08 and only attempts verified user-scope repairs.

### 4.12 CLI, RPC and agent query API

| Operation | CLI | RPC / MCP | Notes |
|---|---|---|---|
| List runs | `stage evidence list [--kind run\|twin\|shadow\|bare\|composite\|all] [--mode M] [--result V] [--since T] [--limit N] [--cursor C] [--json]` | `runs.list` (legacy alias `evidence.list`) | Newest-first stable order; legacy aliases map mode; summaries include id/mode/result/schema/counts/timestamps (local paths only in local/local-debug form; Area 1 redaction applies to envelopes). |
| Show | `stage evidence show <id\|latest> [--section summary\|verdict\|tests\|measurements\|events\|artifacts\|cleanup\|all] [--json]` | `runs.show` (legacy alias `evidence.show`) | `latest` resolves deterministically by stamp+id (Area 8); sections use bundle-relative seed refs. |
| Verify | `stage evidence verify <id> [--json]` | `evidence.verify` | Schema + integrity + path safety + required sections; non-zero on failure with codes. |
| Artifacts | `stage evidence artifacts <id> [--verify]` | `evidence.artifacts` | Lists manifest; `--verify` rehashes files. |
| Measurements | `stage evidence measurements <id> [--test T]` | `evidence.measurements` | Returns measurement records/quality. |
| Events | `stage events [--since SEQ] [--run ID] [--category C] [--follow] [--format json\|ndjson]` | `events.list`, `events.subscribe` | Area 7 contract: list returns `{events,next_seq,has_more,retained_from_seq}`; subscribe emits `ack/event/heartbeat/end`, resumable, `events.cursor_expired` below floor. |
| Health/metrics | `stage status --json`, `stage metrics --json` | `daemon.health`, `daemon.metrics` | Local only. |
| Doctor | `stage doctor [--offline\|--online\|--deep] [--mode M] [--bundle OUT] [--fix] [--json]` | `doctor` (alias `doctor.run`), `doctor.bundle` | Checks read-only; `--fix` safe user-scope repairs by Area 8. |
| Pin | `stage evidence pin <id> --reason R [--until DATE]` / `unpin` | local operator mutation | Control metadata in `pins.json` outside bundle; not in MCP subset by default. |
| Prune | `stage evidence prune [--kind K] [--keep N] [--older-than D] [--max-bytes B] [--dry-run] [--json]` | local operator mutation | Destructive; not in MCP subset; if exposed over RPC requires explicit dry-run/confirm and local peer policy. |
| Export/import | `stage evidence export <id> --out FILE [--format json\|bundle] [--include-logs] [--include-artifacts] [--include-visual] [--include-events N]`; `stage evidence import FILE [--target DIR]` | `evidence.export`; import local operator mutation | Legacy `--format json` preserves schema_version 1; `bundle` emits schema_version 2; import not in MCP default subset. |

Pagination cursors are opaque tokens encoding `(stamp, id)`; responses include
`schema_version: 2`, `next_cursor`, `has_more` (events uses Area 7 `next_seq`/`retained_from_seq`).
Read operations never mutate evidence. Errors use the Area 01 error envelope/catalog with `errors[]`,
`primary_error_id`, `code`, `class`, `message`, `remediation`, `retry`, `evidence.bundle_id`;
unsupported schema (`harness.evidence_schema_invalid`) or tampered bundle
(`harness.evidence_integrity_failed`) is an error, not a partial success. MCP tools map to the
Area 07 op registry subset with the same schemas (Area 07 owns transport/auth/envelope).

### 4.13 Redaction, privacy and secret scrubbing

Refactor the existing R23 redactor into `stage_core::redact` with a versioned rule set and use it at
three points: capture/write (structured fields, logs, events, health, metrics messages), export
(always), and import/doctor (revalidation). Rules:

- Home paths of all accounts involved (console, stage, fixture) → `<HOME>`; `/Users/<name>`,
  bare account names and console user → `<USER>` (case-insensitive, word-bounded).
- Host/display identifiers, hostname, private/tailnet IPs and email addresses → `<STAGE_HOST>`;
  temp paths → `<TMP>`; external session/chat/window identifiers → `<ID>`. These fields are not
  collected in the first place where possible.
- Secret patterns (Area 1): `Authorization: Bearer …`, bearer tokens, `sk-`/API-key-like values,
  password/passwd/secret/token/credential/cookie/auth key-value lines and JSON fields, plus exact
  known local secret values (Stage account password read transiently, config secret-file contents,
  resolved Stagefile secrets by value and pattern) replaced by `<REDACTED>`.
- `redaction.json` / manifest reports `{rules_version, applied_at, counts_by_rule}` without secret
  values. Shared logs/events/envelopes/doctor/exports are redacted on write or before emission;
  known secrets are never persisted. Per Area 1, raw upstream/test output is only allowed in a
  restricted local artifact (mode 0600, `privacy_class: "local-restricted"`, excluded from exports
  and doctor) and never enters envelopes/events; raw passwords/consent/secrets are never persisted
  even there.
  Binary/visual artifacts cannot be content-scanned, so they are `sensitive-visual` and excluded
  from shareable artifacts by default with an explicit acknowledgement required to include them.
- Directory permissions: evidence root and bundles default 0700 dirs / 0600 files (no group/world
  read); control files preserve atomic-write behavior.

Rules version 2 threads bounded carry state (`ScrubCarry`: a pending key, an open quoted value
and discovered account names) through consecutive lines, so `key:\nvalue`, `Authorization:
Bearer\n<token>` and quoted values spanning lines are redacted exactly as whole-text redaction
does, and a streamed export equals whole-text redaction by construction. An unterminated quote
keeps redacting to the end of the text (no cap).

Known residual: when streaming, an account name discovered from a `/Users/<name>` path is
redacted from that point on, so the bare name is not redacted in the text before its first path
mention. A later follow-up may pre-scan the export for a bounded set of account names.

### 4.14 Retention, prune, pin, export and import

Defaults (config `[evidence.retention]`): keep newest 30 completed runs plus newest 10 failed/error/
incomplete runs, max age 30 days, max total run bytes 2 GiB, events 90 days / 100 MiB archives,
doctor bundles 10, stale staging grace 24 h; caps are configurable and validated. Pins live in
`pins.json` with `run_id`, `reason`, `created_at`, optional `expires_at`; pinned runs are never
auto-pruned.

Prune algorithm:

1. Enumerate finalized v2 runs + legacy entries when requested; never touch active staging entries
   with live heartbeat, pins, runs referenced by retained composites, or runs with `needs_cleanup`
   unless `--force` is explicit.
2. Select oldest entries beyond keep/age/byte limits; exclude pins/references; prune composites
   before or with their referenced runs when dependency policy allows, reporting skipped
   references.
3. Dry-run returns the exact `{id, kind, mode, result, bytes, reason}` removal set without mutation.
4. Apply by atomically renaming each selected bundle to `.trash/<id>` then deleting; crash leaves
   recoverable trash cleaned on next prune. Record an `evidence.pruned` event/tombstone (Area 7
   category `evidence`; id, kind, size, reason, timestamp — no content/secrets) and reset
   `retained_from_seq` when event archives are pruned. Update `pins.json` cleanup for expired pins.
   Atomic caps and never delete files outside the evidence root.

Export: `--format bundle` produces schema_version 2 deterministic `.tar.gz` (sorted entries,
normalized mtimes, no absolute paths/symlinks) containing `export.json` (metadata, source run ID +
hashes, selection, redaction report, lease/stages/approvals/event tail as today, redacted),
`bundle/` selected files, and `EXPORT-MANIFEST.json` (final exported file hashes/sizes). Defaults
exclude artifacts/visuals; logs optional; all text re-scrubbed; fail closed if redaction or
serialization errors. Legacy `--format json` remains the v1 JSON export (schema_version 1) with the
existing tests preserved.

Import validates archive path safety, schema major versions, size limits, manifest hashes, and
re-runs redaction; writes to staging, assigns a new local `run_id`, records `export_id`,
`original_run_id`, `trust: "imported"`, `imported_at` in `import.json` inside the new bundle before
sealing, then renames atomically. Imported evidence is listed/readable but composites refuse to
certify imported bundles unless policy explicitly allows it (`allow_imported = false` default).
Import never overwrites an existing bundle and never executes any content.

### 4.15 Compatibility with existing Stage evidence/profile concepts

| Existing concept | v2 treatment |
|---|---|
| `runs/<stamp>-<name>/verdict.json` (Twin v1), `shadow/<stamp>-<name>/verdict.json` | Read-only legacy; adapter projects to v2 summary (`schema: v1`, `mode: twin/shadow`); never rewritten. New v2 lives under `runs/<mode>/<run_id>/`; old binaries skip the mode directories (no misclassification). |
| `composite-*.json` / `CompositeVerdict`; Area 2 `ModeVerdict`/`MatrixVerdict` | Legacy composites readable unchanged; new composites under `composites/`; matrices under `runs/matrix/`; `stage evidence compose` loads v1 or v2 via adapter (`stage compose` hidden legacy alias). |
| `EvidenceKind::{Twin, Shadow, Composite}` | Kept for CLI/RPC compatibility; add `Run`, `Bare` filters aliasing v2 `mode`; v2 summaries carry `schema: "v2"`, `mode`, `result`. |
| Area 2 v2 evidence shape (`result`, `rc`, `checks`, `cleanup`, `artifacts`, `mode_metadata`, `console_verdict`, `machine_state_changes`, `notifications`) | Canonical fields in v2 `verdict.json`; `mode_metadata` in `fingerprint.json` (and embedded/projected); adapter accepts legacy fields. |
| Area 1 error envelope (`run_id`, `result`, `errors[]`, `warnings[]`, `cleanup`, `partial_state`, `evidence.bundle_id`) | Same types embedded in `verdict.json`; `bundle_id = run_id`; envelope and evidence share the error catalog and redaction tokens. |
| Area 3 attempts/flakes/artifacts (`attempts`, `passed_after_retry`, `flake`, per-attempt artifacts, `evidence.artifact_budget_exceeded`) | Recorded per test/attempt in `verdict.json`/`artifacts/manifest.json`; plan/lock hashes included in provenance. |
| `ShadowVerdict` schema (kind, badge, consent, rc, console_verdict, watcher_violations, frontmost_hijacked, physical_panel_checks, finished_at_unix_ms) | v2 shadow bundles carry these fields or derive them in the v2 verdict adapter; compose checks v2 consent metadata instead of raw prose. |
| `TwinEvidence` fields (run_id, app_commit, app_binary_sha256, rc, console_verdict, notifications, prompts, machine_state_changes, finished_at_unix_ms) | Present in v2 `verdict.json`/provenance/probe records; adapter fills v1 shape for compose. |
| `profile_hash` FNV-1a 128-bit, presets/catalog/badges/budgets | Preserved unchanged in provenance/registry; add `profile_canonical_sha256`. |
| `events.jsonl` v1 fields, Area 7 event v2 (`type`, `data`, categories, cursors/subscriptions), `evidence list/show/prune`, R23 export | Extended additively; v1 fields readable; existing tests unchanged; legacy prune kinds still supported. |

## 5. Failure handling and edge cases

| Situation | Detection | Evidence/cleanup behavior | User/agent signal |
|---|---|---|---|
| Test fails/times out | Adapter exit/signal, timeout timer | Per-test result `fail`/`timeout`, attempts recorded; on-failure capture attempted even if prior captures failed; work result `fail` or test `timeout` (exit 98); errors carry codes/retry. | Error code + test/artifact refs. |
| Cleanup fails (session still up, process leak, lease not released, labels not restored) | Each cleanup action returns status; final verification | Write `cleanup.json` with per-action fail + remediation; add first-class `cleanup.incomplete` (or specific `cleanup.*`) error in class `cleanup_failure` (exit 70) preserving work `result`; set `partial_state.present` and durable `pending-cleanup/<run_id>.json`; preserve diagnostics; never claim clean down or certifiable. | `run.cleanup_failed` event; doctor/status surface `needs_cleanup`; Area 8 recovery guidance. |
| Daemon crashes/stops during run | Socket EOF, health stale, controller/RPC error | Engine/CLI records `daemon.unavailable`/`daemon.state_stale`/`daemon.restarted`, captures available daemon log tail/health snapshot into diagnostics, finalizes `error` or `incomplete`; if controller also died, staging recovery marks `incomplete` with `partial_state`. | Area 1 error envelope + retry guidance. |
| Disk full / I/O failure | Preflight free-space check + write errors | Preflight refuses with `host.disk_pressure` before mutation (Area 10); if during run, reserve small emergency quota for verdict/cleanup, truncate logs/artifacts with `truncated: true`; if finalize still fails write emergency fallback JSON under state dir and emit `host.evidence_write_failed` to stdout/stderr; doctor flags writable/free-space failures. | Explicit error; no success verdict; `capture.json` failure entry. |
| Corrupt/tampered bundle | `verify`, list/show schema+integrity checks | List marks invalid entries instead of crashing; show/verify return structured error; never auto-delete; truncated verdict never listed as valid. | `harness.evidence_schema_invalid` / `harness.evidence_integrity_failed`. |
| Prune interrupted | `.trash` entries / state | Trash cleanup resumes; only selected non-pinned/referenced bundles touched; dry-run exact. | `evidence.pruned` event/tombstone; skipped list. |
| Malicious import archive | Path/size/symlink/hash validation | Reject before partial write; no execution; existing bundles untouched. | Structured import error with reason. |
| Redaction pattern failure | Redactor returns error / scanner check | Export fails closed; local run still finalizes but marks redaction degraded and keeps raw private text out of shared logs/events; doctor/export reports. | `harness.evidence_redaction_failed` (or structured error with rule/field path, no secret value). |
| SIP/capability changes mid-run | Fingerprint start/end comparison + capability probe | Result `error` with `host.sip_posture_changed`/`capability.*` error; evidence records both states; cleanup proceeds normally. | Error code + remediation. |

## 6. Implementation plan

Components and repository grounding:

- `crates/stage-core`: add `redact.rs` (shared with Area 1, extracted/versioned from current
  `export.rs`), `metrics.rs` (pure snapshot types), `doctor.rs` (check/result types),
  `evidence_v2/` modules (`schema.rs`, `bundle.rs`, `verdict.rs`, `fingerprint.rs`, `provenance.rs`,
  `measurements.rs`, `artifacts.rs`, `integrity.rs`, `retention.rs`, `export_bundle.rs`, `import.rs`,
  `query.rs`). Reuse existing `evidence.rs` legacy list/read/prune and `export.rs` v1 JSON export
  unchanged; reuse `events.rs` envelope with Area 7 v2 extensions; integrate `error.rs` types from
  Area 1 for `errors[]`/`cleanup`/`partial_state`; reuse atomic tmp+rename patterns from `lease.rs`,
  `registry.rs`, `approvals.rs`; reuse `profile.rs` canonical hashing for
  `profile_canonical_sha256`; reuse `shadow.rs`/`composite.rs` via adapters. Publish JSON Schemas
  under `schemas/evidence-v2/` (alongside Area 3's `schemas/stagefile-v1.schema.json`).
- `crates/staged` daemon + `crates/stage` CLI client: extend `events.rs` handling for seq
  lock/rotation/cursor/subscription, `cmd_doctor` into `doctor` module with
  `--bundle`/`--deep`/`--mode` (Area 8 CLI owns `--fix` and rendering), add evidence/health/metrics/
  logs subcommands, wire RPC ops in the `staged` dispatch and `stage-core/src/rpc.rs` through Area
  7's `api/` layer (protocol v2, `runs.list`/`runs.show`/`events.subscribe` etc.), record events on
  all mutations with correlation IDs. Move daemon stderr logging to structured redacted NDJSON
  writer.
- New `stage-engine` (per Grand Plan/Area 4) or the run orchestrator whichever owns execution:
  creates staging bundle, writes `run.json`/`provenance.json`/`fingerprint.json`, records per-test
  results/attempts/measurements/artifacts, writes `cleanup.json`, seals via integrity manifest and
  atomic rename; adds staging recovery on startup.
- Dependencies (resolved): use vetted `sha2` for SHA-256 and `tar` + `flate2` for export/doctor
  archives (no `.zst` requirement); prefer atomic lock-file protocol via `create_new` for events
  sequence serialization to avoid unsafe code; no network/telemetry crates. Keep
  `#![forbid(unsafe_code)]`.
- Sequencing: (1) contract freeze with Areas 1/2/3/7 + JSON schemas + pure result/redaction/
  integrity/retention logic and tests; (2) v2 writer/reader/seal/recovery + legacy adapters + CLI
  list/show/verify; (3) redaction extraction, export/import bundles, pins/prune; (4) event v2/
  correlation, daemon health/log/metrics, RPC/MCP query/follow through Area 7 `api/`; (5) doctor
  bundle + failure/cleanup markers; (6) fault-injection and soak validation in Sprint 5. Boundary:
  this area produces/validates data; it calls no mode/SIP/account mutations and no Mac action except
  read-only probes through the runtime/driver interfaces.

## 7. Test and acceptance plan

Unit (Linux, temp dirs): schema serialization/unknown-field compatibility; deterministic result
table, error aggregation/precedence and Area 1 envelope consistency; zero-tests error; per-test vs
run result; attempts/flake/`passed_after_retry`; not-measured metric never passes; artifact capture
decisions/truncation/required failure/`evidence.artifact_budget_exceeded`; provenance hash/plan/lockfile
mismatch detection; profile hash compatibility + new canonical hash; Area 2 `mode_metadata` equality
with `meta/environment.json`; integrity tamper/missing/extra/path traversal; atomic finalize crash
simulation leaves no visible partial bundle/truncated verdict; staging recovery marks stale open
runs `incomplete`; events monotonic seq under concurrent appends, torn-line recovery, Area 7
cursor/`retained_from_seq`/`events.cursor_expired`/filters/rotation; redaction canary suite across
logs/events/export/import/doctor (paths, `<USER>`, `<STAGE_HOST>`, `<TMP>`, `<ID>`, bearer/sk/
key-value/known-secret values); export/import roundtrip deterministic, malicious archive rejection,
imported trust flag; prune protects pins/references/active/cleanup markers, dry-run equals apply,
age/byte/keep limits, crash-safe trash; doctor offline read-only.

Failure-injection/integration (localhost daemon + fault hooks per Area 10): daemon killed mid-run
(F1) → recovered `incomplete`/`error` bundle with diagnostics and no pass; cleanup action failure →
work result preserved + `cleanup.incomplete` error in class `cleanup_failure` (exit 70) + durable
pending-cleanup marker + doctor failure; disk-full emulation (F6) → `host.disk_pressure`/emergency
verdict/truncation markers; corrupt events trailing line; concurrent prune + run; export while run
active hides incomplete bundle; event subscription resume from cursor after reconnect; legacy
fixture bundles list/show/compose unchanged; Area 2 matrix evidence parity.

macOS acceptance and measurable exit criteria:

- A generic sample suite runs in Shadow, Twin and Bare and produces identical v2 bundle structure
  and file names; differences appear only in fingerprint values and capability
  availability/fidelity/mechanism/observation source; per-mode suite verifies schema fields.
- Fingerprints record panel/notch/refresh facts with fidelity, mechanism and observation source
  (real-panel probe yields native; virtual-display/synthesized geometry yields emulated),
  including `kind=shadow` badge compatibility; Bare fingerprint records custom SIP
  (`custom_without_fs`, filesystem protections disabled, opt-in acknowledged, login-safe profile
  hash) and no raw personal identifiers.
- `stage evidence verify` passes after a real run; mutating one byte of any bundle file causes
  `evidence verify` non-zero with specific code; list never shows staging/partial as completed.
- Export from a run containing canary personal paths/usernames/tokens/emails has zero canary hits
  in all exported bytes (and export/import round-trip preserves verdict and measurements, hashes
  valid); visual artifacts absent unless explicitly included.
- Daemon kill during a live run: next status/doctor shows recovered `incomplete` evidence and
  pending-cleanup if needed; no evidence or lease silently disappears; recovery completes within
  one startup pass; cleanup failure produces exit 70 with work result preserved, and a clean run
  with cleanup verified remains exit 0.
- Retention soak: 100 synthetic runs list/prune under 1 s (Area 10 budget; 1,000 runs stress case
  within 5 s); prune dry-run exact; pins/references survive; events seq remains monotonic across 3
  rotations with correct `retained_from_seq`; disk cap never exceeded by > one bundle; no
  temp/trash leftovers after clean run.
- Doctor acceptance: clean offline install passes (warnings allowed); deliberate broken config,
  stale lease, corrupted bundle, missing daemon socket, and open cleanup marker each produce
  specific check ids/remediation in `doctor.json` and in a redacted doctor bundle with no secrets;
  Area 01/08 exit mapping (class of highest-precedence failing check, warnings do not change exit)
  verified.

## 8. Sprint mapping

- **Sprint 0**: freeze evidence schema v2 (with Areas 1/2/3/7), bundle layout, fingerprint/
  provenance fields, result/error derivation table, redaction rule version, retention defaults,
  legacy adapter contract and JSON schemas.
- **Sprint 1**: v2 bundle writer/reader/sealer/integrity/recovery, per-test results, provenance +
  lockfile hashes, mode fingerprints, artifact capture policy, legacy read adapters + compose
  adapters, `evidence list/show/verify`, doctor local checks, redaction core extracted.
- **Sprint 2**: events v2 + correlation IDs + follow/subscribe, RPC/MCP query/health/metrics ops,
  daemon health/log/local metrics, doctor `--bundle`, export/import v2, pin/prune/retention config,
  CLI JSON/NDJSON surfaces.
- **Sprint 3**: onboarding and support diagnostics (doctor bundle, install/uninstall/cleanup
  diagnostics, remediation codes, bundle permissions, migration notes for legacy evidence).
- **Sprint 4**: cross-mode parity evidence comparison, capability/display fingerprint validation,
  normalized measurement metadata across modes, v2 composite evidence.
- **Sprint 5**: fault-injection coverage for daemon crash/cleanup failure/disk pressure/corruption
  (Area 10 matrix), redaction canary audit and privacy review, retention/rotation soak, staging
  recovery hardening, log/metrics budgets.
- **Sprint 6**: beta support bundles, clean uninstall policy for local evidence, release provenance
  (signed build identity in `run.json`), export/import compatibility verification, beta evidence
  feedback.

## 9. Risks, resolved decisions and dependencies

Risks: redaction is pattern-based and cannot guarantee arbitrary binary/visual content (mitigated by
excluding visuals and known-secret scrubbing); evidence volume growth from logs/video (mitigated by
caps/retention); v2/v1 split adds reader complexity (mitigated by mode-scoped `runs/<mode>/`
paths so old binaries skip v2, adapters and legacy fixtures); concurrent appends/prune can race
without locking (mitigated by lock file + rename-to-trash); privacy of Shadow real-panel captures
is inherently higher.

Resolved decisions:
1. Canonical evidence codes are Area 01 dotted codes (`host.evidence_write_failed`,
   `harness.evidence_schema_invalid`, `harness.evidence_integrity_failed`,
   `harness.evidence_input_changed`, `harness.app_changed_mid_run`,
   `harness.evidence_redaction_failed`, `evidence.artifact_budget_exceeded` warning); canonical
   layout is `runs/<mode>/<run_id>/` and `runs/matrix/<matrix_id>.json`.
2. v2 Shadow consent is digest+metadata only (`consent_present`, salted `consent_sha256`,
   bucket), never raw consent prose; composite adapter accepts that metadata.
3. Area 3 lockfile pins manifest/file hashes + `plan_hash`; provenance embeds the canonical
   normalized plan snapshot (`plan.resolved`) up to 64 KiB, else references its hash.
4. Retention defaults approved as stated (30 completed / 10 failed / 30 days / 2 GiB / events 90
   days) and configurable; video capture disabled by default and bounded when enabled.
5. Imported evidence never certifies by default (`allow_imported = false`); operators may
   explicitly inspect/export but composites reject imported bundles for certification.
6. Dependencies approved: `sha2`, `tar`, `flate2` (or vetted equivalents); no `.zst` requirement.
7. Event retention is uniform 90-day/archive-floor based with monotonic seq and
   `retained_from_seq`; failure event records remain in run bundles/evidence as long as the run is
   retained even if event archives rotate.

Dependencies: Area 1 error taxonomy/exit codes; Area 2 mode/capability/display contract and Bare
SIP safety; Area 3 Stagefile/test model and lockfile; Area 4 daemon lifecycle/RPC/health hooks;
Area 5 artifact capture/adapters (screenshots/video/report collection); Area 6 SIP/protected-label
validators and secret handling; Area 7 protocol/NDJSON/cursor/MCP envelope; Area 10 fault injection
and soak harness.
