# Area 03 — Declarative Stagefile: Schema, Planning and Execution Semantics

Status: plan of record for Stagefile v1. Depends on Area 01 (error taxonomy), Area 02
(mode/capability contract), Area 04 (runtime/executor), Area 06 (Bare trim policy), Area 09
(evidence/redaction). GUI is deferred; every rule below is reachable through CLI/RPC JSON.

## 1. Scope and objectives

Own the project-level declarative contract: `Stagefile.yaml` discovery, schema v1, validation,
run profiles, secret references, workspace/artifact paths, lockfile, deterministic plan hashing,
`stage plan` normalized JSON, and test-selection/execution semantics (hooks, ordering, timeout,
retries, captures). Outcomes:

- One manifest selects any allowed mode (`shadow`, `twin`, `bare`) without mode branches inside
  tests. Modes differ only in declared memory, isolation and SIP posture; capability results come
  from observed host facts and delivered fidelity/mechanism, never a mode lookup.
- Planning is pure, offline and deterministic on Linux; hashes depend only on normalized
  manifest, lock and schema contracts — never timestamps, hostnames, usernames, env values,
  secrets, or tool patch versions.
- Fail closed before any session or test starts, with stable error codes and remediation.
- Zero app-specific logic: Glance-style gates can be expressed as a bundled example, not a schema
  special case.

## 2. Non-goals and deferred items

- No GUI/editor schema. No parallel test execution in v1 (tests run sequentially in one mode
  session; matrix modes run sequentially).
- No arbitrary templating/expression language, conditionals on mode, or `include` imports.
- No secret values in manifests, lockfiles, plans, logs or evidence; no secret manager plugins
  beyond the v1 providers below.
- No `Stagefile.local.yaml` merge or auto-discovery above a repository boundary in v1.
- Bare trim catalog contents, permission seeding mechanics and capability probe internals are
  owned by Areas 02/06; this area only references their contract IDs.

## 3. Normative requirements

1. The Stagefile MUST be YAML 1.2, single document, UTF-8, ≤ 1 MiB; duplicate keys, aliases,
   custom tags and non-string map keys MUST be rejected. Unknown keys MUST be rejected
   (`deny_unknown_fields`) in schema v1, except top-level `x-*` extension keys (ignored,
   included in `manifest_sha256`).
2. Paths MUST be relative POSIX paths inside the project root; absolute paths, `..` escapes,
   NUL/newlines and symlinks resolving outside the root MUST be refused at plan time.
3. Tests MUST NOT receive the Stage mode or any mode-specific environment variable. The same
   normalized test plan (command, args, timeout, env keys, workspace layout, artifacts) is
   produced for every supported mode.
4. A requested mode/profile/capability that is unsupported MUST be refused at plan time, never
   silently substituted or downgraded. Stagefile validation MUST NOT mutate SIP, labels, homes or
   accounts.
5. `stage plan` MUST be deterministic for identical inputs and report all validation errors in
   sorted path order, not just the first.
6. Retries MUST be explicit per test (bounded `max <= 2`); no implicit retries. Teardown hooks
   MUST run on pass, fail, timeout and cancellation; teardown failure is a first-class
   `cleanup_failure` (`cleanup.teardown_failed`, exit 70) that preserves the test/run work verdict
   in evidence/JSON and records partial state rather than silently passing or turning a product
   failure into another product failure. The work result remains distinct from cleanup status.
7. Secret references MUST resolve at run time only; resolved values MUST never appear in plan
   JSON, lockfiles, command lines visible in process lists, events or evidence.
8. Frozen mode (`--frozen` / CI) MUST refuse any drift between manifest/lock and computed plan.

## 4. Contracts and data models

### 4.1 Stagefile v1 schema

```yaml
version: 1                     # required integer, must equal 1
name: my-app                   # required, [a-z0-9][a-z0-9-]{0,39}
description: optional text

app:                           # optional (shell-only workflows may omit)
  bundle: ./build/My App.app   # relative .app path
  bundle_id: com.example.myapp # reverse-DNS id
  executable: My App           # optional; default derived from bundle
  launch_args: [--reset]       # optional argv tail
  install: copy                # copy (default) | deploy
  expected_sha256: null        # optional pin of bundle tree digest

modes:
  allowed: [shadow, twin, bare] # default [twin]; non-empty, unique
  default: twin                 # must be in allowed; default = twin if allowed,
                                # else the sole allowed entry, else required
  matrix: [twin, bare]          # optional; subset of allowed, default = allowed

default_profile: default        # optional; must exist in profiles (or implicit default)

profiles:                       # map name -> profile; name [a-z0-9][a-z0-9_-]{0,31}
  default:
    requires: [gui]             # capability ids (closed catalog, Area 02)
    stage_profile:              # optional trim/profile (existing StageProfile)
      preset: lean              # lean | realistic | custom
      file: ./profiles/twin.toml   # optional alternative to preset
    golden_home: true           # reset home to seeded golden snapshot (dedicated account only; never console home)
    permissions: [accessibility, screen_recording]  # declared app permissions (accessibility|screen_recording|input_monitoring|automation); owner-approved `stage permissions` setup or isolated helper seeding
    env:                        # non-secret extra env, profile-scoped
      FEATURE_FLAG: "1"

environment:
  display: 1800x1169@120        # optional; string or `physical`
  locale: en_US.UTF-8           # optional POSIX locale
  timezone: UTC                 # optional IANA zone
  keyboard_layout: US           # optional layout id
  fixture_home: ./fixtures/home # optional seed copied into per-run $STAGE_FIXTURE_HOME
  env:                          # non-secret env shared by hooks/tests
    APP_ENV: test

secrets:                        # map ENV_NAME -> reference; never values
  API_TOKEN:
    from: host-env              # host-env | file | keychain
    name: STAGE_API_TOKEN       # host env var name (for host-env)
    # file: {from: file, path: ./local/token, mode: "0600"}
    # keychain: {from: keychain, service: com.example.myapp, account: test}

workspace:
  source: .                     # project subdir synced into stage workspace
  exclude: [.git, ".stage", "*.xcuserstate"]

hooks:
  setup:                        # ordered; failure aborts tests (test.setup_failed), teardown still runs
    - name: install-app
      run: ./scripts/install-app.sh
      args: ["--bundle", "./build/My App.app"]
      timeout: 2m
      requires: [gui]
  teardown:                     # reverse order; runs on every exit path
    - name: stop-app
      run: ./scripts/stop-app.sh
      timeout: 30s

tests:
  - name: settings-flow         # unique slug [a-z0-9][a-z0-9-]{0,63}
    run: ./tests/settings.sh    # executable path, invoked directly (no shell)
    args: ["--suite", "settings"]
    timeout: 5m                 # default 5m; min 1s; max 6h
    requires: [gui, clipboard]
    depends_on: [launch-smoke]  # acyclic; declaration order preserved otherwise
    retries:
      max: 1                    # 0..2, default 0; total attempts = max + 1
      on: [75, timeout]         # exit codes and/or `timeout`; default [] (none); never harness errors
      backoff: 2s               # 0s..30s, default 0s
      reset_home: false         # only allowed when profile.golden_home is true
    env:
      SETTINGS_SCREEN: general
    artifacts:                  # collected from workspace/artifacts after each attempt
      - path: reports/
        required: false         # missing required artifact fails the attempt
      - path: screenshots/*.png
    on_success: [screenshot]    # optional ordered captures on pass
    on_failure: [screenshot, windows, processes, logs]  # ordered, best-effort, bounded
    continue_on_failure: false  # default false
    fail_fast: false            # if true, stop scheduling later tests after failure
```

Canonical forms: `run` is always an executable path invoked directly via argv (kernel shebang
such as `/bin/sh` is allowed; no `/bin/sh -c` wrapper or shell expansion); `args` is an argv
array. Durations use `30s`, `5m`, `1h` grammar. Capture tokens for both `on_success` and
`on_failure`: `screenshot`, `windows`, `processes`, `clipboard`, `logs`, `artifacts`,
`diagnostics`, `screen-recording` (recording requires `capture-recording`); each runs through the
Area 05 driver with a 10 s cap and failure is recorded without masking the work result (but a
failed required capture is an error per Area 09).

### 4.2 Profiles and capability resolution

A run profile bundles: (a) optional `stage_profile` (reuse `stage_core::profile`:
`validate_profile`, catalog, presets; protected labels rejected with `policy.protected_label`),
(b) `golden_home` reset policy, (c) `permissions` declared app permissions (canonical service
names above; granted by owner-approved `stage permissions` setup in a shared session, or seeded
through helper/approvals in an isolated account), (d) extra `env`, (e) `requires` capabilities. Effective required capabilities for a mode =
`profile.requires ∪ environment-implied ∪ union(test.requires for selected tests)`.

`config.mode_incompatible_option` refusals are limited to console-safety and isolation conflicts:
`golden_home: true` or any enabled `stage_profile` toggle in `shadow` (console session must not be
modified); Bare with a trim profile not validated against the Area 06 protected catalog/login-safe
record. `display`/`permissions` are capability/fidelity requirements, not mode gates: panel/notch
facts record mechanism and `native`/`emulated` delivery fidelity (virtual-display or synthesized
notch geometry is emulated even on a notchless Mac). Permission declarations preflight against
grants: owner-approved `stage permissions` setup yields native grants in shared sessions (real
runs never prompt; missing grants refuse before launch with remediation "run the permission
setup"); shared-session denied/not-determined `tcc-isolated` is emulated through the in-app
adapter for app-handling tests (none for non-cooperating apps; OS enforcement requires
`fidelity: native`); isolated accounts keep native helper seeding. TCC grants bind to code
signatures: the app launches via LaunchServices as its own responsible process, and setup detects
ad-hoc-signed apps (grants reset each rebuild) and recommends a stable identity, never hiding it.
Twin accepts the standard profile
catalog with the protected floor but never Bare-only aggressive trim. Capability table comes from
Area 02 (one `CapabilityId` catalog with `{status, fidelity, expected_fidelity, mechanism,
observation_source, reason}` results). Plan emits per-mode `supported` plus `capabilities` and
`missing[] = {capability, required_fidelity?, status, observed_fidelity?, expected_fidelity?,
mechanism, observation_source, reason, remediation}`; any missing capability or unmet native-fidelity requirement for a requested
mode is a plan-time refusal (`capability.missing`, exit 7), so no session is created and
emulation never satisfies native fidelity.

### 4.3 Lockfile and deterministic hashing

`stage lock` writes `Stagefile.lock` (versioned JSON, human-diffable):

```json
{
  "lockfile_version": 1,
  "manifest_sha256": "…",
  "schema_digest": "…",
  "capability_catalog_version": "…",
  "files": {"tests/settings.sh": "sha256:…", "scripts/install-app.sh": "sha256:…",
            "fixtures/home": "sha256:…", "profiles/twin.toml": "sha256:…"},
  "scripts_required": true,
  "plan_hash": "sha256:…"
}
```

- `manifest_sha256`: SHA-256 of canonical YAML-to-JSON normalized against the v1 schema
  (sorted keys, declared arrays preserved, comments/formatting ignored, `x-*` kept).
- `files`: every referenced `run` script, `stage_profile.file`, `fixture_home` tree and
  `permissions` manifest; bundle is pinned only when `expected_sha256` is set.
- Plan hash: `sha256` over canonical JSON (sorted object keys, no whitespace, normalized paths,
  durations in ms) of the normalized plan with volatile fields (`plan_id`, `created_at`,
  `overrides.origin`, live probe observations, host paths) removed. Includes `plan_format_version`,
  `manifest_sha256`, lock digests, selected mode/profile, ordered tests, resolved commands,
  timeout/retry/capture policy, required capabilities and capability catalog version. Excludes
  tool patch version, timestamps, hostnames, env values and secrets. Use SHA-256 (`sha2`), not
  the existing non-cryptographic FNV-1a profile hash.
- Runtime `stage test` recomputes hashes; mismatch → `config.plan_stale` (unless `--relock`).
  Lockfile MUST NOT contain secret values, absolute host paths or personal identifiers.

### 4.4 `stage plan` normalized JSON

`stage plan [--file F] [--mode M | --modes a,b | --all] [--profile P] [--json] [--probe]
[--frozen]`. Offline by default (static capability catalog + lock); `--probe` queries the daemon
for live capability facts/results into a separate `probe` object that does not change `plan_hash`.

```json
{
  "plan_version": 1,
  "plan_hash": "sha256:…",
  "manifest": {"path": "Stagefile.yaml", "sha256": "…"},
  "lock": {"path": "Stagefile.lock", "sha256": "…", "status": "current|missing|stale"},
  "name": "my-app",
  "requested": {"modes": ["twin"], "profile": "default"},
  "overrides": [{"field": "modes", "source": "cli", "value": ["twin"]}],
  "modes": {"allowed": ["shadow", "twin", "bare"], "default": "twin"},
  "profile": {"name": "default", "golden_home": true, "permissions": ["accessibility"],
              "requires": ["gui"], "stage_profile": {"preset": "lean", "hash": "…"}},
  "tests": [{"order": 1, "name": "settings-flow", "run": "tests/settings.sh",
             "args": ["--suite", "settings"], "timeout_ms": 300000,
             "depends_on": [], "requires": ["gui", "clipboard"], "attempts": 2,
             "artifacts": ["reports/"], "on_success": [], "on_failure": ["screenshot"]}],
  "secrets": [{"env": "API_TOKEN", "from": "host-env", "name": "STAGE_API_TOKEN"}],
  "capabilities": {"shadow": {"supported": true, "missing": []},
                   "twin": {"supported": false, "missing": [{"capability": "physical-panel", "required_fidelity": "native", "status": "unprobed", "observed_fidelity": null, "expected_fidelity": "emulated", "mechanism": "virtual display matching built-in panel", "observation_source": null, "reason": "capability.missing", "remediation": "drop fidelity: native or run where a real built-in panel probe delivers native facts"}]}},
  "matrix": [{"mode": "twin", "supported": true, "tests": [{"name": "settings-flow", "status": "runnable"}]}],
  "refusals": [],
  "warnings": []
}
```

Refusals are `{code, path, message, remediation, retryable: false, mode?, capability?}` using
Area 01 dotted codes. `stage plan` prints JSON even when invalid; exit is 2/7/97 by primary
refusal class; if any requested mode has a refusal it is nonzero. Per-test statuses in matrix:
`runnable`, `not_applicable` (with `reason: "capability.missing"`), `dependency_skipped`.

### 4.5 Discovery, config and overrides

Discovery: `--file` > `STAGE_FILE` env > `Stagefile.yaml` > `Stagefile.yml` > `stagefile.yaml`,
searching cwd upward to the nearest `.git` directory (or filesystem root if none); multiple
candidates in one directory → `config.manifest_ambiguous`; none → `config.manifest_not_found`.
The host config (user-scope `config.toml`, legacy `~/.config/stage/stage.toml`) is separate and
never merged into the Stagefile; only the daemon/CLI reads it. Override precedence for CLI
invocation: CLI flag > allowlisted CLI env (`STAGE_MODE`, `STAGE_MODES`, `STAGE_PROFILE`,
`STAGE_FILE`) > manifest default. These CLI env overrides are never injected into test scripts
(Area 02 canonical test env). Unknown keys in env overrides are ignored; invalid values are
`config.option_conflict`. Every applied override is listed in `overrides` and changes `plan_hash`.

### 4.6 Execution semantics

- Order: topological sort over `depends_on`, ties broken by declaration order. Failed dependency
  → dependent tests `skipped` with reason `dependency_failed`; independent tests still run unless
  `fail_fast`. Unknown dependency → `config.dependency_unknown`; cycle → `config.dependency_cycle` with cycle
  path.
- Setup runs once per mode run before any test, as the stage user inside `$STAGE_WORKSPACE`;
  non-zero/timeout → all tests `skipped` with reason `test.setup_failed` and exit 5. Teardown runs
  once in reverse order on every exit path including SIGINT/timeout, bounded by each hook timeout,
  under the supervisor (Area 04); teardown failure is `cleanup.teardown_failed` (class
  `cleanup_failure`, exit 70) preserving the work result and setting partial state.
- Attempts: run test; on failure, if attempts remain (`max <= 2`) and the exit code/timeout is
  explicitly listed in `retries.on`, apply backoff, optionally reset golden home (`reset_home`),
  re-run. Harness/capability/policy/cleanup failures are never retried. All attempts are recorded;
  a pass after a failure marks the test `passed_after_retry` (flake flag); final verdict is the
  last attempt and correctness certification does not count flake-tainted runs as clean.
- Artifacts: declared artifact globs resolve from `$STAGE_WORKSPACE` after each attempt;
  `$STAGE_ARTIFACTS` is the writable capture/diagnostic staging directory; both are copied into
  the run's sealed artifact store (Area 09) and linked in evidence; globs are project-relative,
  no traversal; exceeded size/count budgets give `evidence.artifact_budget_exceeded` warning and
  truncation marker.
- Workspace: canonical per-run root `/Users/Shared/stage/runs/<run_id>/` (Area 02 §4.6):
  `workspace.source` synced into `$STAGE_WORKSPACE` (not under the stage account home),
  `environment.fixture_home` seeded into `$STAGE_FIXTURE_HOME`/`HOME`, with `exclude`
  gitignore-style. Account golden-home reset remains a separate helper operation for login/TCC
  baseline; per-run resets re-seed `home/` from the fixture template.
- Injected env (identical keys in every mode; canonical list Area 02 §4.6): `STAGE_RUN_ID`,
  `STAGE_CORRELATION_ID`, `STAGE_TEST_NAME`, `STAGE_TIMEOUT_SECS`, `STAGE_WORKSPACE`,
  `STAGE_ARTIFACTS`, `STAGE_FIXTURE_HOME`, `STAGE_APP_DATA`, `STAGE_TMPDIR`, `STAGE_LOCALE`,
  `STAGE_DISPLAY_*`, `STAGE_DRIVER`, `STAGE_DRIVER_SOCK`, `STAGE_DRIVER_TOKEN_FILE` (path only),
  `HOME=$STAGE_FIXTURE_HOME`, `TMPDIR=$STAGE_TMPDIR`, `LANG=LC_ALL`, `TZ`, plus manifest `env`,
  profile `env`, and resolved `secrets`. `STAGE_MODE` and all mode-specific env are forbidden in
  test processes (in-app adapter env `STAGE_SHADOW*` is app-launch-only, never test env).
- Secrets: resolved in daemon memory at run start from `host-env` (daemon env), `file` (mode
  0600, path outside synced workspace) or `keychain` (read-only lookup of configured
  service/account); missing → `config.secret_missing` before setup. Injected as env only, never
  argv; redacted from logs/events/evidence by value and pattern; removed from stage process env
  at teardown. Stage does not store secrets; stage-account credentials use the same host
  Keychain/0600-locator policy (Area 04/08).

### 4.7 Schema versioning

`version` is a required integer. `version > 1` → `config.manifest_version_unsupported` with the newest
supported version. Additive optional fields may appear within v1; removals/renames require
`version: 2` and one-version deprecation warnings. Published JSON Schemas (draft 2020-12):
`schemas/stagefile-v1.schema.json`, `schemas/plan-v1.schema.json`; Rust types are authoritative
and schema is checked by a test to stay in sync.

### 4.8 Error mapping (plan-time/run-time refusal rules)

| Code | Trigger | Class / remediation |
|---|---|---|
| `config.manifest_not_found` / `config.manifest_ambiguous` | Discovery failure | Config; show searched roots |
| `config.manifest_parse_error` | YAML syntax, duplicate key, alias, tag | Config; include line/column |
| `config.manifest_schema_invalid` | Type/enum/range/unknown key | Validation; include JSON pointer |
| `config.manifest_version_unsupported` | `version != 1` | Validation; state supported versions |
| `config.manifest_path_escape` | Absolute/`..`/symlink escape | Security; keep paths in project |
| `config.mode_unknown` / `config.mode_not_allowed` | Bad mode value or not in `allowed` | Validation; list allowed modes |
| `config.profile_unknown` / `config.profile_invalid` | Missing profile / bad StageProfile | Validation; run `stage profile validate` |
| `policy.protected_label` | Bare trim disables protected label | Safety; Area 06 remediation |
| `capability.missing` | Required capability unavailable from observed host facts or native fidelity unmet by delivered mechanism | Preflight; clear reason with `{status, fidelity, expected_fidelity, mechanism, observation_source}`, accept recorded fidelity or change host fact/requirement; never pass on emulation |
| `capability.tcc_grant_missing` | Required Stage/app permission not already granted | Preflight before app launch; remediation "run the permission setup" (`stage permissions`); no prompt during runs |
| `config.mode_incompatible_option` | e.g. golden_home/stage_profile toggles in console session | Preflight; change option or use an isolated account session |
| `config.secret_missing` / `config.secret_provider_unsupported` | Unresolvable secret ref | Runtime preflight; set/configure provider |
| `config.dependency_unknown` / `config.dependency_cycle` | Bad DAG | Validation; show edge/cycle |
| `config.timeout_out_of_range` / `config.retry_policy_invalid` | Schema semantic bounds | Validation |
| `config.plan_stale` / `config.lock_missing` | Drift / `--frozen` without lock | Run `stage lock` |
| `test.setup_failed` | Hook non-zero/timeout | harness_failure exit 5; aborts tests |
| `cleanup.teardown_failed` | Teardown hook non-zero/timeout | cleanup_failure exit 70 preserving work verdict/partial state |

All codes map to Area 01's taxonomy (`category`, `remediation`, `retryable: false` for plan
refusals). Guards (`stage_core::guard`) and account/lease conflicts keep their existing refusals
at execution time (exit 97 family), and are never converted into plan warnings.

## 5. Failure handling and edge cases

- Invalid manifest: no daemon call, no session, no state change; return all violations sorted by
  JSON pointer plus `plan_hash: null`.
- Unavailable mode/capability in a matrix: that cell gets `supported: false` with
  `capability.missing`/`capability.mode_unavailable` and the measured reason/fidelity; other
  requested modes still plan. `stage test --modes` runs only supported/available modes and
  reports the rest as `unavailable`/`not_run` (never silently omits them); single requested mode
  refusal exits 7 before any `up`/lease/session operation. Primary class exit mapping is Area 01
  (2/7/97; cleanup failure 70; product failure 1).
- Lifecycle ownership: `stage test` is the managed one-shot entry (plan → lease → ensure mode
  session → setup/hooks → ordered tests → artifacts → teardown → cleanup/down → evidence);
  test scripts and hooks never call `stage up`/`stage down` or acquire leases. `stage up/down`
  remain explicit session controls for interactive/advanced use; `stage exec`/RPC runs require
  an existing ready session. Scripts are executable argv entries (shebang allowed) and receive
  only the canonical env/driver contract.
- Interrupted runs: supervisor (Area 04) guarantees teardown/cleanup and artifact collection;
  interrupted test status is `interrupted`; cancellation exits 9 when cleanup verifies, else 70;
  evidence records attempt count, signal and cleanup report.
- Missing bundle at run time: `config.bundle_missing` refusal unless shell-only manifest; plan reports a
  warning. Bundle digest mismatch → `test.artifact_digest_mismatch`.
- Lock drift with `--frozen` → `config.plan_stale`, exit before any session; without `--frozen` plan
  shows `lock.status: stale` and run refuses unless `--relock`/`stage lock`.
- Concurrent runs: plan is immutable; RPC run request carries `plan_hash`; daemon rejects stale
  request with `config.plan_stale`; leases remain Area 04/07.
- Symlinked fixture files, case-only path collisions on APFS, and identical test names after
  normalization are rejected with `config.manifest_path_escape` / `config.duplicate_test_name`.

## 6. Implementation plan

New pure module in `crates/stage-core` (Linux-testable, `#![forbid(unsafe_code)]`, no network):

| Module | Responsibility |
|---|---|
| `stagefile/mod.rs` | Public API: `load`, `validate`, `normalize`, `discover` |
| `stagefile/schema.rs` | serde types with `deny_unknown_fields`, scalar parsers (duration, slug, capability id) |
| `stagefile/validate.rs` | Semantic checks, path confinement, DAG, profiles, secret refs |
| `stagefile/canonical.rs` | Canonical JSON, `sha256` manifest/lock/plan digests |
| `stagefile/lock.rs` | `Stagefile.lock` read/write/verify, file tree digests |
| `stagefile/plan.rs` | Mode/profile selection, capability/fidelity resolution, normalized plan + matrix |
| `stagefile/caps.rs` | Adapter over Area 02 capability results (`status`, fidelity/expected_fidelity, mechanism, observation source); profile compatibility rules |

Dependencies to add to `stage-core`: `serde_yaml_ng` (YAML 1.2; reject duplicates/aliases/tags
pre-normalization), `sha2`, and `globset` (ignore/artifact matching). Reuse `profile.rs`
(`validate_profile`, `ProfileValidation`, catalog) and Area 06's protected catalog; extend
`StageKind` with `Bare` via Areas 02/06; do not duplicate trim data. Keychain secret reads use
a fixed shell-free lookup through the platform backend (`stage-macos`), never arbitrary commands.

Touchpoints in existing code:
- `crates/stage/src/main.rs`: add `plan`, `lock`, `validate`, `init` clap subcommands; offline
  Stagefile commands run without loading host config; `test` subcommand consumes plan and invokes
  the managed lifecycle operation.
- `crates/stage-core/src/rpc.rs`: typed `tests.run`/`plan` methods carrying
  `manifest_sha256`, `plan_hash`, selected mode/profile; daemon re-validates.
- `crates/stage-core/src/job.rs` + session runner: extend job envelope from whole-script string
  to argv + structured steps (timeout signal, retries orchestration in daemon, capture hooks),
  replacing fixed v0 paths/labels as part of Sprint 1/2 generalization owned by Area 04.
- `crates/stage-core/src/config.rs`: unchanged transport config; plan records only non-secret
  host configuration digest. `crates/stage-core/src/evidence.rs`: Area 09 v2 bundle owns hashes,
  attempts, artifacts, capture index, redaction markers.
- `stage.example.toml` / docs: add generic `examples/` sample app (not Glance-specific).

Sequencing: Sprint 1 schema+validator+plan+lock in `stage-core` → CLI/RPC wiring → executor
semantics (hooks/retries/captures/artifacts) with Area 04 → init templates/probes in Sprint 3 →
parity/fault tests in Sprints 4–5.

## 7. Test and acceptance plan

Unit (Linux, no Mac/SSH): table-driven schema cases for every error code; YAML duplicate-key,
alias, tag, multi-doc rejection; path escape/symlink/case-collision tests; DAG ordering/cycle/
missing dependency; timeout/retry bounds (max 2); profile resolution and console-safety
incompatibility refusals plus fidelity-requirement failures; protected-label refusal with Area 06
fixture; plan hash stability across YAML comments,
key order, formatting and machine/env changes; plan hash changes on args/timeout/requires/profile/
lock; lock current/missing/stale/frozen; plan JSON validates against `plan-v1.schema.json`; secret
references never materialize values in plan/lock/evidence; deterministic error ordering.

Acceptance (macOS lab, generic sample app, no app-specific assumptions): same manifest passes in
Shadow/Twin/Bare with byte-identical normalized test plans except mode/capability envelope and
recorded fidelity/mechanism/host-fact results; `capability.missing` produces refusal before any session/lease/account
operation; setup failure skips all tests while teardown runs; teardown runs on timeout, SIGINT
and daemon-restart and teardown failure yields exit 70 with work result preserved; retry policy
retries only listed exit codes/timeout and flags flakes; required artifact missing fails attempt;
`on_success`/`on_failure` captures run only on matching outcome and never mask the verdict;
`--frozen` refuses a modified test script; `--probe` does not change `plan_hash`; 100-repeat plan
run is deterministic; test scripts receive no `STAGE_MODE` or Shadow vars.

Exit criteria: all error codes covered by a test; two independent runs on different hosts produce
identical `plan_hash`; no secret value appears in any generated artifact (grep gate); cross-mode
execution parity suite green for the generic sample.

## 8. Sprint mapping

- **Sprint 0:** freeze Stagefile v1 schema + canonical hash contract + error codes with Areas
  01/02/06; choose YAML parser; publish JSON Schemas.
- **Sprint 1:** implement `stagefile` module, `stage plan`, `stage lock`, `stage validate`;
  Stagefile parser/validator/lock acceptance tests; integration with `profile.rs`.
- **Sprint 2:** daemon RPC plan/test contracts, `--json`/NDJSON plan output, `plan_hash` checks,
  secret reference resolution boundary and redaction tests.
- **Sprint 3:** `stage init` templates, generic examples, Stagefile-driven setup/doctor
  integration, profile export.
- **Sprint 4:** execution semantics parity (hooks, timeouts, retries, captures, artifacts,
  locale/display/fixture env) across Shadow/Twin/Bare.
- **Sprint 5:** fault-injection tests (interrupted cleanup, disk pressure, daemon restart,
  secret redaction, stale plan, symlink races), lock/plan hardening.
- **Sprint 6:** schema compatibility/freeze review, docs, migration notes from `stage.toml`
  gate scripts to generic Stagefiles.

## 9. Risks, resolved decisions and dependencies

- **Dependencies:** Area 02 must publish the closed `CapabilityId` set and capability result/fidelity model;
  Area 06 must publish the protected-label list and Bare trim validator; Area 04 must guarantee
  supervisor teardown/timeout semantics and workspace mount; Area 09 defines evidence artifact
  layout and redaction. Stagefile cannot finalize capability/mode refusal details before those.
- **Resolved decisions:** (1) YAML parser `serde_yaml_ng` (or a maintained vetted YAML 1.2
  equivalent, no aliases/custom tags) selected with lockfile/deny review; (2) `run` is executable
  path + argv only (no inline shell; kernel shebang allowed) for v1; (3) `secrets` supports
  `host-env`, `file` and read-only `keychain` in v1, with host Keychain preferred for stage
  credentials; (4) setup runs once per mode execution (each mode has its own session/workspace);
  (5) lock `files` includes app bundle digest only when `expected_sha256` is set; (6) plan-time
  probing remains opt-in (`--probe`) so offline planning works in CI; (7) shell adapter scripts
  are test bodies (no `stage up/down` orchestration) and `stage test` owns lifecycle.
- **Risk:** over-constraining v1 with `deny_unknown_fields` makes additive adoption noisy; kept
  because fail-closed beats silent typos, with `x-*` escape hatch and one-version deprecation
  policy. **Risk:** retries on stateful GUI tests can hide flakiness; mitigated by explicit
  retryable codes, max 2, flake flag, flake-tainted runs excluded from clean certification and
  evidence for every attempt.
