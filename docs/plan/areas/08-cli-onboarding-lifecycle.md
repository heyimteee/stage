# Area 8 — CLI, onboarding, installation, upgrade/uninstall and developer workflow

## 1. Scope and objectives

This area owns the `stage` command tree, output/exit contracts, configuration discovery, first-run
and `init`, provisioning, Bare Recovery guidance, packaging/upgrade/uninstall, migration from v0,
and developer docs/completions. The GUI is deferred; the CLI and its JSON/NDJSON contracts are
the reference client for the future GUI and agents.

Guaranteed outcomes:

1. A new developer can install from a signed artifact on a Mac, run `stage doctor`, scaffold a
   generic project, plan, test, inspect evidence, and uninstall without hidden state or reading
   source.
2. Every operation is scriptable with deterministic JSON, stable exit codes and remediation;
   prompts are TTY-only convenience.
3. Stage never changes SIP automatically, never installs a broad helper, never runs a privileged
   operation without an allowlisted plan and approval/consent, and never exposes secrets.
4. Twin is the default; Shadow needs opt-in plus per-run consent; Bare is explicit operator opt-in
   with manual Recovery steps and a verified restore path; `stage test` owns managed lifecycle.
5. Legacy configs/commands work through a declared compatibility window with stderr-only warnings.
6. **v1 host support is macOS-only and local**: CLI, `staged`, `stage-viewerd`, `stage-driverd`,
   `stage-helper` and `stage-guard` all run on the Mac. Linux remains dev/CI for pure
   `stage-core`/fake-backend tests, not a shipped runtime or remote SSH control plane.

## 2. Non-goals and deferred items

- GUI screens, menu-bar app, live-view layout and GUI-only setup wizards (only the RPC/JSON/data
  contracts they will consume are defined here).
- Automatic SIP modification, automatic reboot into Recovery, or unattended privileged helper
  upgrades.
- Cloud accounts, telemetry upload, remote hosted runners, Windows/Linux target execution, remote
  SSH control plane, or a plugin marketplace.
- Designing the Stagefile schema, mode/RPC semantics, error taxonomy or evidence schema; those
  belong to Areas 1–4, 6, 7 and 9. This plan consumes their contracts.

## 3. Normative requirements

- **MUST** support `init`, `modes`, `plan`, `lock`, `validate`, `doctor`, `up`, `test`, `exec`,
  `shot`, `logs`, `events`, `metrics`, `evidence`, `down`, `profile`, `security`, `sip`, `trim`,
  `permissions`, `approvals`, `lease`, plus `setup`, `recover`, `uninstall`, `config`,
  `completions`, `man`, `version` (advanced ops may remain hidden aliases where documented).
- **MUST** keep stdout machine-readable only (human diagnostics/progress on stderr); `--json`
  emits the Area 01 result/error envelope; `--json-events`/`--ndjson` emits Area 07/09 v2 event
  records ending in one `type:"result"` envelope.
- **MUST NOT** prompt when stdin is not a TTY or `--non-interactive`/`--yes`/CI is set; fail with
  `config.interactive_required` (exit 2) and remediation instead.
- **MUST** keep exit codes exactly as Area 01 §4.3; errors carry `code`, `class`, `message`,
  `remediation`, `retry`, optional docs ref. No exit 76/130.
- **MUST NOT** let project files override host identity/config, secret paths, helper settings,
  evidence roots or policy; only user config/flags may (trust boundary). Project settings live in
  `Stagefile.yaml`, never in a separate project `stage.toml`.
- **MUST** keep config/state/cache/evidence/runtime in XDG roots with documented overrides and
  provenance in `stage config show --json`.
- **MUST NOT** modify SIP, suspend the restore guard, or run privileged helper ops without an
  allowlisted plan and approval/consent; mutations support `--dry-run`.
- **MUST** ship universal macOS artifacts signed with a local stable self-signed code-signing
  identity created/reused at install (owner's login keychain or Stage-owned keychain; no Developer
  ID or notarization) for a macOS-only runtime, and verify identity presence/validity, signatures,
  helper/guard identity, TCC grant state and package receipts in `doctor`.
- **MUST** make `uninstall` inventory-driven, idempotent and split from `--purge`/`--remove-accounts`.
- **SHOULD** generate completions/man pages from clap definitions and expose `version --check`
  without silent self-update.
- **MUST** make `stage test` the managed one-shot lifecycle entry (plan → lease → up if needed →
  tests → evidence → down/cleanup); test scripts never call `stage up`/`down`/lease themselves.

## 4. Contracts and data models

### 4.1 Command tree

```
stage [global flags] <noun> [subcommand] [flags]
  version [--check] | init | modes | plan | lock | validate | doctor [--offline|--online|--deep|--bundle OUT|--fix] [--mode M]
  up [--mode M] | down [--force] | status | test [NAME...] [--all] [--mode M | --modes a,b,c] [--timeout D] [--detach]
  exec [--mode M] [--timeout D] [--apply|--readonly] -- <argv...>
  shot [--mode M] OUT | logs [--component daemon|run] [--run ID] [--test ID] [--follow] [--since D] [--mode M] [--format ndjson]
  events [--since SEQ] [--run ID] [--category C] [--follow] [--format json|ndjson] | metrics [--json]
  evidence list|show ID_OR_PATH|verify ID|artifacts ID|measurements ID|export ID --out F|import FILE|prune|pin/unpin|compose
  profile validate|catalog|preset|diff|plan
  security audit [--json] | sip status | trim catalog validate | trim plan
  permissions [--dry-run]
  setup daemon|runner|helper|account|bare [--dry-run]
  recover [--mode bare] [--status|--restore|--verify-login] [--dry-run]
  approvals list|request|approve|deny | lease ... (advanced; approve/deny human-only)
  config show|validate|migrate|path
  uninstall [--dry-run] [--purge] [--remove-accounts] [--yes]
  completions SHELL | man [--out DIR]
  daemon [--foreground]  # hidden legacy alias for staged; not in help after one release
```

Global flags: `--config PATH` (host config), `--file PATH` (Stagefile), `--profile NAME|PATH`,
`--mode shadow|twin|bare`, `--format human|json|ndjson`, `--json` (alias `--format json`),
`--json-events`/`--ndjson`, `--quiet`, `--verbose`, `--no-color`, `--non-interactive`, `--yes`,
`--dry-run`, `--timeout D`, `--cwd PATH`, `--log-level`, `--no-update-check`, `--detach`,
`--idempotency-key KEY`. `--json` wins over `--format`; conflicting flags exit 2.

Command semantics: `init` only scaffolds project files and never mutates the machine. `modes`
reports mode availability, isolation/SIP/memory metadata and capability results (`available`,
`fidelity`, `mechanism`, `observation_source`, `reason`, `observed`) without side effects.
`plan` resolves Stagefile + mode + capabilities and prints normalized plan/diffs/refusals, no
mutation; `lock` writes `Stagefile.lock`; `validate` validates Stagefile offline. `doctor` is
read-only unless `--fix` for safe user-scope repairs; `--bundle` writes diagnostics, `--deep` runs
integrity checks; exit reflects the failing checks' Area 01 class (never a hardcoded 5). `stage
permissions` is the owner-initiated setup step: it triggers macOS prompts for Stage's own
permissions (Accessibility for AX actions and frontmost/key observation, Screen Recording for
capture, Input Monitoring for the listen-only owner-input detector) and the app under test's
declared permissions, detects ad-hoc-signed apps (grants reset each rebuild) and recommends a
stable signing identity; real runs preflight grants and refuse before launch with remediation
"run the permission setup". `stage up [--mode M]` is idempotent; `down` releases
leases/sessions and restores Bare overrides;
`down --force` requires human/approved force if jobs are active. `test` is managed lifecycle,
returns verdict `pass|fail|error|not_run|timeout|cancelled|incomplete` in JSON and maps a product
test failure to exit 1 (cleanup failure 70). `logs` reads prior runs/daemon; `evidence show latest`
resolves newest bundle. `exec` runs a guarded stage-account job against a ready stage (no MCP).
Advanced ops preserve v0 behavior under documented names; `stage compose` is a hidden alias of
`stage evidence compose`.

### 4.2 Output envelopes

All single-response `--json` outputs use the Area 01 result/error envelope:
`schema_version:1`, `ok`, `run_id`, `operation`, `stage_version`, `mode`, `attempt`,
`result` (operation payload), `warnings[]`, `cleanup`, `partial_state`, `evidence`; failures add
`errors[]`, `primary_error_id`, `error` (message alias) and `error_code` legacy hint. There is no
second `stage.cli/v1`/`data` envelope. Streaming commands emit Area 07/09 schema-version-2 NDJSON
events (`schema_version:2`, monotonic `seq`, `ts`, `type`, category, data) ending in one
`type:"result"` record carrying the same envelope; human rendering derives from the same data and
never invents facts. Errors are redacted per Area 9.

### 4.3 Configuration discovery and precedence

`Stagefile.yaml` discovery is Area 03 (`--file` > `STAGE_FILE` > filenames upward); host config
is user-scope only, never project-local. Precedence for CLI host config:

1. CLI flags (`--config`, `--mode`, `--profile`, `--file`).
2. Environment: `STAGE_CONFIG`, `STAGE_MODE`, `STAGE_MODES`, `STAGE_PROFILE`, `STAGE_FILE`,
   `STAGE_HOME` (relocates all XDG roots for tests/CI), `STAGE_NON_INTERACTIVE`, `STAGE_NO_COLOR`,
   `XDG_*`. CLI mode/profile env applies only to the CLI invocation and is never injected into
   tests (Area 02).
3. User config: `$XDG_CONFIG_HOME/stage/config.toml` (default `~/.config/stage/config.toml`).
4. Legacy fallback: `~/.config/stage/stage.toml` (read-only compatibility, deprecation warning;
   legacy `[mac]/[stage]/[shadow]` mapped on macOS; remote/SSH keys are ignored with warning).
5. Built-in defaults (safe: mode twin, Shadow disabled, Bare disabled).

Explicit `--config` must exist (exit 2). A project-local `stage.toml`/`.stage/config.toml` is not
a supported config layer (Area 03); legacy project files may be migrated manually with
`stage config migrate` and host/privileged keys always yield `policy.config_scope_violation` (97)
or `config.option_conflict` (2) as appropriate. `STAGE_HOME` repoints config/state/cache/data/
runtime for hermetic acceptance tests.

State roots: config as above; state `$XDG_STATE_HOME/stage/` (`install.json`, `onboarding.json`,
logs); cache `$XDG_CACHE_HOME/stage/`; data `$XDG_DATA_HOME/stage/evidence`; runtime
`$XDG_RUNTIME_DIR/stage/` (socket `control.sock`, locks, sessions). `install.json` records
channel, version, artifact hashes, Stage self-signed code-signing identity (name/fingerprint and
keychain location), helper/guard identities, installed paths, service labels; `onboarding.json`
records completed steps, permission-setup grant state, operator Bare consent record (disclosure version/hash,
posture, profile/catalog hashes, macOS build) and restore-guard manifest hash (never secrets or
raw consent prose). Secrets live in macOS Keychain (default) or a `0600` file referenced by user
config, never serialized in JSON, plans, lockfiles, logs or evidence.

### 4.4 Exit codes and remediation classes

Exit codes are closed by Area 01 §4.3 (same in all modes/commands); no 76 or 130:

| Exit | Class / meaning | Typical canonical codes |
|---|---|---|
| 0 | Success / tests passed / cleanup verified | — |
| 1 | `product_failure` (test/app failed assertion/crashed/hung) | `test.assertion_failed`, `test.app_crashed`, `driver.stale_ref` |
| 2 | `user_error` (usage, manifest/config, option, selector, non-interactive prompt) | `config.usage_invalid`, `config.stagefile_invalid`, `config.option_conflict`, `config.interactive_required` |
| 3 | `environment_failure` legacy `session.not_up` only | `session.not_up` |
| 4 | `environment_failure` legacy capture broken | `viewer.capture_broken` |
| 5 | `harness_failure` (adapter/setup/internal/evidence integrity) | `test.setup_failed`, `harness.internal_error`, `harness.evidence_schema_invalid` |
| 6 | `environment_failure` default (daemon/helper/disk/SIP-change/session/auth) | `daemon.unavailable`, `host.disk_pressure`, `session.start_failed`, `session.account_locked` |
| 7 | `capability_failure` (host-fact/fidelity/mode/SIP availability) | `capability.missing`, `capability.mode_unavailable`, `capability.sip_posture_mismatch` |
| 8 | Reserved; never emitted | — |
| 9 | `cancelled` with clean cleanup (SIGINT/SIGTERM/cancel) | `cancel.requested`, `cancel.shutdown` |
| 70 | `cleanup_failure` (overrides primary exit; work verdict preserved) | `cleanup.teardown_failed`, `cleanup.incomplete`, `cleanup.label_restore_failed` |
| 97 | `policy_refusal` (approval/consent/guard/lease/mode/peer/scope/protected label) | `policy.approval_required`, `policy.consent_missing`, `policy.lease_conflict`, `policy.protected_label` |
| 98 | `timeout` (operation/test) | `timeout.operation`, `timeout.test` |

Preserve only the documented legacy command aliases/exits that map onto this table. Every error
renders `code`, `class`, message, remediation steps (copy-pasteable argv), docs link and
`retryable`/`retry` decision; `--json` embeds the same Area 01 envelope. Signals: SIGINT/SIGTERM
run cancel/cleanup and exit 9 if clean, else 70.

### 4.5 Onboarding, provisioning and lifecycle state

Onboarding state machine per user: `uninstalled -> installed -> daemon_ready -> doctor_passed ->
permissions_granted -> project_initialized -> runner_ready -> account_ready (helper_ready for
privileged ops) -> mode_enabled -> first_run_passed`. Steps are resumable and cached with version/hash; `doctor`
recomputes facts rather than trusting cached state. `stage init` writes Stagefile v1,
`tests/example.sh`, fixture directory, `.gitignore`, and validates with `stage plan`; never
overwrites existing files without `--force`, and interactive prompts always have non-interactive
defaults (`--template basic|app|empty`, `--name`, `--mode twin`).

`stage setup` subcommands (all local to the Mac):

- `daemon`: install/refresh the per-user `staged` LaunchAgent, start it, verify
  `$XDG_RUNTIME_DIR/stage/control.sock`; no root.
- `runner`: install/update the local in-session runner and `stage-driverd`/probes (replaces the
  legacy remote target install; legacy `install --mac-dir`/`setup target` become hidden aliases).
- `helper`: install the signed, allowlisted privileged helper and `stage-guard` pre-login
  LaunchDaemons through the signed package or explicit admin-authorized operation; `--dry-run`
  prints the plan and allowlisted operations; never a root shell.
- `account`: provision a non-admin test account (`uid >= 502`, distinct from console user) via
  allowlisted helper op/approval, seed golden home, store credential in Keychain (or 0600 locator
  fallback); `--dry-run --json`.
- `bare`: Bare onboarding (§4.7), operator-driven.
- `permissions`: owner-initiated local-TTY-only TCC setup (also `stage permissions` and `stage
  doctor` remediation; never via MCP/agents) for Stage's own permissions (Accessibility, Screen
  Recording, Input Monitoring for the listen-only owner-input detector) and the app under test's
  declared permissions; resulting grants are real (`native`); detects ad-hoc-signed apps and
  recommends a stable signing identity (Apple Development or local self-signed), never hiding it.

`stage init` guides the user to `doctor`/`setup`/`permissions`, but never performs privileged or
prompting steps implicitly.
First run with no Stagefile: `stage` (no args) prints a short orientation plus `stage doctor`;
`stage status` exits 2 with `config.not_initialized` and remediation; no auto-create files.

### 4.6 Install, update, upgrade, uninstall and channels

Supported packaging (macOS-only v1): universal2 `.pkg` (recommended), tarball + SHA-256, Homebrew
tap formula/cask, and developer builds (`cargo build/install`, no helper install unless
requested). Linux dev/CI builds are source-only and not shipped. Packaging pipeline: universal2
build, hardened runtime, local stable self-signed code-signing identity created/reused at install
(in the owner's login keychain or a Stage-owned keychain) signing `stage`, `staged`,
`stage-viewerd`, `stage-driver`, `stage-helper`, `stage-guard`, pkg receipt, SBOM/checksums, and a
`stage doctor` check for `codesign` identity presence/validity, TCC grant state and package
receipt. There is no Developer ID and no notarization.

`stage version --check --json` reports channel, latest version, release URL and availability;
nothing downloads silently. `stage upgrade` (or package-manager guidance) refuses while daemon or
runs are active; it updates user binaries/service after `down`, re-signs with the same local
self-signed identity (so TCC grants persist across updates), and requires reinstalling the
helper/guard via signed package (identity pinned in `install.json`, mismatch fails closed).
Rollback keeps the previous binary until a successful `doctor`.

**Scoped installer bootstrap (ticket #5, replaced by #13):** developer/local installs use the
root-owned minimal `stage-install` binary (only `install-helper`, `uninstall-helper`, `status`,
each with `--plan`) with a packaging-supplied install config. Artifacts live under a root-only
system tree such as `/Library/PrivilegedHelperTools/<label>/` (never `/usr/local`, homes or temp
dirs); every existing ancestor is lstat-validated (real directories only, root-owned, no
group/other write) before planning, execution, status or doctor checks. The single passworded
bootstrap command is `sudo <stage-install> --config <install-config.json> install-helper`; it
reads each source once into a root-only 0700 staging directory, verifies signatures on the staged
copy (`codesign --verify --strict -R=<pinned requirement>`, identifier, leaf-certificate SHA-256
and observed CDHash), writes the same bytes and re-verifies installed artifacts. It installs the
installer/helper (`0555 root:wheel`), pins trust anchor/layout (`0444`, layout digest pinned in
the trust anchor), LaunchDaemon plist (`0644`) and a `visudo -cf`-validated
`/private/etc/sudoers.d/<label>` drop-in (`0440 root:wheel`, atomic move; macOS `/etc` is a
symlink to `/private/etc` and ancestor checks require the real path) granting the configured owner
NOPASSWD only for that installer binary with those three verbs. A high-risk approval requires the
owner's password via the separate `sudo <stage-install> approve <digest>` verb, deliberately NOT
listed in the NOPASSWD drop-in; it writes a bound single-use approval into the root-only helper
store. The LaunchDaemon starts the helper channel with `--serve --socket <root-owned helper.sock>
--owner-uid <owner_uid> --state-dir <root-only state dir> --stage-account <name> --stage-uid
<uid>`; clients verify the server peer uid is root, and the helper authorizes owner/root peers,
binds every account-targeting operation to the configured stage account/uid and re-observes
name↔uid/non-admin/console-distinct directory state per request. The helper state dir chain is
created root-owned 0700 by the install plan and verified by status, which also pings the helper
channel and checks the policy/stage binding receipt. Subsequent `sudo` maintenance uses those verbs without a
password; `uninstall-helper` boots out the label, removes helper/installer/trust anchor/layout
/plist/drop-in/socket and verifies absence, and `status`/`doctor` (via `--install-layout`,
`[stage].install_layout`, or `--config`) check installer/helper signatures, ownership, modes and
sudoers drift. The installer rejects any other verb, non-root/direct invocation, wrong sudo
owner, untrusted executable metadata and signature-policy failures
(`policy.helper_identity_mismatch`, exit 97). Ticket #13 replaces this path with signed
package/self-update using the same `SignedArtifactPolicy` and removes the sudoers drop-in; #5
accepts an existing local self-signed identity by config and does not create one.

**Helper channel, approvals, baseline and local setup (ticket #5):** the helper accepts only
typed allowlisted operations over its root-owned Unix socket (owner-only 0600); `Plan` is
read-only and returns an `approval_digest` for high-risk operations, and `Execute` consumes an
unused approval record bound to the operation's normalized arguments and helper policy digest
before side effects and returns a verified platform receipt. There is no approval action on the
channel: approvals are granted only by the password-gated `sudo <stage-install> approve <digest>`
verb. The helper's read-only Plan persists the human-readable pending request (operation, target
account/uid, effects, argv, policy version/digest, expiry); the requesting CLI prints the same
summary plus exact command, and `approve` loads that pending request from the root-private store,
prints the summary, and requires typing the digest on `/dev/tty` (no TTY = refusal, never stdin)
before writing the single-use record and consuming the pending request. Caller-supplied
approvals files/ids are removed.
`lifecycle up` snapshots the baseline before mutating via the helper and persists its epoch in the
journal; `down` restores/verifies against that snapshot and refuses with `daemon.recovery_required`
when no snapshot exists for the session epoch. `snapshot-baseline` persists the observed
disabled-label set under the root-private helper state dir; `restore-baseline` enables/disables
only the delta and verifies the exact observed set before returning; `verify-baseline` confirms
protected labels are enabled and observed overrides equal the snapshot. Account uninstall and
rollback verify the account/home are absent. `stage setup daemon/account` execute the planned
write/remove/command/verify steps through store primitives and planned modes (no `/bin/rm`),
observe the daemon socket ownership/absence and label state, return receipts, and roll back setup
on failure. `stage selftest --enable-selftest` requires a clean healthy preflight (down stage, no
taint/lease/viewer/recovery/stale locks/failed checks), verifies real provisioned account/golden
home and console session/uid are unchanged via host probes, and persists evidence on failure as
well as success. Host config `[stage]` carries helper/viewer paths, panel probe argv, golden/
profile tokens, prelogin labels, viewer grace and install layout; `STAGE_*` behavior/path env
reads are policy-banned outside the documented selector allowlist.

**Legacy v0 topology gate:** host topology is a typed decision derived only from config, never
from daemon reachability. A `[mac]` section with `ssh_host` selects remote-controller (v0 SSH
transport) for commands that use it (`up/down/exec/status`, ...); absence selects local v2. A
local-v2 command with no daemon returns canonical `daemon.unavailable` and never spawns
ssh/osascript; local-daemon-only ops (`runs`, `logs`, `selftest`, `daemon`) under a
remote-controller config return canonical `config.option_conflict`. There is no legacy opt-in
flag. The legacy paths and policy baseline entries are tracked for removal after v2 lab
acceptance in `docs/plan/legacy-v0-removal.md`.

`stage uninstall`:

1. Build inventory from `install.json` and package receipt; `--dry-run --json` lists files,
   services, sockets, accounts and XDG paths.
2. Refuse if sessions/runs/leases are active unless explicitly forced after cleanup.
3. Stop/remove user daemon, completions, man pages and binaries (package-manager-owned files are
   left to the package manager).
4. Helper removal only via signed package/authenticated uninstaller; account removal only with
   `--remove-accounts` after golden-state verification. Console user is never touched.
5. Default keeps config/evidence and prints locations; offer to remove the local self-signed Stage
   code-signing identity from its keychain (never silently; preserves grants if kept); `--purge`
   removes XDG state/cache/evidence/config after confirmation or `--yes`.
6. Emit a verification report of remaining processes/sockets/accounts/consent flags/identity.
   Re-running succeeds with `already_uninstalled`.

### 4.7 Bare Recovery onboarding, verification and restore

Bare is never enabled automatically. `stage modes --json` reports Bare as `available: false`
with `sip_requirement` when `csrutil status` lacks `--without fs`; `stage doctor --mode bare`
prints exact manual Recovery steps and never runs `csrutil` itself. Flow:

1. **Disclose**: `stage setup bare --dry-run --json` returns isolation/SIP/memory/limit metadata
   (target ≤550 MB active, interim ≤600 MB; measured before availability), protected login-quorum
   label policy, restore-guard behavior and the exact manual command
   `csrutil enable --without fs` (run by the user from macOS Recovery).
2. **Accept (operator-only)**: `stage setup bare --accept` requires a local interactive TTY and
   explicit consent phrase bound to the disclosure version/hash, posture, profile/catalog hash and
   macOS build, recorded in `onboarding.json`. Agents/automation cannot create consent; `--yes`
   and `--accept-bare-risk` alone never bypass interactive operator consent. Future automation
   may consume a pre-existing valid consent record, not create one.
3. **Verify**: after user reboot, `stage setup bare --verify` checks SIP posture
   `custom_without_fs`, helper/guard signature/identity, Bare profile validation against Area 06
   protected catalog, login-safe record and restore-guard readiness; failure returns 7 (SIP/
   capability) or 97 (consent/policy) with remediation, no apply.
4. **Plan/run**: `stage plan --mode bare` shows exact trim overrides and restore manifest;
   `stage up --mode bare`/`stage test --mode bare` (existing valid consent) snapshots baseline,
   writes the journal/restore manifest atomically, applies the validated profile, and on any
   failure/timeout restores baseline before returning.
5. **Restore guard**: `stage-guard` (signed LaunchDaemon shipped with the helper) restores only
   the recorded baseline of Stage-owned overrides, never arbitrary labels, at boot before login
   and on demand. `stage recover --mode bare --status|--restore` works offline (no daemon
   dependency); `--verify-login` requires repeated `down -> up -> down` cycles plus a fresh-login
   check (≥3 CI, ≥10 soak/release) and records the result in evidence. `stage down` restores
   normally. Disabling Bare or restoring full SIP is a manual Recovery action; Stage prints the
   command and verifies it afterward.

### 4.8 Docs, completions and examples

Generate shell completions (`stage completions bash|zsh|fish|powershell`) and man pages from the
same clap definitions; package them and expose `stage man`. Documentation includes quick start,
generic Stagefile reference (owned by Area 3), mode/capability-fidelity catalog, Bare Recovery runbook,
troubleshooting-by-error-code table and migration guide. `examples/` contains only generic
projects (a minimal `.app` or shell test and a UI-test fixture) with no product-specific names;
the reference product profile is an optional plugin fixture, not a dependency.

### 4.9 Legacy migration and compatibility

- Config: `stage config migrate --dry-run` maps legacy `[mac]/[stage]/[shadow]` from
  `~/.config/stage/stage.toml` to v2 `config.toml` on macOS (drops remote SSH/VNC target keys with
  warning), keeps Shadow off, backs up the legacy file and never auto-migrates during unrelated
  commands.
- Commands: maintain hidden aliases for one major version with stderr deprecation warnings:
  `install --mac-dir`/`setup target` → `setup runner`; `run` → `test`; `shadow *` →
  `--mode shadow` flows (or explicit `up/test`); `profile` → profile/mode commands; `compose` →
  `evidence compose`; `stage daemon` → hidden foreground `staged` alias; `approvals`, `lease`,
  `stages`, `events`, `helper` remain advanced ops.
- JSON: legacy `ok`/`error`/`error_code` fields remain present alongside the Area 01 envelope
  when `--legacy-json` or a legacy alias is used; exit codes map to Area 01. Legacy env
  (`STAGE_CONFIG`, in-app adapter contract env `STAGE_SHADOW*` for target app) remains honored; `STAGE_MODE` for
  CLI invocation is never forwarded to tests; removed only in a documented major release.

## 5. Failure handling and edge cases

- **Config invalid/missing**: exit 2 with path, parse span and fix; never silently default.
  Legacy-only config works with a stderr warning. Project-local host/privileged config is refused
  with `policy.config_scope_violation` (97) or `config.option_conflict` (2), no merge.
- **Daemon unavailable**: `daemon.unavailable` exit 6 with exact setup command/log path;
  `doctor` still reports offline. Stale sockets are reported, not removed while owned.
- **Helper/guard missing/outdated/unsigned or approval pending/denied**: `policy.approval_required`
  (97) or `policy.helper_identity_mismatch` (97), request id and `stage approvals` command; never
  escalate.
- **Bare SIP insufficient, consent invalid, or restore manifest corrupt/missing**: exit 7/97
  before apply; restore guard fails closed keeping baseline labels; `stage recover --mode bare
  --restore` repairs from the verified snapshot or guides Recovery. Interrupted apply leaves the
  guard armed.
- **Uninstall with active run or interrupted**: refuse with policy/environment codes (97/6);
  resume from inventory; missing receipt falls back to manifest checks and reports unowned
  leftovers.
- **Non-TTY prompts**: every prompt has a flag; missing flag exits 2 (`config.interactive_required`)
  naming it. `--yes` never accepts Bare risk/consent or purge; first Bare consent requires
  operator TTY. Disk-full/permission preflight via `doctor`; writes atomic tmp+rename; cleanup
  retains a diagnostic pointer; failed cleanup exits 70 with partial state.

## 6. Implementation plan

| Component | Change | Reuse |
|---|---|---|
| `crates/stage/src/cli/` | Split `main.rs` into `cli/{mod,output,exit,config,templates,setup,recover,uninstall,compat}.rs`; clap derive tree for new nouns + hidden aliases | Existing `Cli`/`Cmd` clap patterns in `main.rs`, `out()` and `main()` error mapping |
| `stage-core/src/config_v2.rs` | Layered resolution with provenance, project trust boundary, XDG/`STAGE_HOME`, legacy adapter, `--json` schema | Extend `config.rs`, `expand()`, validation, temp-dir tests |
| `stage-core/src/onboarding.rs` | State machine, consent records, install manifest, repair/resume | `registry.rs`/`approvals.rs` atomic store patterns |
| `stage-core/src/install.rs` | File/service/account inventory, uninstall planning, package receipt parsing | `helper.rs` allowlist/plan, `export.rs` redaction |
| `stage-core/src/migrate.rs` | Legacy command/config mapping and warnings | v0 config/profile structs |
| `crates/stage/src/setup.rs` | Service install (macOS LaunchAgent only), helper/guard pkg/approval flow, local runner install, account provisioning | `mac.rs::install`, `crates/staged`, `stage-helper`/`stage-guard` plans, `stage-driver` |
| `crates/stage-core/src/recover.rs` | Bare restore manifest, offline status/restore, verification recipe | Area 6 protected-label catalog; `lease.rs` atomic/guard style |
| `packaging/` | universal2 build, local stable self-signed identity create/reuse/re-sign/uninstall scripts, pkg, Homebrew formula, tarball, completions/man generation, CI gates | `Cargo.toml` workspace, `mac/` assets |
| `examples/` + docs | Generic init templates, runbooks, error-code reference | `stage.example.toml` replaced by generic example |

Sequencing: S0 locks exit/output/config contracts with tests; S1 lands CLI split, config v2,
`init`/`modes`/`plan`/`lock`/`doctor` + compat shims; S2 completes `logs`/`events`/`metrics`/
`evidence`/NDJSON and daemon wiring; S3 adds `setup`/Bare recovery/first-run/completions/man/
examples; S4 aligns mode flags and capability errors; S5 adds fault-injection UX/redaction; S6
completes macOS packaging, upgrade, uninstall, migration and clean-machine acceptance.
Dependencies: Area 1 error codes, Area 2 mode metadata, Area 3 Stagefile/init templates, Area 4
service/RPC contracts, Area 6 Bare guard/protected catalog/consent, Area 7 RPC/MCP ops, Area 9
evidence/log privacy, Area 10 test harness.

## 7. Test and acceptance plan

- **Unit/golden**: help snapshot, JSON schemas for commands/errors, exit-code matrix, config
  precedence/provenance and project-scope refusal, Stagefile discovery, migration fixtures, init
  overwrite/idempotence, uninstall inventory planning; fake `STAGE_HOME`/temp dirs, no personal
  host config.
- **PTY/scriptability**: prompts only on TTY with flag equivalents; `--json` stdout pure Area 01
  envelope; SIGINT during `up`/`test`/`uninstall` cleans up and exits 9 (or 70 if cleanup fails);
  timeout 98; product test failure 1; cleanup failure 70; retryable flags; NDJSON final result.
- **Fault injection** (shared cases with Area 10): daemon down/stale socket, helper missing/
  unsigned/mismatch, approval denied, disk full, corrupt restore manifest, interrupted Bare
  apply/uninstall, missing receipt, active run blocking uninstall, cleanup step failure 70.
- **macOS acceptance (clean VM snapshots, no dev tools/host config)**: (1) install from local
  self-signed pkg and tarball; verify identity creation/reuse, signatures, receipt and `stage
  version --json`; (2) `stage doctor --json` reports missing pieces, identity presence/validity
  and TCC grant state with remediation, no mutations; `stage permissions` triggers Stage/app
  prompts (including ad-hoc app detection/stable-identity recommendation), real runs preflight
  grants and never prompt; (3) `stage init --template app
  --name demo --non-interactive --yes`; (4) `stage plan --mode twin --json`; (5) provision
  daemon/runner/account, `doctor` exits 0; (6) `stage test --all --mode twin --json`, `up`/`shot`/
  `logs`/`evidence show latest`/`down` with stdin `/dev/null`, managed test leaves no session;
  (7) failing test exits 1, cleanup failure 70, timeout 98; (8) Shadow without opt-in/consent
  exits 97; (9) Bare without `custom_without_fs` exits 7, automation cannot create consent;
  operator accepts with TTY then repeated `down -> up -> down` fresh-login cycles (≥3 CI, ≥10
  release) pass with restore guard; (10) upgrade re-signs with the same identity preserving TCC
  grants; `uninstall --dry-run`, then `uninstall --yes`, verifies zero owned
  services/sockets/processes remain, offers identity removal, and a rerun reports
  `already_uninstalled`; `--purge --yes` removes XDG data; (11) legacy config + deprecated
  command warns on stderr and keeps Area 01 exit/JSON behavior.

Exit criteria: schema/exit tests cover all commands; clean-machine flow has zero prompts;
uninstall leaves zero owned services/sockets; Bare never changes SIP or protected labels; no
personal identifiers or hardcoded product paths in templates/docs/tests; all commands local-Mac
with no SSH/network listener.

## 8. Sprint mapping

- **S0**: freeze CLI exit codes, JSON envelopes, config precedence, legacy compatibility matrix.
- **S1**: CLI module split; config v2 + legacy adapter; `init` generic templates;
  `modes`/`plan`/`doctor`; command shims.
- **S2**: full CLI surface (`up/down/test/exec/shot/logs/evidence/status`), NDJSON, non-interactive
  and RPC plumbing.
- **S3**: `setup daemon|runner|helper|account|bare`, onboarding state, first-run, Bare Recovery
  flow, completions/man/docs, generic examples.
- **S4**: per-mode flags and capability/mode-error parity in every command.
- **S5**: fault-injection UX, recovery diagnostics, log/secret redaction, interrupted-cleanup UX.
- **S6**: local-self-signed universal packaging (no Developer ID/notarization), Homebrew/tarball
  channels, `upgrade` re-sign, `uninstall` identity-removal offer, migration guide/tool,
  clean-machine install→init→run→inspect→upgrade→uninstall acceptance, beta fixes.

## 9. Risks, resolved decisions and dependencies

Risks: Stage/helper/guard identity must survive upgrades (stable local self-signed identity
reused at install); TCC grants bind to code signatures and ad-hoc app rebuilds reset them; legacy
script compatibility depends on tested shims; Bare restore guard is security-sensitive (Area 6);
generated docs can drift; operator consent/permission prompts must never be bypassable by
automation.

Resolved decisions: (1) v1 runtime is macOS-host-only and local; Linux is dev/CI only (no Linux
control-plane/SSH channel shipped); (2) binaries are `staged` (daemon), `stage-viewerd`,
`stage-driver`/`stage-driverd`, `stage-helper`, `stage-guard`; `stage daemon` is a hidden legacy
alias; (3) public identifiers/channel names are finalized in packaging docs with generic bundle
IDs and a documented minimum macOS version; no personal identifiers; (4) `stage test` product
failure exits 1 (Area 01), harness exits 5, cleanup 70, timeout 98, capability 7, approval/consent
97, cancelled 9; no 76/130; (5) Bare automation requires a pre-existing operator-created consent
record in `onboarding.json`; `--yes`/`--accept-bare-risk` alone cannot create it; restore guard is
`stage-guard` shipped with `stage-helper` and obeys Area 06 journal/allowlist.

Dependencies: Areas 1, 2, 3, 4, 6, 7, 9, 10.
