# Area 6 — Security, privacy, trust boundaries, SIP policy and Bare trim safety

Status: planning artifact for the Stage grand plan (Area 6 of 10). All paths are relative to the
repository. Examples are generic and contain no environment-specific identifiers.

## 1. Scope and objectives

This area owns the security model and safety invariants that every Stage component must enforce:

- an explicit threat model and trust boundaries for the console user, stage account, daemon,
  privileged helper, test app and agent client;
- a narrow least-privilege helper with no broad root capability and no shell execution;
- read-only SIP posture detection, explicit opt-in Bare disclosure and a hard ban on automatic SIP
  changes;
- a validated trim catalog with clues about risk, scope, mechanism, dependencies and a protected
  login/session/capture label list that validation and the helper both enforce;
- transactional trim apply/restore with a durable journal and a pre-login recovery guard that
  restores baseline overrides before the next login;
- isolated TCC/permission seeding, workspace/data isolation and deterministic cleanup;
- redaction of secrets and personal paths at every output boundary;
- agent misuse boundaries and human-only approvals;
- signed, verifiable install and complete, safe uninstall;
- audit commands and security acceptance tests that make these properties measurable.

Outcome: Stage can run untrusted test apps and be driven by agents without exposing the console
session, weakening the host beyond a declared mode, breaking login or capture, leaking secrets, or
leaving privileged residue.

## 2. Non-goals and deferred items

- **No GUI design.** Approval screens, consent dialogs, security dashboards and onboarding copy
  are deferred; their data comes from the CLI/RPC contracts defined here.
- **No SIP modification.** Stage never invokes `csrutil enable/disable`, writes NVRAM SIP flags or
  automates Recovery Mode. Bare onboarding only detects and instructs.
- **No general-purpose root capability.** No arbitrary command execution, file read/write, launchd
  operation or package installation through the helper.
- **No OS-level sandbox claim for Shadow.** Shadow runs in the console session and remains badged
  `hidden, not isolated`; its boundary is consent, script guard, protected-app policy and snapshots.
- **No multi-tenant host hardening beyond Stage's own users/processes.** Stage protects the console
  user and its own stage accounts; it is not an endpoint security product.
- **No secret vault.** Stage provides isolation and redaction, not credential storage.

## 3. Normative requirements

### Trust and privilege

- **MUST** treat the agent, test app and stage account as untrusted for privilege purposes. The
  console user is the owner; the helper is the minimal trusted computing base.
- **MUST NOT** act on the console account, its home, keychain, session or installed applications
  beyond the owner-initiated permission setup and the local self-signed Stage identity
  created/reused at install (owner login keychain or Stage-owned keychain). All privileged
  operations run only against a registered stage account with `uid >= 502`.
- **MUST** keep the daemon unprivileged and local-only: Unix socket with `0600` permissions,
  peer-credential authentication and no network listener by default.
- **MUST** use only the fixed helper/guard allowlist (§4.2), with shell-free argv,
  re-validation inside the privileged process, human approvals (R21) for high-risk operations, and
  explicit operator consent records for Bare trim.
- **MUST NOT** give the helper a generic `run`, `exec`, `shell`, `read-file`, `write-file`,
  `csrutil`, `tccutil`-global or arbitrary launchd op.

### SIP and Bare

- **MUST** detect SIP read-only (`csrutil status`, with parser versioning) and fail closed on
  unknown output. Never run any SIP-changing command from Stage code, guards, tests or helper.
- **MUST** require Bare mode to be explicit opt-in: host config `[bare].enabled=true` plus a
  per-machine operator-created consent record in `onboarding.json` (not created by agents/
  automation) bound to disclosure version/hash, accepted posture `custom_without_fs`, profile/
  catalog hashes and macOS build, with clear disclosure of SIP posture, isolation, memory target
  and login-safety guarantees. Consent is invalidated by posture/build/profile/catalog change.
- **MUST** require Bare capability only when SIP posture is `custom_without_fs` (filesystem
  protections disabled, all other protections enabled). `full`, `custom_other`, `disabled` or
  `unknown` returns `capability.sip_posture_mismatch`/`capability.mode_unavailable` (7) with
  recovery instructions; no silent fallback.
- **MUST** monitor SIP posture at every lifecycle transition and periodically during runs. A
  mid-run change taints the session (`session.tainted`), triggers restore and reports
  `host.sip_posture_changed`.

### Protected labels and trim catalog

- **MUST** maintain a compiled, versioned protected label/process catalog covering login quorum,
  session, window server, capture and accessibility/input services. **`com.apple.SystemUIServer.agent`
  is verified required** (disabling it causes `SystemUIServerLoginFail` and immediate logout) and is
  protected.
- **MUST** enforce the protected catalog in profile validation, trim catalog validation, apply-plan
  compilation, helper execution and runtime post-checks. A collision is a hard refusal (exit 97),
  never a warning.
- **MUST NOT** trim any label outside the compiled catalog or any protected label, regardless of
  caller-supplied profile, config or helper flag.
- **MUST** make every trim entry declarative with risk class, scope, mechanism, dependencies and
  mode/SIP requirements; arbitrary label lists are rejected.

### Transactional apply, restore and recovery

- **MUST** write a durable write-ahead transaction journal (root-owned helper state) before the
  first trim mutation, recording pre-state, exact steps and target uid.
- **MUST** be idempotent and resumable; step failure rolls back applied steps. `stage down`,
  reset, destroy and error paths always restore the pre-stage baseline and verify it.
- **MUST** require login-safe commit proof (completed login, protected label/process probe and
  capture round-trip) before marking a transaction committed.
- **MUST** ship a signed root recovery guard (`stage-guard`, a LaunchDaemon shipped with
  `stage-helper`) that runs at boot before loginwindow creates the user session and on demand,
  reading only the local journal/baseline (no daemon/network dependency), restoring baseline
  overrides via `restore-trim` if a transaction is uncommitted or overdue. Recovery MUST NOT
  require manual terminal repair; `stage recover --mode bare --restore` is the on-demand path.
- **MUST** pass repeated Bare `down -> up -> down` cycles and fresh-login tests (≥10 in
  soak/release, ≥3 in CI acceptance) before Bare is offered.

### Privacy, isolation and agents

- **MUST** isolate each stage account's home, workspace, keychain, TCC database, LaunchAgents and
  temp files; never copy console secrets or keychain data.
- **MUST** seed isolated-account TCC grants only in the stage user's database for an allowlisted
  service and test-app bundle, with approval, and remove only those rows on cleanup. Never
  directly modify the system or console TCC database; in a shared console session permissions are
  granted only through the owner-initiated `stage permissions` setup (macOS prompts approved by
  the owner), real runs preflight grants and never prompt, and denied/not-determined states may
  be emulated through the in-app adapter for app-handling tests, never presented as OS
  enforcement.
- **MUST** sign Stage binaries with a local stable self-signed code-signing identity created or
  reused at install (owner's login keychain or Stage-owned keychain) so TCC grants persist across
  updates; no Developer ID or notarization; upgrade re-signs with the same identity, uninstall
  offers to remove it, and `doctor`/`security audit` report identity presence/validity and grant
  state.
- **MUST** redact secrets and personal identifiers at every output boundary (events, logs, evidence,
  diagnostics, RPC, errors) using a shared redactor; unknown sensitive fields fail closed.
- **MUST** require human approval not equal to the requester, with expiry, single use and binding to
  stage + operation + normalized arguments + policy version. Human presence for v1 is a local
  interactive TTY confirmation phrase bound to the approval/action digest (or a future GUI
  equivalent); agents can request and observe only and MCP/RPC cannot decide approvals. `--yes`
  never bypasses approval or Bare consent.
- **MUST** verify installer/helper signatures before use, install root-owned non-writable helper
  assets, and make uninstall restore active transactions and remove all Stage-owned residue.

## 4. Contracts and data models

### 4.1 Trust boundary map

| Principal | Trust | Can do | Must never |
|---|---|---|---|
| Console user / human approver | Owner | Configure, consent to Bare, approve R21, run `stage permissions`, kill switch | Have their session, files, keychain or apps touched by Stage beyond owner-approved permission setup and Stage's self-signed install identity |
| Stage account (`uid >= 502`) | Untrusted test identity | Run tests/apps inside its own GUI session and home | Admin rights, console access, other UIDs, machine-wide writes |
| Control daemon (`staged`) | Trusted but unprivileged | Lease, lifecycle, RPC, evidence, approvals, plan compilation | Hold root, bypass helper, trust client-supplied plans |
| Privileged helper | Minimal TCB | Fixed allowlisted root ops after R21 check | Shell, arbitrary ops, SIP changes, console mutations |
| Recovery guard | Minimal TCB | Restore baseline launchd/defaults overrides from journal | Serve network, run tests, mutate beyond recorded baseline |
| Test app / payload | Untrusted | Operate in stage session as stage uid | Escape workspace, seed own TCC, disable services, reach console |
| Agent / CLI client | Untrusted privilege-wise | Request ops, run tests, read redacted output | Self-approve, edit policy/catalog, call helper directly, change SIP |

### 4.2 Helper allowlist (least privilege)

Allowed ops (all take validated stage account/uid and argv vectors only):
`create-account` (non-admin; admin requires approval), `remove-account` (approval),
`seed-golden-home` (pre-login baseline only, protected labels refused), `reset-home-from-golden`,
`apply-firewall` (localhost-only stage rules), `seed-tcc-approval` (approval; allowlisted
service/bundle only; isolated stage-account DB only, never console/system TCC), `snapshot-baseline` (read-only/journal baseline capture),
`verify-account`, `verify-golden-home`, `apply-trim` (only compiled catalog IDs/labels for
registered stage uid, revalidated against protected list; Bare uses the valid operator consent
record as authorization, non-Bare low-risk changes follow approval policy), `restore-trim`
(always allowed for `stage-guard`/owner, never approval-gated so recovery cannot be blocked),
`guard-status`, and `uninstall` (signed local control). Every op returns a plan with exact
argv, never `sh -c`, and refuses unsafe program paths/newlines/shell tokens. Installer pins helper
and guard signature/hash; caller identity is verified via audit token/code-signing requirement.

#### Scoped passwordless sudo bootstrap (ticket #5 decision)

Until signed packaging/self-update lands (#13), privileged helper/installer bootstrap uses one
minimal root-owned `stage-install` binary (path chosen by packaging config, never hardcoded in
logic) with exactly three verbs: `install-helper`, `uninstall-helper`, `status`. Every verb
supports `--plan` dry-run rendering exact files, owners/modes, launchd labels, sudoers drop-in
content and shell-free absolute-tool argv with a sanitized environment. Execution refuses unless
run as root via sudo by the configured owner, and refuses symlinked, non-root-owned, group/world
writable or owner-writable installer binaries (installed mode `0555 root:wheel`; parent chain not
group/world writable). One passworded `sudo <stage-install> --config <install-config.json>
install-helper` bootstrap installs the installer, helper, root-owned trust anchor and layout
(`0444`), LaunchDaemon plist (`0644 root:wheel`), and validates the `/etc/sudoers.d/<label>`
drop-in (0450/0440 root:wheel) with `visudo -cf` before an atomic move into place. The drop-in
grants the configured owner NOPASSWD for only the installer binary with exactly those three
verbs—never helper ops, wildcards or a shell. `uninstall-helper` boots out the label, removes
helper, installer, trust anchor, layout, LaunchDaemon plist and drop-in, and verifies absence.
`status` and `doctor` verify installer/helper ownership, modes, signature identity, sudoers drift
and launchd state.

A reusable `SignedArtifactPolicy` verifies code signatures through a platform seam (macOS
`codesign`/Security; fake verifier on Linux) against a root-owned trust anchor recording the local
Stage identity's leaf-certificate SHA-256, designated requirement, explicit signing identifiers
and install-layout digest pinned at bootstrap. Verification uses
`codesign --verify --strict -R=<pinned requirement>`, identifier equality, leaf-certificate SHA-256
and the observed CDHash; installation reads sources once into a root-private staging copy,
verifies/installs that copy and re-verifies installed files. Unsigned, tampered/invalid,
wrong-identity, identifier, CDHash, requirement-mismatch and layout-digest-mismatch artifacts fail
closed with `policy.helper_identity_mismatch`. Ticket #5 accepts an existing local self-signed
identity by config; creation/management of that identity belongs to #13 and reuses the same
policy.

The helper execution boundary is an owner-only 0600 Unix socket in a root-only tree launched by
the helper LaunchDaemon; clients verify the server peer uid is root, and the helper authorizes
only the configured owner (or root for installer status). Requests are typed allowlisted
operations with bounded frame reads, responses carry verified receipts, and the helper
re-validates console identity and policy in-process. Every account-targeting operation is bound
to the configured stage account/uid from the root-owned install/helper config and re-verified per
request by directory-service observation (name↔uid, non-admin unless an approved admin grant,
not console); other accounts/uids and mismatched name↔uid are refused. High-risk operations
consume single-use approvals from the root-private helper store bound to normalized operation
arguments and the helper policy digest; approvals are granted only by the password-gated
`sudo <stage-install> approve <digest>` installer verb that is deliberately excluded from the
three-verb NOPASSWD sudoers drop-in (the helper socket has no approve action). The helper persists
a pending approval request with the plan/target/effects/argv/policy/expiry; the requesting CLI
prints that summary and exact command, and `approve` loads the pending request from the root
store, prints the same summary, and requires an explicit typed digest confirmation read from
/dev/tty (refusing without a controlling terminal; stdin is never accepted). Baseline
snapshot/restore and verification persist/observe launchd label state under the root-private
state dir; lifecycle up snapshots before mutating and persists the snapshot epoch in the journal,
and down refuses restore with `daemon.recovery_required` if no snapshot exists for that epoch. The
viewer control socket likewise verifies peer credentials on both ends and cleans/observes its
socket, metadata and process on stop/failure; capture/input capabilities are only available from
authenticated viewer receipts recorded for the active generation.

### 4.3 SIP and Bare disclosure

```json
{
  "sip": {
    "posture": "full | custom_without_fs | custom_other | disabled | unknown",
    "filesystem_protections_disabled": false,
    "raw_status_sha256": "<hex>",
    "detected_at": "2026-01-01T00:00:00Z",
    "parser_version": 1
  },
  "bare_disclosure": {
    "required_posture": "custom_without_fs",
    "disclosure_version": "bare-1",
    "disclosure_hash": "<32-hex>",
    "isolation": "dedicated hidden Aqua account",
    "memory_target_mb": 550,
    "estimated_active_mb": null,
    "requires_explicit_opt_in": true,
    "sip_changes_performed_by_stage": false,
    "recovery_instructions": "manual Recovery Mode steps only"
  }
}
```

Consent records live in onboarding state `onboarding.json` (not evidence) and store disclosure
version/hash, posture, timestamp, profile/catalog hashes and macOS build only (no personal
identifiers, no raw prose). A posture/build/profile/catalog change invalidates Bare consent/
selection. Evidence records `consent_present: true`, `consent_sha256` (salted with `run_id`),
and the `login_safe` profile/build record; never raw consent text.

### 4.4 Protected catalog and trim catalog schema

Protected catalog entries are compiled constants with `category`:
`login_quorum`, `session`, `graphics`, `capture`, `accessibility`, `input`, `security`, `stage_runner`.
Required members include at minimum:
`com.apple.SystemUIServer.agent` (login quorum, verified), loginwindow and WindowServer protected
as process/executable identities, `com.apple.screensharing.agent` and the screen-sharing daemon
process, remote-desktop/capture agent labels, `com.apple.Finder`, `com.apple.Dock.agent`,
`com.apple.controlcenter`, `com.apple.notificationcenterui.agent`, `com.apple.pboard`,
`com.apple.universalaccessd`, `com.apple.AccessibilityUIServer`, `com.apple.TextInputMenuAgent`,
`com.apple.tccd`, `com.apple.secd`, `com.apple.trustd.agent`, `com.apple.lsd`, `com.apple.cfprefsd*`,
`com.apple.distnoted*`, `com.apple.wallpaper.agent`, `com.apple.WindowManager.agent`,
`com.apple.UserEventAgent-Aqua`, font services and the generic Stage session-runner label pattern.
The catalog also supports suffix/prefix patterns for versioned labels (e.g. `managed*` variants) and
is matched on base label across `gui/<uid>` and `user/<uid>` domains; `system/` is always forbidden.
Runtime probe identities (loginwindow/WindowServer) cover non-launchd processes.

Trim catalog entry:

```yaml
schema_version: 1
id: example_toggle
title: Example service
risk_class: low | medium | high | manual_only
scope: stage_only | machine_wide_blocked | protected
mechanism: launchd_disable | launchd_bootout | defaults_write | scripted_gui
effect: live | after_relogin | creation_only
allowed_modes: [twin, bare]
sip_requirement: any | full-sip | custom_without_fs
labels:
  - { domain: gui, label: com.example.agent }
dependencies: [other_toggle_id]
conflicts: [other_toggle_id]
estimated_rss_mb: 42
verified_macos_build: "<build>"
preconditions: [label_exists]
postchecks: [protected_floor_probe, login_quorum_probe]
restore:
  strategy: baseline_snapshot | enable_label | restore_default
  require_approval: false
description: "..."
```

Compilation produces a catalog hash; validation rejects duplicates, unknown IDs, missing
dependencies, mode/SIP incompatibility, machine-wide/protected scopes and any label/process
collision with the protected catalog. `protected` entries may exist only to explain policy, never
in `enabled_toggles`.

### 4.5 Transaction journal and state machine

States: `prepared -> applying -> awaiting_login_proof -> active -> restoring -> restored`, with
`failed`/`aborted` terminal. Journal fields: `tx_id`, `stage`, `uid`, `profile_hash`, `catalog_hash`,
`mode`, `sip_posture`, `baseline_overrides` (per-label prior state), `baseline_defaults`,
`planned_steps`, `applied_steps`, `created_at`, `deadline`, `login_proof` (protected probe result,
capture result, stable sample count), `guard_attempts`. Journal writes are atomic + fsync before
mutation. Commit requires successful login proof; any uncommitted journal is restored by the guard
before the next login. Rollback removes only Stage-written changes, restores baseline values and is
idempotent. `stage recover` is the manual/agent-safe entry to request it through the guard.

### 4.6 Approvals, redaction and audit surfaces

Approval binding hash covers stage, kind, operation, target, normalized command/args, policy and
catalog version, expiry; decisions are single-use and require an authenticated human path (not a
client-supplied `--by` string alone). Refuse self-approval, replay, expired, mismatched or already
closed requests. Helper must re-verify approval independently.

Redaction is a shared `stage-core` policy applied before output: home paths → `<HOME>`, console/stage
usernames → `<USER>`, secrets (`Bearer`, vendor key prefixes, private-key blocks, credential URLs,
password/secret/token key-value pairs) → `<REDACTED>`, unknown sensitive keys dropped/failed closed.
Raw logs are local `0600` and never sent to clients; argv/env dumps and shell tracing are forbidden.
Redaction version is recorded in exports; a self-test corpus is a release gate.

Audit/verification commands:
`stage security audit --json` (SIP posture, helper/guard signature/hash/version, catalog/protected
hashes, guard health, active/aborted transactions, residual Stage overrides, disabled protected
labels, stage account uid floor, workspace/TCC ownership, pending approvals, redaction self-test);
`stage sip status`; `stage trim catalog validate`; `stage trim plan`; `stage recover --mode bare
--status|--restore|--verify-login [--dry-run]`; `stage doctor --json` (read-only checks, optional
`--fix` for safe user-scope repairs only); `stage approvals`/`stage events`; exit codes follow
Area 01 (97 policy refusal, 7 capability/SIP mismatch, 70 cleanup failure, 6 environment).

## 5. Failure handling and edge cases

| Failure | Detection | Response |
|---|---|---|
| Trim apply breaks login | No login proof before deadline; boot guard sees `awaiting_login_proof` | Guard restores baseline overrides/defaults via `restore-trim` before next loginwindow; session unusable → `session.tainted`, evidence records rollback |
| Step/helper/daemon crash mid-apply | Journal state `applying`/partial `applied_steps` | Resume or rollback idempotently; guard restores on boot if uncommitted; `cleanup.incomplete` if unverified |
| Journal corrupt/disk full | Validation/fsync failure | Fail before first mutation; if corrupt, fail closed to baseline restore of known catalog/Stage-written overrides and alert |
| `bootout` returns 150 under SIP; label respawns | Per-label exit status + post-probe | Record unsupported under current posture; no retry loop; capability result reflects observed host facts |
| Label renamed/absent after OS update | Precondition probe fails | Refuse/skip with warning; propose catalog re-verification; never guess labels |
| SIP changes mid-run/posture unknown | Transition/heartbeat probe | Taint, restore trim, block Bare, `host.sip_posture_changed`; no automatic SIP action |
| TCC seed wrong target/ownership | Path canonicalization + uid/stat checks | Refuse before write; reset only Stage-owned rows; never touch system/console DB |
| Symlink/path escape in workspace | Canonicalize beneath stage root; lstat | Refuse op, quarantine artifact, report violation |
| Agent approval replay/self-approval | Hash, status, actor, expiry, single-use check | Exit 97 `policy.*` refusal, audit event, no helper execution |
| Redaction gap/export failure | Self-test/unknown field rule | Fail closed; omit artifact/field rather than leak; emit redacted diagnostic |
| Interrupted uninstall/update | Manifest/transaction tracking | Re-run idempotently; restore active trim first; verify no helper/guard/accounts/TCC/overrides remain |
| Concurrent Stage/lease conflict | Lease + uid/lock ownership | Exit 97 before any mutation; never release another owner's lease |

All failures emit a machine-readable code, retryability, remediation and evidence reference without
secrets; prohibited checks are reported as skipped/refused, never pass.

## 6. Implementation plan

Reuse and harden existing foundation: `crates/stage-core/src/guard.rs`, `profile.rs`, `apply.rs`,
`helper.rs`, `approvals.rs`, `export.rs`, `registry.rs`, `lease.rs`; `crates/stage-helper/src/main.rs`;
`mac/` probes; `docs/STANDALONE-ARCHITECTURE.md` and `docs/SPEC.md` safety rules.

1. **Security core (`stage-core`)**: add `security` module with `SipStatus` parser (fixture-tested),
   `ProtectedCatalog` (single source for Area 02/04/05/10; generic constants, no app-specific
   runner label; replace legacy app-specific keep-floor entry with generic Stage runner),
   `TrimCatalog` schema/validation/hash, `BareConsent`, `TrimSnapshot`/`TransactionJournal` model
   and pure state machine, approval binding hash helper, shared redactor (extend `export.rs` into
   reusable module used by all outputs) and policy error codes. Add `helper` ops for the
   canonical allowlist (`snapshot-baseline`, `apply-trim`, `restore-trim`, `guard-status`,
   `verify-account`, `verify-golden-home`, etc.), validate all ops against protected catalog and
   shell-free argv; remove global `tccutil` from helper; bind TCC seeding to stage DB path + uid
   checks and parameterized SQL; shared-session permissions only through owner-initiated
   `stage permissions` prompts, never helper DB writes, plus local self-signed Stage identity
   create/reuse/re-sign/removal backed by `doctor`/audit checks.
2. **macOS backend/helper/guard (`stage-macos`, `stage-helper`, `stage-guard`)**: implement the
   LaunchDaemon `stage-guard` pre-login ordering/verification, durable root-owned journal,
   baseline override snapshot/restore (per-user launchd disabled overrides + defaults),
   protected-process probes (loginwindow, WindowServer, SystemUIServer, Screen Sharing), SIP
   detector, TCC isolation, workspace ownership and cleanup, tracked-PID kill (uid+pid+start-time
   match), install/uninstall with signature/hash verification and XPC audit-token checks.
3. **Daemon/RPC/CLI integration**: peer-credential socket auth, redacted events/logs/errors,
   human-approval/consent authorization boundary, security audit/recover/SIP/trim commands, docs
   and schemas. Future GUI consumes the same JSON without separate policy logic.
4. **Sequencing**: protected catalog + journal/guard design and baseline restore first (Sprint 0);
   pure catalog/validation and redaction next (Sprint 1); API/protocol enforcement following; helper
   and installer hardening with onboarding/recovery; then fault-injection and security audit gates.

## 7. Test and acceptance plan

- **Unit (Linux)**: every protected label (including `com.apple.SystemUIServer.agent`) rejects
  profile/catalog/apply/helper; fuzzed random label lists never produce protected disable steps;
  schema/dependency/mode validation; SIP parser fixtures (full/custom_without_fs/custom_other/disabled/unknown); journal
  state machine transitions, rollback idempotence, crash injection at every step; approval binding
  replay/self-approval/expiry; redaction corpus (paths, users, tokens, keys, secrets, URLs) leaks
  zero; path canonicalization/symlink escapes refused; TCC allowlist/protected bundle refusal and
  ad-hoc app signing detection/recommendation.
- **Integration**: fake macOS command shims record exact argv and prove no shell, protected label,
  console target or SIP command is ever emitted; helper refuses unapproved/expired/replayed ops;
  daemon socket rejects wrong peer/uid and permissions; uninstall plan from each state restores
  trim and leaves no Stage-owned residue; events/logs/exports pass redaction self-test.
- **macOS acceptance**: (1) Bare `down -> up -> down` repeated ≥10× including fresh logins, each
  verifying loginwindow, WindowServer, SystemUIServer, Finder/Dock and Screen Sharing capture;
  (2) fault injection forces login failure after apply and proves the pre-login guard restores
  baseline and login succeeds next boot without manual steps; (3) mid-run SIP posture change is
  detected and taints/restores; (4) isolated TCC seed/cleanup leaves system and console TCC
  unchanged; shared-session TCC changes only through owner-approved `stage permissions` prompts,
  preflight refuses missing grants before launch, and real runs never prompt; (5) workspace
  isolation proves test app cannot read console home or other stage homes; (6) SIP
  status is byte-identical before/after every Stage command (Stage never modifies SIP); (7) clean
  install → run → uninstall leaves no accounts, helper/guard, launchd overrides, TCC rows, secrets
  or evidence in shared locations; (8) signature-tampered helper is refused.
- **Exit criteria**: zero protected-label violations across all tests and soak; zero SIP
  modifications; zero confirmed redaction leaks; 100% of injected uncommitted transactions recover
  before login; bare login-safety soak green; security audit produces no critical findings.

## 8. Sprint mapping

| Sprint | Delivered in this area |
|---|---|
| 0 | Restore baseline/full SIP; enumerate and approve protected login/session/capture catalog (SystemUIServer verified); restore-guard design and journal schema; login-safe Bare cycle criteria |
| 1 | Protected + trim catalog schema/validation/catalog hash in `stage-core`; generic keep floor; hardened helper allowlist and shell-free plans; shared redaction core |
| 2 | Peer-authenticated local RPC, agent approval boundaries, redacted events/logs/evidence, security audit/SIP/trim/recover command contracts |
| 3 | Helper/guard/installer implementation, local self-signed identity install/re-sign, TCC permission setup/seeding isolation, Bare consent/onboarding recovery, clean uninstall |
| 4 | Cross-mode isolation/TCC/workspace parity and protected-floor parity across Shadow/Twin/Bare |
| 5 | Threat-model validation, fault injection (login failure, crashes, SIP change, disk pressure), soak cleanup property tests, redaction/protected-label audits |
| 6 | Local self-signed packaging (no Developer ID/notarization), helper signature pinning, migration safety notes, clean-machine install-to-uninstall security acceptance |

## 9. Risks, resolved decisions and dependencies

- **Protected label completeness**: the verified set is a floor; each supported macOS build needs
  enumeration/audit. Risk of missing a quorum/capture label is mitigated by deny-by-default catalog
  scoping and login proof; Area 06 owns the canonical catalog and reviews it per OS release.
- **Pre-login guard mechanics**: restoring per-user launchd override storage before loginwindow
  quorum starts must be validated on real macOS; launchd ordering/SIP behavior in Bare is the main
  reliability risk. The guard journal + `stage-guard` + `stage recover --mode bare --restore` is
  the contract, and fault-injection acceptance is a release gate.
- **Helper scope for Bare**: whether `bootout`/override operations need root in custom-SIP Bare is
  validated in Sprint 0; operations remain inside the validated trim allowlist, never a generic
  root shell.
- **Human approver authentication (resolved for v1):** human-only operations require local
  interactive TTY confirmation phrase bound to the approval/action digest (future GUI adds a
  local nonce equivalent); agents/MCP/RPC cannot self-approve; `--yes` never bypasses. Bare
  first-time consent is operator-created and stored in `onboarding.json`; agents can only use an
  existing valid consent.
- **TCC database details** vary by macOS version and SIP; isolation design re-verifies schema,
  journaling and ownership per build, never falling back to global `tccutil` or system DB writes.
- **Dependencies**: Area 1 error codes/exit semantics, Area 2 capability negotiation (`full-sip`,
  `bare`), Area 4 daemon/account lifecycle, Area 7 RPC/MCP authorization, Area 8 install/recovery
  UX, Area 9 evidence retention/redaction, Area 10 fault-injection harness and soak criteria.
