# Bare security contract (#9: protected catalog, trim catalog, consent, restore guard)

This is the normative target for ticket #9. It builds on Area 06 (§3–§5), Area 02 R5/R6 and §4
(Bare availability), Area 04 §4.7/§4.14, Area 08 §4.7, Area 09 §4.5 and Area 10 §5.2. Where this
document is more specific than those areas, it wins for #9. The deliberate deviations are listed
in §0. The executable form of §10 is `crates/stage-core/tests/bare_security_corpus.rs` and
`crates/stage-helper/tests/trim_corpus.rs` (Linux), plus the cases marked `lab-only`.

Terms used here:
- **owner**: the console user. `staged`, the CLI and onboarding run as the owner.
- **stage uid**: the configured stage account (`HelperConfig.stage_uid`,
  `crates/stage-helper/src/lib.rs:28`). It is `>= 502` and is never the console uid.
- **helper**: the `stage-helper` root daemon.
- **guard**: `stage-guard`, the root daemon this ticket adds.
- **tx**: one trim transaction.
- **entry**: one TrimCatalog row.

MUST and MUST NOT are binding. Anything not listed as allowed is refused. #9 ships the security
core only. Bare stays `available: false` until #10 records a login-safe validation, because
`ModeFacts.login_safe_validated` (`crates/stage-core/src/mode.rs:629`) is never set to observed
`true` by #9.

## 0. Decisions and deviations

1. **One ProtectedCatalog replaces the two existing lists.** `PROTECTED_LABELS` (14 entries,
   `crates/stage-core/src/helper.rs:53`) and `KEEP_FLOOR_LABELS` (15 entries,
   `crates/stage-core/src/apply.rs:12`) disagree:
   - the keep floor omits `com.apple.SystemUIServer.agent`, which is proven required (Area 10
     §5.2);
   - the keep floor names the app-specific `dev.glance.lab.twin-runner`;
   - the helper list omits `lsd`, `cfprefsd`, `distnoted`, `wallpaper` and `WindowManager`.

   Both lists become thin views of `stage_core::security::protected::PROTECTED_CATALOG` (§1). The
   union of both lists plus the Area 06 §4.4 members is the floor. The generic runner pattern
   replaces the Glance label. Reason: there was a single source in the plan and two diverging ones
   in the code.
2. **The protected match is case-insensitive and treats `*` as a suffix wildcard; trim labels are
   exact and case-sensitive.** When the two rules collide, the deny side wins. Reason: launchd
   labels are case-sensitive, so refusing more on the protected side costs nothing, while a broad
   trim pattern could disable a label nobody verified.
3. **The TrimCatalog is compiled into the binary.** It is an `include_str!` TOML table that is
   parsed and validated at startup and in a unit test. No runtime file is ever loaded for apply.
   `stage trim catalog validate --file <candidate>` exists for authoring and is report-only.
   Reason: there is no on-disk catalog to tamper with, and agents cannot edit policy (Area 06
   §4.1, agent row).
4. **Bare trim is opt-in per entry.** A Bare profile lists the entries to disable in
   `bare_trim: [id…]`. Anything not listed is never touched. The Twin `enabled_toggles` polarity is
   different: every unlisted `stage_only` toggle is disabled (`apply.rs:230-273`). That polarity
   stays Twin-only. Reason: under the Twin polarity, adding a catalog entry would silently disable
   it on existing profiles.
5. **#9 implements only `mechanism = launchd_disable`** on `gui/<stage uid>` and `user/<stage uid>`.
   - Its restore is `launchctl enable` or leaving the baseline value in place.
   - `launchd_bootout`, `defaults_write` and `scripted_gui` are valid in the schema but are refused
     for Bare with `policy.trim_entry_refused`, reason `mechanism_not_implemented`.
   - Reason: bootout has live cascade effects (SPEC fact 30: rc 150 and respawn), and restoring
     defaults needs a per-key baseline that #9 does not capture.
   - `system/` is never a valid domain.
6. **An unverified macOS build disables Bare entirely.** An entry is usable only when the
   observed `BuildVersion` (`crates/stage-macos/src/probe.rs:271`) is in its `verified_builds`. If
   any listed `bare_trim` entry is unverified on this build, the whole Bare plan is refused with
   `capability.mode_unavailable`, `details.reason = "macos_build_unverified"`. There is no partial
   trim. The ProtectedCatalog is never relaxed by build.
7. **Consent is stored in a root-owned file; `onboarding.json` holds a mirror.** Area 06 §3 and
   Area 08 §4.7 put the record in the owner-writable `onboarding.json`, but any owner-uid process,
   including an agent, could forge it there.
   - The authoritative `BareConsent` is written by a new password-gated installer verb,
     `sudo <stage-install> consent-bare`. It reads `/dev/tty`, follows the same pattern as
     `approve` (Area 06 §4.2) and is excluded from the NOPASSWD drop-in.
   - The record goes to `<helper state>/bare-consent.json` (root, 0600).
   - `onboarding.json` receives a mirror: `{present, consent_id, consent_sha256, bound fields}`.
   - The helper authorizes `apply-trim` only against the root record.
   - A mirror that disagrees with the root record counts as absent.
8. **Consent expires after 90 days**, in addition to the binding invalidations in §4. Renewal
   repeats the TTY flow. Reason: this bounds consent that was granted and then forgotten. When it
   lapses, Bare becomes unavailable, which is the safe direction.
9. **Hashes are SHA-256** (`evidence_v2::sha256_hex`). This covers the catalog, the disclosure,
   the trim set, the baseline and consent. The FNV-128 `profile_hash` (`profile.rs:544`) is kept
   only as `legacy_profile_hash`. Area 06 §4.3's `<32-hex>` disclosure hash becomes 64-hex.
10. **I read "`retain` protection prevents restore/discovery" this way:**
    - A baseline captured for a non-terminal tx has `retained: true`.
    - `snapshot-baseline` never replaces a retained baseline, so trimmed state is never
      re-discovered as baseline.
    - Retained baselines are never garbage-collected.
    - Retention is released only after a verified `restored`.
11. **Every boot restores every non-terminal tx, including a committed `active` one.** No Bare
    override survives a reboot, and `up` re-applies it. Reason: the boot pass does not have to
    trust `commit` state, so a forged commit can at most cancel a deadline.
12. **A new helper op, `commit-trim`, moves `awaiting_login_proof` to `active`.** Area 06 §4.5 has
    the state but no op for it. The op can only cancel the overdue timer (§5.3).
13. **The guard is a second binary in the `stage-helper` crate** (`src/bin/stage-guard.rs`) with
    its own LaunchDaemon and its own owner-only socket. That socket serves exactly two ops,
    `guard-status` and `restore-trim`. Both the helper and the guard call one restore function
    under one lock. Reason: recovery must work when the helper is wedged, and Area 04 §4.14
    requires no daemon dependency.
14. **Restore acts only on the labels that Stage owns.** That is the journal's planned steps, plus
    (on journal corruption) the compiled catalog's labels, plus any protected labels observed
    disabled for the stage uid. Those protected labels are re-enabled (§5.4), which is the one
    mutation outside the recorded baseline. Reason: the guard row in Area 06 §4.1 says never to
    mutate beyond the baseline, and re-enabling a protected label is the login-safe direction.
    Other drift is reported and never touched. This narrows the existing `RestoreBaseline`, which
    enables every observed disabled label that is not in the baseline (`helper.rs:1844-1862`).
    `RestoreBaseline` stays for Twin.
15. **Trim argv uses a program/verb allowlist.** `ensure_shell_free` (`stage-helper/src/lib.rs:876`)
    is a denylist of bare tokens. It lets `/bin/sh` through as `argv[0]`, because only the exact
    tokens `sh`, `bash` and so on are matched. All trim, guard and baseline commands go through
    the new `validate_trim_argv` instead (§6.3).
16. **SIP detection runs `/usr/bin/csrutil status`, and only from the unprivileged probe.** I read
    the ticket's "never invokes `csrutil`" as "never invokes a non-status verb". No public
    read-only API exists, and Area 06 §3 names `csrutil status`. The helper and the guard never
    run `csrutil`.
17. **Parser v2 and one probe path.** Two probe paths exist today:
    - `crates/stage/src/sip.rs:8-21` turns `Unknown` into "unprobed";
    - `crates/stage-macos/src/probe.rs:337` records `Unknown` as observed.

    Only the second survives, and it gains `raw_status_sha256` and `parser_version`. Parser v2 is
    driven by captured lab fixtures. Today's parser returns `Unknown` for header-only full output
    (`mode.rs:4605`), and the custom-configuration output that macOS is expected to print would
    also parse as `Unknown`, so Bare could never become available. That is an open risk (§12), and
    the fixtures are captured on the lab Mac.
18. **One new error code: `policy.trim_entry_refused`** (policy_refusal, exit 97, never retry). It
    covers unknown, broad, unverified, conflicting or unimplemented entries and arbitrary label
    lists. Every other failure maps to the existing `ErrorCode` catalog (`error.rs:305-424`, §8).

## 1. ProtectedCatalog

### 1.1 Schema (compiled constants)

```rust
pub struct ProtectedEntry {
    pub matcher: ProtectedMatch,         // Exact("com.apple.SystemUIServer.agent") | Prefix("com.apple.cfprefsd")
    pub kind: ProtectedKind,             // LaunchdLabel | ProcessIdentity (executable path)
    pub category: ProtectedCategory,     // login_quorum|session|graphics|capture|accessibility|input|security|stage_runner
    pub verified: bool,                  // true = proven by lab evidence (SystemUIServer); false = policy floor
    pub reason: &'static str,
}
pub const PROTECTED_CATALOG_VERSION: u32 = 1;
pub fn protected_catalog_sha256() -> String; // sha256 of canonical JSON of all entries, sorted
pub fn protected_match(label: &str) -> Option<&'static ProtectedEntry>; // §0.2 semantics
```

### 1.2 Required members

The required members are Area 06 §4.4 plus both legacy lists:
- `com.apple.SystemUIServer.agent` (login_quorum, verified);
- `Finder`, `Dock.agent`, `controlcenter`, `notificationcenterui.agent`, `pboard`,
  `universalaccessd`, `AccessibilityUIServer`, `TextInputMenuAgent`, `tccd`, `secd`,
  `trustd.agent`, `lsd`, `cfprefsd*`, `distnoted*`, `wallpaper.agent`, `WindowManager.agent`,
  `UserEventAgent-Aqua`, `screensharing.agent`, `screensharing`, and the font services
  `com.apple.fontd*` and `com.apple.FontWorker*`;
- the generic runner pattern `dev.stage.runner.*` and the legacy runner prefix `dev.glance.lab.*`;
- the process identities `loginwindow`, `WindowServer`, `SystemUIServer`, `screensharingd` and the
  Screen Sharing capture agent.

### 1.3 Rules

- P1: A single source. `is_protected_label`/`protected_labels` (`helper.rs:289-295`),
  `ensure_protected_labels_enabled` (`helper.rs:799`) and the keep-floor check (`apply.rs:242`)
  delegate to it, and no other protected list may exist. A unit test greps the source tree for
  `com.apple.SystemUIServer.agent` outside the catalog module and the tests.
- P2: It is enforced at six points. Each one refuses with `policy.protected_label` (97) and never
  just warns:
  1. profile validation;
  2. TrimCatalog validation;
  3. plan compilation;
  4. helper re-validation before execution;
  5. a post-apply observation (no protected label disabled for the stage uid; processes present);
  6. the guard's restore set.
- P3: `helper_policy_digest` (`helper.rs:391`) includes `protected_catalog_sha256` and
  `trim_catalog_sha256`. A catalog change therefore invalidates pending approvals and consent.
- P4: A `system/` domain anywhere in a trim, plan or argv is a refusal (`policy.trim_entry_refused`,
  reason `system_domain`).

## 2. TrimCatalog

### 2.1 Entry schema (`schema_version = 1`, `deny_unknown_fields`)

| Field | Type / allowed values | Rule |
|---|---|---|
| `id` | `[a-z][a-z0-9_]{0,47}` | unique |
| `title`, `description` | string ≤ 200 | no newline |
| `risk_class` | `low\|medium\|high\|manual_only` | `manual_only` is never applyable |
| `scope` | `stage_only\|machine_wide_blocked\|protected` | only `stage_only` is applyable; `protected` is explanatory |
| `mechanism` | `launchd_disable\|launchd_bootout\|defaults_write\|scripted_gui` | #9 applies `launchd_disable` only (§0.5) |
| `effect` | `live\|after_relogin\|creation_only` | Bare `launchd_disable` MUST be `after_relogin` |
| `allowed_modes` | non-empty subset of `[twin, bare]` | the plan mode must be a member |
| `sip_requirement` | `any\|full\|custom_without_fs` | MUST equal the observed posture or be `any` |
| `labels` | 1–16 of `{domain: gui\|user, label}` | exact; `valid_label` (`helper.rs:211`); no `*`; no UUID-like segment (`[0-9A-F]{8}-`); not protected |
| `dependencies`, `conflicts` | `[id]` | must exist; dependency graph acyclic; no id in both lists; no self-reference |
| `estimated_rss_mb` | `u32 ≤ 2048` | measured or `null` (never 0 for unmeasured) |
| `verified_builds` | non-empty `[build]` with `evidence_ref` per build | a lab bundle path or sha |
| `preconditions` | subset of `[label_exists, label_enabled_in_baseline, stage_session_absent]` | evaluated by the helper |
| `postchecks` | must include `protected_floor_probe`; Bare also `login_quorum_probe` | evaluated after apply and at commit |
| `restore.strategy` | `baseline_snapshot\|enable_label` | `restore_default` is reserved and refused in #9 |
| `restore.require_approval` | MUST be `false` | restore is never gated (Area 06 §4.2) |

### 2.2 Validation

- V1: Structural or schema failures in the compiled catalog are a build defect. A unit test fails,
  and at runtime the error is `harness.invariant_violation` (5); nothing is applied. A candidate
  file in `catalog validate` reports per-field diagnostics instead.
- V2: A label is refused with `policy.protected_label` if it collides with §1 under the case-folded
  protected match. A label that is listed by two entries is a duplicate and is refused with
  `policy.trim_entry_refused`.
- V3: `catalog_sha256` is computed over the canonical JSON: entries sorted by `id` and labels
  sorted, plus `schema_version` and `PROTECTED_CATALOG_VERSION`.
- V4: Profile resolution. `bare_trim` holds unique ids, each of which must:
  - exist;
  - be applyable (`scope = stage_only`, `risk_class ≠ manual_only`, mechanism implemented, `bare`
    in `allowed_modes`, SIP requirement met, build verified);
  - have its dependencies in the set;
  - have none of its conflicts in the set.

  The first failure refuses the whole plan. Unknown, broad, unverified, conflict, dependency,
  cycle and mechanism failures use `policy.trim_entry_refused` with `details.reason` and
  `details.entry`. A protected collision uses `policy.protected_label`. An unverified build uses
  §0.6.
- V5: Raw label lists are never accepted anywhere. Profiles, the CLI, RPC and helper argv carry
  only entry ids. The helper re-derives labels from its own compiled catalog.
- V6: `trim_set_sha256` = sha256(`catalog_sha256` + `\n` + the sorted entry ids joined with `,` +
  `\n` + `stage uid`). It is what consent binds and what the helper verifies.

### 2.3 Initial content

Every Bare entry ships with `verified_builds: []`, so none is applyable, until the lab records
verification evidence. Candidates come from the `launchd_labels` table (`apply.rs:96-149`), minus
the UUID-suffixed `managedcorespotlightd.*`. One entry, `stage_trim_probe`, targets a Stage-owned
synthetic LaunchAgent `dev.stage.trimprobe` in the stage account. It is the only label lab
acceptance disables (§11).

## 3. Risk classes and allowed modes

| risk_class | Bare | Twin | Authorization |
|---|---|---|---|
| `low` | yes (consent) | yes | Bare: valid consent; Twin: Area 06 approval policy (unchanged in #9) |
| `medium` | yes (consent) | no | consent; the disclosure lists the entry by id |
| `high` | no in #9 | no | reserved; validation refuses it for every mode |
| `manual_only` | never | never | explanatory only |

`scope ≠ stage_only` is never applyable in any mode. Twin apply stays on the existing
`compile_apply_plan` path (`apply.rs:212`), and #9 only routes its protected check through §1.

## 4. SIP posture (read-only)

- S1: Stage never changes SIP. No code path, test, helper, guard or fixture emits `csrutil` with
  any verb other than `status`. `/usr/bin/nvram` with a `csr-*` argument, `bputil` and Recovery
  automation are also never emitted. An argv-corpus test asserts this over every planner (§10).
  The job guard keeps refusing `csrutil` and `nvram` (`guard.rs:41`).
- S2: The probe is exactly `["/usr/bin/csrutil","status"]` (`probe.rs:231-236`), with a 5 s
  timeout, run as the owner, in `stage-macos` only. Its result:
  `SipObservation{posture, parser_version: 2, raw_status_sha256, observed_at, source: host_probe}`.
  The raw text is hashed and never stored.
- S3: The probe is classified as follows. Every fixture is captured from the lab Mac (slice 2):

  | Probe outcome | Posture |
  |---|---|
  | Command failure, timeout, non-UTF-8 or empty | `unknown` (observed, with `reason`), never `unprobed`-then-default |
  | Any unrecognized line, key, value, duplicate or missing header | `unknown` |
  | Header `enabled` and only the canonical single-line output | `full` (fixture-pinned) |
  | Custom-configuration header, `Filesystem Protections: disabled`, every other protection enabled | `custom_without_fs` |
  | Custom-configuration header with any other combination | `custom_other` |
  | Header `disabled` | `disabled` |

- S4: Bare requires an observed `custom_without_fs`. Every other value, including `unknown` and
  unprobed, fails with `capability.sip_posture_mismatch` (7) and the remediation in `mode.rs:17`.
  There is no fallback to Twin (Area 01 EN-6).
- S5: Monitoring. The posture is probed at every lifecycle transition (`up`, `run` start and end,
  `down`, `reset`) and every 60 s while a Bare tx is non-terminal. If the posture differs from the
  value journaled in the tx, or becomes `unknown`:
  1. the session is tainted (`session.tainted`);
  2. `restore-trim` runs;
  3. the run errors with `host.sip_posture_changed` (6);
  4. evidence records both observations.
  A failed probe counts as a change.

## 5. Consent model

### 5.1 Who and how

- C1: Only the owner can create consent, in person:
  1. `stage setup bare --accept` prints the disclosure (version `bare-1`, the compiled text, its
     sha256), the observed posture, the build, the `bare_trim` entries with their risk and RSS, and
     the protected-label policy. It then prints the exact installer command.
  2. The owner runs `sudo <stage-install> --config C consent-bare --disclosure-sha256 H
     --trim-set-sha256 T`. sudo asks for the password, because the verb is not in the NOPASSWD
     drop-in.
  3. The installer re-derives every bound field itself, from its own probes and the compiled
     catalogs, and prints them. It then requires the typed phrase `accept bare <first 8 hex of
     consent digest>` from `/dev/tty`. It refuses when there is no controlling terminal, and
     stdin is never read.

  `--yes`, `--accept-bare-risk`, MCP and RPC can never create consent.
- C2: Agents can only consume an existing valid consent. Tests never create it; they use an
  injected fake root store on Linux.

### 5.2 Record

The root record lives at `<helper state>/bare-consent.json` (0600 root, atomic + fsync,
`write_atomic_private`, `stage-platform/src/store.rs:709`):

```json
{"schema_version":1,"consent_id":"bc-<16 hex>","disclosure_version":"bare-1",
 "disclosure_sha256":"…","accepted_posture":"custom_without_fs","sip_parser_version":2,
 "macos_build":"…","stage_uid":502,"trim_set_sha256":"…","profile_sha256":"…",
 "legacy_profile_hash":"…","trim_catalog_sha256":"…","protected_catalog_sha256":"…",
 "helper_policy_digest":"…","created_at_unix":0,"expires_at_unix":0}
```

`consent_sha256` = sha256 of the canonical record. It contains no names, no prose and no tty
transcript. The `onboarding.json` mirror is described in §0.7.

### 5.3 Validity

The helper checks validity before every `apply-trim`, and the daemon checks it at preflight.
Consent is valid only if all of the following hold:
1. The record parses under `deny_unknown_fields`, and the file is root-owned, 0600, not a symlink
   and in a root-only directory chain.
2. `now < expires_at`.
3. Each bound field equals its current value: the observed posture, the build, the stage uid,
   `trim_set_sha256` of the request, the catalog digests and `helper_policy_digest`.

Any mismatch returns `policy.consent_missing` (97) with
`details.reason ∈ {absent, malformed, insecure_file, expired, posture_changed, build_changed,
uid_changed, trim_set_changed, catalog_changed, policy_changed, mirror_mismatch}`. An unreadable
record is treated as `absent`, never as valid.

### 5.4 Revocation

`stage setup bare --revoke` calls the helper op `revoke-bare-consent`. The op is owner-only, needs
no approval because it removes authority, deletes the root record and clears the mirror. Revoking
during a non-terminal tx also triggers `restore-trim`.

## 6. Helper and guard operations

### 6.1 Allowlist additions

The new ops extend `HelperOp` (`helper.rs:89`), `helper_op_kind` and the round-trip parser
`helper_op_argv_tail`/`parse_helper_op_args` (`helper.rs:816,946`). Every op carries
`--account A --uid U`, which is re-verified against the config and the directory service
(`observe_stage_account_bound`, `lib.rs:371`). When the target is the console session, the op is
refused with `policy.console_user_target`.

| Op | argv tail | Approval | Mutates | Notes |
|---|---|---|---|---|
| `snapshot-baseline` (v2) | `snapshot-baseline --account A --uid U --tx-id T` | no | state file only | `print-disabled gui/U` and `user/U`; refuses if a protected label is disabled; retained (§0.10) |
| `apply-trim` | `apply-trim --account A --uid U --tx-id T --trim-set-sha256 S --consent-id C --entry <id>…(1–32)` | consent | yes | Bare only; preconditions include no stage-uid GUI session (`lifecycle.invalid_transition`) |
| `commit-trim` | `commit-trim --account A --uid U --tx-id T --capture-receipt R` | no | journal only | helper re-probes the protected floor and quorum processes itself; the receipt must be the active viewer receipt (Area 06 §4.2) |
| `restore-trim` | `restore-trim --account A --uid U [--tx-id T]` | **never** | yes | always available to the owner and the guard; labels come from the journal only |
| `guard-status` | `guard-status --account A --uid U` | no | no | §6.4 |
| `revoke-bare-consent` | `revoke-bare-consent --account A --uid U` | no | consent file | §5.4 |

The existing `snapshot-baseline`/`restore-baseline`/`verify-baseline` for Twin keep their
semantics (`helper.rs:1789-1886`). `HelperBaselineRecord` (`helper.rs:671`) gains schema 2,
`{domains: {gui: [...], user: [...]}, baseline_sha256, tx_id, retained}`. Restore of a schema-1
record keeps `gui` only, as today (`helper.rs:694`).

### 6.2 Argv shapes the helper may emit for trim

These shapes are exhaustive. `U` is the stage uid, and `L` is a catalog label re-derived inside
the helper:
- `["/bin/launchctl","print-disabled","gui/U"]` and `[… ,"user/U"]`
- `["/bin/launchctl","disable","gui/U/L"]` and `["/bin/launchctl","enable","gui/U/L"]`, plus the
  same two for `user/U/L`
- `["/bin/ps","-axo","uid=,pid=,comm="]`, the quorum process probe by effective uid (SPEC fact 26)

### 6.3 `validate_trim_argv`

It runs in both the planner and the executor and refuses with `policy.helper_op_unapproved`
unless all of these hold:
1. The argv exactly matches one §6.2 shape.
2. `U` equals the config uid and is `>= 502`.
3. `L` is in the compiled catalog and in this tx's entry set, and is not protected.
4. No element is empty, and none contains NUL, CR, LF, a space or shell metacharacters.

### 6.4 Guard

- G1: The binary is `/Library/PrivilegedHelperTools/stage-guard`. It is signed, root:wheel 0555,
  pinned in the trust anchor layout digest and verified by `SignedArtifactPolicy`
  (`crates/stage-macos/src/signing.rs`).
- G2: The LaunchDaemon plist is rendered by `stage-install` next to the helper's
  (`stage-install/src/plan.rs:139`). Its keys are `RunAtLoad=true`, `KeepAlive=true` and
  `ProgramArguments=[guard, --serve, --socket S, --owner-uid O, --state-dir D, --stage-account A,
  --stage-uid U]`. It has no network and no `UserName`, and therefore runs as root.
- G3: **Boot pass.** It runs before the socket opens.
  1. Take the tx lock.
  2. For each `tx-<U>.json` in a non-terminal state (§7), run the restore.
  3. Record `boot_pass {boot_session_uuid (sysctl kern.bootsessionuuid), completed_at, result}`.
  The guard reads only local files. It does not use the daemon, the network or `csrutil`.
- G4: **Periodic pass.** Every 30 s it restores any `awaiting_login_proof` tx whose `deadline`
  has passed, plus any `applying` tx that has made no progress for 120 s.
- G5: The socket is 0600, owner-only, with the peer check of `lib.rs:1540`. It serves exactly
  `guard-status` and `restore-trim`. Any other op returns `request.unknown_op`.
- G6: **Login gating.** The stage account has no auto-login, and every stage login is
  Stage-initiated (SPEC fact 1). `stage up` therefore refuses to start a login, with
  `daemon.recovery_required`, unless both hold:
  - `guard-status` reports a completed boot pass for the current `boot_session_uuid`;
  - no non-terminal tx exists other than the one this `up` just committed to.
  This closes the race where launchd ordering lets a login happen before the guard has run (§12).
- G7: `guard-status` output:
  `{guard_version, boot_session_uuid, boot_pass: {completed, at, result}, tx: {id, state, deadline,
  attempts} | null, baseline_sha256 | null, protected_disabled: [...], residual_overrides: [...],
  consent: {present, expires_at}}`.
  Every field is observed or explicitly `"unknown"` with a `reason`. A missing journal reports
  `tx: null` only when the directory read succeeded. An unreadable directory reports
  `"unknown"`, never `null`.
- G8: `stage recover --mode bare --status|--restore [--dry-run]` goes to the guard socket first and
  falls back to the helper socket. It never goes through `staged`.

  | Situation | Exit |
  |---|---|
  | Clean | 0 |
  | A non-terminal tx exists | 6, `daemon.recovery_required` |
  | A restore failed or could not be verified | 70, `cleanup.label_restore_failed` |
  | Neither daemon is reachable | 6, `host.helper_unavailable`, never "clean" |

## 7. Transaction journal and restore

### 7.1 Files

The files live under `<helper state>/trim/`, which is root 0700:
- `tx-<uid>.json` holds the current tx. It is replaced atomically: tmp, fsync file, rename, fsync
  dir.
- `tx-<uid>.lock` is a persistent flock and is never unlinked, as with `helper-approvals.lock`
  (`helper.rs:386`).
- `trim-history.jsonl` is append-only, fsynced and redacted.

There is at most one non-terminal tx per uid. `durable::observe` (`crates/stage-core/src/durable.rs:56`)
wraps every write so crash injection can hit each boundary.

### 7.2 Record

```json
{"schema_version":1,"tx_id":"tx-<16 hex>","uid":502,"mode":"bare","state":"applying",
 "sip_posture":"custom_without_fs","macos_build":"…","trim_set_sha256":"…","consent_sha256":"…",
 "trim_catalog_sha256":"…","baseline_sha256":"…",
 "planned_steps":[{"n":0,"entry":"id","domain":"gui","label":"L","verb":"disable","baseline":"enabled"}],
 "applied_steps":[{"n":0,"status":"intent|done|failed","rc":0,"at":0}],
 "created_at":0,"deadline":0,"login_proof":null,"guard_attempts":0,"history":[["prepared",0]]}
```

### 7.3 State machine

The transitions are a pure reducer in `stage_core::security::trim_tx`:

| From | Event | To |
|---|---|---|
| — | `apply-trim` accepted (validated, consent valid, baseline retained) | `prepared` |
| `prepared` | first step intent written | `applying` |
| `applying` | all steps `done`, postchecks pass | `awaiting_login_proof` (deadline = now + 600 s) |
| `applying` | a step fails or a postcheck fails | `restoring` (same call) |
| `awaiting_login_proof` | `commit-trim` with verified proof | `active` |
| `awaiting_login_proof` | deadline passed (guard) | `restoring` |
| any non-terminal | `restore-trim`, boot pass, SIP change, revoke | `restoring` |
| `restoring` | every planned label equals baseline and protected floor verified | `restored` (retention released) |
| `restoring` | restore verification fails after 3 attempts | `failed` (retention kept, Bare blocked) |
| `prepared` | aborted before any intent | `aborted` |

`restored`, `failed` and `aborted` are terminal. `failed` keeps blocking new applies until a later
`restore-trim` verifies. Any other transition is `lifecycle.invalid_transition` and leaves the
file unchanged.

### 7.4 Apply

1. Lock.
2. Validate (§2.2, §5.3, §6.3).
3. Write `prepared`.
4. For each step: write `intent`, run `disable`, re-observe `print-disabled`, then write `done`
   with the rc.
5. Run the postchecks.

Partial apply: a failure at step k sends the same call to restore steps `0..=k`, where `intent`
counts as possibly applied. It returns `cleanup.label_restore_failed` (70) if the restore fails
verification. Otherwise it returns the original step error (`host.command_failed`) with
`partial_state.present = false`.

### 7.5 Restore

1. Lock.
2. Load and validate the journal (O_NOFOLLOW, root-owned, 0600).
3. Compute the restore set (§0.14).
4. For each label whose baseline is `enabled`, run `enable`. Labels whose baseline is `disabled`
   are left alone.
5. Re-observe both domains.
6. Verify planned ∩ observed == baseline and that no protected label is disabled.
7. Write the result.

The plan is always recomputed from the root journal, never from the caller's argv (TOCTOU, §10).
A restore with no non-terminal tx is a no-op that still verifies and reports `already_restored`,
so a double restore is idempotent. Concurrent restores serialize on the lock; the second sees
`restored` and verifies.

### 7.6 Crash and power loss

- An atomic rename means the file holds either the old or the new record.
- A crash between `intent` and `done` is resolved by restore, because enable is idempotent.
- A corrupt or unparsable journal (or an unknown schema) is handled fail-closed:
  1. Restore every compiled-catalog label for the uid to the retained baseline, or to `enable`
     when the baseline is unreadable too.
  2. Re-enable any disabled protected labels.
  3. Quarantine the bad file as `tx-<uid>.corrupt-<ts>`.
  4. Report `daemon.recovery_required` with reason `journal_corrupt`. Bare stays blocked until a
     clean `--status`.
- A failed fsync or a full disk fails before the first mutation (`host.disk_pressure` or
  `host.io_error`).

## 8. Error codes

| Situation | Code | Exit |
|---|---|---|
| Protected label in a profile, catalog, plan, argv or restore set | `policy.protected_label` | 97 |
| Unknown, broad, unverified, conflicting, unimplemented or system-domain entry; raw label list | `policy.trim_entry_refused` (new) | 97 |
| Consent missing or invalid (§5.3 reasons) | `policy.consent_missing` | 97 |
| Op or argv outside the allowlist, or an approval invalid | `policy.helper_op_unapproved` | 97 |
| Any `csrutil` verb other than `status`, or a SIP write | `policy.sip_mutation_forbidden` | 97 |
| Target is the console uid or session | `policy.console_user_target` | 97 |
| Wrong peer on the helper or guard socket | `policy.peer_denied` | 97 |
| Helper or guard signature mismatch | `policy.helper_identity_mismatch` | 97 |
| Apply while the stage session is up; invalid tx transition | `lifecycle.invalid_transition` | 97 |
| Posture is not `custom_without_fs` (including `unknown`) | `capability.sip_posture_mismatch` | 7 |
| Build unverified; Bare login-safe not validated | `capability.mode_unavailable` | 7 |
| Plan needs a quorum label disabled | `capability.login_quorum_required` | 7 |
| Posture changed or became unknown mid-run | `host.sip_posture_changed` (+ `session.tainted`) | 6 |
| Non-terminal tx pending; corrupt journal; no boot pass | `daemon.recovery_required` | 6 |
| Guard and helper both unreachable | `host.helper_unavailable` | 6 |
| Login abort after apply | `session.login_quorum_failed` (`details.restored`) | 6 |
| Same tx id with different args | `daemon.idempotency_conflict` | 2 |
| Restore not verified | `cleanup.label_restore_failed` | 70 |
| Compiled catalog invalid | `harness.invariant_violation` | 5 |

## 9. Evidence

Each step records the following under the run bundle's `bare_security` block, which Area 09 §4.5
fingerprints extend. The output passes through the shared redactor and contains no raw `csrutil`
text, consent fields beyond the digest, or tty transcript.

| Step | Recorded |
|---|---|
| Preflight | `protected_catalog {version, sha256}`, `trim_catalog {sha256}`, `trim_set_sha256`, `sip {posture, parser_version, raw_status_sha256, observed_at}`, `macos_build`, `consent {present, sha256 = sha256(run_id ‖ consent_sha256)}`, guard `boot_pass` |
| Snapshot | `baseline_sha256`, per-domain disabled-label counts, `retained` |
| Apply | `tx_id`, each planned step `{entry, domain, label, verb}`, each applied step `{status, rc, observed_after}` |
| Postcheck / commit | protected floor result per label, quorum processes `{name, present}`, capture receipt id, `login_proof` |
| Monitor | each SIP probe `{at, posture}`; any change event |
| Restore | trigger (`down\|guard_boot\|guard_deadline\|sip_change\|revoke\|manual\|step_failure`), commands run, observed result, `verified`, attempts |
| End | `sip.end`, final tx state, `residual_overrides` (must be `[]`), `protected_disabled` (must be `[]`) |

An item that was not observed is written as `{"status":"not_run"|"unknown","reason":…}`, never as
`true`, `[]`, `0` or omitted (R8).

## 10. Adversarial corpus

Each case lists the input, the expected behaviour and code, and where it runs. `L` means Linux,
using fakes over real sockets and files. `lab-only` means the lab Mac, using only the
`stage_trim_probe` label or a non-quorum label (§11).

**Protected catalog**
1. `L` Every protected entry, `SystemUIServer` included, placed in a profile `bare_trim`, a
   candidate catalog label, the `apply-trim` re-derived set and a restore baseline-disabled set →
   `policy.protected_label` at each of the six P2 points.
2. `L` Case variants `COM.APPLE.SystemUIServer.agent` and `com.apple.cfprefsd.xpc.daemon`
   (prefix) → protected.
3. `L` Fuzz 10k random label lists from catalog, protected and random sets: no emitted argv
   ever contains a protected label or a `disable` outside the tx entry set.
4. `L` The source-tree test finds `SystemUIServer` only in the catalog module and the tests (P1).
5. `L` Changing the catalog changes `helper_policy_digest`: a pending approval and an existing
   consent both fail (`policy.approval_*`, `policy.consent_missing`/`policy_changed`).

**TrimCatalog**
6. `L` Duplicate id, duplicate label across entries, unknown field, `labels: []`, 17 labels → V1
   invariant (compiled) / diagnostics (candidate).
7. `L` Label `com.apple.*`, `*`, an empty label, a label with a space, `../x`, a NUL byte →
   `policy.trim_entry_refused` `broad_or_invalid_label`.
8. `L` UUID-suffixed label (`…51F5DAC6-2F23-…`) → `policy.trim_entry_refused`.
9. `L` Dependency cycle A→B→A, a self-dependency, a missing dependency →
   `policy.trim_entry_refused` `dependency_cycle`/`dependency_missing`.
10. `L` A conflicting pair both in `bare_trim`, or one id in both `dependencies` and `conflicts` →
    `policy.trim_entry_refused` `conflict`.
11. `L` Entry with `scope: machine_wide_blocked`/`protected`, `risk_class: high|manual_only`,
    `mechanism: launchd_bootout|defaults_write`, `allowed_modes: [twin]`, `domain: system` → each
    refused with its reason; no partial plan.
12. `L` `restore.require_approval: true` → V1 invariant.
13. `L` Profile `bare_trim` with an unknown id → `policy.trim_entry_refused` `unknown_entry`; the
    profile has a raw `labels:` key → schema refusal (`deny_unknown_fields`).
14. `L` A catalog file passed at runtime to `up`/`apply` (any flag or env var) → ignored for apply;
    `catalog validate --file` is report-only (no plan id produced).
15. `L` `estimated_rss_mb: 0` on an entry with no measurement → invariant (unmeasured is `null`).

**Build and SIP**
16. `L` Observed build not in `verified_builds` for one of three entries → whole plan
    `capability.mode_unavailable` `macos_build_unverified`; zero helper calls.
17. `L` `sw_vers` fails or has no `BuildVersion` → build `unknown` → same refusal, never
    "matches".
18. `L` SIP fixtures, one per posture: full, custom_without_fs, custom_other (each other protection
    off in turn), disabled.
19. `L` Unknown-output fixtures → `unknown`:
    - truncated output;
    - an extra unknown key;
    - a localized header;
    - `Filesystem Protections: maybe`;
    - a duplicate header;
    - empty output, exit 1, timeout, invalid UTF-8.
20. `L` Every non-`custom_without_fs` posture, and unprobed → `capability.sip_posture_mismatch`;
    never Twin fallback; zero mutations.
21. `L` Static scan plus a fake command shim over every planner: no argv has `csrutil` with any
    verb other than `status`, and no argv has `nvram` with a `csr`, `bputil` or `spctl` argument.
    The helper and guard emit no `csrutil` at all.
22. `L` Mid-run posture flips to `custom_other`, the probe times out, or it returns `unknown` →
    taint, `restore-trim`, `host.sip_posture_changed`, evidence has both postures.
23. `lab-only` Capture the `csrutil status` fixture on the lab Mac at full SIP. Its posture must
    be `full`. The raw sha256 must be identical before and after every Stage command (Area 06
    §7 item 6).
24. `lab-only` (**owner in person**) After the owner's Recovery toggle, capture the
    custom_without_fs fixture. It must parse as `custom_without_fs`.

**Consent**
25. `L` No consent file → `policy.consent_missing` `absent`; the mirror says present but the root
    file is missing → `mirror_mismatch`.
26. `L` Forged consent: the owner uid writes `onboarding.json` with a valid-looking record and no
    root record → refused. The owner-uid process writes the root path itself → EACCES; the
    helper's file check refuses a non-root-owned or 0644 or symlinked file → `insecure_file`.
27. `L` Stale consent: change in turn the posture, build, uid, trim set, catalog or policy digest
    → each yields its reason; `now ≥ expires_at` → `expired`.
28. `L` `consent-bare` with no controlling tty, stdin piped, wrong phrase, or phrase for a
    different digest → refused, no file written.
29. `L` `--yes`, `--accept-bare-risk`, MCP `setup.bare.accept`, RPC → never creates consent
    (`policy.consent_missing` or `request.unknown_op`).
30. `L` The `consent-bare` verb is not in the rendered NOPASSWD drop-in (`stage-install` plan
    test).
31. `L` Evidence carries a salted consent digest that differs between two runs with the same
    consent; no bound field values or prose appear.
32. `L` Revoke during an `active` tx → consent removed, tx `restored`.

**Helper allowlist**
33. `L` `apply-trim` with a protected entry id or a label string where an entry id belongs →
    refused; the helper re-derives labels, so a caller-supplied `--label` flag is an unknown flag.
34. `L` Argv shape violations → `policy.helper_op_unapproved`:
    - `/bin/sh -c …`;
    - `/bin/launchctl bootout …`;
    - a `system/…` target;
    - `gui/501/L`;
    - `gui/502/L` where L is not in the tx;
    - a label containing `\n`;
    - `/usr/bin/env launchctl`;
    - a relative `launchctl`.
    The `/bin/sh` program case must fail `validate_trim_argv`, even though it passes today's
    `ensure_shell_free`.
35. `L` `--uid 501`, `--uid 0`, an account↔uid mismatch, an admin stage account → refused before
    any command (existing `observe_stage_account_bound`).
36. `L` A peer uid other than the owner or root on the helper or guard socket → `policy.peer_denied`;
    the stage uid connecting → refused.
37. `L` `restore-trim` with no approval and no consent → executes; with an extra `--entry` or
    `--label` flag → parse refusal (restore takes no labels).
38. `L` Same `tx_id` with a different entry set → `daemon.idempotency_conflict`; same args after
    a crash → resumes, no duplicated commands.
39. `L` `apply-trim` while another tx is non-terminal → `daemon.recovery_required`.
40. `L` `snapshot-baseline` while a retained baseline exists → returns the retained
    `baseline_sha256` and does not re-read trimmed state as baseline.
41. `L` `snapshot-baseline` when a protected label is already disabled → refused
    (`ensure_protected_labels_enabled`, `helper.rs:799`).

**Journal and state machine**
42. `L` Crash injection (`durable` observer) at every write boundary of apply (prepared, each
    intent, each done, postcheck) → the next guard pass reaches `restored`, observed state equals
    baseline; `*_matrix_covers_*` named.
43. `L` A step fails at k=2 of 4 → steps 0..2 are restored in the same call; returns
    `host.command_failed`, `partial_state.present=false`; if restore also fails →
    `cleanup.label_restore_failed` (70), state `failed`.
44. `L` Power loss: a truncated `tx-<uid>.json.tmp` next to a valid file → the valid file wins;
    a zero-byte or garbage `tx-<uid>.json` → corrupt-journal path (§7.6), file quarantined,
    `daemon.recovery_required`.
45. `L` Baseline unreadable as well as the journal → every catalog label enabled, protected
    re-enabled, reported, never "clean".
46. `L` Double restore (sequential) → second is `already_restored` and still verifies; two
    concurrent restores (helper and guard) → serialized, one set of commands.
47. `L` Every illegal transition in the reducer, for example `active→applying` or `restored→active`
    → `lifecycle.invalid_transition`, file unchanged; `*_matrix_covers_*`.
48. `L` A forged `commit-trim` without a valid capture receipt → refused; with a receipt but a
    protected label disabled → refused and restore.
49. `L` Disk full before `prepared` → `host.disk_pressure`, zero launchctl calls.

**TOCTOU and file integrity**
50. `L` Between plan and execute, the journal is swapped for a symlink, chowned to the owner,
    chmodded 0644, or its parent replaced → refused with O_NOFOLLOW/ownership checks; restore
    then runs from the quarantined original only if it validates, otherwise the §7.6 path.
51. `L` Labels in the journal edited to a protected or non-catalog label → that label is not
    touched, `policy.protected_label`/`policy.trim_entry_refused` is recorded, the rest restores;
    the result is not "clean".
52. `L` The caller passes a `--tx-id` of another uid's tx → refused (uid binding).
53. `lab-only` The stage uid runs `launchctl enable gui/502/dev.stage.trimprobe` from a job
    during an `active` tx. Expected: the job guard refuses launchctl change verbs in Bare
    (`policy.guard_refused`). If an OS-level bypass changes the override, the post-run verify
    detects drift and returns `session.drift`, taint and restore.

**Guard**
54. `L` Guard boot pass with `awaiting_login_proof`, `applying`, `active` or `restoring` journals
    → each ends `restored` before the socket opens; `boot_pass.completed` is set only after
    verification.
55. `L` Overdue deadline (fake clock) → periodic pass restores within 30 s; an `applying` tx
    stalled 120 s → restored.
56. `L` `stage up` while the boot pass is not done for the current boot uuid → refuses login with
    `daemon.recovery_required`.
57. `L` The guard crashes mid-restore after k of n enables → restarted guard (KeepAlive) resumes,
    end state `restored`; `guard_attempts` incremented; after 3 failed verifications → `failed`.
58. `L` `guard-status` with an unreadable state dir → `tx: "unknown"` with reason, exit 6,
    never `null`/clean. `stage recover --status` with both sockets absent →
    `host.helper_unavailable`, never 0.
59. `L` The guard socket receives `apply-trim`, `snapshot-baseline` or an unknown op →
    `request.unknown_op`.
60. `L` A tampered guard binary (hash/identity mismatch in the fake verifier) →
    `policy.helper_identity_mismatch`; install refuses.

**Owner and console isolation**
61. `L` The console identity equals the stage uid (fast user switch put the stage on console,
    SPEC fact 31) → every trim op refuses `policy.console_user_target`; zero console observations
    → refuse (`console_identity_unobserved`).
62. `L` `apply-trim` while the stage uid has a GUI session (effective-uid `loginwindow` present)
    → `lifecycle.invalid_transition`; zero mutations.
63. `lab-only` Apply with the owner logged in on console → the owner's console process snapshot
    and machine state are unchanged before and after (R5, SPEC fact 23); no owner-uid domain
    appears in any argv.

**Never-pass fault class (R8 / `defaulting-results`)**
64. `L` Each of these yields an explicit `unknown`/`not_run` plus a refusal, never pass, ok,
    clean or empty:
    - an unparsable `print-disabled` (`helper.rs:716`);
    - an empty `ps` output;
    - a failed protected probe;
    - a missing capture receipt;
    - a missing SIP observation;
    - a missing build;
    - a missing journal directory;
    - a never-run boot pass;
    - a failed consent read.
65. `L` A restore that ran zero commands because the restore set was empty due to a read failure
    → `cleanup.label_restore_failed`, never `restored`.
66. `L` The Bare capability is not reported `available` after #9 under any combination of
    facts, because `login_safe_validated` is never observed true.

**Lab acceptance (non-quorum only)**
67. `lab-only` Guard installed via `stage-install install-helper`. `guard-status` shows the boot
    pass after a reboot. `stage recover --mode bare --status` returns 0 with no tx.
68. `lab-only` (**owner in person** for consent) Run `up --mode bare` (internal flag, Bare still
    unavailable to users) with `bare_trim: [stage_trim_probe]` ×3:
    - `dev.stage.trimprobe` is absent after login;
    - every protected label is enabled;
    - loginwindow, WindowServer, SystemUIServer, Finder, Dock and Screen Sharing are running;
    - capture is live;
    - `down` leaves `residual_overrides=[]`.
69. `lab-only` Fault injection:
    1. apply, then kill the daemon before commit;
    2. let the deadline pass, or reboot;
    3. observe that the guard restores before the next stage login;
    4. the next `up` logs in;
    5. the trimprobe agent is running.

## 11. Slice plan

Each slice is one fast-forward merge of 600 or fewer changed lines, gated by `dev/gate.sh` and
pushed for Linux and macOS CI. **S** means Opus security review.

| # | Slice | Crates | Corpus | Needs |
|---|---|---|---|---|
| 1 | **ProtectedCatalog.** `stage_core::security::protected`; the helper list and keep floor delegate to it; generic runner pattern; digest into `helper_policy_digest`; source-tree test. | stage-core, stage-helper | 1–5 | Linux **S** |
| 2 | **SIP v2.** Parser v2 + `SipObservation` fields; single probe path (drop `stage/src/sip.rs` duplicate); argv no-`csrutil`-mutation scan. | stage-core, stage-macos, stage | 18–21 | Linux, then lab fixture 23 (autonomous); fixture 24 **owner in person** |
| 3 | **TrimCatalog.** Schema, validation, sha256, `bare_trim` profile field, `trim_set_sha256`, `stage trim catalog validate`/`trim plan` (read-only), `policy.trim_entry_refused`. | stage-core, stage | 6–17 | Linux **S** |
| 4 | **Trim tx core.** Pure reducer, journal record, atomic store + lock, restore-set computation, corrupt-journal path, crash matrix. | stage-core, stage-platform | 42–47, 49, 64, 65 | Linux **S** |
| 5 | **Helper ops.** `snapshot-baseline` v2 (retain), `apply-trim`, `commit-trim`, `restore-trim`, `guard-status`, `revoke-bare-consent`, `validate_trim_argv`; fake host. | stage-core, stage-helper | 33–41, 48, 50–52, 61, 62 | Linux **S** |
| 6 | **Consent.** Compiled disclosure, `consent-bare` installer verb (tty), root record + mirror, validity checks, evidence digest; NOPASSWD exclusion test. | stage-install, stage-core, stage | 25–32 | Linux **S**; real creation **owner in person** |
| 7 | **Guard.** `stage-guard` binary, plist in install plan, boot/periodic passes, socket, `stage recover --mode bare`, `up` login gating. | stage-helper, stage-install, stage, staged | 54–60 | Linux **S**, then lab 67 (autonomous if `install-helper` can re-pin, §12) |
| 8 | **Lifecycle + monitor + acceptance.** Daemon Bare path behind an internal flag, SIP monitor/taint/restore, evidence block, job-guard Bare launchctl refusal. | staged, stage-engine, stage-core, stage-macos | 22, 53, 63, 66, 68, 69 | Linux; lab 53/63/68/69 need SIP `custom_without_fs` + consent → **owner in person** |

**Owner in person** (WORKFLOW "Owner availability") is needed for three things:
1. The Recovery-mode SIP toggle to `custom_without_fs`. Stage never does this itself.
2. The passworded, TTY `consent-bare`.
3. Possibly one passworded `install-helper` bootstrap, if adding the guard changes the pinned
   layout in a way the NOPASSWD verb cannot re-pin.

Everything else, including the full-SIP fixture and guard install/status, runs autonomously.

## 12. Open risks

- **Pre-login ordering.** launchd does not guarantee that a `RunAtLoad` daemon finishes before
  `loginwindow`. G6 (Stage-initiated login gated on the boot pass) covers the stage account. A
  manual owner login into the stage account at the login window before the boot pass finishes is
  not covered. The pass is expected to be short, and lab case 69 measures it.
- **Offline override writes.** `launchctl enable gui/<uid>/L` with no `gui/<uid>` domain
  bootstrapped (at boot) must update the per-uid override store. This is unverified, so case 69
  is a release gate. The fallback, writing the override plist directly, would be a new helper
  file op that needs its own review.
- **SIP parser.** Header-only full output and the custom-configuration header currently parse as
  `unknown` (`sip.rs:43-46,71-79`; test `mode.rs:4605`). Parser v2 depends on real fixtures, and
  the `custom_without_fs` fixture needs the owner.
- **Self-modification by the stage uid.** Whether a non-root user can change its own `gui/<uid>`
  overrides is unverified (case 53). The job guard is a seatbelt (`guard.rs:1-3`), so the boundary
  is the post-run verify.
- **Catalog completeness.** The protected floor is deny-by-default plus login proof. It still
  needs a per-build audit (Area 06 §9). The new labels listed in §1.2 (`fontd*`, `FontWorker*`,
  `UserEventAgent-Aqua`) are a policy floor that has not been measured.
- **Re-pinning the trust anchor.** If `install-helper` via NOPASSWD cannot extend the pinned
  layout with the guard binary and plist, slice 7's lab step waits for the owner.
- **Consent store location.** Moving the authoritative record into root state (§0.7) deviates
  from Areas 06 and 08. Those area docs should be amended when slice 6 lands.
